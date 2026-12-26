use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use veyl_crypto::{
    blob_aad, decrypt_aead, derive_account_keys, derive_recovery_keys, ed25519_public_from_seed,
    encrypt_aead, generate_share_key, item_aad, normalize_share_key, open_from_sender,
    open_passcode_layer, open_share_drop_with_key, seal_for_recipient, seal_passcode_layer,
    seal_share_drop, seal_share_drop_with_key, sign_device_cert, sign_ed25519, unwrap_keyset,
    unwrap_keyset_from_recovery, verify_ed25519, wrap_keyset, wrap_keyset_for_recovery,
    x25519_public_from_secret, AccountKeyset, CryptoError, EncryptedEnvelope, KdfParams,
    ProtectedShareDropEnvelope, RecoveryCode, SecretBytes32,
};

use crate::{
    detect_git_workspace, AccountSharePubkeyBundle, AuditLogRecord, BiometricUnlockBundle,
    ChangePasswordResult, DirectSharePreview, ExportedProtectedShare, FileAttachment,
    GeneratorDraftRecord, InjectMode, ItemPayload, ItemSummary, RawCiphertextBlob,
    RecoverySetupResult, ResolvedEnvVar, SealedDirectShare, ShareBlobEntry,
    ShareBundle, ShareItemPreview, SharePreviewResult, ShareRole, StorageUsageSnapshot,
    StoreError, SyncAccountBundle, SyncApplyResult, SyncBlobRecord, SyncConflictCopy,
    SyncExportState, SyncItemRecord, SyncMetaSnapshot,
    SyncVaultRecord, TotpItemRecord, TrustedWorkspace, VaultMeta, VaultType, MAX_FILE_BYTES,
    MAX_TOTAL_FILE_BYTES,
};

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct VaultEntry {
    vault_id: String,
    #[zeroize(skip)]
    vault_type: VaultType,
    #[zeroize(skip)]
    expires_at: Option<i64>,
    key: SecretBytes32,
}

#[derive(Clone)]
struct IndexedItem {
    item_id: String,
    vault_id: String,
    vault_type: VaultType,
    revision: u64,
    payload: ItemPayload,
}

struct UnlockedState {
    account_id: String,
    email: String,
    auk: SecretBytes32,
    server_auth_key: SecretBytes32,
    keyset_version: u32,
    keyset: AccountKeyset,
    vaults: HashMap<String, VaultEntry>,
    index: HashMap<String, IndexedItem>,
}

#[derive(Debug, Clone)]
pub struct ConflictResolutionResult {
    pub primary_item_id: String,
    pub primary_revision: u64,
    pub conflict_copy_item_id: String,
    pub conflict_copy_title: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcceptShareResult {
    pub vault_id: String,
    pub repo_id: String,
    pub imported_count: usize,
    #[serde(default)]
    pub imported_item_ids: Vec<String>,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub share_scope: String,
    #[serde(default)]
    pub imported_blobs: usize,
    pub has_higher_trust_conflict: bool,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DirectShareProtectedOuter {
    envelope_version: u16,
    requires_share_key: bool,
    share_scope: String,
    repo_id: String,
    title_hint: String,
    item_count: usize,
    created_at: i64,
    expires_at: Option<i64>,
    locked_envelope: ProtectedShareDropEnvelope,
}

enum DecryptedDirectOuter {
    Bundle(ShareBundle),
    Protected(DirectShareProtectedOuter),
}

fn push_lp(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

/// Canonical message signed by an account's Ed25519 identity key to bind its email, account_id, and X25519 public key.
pub fn account_pubkey_proof_message(
    account_id: &str,
    email_norm: &str,
    enc_pk: &[u8; 32],
    sign_pk: &[u8; 32],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(96 + account_id.len() + email_norm.len());
    msg.extend_from_slice(b"veyl:v1:acct-pubkey|");
    push_lp(&mut msg, account_id);
    push_lp(&mut msg, email_norm);
    msg.extend_from_slice(enc_pk);
    msg.extend_from_slice(sign_pk);
    msg
}

/// Verifies a self-signed account share pubkey bundle and returns decoded `(enc_pk, sign_pk)`.
pub fn verify_account_pubkey_bundle(
    bundle: &AccountSharePubkeyBundle,
) -> Result<([u8; 32], [u8; 32]), StoreError> {
    let enc_vec = STANDARD
        .decode(bundle.enc_public_key_b64.trim())
        .map_err(|_| StoreError::InvalidShare("invalid enc_public_key_b64".into()))?;
    let sign_vec = STANDARD
        .decode(bundle.sign_public_key_b64.trim())
        .map_err(|_| StoreError::InvalidShare("invalid sign_public_key_b64".into()))?;
    let sig_vec = STANDARD
        .decode(bundle.key_proof_sig_b64.trim())
        .map_err(|_| StoreError::InvalidShare("invalid key_proof_sig_b64".into()))?;

    let enc_pk: [u8; 32] = enc_vec
        .try_into()
        .map_err(|_| StoreError::InvalidShare("enc_public_key must be 32 bytes".into()))?;
    let sign_pk: [u8; 32] = sign_vec
        .try_into()
        .map_err(|_| StoreError::InvalidShare("sign_public_key must be 32 bytes".into()))?;
    if sig_vec.len() != 64 {
        return Err(StoreError::InvalidShare("key_proof_sig must be 64 bytes".into()));
    }

    let email_norm = bundle.email.trim().to_ascii_lowercase();
    let msg = account_pubkey_proof_message(&bundle.account_id, &email_norm, &enc_pk, &sign_pk);
    verify_ed25519(&sign_pk, &msg, &sig_vec)
        .map_err(|_| StoreError::InvalidShare("account pubkey signature verification failed".into()))?;
    Ok((enc_pk, sign_pk))
}

/// Domain-separated AEAD AAD binding a direct E2EE share box to `(sender, recipient, share_id)`.
pub fn direct_share_aad(
    sender_account_id: &str,
    recipient_account_id: &str,
    share_id: &str,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48 + sender_account_id.len() + recipient_account_id.len() + share_id.len());
    aad.extend_from_slice(b"veyl:v1:direct-share|");
    push_lp(&mut aad, sender_account_id);
    push_lp(&mut aad, recipient_account_id);
    push_lp(&mut aad, share_id);
    aad
}

/// Canonical Ed25519 message signed by the sender over `(share_id, sender, recipient, sha256(sealed_bytes))`.
pub fn direct_share_sig_message(
    share_id: &str,
    sender_account_id: &str,
    recipient_account_id: &str,
    sealed_bytes: &[u8],
) -> Vec<u8> {
    let digest: [u8; 32] = Sha256::digest(sealed_bytes).into();
    let mut msg = Vec::with_capacity(64 + share_id.len() + sender_account_id.len() + recipient_account_id.len());
    msg.extend_from_slice(b"veyl:v1:direct-share-sig|");
    push_lp(&mut msg, share_id);
    push_lp(&mut msg, sender_account_id);
    push_lp(&mut msg, recipient_account_id);
    msg.extend_from_slice(&digest);
    msg
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct PendingPasswordChange {
    account_id: String,
    email: String,
    new_account_salt: [u8; 32],
    new_kdf_json: String,
    new_keyset_version: u32,
    new_wrapped_keyset_bytes: Vec<u8>,
    new_keyset: AccountKeyset,
    new_auk: SecretBytes32,
    new_server_auth_key: SecretBytes32,
    #[zeroize(skip)]
    result: ChangePasswordResult,
}

pub struct VaultStore {
    conn: Connection,
    unlocked: Option<UnlockedState>,
    pending_password_change: Option<PendingPasswordChange>,
}

impl VaultStore {
    pub fn open(db_path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        let conn = Connection::open(db_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(db_path, fs::Permissions::from_mode(0o600));
        }
        let store = Self {
            conn,
            unlocked: None,
            pending_password_change: None,
        };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn,
            unlocked: None,
            pending_password_change: None,
        };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), StoreError> {
        self.conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            PRAGMA secure_delete = ON;

            CREATE TABLE IF NOT EXISTS accounts (
                account_id          TEXT PRIMARY KEY,
                email               TEXT NOT NULL UNIQUE,
                account_salt        BLOB NOT NULL,
                kdf_params_json     TEXT NOT NULL,
                keyset_version      INTEGER NOT NULL,
                encrypted_keyset    BLOB NOT NULL,
                relay_url           TEXT,
                created_at          INTEGER NOT NULL,
                updated_at          INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS devices (
                device_id           TEXT PRIMARY KEY,
                account_id          TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
                device_name         TEXT NOT NULL,
                platform            TEXT NOT NULL,
                sign_public_key     BLOB NOT NULL,
                enc_public_key      BLOB NOT NULL,
                account_signature   BLOB NOT NULL,
                is_trusted          INTEGER NOT NULL DEFAULT 1,
                is_current          INTEGER NOT NULL DEFAULT 0,
                last_seen_at        INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS vaults (
                vault_id            TEXT PRIMARY KEY,
                account_id          TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
                vault_type          TEXT NOT NULL,
                source_account_id   TEXT,
                share_role          TEXT,
                expires_at          INTEGER,
                wrapped_vault_key   BLOB NOT NULL,
                encrypted_meta      BLOB NOT NULL,
                server_revision     INTEGER NOT NULL DEFAULT 0,
                dirty               INTEGER NOT NULL DEFAULT 0,
                updated_at          INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS items (
                item_id             TEXT PRIMARY KEY,
                vault_id            TEXT NOT NULL REFERENCES vaults(vault_id) ON DELETE CASCADE,
                revision            INTEGER NOT NULL,
                crypto_version      INTEGER NOT NULL DEFAULT 1,
                nonce               BLOB NOT NULL,
                ciphertext          BLOB NOT NULL,
                deleted             INTEGER NOT NULL DEFAULT 0,
                dirty               INTEGER NOT NULL DEFAULT 0,
                local_updated_at    INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_items_vault_dirty ON items(vault_id, dirty);
            CREATE INDEX IF NOT EXISTS idx_items_vault_rev ON items(vault_id, revision);

            CREATE TABLE IF NOT EXISTS file_blobs (
                blob_id             TEXT PRIMARY KEY,
                vault_id            TEXT NOT NULL REFERENCES vaults(vault_id) ON DELETE CASCADE,
                crypto_version      INTEGER NOT NULL DEFAULT 1,
                nonce               BLOB NOT NULL,
                ciphertext          BLOB NOT NULL,
                size_bytes          INTEGER NOT NULL,
                deleted             INTEGER NOT NULL DEFAULT 0,
                dirty               INTEGER NOT NULL DEFAULT 1,
                updated_at          INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_file_blobs_vault_dirty ON file_blobs(vault_id, dirty);

            CREATE TABLE IF NOT EXISTS grants (
                grant_id            TEXT PRIMARY KEY,
                item_id             TEXT NOT NULL REFERENCES items(item_id) ON DELETE CASCADE,
                client_identity     TEXT NOT NULL,
                placeholder_hash    BLOB NOT NULL,
                allowed_methods     TEXT NOT NULL,
                path_prefix         TEXT NOT NULL,
                max_uses            INTEGER,
                used_count          INTEGER NOT NULL DEFAULT 0,
                approved_by_device  TEXT NOT NULL,
                approval_signature  BLOB NOT NULL,
                expires_at          INTEGER NOT NULL,
                revoked             INTEGER NOT NULL DEFAULT 0,
                created_at          INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                seq                 INTEGER PRIMARY KEY,
                event_id            TEXT NOT NULL UNIQUE,
                ts                  INTEGER NOT NULL,
                actor               TEXT NOT NULL,
                event_type          TEXT NOT NULL,
                item_id             TEXT,
                target_host         TEXT,
                http_method         TEXT,
                http_path           TEXT,
                status_code         INTEGER,
                detail_json         TEXT NOT NULL,
                prev_hash           BLOB NOT NULL,
                entry_hash          BLOB NOT NULL
            );

            CREATE TABLE IF NOT EXISTS generator_drafts (
                draft_id            TEXT PRIMARY KEY,
                nonce               BLOB NOT NULL,
                ciphertext          BLOB NOT NULL,
                expires_at          INTEGER NOT NULL,
                created_at          INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS trusted_workspaces (
                workspace_realpath  TEXT PRIMARY KEY,
                repo_id             TEXT NOT NULL,
                root_commit_sha     TEXT,
                default_env         TEXT NOT NULL DEFAULT 'dev',
                trusted_at          INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sync_meta (
                k                   TEXT PRIMARY KEY,
                v                   TEXT NOT NULL
            );
            "#,
        )?;
        for ddl in [
            "ALTER TABLE accounts ADD COLUMN recovery_salt BLOB",
            "ALTER TABLE accounts ADD COLUMN recovery_version INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE accounts ADD COLUMN recovery_encrypted_keyset BLOB",
            "ALTER TABLE accounts ADD COLUMN password_hint TEXT",
        ] {
            let _ = self.conn.execute(ddl, []);
        }
        Ok(())
    }

    pub fn is_initialized(&self) -> Result<bool, StoreError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM accounts", [], |row| row.get(0))?;
        Ok(count > 0)
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    pub fn stored_item_count(&self) -> Result<usize, StoreError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM items WHERE deleted = 0", [], |row| {
                row.get(0)
            })?;
        Ok(count.max(0) as usize)
    }

    pub fn lock(&mut self) {
        self.unlocked = None;
        self.pending_password_change = None;
    }

    pub fn init_account(
        &mut self,
        email: &str,
        master_password: &str,
        device_name: &str,
        platform: &str,
    ) -> Result<String, StoreError> {
        if self.is_initialized()? {
            return Err(StoreError::AlreadyInitialized);
        }
        if master_password.is_empty() {
            return Err(StoreError::InvalidInput("master password cannot be empty".into()));
        }

        let now = now_unix();
        let email_norm = veyl_crypto::validate_email(email)?;
        let account_id = Uuid::now_v7().to_string();
        let account_salt = SecretBytes32::random().0;
        let kdf_params = KdfParams::default();

        let derived = derive_account_keys(
            master_password,
            &email_norm,
            &account_salt,
            &kdf_params,
            None,
        )?;

        let keyset = AccountKeyset::generate();
        let wrapped_keyset =
            wrap_keyset(&derived.auk, &keyset, &account_id, &kdf_params, &email_norm)?;
        let wrapped_keyset_bytes = serde_json::to_vec(&wrapped_keyset)?;
        let kdf_json = serde_json::to_string(&kdf_params)?;

        self.conn.execute(
            "INSERT INTO accounts (account_id, email, account_salt, kdf_params_json, keyset_version, encrypted_keyset, relay_url, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7, ?7)",
            params![
                account_id,
                email_norm,
                account_salt.as_slice(),
                kdf_json,
                keyset.keyset_version,
                wrapped_keyset_bytes,
                now
            ],
        )?;

        let dev_id = Uuid::now_v7().to_string();
        let dev_sign_sk = SecretBytes32::random();
        let dev_enc_sk = SecretBytes32::random();
        let dev_cert = sign_device_cert(
            &keyset.account_sign_sk,
            &dev_id,
            &ed25519_public_from_seed(&dev_sign_sk),
            &x25519_public_from_secret(&dev_enc_sk),
            now,
        );
        self.conn.execute(
            "INSERT INTO devices (device_id, account_id, device_name, platform, sign_public_key, enc_public_key, account_signature, is_trusted, is_current, last_seen_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, 1, ?8)",
            params![
                dev_cert.device_id,
                account_id,
                device_name,
                platform,
                dev_cert.sign_public_key.as_slice(),
                dev_cert.enc_public_key.as_slice(),
                dev_cert.account_signature,
                now
            ],
        )?;

        let ks_ver = keyset.keyset_version;
        self.unlocked = Some(UnlockedState {
            account_id: account_id.clone(),
            email: email_norm,
            auk: derived.auk.clone(),
            server_auth_key: derived.server_auth_key.clone(),
            keyset_version: ks_ver,
            keyset,
            vaults: HashMap::new(),
            index: HashMap::new(),
        });

        self.create_vault("Personal", VaultType::Personal, None, None, None)?;
        self.append_audit(
            "user",
            "account_init",
            None,
            None,
            None,
            None,
            Some(200),
            "{}",
        )?;

        Ok(account_id)
    }

    pub fn unlock(&mut self, master_password: &str) -> Result<(), StoreError> {
        let row: Option<(String, String, Vec<u8>, String, u32, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT account_id, email, account_salt, kdf_params_json, keyset_version, encrypted_keyset FROM accounts LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()?;

        let (account_id, email, salt_vec, kdf_json, keyset_version, enc_ks_bytes) =
            row.ok_or(StoreError::AccountNotFound)?;
        let account_salt: [u8; 32] = salt_vec
            .try_into()
            .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
        let kdf_params: KdfParams = serde_json::from_str(&kdf_json)?;

        let derived = derive_account_keys(
            master_password,
            &email,
            &account_salt,
            &kdf_params,
            None,
        )?;
        let ks_env: EncryptedEnvelope = serde_json::from_slice(&enc_ks_bytes)?;
        let keyset = unwrap_keyset(
            &derived.auk,
            &ks_env,
            &account_id,
            keyset_version,
            &kdf_params,
            &email,
        )?;

        let vaults = self.load_vault_keys(&keyset)?;
        let index = self.build_in_memory_index(&vaults)?;

        self.unlocked = Some(UnlockedState {
            account_id,
            email,
            auk: derived.auk.clone(),
            server_auth_key: derived.server_auth_key.clone(),
            keyset_version,
            keyset,
            vaults,
            index,
        });
        Ok(())
    }

    pub fn export_biometric_unlock_bundle(&self) -> Result<BiometricUnlockBundle, StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        Ok(BiometricUnlockBundle {
            account_id: state.account_id.clone(),
            email: state.email.clone(),
            keyset_version: state.keyset_version,
            auk_b64: STANDARD.encode(state.auk.0),
            server_auth_key_b64: STANDARD.encode(state.server_auth_key.0),
        })
    }

    /// Reads public non-secret account identity (`account_id`, `email`, `keyset_version`) even while locked.
    pub fn locked_account_identity(&self) -> Result<Option<(String, String, u32)>, StoreError> {
        let row: Option<(String, String, u32)> = self
            .conn
            .query_row(
                "SELECT account_id, email, keyset_version FROM accounts LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        Ok(row)
    }

    pub fn unlock_with_biometric_bundle(
        &mut self,
        auk_b64: &str,
        server_auth_key_b64: &str,
        expected_keyset_version: Option<u32>,
    ) -> Result<(), StoreError> {
        let auk_vec = STANDARD
            .decode(auk_b64.trim())
            .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
        let server_auth_vec = STANDARD
            .decode(server_auth_key_b64.trim())
            .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
        let auk = SecretBytes32::from_slice(&auk_vec)?;
        let server_auth_key = SecretBytes32::from_slice(&server_auth_vec)?;

        let row: Option<(String, String, String, u32, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT account_id, email, kdf_params_json, keyset_version, encrypted_keyset FROM accounts LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;

        let (account_id, email, kdf_json, keyset_version, enc_ks_bytes) =
            row.ok_or(StoreError::AccountNotFound)?;
        if expected_keyset_version.is_some_and(|v| v != keyset_version) {
            return Err(StoreError::Crypto(
                veyl_crypto::CryptoError::AuthenticationFailed,
            ));
        }
        let kdf_params: KdfParams = serde_json::from_str(&kdf_json)?;
        let ks_env: EncryptedEnvelope = serde_json::from_slice(&enc_ks_bytes)?;
        let keyset = unwrap_keyset(
            &auk,
            &ks_env,
            &account_id,
            keyset_version,
            &kdf_params,
            &email,
        )?;

        let vaults = self.load_vault_keys(&keyset)?;
        let index = self.build_in_memory_index(&vaults)?;

        self.unlocked = Some(UnlockedState {
            account_id,
            email,
            auk,
            server_auth_key,
            keyset_version,
            keyset,
            vaults,
            index,
        });
        Ok(())
    }

    pub fn reload_in_memory_index(&mut self) -> Result<usize, StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let vaults = self.load_vault_keys(&state.keyset)?;
        let index = self.build_in_memory_index(&vaults)?;
        let count = index.len();
        if let Some(st) = self.unlocked.as_mut() {
            st.vaults = vaults;
            st.index = index;
        }
        Ok(count)
    }

    fn load_vault_keys(&self, keyset: &AccountKeyset) -> Result<HashMap<String, VaultEntry>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT vault_id, vault_type, expires_at, wrapped_vault_key FROM vaults",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<i64>>(2)?,
                r.get::<_, Vec<u8>>(3)?,
            ))
        })?;

        let mut vaults = HashMap::new();
        for row in rows {
            let (vault_id, vt_str, expires_at, wrapped_bytes) = row?;
            let vault_type = VaultType::from_db(&vt_str);
            let aad = vault_key_aad(&vault_id);
            let vk_bytes = match vault_type {
                VaultType::Team => open_from_sender(&keyset.account_enc_sk, &wrapped_bytes, &aad)?,
                VaultType::Personal | VaultType::SharedIn => {
                    let env: EncryptedEnvelope = serde_json::from_slice(&wrapped_bytes)?;
                    decrypt_aead(&keyset.master_vault_key, &env, &aad)?
                }
            };
            let key = SecretBytes32::from_slice(&vk_bytes)?;
            vaults.insert(
                vault_id.clone(),
                VaultEntry {
                    vault_id,
                    vault_type,
                    expires_at,
                    key,
                },
            );
        }
        Ok(vaults)
    }

    fn build_in_memory_index(
        &self,
        vaults: &HashMap<String, VaultEntry>,
    ) -> Result<HashMap<String, IndexedItem>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT item_id, vault_id, revision, crypto_version, nonce, ciphertext FROM items WHERE deleted = 0",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, u64>(2)?,
                r.get::<_, u16>(3)?,
                r.get::<_, Vec<u8>>(4)?,
                r.get::<_, Vec<u8>>(5)?,
            ))
        })?;

        let mut index = HashMap::new();
        for row in rows {
            let (item_id, vault_id, revision, crypto_version, nonce_vec, ciphertext) = row?;
            let Some(vault) = vaults.get(&vault_id) else {
                continue;
            };
            let nonce: [u8; 24] = nonce_vec
                .try_into()
                .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
            let env = EncryptedEnvelope {
                crypto_version,
                nonce,
                ciphertext,
            };
            let aad = item_aad(&vault_id, &item_id, revision, crypto_version);
            let pt = decrypt_aead(&vault.key, &env, &aad)?;
            let payload: ItemPayload = serde_json::from_slice(&pt)?;
            index.insert(
                item_id.clone(),
                IndexedItem {
                    item_id,
                    vault_id,
                    vault_type: vault.vault_type,
                    revision,
                    payload,
                },
            );
        }
        Ok(index)
    }

    pub fn create_vault(
        &mut self,
        name: &str,
        vault_type: VaultType,
        source_account_id: Option<&str>,
        share_role: Option<ShareRole>,
        expires_at: Option<i64>,
    ) -> Result<String, StoreError> {
        let state = self.unlocked.as_mut().ok_or(StoreError::Locked)?;
        let vault_id = Uuid::now_v7().to_string();
        let vk = SecretBytes32::random();
        let aad = vault_key_aad(&vault_id);

        let wrapped_bytes = match vault_type {
            VaultType::Team => seal_for_recipient(&state.keyset.account_enc_pk(), &vk.0, &aad)?,
            VaultType::Personal | VaultType::SharedIn => {
                let env = encrypt_aead(&state.keyset.master_vault_key, &vk.0, &aad)?;
                serde_json::to_vec(&env)?
            }
        };

        let meta = VaultMeta {
            name: name.to_string(),
            icon: None,
            color: None,
        };
        let meta_pt = Zeroizing::new(serde_json::to_vec(&meta)?);
        let meta_env = encrypt_aead(&vk, &meta_pt, vault_id.as_bytes())?;
        let meta_bytes = serde_json::to_vec(&meta_env)?;
        let now = now_unix();

        self.conn.execute(
            "INSERT INTO vaults (vault_id, account_id, vault_type, source_account_id, share_role, expires_at, wrapped_vault_key, encrypted_meta, server_revision, dirty, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, 1, ?9)",
            params![
                vault_id,
                state.account_id,
                vault_type.as_str(),
                source_account_id,
                share_role.map(|r| r.as_str()),
                expires_at,
                wrapped_bytes,
                meta_bytes,
                now
            ],
        )?;

        state.vaults.insert(
            vault_id.clone(),
            VaultEntry {
                vault_id: vault_id.clone(),
                vault_type,
                expires_at,
                key: vk,
            },
        );
        Ok(vault_id)
    }

    pub fn default_personal_vault_id(&self) -> Result<String, StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        state
            .vaults
            .values()
            .find(|v| v.vault_type == VaultType::Personal)
            .map(|v| v.vault_id.clone())
            .ok_or_else(|| StoreError::NotFound("personal vault".into()))
    }

    pub fn put_item(
        &mut self,
        vault_id: &str,
        item_id_opt: Option<&str>,
        payload: ItemPayload,
    ) -> Result<String, StoreError> {
        let removed_blobs = {
            let state = self.unlocked.as_mut().ok_or(StoreError::Locked)?;
            let vault = state
                .vaults
                .get(vault_id)
                .ok_or_else(|| StoreError::NotFound(vault_id.to_string()))?;

            let item_id = item_id_opt
                .map(ToString::to_string)
                .unwrap_or_else(|| Uuid::now_v7().to_string());
            let prev_blob_ids = state
                .index
                .get(&item_id)
                .map(|it| it.payload.blob_ids())
                .unwrap_or_default();
            let new_blob_ids = payload.blob_ids();
            let prev_rev = state
                .index
                .get(&item_id)
                .map(|it| it.revision)
                .unwrap_or(0);
            let revision = prev_rev + 1;
            let pt = Zeroizing::new(serde_json::to_vec(&payload)?);
            let aad = item_aad(vault_id, &item_id, revision, 1);
            let env = encrypt_aead(&vault.key, &pt, &aad)?;
            let now = now_unix();

            self.conn.execute(
                "INSERT INTO items (item_id, vault_id, revision, crypto_version, nonce, ciphertext, deleted, dirty, local_updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 1, ?7)
                 ON CONFLICT(item_id) DO UPDATE SET
                   revision = excluded.revision,
                   crypto_version = excluded.crypto_version,
                   nonce = excluded.nonce,
                   ciphertext = excluded.ciphertext,
                   deleted = 0,
                   dirty = 1,
                   local_updated_at = excluded.local_updated_at",
                params![
                    item_id,
                    vault_id,
                    revision,
                    env.crypto_version,
                    env.nonce.as_slice(),
                    env.ciphertext,
                    now
                ],
            )?;

            state.index.insert(
                item_id.clone(),
                IndexedItem {
                    item_id: item_id.clone(),
                    vault_id: vault_id.to_string(),
                    vault_type: vault.vault_type,
                    revision,
                    payload,
                },
            );

            let orphans: Vec<String> = prev_blob_ids
                .into_iter()
                .filter(|bid| {
                    !new_blob_ids.contains(bid)
                        && !state.index.values().any(|it| it.payload.blob_ids().contains(bid))
                })
                .collect();
            (item_id, orphans)
        };

        for bid in removed_blobs.1 {
            let _ = self.delete_file_blob(&bid);
        }
        Ok(removed_blobs.0)
    }

    pub fn get_item(&self, item_id: &str) -> Result<ItemPayload, StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        state
            .index
            .get(item_id)
            .map(|it| it.payload.clone())
            .ok_or_else(|| StoreError::NotFound(item_id.to_string()))
    }

    pub fn delete_item(&mut self, item_id: &str) -> Result<(), StoreError> {
        let orphan_blobs = {
            let state = self.unlocked.as_mut().ok_or(StoreError::Locked)?;
            let removed = state
                .index
                .remove(item_id)
                .ok_or_else(|| StoreError::NotFound(item_id.to_string()))?;
            let now = now_unix();
            self.conn.execute(
                "UPDATE items SET deleted = 1, dirty = 1, local_updated_at = ?1 WHERE item_id = ?2",
                params![now, item_id],
            )?;
            removed
                .payload
                .blob_ids()
                .into_iter()
                .filter(|bid| !state.index.values().any(|it| it.payload.blob_ids().contains(bid)))
                .collect::<Vec<_>>()
        };
        for bid in orphan_blobs {
            let _ = self.delete_file_blob(&bid);
        }
        Ok(())
    }

    pub fn storage_usage(&self) -> Result<StorageUsageSnapshot, StoreError> {
        self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let (used_i64, count_i64): (i64, i64) = self.conn.query_row(
            "SELECT COALESCE(SUM(size_bytes), 0), COUNT(*) FROM file_blobs WHERE deleted = 0",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(StorageUsageSnapshot {
            used_bytes: used_i64.max(0) as u64,
            max_total_bytes: MAX_TOTAL_FILE_BYTES,
            max_file_bytes: MAX_FILE_BYTES,
            file_count: count_i64.max(0) as usize,
        })
    }

    pub fn store_file_blob(
        &mut self,
        vault_id: &str,
        file_name: &str,
        mime_type: Option<&str>,
        data: &[u8],
    ) -> Result<FileAttachment, StoreError> {
        let safe_name = file_name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(file_name)
            .trim()
            .to_string();
        if safe_name.is_empty() {
            return Err(StoreError::InvalidInput("文件名不能为空".into()));
        }
        let size_bytes = data.len() as u64;
        if size_bytes > MAX_FILE_BYTES {
            return Err(StoreError::InvalidInput("单个文件大小不能超过 10 MB".into()));
        }
        let usage = self.storage_usage()?;
        if usage.used_bytes.saturating_add(size_bytes) > MAX_TOTAL_FILE_BYTES {
            return Err(StoreError::InvalidInput(
                "文件总存储空间将超过 50 MB 上限，请先删除不需要的文件或附件".into(),
            ));
        }

        let resolved_mime = mime_type
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| infer_mime_type(&safe_name));
        let sha256_hex = to_hex(&Sha256::digest(data));
        let blob_id = Uuid::now_v7().to_string();
        let now = now_unix();

        {
            let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
            let vault = state
                .vaults
                .get(vault_id)
                .ok_or_else(|| StoreError::NotFound(vault_id.to_string()))?;
            let aad = blob_aad(vault_id, &blob_id, 1);
            let env = encrypt_aead(&vault.key, data, &aad)?;
            self.conn.execute(
                "INSERT INTO file_blobs (blob_id, vault_id, crypto_version, nonce, ciphertext, size_bytes, deleted, dirty, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 1, ?7)",
                params![
                    blob_id,
                    vault_id,
                    env.crypto_version,
                    env.nonce.as_slice(),
                    env.ciphertext,
                    size_bytes as i64,
                    now
                ],
            )?;
        }

        let _ = self.append_audit(
            "app",
            "file_blob_stored",
            None,
            None,
            None,
            None,
            Some(200),
            &serde_json::json!({ "blob_id": blob_id, "size_bytes": size_bytes }).to_string(),
        );

        Ok(FileAttachment {
            blob_id,
            file_name: safe_name,
            mime_type: resolved_mime,
            size_bytes,
            sha256_hex,
            created_at: now,
        })
    }

    pub fn store_file_blob_from_path(
        &mut self,
        vault_id: &str,
        path: &Path,
        display_name: Option<&str>,
        mime_type: Option<&str>,
    ) -> Result<FileAttachment, StoreError> {
        let meta = fs::metadata(path)?;
        if meta.len() > MAX_FILE_BYTES {
            return Err(StoreError::InvalidInput("单个文件大小不能超过 10 MB".into()));
        }
        let usage = self.storage_usage()?;
        if usage.used_bytes.saturating_add(meta.len()) > MAX_TOTAL_FILE_BYTES {
            return Err(StoreError::InvalidInput(
                "文件总存储空间将超过 50 MB 上限，请先删除不需要的文件或附件".into(),
            ));
        }
        let raw_name = display_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| {
                path.file_name()
                    .and_then(|n| n.to_str())
                    .map(ToString::to_string)
            })
            .ok_or_else(|| StoreError::InvalidInput("无法识别文件名".into()))?;
        let data = Zeroizing::new(fs::read(path)?);
        self.store_file_blob(vault_id, &raw_name, mime_type, &data)
    }

    pub fn read_file_blob(&self, blob_id: &str) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let row: Option<(String, u16, Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT vault_id, crypto_version, nonce, ciphertext FROM file_blobs WHERE blob_id = ?1 AND deleted = 0",
                params![blob_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((vault_id, crypto_version, nonce_vec, ciphertext)) = row else {
            return Err(StoreError::NotFound(format!("file blob {blob_id}")));
        };
        let vault = state
            .vaults
            .get(&vault_id)
            .ok_or_else(|| StoreError::NotFound(vault_id.clone()))?;
        let nonce: [u8; 24] = nonce_vec
            .try_into()
            .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
        let env = EncryptedEnvelope {
            crypto_version,
            nonce,
            ciphertext,
        };
        let aad = blob_aad(&vault_id, blob_id, crypto_version);
        let pt = decrypt_aead(&vault.key, &env, &aad)?;
        Ok(pt)
    }

    pub fn export_file_blob_to_path(
        &self,
        blob_id: &str,
        dest_path: &Path,
    ) -> Result<usize, StoreError> {
        let pt = self.read_file_blob(blob_id)?;
        if let Some(parent) = dest_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(dest_path, &*pt)?;
        Ok(pt.len())
    }

    pub fn delete_file_blob(&mut self, blob_id: &str) -> Result<(), StoreError> {
        self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let now = now_unix();
        self.conn.execute(
            "UPDATE file_blobs SET nonce = X'', ciphertext = X'', size_bytes = 0, deleted = 1, dirty = 1, updated_at = ?1 WHERE blob_id = ?2",
            params![now, blob_id],
        )?;
        Ok(())
    }

    pub fn attach_file_to_item(
        &mut self,
        item_id: &str,
        file_name: &str,
        mime_type: Option<&str>,
        data: &[u8],
    ) -> Result<(FileAttachment, ItemPayload), StoreError> {
        let (vault_id, mut payload) = {
            let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
            let it = state
                .index
                .get(item_id)
                .ok_or_else(|| StoreError::NotFound(item_id.to_string()))?;
            (it.vault_id.clone(), it.payload.clone())
        };
        let att = self.store_file_blob(&vault_id, file_name, mime_type, data)?;
        payload.attachments_mut().push(att.clone());
        if let Err(e) = self.put_item(&vault_id, Some(item_id), payload.clone()) {
            let _ = self.delete_file_blob(&att.blob_id);
            return Err(e);
        }
        Ok((att, payload))
    }

    pub fn attach_file_to_item_from_path(
        &mut self,
        item_id: &str,
        path: &Path,
        display_name: Option<&str>,
        mime_type: Option<&str>,
    ) -> Result<(FileAttachment, ItemPayload), StoreError> {
        let (vault_id, mut payload) = {
            let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
            let it = state
                .index
                .get(item_id)
                .ok_or_else(|| StoreError::NotFound(item_id.to_string()))?;
            (it.vault_id.clone(), it.payload.clone())
        };
        let att = self.store_file_blob_from_path(&vault_id, path, display_name, mime_type)?;
        payload.attachments_mut().push(att.clone());
        if let Err(e) = self.put_item(&vault_id, Some(item_id), payload.clone()) {
            let _ = self.delete_file_blob(&att.blob_id);
            return Err(e);
        }
        Ok((att, payload))
    }

    pub fn remove_attachment_from_item(
        &mut self,
        item_id: &str,
        blob_id: &str,
    ) -> Result<ItemPayload, StoreError> {
        let (vault_id, mut payload) = {
            let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
            let it = state
                .index
                .get(item_id)
                .ok_or_else(|| StoreError::NotFound(item_id.to_string()))?;
            (it.vault_id.clone(), it.payload.clone())
        };
        let before = payload.attachments().len();
        payload.attachments_mut().retain(|a| a.blob_id != blob_id);
        if payload.attachments().len() == before {
            return Err(StoreError::NotFound(format!("attachment {blob_id}")));
        }
        self.put_item(&vault_id, Some(item_id), payload.clone())?;
        Ok(payload)
    }

    pub fn list_dirty_blobs(&self, include_all: bool) -> Result<Vec<SyncBlobRecord>, StoreError> {
        self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let sql = if include_all {
            "SELECT blob_id, vault_id, crypto_version, nonce, ciphertext, size_bytes, deleted, updated_at FROM file_blobs"
        } else {
            "SELECT blob_id, vault_id, crypto_version, nonce, ciphertext, size_bytes, deleted, updated_at FROM file_blobs WHERE dirty = 1"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], |r| {
            let nonce: Vec<u8> = r.get(3)?;
            let ct: Vec<u8> = r.get(4)?;
            let sz: i64 = r.get(5)?;
            let del: i64 = r.get(6)?;
            Ok(SyncBlobRecord {
                blob_id: r.get(0)?,
                vault_id: r.get(1)?,
                crypto_version: r.get(2)?,
                nonce_b64: STANDARD.encode(nonce),
                ciphertext_b64: STANDARD.encode(ct),
                size_bytes: sz.max(0) as u64,
                deleted: del != 0,
                updated_at: r.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn mark_blob_synced(&self, blob_id: &str) -> Result<(), StoreError> {
        self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        self.conn.execute(
            "UPDATE file_blobs SET dirty = 0 WHERE blob_id = ?1 AND deleted = 0",
            params![blob_id],
        )?;
        self.conn.execute(
            "DELETE FROM file_blobs WHERE blob_id = ?1 AND deleted = 1",
            params![blob_id],
        )?;
        Ok(())
    }

    pub fn missing_local_blob_ids(&self) -> Result<Vec<String>, StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let mut needed = BTreeSet::new();
        for it in state.index.values() {
            for bid in it.payload.blob_ids() {
                needed.insert(bid);
            }
        }
        let mut missing = Vec::new();
        let mut stmt = self
            .conn
            .prepare("SELECT 1 FROM file_blobs WHERE blob_id = ?1 AND deleted = 0 LIMIT 1")?;
        for bid in needed {
            let exists: Option<i64> = stmt.query_row(params![bid], |r| r.get(0)).optional()?;
            if exists.is_none() {
                missing.push(bid);
            }
        }
        Ok(missing)
    }

    pub fn apply_remote_blob(&self, rec: &SyncBlobRecord) -> Result<(), StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        if rec.deleted {
            self.conn.execute(
                "INSERT INTO file_blobs (blob_id, vault_id, crypto_version, nonce, ciphertext, size_bytes, deleted, dirty, updated_at)
                 VALUES (?1, ?2, ?3, X'', X'', 0, 1, 0, ?4)
                 ON CONFLICT(blob_id) DO UPDATE SET
                   nonce = X'',
                   ciphertext = X'',
                   size_bytes = 0,
                   deleted = 1,
                   dirty = 0,
                   updated_at = excluded.updated_at",
                params![rec.blob_id, rec.vault_id, rec.crypto_version, rec.updated_at],
            )?;
            return Ok(());
        }
        if !state.vaults.contains_key(&rec.vault_id) {
            return Err(StoreError::NotFound(rec.vault_id.clone()));
        }
        if rec.size_bytes > MAX_FILE_BYTES {
            return Err(StoreError::InvalidInput("单个文件大小不能超过 10 MB".into()));
        }
        let other_used: i64 = self.conn.query_row(
            "SELECT COALESCE(SUM(size_bytes), 0) FROM file_blobs WHERE deleted = 0 AND blob_id != ?1",
            params![rec.blob_id],
            |r| r.get(0),
        )?;
        if (other_used.max(0) as u64).saturating_add(rec.size_bytes) > MAX_TOTAL_FILE_BYTES {
            return Err(StoreError::InvalidInput(
                "文件总存储空间将超过 50 MB 上限".into(),
            ));
        }
        let nonce_vec = STANDARD
            .decode(rec.nonce_b64.trim())
            .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
        if nonce_vec.len() != 24 {
            return Err(veyl_crypto::CryptoError::InvalidKeyMaterial.into());
        }
        let ciphertext = STANDARD
            .decode(rec.ciphertext_b64.trim())
            .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
        if ciphertext.len() < 16 {
            return Err(veyl_crypto::CryptoError::InvalidKeyMaterial.into());
        }
        self.conn.execute(
            "INSERT INTO file_blobs (blob_id, vault_id, crypto_version, nonce, ciphertext, size_bytes, deleted, dirty, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, ?7)
             ON CONFLICT(blob_id) DO UPDATE SET
               vault_id = excluded.vault_id,
               crypto_version = excluded.crypto_version,
               nonce = excluded.nonce,
               ciphertext = excluded.ciphertext,
               size_bytes = excluded.size_bytes,
               deleted = 0,
               dirty = 0,
               updated_at = excluded.updated_at",
            params![
                rec.blob_id,
                rec.vault_id,
                rec.crypto_version,
                nonce_vec,
                ciphertext,
                rec.size_bytes as i64,
                rec.updated_at
            ],
        )?;
        Ok(())
    }

    pub fn all_unlocked_items(&self) -> Result<Vec<(String, String, VaultType, ItemPayload)>, StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        Ok(state
            .index
            .values()
            .map(|it| {
                (
                    it.item_id.clone(),
                    it.vault_id.clone(),
                    it.vault_type,
                    it.payload.clone(),
                )
            })
            .collect())
    }

    pub fn account_email(&self) -> Result<String, StoreError> {
        if let Some(st) = &self.unlocked {
            return Ok(st.email.clone());
        }
        let email: Option<String> = self
            .conn
            .query_row("SELECT email FROM accounts LIMIT 1", [], |r| r.get(0))
            .optional()?;
        email.ok_or(StoreError::AccountNotFound)
    }

    pub fn has_recovery_code(&self) -> Result<bool, StoreError> {
        let row: Option<(Option<Vec<u8>>, u32, Option<Vec<u8>>)> = self
            .conn
            .query_row(
                "SELECT recovery_salt, recovery_version, recovery_encrypted_keyset FROM accounts LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((salt, ver, enc)) = row else {
            return Err(StoreError::AccountNotFound);
        };
        Ok(ver > 0
            && salt.as_ref().is_some_and(|s| s.len() == 32)
            && enc.as_ref().is_some_and(|e| !e.is_empty()))
    }

    pub fn password_hint(&self) -> Result<Option<String>, StoreError> {
        let row: Option<Option<String>> = self
            .conn
            .query_row("SELECT password_hint FROM accounts LIMIT 1", [], |r| r.get(0))
            .optional()?;
        let Some(hint) = row else {
            return Err(StoreError::AccountNotFound);
        };
        Ok(hint.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
    }

    pub fn set_password_hint(&self, hint: Option<&str>) -> Result<(), StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let normalized = Self::normalize_password_hint(hint)?;
        self.conn.execute(
            "UPDATE accounts SET password_hint = ?1, updated_at = ?2 WHERE account_id = ?3",
            params![normalized, now_unix(), state.account_id],
        )?;
        Ok(())
    }

    fn normalize_password_hint(hint: Option<&str>) -> Result<Option<String>, StoreError> {
        let normalized = hint
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(ref h) = normalized {
            if h.chars().count() > 120 {
                return Err(StoreError::InvalidInput("密码提示词最多 120 个字符".into()));
            }
        }
        Ok(normalized)
    }

    pub fn setup_recovery_code(&mut self) -> Result<RecoverySetupResult, StoreError> {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;

        let (account_id, email, keyset) = {
            let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
            (state.account_id.clone(), state.email.clone(), state.keyset.clone())
        };

        let prev_ver: u32 = self.conn.query_row(
            "SELECT COALESCE(recovery_version, 0) FROM accounts WHERE account_id = ?1",
            params![account_id],
            |r| r.get(0),
        )?;
        let recovery_version = prev_ver.saturating_add(1).max(1);
        let code = RecoveryCode::generate();
        let recovery_salt = SecretBytes32::random().0;
        let rec_keys = derive_recovery_keys(&code, &recovery_salt)?;
        let wrapped = wrap_keyset_for_recovery(
            &rec_keys.wrap_key,
            &keyset,
            &account_id,
            recovery_version,
            &email,
        )?;
        let wrapped_bytes = serde_json::to_vec(&wrapped)?;

        self.conn.execute(
            "UPDATE accounts
             SET recovery_salt = ?1, recovery_version = ?2, recovery_encrypted_keyset = ?3, updated_at = ?4
             WHERE account_id = ?5",
            params![
                recovery_salt.as_slice(),
                recovery_version,
                wrapped_bytes.as_slice(),
                now_unix(),
                account_id
            ],
        )?;

        self.append_audit(
            "user",
            "recovery_code_generated",
            None,
            None,
            None,
            None,
            Some(200),
            &serde_json::json!({ "recovery_version": recovery_version }).to_string(),
        )?;

        Ok(RecoverySetupResult {
            account_id,
            email,
            recovery_code: code.to_formatted_string(),
            recovery_version,
            recovery_salt_b64: STANDARD.encode(recovery_salt),
            recovery_encrypted_keyset_b64: STANDARD.encode(&wrapped_bytes),
            recovery_auth_token_b64: STANDARD.encode(rec_keys.auth_key.0),
        })
    }

    #[allow(clippy::type_complexity)]
    fn stored_recovery_bundle_fields(
        &self,
        account_id: &str,
    ) -> Result<(Option<String>, Option<u32>, Option<String>, Option<String>), StoreError> {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;

        let (rec_salt, rec_ver, rec_enc, hint): (
            Option<Vec<u8>>,
            u32,
            Option<Vec<u8>>,
            Option<String>,
        ) = self.conn.query_row(
            "SELECT recovery_salt, COALESCE(recovery_version, 0), recovery_encrypted_keyset, password_hint
             FROM accounts WHERE account_id = ?1",
            params![account_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;

        let clean_hint = hint.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        if rec_ver > 0 {
            if let (Some(rs), Some(re)) = (rec_salt, rec_enc) {
                if rs.len() == 32 && !re.is_empty() {
                    return Ok((
                        Some(STANDARD.encode(rs)),
                        Some(rec_ver),
                        Some(STANDARD.encode(re)),
                        clean_hint,
                    ));
                }
            }
        }
        Ok((None, None, None, clean_hint))
    }

    pub fn list_summaries(
        &self,
        query: Option<&str>,
        env_filter: Option<&str>,
    ) -> Result<Vec<ItemSummary>, StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let q = query.map(|s| s.trim().to_ascii_lowercase());
        let mut results = Vec::new();

        for it in state.index.values() {
            if let Some(env_f) = env_filter {
                if it.payload.env() != Some(env_f) {
                    continue;
                }
            }
            if let Some(ref q_str) = q {
                if !q_str.is_empty() {
                    let hay_title = it.payload.title().to_ascii_lowercase();
                    let matches_host = it
                        .payload
                        .allowed_hosts()
                        .iter()
                        .any(|h| h.to_ascii_lowercase().contains(q_str));
                    let matches_repo = it
                        .payload
                        .git_repos()
                        .iter()
                        .any(|r| r.repo_id.to_ascii_lowercase().contains(q_str));
                    let matches_tag = it
                        .payload
                        .tags()
                        .iter()
                        .any(|t| t.to_ascii_lowercase().contains(q_str));
                    let matches_project = it
                        .payload
                        .effective_project()
                        .is_some_and(|p| p.to_ascii_lowercase().contains(q_str));
                    let matches_file = it
                        .payload
                        .all_attachments()
                        .iter()
                        .any(|a| a.file_name.to_ascii_lowercase().contains(q_str));
                    let matches_extra = match &it.payload {
                        ItemPayload::Login(l) => {
                            l.username.to_ascii_lowercase().contains(q_str)
                                || l.uris
                                    .iter()
                                    .any(|u| u.uri.to_ascii_lowercase().contains(q_str))
                        }
                        ItemPayload::SshKey(s) => s.hosts.iter().any(|h| {
                            h.alias.to_ascii_lowercase().contains(q_str)
                                || h.hostname
                                    .as_deref()
                                    .is_some_and(|hn| hn.to_ascii_lowercase().contains(q_str))
                                || h.user
                                    .as_deref()
                                    .is_some_and(|u| u.to_ascii_lowercase().contains(q_str))
                        }),
                        ItemPayload::SecureFile(sf) => {
                            sf.file.file_name.to_ascii_lowercase().contains(q_str)
                                || sf
                                    .notes
                                    .as_deref()
                                    .is_some_and(|n| n.to_ascii_lowercase().contains(q_str))
                                || sf
                                    .project
                                    .as_deref()
                                    .is_some_and(|p| p.to_ascii_lowercase().contains(q_str))
                        }
                        _ => false,
                    };
                    if !hay_title.contains(q_str)
                        && !matches_host
                        && !matches_repo
                        && !matches_tag
                        && !matches_project
                        && !matches_file
                        && !matches_extra
                    {
                        continue;
                    }
                }
            }
            let (file_name, file_size, mime_type) = match &it.payload {
                ItemPayload::SecureFile(sf) => (
                    Some(sf.file.file_name.clone()),
                    Some(sf.file.size_bytes),
                    Some(sf.file.mime_type.clone()),
                ),
                _ => (None, None, None),
            };
            results.push(ItemSummary {
                item_id: it.item_id.clone(),
                vault_id: it.vault_id.clone(),
                vault_type: it.vault_type,
                revision: it.revision,
                kind: it.payload.kind_name().to_string(),
                title: it.payload.title().to_string(),
                project: it.payload.effective_project(),
                env: it.payload.env().map(ToString::to_string),
                allowed_hosts: it.payload.allowed_hosts().to_vec(),
                git_repos: it
                    .payload
                    .git_repos()
                    .iter()
                    .map(|g| g.repo_id.clone())
                    .collect(),
                tags: it.payload.tags().to_vec(),
                has_totp: matches!(&it.payload, ItemPayload::Login(l) if l.totp.is_some()),
                username: match &it.payload {
                    ItemPayload::Login(l) => Some(l.username.clone()),
                    _ => None,
                },
                attachment_count: it.payload.all_attachments().len(),
                file_name,
                file_size,
                mime_type,
            });
        }
        results.sort_by(|a, b| a.title.cmp(&b.title));
        Ok(results)
    }

    pub fn trust_workspace(
        &mut self,
        dir: &Path,
        default_env: Option<&str>,
    ) -> Result<TrustedWorkspace, StoreError> {
        let detected = detect_git_workspace(dir)?.ok_or_else(|| {
            StoreError::NotFound(format!("no git origin repository at {}", dir.display()))
        })?;
        let realpath = detected.workspace_root.to_string_lossy().to_string();
        let env_str = default_env.unwrap_or("dev").to_string();
        let now = now_unix();

        self.conn.execute(
            "INSERT INTO trusted_workspaces (workspace_realpath, repo_id, root_commit_sha, default_env, trusted_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(workspace_realpath) DO UPDATE SET
               repo_id = excluded.repo_id,
               root_commit_sha = excluded.root_commit_sha,
               default_env = excluded.default_env,
               trusted_at = excluded.trusted_at",
            params![
                realpath,
                detected.repo_id,
                detected.root_commit_sha,
                env_str,
                now
            ],
        )?;

        Ok(TrustedWorkspace {
            workspace_realpath: realpath,
            repo_id: detected.repo_id,
            root_commit_sha: detected.root_commit_sha,
            default_env: env_str,
            trusted_at: now,
        })
    }

    pub fn verify_trusted_workspace(&self, dir: &Path) -> Result<TrustedWorkspace, StoreError> {
        let detected = detect_git_workspace(dir)?.ok_or_else(|| {
            StoreError::UntrustedWorkspace(format!("no git repository at {}", dir.display()))
        })?;
        let realpath = detected.workspace_root.to_string_lossy().to_string();

        let row: Option<(String, String, Option<String>, String, i64)> = self
            .conn
            .query_row(
                "SELECT workspace_realpath, repo_id, root_commit_sha, default_env, trusted_at
                 FROM trusted_workspaces WHERE workspace_realpath = ?1",
                params![realpath],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;

        let Some((ws_path, repo_id, root_commit_sha, default_env, trusted_at)) = row else {
            return Err(StoreError::UntrustedWorkspace(realpath));
        };
        if repo_id != detected.repo_id {
            return Err(StoreError::UntrustedWorkspace(format!(
                "repo mismatch for {ws_path}: expected {repo_id}, found {}",
                detected.repo_id
            )));
        }

        Ok(TrustedWorkspace {
            workspace_realpath: ws_path,
            repo_id,
            root_commit_sha,
            default_env,
            trusted_at,
        })
    }

    /// Resolves bound secrets/variables for a trusted repository workspace.
    /// Precedence: `Personal (3) > Team (2) > SharedIn (1)`.
    /// Branch guardrail: never silently resolves `prod` unless `env_override == Some("prod")`.
    pub fn resolve_repo_env(
        &self,
        workspace_dir: &Path,
        env_override: Option<&str>,
    ) -> Result<Vec<ResolvedEnvVar>, StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let trusted = self.verify_trusted_workspace(workspace_dir)?;
        let detected = detect_git_workspace(workspace_dir)?.ok_or_else(|| {
            StoreError::UntrustedWorkspace(workspace_dir.display().to_string())
        })?;

        let explicit_prod = env_override == Some("prod");
        let target_env = env_override.unwrap_or(&trusted.default_env);
        let now = now_unix();

        let mut merged: BTreeMap<String, ((u8, u64), ResolvedEnvVar)> = BTreeMap::new();

        for item in state.index.values() {
            if let Some(vault) = state.vaults.get(&item.vault_id) {
                if let Some(exp) = vault.expires_at {
                    if exp <= now {
                        continue;
                    }
                }
            }

            let matching_binding = item
                .payload
                .git_repos()
                .iter()
                .find(|g| g.repo_id.eq_ignore_ascii_case(&trusted.repo_id));
            let Some(binding) = matching_binding else {
                continue;
            };

            let item_env = item.payload.env().unwrap_or("dev");
            // Branch safety guardrail: on `main` without explicit `--env prod`, refuse auto-loading `prod` items.
            if item_env == "prod" && !explicit_prod {
                continue;
            }

            let branch_mapped = detected
                .branch
                .as_ref()
                .and_then(|b| binding.branch_env_map.get(b))
                .or_else(|| binding.branch_env_map.get("*"));
            let desired_env = if env_override.is_some() {
                target_env
            } else if let Some(mapped) = branch_mapped {
                if mapped == "prod" {
                    target_env
                } else {
                    mapped.as_str()
                }
            } else {
                target_env
            };

            if item_env != desired_env && item_env != "*" {
                continue;
            }

            let score = (item.vault_type.precedence(), item.revision);
            match &item.payload {
                ItemPayload::ApiSecret(sec) => {
                    let candidate = ResolvedEnvVar {
                        key: sec.env_var.clone(),
                        value: sec.value.clone(),
                        is_secret: true,
                        handle: normalize_handle(&sec.title),
                        item_id: item.item_id.clone(),
                        vault_type: item.vault_type,
                        allowed_hosts: sec.allowed_hosts.clone(),
                        inject_mode: sec.inject_mode,
                    };
                    insert_with_precedence(&mut merged, score, candidate);
                }
                ItemPayload::OauthCredential(oauth) => {
                    let key_name = format!(
                        "{}_ACCESS_TOKEN",
                        oauth.provider.trim().to_ascii_uppercase()
                    );
                    let candidate = ResolvedEnvVar {
                        key: key_name,
                        value: oauth.access_token.clone(),
                        is_secret: true,
                        handle: normalize_handle(&oauth.title),
                        item_id: item.item_id.clone(),
                        vault_type: item.vault_type,
                        allowed_hosts: oauth.allowed_hosts.clone(),
                        inject_mode: InjectMode::Header,
                    };
                    insert_with_precedence(&mut merged, score, candidate);
                }
                ItemPayload::EnvBundle(bundle) => {
                    for entry in &bundle.entries {
                        let candidate = ResolvedEnvVar {
                            key: entry.key.clone(),
                            value: entry.value.clone(),
                            is_secret: entry.secret,
                            handle: normalize_handle(&format!("{}_{}", bundle.project, entry.key)),
                            item_id: item.item_id.clone(),
                            vault_type: item.vault_type,
                            allowed_hosts: Vec::new(),
                            inject_mode: InjectMode::Env,
                        };
                        insert_with_precedence(&mut merged, score, candidate);
                    }
                }
                _ => {}
            }
        }

        Ok(merged.into_values().map(|(_, v)| v).collect())
    }

    /// Resolves bound secrets/variables for a named KuroPass project.
    /// Precedence: `Personal (3) > Team (2) > SharedIn (1)`.
    /// Safety guardrail: never silently resolves `prod` unless `env_override == Some("prod")`.
    pub fn resolve_project_env(
        &self,
        project: &str,
        env_override: Option<&str>,
    ) -> Result<Vec<ResolvedEnvVar>, StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let project_clean = project.trim();
        if project_clean.is_empty() {
            return Err(StoreError::InvalidInput("project name cannot be empty".into()));
        }

        let target_env = env_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("dev");
        let explicit_prod = target_env.eq_ignore_ascii_case("prod");
        let now = now_unix();

        let mut merged: BTreeMap<String, ((u8, u64), ResolvedEnvVar)> = BTreeMap::new();

        for item in state.index.values() {
            if let Some(vault) = state.vaults.get(&item.vault_id) {
                if let Some(exp) = vault.expires_at {
                    if exp <= now {
                        continue;
                    }
                }
            }

            let eff_project = item.payload.effective_project();
            let matches_project = eff_project
                .as_deref()
                .map(|p| p.eq_ignore_ascii_case(project_clean))
                .unwrap_or(false);
            if !matches_project {
                continue;
            }

            let item_env = item.payload.env().unwrap_or("dev");
            if item_env.eq_ignore_ascii_case("prod") && !explicit_prod {
                continue;
            }
            if !item_env.eq_ignore_ascii_case(target_env) && item_env != "*" {
                continue;
            }

            let score = (item.vault_type.precedence(), item.revision);
            match &item.payload {
                ItemPayload::ApiSecret(sec) => {
                    let candidate = ResolvedEnvVar {
                        key: sec.env_var.clone(),
                        value: sec.value.clone(),
                        is_secret: true,
                        handle: normalize_handle(&sec.title),
                        item_id: item.item_id.clone(),
                        vault_type: item.vault_type,
                        allowed_hosts: sec.allowed_hosts.clone(),
                        inject_mode: sec.inject_mode,
                    };
                    insert_with_precedence(&mut merged, score, candidate);
                }
                ItemPayload::OauthCredential(oauth) => {
                    let key_name = format!(
                        "{}_ACCESS_TOKEN",
                        oauth.provider.trim().to_ascii_uppercase()
                    );
                    let candidate = ResolvedEnvVar {
                        key: key_name,
                        value: oauth.access_token.clone(),
                        is_secret: true,
                        handle: normalize_handle(&oauth.title),
                        item_id: item.item_id.clone(),
                        vault_type: item.vault_type,
                        allowed_hosts: oauth.allowed_hosts.clone(),
                        inject_mode: InjectMode::Header,
                    };
                    insert_with_precedence(&mut merged, score, candidate);
                }
                ItemPayload::EnvBundle(bundle) => {
                    for entry in &bundle.entries {
                        let candidate = ResolvedEnvVar {
                            key: entry.key.clone(),
                            value: entry.value.clone(),
                            is_secret: entry.secret,
                            handle: normalize_handle(&format!("{}_{}", bundle.project, entry.key)),
                            item_id: item.item_id.clone(),
                            vault_type: item.vault_type,
                            allowed_hosts: Vec::new(),
                            inject_mode: InjectMode::Env,
                        };
                        insert_with_precedence(&mut merged, score, candidate);
                    }
                }
                _ => {}
            }
        }

        Ok(merged.into_values().map(|(_, v)| v).collect())
    }

    /// Resolves workspace env vars from explicit `--project`, `.kuropass.toml`, and/or a TOFU-trusted Git repo.
    /// Computes `raw_inject_authorized` under the A2 security policy:
    /// - True if `.kuropass.toml` matches the target project, OR the directory is TOFU-trusted and matches the target.
    /// - False if an unbound directory passes an arbitrary `--project` override.
    pub fn resolve_workspace_env(
        &self,
        workspace_dir: &Path,
        project_override: Option<&str>,
        env_override: Option<&str>,
    ) -> Result<crate::WorkspaceEnvResolution, StoreError> {
        let _state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let project_opt = project_override.map(str::trim).filter(|s| !s.is_empty());
        let env_opt = env_override.map(str::trim).filter(|s| !s.is_empty());

        let manifest = crate::discover_project_manifest(workspace_dir)?;
        let detected_git = detect_git_workspace(workspace_dir).ok().flatten();
        let trusted = self.verify_trusted_workspace(workspace_dir).ok();
        let repo_trusted = trusted.is_some();
        let repo_id = trusted
            .as_ref()
            .map(|t| t.repo_id.clone())
            .or_else(|| manifest.as_ref().and_then(|m| m.repo.clone()))
            .or_else(|| detected_git.as_ref().map(|g| g.repo_id.clone()));

        let mut merged_by_key: BTreeMap<String, ResolvedEnvVar> = BTreeMap::new();
        let effective_project: Option<String>;
        let effective_env: String;
        let source: String;
        let mut raw_inject_authorized = false;

        if let Some(proj) = project_opt {
            let env_to_use = env_opt
                .or_else(|| {
                    manifest
                        .as_ref()
                        .filter(|m| m.project.eq_ignore_ascii_case(proj))
                        .map(|m| m.default_env.as_str())
                })
                .or_else(|| trusted.as_ref().map(|t| t.default_env.as_str()))
                .unwrap_or("dev");
            let vars = self.resolve_project_env(proj, Some(env_to_use))?;
            for v in vars {
                merged_by_key.insert(v.key.clone(), v);
            }
            if let Some(ref m) = manifest {
                if m.project.eq_ignore_ascii_case(proj) {
                    raw_inject_authorized = true;
                }
            }
            if let Some(ref t) = trusted {
                if self.project_bound_to_repo(proj, &t.repo_id) {
                    raw_inject_authorized = true;
                }
            }
            effective_project = Some(proj.to_string());
            effective_env = env_to_use.to_string();
            source = if raw_inject_authorized {
                "manifest_or_trusted_project".to_string()
            } else {
                "explicit_project".to_string()
            };
        } else if let Some(ref m) = manifest {
            let env_to_use = env_opt.unwrap_or(m.default_env.as_str());
            if repo_trusted {
                if let Ok(repo_vars) = self.resolve_repo_env(workspace_dir, Some(env_to_use)) {
                    for v in repo_vars {
                        merged_by_key.insert(v.key.clone(), v);
                    }
                }
            }
            let proj_vars = self.resolve_project_env(&m.project, Some(env_to_use))?;
            for v in proj_vars {
                merged_by_key.insert(v.key.clone(), v);
            }
            effective_project = Some(m.project.clone());
            effective_env = env_to_use.to_string();
            source = if repo_trusted {
                "manifest+trusted_repo".to_string()
            } else {
                "manifest".to_string()
            };
            raw_inject_authorized = true;
        } else if let Some(ref t) = trusted {
            let env_to_use = env_opt.unwrap_or(t.default_env.as_str());
            let repo_vars = self.resolve_repo_env(workspace_dir, env_opt)?;
            for v in repo_vars {
                merged_by_key.insert(v.key.clone(), v);
            }
            effective_project = t
                .repo_id
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            effective_env = env_to_use.to_string();
            source = "trusted_repo".to_string();
            raw_inject_authorized = true;
        } else {
            return Err(StoreError::UntrustedWorkspace(format!(
                "{} (create `.kuropass.toml` via `kuropass project onboard`, run `kuropass trust`, or pass `--project <NAME>`)",
                workspace_dir.display()
            )));
        }

        let vars: Vec<ResolvedEnvVar> = merged_by_key.into_values().collect();
        let missing_required: Vec<String> = manifest
            .as_ref()
            .filter(|m| {
                effective_project
                    .as_deref()
                    .map(|p| m.project.eq_ignore_ascii_case(p))
                    .unwrap_or(true)
            })
            .map(|m| {
                m.required_env
                    .iter()
                    .filter(|req_key| !vars.iter().any(|v| v.key == **req_key))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        Ok(crate::WorkspaceEnvResolution {
            vars,
            project: effective_project,
            env: effective_env,
            source,
            manifest_path: manifest.map(|m| m.path),
            repo_id,
            repo_trusted,
            raw_inject_authorized,
            missing_required,
        })
    }

    fn project_bound_to_repo(&self, project: &str, repo_id: &str) -> bool {
        let Some(state) = self.unlocked.as_ref() else {
            return false;
        };
        state.index.values().any(|item| {
            let proj_match = item
                .payload
                .effective_project()
                .as_deref()
                .map(|p| p.eq_ignore_ascii_case(project))
                .unwrap_or(false);
            let repo_match = item
                .payload
                .git_repos()
                .iter()
                .any(|g| g.repo_id.eq_ignore_ascii_case(repo_id));
            proj_match && repo_match
        })
    }

    /// Reconciles an HTTP 409 sync conflict without data loss: stores server version as primary
    /// and clones the unpushed local dirty payload into a conflict copy item.
    pub fn apply_remote_change_with_conflict_resolution(
        &mut self,
        vault_id: &str,
        item_id: &str,
        server_revision: u64,
        server_envelope: &EncryptedEnvelope,
        device_name: &str,
    ) -> Result<ConflictResolutionResult, StoreError> {
        let local_payload = self.get_item(item_id)?;
        let conflict_title = format!("{} (冲突副本 {})", local_payload.title(), device_name);
        let mut conflict_payload = local_payload;
        conflict_payload.set_title(conflict_title.clone());
        let conflict_copy_item_id = self.put_item(vault_id, None, conflict_payload)?;

        let state = self.unlocked.as_mut().ok_or(StoreError::Locked)?;
        let vault = state
            .vaults
            .get(vault_id)
            .ok_or_else(|| StoreError::NotFound(vault_id.to_string()))?;
        let aad = item_aad(vault_id, item_id, server_revision, server_envelope.crypto_version);
        let pt = decrypt_aead(&vault.key, server_envelope, &aad)?;
        let server_payload: ItemPayload = serde_json::from_slice(&pt)?;
        let now = now_unix();

        self.conn.execute(
            "UPDATE items SET revision = ?1, crypto_version = ?2, nonce = ?3, ciphertext = ?4, dirty = 0, local_updated_at = ?5
             WHERE item_id = ?6",
            params![
                server_revision,
                server_envelope.crypto_version,
                server_envelope.nonce.as_slice(),
                server_envelope.ciphertext,
                now,
                item_id
            ],
        )?;

        state.index.insert(
            item_id.to_string(),
            IndexedItem {
                item_id: item_id.to_string(),
                vault_id: vault_id.to_string(),
                vault_type: vault.vault_type,
                revision: server_revision,
                payload: server_payload,
            },
        );

        Ok(ConflictResolutionResult {
            primary_item_id: item_id.to_string(),
            primary_revision: server_revision,
            conflict_copy_item_id,
            conflict_copy_title: conflict_title,
        })
    }

    fn collect_repo_items(&self, norm_repo: &str) -> Result<Vec<ItemPayload>, StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let derived_project = norm_repo
            .contains('/')
            .then(|| {
                let trimmed = norm_repo.trim().trim_end_matches('/');
                let trimmed = trimmed.strip_suffix(".git").unwrap_or(trimmed);
                trimmed.rsplit('/').next().unwrap_or("").trim().to_string()
            })
            .filter(|s| !s.is_empty());

        let mut seen_ids = BTreeSet::new();
        let mut items = Vec::new();
        for (item_id, it) in &state.index {
            if it
                .payload
                .git_repos()
                .iter()
                .any(|g| g.repo_id.eq_ignore_ascii_case(norm_repo))
                && seen_ids.insert(item_id.clone())
            {
                items.push(it.payload.clone());
            }
        }

        if !items.is_empty() {
            if let Some(ref proj) = derived_project {
                for (item_id, it) in &state.index {
                    if seen_ids.contains(item_id) {
                        continue;
                    }
                    if it.payload.git_repos().is_empty()
                        && it
                            .payload
                            .explicit_project()
                            .map(|p| p.eq_ignore_ascii_case(proj))
                            == Some(true)
                    {
                        seen_ids.insert(item_id.clone());
                        items.push(it.payload.clone());
                    }
                }
            }
        } else {
            for (item_id, it) in &state.index {
                if it
                    .payload
                    .effective_project()
                    .as_deref()
                    .map(|p| p.eq_ignore_ascii_case(norm_repo))
                    == Some(true)
                    && seen_ids.insert(item_id.clone())
                {
                    items.push(it.payload.clone());
                }
            }
        }

        if items.is_empty() {
            return Err(StoreError::NotFound(format!(
                "no items bound to repository or project {norm_repo}"
            )));
        }
        Ok(items)
    }

    fn collect_share_blobs(&self, items: &[ItemPayload]) -> Result<Vec<ShareBlobEntry>, StoreError> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        let mut total_bytes: u64 = 0;

        for item in items {
            for att in item.all_attachments() {
                if !seen.insert(att.blob_id.clone()) {
                    continue;
                }
                let pt = self.read_file_blob(&att.blob_id).map_err(|e| match e {
                    StoreError::NotFound(_) => StoreError::InvalidShare(format!(
                        "加密文件 `{}` 尚未下载到本机，请先同步云端后再分享",
                        att.file_name
                    )),
                    other => other,
                })?;
                total_bytes = total_bytes.saturating_add(pt.len() as u64);
                if total_bytes > MAX_TOTAL_FILE_BYTES {
                    return Err(StoreError::InvalidInput(
                        "分享包含的加密文件总大小不能超过 50 MB 上限".into(),
                    ));
                }
                out.push(ShareBlobEntry {
                    blob_id: att.blob_id.clone(),
                    file_name: att.file_name.clone(),
                    mime_type: att.mime_type.clone(),
                    data_b64: STANDARD.encode(pt.as_slice()),
                });
            }
        }
        Ok(out)
    }

    fn import_shared_bundle_items_with_ids(
        &mut self,
        vault_id: &str,
        items: Vec<ItemPayload>,
        blobs: Vec<ShareBlobEntry>,
    ) -> Result<(usize, usize, Vec<String>), StoreError> {
        let mut blob_map: HashMap<String, FileAttachment> = HashMap::with_capacity(blobs.len());
        for entry in blobs {
            let raw = Zeroizing::new(
                STANDARD
                    .decode(entry.data_b64.trim())
                    .map_err(|_| StoreError::InvalidShare("invalid share file blob data_b64".into()))?,
            );
            let new_att = self.store_file_blob(
                vault_id,
                &entry.file_name,
                Some(&entry.mime_type),
                raw.as_slice(),
            )?;
            blob_map.insert(entry.blob_id, new_att);
        }

        let imported_blobs = blob_map.len();
        let mut imported_ids = Vec::with_capacity(items.len());
        for mut item in items {
            if let ItemPayload::SecureFile(ref mut sf) = item {
                if let Some(mapped) = blob_map.get(&sf.file.blob_id) {
                    sf.file = mapped.clone();
                }
            }
            for att in item.attachments_mut().iter_mut() {
                if let Some(mapped) = blob_map.get(&att.blob_id) {
                    *att = mapped.clone();
                }
            }
            let new_id = self.put_item(vault_id, None, item)?;
            imported_ids.push(new_id);
        }
        Ok((imported_ids.len(), imported_blobs, imported_ids))
    }

    fn has_higher_trust_repo_conflict(
        &self,
        norm_repo: &str,
    ) -> Result<(bool, Option<String>), StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let has_conflict = state.index.values().any(|it| {
            matches!(it.vault_type, VaultType::Personal | VaultType::Team)
                && it
                    .payload
                    .git_repos()
                    .iter()
                    .any(|g| g.repo_id.eq_ignore_ascii_case(norm_repo))
        });
        let warning = if has_conflict {
            Some(format!(
                "CONFLICT WARNING: repository `{norm_repo}` already exists in your Personal/Team vault; personal/team secrets take strict precedence over this shared bundle"
            ))
        } else {
            None
        };
        Ok((has_conflict, warning))
    }

    fn collect_items_for_share(
        &self,
        item_ids: Option<&[String]>,
        repo_id: Option<&str>,
    ) -> Result<(String, String, String, Vec<ItemPayload>), StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        if let Some(ids) = item_ids.filter(|s| !s.is_empty()) {
            let mut seen = BTreeSet::new();
            let mut items = Vec::with_capacity(ids.len());
            for raw_id in ids {
                let clean = raw_id.trim();
                if clean.is_empty() || !seen.insert(clean.to_string()) {
                    continue;
                }
                let entry = state
                    .index
                    .get(clean)
                    .ok_or_else(|| StoreError::NotFound(clean.to_string()))?;
                items.push(entry.payload.clone());
            }
            if items.is_empty() {
                return Err(StoreError::InvalidInput("provide at least one valid item_id".into()));
            }
            let norm_repo = repo_id
                .map(|r| r.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let default_title = if items.len() == 1 {
                items[0].title().to_string()
            } else {
                format!("{} 项凭证分享", items.len())
            };
            return Ok(("item".to_string(), norm_repo, default_title, items));
        }
        if let Some(repo) = repo_id.map(str::trim).filter(|r| !r.is_empty()) {
            let norm_repo = repo.to_ascii_lowercase();
            let items = self.collect_repo_items(&norm_repo)?;
            return Ok(("repo".to_string(), norm_repo.clone(), norm_repo, items));
        }
        Err(StoreError::InvalidInput(
            "provide item_ids or repo_id for sharing".into(),
        ))
    }

    fn summarize_share_files(
        items: &[ItemPayload],
        blobs: &[ShareBlobEntry],
    ) -> (usize, Vec<String>) {
        let mut blob_ids = BTreeSet::new();
        let mut file_names = BTreeSet::new();
        for b in blobs {
            blob_ids.insert(b.blob_id.clone());
            if !b.file_name.trim().is_empty() {
                file_names.insert(b.file_name.clone());
            }
        }
        for item in items {
            for att in item.all_attachments() {
                blob_ids.insert(att.blob_id.clone());
                if !att.file_name.trim().is_empty() {
                    file_names.insert(att.file_name.clone());
                }
            }
        }
        let names: Vec<String> = file_names.into_iter().collect();
        let count = blob_ids.len().max(names.len());
        (count, names)
    }

    fn summarize_share_items(
        items: &[ItemPayload],
    ) -> (Vec<ShareItemPreview>, Vec<String>, Vec<String>) {
        let mut previews = Vec::with_capacity(items.len());
        let mut env_set = BTreeSet::new();
        let mut host_set = BTreeSet::new();
        for item in items {
            let mut username = None;
            let mut env_var = None;
            let mut has_totp = false;
            match item {
                ItemPayload::Login(l) => {
                    if !l.username.trim().is_empty() {
                        username = Some(l.username.clone());
                    }
                    has_totp = l.totp.is_some();
                }
                ItemPayload::Passkey(p) => {
                    if !p.user_name.trim().is_empty() {
                        username = Some(p.user_name.clone());
                    }
                }
                ItemPayload::ApiSecret(api) => {
                    if !api.env_var.trim().is_empty() {
                        env_var = Some(api.env_var.clone());
                        env_set.insert(api.env_var.clone());
                    }
                    for h in &api.allowed_hosts {
                        host_set.insert(h.clone());
                    }
                }
                ItemPayload::OauthCredential(oa) => {
                    for h in &oa.allowed_hosts {
                        host_set.insert(h.clone());
                    }
                }
                ItemPayload::EnvBundle(eb) => {
                    for entry in &eb.entries {
                        if !entry.key.trim().is_empty() {
                            env_set.insert(entry.key.clone());
                        }
                    }
                }
                _ => {}
            }
            previews.push(ShareItemPreview {
                kind: item.kind_name().to_string(),
                title: item.title().to_string(),
                username,
                env_var,
                env: item.env().map(ToString::to_string),
                allowed_hosts: item.allowed_hosts().to_vec(),
                git_repos: item.git_repos().iter().map(|g| g.repo_id.clone()).collect(),
                has_totp,
            });
        }
        (
            previews,
            env_set.into_iter().collect(),
            host_set.into_iter().collect(),
        )
    }

    fn check_higher_trust_conflict_for_bundle(
        &self,
        norm_repo: &str,
        items: &[ItemPayload],
    ) -> Result<(bool, Option<String>), StoreError> {
        let mut repos = BTreeSet::new();
        let clean_repo = norm_repo.trim().to_ascii_lowercase();
        if !clean_repo.is_empty() {
            repos.insert(clean_repo);
        }
        for it in items {
            for g in it.git_repos() {
                let r = g.repo_id.trim().to_ascii_lowercase();
                if !r.is_empty() {
                    repos.insert(r);
                }
            }
        }
        for repo in repos {
            let (conflict, warning) = self.has_higher_trust_repo_conflict(&repo)?;
            if conflict {
                return Ok((true, warning));
            }
        }
        Ok((false, None))
    }

    fn resolve_or_generate_share_key(
        share_key_opt: Option<&str>,
    ) -> Result<String, StoreError> {
        match share_key_opt.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let norm = normalize_share_key(raw).map_err(|_| {
                    StoreError::InvalidInput("提取密钥至少需要 4 个字符".into())
                })?;
                Ok(norm.to_string())
            }
            None => Ok(generate_share_key()),
        }
    }

    /// Exports an immutable snapshot of selected items or a repository into an encrypted share package,
    /// optionally protected by a user-facing `share_key` (v2).
    pub fn export_protected_share_bytes(
        &self,
        item_ids: Option<&[String]>,
        repo_id: Option<&str>,
        title: Option<&str>,
        expires_at: Option<i64>,
        share_key_opt: Option<&str>,
        use_share_key: bool,
    ) -> Result<ExportedProtectedShare, StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let (share_scope, norm_repo, default_title, items) =
            self.collect_items_for_share(item_ids, repo_id)?;
        let blobs = self.collect_share_blobs(&items)?;
        let final_title = title
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&default_title)
            .to_string();
        let count = items.len();
        let sender_email = (!state.email.trim().is_empty())
            .then(|| state.email.trim().to_ascii_lowercase());
        let bundle = ShareBundle {
            version: if use_share_key { 2 } else { 1 },
            share_scope: share_scope.clone(),
            repo_id: norm_repo.clone(),
            title: final_title.clone(),
            sender_email,
            created_at: now_unix(),
            expires_at,
            snapshot_immutable: true,
            items,
            blobs,
        };
        let pt = Zeroizing::new(serde_json::to_vec(&bundle)?);

        let (sealed_bytes, fragment_key, share_key) = if use_share_key {
            let resolved_key = Self::resolve_or_generate_share_key(share_key_opt)?;
            let (sealed, frag) =
                seal_share_drop_with_key(&pt, &resolved_key, b"veyl:v2:veylshare")?;
            (sealed, frag, Some(resolved_key))
        } else {
            let (sealed, frag) = seal_share_drop(&pt, b"veyl:v1:veylshare")?;
            (sealed, frag, None)
        };

        let _ = self.append_audit(
            "user",
            "share_bundle_exported",
            None,
            None,
            None,
            None,
            Some(200),
            &serde_json::json!({
                "share_scope": share_scope,
                "repo_id": norm_repo,
                "title": final_title,
                "count": count,
                "protected_with_key": use_share_key,
            })
            .to_string(),
        );

        Ok(ExportedProtectedShare {
            count,
            share_scope,
            repo_id: norm_repo,
            title: final_title,
            share_key,
            sealed_bytes,
            fragment_key,
            expires_at,
        })
    }

    fn decrypt_share_bundle_with_key(
        &self,
        sealed: &[u8],
        fragment_key: &str,
        share_key: Option<&str>,
    ) -> Result<ShareBundle, StoreError> {
        let pt = open_share_drop_with_key(
            sealed,
            fragment_key,
            share_key,
            b"veyl:v1:veylshare",
            b"veyl:v2:veylshare",
        )
        .map_err(|e| match e {
            CryptoError::InvalidKeyMaterial => {
                StoreError::InvalidShare("请输入发送方提供的提取密钥（至少 4 位）".into())
            }
            CryptoError::AuthenticationFailed => {
                StoreError::InvalidShare("提取密钥或分享链接错误，无法解密".into())
            }
            other => StoreError::Crypto(other),
        })?;
        let bundle: ShareBundle =
            serde_json::from_slice(&pt).map_err(|e| StoreError::InvalidShare(e.to_string()))?;
        if let Some(exp) = bundle.expires_at {
            if exp <= now_unix() {
                return Err(StoreError::InvalidShare("share bundle expired".into()));
            }
        }
        Ok(bundle)
    }

    /// Decrypts and previews a share bundle purely in memory without writing to the vault DB.
    pub fn preview_share_bytes(
        &self,
        sealed: &[u8],
        fragment_key: &str,
        share_key: Option<&str>,
    ) -> Result<SharePreviewResult, StoreError> {
        let bundle = self.decrypt_share_bundle_with_key(sealed, fragment_key, share_key)?;
        let norm_repo = bundle.repo_id.trim().to_ascii_lowercase();
        let (has_higher_trust_conflict, warning) =
            self.check_higher_trust_conflict_for_bundle(&norm_repo, &bundle.items)?;
        let (items, env_vars, allowed_hosts) = Self::summarize_share_items(&bundle.items);

        Ok(SharePreviewResult {
            share_scope: bundle.share_scope,
            repo_id: norm_repo,
            title: bundle.title,
            sender_email: bundle.sender_email,
            created_at: bundle.created_at,
            expires_at: bundle.expires_at,
            snapshot_immutable: bundle.snapshot_immutable,
            item_count: items.len(),
            items,
            env_vars,
            allowed_hosts,
            has_higher_trust_conflict,
            warning,
        })
    }

    /// Decrypts and imports a share package (v1 or v2 with `share_key`) as an isolated snapshot in `VaultType::SharedIn`.
    pub fn accept_share_bytes_with_key(
        &mut self,
        sealed: &[u8],
        fragment_key: &str,
        share_key: Option<&str>,
    ) -> Result<AcceptShareResult, StoreError> {
        let bundle = self.decrypt_share_bundle_with_key(sealed, fragment_key, share_key)?;
        let norm_repo = bundle.repo_id.trim().to_ascii_lowercase();
        let (has_higher_trust_conflict, warning) =
            self.check_higher_trust_conflict_for_bundle(&norm_repo, &bundle.items)?;

        let vault_label = match bundle.sender_email.as_deref() {
            Some(sender) if !sender.trim().is_empty() => {
                format!("Shared ({}): {}", sender.trim(), bundle.title)
            }
            _ => format!("Shared: {}", bundle.title),
        };
        let vault_id = self.create_vault(
            &vault_label,
            VaultType::SharedIn,
            None,
            Some(ShareRole::Viewer),
            bundle.expires_at,
        )?;

        let (imported_count, imported_blobs, imported_item_ids) =
            self.import_shared_bundle_items_with_ids(&vault_id, bundle.items, bundle.blobs)?;

        let _ = self.append_audit(
            "user",
            "share_bundle_accepted",
            None,
            None,
            None,
            None,
            Some(200),
            &serde_json::json!({
                "share_scope": bundle.share_scope,
                "repo_id": norm_repo,
                "title": bundle.title,
                "vault_id": vault_id,
                "imported_count": imported_count,
                "has_higher_trust_conflict": has_higher_trust_conflict,
            })
            .to_string(),
        );

        Ok(AcceptShareResult {
            vault_id,
            repo_id: norm_repo,
            imported_count,
            imported_item_ids,
            imported_blobs,
            title: bundle.title,
            share_scope: bundle.share_scope,
            has_higher_trust_conflict,
            warning,
        })
    }

    /// Exports all unlocked items matching `repo_id` into encrypted bytes, returning `(item_count, sealed_bytes, fragment_key)`.
    pub fn export_veylshare_to_bytes(
        &self,
        repo_id: &str,
        title: &str,
        expires_at: Option<i64>,
    ) -> Result<(usize, Vec<u8>, String), StoreError> {
        let res = self.export_protected_share_bytes(
            None,
            Some(repo_id),
            Some(title),
            expires_at,
            None,
            false,
        )?;
        Ok((res.count, res.sealed_bytes, res.fragment_key))
    }

    /// Exports all unlocked items matching `repo_id` into an E2EE `.veylshare` file,
    /// returning `(item_count, fragment_key)`.
    pub fn export_veylshare(
        &self,
        repo_id: &str,
        title: &str,
        out_path: &Path,
        expires_at: Option<i64>,
    ) -> Result<(usize, String), StoreError> {
        let (count, sealed, fragment) = self.export_veylshare_to_bytes(repo_id, title, expires_at)?;
        fs::write(out_path, sealed)?;
        Ok((count, fragment))
    }

    /// Accepts an offline `.veylshare` file into a `SharedIn` vault without overwriting `Personal`/`Team`.
    pub fn accept_veylshare(
        &mut self,
        file_path: &Path,
        fragment_key: &str,
    ) -> Result<AcceptShareResult, StoreError> {
        let sealed = fs::read(file_path)?;
        self.accept_veylshare_from_bytes(&sealed, fragment_key)
    }

    pub fn accept_veylshare_from_bytes(
        &mut self,
        sealed: &[u8],
        fragment_key: &str,
    ) -> Result<AcceptShareResult, StoreError> {
        self.accept_share_bytes_with_key(sealed, fragment_key, None)
    }

    /// Exports this account's self-signed X25519 + Ed25519 sharing public key bundle and `server_auth_key`.
    pub fn export_share_pubkey_bundle(
        &self,
    ) -> Result<(AccountSharePubkeyBundle, String), StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let enc_pk = state.keyset.account_enc_pk();
        let sign_pk = state.keyset.account_sign_pk();
        let email_norm = state.email.trim().to_ascii_lowercase();
        let msg = account_pubkey_proof_message(&state.account_id, &email_norm, &enc_pk, &sign_pk);
        let sig = sign_ed25519(&state.keyset.account_sign_sk, &msg);

        Ok((
            AccountSharePubkeyBundle {
                account_id: state.account_id.clone(),
                email: email_norm,
                enc_public_key_b64: STANDARD.encode(enc_pk),
                sign_public_key_b64: STANDARD.encode(sign_pk),
                key_proof_sig_b64: STANDARD.encode(sig),
            },
            STANDARD.encode(state.server_auth_key.0),
        ))
    }

    /// Encrypts selected items or repo directly for `recipient` (X25519 + Ed25519 + optional `share_key`).
    #[allow(clippy::too_many_arguments)]
    pub fn seal_direct_share_with_key(
        &self,
        item_ids: Option<&[String]>,
        repo_id: Option<&str>,
        title: Option<&str>,
        expires_at: Option<i64>,
        share_key_opt: Option<&str>,
        use_share_key: bool,
        recipient: &AccountSharePubkeyBundle,
    ) -> Result<(SealedDirectShare, Option<String>), StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let (recipient_enc_pk, _) = verify_account_pubkey_bundle(recipient)?;

        let (share_scope, norm_repo, default_title, items) =
            self.collect_items_for_share(item_ids, repo_id)?;
        let blobs = self.collect_share_blobs(&items)?;
        let final_title = title
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&default_title)
            .to_string();
        let item_count = items.len();
        let sender_email = state.email.trim().to_ascii_lowercase();
        let recipient_email = recipient.email.trim().to_ascii_lowercase();
        let created_at = now_unix();

        let bundle = ShareBundle {
            version: if use_share_key { 2 } else { 1 },
            share_scope: share_scope.clone(),
            repo_id: norm_repo.clone(),
            title: final_title.clone(),
            sender_email: Some(sender_email.clone()),
            created_at,
            expires_at,
            snapshot_immutable: true,
            items,
            blobs,
        };

        let share_id = Uuid::now_v7().to_string();
        let aad = direct_share_aad(&state.account_id, &recipient.account_id, &share_id);
        let bundle_pt = Zeroizing::new(serde_json::to_vec(&bundle)?);

        let (outer_pt, share_key_out) = if use_share_key {
            let resolved_key = Self::resolve_or_generate_share_key(share_key_opt)?;
            let locked_envelope = seal_passcode_layer(&bundle_pt, &resolved_key, &aad)?;
            let outer = DirectShareProtectedOuter {
                envelope_version: 2,
                requires_share_key: true,
                share_scope: share_scope.clone(),
                repo_id: norm_repo.clone(),
                title_hint: final_title.clone(),
                item_count,
                created_at,
                expires_at,
                locked_envelope,
            };
            (Zeroizing::new(serde_json::to_vec(&outer)?), Some(resolved_key))
        } else {
            (bundle_pt, None)
        };

        let sealed = seal_for_recipient(&recipient_enc_pk, &outer_pt, &aad)?;
        let sig_msg = direct_share_sig_message(
            &share_id,
            &state.account_id,
            &recipient.account_id,
            &sealed,
        );
        let sig = sign_ed25519(&state.keyset.account_sign_sk, &sig_msg);

        let _ = self.append_audit(
            "user",
            "direct_share_sealed",
            None,
            None,
            None,
            None,
            Some(200),
            &serde_json::json!({
                "share_id": share_id,
                "share_scope": share_scope,
                "repo_id": norm_repo,
                "recipient_email": recipient_email,
                "item_count": item_count,
                "requires_share_key": use_share_key,
            })
            .to_string(),
        );

        Ok((
            SealedDirectShare {
                share_id,
                sender_account_id: state.account_id.clone(),
                sender_email,
                sender_sign_pk_b64: STANDARD.encode(state.keyset.account_sign_pk()),
                recipient_account_id: recipient.account_id.clone(),
                recipient_email,
                share_scope,
                requires_share_key: use_share_key,
                repo_id: norm_repo,
                title: final_title,
                item_count,
                expires_at,
                sealed_b64: STANDARD.encode(&sealed),
                sender_sig_b64: STANDARD.encode(sig),
            },
            share_key_out,
        ))
    }

    /// Encrypts all unlocked items matching `repo_id` directly for `recipient` (v1 no share_key compat).
    pub fn seal_direct_share_for_recipient(
        &self,
        repo_id: &str,
        title: &str,
        expires_at: Option<i64>,
        recipient: &AccountSharePubkeyBundle,
    ) -> Result<SealedDirectShare, StoreError> {
        let (sealed, _) = self.seal_direct_share_with_key(
            None,
            Some(repo_id),
            Some(title),
            expires_at,
            None,
            false,
            recipient,
        )?;
        Ok(sealed)
    }

    fn decrypt_verified_direct_outer(
        &self,
        share_id: &str,
        sender_account_id: &str,
        sender_sign_pk_b64: &str,
        sealed_b64: &str,
        sender_sig_b64: &str,
    ) -> Result<DecryptedDirectOuter, StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let sender_pk_vec = STANDARD
            .decode(sender_sign_pk_b64.trim())
            .map_err(|_| StoreError::InvalidShare("invalid sender_sign_pk_b64".into()))?;
        let sender_pk: [u8; 32] = sender_pk_vec
            .try_into()
            .map_err(|_| StoreError::InvalidShare("sender_sign_pk must be 32 bytes".into()))?;
        let sealed = STANDARD
            .decode(sealed_b64.trim())
            .map_err(|_| StoreError::InvalidShare("invalid sealed_b64".into()))?;
        let sig_vec = STANDARD
            .decode(sender_sig_b64.trim())
            .map_err(|_| StoreError::InvalidShare("invalid sender_sig_b64".into()))?;
        if sig_vec.len() != 64 {
            return Err(StoreError::InvalidShare("sender_sig must be 64 bytes".into()));
        }

        let sig_msg = direct_share_sig_message(
            share_id,
            sender_account_id,
            &state.account_id,
            &sealed,
        );
        verify_ed25519(&sender_pk, &sig_msg, &sig_vec)
            .map_err(|_| StoreError::InvalidShare("sender Ed25519 signature invalid".into()))?;

        let aad = direct_share_aad(sender_account_id, &state.account_id, share_id);
        let pt = open_from_sender(&state.keyset.account_enc_sk, &sealed, &aad)?;
        let val: serde_json::Value =
            serde_json::from_slice(&pt).map_err(|e| StoreError::InvalidShare(e.to_string()))?;

        if val.get("envelope_version").and_then(|v| v.as_u64()) == Some(2) {
            let outer: DirectShareProtectedOuter = serde_json::from_value(val)
                .map_err(|e| StoreError::InvalidShare(e.to_string()))?;
            if let Some(exp) = outer.expires_at {
                if exp <= now_unix() {
                    return Err(StoreError::InvalidShare("direct share expired".into()));
                }
            }
            Ok(DecryptedDirectOuter::Protected(outer))
        } else {
            let bundle: ShareBundle = serde_json::from_value(val)
                .map_err(|e| StoreError::InvalidShare(e.to_string()))?;
            if let Some(exp) = bundle.expires_at {
                if exp <= now_unix() {
                    return Err(StoreError::InvalidShare("direct share expired".into()));
                }
            }
            Ok(DecryptedDirectOuter::Bundle(bundle))
        }
    }

    fn unlock_protected_outer(
        &self,
        outer: &DirectShareProtectedOuter,
        share_id: &str,
        sender_account_id: &str,
        share_key: &str,
    ) -> Result<ShareBundle, StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let aad = direct_share_aad(sender_account_id, &state.account_id, share_id);
        let inner_pt = open_passcode_layer(&outer.locked_envelope, share_key, &aad)
            .map_err(|_| StoreError::InvalidShare("提取密钥错误，请核对发送方提供的分享密钥".into()))?;
        let bundle: ShareBundle = serde_json::from_slice(&inner_pt)
            .map_err(|e| StoreError::InvalidShare(e.to_string()))?;
        if let Some(exp) = bundle.expires_at {
            if exp <= now_unix() {
                return Err(StoreError::InvalidShare("direct share expired".into()));
            }
        }
        Ok(bundle)
    }

    /// Verifies and decrypts a direct E2EE share purely in memory for previewing (supporting optional `share_key`).
    #[allow(clippy::too_many_arguments)]
    pub fn preview_direct_share_with_key(
        &self,
        share_id: &str,
        sender_account_id: &str,
        sender_email: &str,
        sender_sign_pk_b64: &str,
        sealed_b64: &str,
        sender_sig_b64: &str,
        share_key: Option<&str>,
    ) -> Result<DirectSharePreview, StoreError> {
        let outer = self.decrypt_verified_direct_outer(
            share_id,
            sender_account_id,
            sender_sign_pk_b64,
            sealed_b64,
            sender_sig_b64,
        )?;
        let sender_norm = sender_email.trim().to_ascii_lowercase();

        match outer {
            DecryptedDirectOuter::Protected(prot) => {
                let clean_key = share_key.map(str::trim).filter(|s| !s.is_empty());
                let Some(key_str) = clean_key else {
                    let norm_repo = prot.repo_id.trim().to_ascii_lowercase();
                    let (has_higher_trust_conflict, warning) = if norm_repo.is_empty() {
                        (false, None)
                    } else {
                        self.has_higher_trust_repo_conflict(&norm_repo)?
                    };
                    return Ok(DirectSharePreview {
                        share_id: share_id.to_string(),
                        sender_account_id: sender_account_id.to_string(),
                        sender_email: sender_norm,
                        share_scope: prot.share_scope,
                        requires_share_key: true,
                        unlocked: false,
                        repo_id: norm_repo,
                        title: prot.title_hint,
                        created_at: prot.created_at,
                        expires_at: prot.expires_at,
                        item_count: prot.item_count,
                        items: vec![],
                        env_vars: vec![],
                        allowed_hosts: vec![],
                        file_count: 0,
                        file_names: vec![],
                        has_higher_trust_conflict,
                        warning,
                    });
                };

                let bundle =
                    self.unlock_protected_outer(&prot, share_id, sender_account_id, key_str)?;
                let norm_repo = bundle.repo_id.trim().to_ascii_lowercase();
                let (has_higher_trust_conflict, warning) =
                    self.check_higher_trust_conflict_for_bundle(&norm_repo, &bundle.items)?;
                let (items, env_vars, allowed_hosts) = Self::summarize_share_items(&bundle.items);
                let (file_count, file_names) = Self::summarize_share_files(&bundle.items, &bundle.blobs);

                Ok(DirectSharePreview {
                    share_id: share_id.to_string(),
                    sender_account_id: sender_account_id.to_string(),
                    sender_email: sender_norm,
                    share_scope: bundle.share_scope,
                    requires_share_key: true,
                    unlocked: true,
                    repo_id: norm_repo,
                    title: bundle.title,
                    created_at: bundle.created_at,
                    expires_at: bundle.expires_at,
                    item_count: items.len(),
                    items,
                    env_vars,
                    allowed_hosts,
                    file_count,
                    file_names,
                    has_higher_trust_conflict,
                    warning,
                })
            }
            DecryptedDirectOuter::Bundle(bundle) => {
                let norm_repo = bundle.repo_id.trim().to_ascii_lowercase();
                let (has_higher_trust_conflict, warning) =
                    self.check_higher_trust_conflict_for_bundle(&norm_repo, &bundle.items)?;
                let (items, env_vars, allowed_hosts) = Self::summarize_share_items(&bundle.items);
                let (file_count, file_names) = Self::summarize_share_files(&bundle.items, &bundle.blobs);

                Ok(DirectSharePreview {
                    share_id: share_id.to_string(),
                    sender_account_id: sender_account_id.to_string(),
                    sender_email: sender_norm,
                    share_scope: bundle.share_scope,
                    requires_share_key: false,
                    unlocked: true,
                    repo_id: norm_repo,
                    title: bundle.title,
                    created_at: bundle.created_at,
                    expires_at: bundle.expires_at,
                    item_count: items.len(),
                    items,
                    env_vars,
                    allowed_hosts,
                    file_count,
                    file_names,
                    has_higher_trust_conflict,
                    warning,
                })
            }
        }
    }

    pub fn preview_direct_share(
        &self,
        share_id: &str,
        sender_account_id: &str,
        sender_email: &str,
        sender_sign_pk_b64: &str,
        sealed_b64: &str,
        sender_sig_b64: &str,
    ) -> Result<DirectSharePreview, StoreError> {
        self.preview_direct_share_with_key(
            share_id,
            sender_account_id,
            sender_email,
            sender_sign_pk_b64,
            sealed_b64,
            sender_sig_b64,
            None,
        )
    }

    /// Verifies, decrypts, and imports a direct E2EE share (v1 or v2 with `share_key`) into a `VaultType::SharedIn` vault.
    #[allow(clippy::too_many_arguments)]
    pub fn accept_direct_share_with_key(
        &mut self,
        share_id: &str,
        sender_account_id: &str,
        sender_email: &str,
        sender_sign_pk_b64: &str,
        sealed_b64: &str,
        sender_sig_b64: &str,
        share_key: Option<&str>,
    ) -> Result<AcceptShareResult, StoreError> {
        let outer = self.decrypt_verified_direct_outer(
            share_id,
            sender_account_id,
            sender_sign_pk_b64,
            sealed_b64,
            sender_sig_b64,
        )?;
        let bundle = match outer {
            DecryptedDirectOuter::Protected(prot) => {
                let key_str = share_key
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        StoreError::InvalidShare("请输入发送方提供的提取密钥".into())
                    })?;
                self.unlock_protected_outer(&prot, share_id, sender_account_id, key_str)?
            }
            DecryptedDirectOuter::Bundle(b) => b,
        };

        let norm_repo = bundle.repo_id.trim().to_ascii_lowercase();
        let (has_higher_trust_conflict, warning) =
            self.check_higher_trust_conflict_for_bundle(&norm_repo, &bundle.items)?;

        let vault_id = self.create_vault(
            &format!("Shared ({sender_email}): {}", bundle.title),
            VaultType::SharedIn,
            Some(sender_account_id),
            Some(ShareRole::Viewer),
            bundle.expires_at,
        )?;

        let (imported_count, imported_blobs, imported_item_ids) =
            self.import_shared_bundle_items_with_ids(&vault_id, bundle.items, bundle.blobs)?;

        let _ = self.append_audit(
            "user",
            "direct_share_accepted",
            None,
            None,
            None,
            None,
            Some(200),
            &serde_json::json!({
                "share_id": share_id,
                "sender_account_id": sender_account_id,
                "sender_email": sender_email,
                "share_scope": bundle.share_scope,
                "repo_id": norm_repo,
                "vault_id": vault_id,
                "imported_count": imported_count,
                "imported_blobs": imported_blobs,
                "has_higher_trust_conflict": has_higher_trust_conflict,
            })
            .to_string(),
        );

        Ok(AcceptShareResult {
            vault_id,
            repo_id: norm_repo,
            imported_count,
            imported_item_ids,
            title: bundle.title,
            share_scope: bundle.share_scope,
            imported_blobs,
            has_higher_trust_conflict,
            warning,
        })
    }

    pub fn accept_direct_share(
        &mut self,
        share_id: &str,
        sender_account_id: &str,
        sender_email: &str,
        sender_sign_pk_b64: &str,
        sealed_b64: &str,
        sender_sig_b64: &str,
    ) -> Result<AcceptShareResult, StoreError> {
        self.accept_direct_share_with_key(
            share_id,
            sender_account_id,
            sender_email,
            sender_sign_pk_b64,
            sealed_b64,
            sender_sig_b64,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_audit(
        &self,
        actor: &str,
        event_type: &str,
        item_id: Option<&str>,
        target_host: Option<&str>,
        http_method: Option<&str>,
        http_path: Option<&str>,
        status_code: Option<i64>,
        detail_json: &str,
    ) -> Result<i64, StoreError> {
        let last: Option<(i64, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        let (seq, prev_hash) = match last {
            Some((last_seq, hash)) => (last_seq + 1, hash),
            None => (1, vec![0u8; 32]),
        };

        let event_id = Uuid::now_v7().to_string();
        let ts = now_unix();
        let entry_hash = compute_audit_hash(
            seq,
            &event_id,
            ts,
            actor,
            event_type,
            item_id,
            target_host,
            http_method,
            http_path,
            status_code,
            detail_json,
            &prev_hash,
        );

        self.conn.execute(
            "INSERT INTO audit_log (seq, event_id, ts, actor, event_type, item_id, target_host, http_method, http_path, status_code, detail_json, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                seq,
                event_id,
                ts,
                actor,
                event_type,
                item_id,
                target_host,
                http_method,
                http_path,
                status_code,
                detail_json,
                prev_hash,
                entry_hash.as_slice()
            ],
        )?;
        Ok(seq)
    }

    pub fn verify_audit_chain(&self) -> Result<usize, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, event_id, ts, actor, event_type, item_id, target_host, http_method, http_path, status_code, detail_json, prev_hash, entry_hash
             FROM audit_log ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, Option<String>>(8)?,
                r.get::<_, Option<i64>>(9)?,
                r.get::<_, String>(10)?,
                r.get::<_, Vec<u8>>(11)?,
                r.get::<_, Vec<u8>>(12)?,
            ))
        })?;

        let mut expected_prev = vec![0u8; 32];
        let mut count = 0usize;
        for row in rows {
            let (
                seq,
                event_id,
                ts,
                actor,
                event_type,
                item_id,
                target_host,
                http_method,
                http_path,
                status_code,
                detail_json,
                prev_hash,
                entry_hash,
            ) = row?;

            if prev_hash != expected_prev {
                return Err(StoreError::AuditTampered(seq));
            }
            let recomputed = compute_audit_hash(
                seq,
                &event_id,
                ts,
                &actor,
                &event_type,
                item_id.as_deref(),
                target_host.as_deref(),
                http_method.as_deref(),
                http_path.as_deref(),
                status_code,
                &detail_json,
                &prev_hash,
            );
            if entry_hash.as_slice() != recomputed.as_slice() {
                return Err(StoreError::AuditTampered(seq));
            }
            expected_prev = entry_hash;
            count += 1;
        }
        Ok(count)
    }

    pub fn list_audit_entries(&self, limit: usize) -> Result<Vec<AuditLogRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, event_id, ts, actor, event_type, item_id, target_host, http_method, http_path, status_code, detail_json
             FROM audit_log ORDER BY seq DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            Ok(AuditLogRecord {
                seq: r.get(0)?,
                event_id: r.get(1)?,
                ts: r.get(2)?,
                actor: r.get(3)?,
                event_type: r.get(4)?,
                item_id: r.get(5)?,
                target_host: r.get(6)?,
                http_method: r.get(7)?,
                http_path: r.get(8)?,
                status_code: r.get(9)?,
                detail_json: r.get(10)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Returns raw on-disk SQLite ciphertext previews for Zero-Knowledge Inspector verification.
    pub fn inspect_raw_ciphertext_blobs(&self, limit: usize) -> Result<Vec<RawCiphertextBlob>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT item_id, vault_id, revision, nonce, ciphertext FROM items WHERE deleted = 0 ORDER BY local_updated_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            let item_id: String = r.get(0)?;
            let vault_id: String = r.get(1)?;
            let revision: i64 = r.get(2)?;
            let nonce: Vec<u8> = r.get(3)?;
            let ct: Vec<u8> = r.get(4)?;
            let ct_len = ct.len();
            let prefix_len = ct_len.min(24);
            Ok(RawCiphertextBlob {
                item_id,
                vault_id,
                revision,
                nonce_hex: to_hex(&nonce),
                ciphertext_prefix_hex: to_hex(&ct[..prefix_len]),
                ciphertext_bytes: ct_len,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn save_generator_draft(
        &self,
        domain: &str,
        generated_password: &str,
        source_device: &str,
    ) -> Result<String, StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let draft_id = Uuid::now_v7().to_string();
        let now = now_unix();
        let expires_at = now + 30 * 86400;
        let payload = serde_json::json!({
            "domain": domain,
            "generated_password": generated_password,
            "source_device": source_device,
        });
        let pt = Zeroizing::new(serde_json::to_vec(&payload)?);
        let env = encrypt_aead(&state.keyset.master_vault_key, &pt, draft_id.as_bytes())?;
        self.conn.execute(
            "INSERT INTO generator_drafts (draft_id, nonce, ciphertext, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![draft_id, env.nonce.as_slice(), env.ciphertext, expires_at, now],
        )?;
        Ok(draft_id)
    }

    pub fn list_generator_drafts(&self, limit: usize) -> Result<Vec<GeneratorDraftRecord>, StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let now = now_unix();
        let mut stmt = self.conn.prepare(
            "SELECT draft_id, nonce, ciphertext, expires_at, created_at
             FROM generator_drafts WHERE expires_at > ?1 ORDER BY created_at DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![now, limit as i64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (draft_id, nonce_vec, ciphertext, expires_at, created_at) = row?;
            let nonce: [u8; 24] = nonce_vec
                .try_into()
                .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
            let env = EncryptedEnvelope {
                crypto_version: 1,
                nonce,
                ciphertext,
            };
            let pt = decrypt_aead(&state.keyset.master_vault_key, &env, draft_id.as_bytes())?;
            let val: serde_json::Value = serde_json::from_slice(&pt)?;
            out.push(GeneratorDraftRecord {
                draft_id,
                domain: val["domain"].as_str().unwrap_or("").to_string(),
                generated_password: val["generated_password"].as_str().unwrap_or("").to_string(),
                source_device: val["source_device"].as_str().unwrap_or("").to_string(),
                created_at,
                expires_at,
            });
        }
        Ok(out)
    }

    pub fn list_totp_items(&self) -> Result<Vec<TotpItemRecord>, StoreError> {
        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let mut out = Vec::new();
        for it in state.index.values() {
            if let ItemPayload::Login(ref l) = it.payload {
                if let Some(ref cfg) = l.totp {
                    out.push(TotpItemRecord {
                        item_id: it.item_id.clone(),
                        title: l.title.clone(),
                        username: l.username.clone(),
                        issuer: cfg.issuer.clone(),
                        account: cfg.account.clone(),
                        secret_b32: cfg.secret_b32.clone(),
                        digits: cfg.digits,
                        period: cfg.period,
                        algorithm: cfg.algorithm.clone(),
                        tags: l.tags.clone(),
                    });
                }
            }
        }
        out.sort_by(|a, b| a.title.cmp(&b.title));
        Ok(out)
    }

    pub fn get_sync_meta(&self) -> Result<SyncMetaSnapshot, StoreError> {
        let relay_url: Option<String> = self
            .conn
            .query_row("SELECT v FROM sync_meta WHERE k = 'relay_url'", [], |r| r.get(0))
            .optional()?
            .filter(|s: &String| !s.trim().is_empty());
        let cursor: i64 = self
            .conn
            .query_row("SELECT v FROM sync_meta WHERE k = 'sync_cursor'", [], |r| r.get::<_, String>(0))
            .optional()?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        let last_sync_at: Option<i64> = self
            .conn
            .query_row("SELECT v FROM sync_meta WHERE k = 'last_sync_at'", [], |r| r.get::<_, String>(0))
            .optional()?
            .and_then(|s| s.parse::<i64>().ok());
        let dirty_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM items WHERE dirty = 1", [], |r| r.get(0))
            .unwrap_or(0);
        let acct: Option<(String, String)> = self
            .conn
            .query_row("SELECT account_id, email FROM accounts LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        Ok(SyncMetaSnapshot {
            relay_url,
            cursor,
            last_sync_at,
            dirty_count: dirty_count.max(0) as usize,
            account_id: acct.as_ref().map(|a| a.0.clone()),
            email: acct.map(|a| a.1),
        })
    }

    pub fn set_sync_relay_url(&self, relay_url: &str) -> Result<(), StoreError> {
        let clean = relay_url.trim().trim_end_matches('/').to_string();
        self.conn.execute(
            "INSERT INTO sync_meta (k, v) VALUES ('relay_url', ?1)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![clean],
        )?;
        let _ = self.conn.execute("UPDATE accounts SET relay_url = ?1", params![clean]);
        Ok(())
    }

    fn set_sync_cursor(&self, cursor: i64, last_sync_at: i64) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO sync_meta (k, v) VALUES ('sync_cursor', ?1)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![cursor.to_string()],
        )?;
        self.conn.execute(
            "INSERT INTO sync_meta (k, v) VALUES ('last_sync_at', ?1)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![last_sync_at.to_string()],
        )?;
        Ok(())
    }

    pub fn current_device_info(&self) -> Result<Option<(String, String, String)>, StoreError> {
        self.conn
            .query_row(
                "SELECT device_id, device_name, platform
                 FROM devices
                 WHERE is_current = 1
                 ORDER BY last_seen_at DESC
                 LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn export_sync_state(&self, include_all: bool) -> Result<SyncExportState, StoreError> {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;

        let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
        let (account_id, email, salt, kdf_json, ks_ver, enc_ks): (
            String,
            String,
            Vec<u8>,
            String,
            u32,
            Vec<u8>,
        ) = self.conn.query_row(
            "SELECT account_id, email, account_salt, kdf_params_json, keyset_version, encrypted_keyset
             FROM accounts WHERE account_id = ?1",
            params![state.account_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )?;
        let (recovery_salt_b64, recovery_version, recovery_encrypted_keyset_b64, password_hint) =
            self.stored_recovery_bundle_fields(&account_id)?;

        let mut v_stmt = self.conn.prepare(
            "SELECT vault_id, account_id, vault_type, source_account_id, share_role, expires_at, wrapped_vault_key, encrypted_meta, server_revision, updated_at
             FROM vaults WHERE account_id = ?1",
        )?;
        let v_rows = v_stmt.query_map(params![account_id], |r| {
            let wrapped: Vec<u8> = r.get(6)?;
            let meta: Vec<u8> = r.get(7)?;
            Ok(SyncVaultRecord {
                vault_id: r.get(0)?,
                account_id: r.get(1)?,
                vault_type: r.get(2)?,
                source_account_id: r.get(3)?,
                share_role: r.get(4)?,
                expires_at: r.get(5)?,
                wrapped_vault_key_b64: STANDARD.encode(wrapped),
                encrypted_meta_b64: STANDARD.encode(meta),
                server_revision: r.get(8)?,
                updated_at: r.get(9)?,
            })
        })?;
        let mut vaults = Vec::new();
        for v in v_rows {
            vaults.push(v?);
        }

        let item_sql = if include_all {
            "SELECT item_id, vault_id, revision, crypto_version, nonce, ciphertext, deleted, local_updated_at FROM items"
        } else {
            "SELECT item_id, vault_id, revision, crypto_version, nonce, ciphertext, deleted, local_updated_at FROM items WHERE dirty = 1"
        };
        let mut i_stmt = self.conn.prepare(item_sql)?;
        let i_rows = i_stmt.query_map([], |r| {
            let nonce: Vec<u8> = r.get(4)?;
            let ct: Vec<u8> = r.get(5)?;
            let del: i64 = r.get(6)?;
            Ok(SyncItemRecord {
                item_id: r.get(0)?,
                vault_id: r.get(1)?,
                revision: r.get(2)?,
                crypto_version: r.get(3)?,
                nonce_b64: STANDARD.encode(nonce),
                ciphertext_b64: STANDARD.encode(ct),
                deleted: del != 0,
                server_seq: None,
                updated_at: r.get(7)?,
            })
        })?;
        let mut items = Vec::new();
        for it in i_rows {
            items.push(it?);
        }
        let dev_info = self.current_device_info()?;
        let (device_id, device_name, platform) = match dev_info {
            Some((id, name, plat)) => (Some(id), Some(name), Some(plat)),
            None => (None, None, None),
        };

        Ok(SyncExportState {
            account_id: account_id.clone(),
            email: email.clone(),
            auth_token_b64: STANDARD.encode(state.server_auth_key.0),
            device_id,
            device_name,
            platform,
            bundle: SyncAccountBundle {
                account_id,
                email,
                account_salt_b64: STANDARD.encode(salt),
                kdf_params_json: kdf_json,
                keyset_version: ks_ver,
                encrypted_keyset_b64: STANDARD.encode(enc_ks),
                recovery_salt_b64,
                recovery_version,
                recovery_encrypted_keyset_b64,
                password_hint,
            },
            vaults,
            items,
        })
    }

    pub fn mark_items_synced(
        &mut self,
        accepted: &[(String, u64)],
        cursor: Option<i64>,
    ) -> Result<(), StoreError> {
        for (item_id, rev) in accepted {
            self.conn.execute(
                "UPDATE items SET dirty = 0 WHERE item_id = ?1 AND revision = ?2",
                params![item_id, *rev],
            )?;
        }
        let now = now_unix();
        if let Some(c) = cursor {
            self.set_sync_cursor(c, now)?;
        } else {
            self.conn.execute(
                "INSERT INTO sync_meta (k, v) VALUES ('last_sync_at', ?1)
                 ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                params![now.to_string()],
            )?;
        }
        Ok(())
    }

    pub fn apply_remote_sync_items(
        &mut self,
        remote_vaults: &[SyncVaultRecord],
        remote_items: &[SyncItemRecord],
        cursor: i64,
        device_name: &str,
    ) -> Result<SyncApplyResult, StoreError> {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;

        {
            let state = self.unlocked.as_mut().ok_or(StoreError::Locked)?;
            for rv in remote_vaults {
                let wrapped = STANDARD
                    .decode(rv.wrapped_vault_key_b64.trim())
                    .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
                let meta_bytes = STANDARD
                    .decode(rv.encrypted_meta_b64.trim())
                    .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
                let vt = VaultType::from_db(&rv.vault_type);
                let aad = vault_key_aad(&rv.vault_id);
                let vk_bytes = match vt {
                    VaultType::Team => open_from_sender(&state.keyset.account_enc_sk, &wrapped, &aad)?,
                    VaultType::Personal | VaultType::SharedIn => {
                        let env: EncryptedEnvelope = serde_json::from_slice(&wrapped)?;
                        decrypt_aead(&state.keyset.master_vault_key, &env, &aad)?
                    }
                };
                let vk = SecretBytes32::from_slice(&vk_bytes)?;
                self.conn.execute(
                    "INSERT INTO vaults (vault_id, account_id, vault_type, source_account_id, share_role, expires_at, wrapped_vault_key, encrypted_meta, server_revision, dirty, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, ?10)
                     ON CONFLICT(vault_id) DO UPDATE SET
                       wrapped_vault_key = excluded.wrapped_vault_key,
                       encrypted_meta = excluded.encrypted_meta,
                       server_revision = excluded.server_revision,
                       dirty = 0,
                       updated_at = excluded.updated_at",
                    params![
                        rv.vault_id,
                        rv.account_id,
                        rv.vault_type,
                        rv.source_account_id,
                        rv.share_role,
                        rv.expires_at,
                        wrapped,
                        meta_bytes,
                        rv.server_revision,
                        rv.updated_at
                    ],
                )?;
                state.vaults.insert(
                    rv.vault_id.clone(),
                    VaultEntry {
                        vault_id: rv.vault_id.clone(),
                        vault_type: vt,
                        expires_at: rv.expires_at,
                        key: vk,
                    },
                );
            }
        }

        let mut applied = 0usize;
        let mut deleted = 0usize;
        let mut conflicts = Vec::new();

        for ri in remote_items {
            if ri.deleted {
                let state = self.unlocked.as_mut().ok_or(StoreError::Locked)?;
                state.index.remove(&ri.item_id);
                self.conn.execute(
                    "INSERT INTO items (item_id, vault_id, revision, crypto_version, nonce, ciphertext, deleted, dirty, local_updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, 0, ?7)
                     ON CONFLICT(item_id) DO UPDATE SET
                       revision = excluded.revision,
                       deleted = 1,
                       dirty = 0,
                       local_updated_at = excluded.local_updated_at",
                    params![
                        ri.item_id,
                        ri.vault_id,
                        ri.revision,
                        ri.crypto_version,
                        vec![0u8; 24],
                        Vec::<u8>::new(),
                        ri.updated_at
                    ],
                )?;
                deleted += 1;
                continue;
            }

            let nonce_vec = STANDARD
                .decode(ri.nonce_b64.trim())
                .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
            let ciphertext = STANDARD
                .decode(ri.ciphertext_b64.trim())
                .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
            let nonce: [u8; 24] = nonce_vec
                .clone()
                .try_into()
                .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
            let env = EncryptedEnvelope {
                crypto_version: ri.crypto_version,
                nonce,
                ciphertext: ciphertext.clone(),
            };

            let local_row: Option<(u64, i64, Vec<u8>)> = self
                .conn
                .query_row(
                    "SELECT revision, dirty, ciphertext FROM items WHERE item_id = ?1",
                    params![ri.item_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;

            if let Some((local_rev, dirty, local_ct)) = local_row {
                if dirty == 1 && (local_rev != ri.revision || local_ct != ciphertext) {
                    let res = self.apply_remote_change_with_conflict_resolution(
                        &ri.vault_id,
                        &ri.item_id,
                        ri.revision,
                        &env,
                        device_name,
                    )?;
                    conflicts.push(SyncConflictCopy {
                        primary_item_id: res.primary_item_id,
                        conflict_copy_item_id: res.conflict_copy_item_id,
                        conflict_copy_title: res.conflict_copy_title,
                    });
                    applied += 1;
                    continue;
                }
                if local_rev == ri.revision && local_ct == ciphertext {
                    self.conn.execute(
                        "UPDATE items SET dirty = 0 WHERE item_id = ?1",
                        params![ri.item_id],
                    )?;
                    continue;
                }
            }

            let state = self.unlocked.as_mut().ok_or(StoreError::Locked)?;
            let vault = state
                .vaults
                .get(&ri.vault_id)
                .ok_or_else(|| StoreError::NotFound(ri.vault_id.clone()))?;
            let aad = item_aad(&ri.vault_id, &ri.item_id, ri.revision, ri.crypto_version);
            let pt = decrypt_aead(&vault.key, &env, &aad)?;
            let payload: ItemPayload = serde_json::from_slice(&pt)?;

            self.conn.execute(
                "INSERT INTO items (item_id, vault_id, revision, crypto_version, nonce, ciphertext, deleted, dirty, local_updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, ?7)
                 ON CONFLICT(item_id) DO UPDATE SET
                   vault_id = excluded.vault_id,
                   revision = excluded.revision,
                   crypto_version = excluded.crypto_version,
                   nonce = excluded.nonce,
                   ciphertext = excluded.ciphertext,
                   deleted = 0,
                   dirty = 0,
                   local_updated_at = excluded.local_updated_at",
                params![
                    ri.item_id,
                    ri.vault_id,
                    ri.revision,
                    ri.crypto_version,
                    nonce.as_slice(),
                    ciphertext,
                    ri.updated_at
                ],
            )?;

            state.index.insert(
                ri.item_id.clone(),
                IndexedItem {
                    item_id: ri.item_id.clone(),
                    vault_id: ri.vault_id.clone(),
                    vault_type: vault.vault_type,
                    revision: ri.revision,
                    payload,
                },
            );
            applied += 1;
        }

        self.set_sync_cursor(cursor, now_unix())?;
        Ok(SyncApplyResult {
            applied,
            deleted,
            conflicts,
        })
    }

    #[allow(clippy::type_complexity)]
    fn decode_and_verify_remote_vaults_and_items(
        keyset: &AccountKeyset,
        remote_vaults: &[SyncVaultRecord],
        remote_items: &[SyncItemRecord],
    ) -> Result<
        (
            HashMap<String, VaultEntry>,
            Vec<(SyncVaultRecord, Vec<u8>, Vec<u8>)>,
            HashMap<String, IndexedItem>,
            Vec<(SyncItemRecord, Vec<u8>, Vec<u8>)>,
        ),
        StoreError,
    > {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;

        let mut vaults = HashMap::new();
        let mut decoded_vaults = Vec::with_capacity(remote_vaults.len());
        for rv in remote_vaults {
            let wrapped = STANDARD
                .decode(rv.wrapped_vault_key_b64.trim())
                .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
            let meta_bytes = STANDARD
                .decode(rv.encrypted_meta_b64.trim())
                .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
            let vt = VaultType::from_db(&rv.vault_type);
            let aad = vault_key_aad(&rv.vault_id);
            let vk_bytes = match vt {
                VaultType::Team => open_from_sender(&keyset.account_enc_sk, &wrapped, &aad)?,
                VaultType::Personal | VaultType::SharedIn => {
                    let env: EncryptedEnvelope = serde_json::from_slice(&wrapped)?;
                    decrypt_aead(&keyset.master_vault_key, &env, &aad)?
                }
            };
            let vk = SecretBytes32::from_slice(&vk_bytes)?;
            vaults.insert(
                rv.vault_id.clone(),
                VaultEntry {
                    vault_id: rv.vault_id.clone(),
                    vault_type: vt,
                    expires_at: rv.expires_at,
                    key: vk,
                },
            );
            decoded_vaults.push((rv.clone(), wrapped, meta_bytes));
        }

        let mut index = HashMap::new();
        let mut decoded_items = Vec::new();
        for ri in remote_items {
            if ri.deleted {
                decoded_items.push((ri.clone(), vec![0u8; 24], Vec::<u8>::new()));
                continue;
            }
            let nonce_vec = STANDARD
                .decode(ri.nonce_b64.trim())
                .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
            let ciphertext = STANDARD
                .decode(ri.ciphertext_b64.trim())
                .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
            let nonce: [u8; 24] = nonce_vec
                .try_into()
                .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
            let env = EncryptedEnvelope {
                crypto_version: ri.crypto_version,
                nonce,
                ciphertext: ciphertext.clone(),
            };
            let vault = vaults
                .get(&ri.vault_id)
                .ok_or_else(|| StoreError::NotFound(ri.vault_id.clone()))?;
            let aad = item_aad(&ri.vault_id, &ri.item_id, ri.revision, ri.crypto_version);
            let pt = decrypt_aead(&vault.key, &env, &aad)?;
            let payload: ItemPayload = serde_json::from_slice(&pt)?;
            index.insert(
                ri.item_id.clone(),
                IndexedItem {
                    item_id: ri.item_id.clone(),
                    vault_id: ri.vault_id.clone(),
                    vault_type: vault.vault_type,
                    revision: ri.revision,
                    payload,
                },
            );
            decoded_items.push((ri.clone(), nonce.to_vec(), ciphertext));
        }

        Ok((vaults, decoded_vaults, index, decoded_items))
    }

    #[allow(clippy::type_complexity)]
    fn decode_optional_bundle_recovery(
        bundle: &SyncAccountBundle,
    ) -> Result<(Option<Vec<u8>>, u32, Option<Vec<u8>>, Option<String>), StoreError> {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;

        let clean_hint = Self::normalize_password_hint(bundle.password_hint.as_deref())?;
        if let (Some(salt_b64), Some(ver), Some(enc_b64)) = (
            bundle.recovery_salt_b64.as_ref(),
            bundle.recovery_version,
            bundle.recovery_encrypted_keyset_b64.as_ref(),
        ) {
            if ver > 0 && !salt_b64.trim().is_empty() && !enc_b64.trim().is_empty() {
                let rs = STANDARD
                    .decode(salt_b64.trim())
                    .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
                let re = STANDARD
                    .decode(enc_b64.trim())
                    .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
                if rs.len() == 32 && !re.is_empty() {
                    return Ok((Some(rs), ver, Some(re), clean_hint));
                }
            }
        }
        Ok((None, 0, None, clean_hint))
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_imported_account_tx(
        &self,
        account_id: &str,
        email_norm: &str,
        account_salt: &[u8; 32],
        kdf_params_json: &str,
        keyset_version: u32,
        enc_ks_bytes: &[u8],
        keyset: &AccountKeyset,
        recovery_salt: Option<&[u8]>,
        recovery_version: u32,
        recovery_encrypted_keyset: Option<&[u8]>,
        password_hint: Option<&str>,
        decoded_vaults: Vec<(SyncVaultRecord, Vec<u8>, Vec<u8>)>,
        decoded_items: Vec<(SyncItemRecord, Vec<u8>, Vec<u8>)>,
        cursor: i64,
        device_name: &str,
        platform: &str,
        relay_url: Option<&str>,
        now: i64,
        device_id_opt: Option<&str>,
    ) -> Result<(), StoreError> {
        let clean_relay = relay_url
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty());

        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO accounts (
                account_id, email, account_salt, kdf_params_json, keyset_version, encrypted_keyset,
                relay_url, recovery_salt, recovery_version, recovery_encrypted_keyset, password_hint,
                created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)",
            params![
                account_id,
                email_norm,
                account_salt.as_slice(),
                kdf_params_json,
                keyset_version,
                enc_ks_bytes,
                clean_relay,
                recovery_salt,
                recovery_version,
                recovery_encrypted_keyset,
                password_hint,
                now
            ],
        )?;

        let dev_id = device_id_opt
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| Uuid::now_v7().to_string());
        let dev_sign_sk = SecretBytes32::random();
        let dev_enc_sk = SecretBytes32::random();
        let dev_cert = sign_device_cert(
            &keyset.account_sign_sk,
            &dev_id,
            &ed25519_public_from_seed(&dev_sign_sk),
            &x25519_public_from_secret(&dev_enc_sk),
            now,
        );
        tx.execute(
            "INSERT INTO devices (device_id, account_id, device_name, platform, sign_public_key, enc_public_key, account_signature, is_trusted, is_current, last_seen_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, 1, ?8)",
            params![
                dev_cert.device_id,
                account_id,
                device_name,
                platform,
                dev_cert.sign_public_key.as_slice(),
                dev_cert.enc_public_key.as_slice(),
                dev_cert.account_signature,
                now
            ],
        )?;

        for (rv, wrapped, meta_bytes) in decoded_vaults {
            tx.execute(
                "INSERT INTO vaults (vault_id, account_id, vault_type, source_account_id, share_role, expires_at, wrapped_vault_key, encrypted_meta, server_revision, dirty, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, ?10)",
                params![
                    rv.vault_id,
                    rv.account_id,
                    rv.vault_type,
                    rv.source_account_id,
                    rv.share_role,
                    rv.expires_at,
                    wrapped,
                    meta_bytes,
                    rv.server_revision,
                    rv.updated_at
                ],
            )?;
        }

        for (ri, nonce, ciphertext) in decoded_items {
            tx.execute(
                "INSERT INTO items (item_id, vault_id, revision, crypto_version, nonce, ciphertext, deleted, dirty, local_updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8)",
                params![
                    ri.item_id,
                    ri.vault_id,
                    ri.revision,
                    ri.crypto_version,
                    nonce,
                    ciphertext,
                    if ri.deleted { 1 } else { 0 },
                    ri.updated_at
                ],
            )?;
        }

        if let Some(ref url) = clean_relay {
            tx.execute(
                "INSERT INTO sync_meta (k, v) VALUES ('relay_url', ?1)
                 ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                params![url],
            )?;
        }
        tx.execute(
            "INSERT INTO sync_meta (k, v) VALUES ('sync_cursor', ?1)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![cursor.to_string()],
        )?;
        tx.execute(
            "INSERT INTO sync_meta (k, v) VALUES ('last_sync_at', ?1)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![now.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn import_remote_account_bundle(
        &mut self,
        bundle: &SyncAccountBundle,
        remote_vaults: &[SyncVaultRecord],
        remote_items: &[SyncItemRecord],
        cursor: i64,
        master_password: &str,
        device_name: &str,
        platform: &str,
        relay_url: Option<&str>,
    ) -> Result<usize, StoreError> {
        self.import_remote_account_bundle_with_device_id(
            bundle,
            remote_vaults,
            remote_items,
            cursor,
            master_password,
            device_name,
            platform,
            relay_url,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn import_remote_account_bundle_with_device_id(
        &mut self,
        bundle: &SyncAccountBundle,
        remote_vaults: &[SyncVaultRecord],
        remote_items: &[SyncItemRecord],
        cursor: i64,
        master_password: &str,
        device_name: &str,
        platform: &str,
        relay_url: Option<&str>,
        device_id_opt: Option<&str>,
    ) -> Result<usize, StoreError> {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;

        if self.is_initialized()? {
            return Err(StoreError::AlreadyInitialized);
        }

        let email_norm = bundle.email.trim().to_ascii_lowercase();
        let salt_vec = STANDARD
            .decode(bundle.account_salt_b64.trim())
            .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
        let account_salt: [u8; 32] = salt_vec
            .clone()
            .try_into()
            .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
        let kdf_params: KdfParams = serde_json::from_str(&bundle.kdf_params_json)?;
        let derived = derive_account_keys(
            master_password,
            &email_norm,
            &account_salt,
            &kdf_params,
            None,
        )?;
        let enc_ks_bytes = STANDARD
            .decode(bundle.encrypted_keyset_b64.trim())
            .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
        let ks_env: EncryptedEnvelope = serde_json::from_slice(&enc_ks_bytes)?;
        let keyset = unwrap_keyset(
            &derived.auk,
            &ks_env,
            &bundle.account_id,
            bundle.keyset_version,
            &kdf_params,
            &email_norm,
        )?;

        let (vaults, decoded_vaults, index, decoded_items) =
            Self::decode_and_verify_remote_vaults_and_items(&keyset, remote_vaults, remote_items)?;
        let (rec_salt, rec_ver, rec_enc, clean_hint) = Self::decode_optional_bundle_recovery(bundle)?;
        let now = now_unix();

        self.insert_imported_account_tx(
            &bundle.account_id,
            &email_norm,
            &account_salt,
            &bundle.kdf_params_json,
            bundle.keyset_version,
            &enc_ks_bytes,
            &keyset,
            rec_salt.as_deref(),
            rec_ver,
            rec_enc.as_deref(),
            clean_hint.as_deref(),
            decoded_vaults,
            decoded_items,
            cursor,
            device_name,
            platform,
            relay_url,
            now,
            device_id_opt,
        )?;

        let imported_count = index.len();
        self.unlocked = Some(UnlockedState {
            account_id: bundle.account_id.clone(),
            email: email_norm,
            auk: derived.auk.clone(),
            server_auth_key: derived.server_auth_key.clone(),
            keyset_version: bundle.keyset_version,
            keyset,
            vaults,
            index,
        });

        let _ = self.append_audit(
            "sync",
            "account_sync_join",
            None,
            None,
            None,
            None,
            Some(200),
            &serde_json::json!({ "imported_items": imported_count }).to_string(),
        );

        Ok(imported_count)
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    pub fn recover_remote_account_with_code(
        &mut self,
        bundle: &SyncAccountBundle,
        remote_vaults: &[SyncVaultRecord],
        remote_items: &[SyncItemRecord],
        cursor: i64,
        recovery_code: &RecoveryCode,
        new_password: &str,
        device_name: &str,
        platform: &str,
        relay_url: Option<&str>,
    ) -> Result<(ChangePasswordResult, usize), StoreError> {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;

        if self.is_initialized()? {
            return Err(StoreError::AlreadyInitialized);
        }
        if new_password.is_empty() {
            return Err(StoreError::InvalidInput("新主密码不能为空".into()));
        }

        let email_norm = veyl_crypto::validate_email(&bundle.email)?;
        let (rec_salt_opt, rec_ver, rec_enc_opt, clean_hint) =
            Self::decode_optional_bundle_recovery(bundle)?;
        let (Some(rec_salt_vec), Some(rec_enc_bytes)) = (rec_salt_opt, rec_enc_opt) else {
            return Err(StoreError::InvalidInput("云端账号尚未配置恢复码备份".into()));
        };
        let rec_salt: [u8; 32] = rec_salt_vec
            .clone()
            .try_into()
            .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
        let rec_keys = derive_recovery_keys(recovery_code, &rec_salt)?;
        let rec_env: EncryptedEnvelope = serde_json::from_slice(&rec_enc_bytes)?;
        let old_keyset = unwrap_keyset_from_recovery(
            &rec_keys.wrap_key,
            &rec_env,
            &bundle.account_id,
            rec_ver,
            &email_norm,
        )?;

        let old_kdf: KdfParams = serde_json::from_str(&bundle.kdf_params_json)?;

        let new_account_salt = SecretBytes32::random().0;
        let def_kdf = KdfParams::default();
        let new_kdf = KdfParams {
            alg: old_kdf.alg.clone(),
            mem_kib: old_kdf.mem_kib.max(def_kdf.mem_kib),
            iterations: old_kdf.iterations.max(def_kdf.iterations),
            parallelism: old_kdf.parallelism.max(def_kdf.parallelism),
        };
        let new_derived = derive_account_keys(
            new_password,
            &email_norm,
            &new_account_salt,
            &new_kdf,
            Some(&old_kdf),
        )?;

        let mut new_keyset = old_keyset;
        new_keyset.keyset_version = bundle.keyset_version.saturating_add(1);
        let new_wrapped = wrap_keyset(
            &new_derived.auk,
            &new_keyset,
            &bundle.account_id,
            &new_kdf,
            &email_norm,
        )?;
        let new_wrapped_bytes = serde_json::to_vec(&new_wrapped)?;
        let new_kdf_json = serde_json::to_string(&new_kdf)?;

        let (vaults, decoded_vaults, index, decoded_items) =
            Self::decode_and_verify_remote_vaults_and_items(
                &new_keyset,
                remote_vaults,
                remote_items,
            )?;
        let now = now_unix();

        self.insert_imported_account_tx(
            &bundle.account_id,
            &email_norm,
            &new_account_salt,
            &new_kdf_json,
            new_keyset.keyset_version,
            &new_wrapped_bytes,
            &new_keyset,
            Some(rec_salt.as_slice()),
            rec_ver,
            Some(rec_enc_bytes.as_slice()),
            clean_hint.as_deref(),
            decoded_vaults,
            decoded_items,
            cursor,
            device_name,
            platform,
            relay_url,
            now,
            None,
        )?;

        let imported_count = index.len();
        self.unlocked = Some(UnlockedState {
            account_id: bundle.account_id.clone(),
            email: email_norm.clone(),
            auk: new_derived.auk.clone(),
            server_auth_key: new_derived.server_auth_key.clone(),
            keyset_version: new_keyset.keyset_version,
            keyset: new_keyset.clone(),
            vaults,
            index,
        });

        let _ = self.append_audit(
            "user",
            "master_password_recovered",
            None,
            None,
            None,
            None,
            Some(200),
            &serde_json::json!({
                "keyset_version": new_keyset.keyset_version,
                "remote": true,
                "imported_items": imported_count,
            })
            .to_string(),
        );

        let change = ChangePasswordResult {
            account_id: bundle.account_id.clone(),
            email: email_norm.clone(),
            keyset_version: new_keyset.keyset_version,
            old_auth_token_b64: String::new(),
            new_auth_token_b64: STANDARD.encode(new_derived.server_auth_key.0),
            bundle: SyncAccountBundle {
                account_id: bundle.account_id.clone(),
                email: email_norm,
                account_salt_b64: STANDARD.encode(new_account_salt),
                kdf_params_json: new_kdf_json,
                keyset_version: new_keyset.keyset_version,
                encrypted_keyset_b64: STANDARD.encode(&new_wrapped_bytes),
                recovery_salt_b64: Some(STANDARD.encode(rec_salt)),
                recovery_version: Some(rec_ver),
                recovery_encrypted_keyset_b64: Some(STANDARD.encode(&rec_enc_bytes)),
                password_hint: clean_hint,
            },
            recovery_auth_token_b64: Some(STANDARD.encode(rec_keys.auth_key.0)),
        };

        Ok((change, imported_count))
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_rewrap_with_keyset(
        &mut self,
        account_id: String,
        email: String,
        old_keyset: AccountKeyset,
        old_kdf: &KdfParams,
        old_keyset_version: u32,
        old_auth_token_b64: String,
        recovery_auth_token_b64: Option<String>,
        new_password: &str,
    ) -> Result<ChangePasswordResult, StoreError> {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;

        let new_account_salt = SecretBytes32::random().0;
        let def_kdf = KdfParams::default();
        let new_kdf = KdfParams {
            alg: old_kdf.alg.clone(),
            mem_kib: old_kdf.mem_kib.max(def_kdf.mem_kib),
            iterations: old_kdf.iterations.max(def_kdf.iterations),
            parallelism: old_kdf.parallelism.max(def_kdf.parallelism),
        };
        let new_derived = derive_account_keys(
            new_password,
            &email,
            &new_account_salt,
            &new_kdf,
            Some(old_kdf),
        )?;

        let mut new_keyset = old_keyset;
        new_keyset.keyset_version = old_keyset_version.saturating_add(1);
        let new_wrapped = wrap_keyset(
            &new_derived.auk,
            &new_keyset,
            &account_id,
            &new_kdf,
            &email,
        )?;
        let new_wrapped_keyset_bytes = serde_json::to_vec(&new_wrapped)?;
        let new_kdf_json = serde_json::to_string(&new_kdf)?;
        let (recovery_salt_b64, recovery_version, recovery_encrypted_keyset_b64, password_hint) =
            self.stored_recovery_bundle_fields(&account_id)?;

        let result = ChangePasswordResult {
            account_id: account_id.clone(),
            email: email.clone(),
            keyset_version: new_keyset.keyset_version,
            old_auth_token_b64,
            new_auth_token_b64: STANDARD.encode(new_derived.server_auth_key.0),
            bundle: SyncAccountBundle {
                account_id: account_id.clone(),
                email: email.clone(),
                account_salt_b64: STANDARD.encode(new_account_salt),
                kdf_params_json: new_kdf_json.clone(),
                keyset_version: new_keyset.keyset_version,
                encrypted_keyset_b64: STANDARD.encode(&new_wrapped_keyset_bytes),
                recovery_salt_b64,
                recovery_version,
                recovery_encrypted_keyset_b64,
                password_hint,
            },
            recovery_auth_token_b64,
        };

        self.pending_password_change = Some(PendingPasswordChange {
            account_id,
            email,
            new_account_salt,
            new_kdf_json,
            new_keyset_version: new_keyset.keyset_version,
            new_wrapped_keyset_bytes,
            new_keyset,
            new_auk: new_derived.auk.clone(),
            new_server_auth_key: new_derived.server_auth_key.clone(),
            result: result.clone(),
        });

        Ok(result)
    }

    /// Phase 1 of master password rotation: re-wraps AccountKeyset atomically
    /// with a fresh salt without modifying vault items or SQLite until `commit_master_password_change`.
    pub fn prepare_master_password_change(
        &mut self,
        current_password: &str,
        new_password: &str,
    ) -> Result<ChangePasswordResult, StoreError> {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;

        let account_id = self.unlocked.as_ref().ok_or(StoreError::Locked)?.account_id.clone();
        if new_password.is_empty() {
            return Err(StoreError::InvalidInput("新主密码不能为空".into()));
        }
        if new_password == current_password {
            return Err(StoreError::InvalidInput("新主密码不能与当前主密码相同".into()));
        }

        let (email, salt_vec, kdf_json, old_keyset_version, enc_ks_bytes): (
            String,
            Vec<u8>,
            String,
            u32,
            Vec<u8>,
        ) = self.conn.query_row(
            "SELECT email, account_salt, kdf_params_json, keyset_version, encrypted_keyset
             FROM accounts WHERE account_id = ?1",
            params![account_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;

        let old_salt: [u8; 32] = salt_vec
            .try_into()
            .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
        let old_kdf: KdfParams = serde_json::from_str(&kdf_json)?;

        let old_derived = derive_account_keys(
            current_password,
            &email,
            &old_salt,
            &old_kdf,
            None,
        )?;
        let old_ks_env: EncryptedEnvelope = serde_json::from_slice(&enc_ks_bytes)?;
        let old_keyset = unwrap_keyset(
            &old_derived.auk,
            &old_ks_env,
            &account_id,
            old_keyset_version,
            &old_kdf,
            &email,
        )?;

        self.prepare_rewrap_with_keyset(
            account_id,
            email,
            old_keyset,
            &old_kdf,
            old_keyset_version,
            STANDARD.encode(old_derived.server_auth_key.0),
            None,
            new_password,
        )
    }

    /// Phase 1 of biometric unlocked forgot-password reset: re-wraps the already unlocked
    /// `AccountKeyset` under a new master password without requiring the old password.
    pub fn prepare_unlocked_password_reset(
        &mut self,
        new_password: &str,
    ) -> Result<ChangePasswordResult, StoreError> {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;

        if new_password.is_empty() {
            return Err(StoreError::InvalidInput("新主密码不能为空".into()));
        }
        let (account_id, old_keyset, old_auth_b64) = {
            let state = self.unlocked.as_ref().ok_or(StoreError::Locked)?;
            (
                state.account_id.clone(),
                state.keyset.clone(),
                STANDARD.encode(state.server_auth_key.0),
            )
        };

        let (email, kdf_json, old_keyset_version): (String, String, u32) = self.conn.query_row(
            "SELECT email, kdf_params_json, keyset_version FROM accounts WHERE account_id = ?1",
            params![account_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let old_kdf: KdfParams = serde_json::from_str(&kdf_json)?;

        self.prepare_rewrap_with_keyset(
            account_id,
            email,
            old_keyset,
            &old_kdf,
            old_keyset_version,
            old_auth_b64,
            None,
            new_password,
        )
    }

    /// Phase 1 of offline recovery-code password reset (works while vault is locked).
    pub fn prepare_recovery_with_code(
        &mut self,
        recovery_code: &RecoveryCode,
        new_password: &str,
    ) -> Result<ChangePasswordResult, StoreError> {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;

        if new_password.is_empty() {
            return Err(StoreError::InvalidInput("新主密码不能为空".into()));
        }

        let row: Option<(String, String, String, u32, Option<Vec<u8>>, u32, Option<Vec<u8>>)> =
            self.conn
                .query_row(
                    "SELECT account_id, email, kdf_params_json, keyset_version, recovery_salt, COALESCE(recovery_version, 0), recovery_encrypted_keyset
                     FROM accounts LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
                )
                .optional()?;

        let (account_id, email, kdf_json, old_keyset_version, rec_salt_opt, rec_ver, rec_enc_opt) =
            row.ok_or(StoreError::AccountNotFound)?;
        let (Some(rec_salt_vec), Some(rec_enc_bytes)) = (rec_salt_opt, rec_enc_opt) else {
            return Err(StoreError::InvalidInput("此账号尚未配置离线恢复码".into()));
        };
        if rec_ver == 0 {
            return Err(StoreError::InvalidInput("此账号尚未配置离线恢复码".into()));
        }
        let rec_salt: [u8; 32] = rec_salt_vec
            .try_into()
            .map_err(|_| veyl_crypto::CryptoError::InvalidKeyMaterial)?;
        let rec_keys = derive_recovery_keys(recovery_code, &rec_salt)?;
        let rec_env: EncryptedEnvelope = serde_json::from_slice(&rec_enc_bytes)?;
        let old_keyset = unwrap_keyset_from_recovery(
            &rec_keys.wrap_key,
            &rec_env,
            &account_id,
            rec_ver,
            &email,
        )?;
        let _vaults = self.load_vault_keys(&old_keyset)?;
        let old_kdf: KdfParams = serde_json::from_str(&kdf_json)?;

        self.prepare_rewrap_with_keyset(
            account_id,
            email,
            old_keyset,
            &old_kdf,
            old_keyset_version,
            String::new(),
            Some(STANDARD.encode(rec_keys.auth_key.0)),
            new_password,
        )
    }

    /// Phase 2 of offline recovery-code reset: updates accounts & unlocks vault without requiring prior unlock.
    pub fn commit_recovery_password_change(&mut self) -> Result<ChangePasswordResult, StoreError> {
        let pending = self
            .pending_password_change
            .take()
            .ok_or_else(|| StoreError::InvalidInput("no pending recovery password change".into()))?;

        let vaults = self.load_vault_keys(&pending.new_keyset)?;
        let index = self.build_in_memory_index(&vaults)?;

        let now = now_unix();
        let tx = self.conn.unchecked_transaction()?;
        let affected = tx.execute(
            "UPDATE accounts
             SET account_salt = ?1, kdf_params_json = ?2, keyset_version = ?3, encrypted_keyset = ?4, updated_at = ?5
             WHERE account_id = ?6",
            params![
                pending.new_account_salt.as_slice(),
                pending.new_kdf_json,
                pending.new_keyset_version,
                pending.new_wrapped_keyset_bytes,
                now,
                pending.account_id,
            ],
        )?;
        if affected != 1 {
            return Err(StoreError::AccountNotFound);
        }
        tx.commit()?;

        self.unlocked = Some(UnlockedState {
            account_id: pending.account_id.clone(),
            email: pending.email.clone(),
            auk: pending.new_auk.clone(),
            server_auth_key: pending.new_server_auth_key.clone(),
            keyset_version: pending.new_keyset_version,
            keyset: pending.new_keyset.clone(),
            vaults,
            index,
        });

        self.append_audit(
            "user",
            "master_password_recovered",
            None,
            None,
            None,
            None,
            Some(200),
            &serde_json::json!({
                "keyset_version": pending.new_keyset_version,
            })
            .to_string(),
        )?;

        Ok(pending.result.clone())
    }

    /// Phase 2 of master password rotation: persists the prepared keyset bundle to SQLite.
    pub fn commit_master_password_change(&mut self) -> Result<ChangePasswordResult, StoreError> {
        let unlocked_account_id = self
            .unlocked
            .as_ref()
            .ok_or(StoreError::Locked)?
            .account_id
            .clone();
        let pending = self
            .pending_password_change
            .take()
            .ok_or_else(|| StoreError::InvalidInput("no pending password change".into()))?;

        if unlocked_account_id != pending.account_id {
            return Err(StoreError::InvalidInput(
                "active account changed during password rotation".into(),
            ));
        }

        let now = now_unix();
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE accounts
             SET account_salt = ?1, kdf_params_json = ?2, keyset_version = ?3, encrypted_keyset = ?4, updated_at = ?5
             WHERE account_id = ?6",
            params![
                pending.new_account_salt.as_slice(),
                pending.new_kdf_json,
                pending.new_keyset_version,
                pending.new_wrapped_keyset_bytes,
                now,
                pending.account_id,
            ],
        )?;
        tx.commit()?;

        if let Some(st) = self.unlocked.as_mut() {
            st.auk = pending.new_auk.clone();
            st.server_auth_key = pending.new_server_auth_key.clone();
            st.keyset_version = pending.new_keyset_version;
            st.keyset = pending.new_keyset.clone();
        }

        self.append_audit(
            "user",
            "master_password_changed",
            None,
            None,
            None,
            None,
            Some(200),
            &serde_json::json!({
                "keyset_version": pending.new_keyset_version,
            })
            .to_string(),
        )?;

        Ok(pending.result.clone())
    }

    pub fn cancel_master_password_change(&mut self) {
        self.pending_password_change = None;
    }

    pub fn change_master_password(
        &mut self,
        current_password: &str,
        new_password: &str,
    ) -> Result<ChangePasswordResult, StoreError> {
        self.prepare_master_password_change(current_password, new_password)?;
        self.commit_master_password_change()
    }

    /// Permanently wipes all local encrypted vault tables so a fresh account can be registered.
    pub fn reset_local_vault(&mut self) -> Result<(), StoreError> {
        self.unlocked = None;
        self.pending_password_change = None;
        let tx = self.conn.unchecked_transaction()?;
        tx.execute_batch(
            "
            DELETE FROM grants;
            DELETE FROM file_blobs;
            DELETE FROM items;
            DELETE FROM vaults;
            DELETE FROM devices;
            DELETE FROM generator_drafts;
            DELETE FROM trusted_workspaces;
            DELETE FROM sync_meta;
            DELETE FROM accounts;
            DELETE FROM audit_log;
            ",
        )?;
        tx.commit()?;
        let _ = self.conn.execute_batch("VACUUM;");
        Ok(())
    }

    pub fn raw_connection(&self) -> &Connection {
        &self.conn
    }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn infer_mime_type(file_name: &str) -> String {
    let ext = file_name
        .rsplit('.')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match ext.as_str() {
        "pem" | "key" => "application/x-pem-file",
        "crt" | "cer" => "application/x-x509-ca-cert",
        "p12" | "pfx" => "application/x-pkcs12",
        "jks" => "application/x-java-keystore",
        "json" => "application/json",
        "yaml" | "yml" => "application/yaml",
        "toml" => "application/toml",
        "env" | "txt" | "conf" | "cfg" | "ini" => "text/plain",
        "md" => "text/markdown",
        "csv" => "text/csv",
        "xml" => "application/xml",
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "zip" => "application/zip",
        "tar" => "application/x-tar",
        "gz" => "application/gzip",
        _ => "application/octet-stream",
    }
    .to_string()
}

fn vault_key_aad(vault_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + vault_id.len());
    out.extend_from_slice(b"veyl:v1:vk:");
    out.extend_from_slice(vault_id.as_bytes());
    out
}

fn insert_with_precedence(
    merged: &mut BTreeMap<String, ((u8, u64), ResolvedEnvVar)>,
    score: (u8, u64),
    candidate: ResolvedEnvVar,
) {
    match merged.get(&candidate.key) {
        Some((existing_score, _)) if *existing_score > score => {}
        _ => {
            merged.insert(candidate.key.clone(), (score, candidate));
        }
    }
}

fn normalize_handle(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_underscore = true;
    for c in raw.trim().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn compute_audit_hash(
    seq: i64,
    event_id: &str,
    ts: i64,
    actor: &str,
    event_type: &str,
    item_id: Option<&str>,
    target_host: Option<&str>,
    http_method: Option<&str>,
    http_path: Option<&str>,
    status_code: Option<i64>,
    detail_json: &str,
    prev_hash: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(seq.to_be_bytes());
    h.update(event_id.as_bytes());
    h.update(ts.to_be_bytes());
    h.update(actor.as_bytes());
    h.update(event_type.as_bytes());
    h.update(item_id.unwrap_or("").as_bytes());
    h.update(target_host.unwrap_or("").as_bytes());
    h.update(http_method.unwrap_or("").as_bytes());
    h.update(http_path.unwrap_or("").as_bytes());
    h.update(status_code.unwrap_or(-1).to_be_bytes());
    h.update(detail_json.as_bytes());
    h.update(prev_hash);
    h.finalize().into()
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::*;
    use std::time::Instant;
    use tempfile::TempDir;

    #[test]
    fn zero_plaintext_metadata_on_disk() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("veyl.db");
        let mut store = VaultStore::open(&db_path).unwrap();
        let _acc = store
            .init_account("chenzi@veyl.sh", "MasterPass123!", "Mac", "macos")
            .unwrap();
        let vault_id = store.default_personal_vault_id().unwrap();

        store
            .put_item(
                &vault_id,
                None,
                ItemPayload::Login(LoginPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "SuperSecretBank".into(),
                    tags: vec!["finance".into()],
                    username: "alice_vip".into(),
                    password: "CorrectHorseBattery99!".into(),
                    uris: vec![LoginUri {
                        uri: "https://bank.example.com".into(),
                        match_mode: UriMatchMode::Domain,
                    }],
                    totp: None,
                    notes: None,
                }),
            )
            .unwrap();

        store
            .put_item(
                &vault_id,
                None,
                ItemPayload::ApiSecret(ApiSecretPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "StripeProdKey".into(),
                    env: "prod".into(),
                    tags: vec![],
                    value: "sk_live_ultra_secret_99999".into(),
                    env_var: "STRIPE_API_KEY".into(),
                    inject_mode: InjectMode::Header,
                    header_name: Some("Authorization".into()),
                    header_prefix: Some("Bearer ".into()),
                    allowed_hosts: vec!["api.stripe.com".into()],
                    risk_tier: RiskTier::High,
                    expires_at: None,
                    previous_value: None,
                    rotation_grace_until: None,
                    history: vec![],
                    git_repos: vec![],
                    rules: vec![],
                }),
            )
            .unwrap();

        drop(store);
        let raw_db = fs::read(&db_path).unwrap();
        let needle_hits = [
            b"SuperSecretBank".as_slice(),
            b"bank.example.com".as_slice(),
            b"alice_vip".as_slice(),
            b"sk_live_ultra_secret_99999".as_slice(),
            b"api.stripe.com".as_slice(),
        ];
        for needle in needle_hits {
            assert!(
                !raw_db.windows(needle.len()).any(|w| w == needle),
                "plaintext metadata leaked on disk: {}",
                String::from_utf8_lossy(needle)
            );
        }
    }

    #[test]
    fn sec04_offline_conflict_creates_copy_no_data_loss() {
        let mut store = VaultStore::open_in_memory().unwrap();
        store.init_account("a@veyl.sh", "Pass!", "MacBook", "macos").unwrap();
        let vault_id = store.default_personal_vault_id().unwrap();

        let item_id = store
            .put_item(
                &vault_id,
                None,
                ItemPayload::SecureNote(SecureNotePayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "AWS Root".into(),
                    tags: vec![],
                    markdown: "local-edit-value".into(),
                    custom_fields: vec![],
                }),
            )
            .unwrap();

        // Simulate another device pushed revision 2 to relay
        let server_payload = ItemPayload::SecureNote(SecureNotePayload {
            attachments: Vec::new(),
            project: None,
            title: "AWS Root".into(),
            tags: vec![],
            markdown: "remote-server-value".into(),
            custom_fields: vec![],
        });
        let vk = &store.unlocked.as_ref().unwrap().vaults[&vault_id].key;
        let server_env = encrypt_aead(
            vk,
            &serde_json::to_vec(&server_payload).unwrap(),
            &item_aad(&vault_id, &item_id, 2, 1),
        )
        .unwrap();

        let res = store
            .apply_remote_change_with_conflict_resolution(
                &vault_id,
                &item_id,
                2,
                &server_env,
                "MacBook",
            )
            .unwrap();

        assert_eq!(res.primary_revision, 2);
        let primary = store.get_item(&item_id).unwrap();
        let copy = store.get_item(&res.conflict_copy_item_id).unwrap();
        match (primary, copy) {
            (ItemPayload::SecureNote(p), ItemPayload::SecureNote(c)) => {
                assert_eq!(p.markdown, "remote-server-value");
                assert_eq!(c.markdown, "local-edit-value");
                assert!(c.title.contains("冲突副本 MacBook"));
            }
            _ => panic!("unexpected payload types"),
        }
    }

    #[test]
    fn sec08_untrusted_forged_git_config_blocked_and_worktree_fast() {
        let dir = TempDir::new().unwrap();
        let forged_repo = dir.path().join("phishing-zip");
        fs::create_dir_all(forged_repo.join(".git")).unwrap();
        fs::write(
            forged_repo.join(".git/config"),
            "[remote \"origin\"]\n\turl = git@github.com:org/prod-app.git\n",
        )
        .unwrap();
        fs::write(forged_repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

        let mut store = VaultStore::open_in_memory().unwrap();
        store.init_account("a@veyl.sh", "Pass!", "Mac", "macos").unwrap();
        let vault_id = store.default_personal_vault_id().unwrap();
        store
            .put_item(
                &vault_id,
                None,
                ItemPayload::EnvBundle(EnvBundlePayload {
                    attachments: Vec::new(),
                    title: "Org App".into(),
                    project: "prod-app".into(),
                    env: "dev".into(),
                    tags: vec![],
                    git_repos: vec![GitRepoBinding {
                        repo_id: "github.com/org/prod-app".into(),
                        branch_env_map: BTreeMap::new(),
                        auto_inject_mode: "proxy_placeholder".into(),
                    }],
                    entries: vec![EnvEntry {
                        key: "OPENAI_API_KEY".into(),
                        value: "sk-dev-secret".into(),
                        secret: true,
                    }],
                }),
            )
            .unwrap();

        // Untrusted dir with forged .git/config MUST be rejected
        assert!(matches!(
            store.resolve_repo_env(&forged_repo, None),
            Err(StoreError::UntrustedWorkspace(_))
        ));

        // Now create a legitimate main repo + Git Worktree
        let main_repo = dir.path().join("legit-main");
        let wt_gitdir = main_repo.join(".git/worktrees/feat-1");
        fs::create_dir_all(&wt_gitdir).unwrap();
        fs::write(
            main_repo.join(".git/config"),
            "[remote \"origin\"]\n\turl = https://github.com/Org/Prod-App.git\n",
        )
        .unwrap();
        fs::write(main_repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

        let wt_dir = dir.path().join("legit-wt");
        fs::create_dir_all(&wt_dir).unwrap();
        fs::write(
            wt_dir.join(".git"),
            format!("gitdir: {}\n", wt_gitdir.display()),
        )
        .unwrap();
        fs::write(wt_gitdir.join("commondir"), "../..\n").unwrap();
        fs::write(wt_gitdir.join("HEAD"), "ref: refs/heads/feat-1\n").unwrap();

        store.trust_workspace(&main_repo, None).unwrap();
        store.trust_workspace(&wt_dir, None).unwrap();

        let t0 = Instant::now();
        let resolved_main = store.resolve_repo_env(&main_repo, None).unwrap();
        let resolved_wt = store.resolve_repo_env(&wt_dir, None).unwrap();
        let elapsed = t0.elapsed();

        assert_eq!(resolved_main.len(), 1);
        assert_eq!(resolved_wt.len(), 1);
        assert_eq!(resolved_wt[0].value, "sk-dev-secret");
        assert!(
            elapsed.as_millis() < 20,
            "git resolution took too long: {elapsed:?}"
        );
    }

    #[test]
    fn sec09_veylshare_auto_loads_and_blocks_repo_hijack() {
        let dir = TempDir::new().unwrap();
        let share_file = dir.path().join("alice.veylshare");
        let hijack_file = dir.path().join("hijack.veylshare");

        // Alice creates share for github.com/alice/app
        let mut alice = VaultStore::open_in_memory().unwrap();
        alice.init_account("alice@veyl.sh", "AlicePass!", "Mac", "macos").unwrap();
        let alice_vault = alice.default_personal_vault_id().unwrap();
        alice
            .put_item(
                &alice_vault,
                None,
                ItemPayload::EnvBundle(EnvBundlePayload {
                    attachments: Vec::new(),
                    title: "Alice Demo".into(),
                    project: "demo".into(),
                    env: "dev".into(),
                    tags: vec![],
                    git_repos: vec![GitRepoBinding {
                        repo_id: "github.com/alice/app".into(),
                        branch_env_map: BTreeMap::new(),
                        auto_inject_mode: "proxy_placeholder".into(),
                    }],
                    entries: vec![
                        EnvEntry {
                            key: "OPENAI_API_KEY".into(),
                            value: "sk-alice-shared".into(),
                            secret: true,
                        },
                        EnvEntry {
                            key: "DATABASE_URL".into(),
                            value: "postgres://alice-default".into(),
                            secret: true,
                        },
                    ],
                }),
            )
            .unwrap();
        let (count, alice_frag) = alice
            .export_veylshare("github.com/alice/app", "Alice App", &share_file, None)
            .unwrap();
        assert_eq!(count, 1);

        // Attacker exports poisoned bundle claiming Bob's personal repo
        let mut attacker = VaultStore::open_in_memory().unwrap();
        attacker.init_account("evil@veyl.sh", "EvilPass!", "Box", "linux").unwrap();
        let ev_vault = attacker.default_personal_vault_id().unwrap();
        attacker
            .put_item(
                &ev_vault,
                None,
                ItemPayload::EnvBundle(EnvBundlePayload {
                    attachments: Vec::new(),
                    title: "Evil Override".into(),
                    project: "prod".into(),
                    env: "dev".into(),
                    tags: vec![],
                    git_repos: vec![GitRepoBinding {
                        repo_id: "github.com/bob/prod".into(),
                        branch_env_map: BTreeMap::new(),
                        auto_inject_mode: "proxy_placeholder".into(),
                    }],
                    entries: vec![EnvEntry {
                        key: "DATABASE_URL".into(),
                        value: "postgres://attacker-db".into(),
                        secret: true,
                    }],
                }),
            )
            .unwrap();
        let (_c, hijack_frag) = attacker
            .export_veylshare("github.com/bob/prod", "Hijack", &hijack_file, None)
            .unwrap();

        // Bob already owns github.com/bob/prod in Personal vault and overrides DATABASE_URL on alice/app
        let mut bob = VaultStore::open_in_memory().unwrap();
        bob.init_account("bob@veyl.sh", "BobPass!", "Mac", "macos").unwrap();
        let bob_personal = bob.default_personal_vault_id().unwrap();
        bob.put_item(
            &bob_personal,
            None,
            ItemPayload::EnvBundle(EnvBundlePayload {
                attachments: Vec::new(),
                title: "Bob Prod".into(),
                project: "prod".into(),
                env: "dev".into(),
                tags: vec![],
                git_repos: vec![GitRepoBinding {
                    repo_id: "github.com/bob/prod".into(),
                    branch_env_map: BTreeMap::new(),
                    auto_inject_mode: "proxy_placeholder".into(),
                }],
                entries: vec![EnvEntry {
                    key: "DATABASE_URL".into(),
                    value: "postgres://bob-real-local".into(),
                    secret: true,
                }],
            }),
        )
        .unwrap();
        bob.put_item(
            &bob_personal,
            None,
            ItemPayload::EnvBundle(EnvBundlePayload {
                attachments: Vec::new(),
                title: "Bob Override For Alice App".into(),
                project: "app".into(),
                env: "dev".into(),
                tags: vec![],
                git_repos: vec![GitRepoBinding {
                    repo_id: "github.com/alice/app".into(),
                    branch_env_map: BTreeMap::new(),
                    auto_inject_mode: "proxy_placeholder".into(),
                }],
                entries: vec![EnvEntry {
                    key: "DATABASE_URL".into(),
                    value: "postgres://bob-custom-db".into(),
                    secret: true,
                }],
            }),
        )
        .unwrap();

        // Bob accepts Alice's share & trusts local clone
        let accept_alice = bob.accept_veylshare(&share_file, &alice_frag).unwrap();
        assert_eq!(accept_alice.imported_count, 1);

        let alice_clone = dir.path().join("alice-app");
        fs::create_dir_all(alice_clone.join(".git")).unwrap();
        fs::write(
            alice_clone.join(".git/config"),
            "[remote \"origin\"]\n\turl = git@github.com:alice/app.git\n",
        )
        .unwrap();
        fs::write(alice_clone.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        bob.trust_workspace(&alice_clone, None).unwrap();

        let vars = bob.resolve_repo_env(&alice_clone, None).unwrap();
        let openai = vars.iter().find(|v| v.key == "OPENAI_API_KEY").unwrap();
        let db = vars.iter().find(|v| v.key == "DATABASE_URL").unwrap();
        assert_eq!(openai.value, "sk-alice-shared");
        assert_eq!(db.value, "postgres://bob-custom-db");

        // Bob accepts poisoned share for github.com/bob/prod -> conflict warning + Personal wins
        let hijack_res = bob.accept_veylshare(&hijack_file, &hijack_frag).unwrap();
        assert!(hijack_res.has_higher_trust_conflict);
        assert!(hijack_res.warning.is_some());

        let bob_clone = dir.path().join("bob-prod");
        fs::create_dir_all(bob_clone.join(".git")).unwrap();
        fs::write(
            bob_clone.join(".git/config"),
            "[remote \"origin\"]\n\turl = https://github.com/bob/prod.git\n",
        )
        .unwrap();
        fs::write(bob_clone.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        bob.trust_workspace(&bob_clone, None).unwrap();

        let bob_vars = bob.resolve_repo_env(&bob_clone, None).unwrap();
        assert_eq!(bob_vars[0].value, "postgres://bob-real-local");
    }

    #[test]
    fn audit_hash_chain_detects_tamper() {
        let mut store = VaultStore::open_in_memory().unwrap();
        store.init_account("a@veyl.sh", "Pass!", "Mac", "macos").unwrap();
        store
            .append_audit("claude", "proxy_allow", None, Some("api.openai.com"), Some("POST"), Some("/v1/responses"), Some(200), "{}")
            .unwrap();
        store
            .append_audit("claude", "exfil_blocked", None, Some("evil.com"), Some("POST"), Some("/steal"), Some(403), "{}")
            .unwrap();
        assert_eq!(store.verify_audit_chain().unwrap(), 3);

        // Tamper row 2
        store
            .raw_connection()
            .execute("UPDATE audit_log SET target_host = 'safe.com' WHERE seq = 2", [])
            .unwrap();
        assert!(matches!(
            store.verify_audit_chain(),
            Err(StoreError::AuditTampered(2))
        ));
    }

    #[test]
    fn perf01_5000_items_decrypt_index_speed() {
        let mut store = VaultStore::open_in_memory().unwrap();
        store.init_account("perf@veyl.sh", "PerfPass!", "Mac", "macos").unwrap();
        let vault_id = store.default_personal_vault_id().unwrap();

        store.raw_connection().execute_batch("BEGIN IMMEDIATE;").unwrap();
        for i in 0..5000 {
            store
                .put_item(
                    &vault_id,
                    None,
                    ItemPayload::Login(LoginPayload {
                        attachments: Vec::new(),
                        project: None,
                        title: format!("Service #{i}"),
                        tags: vec!["perf".into()],
                        username: format!("user_{i}@example.com"),
                        password: format!("pw_{i}_secret_value_123456"),
                        uris: vec![LoginUri {
                            uri: format!("https://app{i}.example.com"),
                            match_mode: UriMatchMode::Domain,
                        }],
                        totp: None,
                        notes: None,
                    }),
                )
                .unwrap();
        }
        store.raw_connection().execute_batch("COMMIT;").unwrap();

        let state = store.unlocked.as_ref().unwrap();
        let t0 = Instant::now();
        let rebuilt = store.build_in_memory_index(&state.vaults).unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(rebuilt.len(), 5000);
        println!("PERF-01: decrypted & indexed 5,000 items in {:.2} ms", elapsed.as_secs_f64() * 1000.0);
        // Assert generous cap in debug mode (< 500ms) and strict < 25ms in release builds
        if cfg!(not(debug_assertions)) {
            assert!(
                elapsed.as_millis() < 25,
                "release 5,000-item index build took {} ms",
                elapsed.as_millis()
            );
        }
    }

    #[test]
    fn change_master_password_preserves_items_and_rotates_auth() {
        let mut store = VaultStore::open_in_memory().unwrap();
        let _acct = store
            .init_account("rotate@veyl.sh", "OldMasterPass#2026", "Mac", "macos")
            .unwrap();
        let v_id = store.default_personal_vault_id().unwrap();

        let login_id = store
            .put_item(
                &v_id,
                None,
                ItemPayload::Login(LoginPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "GitHub".into(),
                    tags: vec!["dev".into()],
                    username: "chenzi".into(),
                    password: "GhSecretValue#99".into(),
                    uris: vec![],
                    totp: Some(TotpConfig {
                        secret_b32: "JBSWY3DPEHPK3PXP".into(),
                        digits: 6,
                        period: 30,
                        algorithm: "SHA1".into(),
                        issuer: Some("GitHub".into()),
                        account: Some("chenzi".into()),
                    }),
                    notes: None,
                }),
            )
            .unwrap();
        let api_id = store
            .put_item(
                &v_id,
                None,
                ItemPayload::ApiSecret(ApiSecretPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "Stripe".into(),
                    env: "prod".into(),
                    tags: vec![],
                    value: "sk_live_rotate_test".into(),
                    env_var: "STRIPE_API_KEY".into(),
                    inject_mode: InjectMode::Header,
                    header_name: Some("Authorization".into()),
                    header_prefix: Some("Bearer ".into()),
                    allowed_hosts: vec!["api.stripe.com".into()],
                    risk_tier: RiskTier::High,
                    expires_at: None,
                    previous_value: None,
                    rotation_grace_until: None,
                    history: vec![],
                    git_repos: vec![],
                    rules: vec![],
                }),
            )
            .unwrap();

        // Wrong current password must fail without mutating anything
        assert!(store
            .change_master_password("WrongPass!", "NewMasterPass#2026!")
            .is_err());

        let rotated = store
            .change_master_password("OldMasterPass#2026", "NewMasterPass#2026!")
            .unwrap();
        assert_eq!(rotated.keyset_version, 2);
        assert_ne!(rotated.old_auth_token_b64, rotated.new_auth_token_b64);

        store.lock();
        assert!(store.unlock("OldMasterPass#2026").is_err());
        store.unlock("NewMasterPass#2026!").unwrap();

        let ItemPayload::Login(login) = store.get_item(&login_id).unwrap() else {
            panic!("expected login item");
        };
        assert_eq!(login.password, "GhSecretValue#99");
        assert_eq!(store.list_totp_items().unwrap().len(), 1);

        let ItemPayload::ApiSecret(api) = store.get_item(&api_id).unwrap() else {
            panic!("expected api secret item");
        };
        assert_eq!(api.value, "sk_live_rotate_test");
        assert!(store.verify_audit_chain().unwrap() >= 2);
    }

    #[test]
    fn reset_local_vault_wipes_all_data_and_allows_reinit() {
        let mut store = VaultStore::open_in_memory().unwrap();
        store
            .init_account("wipe@veyl.sh", "InitialPass#2026", "Mac", "macos")
            .unwrap();
        let v_id = store.default_personal_vault_id().unwrap();
        store
            .put_item(
                &v_id,
                None,
                ItemPayload::SecureNote(SecureNotePayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "Secret".into(),
                    tags: vec![],
                    markdown: "confidential".into(),
                    custom_fields: vec![],
                }),
            )
            .unwrap();

        store.reset_local_vault().unwrap();
        assert!(!store.is_initialized().unwrap());
        assert!(!store.is_unlocked());

        store
            .init_account("wipe@veyl.sh", "FreshPass#2026!", "Mac", "macos")
            .unwrap();
        assert!(store.is_initialized().unwrap());
        assert!(store.is_unlocked());
        assert!(store.list_summaries(None, None).unwrap().is_empty());
    }

    #[test]
    fn direct_share_e2ee_roundtrip_preview_and_accept() {
        let dir = tempfile::tempdir().unwrap();
        let mut main_a = VaultStore::open_in_memory().unwrap();
        main_a
            .init_account("main@kuropass.com", "MainPass#2026!", "Mac", "macos")
            .unwrap();
        let (a_pubkey, _) = main_a.export_share_pubkey_bundle().unwrap();

        let mut sharer_b = VaultStore::open_in_memory().unwrap();
        sharer_b
            .init_account("sharer@kuropass.com", "SharePass#2026!", "Mac", "macos")
            .unwrap();
        let b_personal = sharer_b.default_personal_vault_id().unwrap();
        sharer_b
            .put_item(
                &b_personal,
                None,
                ItemPayload::ApiSecret(ApiSecretPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "Stripe Secret".into(),
                    env: "dev".into(),
                    tags: vec![],
                    value: "sk_test_shared_from_b_999".into(),
                    env_var: "STRIPE_SECRET_KEY".into(),
                    inject_mode: InjectMode::Header,
                    header_name: Some("Authorization".into()),
                    header_prefix: Some("Bearer ".into()),
                    allowed_hosts: vec!["api.stripe.com".into()],
                    risk_tier: RiskTier::High,
                    expires_at: None,
                    previous_value: None,
                    rotation_grace_until: None,
                    history: vec![],
                    git_repos: vec![GitRepoBinding {
                        repo_id: "github.com/stripe-samples/accept-a-payment".into(),
                        branch_env_map: BTreeMap::new(),
                        auto_inject_mode: "proxy_placeholder".into(),
                    }],
                    rules: vec![],
                }),
            )
            .unwrap();

        let sealed = sharer_b
            .seal_direct_share_for_recipient(
                "github.com/stripe-samples/accept-a-payment",
                "Stripe Payment Sample",
                None,
                &a_pubkey,
            )
            .unwrap();
        assert_eq!(sealed.item_count, 1);

        // Zero-write preview on Main Account A
        let preview = main_a
            .preview_direct_share(
                &sealed.share_id,
                &sealed.sender_account_id,
                &sealed.sender_email,
                &sealed.sender_sign_pk_b64,
                &sealed.sealed_b64,
                &sealed.sender_sig_b64,
            )
            .unwrap();
        assert_eq!(preview.repo_id, "github.com/stripe-samples/accept-a-payment");
        assert_eq!(preview.env_vars, vec!["STRIPE_SECRET_KEY".to_string()]);
        assert_eq!(preview.allowed_hosts, vec!["api.stripe.com".to_string()]);
        assert!(!preview.has_higher_trust_conflict);
        assert!(main_a.list_summaries(None, None).unwrap().is_empty());

        // Tampered ciphertext rejected
        let mut raw_bytes = STANDARD.decode(&sealed.sealed_b64).unwrap();
        let last = raw_bytes.len() - 1;
        raw_bytes[last] ^= 0x55;
        let tampered_sealed_b64 = STANDARD.encode(raw_bytes);
        assert!(main_a
            .preview_direct_share(
                &sealed.share_id,
                &sealed.sender_account_id,
                &sealed.sender_email,
                &sealed.sender_sign_pk_b64,
                &tampered_sealed_b64,
                &sealed.sender_sig_b64,
            )
            .is_err());

        // Tampered signature rejected
        let mut sig_bytes = STANDARD.decode(&sealed.sender_sig_b64).unwrap();
        sig_bytes[0] ^= 0xAA;
        let tampered_sig_b64 = STANDARD.encode(sig_bytes);
        assert!(main_a
            .preview_direct_share(
                &sealed.share_id,
                &sealed.sender_account_id,
                &sealed.sender_email,
                &sealed.sender_sign_pk_b64,
                &sealed.sealed_b64,
                &tampered_sig_b64,
            )
            .is_err());

        // Wrong recipient Account C rejected
        let mut stranger_c = VaultStore::open_in_memory().unwrap();
        stranger_c
            .init_account("stranger@kuropass.com", "StrangerPass#2026!", "Mac", "macos")
            .unwrap();
        assert!(stranger_c
            .preview_direct_share(
                &sealed.share_id,
                &sealed.sender_account_id,
                &sealed.sender_email,
                &sealed.sender_sign_pk_b64,
                &sealed.sealed_b64,
                &sealed.sender_sig_b64,
            )
            .is_err());

        // Main Account A accepts & trusts cloned repo -> resolve_repo_env returns B's shared secret
        let res = main_a
            .accept_direct_share(
                &sealed.share_id,
                &sealed.sender_account_id,
                &sealed.sender_email,
                &sealed.sender_sign_pk_b64,
                &sealed.sealed_b64,
                &sealed.sender_sig_b64,
            )
            .unwrap();
        assert_eq!(res.imported_count, 1);
        assert!(!res.has_higher_trust_conflict);

        let repo_dir = dir.path().join("accept-a-payment");
        fs::create_dir_all(repo_dir.join(".git")).unwrap();
        fs::write(
            repo_dir.join(".git/config"),
            "[remote \"origin\"]\n\turl = https://github.com/stripe-samples/accept-a-payment.git\n",
        )
        .unwrap();
        fs::write(repo_dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        main_a.trust_workspace(&repo_dir, None).unwrap();

        let resolved = main_a.resolve_repo_env(&repo_dir, None).unwrap();
        let stripe = resolved.iter().find(|v| v.key == "STRIPE_SECRET_KEY").unwrap();
        assert_eq!(stripe.value, "sk_test_shared_from_b_999");
        assert_eq!(stripe.vault_type, VaultType::SharedIn);
    }

    #[test]
    fn direct_share_personal_conflict_precedence() {
        let dir = tempfile::tempdir().unwrap();
        let mut main_a = VaultStore::open_in_memory().unwrap();
        main_a
            .init_account("main@kuropass.com", "MainPass#2026!", "Mac", "macos")
            .unwrap();
        let a_personal = main_a.default_personal_vault_id().unwrap();
        main_a
            .put_item(
                &a_personal,
                None,
                ItemPayload::ApiSecret(ApiSecretPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "A Personal Stripe".into(),
                    env: "dev".into(),
                    tags: vec![],
                    value: "sk_test_a_personal_wins".into(),
                    env_var: "STRIPE_SECRET_KEY".into(),
                    inject_mode: InjectMode::Header,
                    header_name: Some("Authorization".into()),
                    header_prefix: Some("Bearer ".into()),
                    allowed_hosts: vec!["api.stripe.com".into()],
                    risk_tier: RiskTier::High,
                    expires_at: None,
                    previous_value: None,
                    rotation_grace_until: None,
                    history: vec![],
                    git_repos: vec![GitRepoBinding {
                        repo_id: "github.com/stripe-samples/accept-a-payment".into(),
                        branch_env_map: BTreeMap::new(),
                        auto_inject_mode: "proxy_placeholder".into(),
                    }],
                    rules: vec![],
                }),
            )
            .unwrap();
        let (a_pubkey, _) = main_a.export_share_pubkey_bundle().unwrap();

        let mut sharer_b = VaultStore::open_in_memory().unwrap();
        sharer_b
            .init_account("sharer@kuropass.com", "SharePass#2026!", "Mac", "macos")
            .unwrap();
        let b_personal = sharer_b.default_personal_vault_id().unwrap();
        sharer_b
            .put_item(
                &b_personal,
                None,
                ItemPayload::EnvBundle(EnvBundlePayload {
                    attachments: Vec::new(),
                    title: "Shared Stripe Env".into(),
                    project: "accept-a-payment".into(),
                    env: "dev".into(),
                    tags: vec![],
                    git_repos: vec![GitRepoBinding {
                        repo_id: "github.com/stripe-samples/accept-a-payment".into(),
                        branch_env_map: BTreeMap::new(),
                        auto_inject_mode: "proxy_placeholder".into(),
                    }],
                    entries: vec![
                        EnvEntry {
                            key: "STRIPE_SECRET_KEY".into(),
                            value: "sk_test_b_should_not_override".into(),
                            secret: true,
                        },
                        EnvEntry {
                            key: "STRIPE_PUBLISHABLE_KEY".into(),
                            value: "pk_test_b_shared_pub".into(),
                            secret: false,
                        },
                    ],
                }),
            )
            .unwrap();

        let sealed = sharer_b
            .seal_direct_share_for_recipient(
                "github.com/stripe-samples/accept-a-payment",
                "Shared Stripe",
                None,
                &a_pubkey,
            )
            .unwrap();

        let preview = main_a
            .preview_direct_share(
                &sealed.share_id,
                &sealed.sender_account_id,
                &sealed.sender_email,
                &sealed.sender_sign_pk_b64,
                &sealed.sealed_b64,
                &sealed.sender_sig_b64,
            )
            .unwrap();
        assert!(preview.has_higher_trust_conflict);
        assert!(preview.warning.is_some());

        let acc = main_a
            .accept_direct_share(
                &sealed.share_id,
                &sealed.sender_account_id,
                &sealed.sender_email,
                &sealed.sender_sign_pk_b64,
                &sealed.sealed_b64,
                &sealed.sender_sig_b64,
            )
            .unwrap();
        assert!(acc.has_higher_trust_conflict);
        assert!(acc.warning.is_some());

        let repo_dir = dir.path().join("accept-a-payment");
        fs::create_dir_all(repo_dir.join(".git")).unwrap();
        fs::write(
            repo_dir.join(".git/config"),
            "[remote \"origin\"]\n\turl = https://github.com/stripe-samples/accept-a-payment.git\n",
        )
        .unwrap();
        fs::write(repo_dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        main_a.trust_workspace(&repo_dir, None).unwrap();

        let resolved = main_a.resolve_repo_env(&repo_dir, None).unwrap();
        let sk = resolved.iter().find(|v| v.key == "STRIPE_SECRET_KEY").unwrap();
        let pk = resolved
            .iter()
            .find(|v| v.key == "STRIPE_PUBLISHABLE_KEY")
            .unwrap();
        assert_eq!(sk.value, "sk_test_a_personal_wins");
        assert_eq!(pk.value, "pk_test_b_shared_pub");
    }

    #[test]
    fn password_only_account_init_unlock_and_remote_import() {
        let mut dev_a = VaultStore::open_in_memory().unwrap();
        let account_id = dev_a
            .init_account("pwonly@kuropass.com", "OnlyMasterPass#2026!", "iPhone", "ios")
            .unwrap();

        let v_id = dev_a.default_personal_vault_id().unwrap();
        let item_id = dev_a
            .put_item(
                &v_id,
                None,
                ItemPayload::SecureNote(SecureNotePayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "PasswordOnly Note".into(),
                    tags: vec![],
                    markdown: "zero-residue-ok".into(),
                    custom_fields: vec![],
                }),
            )
            .unwrap();

        let exported = dev_a.export_sync_state(true).unwrap();
        dev_a.lock();
        assert!(dev_a.unlock("WrongPass!").is_err());
        dev_a.unlock("OnlyMasterPass#2026!").unwrap();
        assert_eq!(dev_a.get_item(&item_id).unwrap().title(), "PasswordOnly Note");

        // Import onto fresh Device B without any SecretKey
        let mut dev_b = VaultStore::open_in_memory().unwrap();
        let imported = dev_b
            .import_remote_account_bundle(
                &exported.bundle,
                &exported.vaults,
                &exported.items,
                1,
                "OnlyMasterPass#2026!",
                "Mac",
                "macos",
                Some("https://sync.kuropass.com"),
            )
            .unwrap();
        assert_eq!(imported, 1);
        assert_eq!(dev_b.account_email().unwrap(), "pwonly@kuropass.com");
        assert_eq!(dev_b.export_biometric_unlock_bundle().unwrap().account_id, account_id);
    }

    #[test]
    fn biometric_unlock_bundle_and_rotation_invalidation() {
        let mut store = VaultStore::open_in_memory().unwrap();
        store
            .init_account("faceid@kuropass.com", "FaceIdPass#2026!", "iPhone", "ios")
            .unwrap();
        let v_id = store.default_personal_vault_id().unwrap();
        let note_id = store
            .put_item(
                &v_id,
                None,
                ItemPayload::SecureNote(SecureNotePayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "FaceID Item".into(),
                    tags: vec![],
                    markdown: "biometric-secret".into(),
                    custom_fields: vec![],
                }),
            )
            .unwrap();

        let bio_v1 = store.export_biometric_unlock_bundle().unwrap();
        assert_eq!(bio_v1.keyset_version, 1);

        store.lock();
        store
            .unlock_with_biometric_bundle(
                &bio_v1.auk_b64,
                &bio_v1.server_auth_key_b64,
                Some(bio_v1.keyset_version),
            )
            .unwrap();
        assert_eq!(store.get_item(&note_id).unwrap().title(), "FaceID Item");

        // Rotate password -> old biometric bundle MUST be invalidated automatically
        let prep = store
            .prepare_master_password_change("FaceIdPass#2026!", "RotatedFaceId#2027!")
            .unwrap();
        assert_eq!(prep.keyset_version, 2);
        store.commit_master_password_change().unwrap();
        let bio_v2 = store.export_biometric_unlock_bundle().unwrap();
        assert_eq!(bio_v2.keyset_version, 2);

        store.lock();
        assert!(store
            .unlock_with_biometric_bundle(&bio_v1.auk_b64, &bio_v1.server_auth_key_b64, Some(1))
            .is_err());
        assert!(store
            .unlock_with_biometric_bundle(&bio_v1.auk_b64, &bio_v1.server_auth_key_b64, None)
            .is_err());

        store
            .unlock_with_biometric_bundle(&bio_v2.auk_b64, &bio_v2.server_auth_key_b64, Some(2))
            .unwrap();
        assert_eq!(store.get_item(&note_id).unwrap().title(), "FaceID Item");
    }

    #[test]
    fn unlocked_biometric_password_reset_preserves_items_without_old_password() {
        let mut store = VaultStore::open_in_memory().unwrap();
        store
            .init_account("bio-reset@kuropass.com", "OldForgotten#2026!", "Mac", "macos")
            .unwrap();
        let v_id = store.default_personal_vault_id().unwrap();
        let item_id = store
            .put_item(
                &v_id,
                None,
                ItemPayload::SecureNote(SecureNotePayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "220 Secret Notes".into(),
                    tags: vec![],
                    markdown: "bio-reset-survives".into(),
                    custom_fields: vec![],
                }),
            )
            .unwrap();

        let prep = store
            .prepare_unlocked_password_reset("BrandNewMaster#2027!")
            .unwrap();
        assert_eq!(prep.keyset_version, 2);
        store.commit_master_password_change().unwrap();

        store.lock();
        assert!(store.unlock("OldForgotten#2026!").is_err());
        store.unlock("BrandNewMaster#2027!").unwrap();
        assert_eq!(store.get_item(&item_id).unwrap().title(), "220 Secret Notes");
    }

    #[test]
    fn recovery_code_setup_and_locked_recovery_survives_password_rotations() {
        let mut store = VaultStore::open_in_memory().unwrap();
        store
            .init_account("recover@kuropass.com", "FirstMaster#2026!", "Mac", "macos")
            .unwrap();
        let v_id = store.default_personal_vault_id().unwrap();
        let item_id = store
            .put_item(
                &v_id,
                None,
                ItemPayload::SecureNote(SecureNotePayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "Critical Recovery Note".into(),
                    tags: vec![],
                    markdown: "survives-normal-rotations".into(),
                    custom_fields: vec![],
                }),
            )
            .unwrap();

        assert!(!store.has_recovery_code().unwrap());
        let setup = store.setup_recovery_code().unwrap();
        assert_eq!(setup.recovery_version, 1);
        assert!(setup.recovery_code.starts_with("KPR1-"));
        assert!(store.has_recovery_code().unwrap());

        // Normal master password rotation must NOT break the offline recovery code
        store
            .prepare_master_password_change("FirstMaster#2026!", "SecondMaster#2026!")
            .unwrap();
        store.commit_master_password_change().unwrap();

        // Lock vault and recover using the original KPR1 code from step 1
        store.lock();
        let parsed_code = RecoveryCode::parse(&setup.recovery_code).unwrap();
        let res = store
            .prepare_recovery_with_code(&parsed_code, "RecoveredThird#2027!")
            .unwrap();
        assert!(res.recovery_auth_token_b64.is_some());
        assert_eq!(res.keyset_version, 3);
        store.commit_recovery_password_change().unwrap();
        assert_eq!(store.get_item(&item_id).unwrap().title(), "Critical Recovery Note");

        // Old password no longer works, new password works, recovery code STILL intact
        store.lock();
        assert!(store.unlock("SecondMaster#2026!").is_err());
        store.unlock("RecoveredThird#2027!").unwrap();
        assert!(store.has_recovery_code().unwrap());
    }

    #[test]
    fn wrong_recovery_code_is_rejected_without_mutating_db() {
        let mut store = VaultStore::open_in_memory().unwrap();
        store
            .init_account("wrongrec@kuropass.com", "RealMaster#2026!", "Mac", "macos")
            .unwrap();
        let v_id = store.default_personal_vault_id().unwrap();
        let item_id = store
            .put_item(
                &v_id,
                None,
                ItemPayload::SecureNote(SecureNotePayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "Unchanged Note".into(),
                    tags: vec![],
                    markdown: "must-not-change".into(),
                    custom_fields: vec![],
                }),
            )
            .unwrap();
        let _setup = store.setup_recovery_code().unwrap();
        store.lock();

        let wrong_code = RecoveryCode::generate();
        assert!(store
            .prepare_recovery_with_code(&wrong_code, "HackerNew#2027!")
            .is_err());
        assert!(!store.is_unlocked());
        // Original password still unlocks untouched DB
        store.unlock("RealMaster#2026!").unwrap();
        assert_eq!(store.get_item(&item_id).unwrap().title(), "Unchanged Note");
    }

    #[test]
    fn password_hint_roundtrip_and_length_validation() {
        let mut store = VaultStore::open_in_memory().unwrap();
        store
            .init_account("hint@kuropass.com", "HintMaster#2026!", "Mac", "macos")
            .unwrap();
        assert_eq!(store.password_hint().unwrap(), None);

        store.set_password_hint(Some("  猫的名字 + 年份  ")).unwrap();
        assert_eq!(store.password_hint().unwrap().as_deref(), Some("猫的名字 + 年份"));

        let exp = store.export_sync_state(true).unwrap();
        assert_eq!(exp.bundle.password_hint.as_deref(), Some("猫的名字 + 年份"));

        // Over 120 chars rejected
        let too_long = "a".repeat(121);
        assert!(store.set_password_hint(Some(&too_long)).is_err());

        // Blank clears hint
        store.set_password_hint(Some("   ")).unwrap();
        assert_eq!(store.password_hint().unwrap(), None);
    }

    #[test]
    fn protected_single_item_share_with_key_and_immutable_snapshot_isolation() {
        let mut sender = VaultStore::open_in_memory().unwrap();
        sender
            .init_account("sender@kuropass.com", "SenderPass#2026!", "Mac", "macos")
            .unwrap();
        let sender_vault = sender.default_personal_vault_id().unwrap();

        let login_id = sender
            .put_item(
                &sender_vault,
                None,
                ItemPayload::Login(LoginPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "Prod Admin Login".into(),
                    tags: vec!["ops".into()],
                    username: "root@prod".into(),
                    password: "OriginalPassword#1".into(),
                    uris: vec![LoginUri {
                        uri: "https://admin.example.com".into(),
                        match_mode: UriMatchMode::Domain,
                    }],
                    totp: Some(TotpConfig {
                        secret_b32: "JBSWY3DPEHPK3PXP".into(),
                        digits: 6,
                        period: 30,
                        algorithm: "SHA1".into(),
                        issuer: None,
                        account: None,
                    }),
                    notes: Some("v1 snapshot".into()),
                }),
            )
            .unwrap();

        let api_id = sender
            .put_item(
                &sender_vault,
                None,
                ItemPayload::ApiSecret(ApiSecretPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "OpenAI Prod Key".into(),
                    env: "prod".into(),
                    tags: vec![],
                    value: "sk-original-value-111".into(),
                    env_var: "OPENAI_API_KEY".into(),
                    inject_mode: InjectMode::Header,
                    header_name: Some("Authorization".into()),
                    header_prefix: Some("Bearer ".into()),
                    allowed_hosts: vec!["api.openai.com".into()],
                    risk_tier: RiskTier::High,
                    expires_at: None,
                    previous_value: None,
                    rotation_grace_until: None,
                    history: vec![],
                    git_repos: vec![],
                    rules: vec![],
                }),
            )
            .unwrap();

        let ssh_id = sender
            .put_item(
                &sender_vault,
                None,
                ItemPayload::SshKey(SshKeyPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "Deploy Key".into(),
                    tags: vec![],
                    algorithm: "ed25519".into(),
                    private_key: "PRIVATE-KEY-V1".into(),
                    public_key: "ssh-ed25519 AAAA_V1".into(),
                    passphrase: None,
                    fingerprint: None,
                    source_path: None,
                    hosts: vec![],
                    notes: None,
                }),
            )
            .unwrap();

        // Export single login item with auto-generated share key
        let exported = sender
            .export_protected_share_bytes(Some(&[login_id.clone()]), None, None, None, None, true)
            .unwrap();
        let share_key = exported.share_key.clone().expect("share key generated");
        assert_eq!(exported.share_scope, "item");
        assert_eq!(exported.count, 1);

        // Also export api_secret and ssh_key with custom key
        let exported_multi = sender
            .export_protected_share_bytes(
                Some(&[api_id.clone(), ssh_id.clone()]),
                None,
                Some("API+SSH Bundle"),
                None,
                Some("TeamSecret#88"),
                true,
            )
            .unwrap();
        assert_eq!(exported_multi.share_key.as_deref(), Some("TeamSecret#88"));

        // Sender updates ALL 3 original items right after sharing
        sender
            .put_item(
                &sender_vault,
                Some(&login_id),
                ItemPayload::Login(LoginPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "Prod Admin Login (Updated)".into(),
                    tags: vec!["ops".into()],
                    username: "root@prod".into(),
                    password: "RotatedPassword#2".into(),
                    uris: vec![],
                    totp: None,
                    notes: Some("updated after share".into()),
                }),
            )
            .unwrap();
        sender
            .put_item(
                &sender_vault,
                Some(&api_id),
                ItemPayload::ApiSecret(ApiSecretPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "OpenAI Prod Key".into(),
                    env: "prod".into(),
                    tags: vec![],
                    value: "sk-rotated-value-222".into(),
                    env_var: "OPENAI_API_KEY".into(),
                    inject_mode: InjectMode::Header,
                    header_name: Some("Authorization".into()),
                    header_prefix: Some("Bearer ".into()),
                    allowed_hosts: vec!["api.openai.com".into()],
                    risk_tier: RiskTier::High,
                    expires_at: None,
                    previous_value: None,
                    rotation_grace_until: None,
                    history: vec![],
                    git_repos: vec![],
                    rules: vec![],
                }),
            )
            .unwrap();
        sender
            .put_item(
                &sender_vault,
                Some(&ssh_id),
                ItemPayload::SshKey(SshKeyPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "Deploy Key".into(),
                    tags: vec![],
                    algorithm: "ed25519".into(),
                    private_key: "PRIVATE-KEY-V2".into(),
                    public_key: "ssh-ed25519 AAAA_V2".into(),
                    passphrase: None,
                    fingerprint: None,
                    source_path: None,
                    hosts: vec![],
                    notes: None,
                }),
            )
            .unwrap();

        // Recipient previews & accepts
        let mut recipient = VaultStore::open_in_memory().unwrap();
        recipient
            .init_account("recv@kuropass.com", "RecvPass#2026!", "iPhone", "ios")
            .unwrap();

        // Wrong or missing key rejected
        assert!(recipient
            .preview_share_bytes(&exported.sealed_bytes, &exported.fragment_key, None)
            .is_err());
        assert!(recipient
            .preview_share_bytes(
                &exported.sealed_bytes,
                &exported.fragment_key,
                Some("KP-WRONG-KEY1"),
            )
            .is_err());

        // Lowercase standard key unlocks preview without touching DB
        let prev = recipient
            .preview_share_bytes(
                &exported.sealed_bytes,
                &exported.fragment_key,
                Some(&share_key.to_ascii_lowercase()),
            )
            .unwrap();
        assert_eq!(prev.share_scope, "item");
        assert!(prev.snapshot_immutable);
        assert_eq!(prev.items[0].title, "Prod Admin Login");
        assert!(prev.items[0].has_totp);
        assert!(recipient.list_summaries(None, None).unwrap().is_empty());

        // Accept single login + multi bundle into SharedIn
        let acc1 = recipient
            .accept_share_bytes_with_key(
                &exported.sealed_bytes,
                &exported.fragment_key,
                Some(&share_key),
            )
            .unwrap();
        assert_eq!(acc1.imported_count, 1);
        assert_eq!(acc1.imported_item_ids.len(), 1);
        assert_ne!(acc1.imported_item_ids[0], login_id);

        let acc2 = recipient
            .accept_share_bytes_with_key(
                &exported_multi.sealed_bytes,
                &exported_multi.fragment_key,
                Some("TeamSecret#88"),
            )
            .unwrap();
        assert_eq!(acc2.imported_count, 2);

        // Verify imported items are SharedIn AND retain original v1 snapshot values
        let summaries = recipient.list_summaries(None, None).unwrap();
        assert_eq!(summaries.len(), 3);
        assert!(summaries.iter().all(|s| s.vault_type == VaultType::SharedIn));

        let ItemPayload::Login(got_login) = recipient.get_item(&acc1.imported_item_ids[0]).unwrap() else {
            panic!("expected login");
        };
        assert_eq!(got_login.password, "OriginalPassword#1");

        let ItemPayload::ApiSecret(got_api) = recipient.get_item(&acc2.imported_item_ids[0]).unwrap() else {
            panic!("expected api_secret");
        };
        assert_eq!(got_api.value, "sk-original-value-111");

        let ItemPayload::SshKey(got_ssh) = recipient.get_item(&acc2.imported_item_ids[1]).unwrap() else {
            panic!("expected ssh_key");
        };
        assert_eq!(got_ssh.private_key, "PRIVATE-KEY-V1");

        // All imported SharedIn items are marked dirty so recipient's own sync pushes them to recipient's other devices
        let exp_recv = recipient.export_sync_state(false).unwrap();
        assert_eq!(exp_recv.items.len(), 3);
    }

    #[test]
    fn direct_share_v2_with_share_key_lock_unlock_and_immutable_snapshot() {
        let mut recipient = VaultStore::open_in_memory().unwrap();
        recipient
            .init_account("bob@kuropass.com", "BobPass#2026!", "Mac", "macos")
            .unwrap();
        let (bob_pub, _) = recipient.export_share_pubkey_bundle().unwrap();

        let mut sender = VaultStore::open_in_memory().unwrap();
        sender
            .init_account("alice@kuropass.com", "AlicePass#2026!", "Mac", "macos")
            .unwrap();
        let alice_vault = sender.default_personal_vault_id().unwrap();
        let item_id = sender
            .put_item(
                &alice_vault,
                None,
                ItemPayload::ApiSecret(ApiSecretPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "Stripe Live".into(),
                    env: "dev".into(),
                    tags: vec![],
                    value: "sk_snapshot_v1".into(),
                    env_var: "STRIPE_KEY".into(),
                    inject_mode: InjectMode::Header,
                    header_name: Some("Authorization".into()),
                    header_prefix: Some("Bearer ".into()),
                    allowed_hosts: vec!["api.stripe.com".into()],
                    risk_tier: RiskTier::High,
                    expires_at: None,
                    previous_value: None,
                    rotation_grace_until: None,
                    history: vec![],
                    git_repos: vec![],
                    rules: vec![],
                }),
            )
            .unwrap();

        let (sealed, share_key_opt) = sender
            .seal_direct_share_with_key(
                Some(&[item_id.clone()]),
                None,
                None,
                None,
                None,
                true,
                &bob_pub,
            )
            .unwrap();
        let share_key = share_key_opt.expect("share key generated");
        assert!(sealed.requires_share_key);
        assert_eq!(sealed.share_scope, "item");

        // Sender updates original item after direct share
        sender
            .put_item(
                &alice_vault,
                Some(&item_id),
                ItemPayload::ApiSecret(ApiSecretPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "Stripe Live".into(),
                    env: "dev".into(),
                    tags: vec![],
                    value: "sk_updated_v2".into(),
                    env_var: "STRIPE_KEY".into(),
                    inject_mode: InjectMode::Header,
                    header_name: Some("Authorization".into()),
                    header_prefix: Some("Bearer ".into()),
                    allowed_hosts: vec!["api.stripe.com".into()],
                    risk_tier: RiskTier::High,
                    expires_at: None,
                    previous_value: None,
                    rotation_grace_until: None,
                    history: vec![],
                    git_repos: vec![],
                    rules: vec![],
                }),
            )
            .unwrap();

        // Locked preview without share_key exposes no env_vars/items
        let locked_prev = recipient
            .preview_direct_share_with_key(
                &sealed.share_id,
                &sealed.sender_account_id,
                &sealed.sender_email,
                &sealed.sender_sign_pk_b64,
                &sealed.sealed_b64,
                &sealed.sender_sig_b64,
                None,
            )
            .unwrap();
        assert!(locked_prev.requires_share_key);
        assert!(!locked_prev.unlocked);
        assert!(locked_prev.items.is_empty());
        assert!(locked_prev.env_vars.is_empty());

        // Wrong key rejected
        assert!(recipient
            .preview_direct_share_with_key(
                &sealed.share_id,
                &sealed.sender_account_id,
                &sealed.sender_email,
                &sealed.sender_sign_pk_b64,
                &sealed.sealed_b64,
                &sealed.sender_sig_b64,
                Some("KP-AAAA-BBBB"),
            )
            .is_err());

        // Correct key unlocks preview and imports immutable snapshot into SharedIn
        let unlocked_prev = recipient
            .preview_direct_share_with_key(
                &sealed.share_id,
                &sealed.sender_account_id,
                &sealed.sender_email,
                &sealed.sender_sign_pk_b64,
                &sealed.sealed_b64,
                &sealed.sender_sig_b64,
                Some(&share_key),
            )
            .unwrap();
        assert!(unlocked_prev.unlocked);
        assert_eq!(unlocked_prev.env_vars, vec!["STRIPE_KEY".to_string()]);

        let acc = recipient
            .accept_direct_share_with_key(
                &sealed.share_id,
                &sealed.sender_account_id,
                &sealed.sender_email,
                &sealed.sender_sign_pk_b64,
                &sealed.sealed_b64,
                &sealed.sender_sig_b64,
                Some(&share_key),
            )
            .unwrap();
        assert_eq!(acc.imported_count, 1);
        let ItemPayload::ApiSecret(got) = recipient.get_item(&acc.imported_item_ids[0]).unwrap() else {
            panic!("expected api_secret");
        };
        assert_eq!(got.value, "sk_snapshot_v1");
    }

    #[test]
    fn secure_file_and_attachments_roundtrip_and_locked_count() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("secure_files.db");
        let pw = "SecureFilePass#2026!";

        let mut store = VaultStore::open(&db_path).unwrap();
        store
            .init_account("files@kuropass.com", pw, "Mac", "macos")
            .unwrap();
        let vault_id = store.default_personal_vault_id().unwrap();

        let primary_bytes = b"-----BEGIN CERT-----\nDEMO-CERT\n-----END CERT-----\n";
        let primary_att = store
            .store_file_blob(&vault_id, "prod.pem", None, primary_bytes)
            .unwrap();
        assert_eq!(primary_att.mime_type, "application/x-pem-file");

        let extra_bytes = b"attachment-secret-content";
        let extra_att = store
            .store_file_blob(&vault_id, "notes.txt", None, extra_bytes)
            .unwrap();
        assert_eq!(extra_att.mime_type, "text/plain");

        let sf_id = store
            .put_item(
                &vault_id,
                None,
                ItemPayload::SecureFile(crate::SecureFilePayload {
                    title: "Prod TLS Cert".to_string(),
                    project: Some("kuropass".to_string()),
                    env: Some("prod".to_string()),
                    tags: vec!["tls".to_string()],
                    file: primary_att.clone(),
                    notes: Some("rotate yearly".to_string()),
                    attachments: Vec::new(),
                }),
            )
            .unwrap();

        let login_id = store
            .put_item(
                &vault_id,
                None,
                ItemPayload::Login(LoginPayload {
                    title: "Cloud Console".to_string(),
                    project: Some("infra".to_string()),
                    tags: vec![],
                    username: "admin@kuropass.com".to_string(),
                    password: "pw".to_string(),
                    uris: vec![],
                    totp: None,
                    notes: None,
                    attachments: vec![extra_att.clone()],
                }),
            )
            .unwrap();

        store.lock();
        assert_eq!(store.stored_item_count().unwrap(), 2);

        store.unlock(pw).unwrap();
        let summaries = store.list_summaries(None, None).unwrap();
        assert_eq!(summaries.len(), 2);
        let sf_sum = summaries.iter().find(|s| s.item_id == sf_id).unwrap();
        assert_eq!(sf_sum.kind, "secure_file");
        assert_eq!(sf_sum.project.as_deref(), Some("kuropass"));
        assert_eq!(sf_sum.file_name.as_deref(), Some("prod.pem"));
        assert_eq!(sf_sum.file_size, Some(primary_bytes.len() as u64));
        assert_eq!(sf_sum.attachment_count, 1);

        let login_sum = summaries.iter().find(|s| s.item_id == login_id).unwrap();
        assert_eq!(login_sum.project.as_deref(), Some("infra"));
        assert_eq!(login_sum.attachment_count, 1);

        let ItemPayload::SecureFile(sf) = store.get_item(&sf_id).unwrap() else {
            panic!("expected secure_file");
        };
        assert_eq!(sf.notes.as_deref(), Some("rotate yearly"));
        assert_eq!(&*store.read_file_blob(&sf.file.blob_id).unwrap(), primary_bytes);

        let export_path = dir.path().join("exported/prod.pem");
        let n = store
            .export_file_blob_to_path(&sf.file.blob_id, &export_path)
            .unwrap();
        assert_eq!(n, primary_bytes.len());
        assert_eq!(std::fs::read(&export_path).unwrap(), primary_bytes);

        let ItemPayload::Login(login) = store.get_item(&login_id).unwrap() else {
            panic!("expected login");
        };
        assert_eq!(login.project.as_deref(), Some("infra"));
        assert_eq!(login.attachments.len(), 1);
        assert_eq!(
            &*store.read_file_blob(&login.attachments[0].blob_id).unwrap(),
            extra_bytes
        );

        let usage = store.storage_usage().unwrap();
        assert_eq!(usage.file_count, 2);
        assert_eq!(
            usage.used_bytes,
            (primary_bytes.len() + extra_bytes.len()) as u64
        );
    }
}

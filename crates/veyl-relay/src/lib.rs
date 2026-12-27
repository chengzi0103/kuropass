use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, Request as AxumRequest, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::Rng;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;
use uuid::Uuid;
use veyl_crypto::{verify_ed25519, SecretBytes32};
use veyl_store::{
    direct_share_sig_message, verify_account_pubkey_bundle, AccountSharePubkeyBundle,
    SyncAccountBundle, SyncItemRecord, SyncVaultRecord, MAX_FILE_BYTES, MAX_TOTAL_FILE_BYTES,
};

pub mod entitlement;
pub mod mailer;
pub mod policy;

pub use entitlement::{
    EntitlementEvalState, EntitlementPayload, EntitlementQuotas, EntitlementTier,
    SignedEntitlementPassport, DEFAULT_GRACE_PERIOD_SEC, ENTITLEMENT_SCHEMA_V1,
};
pub use mailer::{MailProvider, MailerConfig, RelayMailer, SecurityMailEvent};
pub use policy::{
    BoxFuture, QuotaCheckError, QuotaPolicy, QuotaRejectCode, RelayDeviceRecord, RelayQuotaLimits,
    UnlimitedSelfHostPolicy,
};

pub const MAX_SHARE_PAYLOAD_B64_BYTES: usize = 64 * 1024 * 1024;
const MAX_SHARE_BODY_BYTES: usize = 68 * 1024 * 1024;
const MAX_SYNC_PUSH_BODY_BYTES: usize = 32 * 1024 * 1024;

pub struct RelayStore {
    conn: Connection,
}

impl RelayStore {
    pub fn open(db_path: &Path) -> Result<Self, String> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let conn = Connection::open(db_path).map_err(|e| e.to_string())?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), String> {
        self.conn
            .execute_batch(
                r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS relay_accounts (
                account_id          TEXT PRIMARY KEY,
                email               TEXT NOT NULL UNIQUE,
                auth_hash           BLOB NOT NULL,
                account_salt_b64    TEXT NOT NULL,
                kdf_params_json     TEXT NOT NULL,
                keyset_version      INTEGER NOT NULL,
                encrypted_keyset_b64 TEXT NOT NULL,
                updated_at          INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS relay_vaults (
                vault_id            TEXT PRIMARY KEY,
                account_id          TEXT NOT NULL,
                vault_type          TEXT NOT NULL,
                source_account_id   TEXT,
                share_role          TEXT,
                expires_at          INTEGER,
                wrapped_vault_key_b64 TEXT NOT NULL,
                encrypted_meta_b64  TEXT NOT NULL,
                server_revision     INTEGER NOT NULL,
                updated_at          INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS relay_items (
                server_seq          INTEGER PRIMARY KEY AUTOINCREMENT,
                item_id             TEXT NOT NULL,
                account_id          TEXT NOT NULL,
                vault_id            TEXT NOT NULL,
                revision            INTEGER NOT NULL,
                crypto_version      INTEGER NOT NULL,
                nonce_b64           TEXT NOT NULL,
                ciphertext_b64      TEXT NOT NULL,
                deleted             INTEGER NOT NULL DEFAULT 0,
                updated_at          INTEGER NOT NULL,
                UNIQUE(account_id, item_id)
            );
            CREATE INDEX IF NOT EXISTS idx_relay_items_acct_seq ON relay_items(account_id, server_seq);

            CREATE TABLE IF NOT EXISTS relay_email_codes (
                code_id      TEXT PRIMARY KEY,
                email        TEXT NOT NULL,
                purpose      TEXT NOT NULL,
                code_hash    BLOB NOT NULL,
                attempts     INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL DEFAULT 5,
                expires_at   INTEGER NOT NULL,
                consumed     INTEGER NOT NULL DEFAULT 0,
                created_at   INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_relay_codes_email_purpose ON relay_email_codes(email, purpose, created_at);

            CREATE TABLE IF NOT EXISTS relay_account_keys (
                account_id          TEXT PRIMARY KEY,
                email               TEXT NOT NULL UNIQUE,
                enc_public_key_b64  TEXT NOT NULL,
                sign_public_key_b64 TEXT NOT NULL,
                key_proof_sig_b64   TEXT NOT NULL,
                updated_at          INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS relay_direct_shares (
                share_id             TEXT PRIMARY KEY,
                sender_account_id    TEXT NOT NULL,
                sender_email         TEXT NOT NULL,
                sender_sign_pk_b64   TEXT NOT NULL,
                recipient_account_id TEXT NOT NULL,
                sealed_b64           TEXT NOT NULL,
                sender_sig_b64       TEXT NOT NULL,
                created_at           INTEGER NOT NULL,
                expires_at           INTEGER,
                consumed             INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_relay_direct_shares_recipient
                ON relay_direct_shares(recipient_account_id, consumed, created_at);

            CREATE TABLE IF NOT EXISTS relay_share_drops (
                share_id           TEXT PRIMARY KEY,
                creator_account_id TEXT NOT NULL,
                sealed_b64         TEXT NOT NULL,
                remaining_claims   INTEGER NOT NULL,
                created_at         INTEGER NOT NULL,
                expires_at         INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS relay_file_blobs (
                account_id          TEXT NOT NULL REFERENCES relay_accounts(account_id) ON DELETE CASCADE,
                blob_id             TEXT NOT NULL,
                vault_id            TEXT NOT NULL,
                crypto_version      INTEGER NOT NULL DEFAULT 1,
                nonce_b64           TEXT NOT NULL,
                ciphertext_b64      TEXT NOT NULL,
                size_bytes          INTEGER NOT NULL,
                updated_at          INTEGER NOT NULL,
                PRIMARY KEY(account_id, blob_id)
            );
            CREATE INDEX IF NOT EXISTS idx_relay_file_blobs_acct ON relay_file_blobs(account_id);

            CREATE TABLE IF NOT EXISTS relay_devices (
                device_id          TEXT NOT NULL,
                account_id         TEXT NOT NULL,
                device_name        TEXT NOT NULL,
                platform           TEXT NOT NULL,
                revoked            INTEGER NOT NULL DEFAULT 0,
                last_seen_at       INTEGER NOT NULL,
                created_at         INTEGER NOT NULL,
                PRIMARY KEY (account_id, device_id)
            );
            CREATE INDEX IF NOT EXISTS idx_relay_devices_active
                ON relay_devices(account_id, revoked, last_seen_at);

            CREATE TABLE IF NOT EXISTS relay_device_revokes (
                revoke_id          TEXT PRIMARY KEY,
                account_id         TEXT NOT NULL,
                device_id          TEXT NOT NULL,
                device_name        TEXT NOT NULL,
                platform           TEXT NOT NULL,
                revoked_at         INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_relay_device_revokes_acct_ts
                ON relay_device_revokes(account_id, revoked_at);
            "#,
            )
            .map_err(|e| e.to_string())?;
        for ddl in [
            "ALTER TABLE relay_accounts ADD COLUMN recovery_salt_b64 TEXT",
            "ALTER TABLE relay_accounts ADD COLUMN recovery_version INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE relay_accounts ADD COLUMN recovery_encrypted_keyset_b64 TEXT",
            "ALTER TABLE relay_accounts ADD COLUMN recovery_auth_hash BLOB",
            "ALTER TABLE relay_accounts ADD COLUMN password_hint TEXT",
        ] {
            let _ = self.conn.execute(ddl, []);
        }
        Ok(())
    }

    pub fn raw_connection(&self) -> &Connection {
        &self.conn
    }

    fn stored_auth_hash(&self, account_id: &str) -> Result<Vec<u8>, (StatusCode, String)> {
        let stored: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT auth_hash FROM relay_accounts WHERE account_id = ?1",
                params![account_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        stored.ok_or((StatusCode::UNAUTHORIZED, "account not found on relay".into()))
    }

    fn upgrade_auth_hash(&self, account_id: &str, new_hash: &[u8]) {
        let _ = self.conn.execute(
            "UPDATE relay_accounts SET auth_hash = ?1 WHERE account_id = ?2",
            params![new_hash, account_id],
        );
    }

    fn hash_email_code(email_norm: &str, purpose: &str, code: &str) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"veyl:v1:otp|");
        h.update(email_norm.as_bytes());
        h.update(b"|");
        h.update(purpose.as_bytes());
        h.update(b"|");
        h.update(code.trim().as_bytes());
        h.finalize().into()
    }

    pub fn issue_email_code(
        &self,
        email_norm: &str,
        purpose: &str,
        cooldown_sec: i64,
        ttl_sec: i64,
    ) -> Result<(String, String), (StatusCode, Value)> {
        const MAX_EMAIL_CODES_PER_HOUR: i64 = 10;

        let now = now_unix();
        let _ = self.conn.execute(
            "DELETE FROM relay_email_codes WHERE expires_at < ?1 AND created_at < ?2",
            params![now - 86400, now - 86400],
        );

        let last_created: Option<i64> = self
            .conn
            .query_row(
                "SELECT MAX(created_at) FROM relay_email_codes WHERE email = ?1 AND purpose = ?2",
                params![email_norm, purpose],
                |r| r.get(0),
            )
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, json!({ "ok": false, "error": e.to_string() })))?;

        if let Some(last) = last_created {
            let elapsed = now - last;
            if elapsed < cooldown_sec {
                let retry_after = (cooldown_sec - elapsed).max(1);
                return Err((
                    StatusCode::TOO_MANY_REQUESTS,
                    json!({
                        "ok": false,
                        "error": format!("验证码发送过于频繁，请 {retry_after} 秒后再试"),
                        "retry_after_sec": retry_after,
                    }),
                ));
            }
        }

        let hourly_count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM relay_email_codes WHERE email = ?1 AND created_at > ?2",
                params![email_norm, now - 3600],
                |r| r.get(0),
            )
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, json!({ "ok": false, "error": e.to_string() })))?;
        if hourly_count >= MAX_EMAIL_CODES_PER_HOUR {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                json!({
                    "ok": false,
                    "error": "该邮箱请求验证码过于频繁，请稍后再试",
                }),
            ));
        }

        let n: u32 = rand::rngs::OsRng.gen_range(0..1_000_000);
        let code = format!("{n:06}");
        let code_hash = Self::hash_email_code(email_norm, purpose, &code);
        let code_id = Uuid::now_v7().to_string();

        let _ = self.conn.execute(
            "UPDATE relay_email_codes SET consumed = 1 WHERE email = ?1 AND purpose = ?2 AND consumed = 0",
            params![email_norm, purpose],
        );
        self.conn
            .execute(
                "INSERT INTO relay_email_codes (code_id, email, purpose, code_hash, attempts, max_attempts, expires_at, consumed, created_at)
                 VALUES (?1, ?2, ?3, ?4, 0, 5, ?5, 0, ?6)",
                params![
                    code_id,
                    email_norm,
                    purpose,
                    code_hash.as_slice(),
                    now + ttl_sec,
                    now
                ],
            )
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, json!({ "ok": false, "error": e.to_string() })))?;

        Ok((code_id, code))
    }

    fn invalidate_email_code(&self, code_id: &str) {
        let _ = self
            .conn
            .execute("DELETE FROM relay_email_codes WHERE code_id = ?1", params![code_id]);
    }

    fn verify_and_consume_email_code(
        &self,
        email_norm: &str,
        purpose: &str,
        code: &str,
    ) -> Result<(), (StatusCode, String)> {
        let clean = code.trim();
        if clean.len() != 6 || !clean.bytes().all(|b| b.is_ascii_digit()) {
            return Err((StatusCode::BAD_REQUEST, "请输入 6 位数字邮箱验证码".into()));
        }

        let row: Option<(String, Vec<u8>, i64, i64, i64)> = self
            .conn
            .query_row(
                "SELECT code_id, code_hash, attempts, max_attempts, expires_at
                 FROM relay_email_codes
                 WHERE email = ?1 AND purpose = ?2 AND consumed = 0
                 ORDER BY created_at DESC LIMIT 1",
                params![email_norm, purpose],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

        let Some((code_id, code_hash, attempts, max_attempts, expires_at)) = row else {
            return Err((StatusCode::BAD_REQUEST, "请先获取邮箱验证码".into()));
        };

        let now = now_unix();
        if now > expires_at {
            let _ = self.conn.execute(
                "UPDATE relay_email_codes SET consumed = 1 WHERE code_id = ?1",
                params![code_id],
            );
            return Err((StatusCode::BAD_REQUEST, "验证码已过期，请重新获取".into()));
        }
        if attempts >= max_attempts {
            let _ = self.conn.execute(
                "UPDATE relay_email_codes SET consumed = 1 WHERE code_id = ?1",
                params![code_id],
            );
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                "验证码错误次数过多，请重新获取".into(),
            ));
        }

        let cand = Self::hash_email_code(email_norm, purpose, clean);
        if code_hash.len() != 32 || code_hash.ct_eq(&cand).unwrap_u8() != 1 {
            let next_attempts = attempts + 1;
            let exhausted = next_attempts >= max_attempts;
            let _ = self.conn.execute(
                "UPDATE relay_email_codes
                 SET attempts = ?1, consumed = CASE WHEN ?2 THEN 1 ELSE consumed END
                 WHERE code_id = ?3",
                params![next_attempts, exhausted, code_id],
            );
            if exhausted {
                return Err((
                    StatusCode::TOO_MANY_REQUESTS,
                    "验证码错误次数过多，请重新获取".into(),
                ));
            }
            return Err((StatusCode::BAD_REQUEST, "邮箱验证码不正确".into()));
        }

        self.conn
            .execute(
                "UPDATE relay_email_codes SET consumed = 1 WHERE code_id = ?1",
                params![code_id],
            )
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        Ok(())
    }

    pub fn account_email(&self, account_id: &str) -> Result<Option<String>, (StatusCode, String)> {
        self.conn
            .query_row(
                "SELECT email FROM relay_accounts WHERE account_id = ?1",
                params![account_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
    }

    fn current_cursor(&self, account_id: &str) -> Result<i64, String> {
        self.conn
            .query_row(
                "SELECT COALESCE(MAX(server_seq), 0) FROM relay_items WHERE account_id = ?1",
                params![account_id],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())
    }

    fn list_vaults(&self, account_id: &str) -> Result<Vec<SyncVaultRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT vault_id, account_id, vault_type, source_account_id, share_role, expires_at, wrapped_vault_key_b64, encrypted_meta_b64, server_revision, updated_at
                 FROM relay_vaults WHERE account_id = ?1",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![account_id], |r| {
                Ok(SyncVaultRecord {
                    vault_id: r.get(0)?,
                    account_id: r.get(1)?,
                    vault_type: r.get(2)?,
                    source_account_id: r.get(3)?,
                    share_role: r.get(4)?,
                    expires_at: r.get(5)?,
                    wrapped_vault_key_b64: r.get(6)?,
                    encrypted_meta_b64: r.get(7)?,
                    server_revision: r.get(8)?,
                    updated_at: r.get(9)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    fn list_items_since(&self, account_id: &str, since_seq: i64) -> Result<Vec<SyncItemRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT item_id, vault_id, revision, crypto_version, nonce_b64, ciphertext_b64, deleted, server_seq, updated_at
                 FROM relay_items WHERE account_id = ?1 AND server_seq > ?2 ORDER BY server_seq ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![account_id, since_seq], |r| {
                let del: i64 = r.get(6)?;
                Ok(SyncItemRecord {
                    item_id: r.get(0)?,
                    vault_id: r.get(1)?,
                    revision: r.get(2)?,
                    crypto_version: r.get(3)?,
                    nonce_b64: r.get(4)?,
                    ciphertext_b64: r.get(5)?,
                    deleted: del != 0,
                    server_seq: Some(r.get(7)?),
                    updated_at: r.get(8)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    fn upsert_vault(&self, account_id: &str, v: &SyncVaultRecord) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO relay_vaults (vault_id, account_id, vault_type, source_account_id, share_role, expires_at, wrapped_vault_key_b64, encrypted_meta_b64, server_revision, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(vault_id) DO UPDATE SET
                   wrapped_vault_key_b64 = excluded.wrapped_vault_key_b64,
                   encrypted_meta_b64 = excluded.encrypted_meta_b64,
                   server_revision = excluded.server_revision,
                   updated_at = excluded.updated_at",
                params![
                    v.vault_id,
                    account_id,
                    v.vault_type,
                    v.source_account_id,
                    v.share_role,
                    v.expires_at,
                    v.wrapped_vault_key_b64,
                    v.encrypted_meta_b64,
                    v.server_revision,
                    v.updated_at
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    fn upsert_item_monotonic(&self, account_id: &str, item: &SyncItemRecord) -> Result<(), String> {
        // Delete + insert ensures SQLite AUTOINCREMENT assigns a strictly higher server_seq
        // so clients polling `?since=cursor` receive both creates, updates, and tombstones.
        self.conn
            .execute(
                "DELETE FROM relay_items WHERE account_id = ?1 AND item_id = ?2",
                params![account_id, item.item_id],
            )
            .map_err(|e| e.to_string())?;
        self.conn
            .execute(
                "INSERT INTO relay_items (item_id, account_id, vault_id, revision, crypto_version, nonce_b64, ciphertext_b64, deleted, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    item.item_id,
                    account_id,
                    item.vault_id,
                    item.revision,
                    item.crypto_version,
                    item.nonce_b64,
                    item.ciphertext_b64,
                    if item.deleted { 1 } else { 0 },
                    item.updated_at
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_active_devices(&self, account_id: &str) -> Result<Vec<RelayDeviceRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT device_id, device_name, platform, last_seen_at, created_at
                 FROM relay_devices
                 WHERE account_id = ?1 AND revoked = 0
                 ORDER BY last_seen_at DESC, created_at ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![account_id], |r| {
                Ok(RelayDeviceRecord {
                    device_id: r.get(0)?,
                    device_name: r.get(1)?,
                    platform: r.get(2)?,
                    last_seen_at: r.get(3)?,
                    created_at: r.get(4)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn upsert_device(
        &self,
        account_id: &str,
        device_id: &str,
        device_name: &str,
        platform: &str,
        now: i64,
    ) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO relay_devices (device_id, account_id, device_name, platform, revoked, last_seen_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, 0, ?5, ?5)
                 ON CONFLICT(account_id, device_id) DO UPDATE SET
                   device_name = excluded.device_name,
                   platform = excluded.platform,
                   revoked = 0,
                   last_seen_at = excluded.last_seen_at",
                params![device_id, account_id, device_name, platform, now],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_active_device(
        &self,
        account_id: &str,
        device_id: &str,
    ) -> Result<Option<RelayDeviceRecord>, String> {
        self.conn
            .query_row(
                "SELECT device_id, device_name, platform, last_seen_at, created_at
                 FROM relay_devices
                 WHERE account_id = ?1 AND device_id = ?2 AND revoked = 0",
                params![account_id, device_id],
                |r| {
                    Ok(RelayDeviceRecord {
                        device_id: r.get(0)?,
                        device_name: r.get(1)?,
                        platform: r.get(2)?,
                        last_seen_at: r.get(3)?,
                        created_at: r.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(|e| e.to_string())
    }

    pub fn count_device_revokes_since(
        &self,
        account_id: &str,
        since_unix: i64,
    ) -> Result<u32, String> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM relay_device_revokes
                 WHERE account_id = ?1 AND revoked_at >= ?2",
                params![account_id, since_unix],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        Ok(u32::try_from(count.max(0)).unwrap_or(u32::MAX))
    }

    pub fn revoke_device_with_audit(
        &self,
        account_id: &str,
        device_id: &str,
        now: i64,
    ) -> Result<Option<RelayDeviceRecord>, String> {
        let Some(dev) = self.get_active_device(account_id, device_id)? else {
            return Ok(None);
        };
        let changed = self
            .conn
            .execute(
                "UPDATE relay_devices SET revoked = 1 WHERE account_id = ?1 AND device_id = ?2 AND revoked = 0",
                params![account_id, device_id],
            )
            .map_err(|e| e.to_string())?;
        if changed == 0 {
            return Ok(None);
        }
        let revoke_id = uuid::Uuid::now_v7().to_string();
        self.conn
            .execute(
                "INSERT INTO relay_device_revokes (revoke_id, account_id, device_id, device_name, platform, revoked_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    revoke_id,
                    account_id,
                    dev.device_id,
                    dev.device_name,
                    dev.platform,
                    now
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(Some(dev))
    }

    pub fn revoke_device(&self, account_id: &str, device_id: &str) -> Result<bool, String> {
        Ok(self
            .revoke_device_with_audit(account_id, device_id, now_unix())?
            .is_some())
    }

    pub fn account_storage_bytes(&self, account_id: &str) -> Result<u64, String> {
        let total: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(SUM(LENGTH(ciphertext_b64)), 0)
                 FROM relay_items
                 WHERE account_id = ?1 AND deleted = 0",
                params![account_id],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        Ok(total.max(0) as u64)
    }

    pub fn projected_storage_bytes(
        &self,
        account_id: &str,
        incoming: &[SyncItemRecord],
    ) -> Result<(u64, u64), String> {
        let current = self.account_storage_bytes(account_id)?;
        let mut delta: i64 = 0;
        let mut seen: HashMap<&str, u64> = HashMap::new();
        for item in incoming {
            let prev_len = if let Some(&cached) = seen.get(item.item_id.as_str()) {
                cached
            } else {
                let existing: Option<(i64, i64)> = self
                    .conn
                    .query_row(
                        "SELECT deleted, LENGTH(ciphertext_b64) FROM relay_items WHERE account_id = ?1 AND item_id = ?2",
                        params![account_id, item.item_id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(|e| e.to_string())?;
                match existing {
                    Some((0, len)) => len.max(0) as u64,
                    _ => 0,
                }
            };
            let next_len = if item.deleted {
                0
            } else {
                item.ciphertext_b64.len() as u64
            };
            delta += next_len as i64 - prev_len as i64;
            seen.insert(item.item_id.as_str(), next_len);
        }
        let projected = (current as i64 + delta).max(0) as u64;
        Ok((current, projected))
    }
}

pub struct RelayState {
    pub store: Mutex<RelayStore>,
    pub mailer: Arc<RelayMailer>,
    pub require_email_verification: bool,
    pub quota_policy: Arc<dyn QuotaPolicy>,
}

impl RelayState {
    pub fn new(store: RelayStore) -> Arc<Self> {
        Self::with_mailer(store, RelayMailer::disabled())
    }

    pub fn with_mailer(store: RelayStore, mailer: RelayMailer) -> Arc<Self> {
        let require_email_verification = env_bool("KUROPASS_REQUIRE_EMAIL_VERIFICATION")
            .unwrap_or_else(|| mailer.is_enabled());
        Self::with_options(store, mailer, require_email_verification)
    }

    pub fn with_options(
        store: RelayStore,
        mailer: RelayMailer,
        require_email_verification: bool,
    ) -> Arc<Self> {
        Self::with_policy(
            store,
            mailer,
            require_email_verification,
            Arc::new(UnlimitedSelfHostPolicy),
        )
    }

    pub fn with_policy(
        store: RelayStore,
        mailer: RelayMailer,
        require_email_verification: bool,
        quota_policy: Arc<dyn QuotaPolicy>,
    ) -> Arc<Self> {
        Arc::new(Self {
            store: Mutex::new(store),
            mailer: Arc::new(mailer),
            require_email_verification,
            quota_policy,
        })
    }
}

fn env_bool(name: &str) -> Option<bool> {
    std::env::var(name).ok().and_then(|v| {
        match v.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" => Some(false),
            _ => None,
        }
    })
}

fn decode_server_auth_key(token_b64: &str) -> Result<SecretBytes32, (StatusCode, String)> {
    let raw = STANDARD
        .decode(token_b64.trim())
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid auth_token_b64".into()))?;
    SecretBytes32::from_slice(&raw)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid auth_token_b64 length".into()))
}

async fn hash_auth_token_argon2(token_b64: String) -> Result<Vec<u8>, (StatusCode, String)> {
    let key = decode_server_auth_key(&token_b64)?;
    tokio::task::spawn_blocking(move || veyl_crypto::hash_server_auth_key(&key))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map(|phc| phc.into_bytes())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn verify_auth_hash_nonblocking(
    stored: Vec<u8>,
    token_b64: String,
) -> Result<(bool, bool), (StatusCode, String)> {
    let raw = STANDARD
        .decode(token_b64.trim())
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid auth_token_b64".into()))?;
    if stored.starts_with(b"$argon2") {
        let key = SecretBytes32::from_slice(&raw)
            .map_err(|_| (StatusCode::BAD_REQUEST, "invalid auth_token_b64 length".into()))?;
        let phc = String::from_utf8(stored)
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "corrupt auth hash".into()))?;
        let ok = tokio::task::spawn_blocking(move || veyl_crypto::verify_server_auth_key(&key, &phc))
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        Ok((ok, false))
    } else if stored.len() == 32 {
        let legacy: [u8; 32] = Sha256::digest(&raw).into();
        let ok = stored.ct_eq(&legacy).unwrap_u8() == 1;
        Ok((ok, ok))
    } else {
        Ok((false, false))
    }
}

pub async fn authenticate_account(
    state: &Arc<RelayState>,
    account_id: &str,
    token_b64: &str,
) -> Result<(), (StatusCode, String)> {
    let stored = {
        let store = state.store.lock().await;
        store.stored_auth_hash(account_id)?
    };
    let (ok, needs_upgrade) = verify_auth_hash_nonblocking(stored, token_b64.to_string()).await?;
    if !ok {
        return Err((StatusCode::UNAUTHORIZED, "invalid sync credentials".into()));
    }
    if needs_upgrade {
        if let Ok(upgraded) = hash_auth_token_argon2(token_b64.to_string()).await {
            let store = state.store.lock().await;
            store.upgrade_auth_hash(account_id, &upgraded);
        }
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct SendCodeRequest {
    pub email: String,
    pub purpose: String,
}

#[derive(Deserialize)]
pub struct RegisterRequest {
    pub bundle: SyncAccountBundle,
    pub auth_token_b64: String,
    #[serde(default)]
    pub verification_code: Option<String>,
    #[serde(default)]
    pub vaults: Vec<SyncVaultRecord>,
    #[serde(default)]
    pub items: Vec<SyncItemRecord>,
}

#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    pub new_auth_token_b64: String,
    pub bundle: SyncAccountBundle,
}

#[derive(Deserialize, Default)]
pub struct RevokeDeviceRequest {
    #[serde(default)]
    pub verification_code: Option<String>,
}

#[derive(Deserialize)]
pub struct ResetAccountRequest {
    pub email: String,
    pub verification_code: String,
    #[serde(default)]
    pub confirm_erase: bool,
}

#[derive(Deserialize)]
pub struct BootstrapRequest {
    pub bundle: SyncAccountBundle,
    pub auth_token_b64: String,
    #[serde(default)]
    pub vaults: Vec<SyncVaultRecord>,
    #[serde(default)]
    pub items: Vec<SyncItemRecord>,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
}

#[derive(Deserialize)]
pub struct PreloginRequest {
    pub email: String,
}

#[derive(Deserialize)]
pub struct SetHintRequest {
    #[serde(default)]
    pub password_hint: Option<String>,
}

#[derive(Deserialize)]
pub struct RecoverySetupRequest {
    pub recovery_salt_b64: String,
    pub recovery_version: u32,
    pub recovery_encrypted_keyset_b64: String,
    pub recovery_auth_token_b64: String,
}

#[derive(Deserialize)]
pub struct RecoveryFetchRequest {
    pub email: String,
    pub recovery_auth_token_b64: String,
}

#[derive(Deserialize)]
pub struct RecoverAccountRequest {
    pub email: String,
    pub recovery_auth_token_b64: String,
    pub new_auth_token_b64: String,
    pub bundle: SyncAccountBundle,
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub auth_token_b64: String,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
}

#[derive(Deserialize)]
pub struct PushItemEnvelope {
    pub item: SyncItemRecord,
    #[serde(default)]
    pub expected_base_revision: Option<u64>,
}

#[derive(Deserialize)]
pub struct PushRequest {
    #[serde(default)]
    pub vaults: Vec<SyncVaultRecord>,
    #[serde(default)]
    pub items: Vec<PushItemEnvelope>,
}

#[derive(Deserialize)]
pub struct PullQuery {
    #[serde(default)]
    pub since: i64,
}

#[derive(Serialize, Deserialize)]
pub struct PushResponse {
    pub ok: bool,
    pub accepted: Vec<(String, u64)>,
    pub conflicts: Vec<SyncItemRecord>,
    pub cursor: i64,
}

pub fn err_resp(status: StatusCode, msg: String) -> Response {
    (status, Json(json!({ "ok": false, "error": msg }))).into_response()
}

pub fn extract_auth_headers(headers: &HeaderMap) -> Result<(String, String), (StatusCode, String)> {
    let acct = headers
        .get("x-veyl-account")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or((StatusCode::UNAUTHORIZED, "missing X-Veyl-Account".into()))?
        .to_string();
    let token = headers
        .get("x-veyl-auth")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or((StatusCode::UNAUTHORIZED, "missing X-Veyl-Auth".into()))?
        .to_string();
    Ok((acct, token))
}

fn extract_user_agent(headers: &HeaderMap) -> String {
    headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.chars()
                .filter(|c| !c.is_control())
                .take(120)
                .collect::<String>()
                .trim()
                .to_string()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

fn sanitize_header_text(raw: &str, max_len: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(max_len)
        .collect::<String>()
        .trim()
        .to_string()
}

fn extract_device_meta(
    headers: &HeaderMap,
    body_id: Option<&str>,
    body_name: Option<&str>,
    body_platform: Option<&str>,
) -> Option<(String, String, String)> {
    let raw_id = body_id
        .or_else(|| headers.get("x-veyl-device").and_then(|v| v.to_str().ok()))
        .map(|s| sanitize_header_text(s, 128))
        .filter(|s| !s.is_empty())?;
    let name = body_name
        .or_else(|| headers.get("x-veyl-device-name").and_then(|v| v.to_str().ok()))
        .map(|s| sanitize_header_text(s, 120))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| extract_user_agent(headers));
    let platform = body_platform
        .or_else(|| headers.get("x-veyl-platform").and_then(|v| v.to_str().ok()))
        .map(|s| sanitize_header_text(s, 32).to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into());
    Some((raw_id, name, platform))
}

async fn sync_health(State(state): State<Arc<RelayState>>) -> impl IntoResponse {
    let mut body = json!({
        "ok": true,
        "service": "kuropass-relay",
        "zero_knowledge": true,
        "email_notifications": state.mailer.is_enabled(),
        "email_verification_required": state.require_email_verification,
        "supports_password_change": true,
        "supports_recovery_code": true,
        "supports_account_reset": state.mailer.is_enabled(),
        "supports_shares": true,
        "max_share_payload_bytes": MAX_SHARE_PAYLOAD_B64_BYTES,
        "supports_file_blobs": true,
    });
    let extra = state.quota_policy.health_extensions().await;
    if let Value::Object(ref mut map) = body {
        for (k, v) in extra {
            map.insert(k, v);
        }
    }
    Json(body)
}

async fn auth_send_code(
    State(state): State<Arc<RelayState>>,
    Json(req): Json<SendCodeRequest>,
) -> Response {
    let email_norm = match veyl_crypto::validate_email(&req.email) {
        Ok(e) => e,
        Err(_) => return err_resp(StatusCode::BAD_REQUEST, "请输入有效的邮箱地址".into()),
    };
    let purpose = req.purpose.trim();
    if purpose != "register" && purpose != "reset_account" && purpose != "revoke_device" {
        return err_resp(StatusCode::BAD_REQUEST, "invalid purpose".into());
    }
    if !state.mailer.is_enabled() {
        return err_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "relay email notifications are not configured".into(),
        );
    }

    let (code_id, code) = {
        let store = state.store.lock().await;
        let exists: bool = match store
            .conn
            .query_row(
                "SELECT 1 FROM relay_accounts WHERE email = ?1 LIMIT 1",
                params![email_norm],
                |_| Ok(true),
            )
            .optional()
        {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };

        if purpose == "register" && exists {
            return err_resp(
                StatusCode::CONFLICT,
                "该邮箱已在云端注册，请切换「从其他设备登录」".into(),
            );
        }
        if (purpose == "reset_account" || purpose == "revoke_device") && !exists {
            return err_resp(StatusCode::NOT_FOUND, "未在云端找到该邮箱账号".into());
        }

        match store.issue_email_code(&email_norm, purpose, 60, 600) {
            Ok(pair) => pair,
            Err((st, body)) => return (st, Json(body)).into_response(),
        }
    };

    let ev = match purpose {
        "register" => SecurityMailEvent::RegistrationCode {
            account_email: email_norm,
            code,
            expires_minutes: 10,
        },
        "revoke_device" => SecurityMailEvent::DeviceRevokeCode {
            account_email: email_norm,
            code,
            expires_minutes: 10,
        },
        _ => SecurityMailEvent::ResetAccountCode {
            account_email: email_norm,
            code,
            expires_minutes: 10,
        },
    };

    if let Err(err) = state.mailer.send_now(ev).await {
        eprintln!("[kuropass-relay][mail] OTP send failed (purpose={purpose}): {err}");
        let store = state.store.lock().await;
        store.invalidate_email_code(&code_id);
        return err_resp(
            StatusCode::BAD_GATEWAY,
            "验证码邮件发送失败，请稍后重试".into(),
        );
    }

    Json(json!({
        "ok": true,
        "expires_in_sec": 600,
        "cooldown_sec": 60,
    }))
    .into_response()
}

async fn auth_register(
    State(state): State<Arc<RelayState>>,
    Json(req): Json<RegisterRequest>,
) -> Response {
    let email_norm = match veyl_crypto::validate_email(&req.bundle.email) {
        Ok(e) => e,
        Err(_) => return err_resp(StatusCode::BAD_REQUEST, "请输入有效的邮箱地址".into()),
    };
    let auth_hash = match hash_auth_token_argon2(req.auth_token_b64).await {
        Ok(h) => h,
        Err((st, m)) => return err_resp(st, m),
    };

    let store = state.store.lock().await;
    let existing: Option<String> = match store
        .conn
        .query_row(
            "SELECT account_id FROM relay_accounts WHERE email = ?1 OR account_id = ?2 LIMIT 1",
            params![email_norm, req.bundle.account_id],
            |r| r.get(0),
        )
        .optional()
    {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if existing.is_some() {
        return err_resp(
            StatusCode::CONFLICT,
            "该邮箱或账号已存在，请直接登录或通过邮箱验证码重置".into(),
        );
    }

    if state.require_email_verification {
        let code = req.verification_code.as_deref().unwrap_or("");
        if let Err((st, m)) = store.verify_and_consume_email_code(&email_norm, "register", code) {
            return err_resp(st, m);
        }
    }

    if let Err(e) = store.conn.execute(
        "INSERT INTO relay_accounts (account_id, email, auth_hash, account_salt_b64, kdf_params_json, keyset_version, encrypted_keyset_b64, password_hint, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            req.bundle.account_id,
            email_norm,
            auth_hash.as_slice(),
            req.bundle.account_salt_b64,
            req.bundle.kdf_params_json,
            req.bundle.keyset_version,
            req.bundle.encrypted_keyset_b64,
            req.bundle.password_hint,
            now_unix()
        ],
    ) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }

    for v in &req.vaults {
        if let Err(e) = store.upsert_vault(&req.bundle.account_id, v) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
        }
    }

    let mut accepted = Vec::new();
    for item in &req.items {
        if let Err(e) = store.upsert_item_monotonic(&req.bundle.account_id, item) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
        }
        accepted.push((item.item_id.clone(), item.revision));
    }

    let cursor = store.current_cursor(&req.bundle.account_id).unwrap_or(0);
    state.mailer.notify_async(SecurityMailEvent::SyncActivated {
        account_email: email_norm,
        item_count: accepted.len(),
    });

    Json(json!({
        "ok": true,
        "account_id": req.bundle.account_id,
        "accepted": accepted,
        "cursor": cursor,
    }))
    .into_response()
}

async fn sync_change_password(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordRequest>,
) -> Response {
    let (account_id, old_token) = match extract_auth_headers(&headers) {
        Ok(pair) => pair,
        Err((st, m)) => return err_resp(st, m),
    };
    if let Err((st, m)) = authenticate_account(&state, &account_id, &old_token).await {
        return err_resp(st, m);
    }

    if req.bundle.account_id != account_id {
        return err_resp(StatusCode::BAD_REQUEST, "account_id mismatch".into());
    }
    let email_norm = match veyl_crypto::validate_email(&req.bundle.email) {
        Ok(e) => e,
        Err(_) => return err_resp(StatusCode::BAD_REQUEST, "invalid bundle email".into()),
    };

    let new_auth_hash = match hash_auth_token_argon2(req.new_auth_token_b64).await {
        Ok(h) => h,
        Err((st, m)) => return err_resp(st, m),
    };

    let store = state.store.lock().await;
    let existing: Option<(String, u32)> = match store
        .conn
        .query_row(
            "SELECT email, keyset_version FROM relay_accounts WHERE account_id = ?1",
            params![account_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
    {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let Some((stored_email, stored_keyset_ver)) = existing else {
        return err_resp(StatusCode::NOT_FOUND, "account not found on relay".into());
    };
    if stored_email != email_norm {
        return err_resp(StatusCode::BAD_REQUEST, "email mismatch".into());
    }
    if req.bundle.keyset_version <= stored_keyset_ver {
        return err_resp(
            StatusCode::CONFLICT,
            format!(
                "stale keyset_version {} (server has {})",
                req.bundle.keyset_version, stored_keyset_ver
            ),
        );
    }

    if let Err(e) = store.conn.execute(
        "UPDATE relay_accounts
         SET auth_hash = ?1, account_salt_b64 = ?2, kdf_params_json = ?3, keyset_version = ?4, encrypted_keyset_b64 = ?5, password_hint = COALESCE(?6, password_hint), updated_at = ?7
         WHERE account_id = ?8",
        params![
            new_auth_hash.as_slice(),
            req.bundle.account_salt_b64,
            req.bundle.kdf_params_json,
            req.bundle.keyset_version,
            req.bundle.encrypted_keyset_b64,
            req.bundle.password_hint,
            now_unix(),
            account_id
        ],
    ) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }

    state.mailer.notify_async(SecurityMailEvent::PasswordChanged {
        account_email: email_norm,
        keyset_version: req.bundle.keyset_version,
    });

    Json(json!({
        "ok": true,
        "account_id": account_id,
        "keyset_version": req.bundle.keyset_version,
    }))
    .into_response()
}

async fn auth_reset_account(
    State(state): State<Arc<RelayState>>,
    Json(req): Json<ResetAccountRequest>,
) -> Response {
    let email_norm = match veyl_crypto::validate_email(&req.email) {
        Ok(e) => e,
        Err(_) => return err_resp(StatusCode::BAD_REQUEST, "请输入有效的邮箱地址".into()),
    };
    if !req.confirm_erase {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "必须确认永久清空原加密数据后才能重置".into(),
        );
    }
    if !state.mailer.is_enabled() {
        return err_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "relay email notifications are not configured".into(),
        );
    }

    let store = state.store.lock().await;
    let account_id: Option<String> = match store
        .conn
        .query_row(
            "SELECT account_id FROM relay_accounts WHERE email = ?1",
            params![email_norm],
            |r| r.get(0),
        )
        .optional()
    {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let Some(account_id) = account_id else {
        return err_resp(StatusCode::NOT_FOUND, "未在云端找到该邮箱账号".into());
    };

    if let Err((st, m)) =
        store.verify_and_consume_email_code(&email_norm, "reset_account", &req.verification_code)
    {
        return err_resp(st, m);
    }

    let tx = match store.conn.unchecked_transaction() {
        Ok(t) => t,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = (|| -> rusqlite::Result<()> {
        tx.execute(
            "DELETE FROM relay_share_drops WHERE creator_account_id = ?1",
            params![account_id],
        )?;
        tx.execute(
            "DELETE FROM relay_direct_shares WHERE sender_account_id = ?1 OR recipient_account_id = ?1",
            params![account_id],
        )?;
        tx.execute(
            "DELETE FROM relay_account_keys WHERE account_id = ?1 OR email = ?2",
            params![account_id, email_norm],
        )?;
        tx.execute("DELETE FROM relay_file_blobs WHERE account_id = ?1", params![account_id])?;
        tx.execute("DELETE FROM relay_device_revokes WHERE account_id = ?1", params![account_id])?;
        tx.execute("DELETE FROM relay_items WHERE account_id = ?1", params![account_id])?;
        tx.execute("DELETE FROM relay_vaults WHERE account_id = ?1", params![account_id])?;
        tx.execute("DELETE FROM relay_accounts WHERE account_id = ?1", params![account_id])?;
        tx.execute("DELETE FROM relay_email_codes WHERE email = ?1", params![email_norm])?;
        tx.commit()
    })() {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }

    state.mailer.notify_async(SecurityMailEvent::AccountResetCompleted {
        account_email: email_norm.clone(),
    });

    Json(json!({
        "ok": true,
        "reset": true,
        "email": email_norm,
    }))
    .into_response()
}

async fn sync_bootstrap(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Json(req): Json<BootstrapRequest>,
) -> Response {
    let device_meta = extract_device_meta(
        &headers,
        req.device_id.as_deref(),
        req.device_name.as_deref(),
        req.platform.as_deref(),
    );
    let email_norm = match veyl_crypto::validate_email(&req.bundle.email) {
        Ok(e) => e,
        Err(_) => req.bundle.email.trim().to_ascii_lowercase(),
    };

    let existing: Option<(String, Vec<u8>)> = {
        let store = state.store.lock().await;
        match store
            .conn
            .query_row(
                "SELECT account_id, auth_hash FROM relay_accounts WHERE email = ?1 OR account_id = ?2 LIMIT 1",
                params![email_norm, req.bundle.account_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
        {
            Ok(r) => r,
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        }
    };

    let mut newly_created = false;
    let target_account_id = if let Some((existing_id, stored_hash)) = existing {
        let (ok, needs_upgrade) =
            match verify_auth_hash_nonblocking(stored_hash, req.auth_token_b64.clone()).await {
                Ok(pair) => pair,
                Err((st, m)) => return err_resp(st, m),
            };
        if !ok {
            state.mailer.notify_async(SecurityMailEvent::AuthFailed {
                account_email: email_norm,
                reason: "bootstrap credential mismatch".into(),
            });
            return err_resp(
                StatusCode::UNAUTHORIZED,
                "account already registered on relay with different credentials".into(),
            );
        }
        if needs_upgrade {
            if let Ok(upgraded) = hash_auth_token_argon2(req.auth_token_b64.clone()).await {
                let store = state.store.lock().await;
                store.upgrade_auth_hash(&existing_id, &upgraded);
            }
        }
        existing_id
    } else {
        let auth_hash = match hash_auth_token_argon2(req.auth_token_b64.clone()).await {
            Ok(h) => h,
            Err((st, m)) => return err_resp(st, m),
        };
        let store = state.store.lock().await;
        if let Err(e) = store.conn.execute(
            "INSERT INTO relay_accounts (account_id, email, auth_hash, account_salt_b64, kdf_params_json, keyset_version, encrypted_keyset_b64, password_hint, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                req.bundle.account_id,
                email_norm,
                auth_hash.as_slice(),
                req.bundle.account_salt_b64,
                req.bundle.kdf_params_json,
                req.bundle.keyset_version,
                req.bundle.encrypted_keyset_b64,
                req.bundle.password_hint,
                now_unix()
            ],
        ) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        newly_created = true;
        req.bundle.account_id.clone()
    };

    if let Some((ref dev_id, _, _)) = device_meta {
        let active_devices = {
            let store = state.store.lock().await;
            match store.list_active_devices(&target_account_id) {
                Ok(d) => d,
                Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
            }
        };
        if let Err(qerr) = state
            .quota_policy
            .check_device_access(&target_account_id, dev_id, &active_devices)
            .await
        {
            return qerr.into_response();
        }
    }

    if !req.items.is_empty() {
        let (current_bytes, projected_bytes) = {
            let store = state.store.lock().await;
            match store.projected_storage_bytes(&target_account_id, &req.items) {
                Ok(pair) => pair,
                Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
            }
        };
        if let Err(qerr) = state
            .quota_policy
            .check_storage_push(&target_account_id, current_bytes, projected_bytes)
            .await
        {
            return qerr.into_response();
        }
    }

    let store = state.store.lock().await;
    if let Some((ref dev_id, ref dev_name, ref platform)) = device_meta {
        if let Err(e) =
            store.upsert_device(&target_account_id, dev_id, dev_name, platform, now_unix())
        {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
        }
    }
    for v in &req.vaults {
        if let Err(e) = store.upsert_vault(&target_account_id, v) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
        }
    }

    let mut accepted = Vec::new();
    for item in &req.items {
        let existing_item: Option<(u64, String)> = match store
            .conn
            .query_row(
                "SELECT revision, ciphertext_b64 FROM relay_items WHERE account_id = ?1 AND item_id = ?2",
                params![target_account_id, item.item_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
        {
            Ok(v) => v,
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };

        let should_write = match existing_item {
            None => true,
            Some((ex_rev, ex_ct)) => item.revision > ex_rev || (item.revision == ex_rev && ex_ct != item.ciphertext_b64 && item.deleted),
        };
        if should_write {
            if let Err(e) = store.upsert_item_monotonic(&target_account_id, item) {
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
            }
        }
        accepted.push((item.item_id.clone(), item.revision));
    }

    let cursor = store.current_cursor(&target_account_id).unwrap_or(0);
    if newly_created {
        state.mailer.notify_async(SecurityMailEvent::SyncActivated {
            account_email: email_norm,
            item_count: accepted.len(),
        });
    }
    Json(json!({
        "ok": true,
        "account_id": target_account_id,
        "accepted": accepted,
        "cursor": cursor
    }))
    .into_response()
}

fn optional_bundle_recovery(
    rec_salt: Option<String>,
    rec_ver: u32,
    rec_enc: Option<String>,
    hint: Option<String>,
) -> (Option<String>, Option<u32>, Option<String>, Option<String>) {
    let clean_hint = hint.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    if rec_ver > 0 {
        if let (Some(rs), Some(re)) = (rec_salt, rec_enc) {
            if !rs.trim().is_empty() && !re.trim().is_empty() {
                return (Some(rs), Some(rec_ver), Some(re), clean_hint);
            }
        }
    }
    (None, None, None, clean_hint)
}

async fn sync_prelogin(
    State(state): State<Arc<RelayState>>,
    Json(req): Json<PreloginRequest>,
) -> Response {
    let store = state.store.lock().await;
    let email_norm = req.email.trim().to_ascii_lowercase();
    let row: Option<(String, String, String, String, Option<String>, u32, Option<String>, bool)> =
        match store
            .conn
            .query_row(
                "SELECT account_id, email, account_salt_b64, kdf_params_json, recovery_salt_b64, COALESCE(recovery_version, 0), password_hint, recovery_auth_hash IS NOT NULL
                 FROM relay_accounts WHERE email = ?1",
                params![email_norm],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                },
            )
            .optional()
        {
            Ok(r) => r,
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };

    match row {
        Some((
            account_id,
            email,
            account_salt_b64,
            kdf_params_json,
            rec_salt_b64,
            rec_ver,
            hint,
            has_rec_auth,
        )) => {
            let has_recovery_code =
                has_rec_auth && rec_ver > 0 && rec_salt_b64.as_ref().is_some_and(|s| !s.is_empty());
            Json(json!({
                "ok": true,
                "account_id": account_id,
                "email": email,
                "account_salt_b64": account_salt_b64,
                "kdf_params_json": kdf_params_json,
                "has_recovery_code": has_recovery_code,
                "recovery_salt_b64": if has_recovery_code { rec_salt_b64 } else { None },
                "recovery_version": if has_recovery_code { Some(rec_ver) } else { None },
                "password_hint": hint.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            }))
            .into_response()
        }
        None => err_resp(StatusCode::NOT_FOUND, "account not found on relay".into()),
    }
}

async fn sync_set_hint(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Json(req): Json<SetHintRequest>,
) -> Response {
    let (account_id, token) = match extract_auth_headers(&headers) {
        Ok(pair) => pair,
        Err((st, m)) => return err_resp(st, m),
    };
    if let Err((st, m)) = authenticate_account(&state, &account_id, &token).await {
        return err_resp(st, m);
    }
    let clean = req
        .password_hint
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref h) = clean {
        if h.chars().count() > 120 {
            return err_resp(StatusCode::BAD_REQUEST, "密码提示词最多 120 个字符".into());
        }
    }
    let store = state.store.lock().await;
    if let Err(e) = store.conn.execute(
        "UPDATE relay_accounts SET password_hint = ?1, updated_at = ?2 WHERE account_id = ?3",
        params![clean, now_unix(), account_id],
    ) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    Json(json!({ "ok": true, "password_hint": clean })).into_response()
}

async fn sync_recovery_setup(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Json(req): Json<RecoverySetupRequest>,
) -> Response {
    let (account_id, token) = match extract_auth_headers(&headers) {
        Ok(pair) => pair,
        Err((st, m)) => return err_resp(st, m),
    };
    if let Err((st, m)) = authenticate_account(&state, &account_id, &token).await {
        return err_resp(st, m);
    }
    if req.recovery_version == 0
        || req.recovery_salt_b64.trim().is_empty()
        || req.recovery_encrypted_keyset_b64.trim().is_empty()
    {
        return err_resp(StatusCode::BAD_REQUEST, "无效的恢复码备份参数".into());
    }
    let rec_auth_hash = match hash_auth_token_argon2(req.recovery_auth_token_b64).await {
        Ok(h) => h,
        Err((st, m)) => return err_resp(st, m),
    };
    let store = state.store.lock().await;
    if let Err(e) = store.conn.execute(
        "UPDATE relay_accounts
         SET recovery_salt_b64 = ?1, recovery_version = ?2, recovery_encrypted_keyset_b64 = ?3, recovery_auth_hash = ?4, updated_at = ?5
         WHERE account_id = ?6",
        params![
            req.recovery_salt_b64.trim(),
            req.recovery_version,
            req.recovery_encrypted_keyset_b64.trim(),
            rec_auth_hash.as_slice(),
            now_unix(),
            account_id
        ],
    ) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    Json(json!({
        "ok": true,
        "account_id": account_id,
        "recovery_version": req.recovery_version,
    }))
    .into_response()
}

#[allow(clippy::type_complexity)]
async fn verify_recovery_email_auth(
    state: &Arc<RelayState>,
    email_norm: &str,
    recovery_auth_token_b64: &str,
) -> Result<(String, String, String, String, u32, String, Option<String>, u32, Option<String>, Option<String>), Response> {
    let row: Option<(
        String,
        String,
        String,
        String,
        u32,
        String,
        Option<String>,
        u32,
        Option<String>,
        Option<Vec<u8>>,
        Option<String>,
    )> = {
        let store = state.store.lock().await;
        match store
            .conn
            .query_row(
                "SELECT account_id, email, account_salt_b64, kdf_params_json, keyset_version, encrypted_keyset_b64,
                        recovery_salt_b64, COALESCE(recovery_version, 0), recovery_encrypted_keyset_b64, recovery_auth_hash, password_hint
                 FROM relay_accounts WHERE email = ?1",
                params![email_norm],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                        r.get(10)?,
                    ))
                },
            )
            .optional()
        {
            Ok(r) => r,
            Err(e) => return Err(err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
        }
    };

    let Some((
        account_id,
        email,
        salt_b64,
        kdf_json,
        ks_ver,
        enc_ks_b64,
        rec_salt,
        rec_ver,
        rec_enc,
        rec_auth_hash_opt,
        hint,
    )) = row
    else {
        return Err(err_resp(StatusCode::NOT_FOUND, "未在云端找到该邮箱账号".into()));
    };

    let Some(rec_auth_hash) = rec_auth_hash_opt else {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "该云端账号尚未配置恢复码备份".into(),
        ));
    };

    let (ok, _) =
        match verify_auth_hash_nonblocking(rec_auth_hash, recovery_auth_token_b64.to_string()).await
        {
            Ok(pair) => pair,
            Err((st, m)) => return Err(err_resp(st, m)),
        };
    if !ok {
        state.mailer.notify_async(SecurityMailEvent::AuthFailed {
            account_email: email,
            reason: "invalid recovery code auth token".into(),
        });
        return Err(err_resp(StatusCode::UNAUTHORIZED, "恢复码校验失败".into()));
    }

    Ok((
        account_id,
        email,
        salt_b64,
        kdf_json,
        ks_ver,
        enc_ks_b64,
        rec_salt,
        rec_ver,
        rec_enc,
        hint,
    ))
}

async fn sync_recovery_fetch(
    State(state): State<Arc<RelayState>>,
    Json(req): Json<RecoveryFetchRequest>,
) -> Response {
    let email_norm = req.email.trim().to_ascii_lowercase();
    let (
        account_id,
        email,
        salt_b64,
        kdf_json,
        ks_ver,
        enc_ks_b64,
        rec_salt,
        rec_ver,
        rec_enc,
        hint,
    ) = match verify_recovery_email_auth(&state, &email_norm, &req.recovery_auth_token_b64).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let (r_salt, r_ver, r_enc, r_hint) = optional_bundle_recovery(rec_salt, rec_ver, rec_enc, hint);
    let store = state.store.lock().await;
    let vaults = match store.list_vaults(&account_id) {
        Ok(v) => v,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let items = match store.list_items_since(&account_id, 0) {
        Ok(it) => it,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let cursor = store.current_cursor(&account_id).unwrap_or(0);

    Json(json!({
        "ok": true,
        "account": SyncAccountBundle {
            account_id,
            email,
            account_salt_b64: salt_b64,
            kdf_params_json: kdf_json,
            keyset_version: ks_ver,
            encrypted_keyset_b64: enc_ks_b64,
            recovery_salt_b64: r_salt,
            recovery_version: r_ver,
            recovery_encrypted_keyset_b64: r_enc,
            password_hint: r_hint,
        },
        "vaults": vaults,
        "items": items,
        "cursor": cursor,
    }))
    .into_response()
}

async fn sync_recover_with_code(
    State(state): State<Arc<RelayState>>,
    Json(req): Json<RecoverAccountRequest>,
) -> Response {
    let email_norm = match veyl_crypto::validate_email(&req.email) {
        Ok(e) => e,
        Err(_) => return err_resp(StatusCode::BAD_REQUEST, "请输入有效的邮箱地址".into()),
    };
    let (account_id, _, _, _, stored_ks_ver, _, _, _, _, _) =
        match verify_recovery_email_auth(&state, &email_norm, &req.recovery_auth_token_b64).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };

    if req.bundle.account_id != account_id {
        return err_resp(StatusCode::BAD_REQUEST, "account_id mismatch".into());
    }
    let bundle_email = match veyl_crypto::validate_email(&req.bundle.email) {
        Ok(e) => e,
        Err(_) => return err_resp(StatusCode::BAD_REQUEST, "invalid bundle email".into()),
    };
    if bundle_email != email_norm {
        return err_resp(StatusCode::BAD_REQUEST, "email mismatch".into());
    }
    if req.bundle.keyset_version <= stored_ks_ver {
        return err_resp(
            StatusCode::CONFLICT,
            format!(
                "stale keyset_version {} (server has {})",
                req.bundle.keyset_version, stored_ks_ver
            ),
        );
    }

    let new_auth_hash = match hash_auth_token_argon2(req.new_auth_token_b64).await {
        Ok(h) => h,
        Err((st, m)) => return err_resp(st, m),
    };

    let store = state.store.lock().await;
    if let Err(e) = store.conn.execute(
        "UPDATE relay_accounts
         SET auth_hash = ?1, account_salt_b64 = ?2, kdf_params_json = ?3, keyset_version = ?4, encrypted_keyset_b64 = ?5, password_hint = COALESCE(?6, password_hint), updated_at = ?7
         WHERE account_id = ?8",
        params![
            new_auth_hash.as_slice(),
            req.bundle.account_salt_b64,
            req.bundle.kdf_params_json,
            req.bundle.keyset_version,
            req.bundle.encrypted_keyset_b64,
            req.bundle.password_hint,
            now_unix(),
            account_id
        ],
    ) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }

    state.mailer.notify_async(SecurityMailEvent::PasswordChanged {
        account_email: email_norm,
        keyset_version: req.bundle.keyset_version,
    });

    Json(json!({
        "ok": true,
        "account_id": account_id,
        "keyset_version": req.bundle.keyset_version,
    }))
    .into_response()
}

async fn sync_login(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Response {
    let user_agent = extract_user_agent(&headers);
    let device_meta = extract_device_meta(
        &headers,
        req.device_id.as_deref(),
        req.device_name.as_deref(),
        req.platform.as_deref(),
    );
    let email_norm = req.email.trim().to_ascii_lowercase();
    #[allow(clippy::type_complexity)]
    let row: Option<(
        String,
        String,
        Vec<u8>,
        String,
        String,
        u32,
        String,
        Option<String>,
        u32,
        Option<String>,
        Option<String>,
    )> = {
        let store = state.store.lock().await;
        match store
            .conn
            .query_row(
                "SELECT account_id, email, auth_hash, account_salt_b64, kdf_params_json, keyset_version, encrypted_keyset_b64,
                        recovery_salt_b64, COALESCE(recovery_version, 0), recovery_encrypted_keyset_b64, password_hint
                 FROM relay_accounts WHERE email = ?1",
                params![email_norm],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                        r.get(10)?,
                    ))
                },
            )
            .optional()
        {
            Ok(r) => r,
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        }
    };

    let Some((
        account_id,
        email,
        auth_hash,
        account_salt_b64,
        kdf_params_json,
        keyset_version,
        encrypted_keyset_b64,
        rec_salt,
        rec_ver,
        rec_enc,
        hint,
    )) = row
    else {
        return err_resp(StatusCode::UNAUTHORIZED, "invalid email or password".into());
    };

    let (ok, needs_upgrade) =
        match verify_auth_hash_nonblocking(auth_hash, req.auth_token_b64.clone()).await {
            Ok(pair) => pair,
            Err((st, m)) => return err_resp(st, m),
        };
    if !ok {
        state.mailer.notify_async(SecurityMailEvent::AuthFailed {
            account_email: email,
            reason: "invalid sync auth token".into(),
        });
        return err_resp(StatusCode::UNAUTHORIZED, "invalid sync auth token".into());
    }
    if needs_upgrade {
        if let Ok(upgraded) = hash_auth_token_argon2(req.auth_token_b64).await {
            let store = state.store.lock().await;
            store.upgrade_auth_hash(&account_id, &upgraded);
        }
    }

    if let Some((ref dev_id, _, _)) = device_meta {
        let active_devices = {
            let store = state.store.lock().await;
            match store.list_active_devices(&account_id) {
                Ok(d) => d,
                Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
            }
        };
        if let Err(qerr) = state
            .quota_policy
            .check_device_access(&account_id, dev_id, &active_devices)
            .await
        {
            return qerr.into_response();
        }
    }

    let store = state.store.lock().await;
    if let Some((ref dev_id, ref dev_name, ref platform)) = device_meta {
        if let Err(e) = store.upsert_device(&account_id, dev_id, dev_name, platform, now_unix()) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
        }
    }
    let vaults = match store.list_vaults(&account_id) {
        Ok(v) => v,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let items = match store.list_items_since(&account_id, 0) {
        Ok(it) => it,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let cursor = store.current_cursor(&account_id).unwrap_or(0);
    state.mailer.notify_async(SecurityMailEvent::NewDeviceLogin {
        account_email: email.clone(),
        user_agent,
        item_count: items.len(),
    });

    let (r_salt, r_ver, r_enc, r_hint) = optional_bundle_recovery(rec_salt, rec_ver, rec_enc, hint);
    Json(json!({
        "ok": true,
        "account": SyncAccountBundle {
            account_id,
            email,
            account_salt_b64,
            kdf_params_json,
            keyset_version,
            encrypted_keyset_b64,
            recovery_salt_b64: r_salt,
            recovery_version: r_ver,
            recovery_encrypted_keyset_b64: r_enc,
            password_hint: r_hint,
        },
        "vaults": vaults,
        "items": items,
        "cursor": cursor
    }))
    .into_response()
}

async fn sync_push(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Json(req): Json<PushRequest>,
) -> Response {
    let (account_id, token) = match extract_auth_headers(&headers) {
        Ok(pair) => pair,
        Err((st, m)) => return err_resp(st, m),
    };
    if let Err((st, m)) = authenticate_account(&state, &account_id, &token).await {
        return err_resp(st, m);
    }
    if !req.items.is_empty() {
        let incoming_items: Vec<SyncItemRecord> =
            req.items.iter().map(|env| env.item.clone()).collect();
        let (current_bytes, projected_bytes) = {
            let store = state.store.lock().await;
            match store.projected_storage_bytes(&account_id, &incoming_items) {
                Ok(pair) => pair,
                Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
            }
        };
        if let Err(qerr) = state
            .quota_policy
            .check_storage_push(&account_id, current_bytes, projected_bytes)
            .await
        {
            return qerr.into_response();
        }
    }
    let store = state.store.lock().await;

    for v in &req.vaults {
        if let Err(e) = store.upsert_vault(&account_id, v) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
        }
    }

    let mut accepted = Vec::new();
    let mut conflicts = Vec::new();

    for env in req.items {
        let incoming = env.item;
        let existing: Option<(u64, u16, String, String, bool, i64, i64)> = match store
            .conn
            .query_row(
                "SELECT revision, crypto_version, nonce_b64, ciphertext_b64, deleted, server_seq, updated_at
                 FROM relay_items WHERE account_id = ?1 AND item_id = ?2",
                params![account_id, incoming.item_id],
                |r| {
                    let del: i64 = r.get(4)?;
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        del != 0,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()
        {
            Ok(v) => v,
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };

        if let Some((ex_rev, ex_ver, ex_nonce, ex_ct, ex_del, ex_seq, ex_ts)) = existing {
            let is_conflict = match env.expected_base_revision {
                Some(base) => {
                    ex_rev != base && (ex_rev != incoming.revision || ex_ct != incoming.ciphertext_b64)
                }
                None => incoming.revision < ex_rev,
            };
            if is_conflict {
                conflicts.push(SyncItemRecord {
                    item_id: incoming.item_id,
                    vault_id: incoming.vault_id,
                    revision: ex_rev,
                    crypto_version: ex_ver,
                    nonce_b64: ex_nonce,
                    ciphertext_b64: ex_ct,
                    deleted: ex_del,
                    server_seq: Some(ex_seq),
                    updated_at: ex_ts,
                });
                continue;
            }
            if ex_rev == incoming.revision && ex_ct == incoming.ciphertext_b64 && ex_del == incoming.deleted {
                accepted.push((incoming.item_id, incoming.revision));
                continue;
            }
        }

        if let Err(e) = store.upsert_item_monotonic(&account_id, &incoming) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
        }
        accepted.push((incoming.item_id, incoming.revision));
    }

    let cursor = store.current_cursor(&account_id).unwrap_or(0);
    Json(PushResponse {
        ok: true,
        accepted,
        conflicts,
        cursor,
    })
    .into_response()
}

async fn sync_pull(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Query(q): Query<PullQuery>,
) -> Response {
    let (account_id, token) = match extract_auth_headers(&headers) {
        Ok(pair) => pair,
        Err((st, m)) => return err_resp(st, m),
    };
    if let Err((st, m)) = authenticate_account(&state, &account_id, &token).await {
        return err_resp(st, m);
    }
    let store = state.store.lock().await;
    let vaults = match store.list_vaults(&account_id) {
        Ok(v) => v,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let items = match store.list_items_since(&account_id, q.since) {
        Ok(it) => it,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let cursor = store.current_cursor(&account_id).unwrap_or(0);
    Json(json!({
        "ok": true,
        "vaults": vaults,
        "items": items,
        "cursor": cursor
    }))
    .into_response()
}

async fn sync_notify_test(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
) -> Response {
    let (account_id, token) = match extract_auth_headers(&headers) {
        Ok(pair) => pair,
        Err((st, m)) => return err_resp(st, m),
    };
    if let Err((st, m)) = authenticate_account(&state, &account_id, &token).await {
        return err_resp(st, m);
    }
    let email = {
        let store = state.store.lock().await;
        match store.account_email(&account_id) {
            Ok(Some(e)) => e,
            Ok(None) => return err_resp(StatusCode::UNAUTHORIZED, "account not found on relay".into()),
            Err((st, m)) => return err_resp(st, m),
        }
    };

    if !state.mailer.is_enabled() {
        return err_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "email notifications not configured".into(),
        );
    }

    match state
        .mailer
        .send_now(SecurityMailEvent::TestAlert {
            account_email: email,
        })
        .await
    {
        Ok(recipient) => Json(json!({
            "ok": true,
            "delivered": true,
            "recipient": recipient
        }))
        .into_response(),
        Err(err) => {
            eprintln!("[kuropass-relay][mail] test alert failed: {err}");
            err_resp(
                StatusCode::BAD_GATEWAY,
                "测试邮件发送失败，请检查服务端邮件配置与日志".into(),
            )
        }
    }
}

#[derive(Deserialize)]
pub struct LookupPubkeyQuery {
    pub email: String,
}

#[derive(Deserialize)]
pub struct SendDirectShareRequest {
    pub share_id: String,
    pub recipient_email: String,
    pub sealed_b64: String,
    pub sender_sig_b64: String,
    #[serde(default)]
    pub expires_at: Option<i64>,
}

#[derive(Deserialize)]
pub struct AckDirectShareRequest {
    #[serde(default)]
    pub action: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateShareDropRequest {
    pub sealed_b64: String,
    #[serde(default)]
    pub ttl_sec: Option<i64>,
    #[serde(default)]
    pub max_claims: Option<i64>,
}

async fn shares_publish_pubkey(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Json(req): Json<AccountSharePubkeyBundle>,
) -> Response {
    let (account_id, token) = match extract_auth_headers(&headers) {
        Ok(pair) => pair,
        Err((st, m)) => return err_resp(st, m),
    };
    if let Err((st, m)) = authenticate_account(&state, &account_id, &token).await {
        return err_resp(st, m);
    }
    if req.account_id != account_id {
        return err_resp(StatusCode::BAD_REQUEST, "account_id mismatch".into());
    }
    if let Err(e) = verify_account_pubkey_bundle(&req) {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }

    let req_email_norm = req.email.trim().to_ascii_lowercase();
    let store = state.store.lock().await;
    let stored_email = match store.account_email(&account_id) {
        Ok(Some(e)) => e.trim().to_ascii_lowercase(),
        Ok(None) => return err_resp(StatusCode::UNAUTHORIZED, "account not found on relay".into()),
        Err((st, m)) => return err_resp(st, m),
    };
    if req_email_norm != stored_email {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "pubkey email does not match registered account".into(),
        );
    }

    if let Err(e) = store.conn.execute(
        "INSERT INTO relay_account_keys (account_id, email, enc_public_key_b64, sign_public_key_b64, key_proof_sig_b64, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(account_id) DO UPDATE SET
           email = excluded.email,
           enc_public_key_b64 = excluded.enc_public_key_b64,
           sign_public_key_b64 = excluded.sign_public_key_b64,
           key_proof_sig_b64 = excluded.key_proof_sig_b64,
           updated_at = excluded.updated_at",
        params![
            account_id,
            stored_email,
            req.enc_public_key_b64.trim(),
            req.sign_public_key_b64.trim(),
            req.key_proof_sig_b64.trim(),
            now_unix()
        ],
    ) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }

    Json(json!({
        "ok": true,
        "account_id": account_id,
        "email": stored_email,
    }))
    .into_response()
}

async fn shares_lookup_pubkey(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Query(q): Query<LookupPubkeyQuery>,
) -> Response {
    let (account_id, token) = match extract_auth_headers(&headers) {
        Ok(pair) => pair,
        Err((st, m)) => return err_resp(st, m),
    };
    if let Err((st, m)) = authenticate_account(&state, &account_id, &token).await {
        return err_resp(st, m);
    }
    let email_norm = match veyl_crypto::validate_email(&q.email) {
        Ok(e) => e,
        Err(_) => return err_resp(StatusCode::BAD_REQUEST, "请输入有效的邮箱地址".into()),
    };

    let store = state.store.lock().await;
    let row: Option<AccountSharePubkeyBundle> = match store
        .conn
        .query_row(
            "SELECT account_id, email, enc_public_key_b64, sign_public_key_b64, key_proof_sig_b64
             FROM relay_account_keys WHERE email = ?1",
            params![email_norm],
            |r| {
                Ok(AccountSharePubkeyBundle {
                    account_id: r.get(0)?,
                    email: r.get(1)?,
                    enc_public_key_b64: r.get(2)?,
                    sign_public_key_b64: r.get(3)?,
                    key_proof_sig_b64: r.get(4)?,
                })
            },
        )
        .optional()
    {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    match row {
        Some(pubkey) => Json(json!({
            "ok": true,
            "pubkey": pubkey,
        }))
        .into_response(),
        None => err_resp(
            StatusCode::NOT_FOUND,
            "该邮箱尚未开启在线分享公钥（请对方登录/同步一次客户端）".into(),
        ),
    }
}

async fn shares_send_direct(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Json(req): Json<SendDirectShareRequest>,
) -> Response {
    let (account_id, token) = match extract_auth_headers(&headers) {
        Ok(pair) => pair,
        Err((st, m)) => return err_resp(st, m),
    };
    if let Err((st, m)) = authenticate_account(&state, &account_id, &token).await {
        return err_resp(st, m);
    }
    let limits = match state.quota_policy.limits_for_account(&account_id).await {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if !limits.cloud_write_allowed {
        return QuotaCheckError::new(
            StatusCode::PAYMENT_REQUIRED,
            QuotaRejectCode::CloudTrialExpired,
            "60-day free cloud sync trial expired; local vault remains accessible (Fail-Open). Upgrade to Pro or switch to self-hosted veyl-relay to resume cloud shares.",
        )
        .with_details(json!({
            "trial_expires_at": limits.trial_expires_at,
            "tier": limits.tier_label,
        }))
        .into_response();
    }

    let share_id = req.share_id.trim();
    if share_id.is_empty() || share_id.len() > 128 {
        return err_resp(StatusCode::BAD_REQUEST, "invalid share_id".into());
    }
    if req.sealed_b64.len() > MAX_SHARE_PAYLOAD_B64_BYTES {
        return err_resp(StatusCode::PAYLOAD_TOO_LARGE, "share payload exceeds 64 MiB".into());
    }
    let sealed_bytes = match STANDARD.decode(req.sealed_b64.trim()) {
        Ok(b) if !b.is_empty() => b,
        _ => return err_resp(StatusCode::BAD_REQUEST, "invalid sealed_b64".into()),
    };
    let sig_bytes = match STANDARD.decode(req.sender_sig_b64.trim()) {
        Ok(b) if b.len() == 64 => b,
        _ => return err_resp(StatusCode::BAD_REQUEST, "invalid sender_sig_b64".into()),
    };
    let recipient_email_norm = match veyl_crypto::validate_email(&req.recipient_email) {
        Ok(e) => e,
        Err(_) => return err_resp(StatusCode::BAD_REQUEST, "请输入有效的接收方邮箱".into()),
    };

    let store = state.store.lock().await;
    let sender_row: Option<(String, String)> = match store
        .conn
        .query_row(
            "SELECT email, sign_public_key_b64 FROM relay_account_keys WHERE account_id = ?1",
            params![account_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
    {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let Some((sender_email, sender_sign_pk_b64)) = sender_row else {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "发送方尚未发布分享公钥，请先执行公钥同步".into(),
        );
    };

    let sender_pk_vec = match STANDARD.decode(sender_sign_pk_b64.trim()) {
        Ok(v) => v,
        Err(_) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, "corrupt sender pubkey".into()),
    };
    let sender_pk: [u8; 32] = match sender_pk_vec.try_into() {
        Ok(k) => k,
        Err(_) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, "corrupt sender pubkey size".into()),
    };

    let recipient_account_id: Option<String> = match store
        .conn
        .query_row(
            "SELECT account_id FROM relay_account_keys WHERE email = ?1",
            params![recipient_email_norm],
            |r| r.get(0),
        )
        .optional()
    {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let Some(recipient_account_id) = recipient_account_id else {
        return err_resp(
            StatusCode::NOT_FOUND,
            "接收方邮箱尚未开启在线分享公钥（请对方登录/同步一次客户端）".into(),
        );
    };

    let sig_msg = direct_share_sig_message(
        share_id,
        &account_id,
        &recipient_account_id,
        &sealed_bytes,
    );
    if verify_ed25519(&sender_pk, &sig_msg, &sig_bytes).is_err() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "direct share sender Ed25519 signature verification failed".into(),
        );
    }

    let now = now_unix();
    if let Some(exp) = req.expires_at {
        if exp <= now {
            return err_resp(StatusCode::BAD_REQUEST, "expires_at must be in the future".into());
        }
    }

    if let Err(e) = store.conn.execute(
        "INSERT INTO relay_direct_shares (share_id, sender_account_id, sender_email, sender_sign_pk_b64, recipient_account_id, sealed_b64, sender_sig_b64, created_at, expires_at, consumed)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0)",
        params![
            share_id,
            account_id,
            sender_email,
            sender_sign_pk_b64,
            recipient_account_id,
            req.sealed_b64.trim(),
            req.sender_sig_b64.trim(),
            now,
            req.expires_at
        ],
    ) {
        return err_resp(StatusCode::CONFLICT, format!("failed to store direct share: {e}"));
    }

    Json(json!({
        "ok": true,
        "share_id": share_id,
        "recipient_account_id": recipient_account_id,
        "recipient_email": recipient_email_norm,
    }))
    .into_response()
}

async fn shares_list_inbox(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
) -> Response {
    let (account_id, token) = match extract_auth_headers(&headers) {
        Ok(pair) => pair,
        Err((st, m)) => return err_resp(st, m),
    };
    if let Err((st, m)) = authenticate_account(&state, &account_id, &token).await {
        return err_resp(st, m);
    }

    let now = now_unix();
    let store = state.store.lock().await;
    let _ = store.conn.execute(
        "DELETE FROM relay_direct_shares WHERE recipient_account_id = ?1 AND expires_at IS NOT NULL AND expires_at <= ?2",
        params![account_id, now],
    );

    let mut stmt = match store.conn.prepare(
        "SELECT share_id, sender_account_id, sender_email, sender_sign_pk_b64, sealed_b64, sender_sig_b64, created_at, expires_at
         FROM relay_direct_shares
         WHERE recipient_account_id = ?1 AND consumed = 0 AND (expires_at IS NULL OR expires_at > ?2)
         ORDER BY created_at DESC",
    ) {
        Ok(s) => s,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let rows = match stmt.query_map(params![account_id, now], |r| {
        Ok(json!({
            "share_id": r.get::<_, String>(0)?,
            "sender_account_id": r.get::<_, String>(1)?,
            "sender_email": r.get::<_, String>(2)?,
            "sender_sign_pk_b64": r.get::<_, String>(3)?,
            "sealed_b64": r.get::<_, String>(4)?,
            "sender_sig_b64": r.get::<_, String>(5)?,
            "created_at": r.get::<_, i64>(6)?,
            "expires_at": r.get::<_, Option<i64>>(7)?,
        }))
    }) {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let mut shares = Vec::new();
    for row in rows {
        match row {
            Ok(v) => shares.push(v),
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        }
    }

    Json(json!({
        "ok": true,
        "shares": shares,
    }))
    .into_response()
}

async fn shares_ack_inbox(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    AxumPath(share_id): AxumPath<String>,
    body: Option<Json<AckDirectShareRequest>>,
) -> Response {
    let (account_id, token) = match extract_auth_headers(&headers) {
        Ok(pair) => pair,
        Err((st, m)) => return err_resp(st, m),
    };
    if let Err((st, m)) = authenticate_account(&state, &account_id, &token).await {
        return err_resp(st, m);
    }

    let action = body
        .and_then(|b| b.0.action)
        .unwrap_or_else(|| "accept".to_string());
    let store = state.store.lock().await;
    let deleted = match store.conn.execute(
        "DELETE FROM relay_direct_shares WHERE share_id = ?1 AND recipient_account_id = ?2",
        params![share_id.trim(), account_id],
    ) {
        Ok(n) => n,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    if deleted == 0 {
        return err_resp(StatusCode::NOT_FOUND, "share not found in inbox".into());
    }

    Json(json!({
        "ok": true,
        "share_id": share_id.trim(),
        "action": action,
    }))
    .into_response()
}

async fn shares_create_drop(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Json(req): Json<CreateShareDropRequest>,
) -> Response {
    let (account_id, token) = match extract_auth_headers(&headers) {
        Ok(pair) => pair,
        Err((st, m)) => return err_resp(st, m),
    };
    if let Err((st, m)) = authenticate_account(&state, &account_id, &token).await {
        return err_resp(st, m);
    }

    let limits = match state.quota_policy.limits_for_account(&account_id).await {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if !limits.cloud_write_allowed {
        return QuotaCheckError::new(
            StatusCode::PAYMENT_REQUIRED,
            QuotaRejectCode::CloudTrialExpired,
            "60-day free cloud sync trial expired; local vault remains accessible (Fail-Open). Upgrade to Pro or switch to self-hosted veyl-relay to create new cloud shares.",
        )
        .with_details(json!({
            "trial_expires_at": limits.trial_expires_at,
            "tier": limits.tier_label,
        }))
        .into_response();
    }
    let effective_max_share_bytes = limits
        .max_share_payload_bytes
        .min(MAX_SHARE_PAYLOAD_B64_BYTES);
    if req.sealed_b64.len() > effective_max_share_bytes {
        return QuotaCheckError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            QuotaRejectCode::SharePayloadTooLarge,
            format!("drop payload exceeds limit of {effective_max_share_bytes} bytes"),
        )
        .with_details(json!({
            "max_share_payload_bytes": effective_max_share_bytes,
            "tier": limits.tier_label,
        }))
        .into_response();
    }
    match STANDARD.decode(req.sealed_b64.trim()) {
        Ok(b) if !b.is_empty() => {}
        _ => return err_resp(StatusCode::BAD_REQUEST, "invalid sealed_b64".into()),
    }

    if let Some(req_ttl) = req.ttl_sec {
        if req_ttl > limits.max_share_ttl_sec {
            return QuotaCheckError::new(
                StatusCode::PAYMENT_REQUIRED,
                QuotaRejectCode::ShareTtlExceeded,
                format!(
                    "drop ttl_sec exceeds tier limit of {} seconds",
                    limits.max_share_ttl_sec
                ),
            )
            .with_details(json!({
                "max_share_ttl_sec": limits.max_share_ttl_sec,
                "tier": limits.tier_label,
            }))
            .into_response();
        }
    }
    if let Some(req_claims) = req.max_claims {
        if req_claims > limits.max_share_claims {
            return QuotaCheckError::new(
                StatusCode::PAYMENT_REQUIRED,
                QuotaRejectCode::ShareClaimsExceeded,
                format!(
                    "drop max_claims exceeds tier limit of {}",
                    limits.max_share_claims
                ),
            )
            .with_details(json!({
                "max_share_claims": limits.max_share_claims,
                "tier": limits.tier_label,
            }))
            .into_response();
        }
    }

    let now = now_unix();
    let default_ttl = 604_800.min(limits.max_share_ttl_sec);
    let ttl_sec = req
        .ttl_sec
        .unwrap_or(default_ttl)
        .clamp(60, limits.max_share_ttl_sec);
    let default_claims = 5.min(limits.max_share_claims);
    let max_claims = req
        .max_claims
        .unwrap_or(default_claims)
        .clamp(1, limits.max_share_claims);
    let expires_at = now + ttl_sec;
    let share_id = Uuid::now_v7().to_string();

    let store = state.store.lock().await;
    if let Err(e) = store.conn.execute(
        "INSERT INTO relay_share_drops (share_id, creator_account_id, sealed_b64, remaining_claims, created_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            share_id,
            account_id,
            req.sealed_b64.trim(),
            max_claims,
            now,
            expires_at
        ],
    ) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }

    Json(json!({
        "ok": true,
        "share_id": share_id,
        "created_at": now,
        "expires_at": expires_at,
        "max_claims": max_claims,
        "remaining_claims": max_claims,
    }))
    .into_response()
}

async fn shares_drop_meta(
    State(state): State<Arc<RelayState>>,
    AxumPath(share_id): AxumPath<String>,
) -> Response {
    let sid = share_id.trim().to_string();
    let now = now_unix();
    let store = state.store.lock().await;

    let row: Option<(i64, i64, i64)> = match store
        .conn
        .query_row(
            "SELECT remaining_claims, created_at, expires_at FROM relay_share_drops WHERE share_id = ?1",
            params![sid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
    {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let Some((remaining_claims, created_at, expires_at)) = row else {
        return err_resp(
            StatusCode::NOT_FOUND,
            "share drop not found or already claimed".into(),
        );
    };

    if expires_at <= now {
        let _ = store
            .conn
            .execute("DELETE FROM relay_share_drops WHERE share_id = ?1", params![sid]);
        return err_resp(StatusCode::GONE, "share drop expired".into());
    }
    if remaining_claims <= 0 {
        let _ = store
            .conn
            .execute("DELETE FROM relay_share_drops WHERE share_id = ?1", params![sid]);
        return err_resp(StatusCode::GONE, "share drop claim limit reached".into());
    }

    Json(json!({
        "ok": true,
        "share_id": sid,
        "created_at": created_at,
        "expires_at": expires_at,
        "remaining_claims": remaining_claims,
    }))
    .into_response()
}

async fn shares_claim_drop(
    State(state): State<Arc<RelayState>>,
    AxumPath(share_id): AxumPath<String>,
) -> Response {
    let sid = share_id.trim().to_string();
    let now = now_unix();
    let store = state.store.lock().await;
    let tx = match store.conn.unchecked_transaction() {
        Ok(t) => t,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let row: Option<(String, i64, i64, i64)> = match tx
        .query_row(
            "SELECT sealed_b64, remaining_claims, created_at, expires_at FROM relay_share_drops WHERE share_id = ?1",
            params![sid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
    {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let Some((sealed_b64, remaining_claims, created_at, expires_at)) = row else {
        return err_resp(
            StatusCode::NOT_FOUND,
            "share drop not found or already claimed".into(),
        );
    };

    if expires_at <= now {
        let _ = tx.execute("DELETE FROM relay_share_drops WHERE share_id = ?1", params![sid]);
        let _ = tx.commit();
        return err_resp(StatusCode::GONE, "share drop expired".into());
    }
    if remaining_claims <= 0 {
        let _ = tx.execute("DELETE FROM relay_share_drops WHERE share_id = ?1", params![sid]);
        let _ = tx.commit();
        return err_resp(StatusCode::GONE, "share drop claim limit reached".into());
    }

    let next_claims = remaining_claims - 1;
    let update_res = if next_claims <= 0 {
        tx.execute("DELETE FROM relay_share_drops WHERE share_id = ?1", params![sid])
    } else {
        tx.execute(
            "UPDATE relay_share_drops SET remaining_claims = ?1 WHERE share_id = ?2",
            params![next_claims, sid],
        )
    };
    if let Err(e) = update_res.and_then(|_| tx.commit()) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }

    Json(json!({
        "ok": true,
        "share_id": sid,
        "sealed_b64": sealed_b64,
        "created_at": created_at,
        "expires_at": expires_at,
        "remaining_claims": next_claims,
    }))
    .into_response()
}

async fn devices_list(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
) -> Response {
    let (account_id, token) = match extract_auth_headers(&headers) {
        Ok(pair) => pair,
        Err((st, m)) => return err_resp(st, m),
    };
    if let Err((st, m)) = authenticate_account(&state, &account_id, &token).await {
        return err_resp(st, m);
    }
    let limits = match state.quota_policy.limits_for_account(&account_id).await {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let now = now_unix();
    let store = state.store.lock().await;
    let devices = match store.list_active_devices(&account_id) {
        Ok(d) => d,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let revokes_used_30d = store
        .count_device_revokes_since(
            &account_id,
            now.saturating_sub(crate::policy::FREE_DEVICE_REVOKE_WINDOW_SEC),
        )
        .unwrap_or(0);
    let storage_bytes = store.account_storage_bytes(&account_id).unwrap_or(0);
    let require_device_revoke_otp =
        limits.require_device_revoke_otp && state.require_email_verification;
    Json(json!({
        "ok": true,
        "tier": limits.tier_label,
        "devices": devices,
        "max_devices": limits.max_devices,
        "revokes_used_30d": revokes_used_30d,
        "max_device_revokes_per_30d": limits.max_device_revokes_per_30d,
        "require_device_revoke_otp": require_device_revoke_otp,
        "cloud_write_allowed": limits.cloud_write_allowed,
        "trial_expires_at": limits.trial_expires_at,
        "storage_bytes": storage_bytes,
        "max_storage_bytes": limits.max_storage_bytes,
        "max_share_payload_bytes": limits.max_share_payload_bytes,
        "max_share_ttl_sec": limits.max_share_ttl_sec,
        "max_share_claims": limits.max_share_claims,
    }))
    .into_response()
}

async fn devices_revoke(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    AxumPath(device_id): AxumPath<String>,
    body: Option<Json<RevokeDeviceRequest>>,
) -> Response {
    let (account_id, token) = match extract_auth_headers(&headers) {
        Ok(pair) => pair,
        Err((st, m)) => return err_resp(st, m),
    };
    if let Err((st, m)) = authenticate_account(&state, &account_id, &token).await {
        return err_resp(st, m);
    }
    let limits = match state.quota_policy.limits_for_account(&account_id).await {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let dev_id = device_id.trim();
    let now = now_unix();
    let since = now.saturating_sub(crate::policy::FREE_DEVICE_REVOKE_WINDOW_SEC);

    let (active_dev, revokes_used_30d, email_opt) = {
        let store = state.store.lock().await;
        let dev = match store.get_active_device(&account_id, dev_id) {
            Ok(d) => d,
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        };
        let used = match store.count_device_revokes_since(&account_id, since) {
            Ok(c) => c,
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        };
        let email = match store.account_email(&account_id) {
            Ok(e) => e,
            Err((st, m)) => return err_resp(st, m),
        };
        (dev, used, email)
    };

    if active_dev.is_none() {
        return Json(json!({
            "ok": true,
            "device_id": dev_id,
            "revoked": false,
            "revokes_used_30d": revokes_used_30d,
            "max_device_revokes_per_30d": limits.max_device_revokes_per_30d,
        }))
        .into_response();
    }

    if let Err(qerr) = state
        .quota_policy
        .check_device_revoke(&account_id, revokes_used_30d)
        .await
    {
        return qerr.into_response();
    }

    let require_otp = limits.require_device_revoke_otp && state.require_email_verification;
    let verification_code = body
        .and_then(|Json(req)| req.verification_code)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let revoked_record = {
        let store = state.store.lock().await;
        if require_otp {
            let Some(ref code) = verification_code else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "ok": false,
                        "code": "DEVICE_REVOKE_OTP_REQUIRED",
                        "error": "请先获取并输入邮箱 6 位解绑验证码",
                    })),
                )
                    .into_response();
            };
            let Some(ref email) = email_opt else {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "账号未绑定邮箱，无法完成解绑验证码校验".into(),
                );
            };
            if let Err((st, err_body)) =
                store.verify_and_consume_email_code(email, "revoke_device", code)
            {
                return (st, Json(err_body)).into_response();
            }
        }
        match store.revoke_device_with_audit(&account_id, dev_id, now) {
            Ok(rec) => rec,
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        }
    };

    if let Some(ref rec) = revoked_record {
        if let Some(ref email) = email_opt {
            state.mailer.notify_async(SecurityMailEvent::DeviceRevokedAlert {
                account_email: email.clone(),
                device_name: rec.device_name.clone(),
                platform: rec.platform.clone(),
                device_id: rec.device_id.clone(),
            });
        }
    }

    let updated_revokes = if revoked_record.is_some() {
        revokes_used_30d.saturating_add(1)
    } else {
        revokes_used_30d
    };
    Json(json!({
        "ok": true,
        "device_id": dev_id,
        "revoked": revoked_record.is_some(),
        "revokes_used_30d": updated_revokes,
        "max_device_revokes_per_30d": limits.max_device_revokes_per_30d,
    }))
    .into_response()
}

pub async fn cors_middleware(req: AxumRequest, next: Next) -> Response {
    let mut resp = if req.method() == Method::OPTIONS {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };
    let headers = resp.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, DELETE, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "Content-Type, X-Veyl-Account, X-Veyl-Auth, X-Veyl-Device, X-Veyl-Device-Name, X-Veyl-Platform",
        ),
    );
    resp
}

#[derive(Debug, Deserialize)]
struct PutBlobRequest {
    vault_id: String,
    crypto_version: u16,
    nonce_b64: String,
    ciphertext_b64: String,
    size_bytes: u64,
    #[serde(default)]
    updated_at: Option<i64>,
}

async fn sync_put_blob(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    AxumPath(blob_id): AxumPath<String>,
    Json(req): Json<PutBlobRequest>,
) -> Response {
    let (account_id, token) = match extract_auth_headers(&headers) {
        Ok(pair) => pair,
        Err((st, m)) => return err_resp(st, m),
    };
    if let Err((st, m)) = authenticate_account(&state, &account_id, &token).await {
        return err_resp(st, m);
    }
    let limits = match state.quota_policy.limits_for_account(&account_id).await {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if !limits.cloud_write_allowed {
        return QuotaCheckError::new(
            StatusCode::PAYMENT_REQUIRED,
            QuotaRejectCode::CloudTrialExpired,
            "60-day free cloud sync trial expired; local vault remains accessible (Fail-Open). Upgrade to Pro or switch to self-hosted veyl-relay to upload encrypted files.",
        )
        .with_details(json!({
            "trial_expires_at": limits.trial_expires_at,
            "tier": limits.tier_label,
        }))
        .into_response();
    }
    let clean_blob_id = blob_id.trim().to_string();
    if clean_blob_id.is_empty() || req.vault_id.trim().is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "invalid blob_id or vault_id".into());
    }
    if req.size_bytes > MAX_FILE_BYTES {
        return err_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "单个文件大小不能超过 10 MB".into(),
        );
    }
    let nonce_bytes = match STANDARD.decode(req.nonce_b64.trim()) {
        Ok(b) if b.len() == 24 => b,
        _ => return err_resp(StatusCode::BAD_REQUEST, "invalid nonce_b64".into()),
    };
    let _ = nonce_bytes;
    let ciphertext_bytes = match STANDARD.decode(req.ciphertext_b64.trim()) {
        Ok(b) if b.len() >= 16 && b.len() <= (MAX_FILE_BYTES as usize) + 1024 => b,
        Ok(b) if b.len() > (MAX_FILE_BYTES as usize) + 1024 => {
            return err_resp(
                StatusCode::PAYLOAD_TOO_LARGE,
                "单个文件密文超过 10 MB 上限".into(),
            );
        }
        _ => return err_resp(StatusCode::BAD_REQUEST, "invalid ciphertext_b64".into()),
    };
    let _ = ciphertext_bytes;

    let store = state.store.lock().await;
    let used_other: i64 = match store.conn.query_row(
        "SELECT COALESCE(SUM(size_bytes), 0) FROM relay_file_blobs WHERE account_id = ?1 AND blob_id != ?2",
        params![account_id, clean_blob_id],
        |r| r.get(0),
    ) {
        Ok(v) => v,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let used_total = (used_other.max(0) as u64).saturating_add(req.size_bytes);
    if used_total > MAX_TOTAL_FILE_BYTES {
        return err_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "云端文件总存储空间将超过 50 MB 上限".into(),
        );
    }
    let ts = req.updated_at.unwrap_or_else(now_unix);
    if let Err(e) = store.conn.execute(
        "INSERT INTO relay_file_blobs (account_id, blob_id, vault_id, crypto_version, nonce_b64, ciphertext_b64, size_bytes, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(account_id, blob_id) DO UPDATE SET
           vault_id = excluded.vault_id,
           crypto_version = excluded.crypto_version,
           nonce_b64 = excluded.nonce_b64,
           ciphertext_b64 = excluded.ciphertext_b64,
           size_bytes = excluded.size_bytes,
           updated_at = excluded.updated_at",
        params![
            account_id,
            clean_blob_id,
            req.vault_id.trim(),
            req.crypto_version,
            req.nonce_b64.trim(),
            req.ciphertext_b64.trim(),
            req.size_bytes as i64,
            ts
        ],
    ) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }

    Json(json!({
        "ok": true,
        "blob_id": clean_blob_id,
        "size_bytes": req.size_bytes,
        "used_bytes": used_total,
    }))
    .into_response()
}

async fn sync_get_blob(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    AxumPath(blob_id): AxumPath<String>,
) -> Response {
    let (account_id, token) = match extract_auth_headers(&headers) {
        Ok(pair) => pair,
        Err((st, m)) => return err_resp(st, m),
    };
    if let Err((st, m)) = authenticate_account(&state, &account_id, &token).await {
        return err_resp(st, m);
    }
    let clean_blob_id = blob_id.trim();
    let store = state.store.lock().await;
    let row: Option<(String, u16, String, String, i64, i64)> = match store
        .conn
        .query_row(
            "SELECT vault_id, crypto_version, nonce_b64, ciphertext_b64, size_bytes, updated_at
             FROM relay_file_blobs WHERE account_id = ?1 AND blob_id = ?2",
            params![account_id, clean_blob_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()
    {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let Some((vault_id, crypto_version, nonce_b64, ciphertext_b64, size_bytes, updated_at)) = row
    else {
        return err_resp(StatusCode::NOT_FOUND, "blob not found".into());
    };

    Json(json!({
        "ok": true,
        "blob": {
            "blob_id": clean_blob_id,
            "vault_id": vault_id,
            "crypto_version": crypto_version,
            "nonce_b64": nonce_b64,
            "ciphertext_b64": ciphertext_b64,
            "size_bytes": size_bytes.max(0) as u64,
            "deleted": false,
            "updated_at": updated_at,
        }
    }))
    .into_response()
}

async fn sync_delete_blob(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    AxumPath(blob_id): AxumPath<String>,
) -> Response {
    let (account_id, token) = match extract_auth_headers(&headers) {
        Ok(pair) => pair,
        Err((st, m)) => return err_resp(st, m),
    };
    if let Err((st, m)) = authenticate_account(&state, &account_id, &token).await {
        return err_resp(st, m);
    }
    let clean_blob_id = blob_id.trim();
    let store = state.store.lock().await;
    if let Err(e) = store.conn.execute(
        "DELETE FROM relay_file_blobs WHERE account_id = ?1 AND blob_id = ?2",
        params![account_id, clean_blob_id],
    ) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    Json(json!({
        "ok": true,
        "blob_id": clean_blob_id,
        "deleted": true,
    }))
    .into_response()
}


pub fn sync_router(state: Arc<RelayState>) -> Router {
    Router::new()
        .route("/_veyl/sync/health", get(sync_health))
        .route("/_veyl/auth/send-code", post(auth_send_code))
        .route("/_veyl/auth/register", post(auth_register))
        .route("/_veyl/auth/reset-account", post(auth_reset_account))
        .route("/_veyl/sync/bootstrap", post(sync_bootstrap))
        .route("/_veyl/sync/prelogin", post(sync_prelogin))
        .route("/_veyl/sync/login", post(sync_login))
        .route("/_veyl/sync/change-password", post(sync_change_password))
        .route("/_veyl/sync/hint", post(sync_set_hint))
        .route("/_veyl/sync/recovery/setup", post(sync_recovery_setup))
        .route("/_veyl/sync/recovery/fetch", post(sync_recovery_fetch))
        .route("/_veyl/sync/recover", post(sync_recover_with_code))
        .route(
            "/_veyl/sync/push",
            post(sync_push).layer(DefaultBodyLimit::max(MAX_SYNC_PUSH_BODY_BYTES)),
        )
        .route("/_veyl/sync/pull", get(sync_pull))
        .route(
            "/_veyl/sync/blobs/:blob_id",
            put(sync_put_blob)
                .get(sync_get_blob)
                .delete(sync_delete_blob)
                .layer(DefaultBodyLimit::max(16 * 1024 * 1024)),
        )
        .route("/_veyl/sync/notify-test", post(sync_notify_test))
        .route("/_veyl/devices", get(devices_list))
        .route("/_veyl/devices/:device_id/revoke", post(devices_revoke))
        .route(
            "/_veyl/shares/pubkey",
            post(shares_publish_pubkey).get(shares_lookup_pubkey),
        )
        .route(
            "/_veyl/shares/send",
            post(shares_send_direct).layer(DefaultBodyLimit::max(MAX_SHARE_BODY_BYTES)),
        )
        .route("/_veyl/shares/inbox", get(shares_list_inbox))
        .route("/_veyl/shares/inbox/:share_id/ack", post(shares_ack_inbox))
        .route(
            "/_veyl/shares/drop",
            post(shares_create_drop).layer(DefaultBodyLimit::max(MAX_SHARE_BODY_BYTES)),
        )
        .route("/_veyl/shares/drop/:share_id/meta", get(shares_drop_meta))
        .route("/_veyl/shares/drop/:share_id/claim", post(shares_claim_drop))
        .with_state(state)
        .layer(middleware::from_fn(cors_middleware))
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use tower::ServiceExt;
    use veyl_crypto::{derive_account_keys, KdfParams};
    use veyl_store::{ItemPayload, LoginPayload, TotpConfig, VaultStore};

    #[tokio::test]
    async fn zero_knowledge_sync_roundtrip_and_conflict_copy() {
        let relay_store = RelayStore::open_in_memory().unwrap();
        let relay_state = RelayState::new(relay_store);
        let app = sync_router(relay_state.clone());

        // Device A initializes and adds a Login + TOTP
        let mut dev_a = VaultStore::open_in_memory().unwrap();
        let pw = "MasterSyncPass#2026!";
        dev_a.init_account("chenzi@veyl.dev", pw, "MacBook", "macos").unwrap();
        let v_a = dev_a.default_personal_vault_id().unwrap();
        let item_id = dev_a
            .put_item(
                &v_a,
                None,
                ItemPayload::Login(LoginPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "SensitiveGitHub".into(),
                    tags: vec!["dev".into()],
                    username: "chenzi".into(),
                    password: "SuperSecretPasswordXYZ".into(),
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

        let exp_a = dev_a.export_sync_state(true).unwrap();
        let boot_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/bootstrap")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "bundle": exp_a.bundle,
                            "auth_token_b64": exp_a.auth_token_b64,
                            "vaults": exp_a.vaults,
                            "items": exp_a.items,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(boot_resp.status(), StatusCode::OK);
        let boot_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(boot_resp.into_body(), 1_000_000).await.unwrap())
                .unwrap();
        let c1 = boot_json["cursor"].as_i64().unwrap();
        dev_a.mark_items_synced(&[(item_id.clone(), 1)], Some(c1)).unwrap();

        // Zero-knowledge assertion: relay DB has zero plaintext titles, passwords, or TOTP secrets
        {
            let guard = relay_state.store.lock().await;
            let raw_ct: String = guard
                .raw_connection()
                .query_row(
                    "SELECT ciphertext_b64 FROM relay_items WHERE item_id = ?1",
                    params![item_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(!raw_ct.contains("SuperSecretPasswordXYZ"));
            assert!(!raw_ct.contains("SensitiveGitHub"));
            assert!(!raw_ct.contains("JBSWY3DPEHPK3PXP"));
        }

        // Device B prelogin + login + import_remote_account_bundle
        let pre_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/prelogin")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({ "email": "chenzi@veyl.dev" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pre_resp.status(), StatusCode::OK);
        let pre_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(pre_resp.into_body(), 1_000_000).await.unwrap())
                .unwrap();

        let salt_arr: [u8; 32] = STANDARD
            .decode(pre_json["account_salt_b64"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let kdf_p: KdfParams =
            serde_json::from_str(pre_json["kdf_params_json"].as_str().unwrap()).unwrap();
        let derived_b = derive_account_keys(pw, "chenzi@veyl.dev", &salt_arr, &kdf_p, None).unwrap();
        let auth_b = STANDARD.encode(derived_b.server_auth_key.0);

        let login_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "email": "chenzi@veyl.dev", "auth_token_b64": auth_b }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_resp.status(), StatusCode::OK);
        let login_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(login_resp.into_body(), 1_000_000).await.unwrap())
                .unwrap();
        let bundle_b: SyncAccountBundle = serde_json::from_value(login_json["account"].clone()).unwrap();
        let vaults_b: Vec<SyncVaultRecord> = serde_json::from_value(login_json["vaults"].clone()).unwrap();
        let items_b: Vec<SyncItemRecord> = serde_json::from_value(login_json["items"].clone()).unwrap();
        let cursor_b = login_json["cursor"].as_i64().unwrap();

        let mut dev_b = VaultStore::open_in_memory().unwrap();
        let imported_cnt = dev_b
            .import_remote_account_bundle(
                &bundle_b,
                &vaults_b,
                &items_b,
                cursor_b,
                pw,
                "iPhone",
                "ios",
                Some("http://127.0.0.1:4789"),
            )
            .unwrap();
        assert_eq!(imported_cnt, 1);
        assert_eq!(dev_b.list_totp_items().unwrap().len(), 1);

        // Concurrent edit conflict test:
        // Both A and B modify item_id independently offline; A pushes rev 2 first; B pushes rev 2 expecting base 1 -> conflict copy!
        dev_a.put_item(
            &v_a,
            Some(&item_id),
            ItemPayload::Login(LoginPayload {
                attachments: Vec::new(),
                project: None,
                title: "GitHub From Mac".into(),
                tags: vec![],
                username: "chenzi".into(),
                password: "pwA".into(),
                uris: vec![],
                totp: None,
                notes: None,
            }),
        )
        .unwrap();
        let push_a_state = dev_a.export_sync_state(false).unwrap();
        let push_a_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/push")
                    .header("content-type", "application/json")
                    .header("x-veyl-account", &push_a_state.account_id)
                    .header("x-veyl-auth", &push_a_state.auth_token_b64)
                    .body(Body::from(
                        json!({
                            "vaults": push_a_state.vaults,
                            "items": push_a_state.items.iter().map(|i| json!({
                                "item": i,
                                "expected_base_revision": 1
                            })).collect::<Vec<_>>(),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(push_a_resp.status(), StatusCode::OK);

        // Device B also edits item_id -> rev 2 locally (based on base 1)
        dev_b.put_item(
            &v_a,
            Some(&item_id),
            ItemPayload::Login(LoginPayload {
                attachments: Vec::new(),
                project: None,
                title: "GitHub From iPhone".into(),
                tags: vec![],
                username: "chenzi".into(),
                password: "pwB".into(),
                uris: vec![],
                totp: None,
                notes: None,
            }),
        )
        .unwrap();
        let push_b_state = dev_b.export_sync_state(false).unwrap();
        let push_b_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/push")
                    .header("content-type", "application/json")
                    .header("x-veyl-account", &push_b_state.account_id)
                    .header("x-veyl-auth", &push_b_state.auth_token_b64)
                    .body(Body::from(
                        json!({
                            "vaults": push_b_state.vaults,
                            "items": push_b_state.items.iter().map(|i| json!({
                                "item": i,
                                "expected_base_revision": 1
                            })).collect::<Vec<_>>(),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let push_b_json: PushResponse =
            serde_json::from_slice(&to_bytes(push_b_resp.into_body(), 1_000_000).await.unwrap())
                .unwrap();
        assert_eq!(push_b_json.conflicts.len(), 1);

        let apply_res = dev_b
            .apply_remote_sync_items(&[], &push_b_json.conflicts, push_b_json.cursor, "iPhone")
            .unwrap();
        assert_eq!(apply_res.conflicts.len(), 1);
        assert_eq!(dev_b.list_summaries(None, None).unwrap().len(), 2);
    }

    #[tokio::test]
    async fn security_email_notifications_and_rate_limit() {
        use tokio::net::TcpListener;

        let captured: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_srv = captured.clone();

        let mock_mail = Router::new().route(
            "/send",
            post(move |Json(payload): Json<serde_json::Value>| {
                let captured = captured_srv.clone();
                async move {
                    captured.lock().await.push(payload);
                    Json(json!({ "success": true, "result": { "messageId": "mock-id-1" } }))
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, mock_mail).await.unwrap();
        });

        let mailer = RelayMailer::new(MailerConfig {
            provider: MailProvider::Cloudflare,
            api_token: "cf_secret_token_never_leaked".into(),
            account_id: Some("acct_test".into()),
            from: "KuroPass <noreply@kuropass.com>".into(),
            reply_to: None,
            alert_to_override: Some("alerts@example.com".into()),
            endpoint_override: Some(format!("http://{addr}/send")),
            cooldown_sec: 300,
        });
        let relay_store = RelayStore::open_in_memory().unwrap();
        let app = sync_router(RelayState::with_mailer(relay_store, mailer));

        // 1. Health reports email_notifications: true
        let health_resp = app
            .clone()
            .oneshot(Request::builder().uri("/_veyl/sync/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let health_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(health_resp.into_body(), 100_000).await.unwrap()).unwrap();
        assert_eq!(health_json["email_notifications"], true);

        // 2. Bootstrap triggers SyncActivated email
        let mut dev = VaultStore::open_in_memory().unwrap();
        let pw = "MasterAlertPass#2026!";
        dev.init_account("alice@kuropass.com", pw, "Mac", "macos").unwrap();
        let v_id = dev.default_personal_vault_id().unwrap();
        dev.put_item(
            &v_id,
            None,
            ItemPayload::Login(LoginPayload {
                attachments: Vec::new(),
                project: None,
                title: "TopSecretBank".into(),
                tags: vec![],
                username: "alice".into(),
                password: "BankPassword999!".into(),
                uris: vec![],
                totp: None,
                notes: None,
            }),
        )
        .unwrap();
        let exp = dev.export_sync_state(true).unwrap();

        let boot_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/bootstrap")
                    .header("content-type", "application/json")
                    .header("cf-connecting-ip", "203.0.113.10")
                    .body(Body::from(
                        json!({
                            "bundle": exp.bundle,
                            "auth_token_b64": exp.auth_token_b64,
                            "vaults": exp.vaults,
                            "items": exp.items,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(boot_resp.status(), StatusCode::OK);

        // 3. Repeated failed login sends only ONE AuthFailed email within cooldown
        let bad_auth = STANDARD.encode([0x42u8; 32]);
        for _ in 0..2 {
            let bad_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/_veyl/sync/login")
                        .header("content-type", "application/json")
                        .header("cf-connecting-ip", "198.51.100.77")
                        .body(Body::from(
                            json!({ "email": "alice@kuropass.com", "auth_token_b64": bad_auth }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(bad_resp.status(), StatusCode::UNAUTHORIZED);
        }

        // 4. Successful login triggers NewDeviceLogin email
        let ok_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/login")
                    .header("content-type", "application/json")
                    .header("cf-connecting-ip", "192.0.2.55")
                    .header("user-agent", "KuroPass-iOS/1.0")
                    .body(Body::from(
                        json!({ "email": "alice@kuropass.com", "auth_token_b64": exp.auth_token_b64 }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);

        // 5. notify-test rejects unauthorized and delivers authorized TestAlert
        let unauth_test = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/notify-test")
                    .header("x-veyl-account", &exp.account_id)
                    .header("x-veyl-auth", &bad_auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_test.status(), StatusCode::UNAUTHORIZED);

        let auth_test = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/notify-test")
                    .header("x-veyl-account", &exp.account_id)
                    .header("x-veyl-auth", &exp.auth_token_b64)
                    .header("cf-connecting-ip", "192.0.2.88")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_test.status(), StatusCode::OK);

        // Wait briefly for spawned async alert tasks to deliver to local mock HTTP server
        for _ in 0..30 {
            if captured.lock().await.len() >= 4 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        let sent = captured.lock().await.clone();
        assert_eq!(sent.len(), 4, "expected SyncActivated + 1 AuthFailed + NewDeviceLogin + TestAlert");
        let serialized = serde_json::to_string(&sent).unwrap();
        assert!(!serialized.contains("BankPassword999!"));
        assert!(!serialized.contains("TopSecretBank"));
        assert!(!serialized.contains("MasterAlertPass#2026!"));
        assert!(!serialized.contains("cf_secret_token_never_leaked"));
        assert!(!serialized.contains("203.0.113.10"));
        assert!(!serialized.contains("198.51.100.77"));
        assert!(!serialized.contains("192.0.2.55"));
        assert!(!serialized.contains("192.0.2.88"));
        assert!(!serialized.contains("来源 IP"));
        assert!(!serialized.contains("请求 IP"));
        assert!(serialized.contains("alerts@example.com"));
        assert!(serialized.contains("KuroPass-iOS/1.0"));
    }

    fn extract_6digit_code(mail_payload: &serde_json::Value) -> String {
        let text = mail_payload["text"].as_str().unwrap_or("");
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("验证码: ").or_else(|| line.strip_prefix("重置验证码: ")) {
                return rest.trim().to_string();
            }
        }
        panic!("6-digit verification code not found in email payload: {text}");
    }

    #[tokio::test]
    async fn email_otp_register_change_password_and_reset_flow() {
        use tokio::net::TcpListener;

        let captured: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_srv = captured.clone();

        let mock_mail = Router::new().route(
            "/send",
            post(move |Json(payload): Json<serde_json::Value>| {
                let captured = captured_srv.clone();
                async move {
                    captured.lock().await.push(payload);
                    Json(json!({ "success": true, "result": { "messageId": "mock-otp-id" } }))
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, mock_mail).await.unwrap();
        });

        let mailer = RelayMailer::new(MailerConfig {
            provider: MailProvider::Cloudflare,
            api_token: "cf_secret_token_never_leaked".into(),
            account_id: Some("acct_test".into()),
            from: "KuroPass <noreply@kuropass.com>".into(),
            reply_to: None,
            alert_to_override: None,
            endpoint_override: Some(format!("http://{addr}/send")),
            cooldown_sec: 0,
        });
        let relay_store = RelayStore::open_in_memory().unwrap();
        let state = RelayState::with_options(relay_store, mailer, true);
        let app = sync_router(state.clone());

        // 1. Health reports email_verification_required + reset support
        let h_resp = app
            .clone()
            .oneshot(Request::builder().uri("/_veyl/sync/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let h_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(h_resp.into_body(), 100_000).await.unwrap()).unwrap();
        assert_eq!(h_json["email_verification_required"], true);
        assert_eq!(h_json["supports_password_change"], true);
        assert_eq!(h_json["supports_account_reset"], true);

        // 2. Request registration OTP
        let send_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/auth/send-code")
                    .header("content-type", "application/json")
                    .header("cf-connecting-ip", "203.0.113.9")
                    .body(Body::from(
                        json!({ "email": "register@kuropass.com", "purpose": "register" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(send_resp.status(), StatusCode::OK);

        // Immediate resend triggers 429 cooldown
        let spam_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/auth/send-code")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "email": "register@kuropass.com", "purpose": "register" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(spam_resp.status(), StatusCode::TOO_MANY_REQUESTS);

        let reg_code = {
            let mails = captured.lock().await;
            assert_eq!(mails.len(), 1);
            extract_6digit_code(&mails[0])
        };

        // 3. Prepare Device A local vault + secret item
        let mut dev_a = VaultStore::open_in_memory().unwrap();
        let old_pw = "InitialStrongPass#2026";
        dev_a
            .init_account("register@kuropass.com", old_pw, "Mac", "macos")
            .unwrap();
        let v_a = dev_a.default_personal_vault_id().unwrap();
        dev_a
            .put_item(
                &v_a,
                None,
                ItemPayload::Login(LoginPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "ProductionSSH".into(),
                    tags: vec![],
                    username: "root".into(),
                    password: "NeverLeakedVaultPassword!".into(),
                    uris: vec![],
                    totp: None,
                    notes: None,
                }),
            )
            .unwrap();
        let exp_a = dev_a.export_sync_state(true).unwrap();

        // Wrong OTP rejected
        let bad_reg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/auth/register")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "bundle": exp_a.bundle,
                            "auth_token_b64": exp_a.auth_token_b64,
                            "verification_code": "000000",
                            "vaults": exp_a.vaults,
                            "items": exp_a.items,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_reg.status(), StatusCode::BAD_REQUEST);

        // Correct OTP succeeds
        let ok_reg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/auth/register")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "bundle": exp_a.bundle,
                            "auth_token_b64": exp_a.auth_token_b64,
                            "verification_code": reg_code,
                            "vaults": exp_a.vaults,
                            "items": exp_a.items,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_reg.status(), StatusCode::OK);

        // Duplicate registration returns 409 Conflict
        let dup_reg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/auth/register")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "bundle": exp_a.bundle,
                            "auth_token_b64": exp_a.auth_token_b64,
                            "verification_code": reg_code,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dup_reg.status(), StatusCode::CONFLICT);

        // 4. Device A rotates master password & pushes to /_veyl/sync/change-password
        let new_pw = "RotatedUltraPass#2026!";
        let chg = dev_a
            .change_master_password(old_pw, new_pw)
            .unwrap();
        let chg_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/change-password")
                    .header("content-type", "application/json")
                    .header("x-veyl-account", &chg.account_id)
                    .header("x-veyl-auth", &chg.old_auth_token_b64)
                    .body(Body::from(
                        json!({
                            "new_auth_token_b64": chg.new_auth_token_b64,
                            "bundle": chg.bundle,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(chg_resp.status(), StatusCode::OK);

        // Old auth token must now fail login with 401
        let old_login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "email": "register@kuropass.com",
                            "auth_token_b64": chg.old_auth_token_b64,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(old_login.status(), StatusCode::UNAUTHORIZED);

        // New auth token logs in & Device B decrypts items
        let new_login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "email": "register@kuropass.com",
                            "auth_token_b64": chg.new_auth_token_b64,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(new_login.status(), StatusCode::OK);
        let lj: serde_json::Value =
            serde_json::from_slice(&to_bytes(new_login.into_body(), 1_000_000).await.unwrap())
                .unwrap();
        let b_bundle: SyncAccountBundle = serde_json::from_value(lj["account"].clone()).unwrap();
        let b_vaults: Vec<SyncVaultRecord> = serde_json::from_value(lj["vaults"].clone()).unwrap();
        let b_items: Vec<SyncItemRecord> = serde_json::from_value(lj["items"].clone()).unwrap();
        let mut dev_b = VaultStore::open_in_memory().unwrap();
        let count_b = dev_b
            .import_remote_account_bundle(
                &b_bundle,
                &b_vaults,
                &b_items,
                lj["cursor"].as_i64().unwrap(),
                new_pw,
                "iPhone",
                "ios",
                None,
            )
            .unwrap();
        assert_eq!(count_b, 1);

        // 5. Forgot password: send reset_account code -> wipe cloud account -> prelogin 404
        let rst_code_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/auth/send-code")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "email": "register@kuropass.com", "purpose": "reset_account" })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rst_code_resp.status(), StatusCode::OK);

        let reset_code = {
            let mails = captured.lock().await;
            let reset_mail = mails
                .iter()
                .rev()
                .find(|m| m["text"].as_str().unwrap_or("").contains("重置验证码: "))
                .expect("reset OTP email should have been delivered");
            extract_6digit_code(reset_mail)
        };

        let rst_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/auth/reset-account")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "email": "register@kuropass.com",
                            "verification_code": reset_code,
                            "confirm_erase": true,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rst_resp.status(), StatusCode::OK);

        let pre_after = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/prelogin")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "email": "register@kuropass.com" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pre_after.status(), StatusCode::NOT_FOUND);

        // Wait briefly for async mails and confirm zero secrets leaked in any email
        for _ in 0..30 {
            if captured.lock().await.len() >= 5 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        let sent_all = serde_json::to_string(&*captured.lock().await).unwrap();
        assert!(!sent_all.contains(old_pw));
        assert!(!sent_all.contains(new_pw));
        assert!(!sent_all.contains("NeverLeakedVaultPassword!"));
        assert!(!sent_all.contains("203.0.113.9"));
        assert!(!sent_all.contains("来源 IP"));
        assert!(!sent_all.contains("请求 IP"));
    }

    #[tokio::test]
    async fn email_otp_abuse_controls_and_provider_error_sanitization() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::net::TcpListener;

        let should_fail = Arc::new(AtomicBool::new(true));
        let should_fail_srv = should_fail.clone();
        let captured: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_srv = captured.clone();

        let mock_mail = Router::new().route(
            "/send",
            post(move |Json(payload): Json<serde_json::Value>| {
                let should_fail = should_fail_srv.clone();
                let captured = captured_srv.clone();
                async move {
                    if should_fail.load(Ordering::SeqCst) {
                        (
                            StatusCode::BAD_REQUEST,
                            Json(json!({ "error": "SECRET_UPSTREAM_PROVIDER_DIAGNOSTIC" })),
                        )
                            .into_response()
                    } else {
                        captured.lock().await.push(payload);
                        Json(json!({ "id": "ok-id" })).into_response()
                    }
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, mock_mail).await.unwrap();
        });

        let mailer = RelayMailer::new(MailerConfig {
            provider: MailProvider::Resend,
            api_token: "re_test".into(),
            account_id: None,
            from: "KuroPass <noreply@kuropass.com>".into(),
            reply_to: None,
            alert_to_override: None,
            endpoint_override: Some(format!("http://{addr}/send")),
            cooldown_sec: 0,
        });
        let state = RelayState::with_options(RelayStore::open_in_memory().unwrap(), mailer, true);
        let app = sync_router(state.clone());

        // 1. Provider failure invalidates code and does not leak raw upstream diagnostic
        let fail_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/auth/send-code")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "email": "abuse@kuropass.com", "purpose": "register" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fail_resp.status(), StatusCode::BAD_GATEWAY);
        let fail_body = String::from_utf8(
            to_bytes(fail_resp.into_body(), 100_000).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(!fail_body.contains("SECRET_UPSTREAM_PROVIDER_DIAGNOSTIC"));

        // Immediate retry succeeds once provider recovers (because failed code was invalidated)
        should_fail.store(false, Ordering::SeqCst);
        let ok_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/auth/send-code")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "email": "abuse@kuropass.com", "purpose": "register" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let real_code = {
            let mails = captured.lock().await;
            extract_6digit_code(&mails[0])
        };

        // 2. Five consecutive wrong OTP attempts consume the code immediately on attempt #5
        let mut dev = VaultStore::open_in_memory().unwrap();
        dev.init_account("abuse@kuropass.com", "StrongPass#2026!", "Mac", "macos")
            .unwrap();
        let exp = dev.export_sync_state(true).unwrap();

        let wrong_code = if real_code == "000000" { "111111" } else { "000000" };
        for attempt in 1..=5 {
            let r = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/_veyl/auth/register")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            json!({
                                "bundle": exp.bundle,
                                "auth_token_b64": exp.auth_token_b64,
                                "verification_code": wrong_code,
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            if attempt < 5 {
                assert_eq!(r.status(), StatusCode::BAD_REQUEST);
            } else {
                assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
            }
        }

        // Submitting the true code afterward fails because attempt #5 consumed it
        let after_exhaust = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/auth/register")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "bundle": exp.bundle,
                            "auth_token_b64": exp.auth_token_b64,
                            "verification_code": real_code,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(after_exhaust.status(), StatusCode::BAD_REQUEST);

        // 3. Per-email hourly cap (10 codes / hour across sends) blocks the 11th request
        let cap_email = "hourlycap@kuropass.com";
        for i in 0..10 {
            let r = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/_veyl/auth/send-code")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            json!({ "email": cap_email, "purpose": "register" }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK, "send #{i} should succeed");
            // Shift created_at back by 70s so the 60s cooldown clears while staying inside the 1h window
            let guard = state.store.lock().await;
            guard
                .conn
                .execute(
                    "UPDATE relay_email_codes SET created_at = created_at - 70 WHERE email = ?1",
                    params![cap_email],
                )
                .unwrap();
        }
        let over_cap = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/auth/send-code")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "email": cap_email, "purpose": "register" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(over_cap.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn legacy_sha256_auth_hash_compat_and_lazy_upgrade() {
        let relay_store = RelayStore::open_in_memory().unwrap();
        let state = RelayState::new(relay_store);
        let app = sync_router(state.clone());

        let mut dev = VaultStore::open_in_memory().unwrap();
        let pw = "LegacyHashPass#2026";
        dev.init_account("legacy@kuropass.com", pw, "Mac", "macos").unwrap();
        let exp = dev.export_sync_state(true).unwrap();

        let raw_token = STANDARD.decode(&exp.auth_token_b64).unwrap();
        let legacy_sha256: [u8; 32] = Sha256::digest(&raw_token).into();

        {
            let guard = state.store.lock().await;
            guard
                .conn
                .execute(
                    "INSERT INTO relay_accounts (account_id, email, auth_hash, account_salt_b64, kdf_params_json, keyset_version, encrypted_keyset_b64, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        exp.bundle.account_id,
                        exp.bundle.email,
                        legacy_sha256.as_slice(),
                        exp.bundle.account_salt_b64,
                        exp.bundle.kdf_params_json,
                        exp.bundle.keyset_version,
                        exp.bundle.encrypted_keyset_b64,
                        now_unix()
                    ],
                )
                .unwrap();
        }

        let login_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "email": "legacy@kuropass.com",
                            "auth_token_b64": exp.auth_token_b64,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_resp.status(), StatusCode::OK);

        // Stored auth_hash should now be lazily upgraded to Argon2id PHC string
        let guard = state.store.lock().await;
        let upgraded: Vec<u8> = guard
            .conn
            .query_row(
                "SELECT auth_hash FROM relay_accounts WHERE account_id = ?1",
                params![exp.bundle.account_id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(upgraded.starts_with(b"$argon2"));
    }

    #[tokio::test]
    async fn relay_direct_share_e2ee_inbox_and_zero_plaintext() {
        use veyl_store::{
            ApiSecretPayload, DirectSharePreview, GitRepoBinding, InjectMode, RiskTier,
            SealedDirectShare,
        };

        let relay_store = RelayStore::open_in_memory().unwrap();
        let state = RelayState::new(relay_store);
        let app = sync_router(state.clone());

        // 1. Register Main Account A and Sharer Account B
        let mut dev_a = VaultStore::open_in_memory().unwrap();
        dev_a
            .init_account("main@kuropass.com", "MainPass#2026!", "MacA", "macos")
            .unwrap();
        let exp_a = dev_a.export_sync_state(true).unwrap();

        let reg_a = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/auth/register")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "bundle": exp_a.bundle,
                            "auth_token_b64": exp_a.auth_token_b64,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reg_a.status(), StatusCode::OK);

        let mut dev_b = VaultStore::open_in_memory().unwrap();
        dev_b
            .init_account("sharer@kuropass.com", "SharePass#2026!", "MacB", "macos")
            .unwrap();
        let b_vault = dev_b.default_personal_vault_id().unwrap();
        dev_b
            .put_item(
                &b_vault,
                None,
                ItemPayload::ApiSecret(ApiSecretPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "Stripe Secret".into(),
                    env: "dev".into(),
                    tags: vec![],
                    value: "sk_live_zero_knowledge_never_on_relay".into(),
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
                        branch_env_map: Default::default(),
                        auto_inject_mode: "proxy_placeholder".into(),
                    }],
                    rules: vec![],
                }),
            )
            .unwrap();
        let exp_b = dev_b.export_sync_state(true).unwrap();

        let reg_b = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/auth/register")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "bundle": exp_b.bundle,
                            "auth_token_b64": exp_b.auth_token_b64,
                            "vaults": exp_b.vaults,
                            "items": exp_b.items,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reg_b.status(), StatusCode::OK);

        // 2. Both publish self-signed share pubkeys
        let (a_pub, a_auth) = dev_a.export_share_pubkey_bundle().unwrap();
        let (b_pub, b_auth) = dev_b.export_share_pubkey_bundle().unwrap();

        for (pub_bundle, auth) in [(&a_pub, &a_auth), (&b_pub, &b_auth)] {
            let r = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/_veyl/shares/pubkey")
                        .header("content-type", "application/json")
                        .header("x-veyl-account", &pub_bundle.account_id)
                        .header("x-veyl-auth", auth)
                        .body(Body::from(serde_json::to_string(pub_bundle).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        }

        // 3. B looks up A's pubkey and seals a direct share
        let lookup = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/_veyl/shares/pubkey?email=main@kuropass.com")
                    .header("x-veyl-account", &b_pub.account_id)
                    .header("x-veyl-auth", &b_auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(lookup.status(), StatusCode::OK);
        let lookup_json: Value =
            serde_json::from_slice(&to_bytes(lookup.into_body(), 1_000_000).await.unwrap())
                .unwrap();
        let fetched_a_pub: AccountSharePubkeyBundle =
            serde_json::from_value(lookup_json["pubkey"].clone()).unwrap();

        let sealed: SealedDirectShare = dev_b
            .seal_direct_share_for_recipient(
                "github.com/stripe-samples/accept-a-payment",
                "Stripe Accept Payment",
                None,
                &fetched_a_pub,
            )
            .unwrap();

        // Tampered sender signature is rejected with 400
        let mut bad_sig = STANDARD.decode(&sealed.sender_sig_b64).unwrap();
        bad_sig[0] ^= 0xFF;
        let bad_send = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/shares/send")
                    .header("content-type", "application/json")
                    .header("x-veyl-account", &b_pub.account_id)
                    .header("x-veyl-auth", &b_auth)
                    .body(Body::from(
                        json!({
                            "share_id": sealed.share_id,
                            "recipient_email": "main@kuropass.com",
                            "sealed_b64": sealed.sealed_b64,
                            "sender_sig_b64": STANDARD.encode(bad_sig),
                            "expires_at": sealed.expires_at,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_send.status(), StatusCode::BAD_REQUEST);

        // Valid share succeeds
        let send_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/shares/send")
                    .header("content-type", "application/json")
                    .header("x-veyl-account", &b_pub.account_id)
                    .header("x-veyl-auth", &b_auth)
                    .body(Body::from(
                        json!({
                            "share_id": sealed.share_id,
                            "recipient_email": "main@kuropass.com",
                            "sealed_b64": sealed.sealed_b64,
                            "sender_sig_b64": sealed.sender_sig_b64,
                            "expires_at": sealed.expires_at,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(send_ok.status(), StatusCode::OK);

        // Verify zero plaintext on relay DB
        {
            let guard = state.store.lock().await;
            let raw_sealed: String = guard
                .conn
                .query_row(
                    "SELECT sealed_b64 FROM relay_direct_shares WHERE share_id = ?1",
                    params![sealed.share_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(!raw_sealed.contains("sk_live_zero_knowledge"));
            assert!(!raw_sealed.contains("STRIPE_SECRET_KEY"));
            assert!(!raw_sealed.contains("accept-a-payment"));
        }

        // 4. A polls inbox, previews, accepts, and acknowledges
        let inbox = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/_veyl/shares/inbox")
                    .header("x-veyl-account", &a_pub.account_id)
                    .header("x-veyl-auth", &a_auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(inbox.status(), StatusCode::OK);
        let inbox_json: Value =
            serde_json::from_slice(&to_bytes(inbox.into_body(), 1_000_000).await.unwrap())
                .unwrap();
        let list = inbox_json["shares"].as_array().unwrap();
        assert_eq!(list.len(), 1);
        let entry = &list[0];

        let preview: DirectSharePreview = dev_a
            .preview_direct_share(
                entry["share_id"].as_str().unwrap(),
                entry["sender_account_id"].as_str().unwrap(),
                entry["sender_email"].as_str().unwrap(),
                entry["sender_sign_pk_b64"].as_str().unwrap(),
                entry["sealed_b64"].as_str().unwrap(),
                entry["sender_sig_b64"].as_str().unwrap(),
            )
            .unwrap();
        assert_eq!(preview.repo_id, "github.com/stripe-samples/accept-a-payment");

        let accepted = dev_a
            .accept_direct_share(
                entry["share_id"].as_str().unwrap(),
                entry["sender_account_id"].as_str().unwrap(),
                entry["sender_email"].as_str().unwrap(),
                entry["sender_sign_pk_b64"].as_str().unwrap(),
                entry["sealed_b64"].as_str().unwrap(),
                entry["sender_sig_b64"].as_str().unwrap(),
            )
            .unwrap();
        assert_eq!(accepted.imported_count, 1);

        let ack = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/_veyl/shares/inbox/{}/ack", sealed.share_id))
                    .header("content-type", "application/json")
                    .header("x-veyl-account", &a_pub.account_id)
                    .header("x-veyl-auth", &a_auth)
                    .body(Body::from(r#"{"action":"accept"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ack.status(), StatusCode::OK);

        // Inbox is now empty
        let inbox2 = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/_veyl/shares/inbox")
                    .header("x-veyl-account", &a_pub.account_id)
                    .header("x-veyl-auth", &a_auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let inbox2_json: Value =
            serde_json::from_slice(&to_bytes(inbox2.into_body(), 1_000_000).await.unwrap())
                .unwrap();
        assert!(inbox2_json["shares"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn relay_one_time_share_drop_burns_after_claim() {
        use veyl_store::{ApiSecretPayload, GitRepoBinding, InjectMode, RiskTier};

        let relay_store = RelayStore::open_in_memory().unwrap();
        let state = RelayState::new(relay_store);
        let app = sync_router(state.clone());

        let mut dev_b = VaultStore::open_in_memory().unwrap();
        dev_b
            .init_account("dropper@kuropass.com", "DropPass#2026!", "Mac", "macos")
            .unwrap();
        let b_vault = dev_b.default_personal_vault_id().unwrap();
        dev_b
            .put_item(
                &b_vault,
                None,
                ItemPayload::ApiSecret(ApiSecretPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "OpenAI".into(),
                    env: "dev".into(),
                    tags: vec![],
                    value: "sk-proj-burn-after-reading".into(),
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
                    git_repos: vec![GitRepoBinding {
                        repo_id: "github.com/openai/openai-quickstart-node".into(),
                        branch_env_map: Default::default(),
                        auto_inject_mode: "proxy_placeholder".into(),
                    }],
                    rules: vec![],
                }),
            )
            .unwrap();
        let exp_b = dev_b.export_sync_state(true).unwrap();

        let reg_b = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/auth/register")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "bundle": exp_b.bundle,
                            "auth_token_b64": exp_b.auth_token_b64,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reg_b.status(), StatusCode::OK);

        let (_cnt, sealed, fragment) = dev_b
            .export_veylshare_to_bytes(
                "github.com/openai/openai-quickstart-node",
                "OpenAI Quickstart",
                None,
            )
            .unwrap();
        let sealed_b64 = STANDARD.encode(&sealed);

        let create = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/shares/drop")
                    .header("content-type", "application/json")
                    .header("x-veyl-account", &exp_b.account_id)
                    .header("x-veyl-auth", &exp_b.auth_token_b64)
                    .body(Body::from(
                        json!({
                            "sealed_b64": sealed_b64,
                            "ttl_sec": 300,
                            "max_claims": 1,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create.status(), StatusCode::OK);
        let cj: Value =
            serde_json::from_slice(&to_bytes(create.into_body(), 1_000_000).await.unwrap())
                .unwrap();
        let share_id = cj["share_id"].as_str().unwrap().to_string();

        // First claim succeeds
        let claim1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/_veyl/shares/drop/{share_id}/claim"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(claim1.status(), StatusCode::OK);
        let clj: Value =
            serde_json::from_slice(&to_bytes(claim1.into_body(), 1_000_000).await.unwrap())
                .unwrap();
        assert_eq!(clj["remaining_claims"].as_i64().unwrap(), 0);
        let claimed_bytes = STANDARD.decode(clj["sealed_b64"].as_str().unwrap()).unwrap();

        let mut dev_a = VaultStore::open_in_memory().unwrap();
        dev_a
            .init_account("claimer@kuropass.com", "ClaimPass#2026!", "Mac", "macos")
            .unwrap();
        let acc = dev_a
            .accept_veylshare_from_bytes(&claimed_bytes, &fragment)
            .unwrap();
        assert_eq!(acc.imported_count, 1);

        // Second claim returns 404 (burned on server)
        let claim2 = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/_veyl/shares/drop/{share_id}/claim"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(claim2.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn zero_knowledge_recovery_code_cloud_flow() {
        use veyl_crypto::{derive_account_keys, derive_recovery_keys, KdfParams, RecoveryCode};

        let relay_store = RelayStore::open_in_memory().unwrap();
        let state = RelayState::new(relay_store);
        let app = sync_router(state.clone());

        // 1. Device A initializes password-only account with a hint + secret item + recovery code
        let mut dev_a = VaultStore::open_in_memory().unwrap();
        dev_a
            .init_account("cloudrec@kuropass.com", "OldLostPass#2026!", "Mac", "macos")
            .unwrap();
        dev_a.set_password_hint(Some("cat birth year")).unwrap();
        let v_a = dev_a.default_personal_vault_id().unwrap();
        let item_id = dev_a
            .put_item(
                &v_a,
                None,
                ItemPayload::Login(LoginPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "Cloud Recovery Secret".into(),
                    tags: vec![],
                    username: "chenzi".into(),
                    password: "NeverLeakedCloudSecret!".into(),
                    uris: vec![],
                    totp: None,
                    notes: None,
                }),
            )
            .unwrap();

        let exp_a = dev_a.export_sync_state(true).unwrap();
        let boot = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/bootstrap")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "bundle": exp_a.bundle,
                            "auth_token_b64": exp_a.auth_token_b64,
                            "vaults": exp_a.vaults,
                            "items": exp_a.items,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(boot.status(), StatusCode::OK);

        let rec = dev_a.setup_recovery_code().unwrap();
        let setup_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/recovery/setup")
                    .header("content-type", "application/json")
                    .header("x-veyl-account", &exp_a.account_id)
                    .header("x-veyl-auth", &exp_a.auth_token_b64)
                    .body(Body::from(
                        json!({
                            "recovery_salt_b64": rec.recovery_salt_b64,
                            "recovery_version": rec.recovery_version,
                            "recovery_encrypted_keyset_b64": rec.recovery_encrypted_keyset_b64,
                            "recovery_auth_token_b64": rec.recovery_auth_token_b64,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(setup_resp.status(), StatusCode::OK);

        // Prelogin exposes recovery capability & password hint, never secrets
        let pre = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/prelogin")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({ "email": "cloudrec@kuropass.com" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pre.status(), StatusCode::OK);
        let pj: Value = serde_json::from_slice(&to_bytes(pre.into_body(), 100_000).await.unwrap()).unwrap();
        assert_eq!(pj["has_recovery_code"], true);
        assert_eq!(pj["password_hint"], "cat birth year");
        let rec_salt_arr: [u8; 32] = STANDARD
            .decode(pj["recovery_salt_b64"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();

        // 2. Fresh Device B forgot master password -> derive recovery_auth -> fetch -> recover -> push new auth
        let parsed_rc = RecoveryCode::parse(&rec.recovery_code).unwrap();
        let derived_rc = derive_recovery_keys(&parsed_rc, &rec_salt_arr).unwrap();
        let rec_auth_b64 = STANDARD.encode(derived_rc.auth_key.0);

        // Wrong recovery token denied
        let bad_fetch = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/recovery/fetch")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "email": "cloudrec@kuropass.com",
                            "recovery_auth_token_b64": STANDARD.encode([0u8; 32]),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_fetch.status(), StatusCode::UNAUTHORIZED);

        let fetch = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/recovery/fetch")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "email": "cloudrec@kuropass.com",
                            "recovery_auth_token_b64": rec_auth_b64,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fetch.status(), StatusCode::OK);
        let fj: Value = serde_json::from_slice(&to_bytes(fetch.into_body(), 1_000_000).await.unwrap()).unwrap();
        let r_bundle: SyncAccountBundle = serde_json::from_value(fj["account"].clone()).unwrap();
        let r_vaults: Vec<SyncVaultRecord> = serde_json::from_value(fj["vaults"].clone()).unwrap();
        let r_items: Vec<SyncItemRecord> = serde_json::from_value(fj["items"].clone()).unwrap();
        let r_cursor = fj["cursor"].as_i64().unwrap();

        let mut dev_b = VaultStore::open_in_memory().unwrap();
        let (chg, imported_cnt) = dev_b
            .recover_remote_account_with_code(
                &r_bundle,
                &r_vaults,
                &r_items,
                r_cursor,
                &parsed_rc,
                "BrandNewRecovered#2027!",
                "iPhone",
                "ios",
                Some("https://sync.kuropass.com"),
            )
            .unwrap();
        assert_eq!(imported_cnt, 1);
        assert_eq!(dev_b.get_item(&item_id).unwrap().title(), "Cloud Recovery Secret");

        let rec_commit = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/recover")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "email": "cloudrec@kuropass.com",
                            "recovery_auth_token_b64": rec_auth_b64,
                            "new_auth_token_b64": chg.new_auth_token_b64,
                            "bundle": chg.bundle,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rec_commit.status(), StatusCode::OK);

        // Zero plaintext / recovery code assertion in relay DB
        {
            let guard = state.store.lock().await;
            let rec_enc: String = guard
                .raw_connection()
                .query_row(
                    "SELECT recovery_encrypted_keyset_b64 FROM relay_accounts WHERE email = ?1",
                    params!["cloudrec@kuropass.com"],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(!rec_enc.contains(&rec.recovery_code));
            assert!(!rec_enc.contains("BrandNewRecovered"));
        }

        // 3. Old password fails cloud login; new recovered password succeeds on Device C
        let pre3 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/prelogin")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({ "email": "cloudrec@kuropass.com" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let p3: Value = serde_json::from_slice(&to_bytes(pre3.into_body(), 100_000).await.unwrap()).unwrap();
        let s3: [u8; 32] = STANDARD.decode(p3["account_salt_b64"].as_str().unwrap()).unwrap().try_into().unwrap();
        let k3: KdfParams = serde_json::from_str(p3["kdf_params_json"].as_str().unwrap()).unwrap();

        let old_d = derive_account_keys("OldLostPass#2026!", "cloudrec@kuropass.com", &s3, &k3, None).unwrap();
        let bad_login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "email": "cloudrec@kuropass.com",
                            "auth_token_b64": STANDARD.encode(old_d.server_auth_key.0),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_login.status(), StatusCode::UNAUTHORIZED);

        let new_d = derive_account_keys("BrandNewRecovered#2027!", "cloudrec@kuropass.com", &s3, &k3, None).unwrap();
        let ok_login = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "email": "cloudrec@kuropass.com",
                            "auth_token_b64": STANDARD.encode(new_d.server_auth_key.0),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_login.status(), StatusCode::OK);
        let lj3: Value = serde_json::from_slice(&to_bytes(ok_login.into_body(), 1_000_000).await.unwrap()).unwrap();
        let mut dev_c = VaultStore::open_in_memory().unwrap();
        let b3: SyncAccountBundle = serde_json::from_value(lj3["account"].clone()).unwrap();
        let v3: Vec<SyncVaultRecord> = serde_json::from_value(lj3["vaults"].clone()).unwrap();
        let i3: Vec<SyncItemRecord> = serde_json::from_value(lj3["items"].clone()).unwrap();
        let c3 = lj3["cursor"].as_i64().unwrap();
        assert_eq!(
            dev_c
                .import_remote_account_bundle(
                    &b3,
                    &v3,
                    &i3,
                    c3,
                    "BrandNewRecovered#2027!",
                    "Linux",
                    "linux",
                    None,
                )
                .unwrap(),
            1
        );
        assert_eq!(dev_c.get_item(&item_id).unwrap().title(), "Cloud Recovery Secret");
    }

    #[tokio::test]
    async fn relay_share_drop_meta_cors_and_non_destructive_checks() {
        let relay_store = RelayStore::open_in_memory().unwrap();
        let state = RelayState::new(relay_store);
        let app = sync_router(state);

        // CORS preflight succeeds with expected headers
        let opt = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/_veyl/shares/drop/any-id/claim")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(opt.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            opt.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap()
                .to_str()
                .unwrap(),
            "*"
        );
        assert!(opt
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_METHODS)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("POST"));

        // Register account and create default multi-claim drop (max_claims=5)
        let mut dev = VaultStore::open_in_memory().unwrap();
        dev.init_account("meta@kuropass.com", "MetaPass#2026!", "Mac", "macos")
            .unwrap();
        let exp = dev.export_sync_state(true).unwrap();
        let reg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/auth/register")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "bundle": exp.bundle,
                            "auth_token_b64": exp.auth_token_b64,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reg.status(), StatusCode::OK);

        let create = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/shares/drop")
                    .header("content-type", "application/json")
                    .header("x-veyl-account", &exp.account_id)
                    .header("x-veyl-auth", &exp.auth_token_b64)
                    .body(Body::from(
                        json!({ "sealed_b64": STANDARD.encode(b"opaque-v2-ciphertext") }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create.status(), StatusCode::OK);
        let cj: Value =
            serde_json::from_slice(&to_bytes(create.into_body(), 100_000).await.unwrap()).unwrap();
        let share_id = cj["share_id"].as_str().unwrap().to_string();
        assert_eq!(cj["max_claims"], 5);
        assert_eq!(cj["remaining_claims"], 5);

        // /meta is non-destructive and never exposes sealed_b64
        for _ in 0..2 {
            let meta = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(format!("/_veyl/shares/drop/{share_id}/meta"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(meta.status(), StatusCode::OK);
            assert_eq!(
                meta.headers()
                    .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                    .unwrap(),
                "*"
            );
            let mj: Value =
                serde_json::from_slice(&to_bytes(meta.into_body(), 100_000).await.unwrap())
                    .unwrap();
            assert_eq!(mj["remaining_claims"], 5);
            assert!(mj.get("sealed_b64").is_none());
        }

        // Single-claim drop burns on first claim
        let create1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/shares/drop")
                    .header("content-type", "application/json")
                    .header("x-veyl-account", &exp.account_id)
                    .header("x-veyl-auth", &exp.auth_token_b64)
                    .body(Body::from(
                        json!({
                            "sealed_b64": STANDARD.encode(b"burn-once-bytes"),
                            "max_claims": 1,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let c1j: Value =
            serde_json::from_slice(&to_bytes(create1.into_body(), 100_000).await.unwrap()).unwrap();
        let sid1 = c1j["share_id"].as_str().unwrap().to_string();

        let claim = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/_veyl/shares/drop/{sid1}/claim"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(claim.status(), StatusCode::OK);
        let clj: Value =
            serde_json::from_slice(&to_bytes(claim.into_body(), 100_000).await.unwrap()).unwrap();
        assert_eq!(clj["remaining_claims"], 0);
        assert!(clj["expires_at"].as_i64().is_some());

        let meta_after = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/_veyl/shares/drop/{sid1}/meta"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(meta_after.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn relay_e2ee_share_snapshots_never_update_when_source_item_mutates() {
        use veyl_store::{ApiSecretPayload, InjectMode, RiskTier, VaultType};

        let relay_store = RelayStore::open_in_memory().unwrap();
        let state = RelayState::new(relay_store);
        let app = sync_router(state.clone());

        // 1. Alice initializes, adds an ApiSecret + Login, and bootstraps to relay
        let mut alice = VaultStore::open_in_memory().unwrap();
        alice
            .init_account("alice@kuropass.com", "AlicePass#2026!", "Mac", "macos")
            .unwrap();
        let alice_vault = alice.default_personal_vault_id().unwrap();
        let api_id = alice
            .put_item(
                &alice_vault,
                None,
                ItemPayload::ApiSecret(ApiSecretPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "Shared OpenAI Key".into(),
                    env: "dev".into(),
                    tags: vec![],
                    value: "sk-alice-v1-initial".into(),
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
        let login_id = alice
            .put_item(
                &alice_vault,
                None,
                ItemPayload::Login(LoginPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "Shared Console".into(),
                    tags: vec![],
                    username: "ops@alice.dev".into(),
                    password: "pw-alice-v1-initial".into(),
                    uris: vec![],
                    totp: None,
                    notes: None,
                }),
            )
            .unwrap();

        let exp_a0 = alice.export_sync_state(true).unwrap();
        let boot_a = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/bootstrap")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "bundle": exp_a0.bundle,
                            "auth_token_b64": exp_a0.auth_token_b64,
                            "vaults": exp_a0.vaults,
                            "items": exp_a0.items,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(boot_a.status(), StatusCode::OK);
        let boot_a_json: Value =
            serde_json::from_slice(&to_bytes(boot_a.into_body(), 1_000_000).await.unwrap())
                .unwrap();
        let a_cursor = boot_a_json["cursor"].as_i64().unwrap();
        alice
            .mark_items_synced(&[(api_id.clone(), 1), (login_id.clone(), 1)], Some(a_cursor))
            .unwrap();

        // Bob registers & publishes pubkey
        let mut bob = VaultStore::open_in_memory().unwrap();
        bob.init_account("bob@kuropass.com", "BobPass#2026!", "iPhone", "ios")
            .unwrap();
        let exp_b0 = bob.export_sync_state(true).unwrap();
        let boot_b = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/bootstrap")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "bundle": exp_b0.bundle,
                            "auth_token_b64": exp_b0.auth_token_b64,
                            "vaults": exp_b0.vaults,
                            "items": exp_b0.items,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(boot_b.status(), StatusCode::OK);
        let (bob_pub, bob_auth) = bob.export_share_pubkey_bundle().unwrap();
        let (alice_pub, alice_auth) = alice.export_share_pubkey_bundle().unwrap();

        for (pub_b, auth) in [(&alice_pub, &alice_auth), (&bob_pub, &bob_auth)] {
            let r = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/_veyl/shares/pubkey")
                        .header("content-type", "application/json")
                        .header("x-veyl-account", &pub_b.account_id)
                        .header("x-veyl-auth", auth)
                        .body(Body::from(serde_json::to_string(pub_b).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        }

        // 2. Alice creates protected drop (api_id) and protected direct share (login_id)
        let exported_drop = alice
            .export_protected_share_bytes(Some(&[api_id.clone()]), None, None, None, None, true)
            .unwrap();
        let drop_key = exported_drop.share_key.clone().unwrap();
        let drop_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/shares/drop")
                    .header("content-type", "application/json")
                    .header("x-veyl-account", &alice_pub.account_id)
                    .header("x-veyl-auth", &alice_auth)
                    .body(Body::from(
                        json!({
                            "sealed_b64": STANDARD.encode(&exported_drop.sealed_bytes),
                            "max_claims": 5,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(drop_resp.status(), StatusCode::OK);
        let drop_id = serde_json::from_slice::<Value>(
            &to_bytes(drop_resp.into_body(), 100_000).await.unwrap(),
        )
        .unwrap()["share_id"]
            .as_str()
            .unwrap()
            .to_string();

        let (direct_sealed, direct_key_opt) = alice
            .seal_direct_share_with_key(
                Some(&[login_id.clone()]),
                None,
                None,
                None,
                Some("DirectKey#99"),
                true,
                &bob_pub,
            )
            .unwrap();
        let direct_key = direct_key_opt.unwrap();
        let send_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/shares/send")
                    .header("content-type", "application/json")
                    .header("x-veyl-account", &alice_pub.account_id)
                    .header("x-veyl-auth", &alice_auth)
                    .body(Body::from(
                        json!({
                            "share_id": direct_sealed.share_id,
                            "recipient_email": "bob@kuropass.com",
                            "sealed_b64": direct_sealed.sealed_b64,
                            "sender_sig_b64": direct_sealed.sender_sig_b64,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(send_resp.status(), StatusCode::OK);

        // Zero-knowledge assertion: neither drop nor direct share exposes plaintext or share keys on relay
        {
            let guard = state.store.lock().await;
            let drop_ct: String = guard
                .raw_connection()
                .query_row(
                    "SELECT sealed_b64 FROM relay_share_drops WHERE share_id = ?1",
                    params![drop_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(!drop_ct.contains("sk-alice-v1-initial"));
            assert!(!drop_ct.contains(&drop_key));
            let direct_ct: String = guard
                .raw_connection()
                .query_row(
                    "SELECT sealed_b64 FROM relay_direct_shares WHERE share_id = ?1",
                    params![direct_sealed.share_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(!direct_ct.contains("pw-alice-v1-initial"));
            assert!(!direct_ct.contains(&direct_key));
        }

        // 3. Alice updates BOTH original items and pushes to relay BEFORE Bob even claims them
        alice
            .put_item(
                &alice_vault,
                Some(&api_id),
                ItemPayload::ApiSecret(ApiSecretPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "Shared OpenAI Key".into(),
                    env: "dev".into(),
                    tags: vec![],
                    value: "sk-alice-v2-rotated".into(),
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
        alice
            .put_item(
                &alice_vault,
                Some(&login_id),
                ItemPayload::Login(LoginPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "Shared Console".into(),
                    tags: vec![],
                    username: "ops@alice.dev".into(),
                    password: "pw-alice-v2-rotated".into(),
                    uris: vec![],
                    totp: None,
                    notes: None,
                }),
            )
            .unwrap();
        let exp_a1 = alice.export_sync_state(false).unwrap();
        let push_a1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/push")
                    .header("content-type", "application/json")
                    .header("x-veyl-account", &alice_pub.account_id)
                    .header("x-veyl-auth", &alice_auth)
                    .body(Body::from(
                        json!({
                            "vaults": exp_a1.vaults,
                            "items": exp_a1.items.iter().map(|it| json!({
                                "item": it,
                                "expected_base_revision": it.revision - 1
                            })).collect::<Vec<_>>(),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(push_a1.status(), StatusCode::OK);

        // 4. Bob claims drop and accepts direct share with share_key
        let claim_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/_veyl/shares/drop/{drop_id}/claim"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let claim_json: Value =
            serde_json::from_slice(&to_bytes(claim_resp.into_body(), 1_000_000).await.unwrap())
                .unwrap();
        let claimed_bytes = STANDARD
            .decode(claim_json["sealed_b64"].as_str().unwrap())
            .unwrap();
        let acc_drop = bob
            .accept_share_bytes_with_key(
                &claimed_bytes,
                &exported_drop.fragment_key,
                Some(&drop_key),
            )
            .unwrap();

        let inbox_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/_veyl/shares/inbox")
                    .header("x-veyl-account", &bob_pub.account_id)
                    .header("x-veyl-auth", &bob_auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let inbox_json: Value =
            serde_json::from_slice(&to_bytes(inbox_resp.into_body(), 1_000_000).await.unwrap())
                .unwrap();
        let entry = &inbox_json["shares"].as_array().unwrap()[0];
        let acc_direct = bob
            .accept_direct_share_with_key(
                entry["share_id"].as_str().unwrap(),
                entry["sender_account_id"].as_str().unwrap(),
                entry["sender_email"].as_str().unwrap(),
                entry["sender_sign_pk_b64"].as_str().unwrap(),
                entry["sealed_b64"].as_str().unwrap(),
                entry["sender_sig_b64"].as_str().unwrap(),
                Some(&direct_key),
            )
            .unwrap();

        // Bob pushes his SharedIn items & pulls updates after Alice mutates a SECOND time
        let exp_b1 = bob.export_sync_state(false).unwrap();
        assert_eq!(exp_b1.items.len(), 2);
        let push_b1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/push")
                    .header("content-type", "application/json")
                    .header("x-veyl-account", &bob_pub.account_id)
                    .header("x-veyl-auth", &bob_auth)
                    .body(Body::from(
                        json!({
                            "vaults": exp_b1.vaults,
                            "items": exp_b1.items.iter().map(|it| json!({
                                "item": it,
                                "expected_base_revision": 0
                            })).collect::<Vec<_>>(),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(push_b1.status(), StatusCode::OK);
        let pb1_json: Value =
            serde_json::from_slice(&to_bytes(push_b1.into_body(), 1_000_000).await.unwrap())
                .unwrap();
        let b_cursor = pb1_json["cursor"].as_i64().unwrap();

        // Alice updates a SECOND time and pushes
        alice
            .put_item(
                &alice_vault,
                Some(&api_id),
                ItemPayload::ApiSecret(ApiSecretPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "Shared OpenAI Key".into(),
                    env: "dev".into(),
                    tags: vec![],
                    value: "sk-alice-v3-latest".into(),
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
        let exp_a2 = alice.export_sync_state(false).unwrap();
        let push_a2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/push")
                    .header("content-type", "application/json")
                    .header("x-veyl-account", &alice_pub.account_id)
                    .header("x-veyl-auth", &alice_auth)
                    .body(Body::from(
                        json!({
                            "vaults": exp_a2.vaults,
                            "items": exp_a2.items.iter().map(|it| json!({
                                "item": it,
                                "expected_base_revision": it.revision - 1
                            })).collect::<Vec<_>>(),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(push_a2.status(), StatusCode::OK);

        // Bob pulls sync updates -> receives zero updates from Alice's edits and keeps v1 snapshots
        let pull_b = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/_veyl/sync/pull?since={b_cursor}"))
                    .header("x-veyl-account", &bob_pub.account_id)
                    .header("x-veyl-auth", &bob_auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pull_b.status(), StatusCode::OK);
        let pull_b_json: Value =
            serde_json::from_slice(&to_bytes(pull_b.into_body(), 1_000_000).await.unwrap())
                .unwrap();
        assert!(pull_b_json["items"].as_array().unwrap().is_empty());

        let ItemPayload::ApiSecret(bob_api) = bob.get_item(&acc_drop.imported_item_ids[0]).unwrap()
        else {
            panic!("expected api_secret");
        };
        assert_eq!(bob_api.value, "sk-alice-v1-initial");

        let ItemPayload::Login(bob_login) =
            bob.get_item(&acc_direct.imported_item_ids[0]).unwrap()
        else {
            panic!("expected login");
        };
        assert_eq!(bob_login.password, "pw-alice-v1-initial");

        let bob_summaries = bob.list_summaries(None, None).unwrap();
        assert_eq!(bob_summaries.len(), 2);
        assert!(bob_summaries
            .iter()
            .all(|s| s.vault_type == VaultType::SharedIn));
    }

    #[tokio::test]
    async fn relay_accepts_multi_megabyte_share_payloads_above_default_axum_limit() {
        let store = RelayStore::open_in_memory().unwrap();
        let state = RelayState::new(store);
        let app = sync_router(state);

        // Health endpoint advertises 64 MiB limit
        let health = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/_veyl/sync/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        let health_json: Value =
            serde_json::from_slice(&to_bytes(health.into_body(), 100_000).await.unwrap()).unwrap();
        assert_eq!(health_json["max_share_payload_bytes"], 67_108_864);

        let mut alice = VaultStore::open_in_memory().unwrap();
        alice
            .init_account("bigshare-a@kuropass.com", "AliceBig#2026!", "Mac", "macos")
            .unwrap();
        let exp_a = alice.export_sync_state(true).unwrap();
        let boot_a = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/bootstrap")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "bundle": exp_a.bundle,
                            "auth_token_b64": exp_a.auth_token_b64,
                            "vaults": exp_a.vaults,
                            "items": exp_a.items,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(boot_a.status(), StatusCode::OK);

        let mut bob = VaultStore::open_in_memory().unwrap();
        bob.init_account("bigshare-b@kuropass.com", "BobBig#2026!", "iOS", "ios")
            .unwrap();
        let exp_b = bob.export_sync_state(true).unwrap();
        let boot_b = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/bootstrap")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "bundle": exp_b.bundle,
                            "auth_token_b64": exp_b.auth_token_b64,
                            "vaults": exp_b.vaults,
                            "items": exp_b.items,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(boot_b.status(), StatusCode::OK);

        let (alice_pub, alice_auth) = alice.export_share_pubkey_bundle().unwrap();
        let (bob_pub, bob_auth) = bob.export_share_pubkey_bundle().unwrap();
        for (pub_b, auth) in [(&alice_pub, &alice_auth), (&bob_pub, &bob_auth)] {
            let pub_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/_veyl/shares/pubkey")
                        .header("content-type", "application/json")
                        .header("x-veyl-account", &pub_b.account_id)
                        .header("x-veyl-auth", auth)
                        .body(Body::from(serde_json::to_string(pub_b).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(pub_resp.status(), StatusCode::OK);
        }

        // Build a real >2.5 MiB E2EE direct share envelope (incompressible ASCII LCG payload)
        let alice_vault = alice.default_personal_vault_id().unwrap();
        let mut lcg: u64 = 0x9E37_79B9_7F4A_7C15;
        let big_note: String = (0..2_000_000)
            .map(|_| {
                lcg = lcg.wrapping_mul(6364136223846793005).wrapping_add(1);
                (b'A' + ((lcg >> 32) % 26) as u8) as char
            })
            .collect();
        let note_id = alice
            .put_item(
                &alice_vault,
                None,
                ItemPayload::SecureNote(veyl_store::SecureNotePayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "Large Project File Snapshot".into(),
                    tags: vec![],
                    markdown: big_note,
                    custom_fields: vec![],
                }),
            )
            .unwrap();
        let (direct_sealed, _) = alice
            .seal_direct_share_with_key(
                Some(&[note_id]),
                None,
                Some("Large Direct Snapshot"),
                None,
                Some("KP-HUGE-2026"),
                true,
                &bob_pub,
            )
            .unwrap();
        assert!(direct_sealed.sealed_b64.len() > 2_500_000);

        let drop_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/shares/drop")
                    .header("content-type", "application/json")
                    .header("x-veyl-account", &alice_pub.account_id)
                    .header("x-veyl-auth", &alice_auth)
                    .body(Body::from(
                        json!({
                            "sealed_b64": direct_sealed.sealed_b64,
                            "max_claims": 1,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(drop_resp.status(), StatusCode::OK);

        let send_resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/shares/send")
                    .header("content-type", "application/json")
                    .header("x-veyl-account", &alice_pub.account_id)
                    .header("x-veyl-auth", &alice_auth)
                    .body(Body::from(
                        json!({
                            "share_id": direct_sealed.share_id,
                            "recipient_email": "bigshare-b@kuropass.com",
                            "sealed_b64": direct_sealed.sealed_b64,
                            "sender_sig_b64": direct_sealed.sender_sig_b64,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(send_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn bill_04_self_hosted_unlimited_policy_has_zero_commercial_limits() {
        let relay_store = RelayStore::open_in_memory().unwrap();
        let relay_state = RelayState::new(relay_store);
        let app = sync_router(relay_state);

        // Health endpoint has no commercial edition lock
        let health_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/_veyl/sync/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health_resp.status(), StatusCode::OK);
        let health_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(health_resp.into_body(), 100_000).await.unwrap())
                .unwrap();
        assert!(health_json.get("cloud_edition").is_none());

        let mut dev = VaultStore::open_in_memory().unwrap();
        dev.init_account("selfhost@kuropass.com", "SelfHostPass#2026!", "LinuxBox", "linux")
            .unwrap();
        let exp = dev.export_sync_state(true).unwrap();
        let account_id = exp.bundle.account_id.clone();
        let auth_b64 = exp.auth_token_b64.clone();

        let boot_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/bootstrap")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "bundle": exp.bundle,
                            "auth_token_b64": auth_b64,
                            "vaults": exp.vaults,
                            "items": exp.items,
                            "device_id": "dev-01",
                            "device_name": "Device 01",
                            "platform": "linux"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(boot_resp.status(), StatusCode::OK);

        // Self-hosted relay permits 10 distinct devices with zero device limit rejection
        for idx in 2..=10 {
            let login_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/_veyl/sync/login")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            json!({
                                "email": "selfhost@kuropass.com",
                                "auth_token_b64": auth_b64,
                                "device_id": format!("dev-{idx:02}"),
                                "device_name": format!("Device {idx:02}"),
                                "platform": "macos"
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(login_resp.status(), StatusCode::OK);
        }

        // Self-hosted permits full 30-day / 100-claim and >5 MiB share drop
        let big_payload = STANDARD.encode(vec![0x5A; 4_600_000]); // > 6 MiB base64
        assert!(big_payload.len() > crate::policy::FREE_MAX_SHARE_PAYLOAD_B64_BYTES);
        let drop_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/shares/drop")
                    .header("content-type", "application/json")
                    .header("x-veyl-account", &account_id)
                    .header("x-veyl-auth", &auth_b64)
                    .body(Body::from(
                        json!({
                            "sealed_b64": big_payload,
                            "ttl_sec": 2_592_000,
                            "max_claims": 100
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(drop_resp.status(), StatusCode::OK);

        // Device list reflects all 10 active devices with max_devices = null
        let list_resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/_veyl/devices")
                    .header("x-veyl-account", &account_id)
                    .header("x-veyl-auth", &auth_b64)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(list_resp.into_body(), 100_000).await.unwrap())
                .unwrap();
        assert_eq!(list_json["devices"].as_array().unwrap().len(), 10);
        assert!(list_json["max_devices"].is_null());
        assert!(list_json["max_storage_bytes"].is_null());
        assert_eq!(list_json["max_share_payload_bytes"], 64 * 1024 * 1024);
        assert_eq!(list_json["max_share_ttl_sec"], 30 * 86_400);
        assert_eq!(list_json["max_share_claims"], 100);
    }

    #[tokio::test]
    async fn relay_file_blob_e2ee_sync_and_quota_enforcement() {
        use veyl_store::{SecureFilePayload, SyncBlobRecord};

        let relay_store = RelayStore::open_in_memory().unwrap();
        let state = RelayState::new(relay_store);
        let app = sync_router(state.clone());

        let mut dev_a = VaultStore::open_in_memory().unwrap();
        let pw = "BlobSyncPass#2026!";
        dev_a
            .init_account("blobs@kuropass.com", pw, "Mac", "macos")
            .unwrap();
        let v_a = dev_a.default_personal_vault_id().unwrap();

        let secret_file = b"-----BEGIN RSA PRIVATE KEY-----\nTOP_SECRET_RELAY_NEVER_SEES\n";
        let att = dev_a
            .store_file_blob(&v_a, "server.key", None, secret_file)
            .unwrap();
        dev_a
            .put_item(
                &v_a,
                None,
                ItemPayload::SecureFile(SecureFilePayload {
                    title: "Prod Server Key".into(),
                    project: Some("outuo-global".into()),
                    env: Some("prod".into()),
                    tags: vec![],
                    file: att.clone(),
                    notes: None,
                    attachments: vec![],
                }),
            )
            .unwrap();

        let exp_a = dev_a.export_sync_state(true).unwrap();
        let boot_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/bootstrap")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "bundle": exp_a.bundle,
                            "auth_token_b64": exp_a.auth_token_b64,
                            "vaults": exp_a.vaults,
                            "items": exp_a.items,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(boot_resp.status(), StatusCode::OK);

        // Push encrypted blob to relay
        let dirty_blobs = dev_a.list_dirty_blobs(false).unwrap();
        assert_eq!(dirty_blobs.len(), 1);
        let b0 = &dirty_blobs[0];
        let put_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/_veyl/sync/blobs/{}", b0.blob_id))
                    .header("content-type", "application/json")
                    .header("x-veyl-account", &exp_a.account_id)
                    .header("x-veyl-auth", &exp_a.auth_token_b64)
                    .body(Body::from(
                        json!({
                            "vault_id": b0.vault_id,
                            "crypto_version": b0.crypto_version,
                            "nonce_b64": b0.nonce_b64,
                            "ciphertext_b64": b0.ciphertext_b64,
                            "size_bytes": b0.size_bytes,
                            "updated_at": b0.updated_at,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_resp.status(), StatusCode::OK);
        dev_a.mark_blob_synced(&b0.blob_id).unwrap();

        // Zero-knowledge assertion: relay DB has zero plaintext content or filename
        {
            let guard = state.store.lock().await;
            let raw_ct: String = guard
                .raw_connection()
                .query_row(
                    "SELECT ciphertext_b64 FROM relay_file_blobs WHERE blob_id = ?1",
                    params![b0.blob_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(!raw_ct.contains("TOP_SECRET_RELAY_NEVER_SEES"));
        }

        // Device B logs in, imports account + items, detects missing blob, downloads & decrypts it
        let pre_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/prelogin")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({ "email": "blobs@kuropass.com" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let pre_json: Value =
            serde_json::from_slice(&to_bytes(pre_resp.into_body(), 1_000_000).await.unwrap())
                .unwrap();
        let salt_arr: [u8; 32] = STANDARD
            .decode(pre_json["account_salt_b64"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let kdf_p: KdfParams =
            serde_json::from_str(pre_json["kdf_params_json"].as_str().unwrap()).unwrap();
        let derived_b =
            derive_account_keys(pw, "blobs@kuropass.com", &salt_arr, &kdf_p, None)
                .unwrap();
        let auth_b = STANDARD.encode(derived_b.server_auth_key.0);

        let login_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_veyl/sync/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "email": "blobs@kuropass.com", "auth_token_b64": auth_b })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let login_json: Value =
            serde_json::from_slice(&to_bytes(login_resp.into_body(), 1_000_000).await.unwrap())
                .unwrap();
        let bundle_b: SyncAccountBundle =
            serde_json::from_value(login_json["account"].clone()).unwrap();
        let vaults_b: Vec<SyncVaultRecord> =
            serde_json::from_value(login_json["vaults"].clone()).unwrap();
        let items_b: Vec<SyncItemRecord> =
            serde_json::from_value(login_json["items"].clone()).unwrap();
        let cursor_b = login_json["cursor"].as_i64().unwrap();

        let mut dev_b = VaultStore::open_in_memory().unwrap();
        dev_b
            .import_remote_account_bundle(
                &bundle_b,
                &vaults_b,
                &items_b,
                cursor_b,
                pw,
                "iPhone",
                "ios",
                None,
            )
            .unwrap();
        let missing = dev_b.missing_local_blob_ids().unwrap();
        assert_eq!(missing, vec![att.blob_id.clone()]);

        let get_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/_veyl/sync/blobs/{}", att.blob_id))
                    .header("x-veyl-account", &exp_a.account_id)
                    .header("x-veyl-auth", &auth_b)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
        let get_json: Value =
            serde_json::from_slice(&to_bytes(get_resp.into_body(), 2_000_000).await.unwrap())
                .unwrap();
        let remote_blob: SyncBlobRecord =
            serde_json::from_value(get_json["blob"].clone()).unwrap();
        dev_b.apply_remote_blob(&remote_blob).unwrap();
        assert_eq!(&*dev_b.read_file_blob(&att.blob_id).unwrap(), secret_file);

        // Relay enforces > 10 MB per-file and > 50 MB total quota (413)
        let over_file = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/_veyl/sync/blobs/over-10mb")
                    .header("content-type", "application/json")
                    .header("x-veyl-account", &exp_a.account_id)
                    .header("x-veyl-auth", &auth_b)
                    .body(Body::from(
                        json!({
                            "vault_id": v_a,
                            "crypto_version": 1,
                            "nonce_b64": b0.nonce_b64,
                            "ciphertext_b64": b0.ciphertext_b64,
                            "size_bytes": MAX_FILE_BYTES + 1,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(over_file.status(), StatusCode::PAYLOAD_TOO_LARGE);

        for i in 0..5 {
            let chunk = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("PUT")
                        .uri(format!("/_veyl/sync/blobs/quota-{i}"))
                        .header("content-type", "application/json")
                        .header("x-veyl-account", &exp_a.account_id)
                        .header("x-veyl-auth", &auth_b)
                        .body(Body::from(
                            json!({
                                "vault_id": v_a,
                                "crypto_version": 1,
                                "nonce_b64": b0.nonce_b64,
                                "ciphertext_b64": b0.ciphertext_b64,
                                "size_bytes": MAX_FILE_BYTES - 1024,
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(chunk.status(), StatusCode::OK);
        }
        let over_total = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/_veyl/sync/blobs/quota-overflow")
                    .header("content-type", "application/json")
                    .header("x-veyl-account", &exp_a.account_id)
                    .header("x-veyl-auth", &auth_b)
                    .body(Body::from(
                        json!({
                            "vault_id": v_a,
                            "crypto_version": 1,
                            "nonce_b64": b0.nonce_b64,
                            "ciphertext_b64": b0.ciphertext_b64,
                            "size_bytes": 8192,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(over_total.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }
}

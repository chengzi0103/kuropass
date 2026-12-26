use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use uuid::Uuid;
use veyl_crypto::{
    compute_lan_account_tag, compute_remote_unlock_code, mask_email_hint,
    open_remote_unlock_bundle, x25519_public_from_secret, SecretBytes32,
};

use crate::ProxyState;

pub const LAN_DISCOVERY_PORT: u16 = 47890;
pub const LAN_DISCOVERY_MAGIC: &str = "KUROPASS_DISCOVER_V1";

const DEFAULT_UNLOCK_TTL_SEC: i64 = 120;
const MAX_UNLOCK_TTL_SEC: i64 = 300;
const MAX_PENDING_UNLOCKS: usize = 3;
const MAX_FAILED_ATTEMPTS: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockChallengeStatus {
    Pending,
    Approved,
    Denied,
    Expired,
}

impl UnlockChallengeStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            UnlockChallengeStatus::Pending => "pending",
            UnlockChallengeStatus::Approved => "approved",
            UnlockChallengeStatus::Denied => "denied",
            UnlockChallengeStatus::Expired => "expired",
        }
    }
}

pub struct PendingUnlockChallenge {
    pub challenge_id: String,
    pub requester_name: String,
    pub account_id: String,
    pub email: String,
    pub keyset_version: u32,
    pub ephemeral_sk: Option<SecretBytes32>,
    pub ephemeral_pk_b64: String,
    pub verification_code: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub failed_attempts: u8,
    pub status: UnlockChallengeStatus,
    pub approved_by: Option<String>,
}

impl PendingUnlockChallenge {
    pub fn to_public_json(&self) -> Value {
        json!({
            "challenge_id": self.challenge_id,
            "requester_name": self.requester_name,
            "account_id": self.account_id,
            "email": mask_email_hint(&self.email),
            "keyset_version": self.keyset_version,
            "ephemeral_pk_b64": self.ephemeral_pk_b64,
            "verification_code": self.verification_code,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "status": self.status.as_str(),
            "approved_by": self.approved_by,
        })
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateUnlockChallengeReq {
    pub requester_name: Option<String>,
    pub ttl_sec: Option<i64>,
    /// Optional privacy-preserving `account_tag` when initiated remotely by a same-account phone.
    pub account_tag: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ApproveUnlockChallengeReq {
    /// `"approve"` or `"deny"`.
    pub decision: String,
    pub sealed_b64: Option<String>,
    pub approver_device: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct RemoteUnlockInnerPayload {
    pub auk_b64: String,
    pub server_auth_key_b64: String,
    pub keyset_version: u32,
    pub challenge_id: String,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

impl ProxyState {
    /// Returns privacy-safe LAN identity metadata `(account_tag, email_hint, device_name)`
    /// readable even while the vault is locked. Never exposes raw `account_id` or full email.
    pub async fn lan_identity_snapshot(&self) -> (Option<String>, Option<String>, String) {
        let device_name = default_host_label();
        let Some(ref store_arc) = self.store else {
            return (None, None, device_name);
        };
        let ident = {
            let guard = store_arc.lock().await;
            guard.locked_account_identity().ok().flatten()
        };
        match ident {
            Some((aid, email, _kv)) => (
                Some(compute_lan_account_tag(&aid)),
                Some(mask_email_hint(&email)),
                device_name,
            ),
            None => (None, None, device_name),
        }
    }

    pub async fn pending_unlocks_count(&self) -> usize {
        let now = now_unix();
        let guard = self.pending_unlocks.read().await;
        guard
            .values()
            .filter(|c| c.status == UnlockChallengeStatus::Pending && c.expires_at > now)
            .count()
    }

    /// Creates a short-lived ephemeral X25519 unlock challenge so an already-unlocked
    /// phone on the same LAN can unlock this computer via Face ID / Touch ID without
    /// ever sending plaintext credentials over the network.
    pub async fn create_remote_unlock_challenge(
        &self,
        req: CreateUnlockChallengeReq,
        require_account_tag: bool,
    ) -> Result<Value, (u16, String)> {
        let Some(ref store_arc) = self.store else {
            return Err((503, "no vault store attached to proxy".into()));
        };

        let (already_unlocked, account_id, email, keyset_version) = {
            let guard = store_arc.lock().await;
            let unlocked = guard.is_unlocked();
            let ident = guard
                .locked_account_identity()
                .map_err(|e| (500, e.to_string()))?;
            let Some((aid, em, kv)) = ident else {
                return Err((400, "vault is not initialized on this machine".into()));
            };
            (unlocked, aid, em, kv)
        };

        let local_tag = compute_lan_account_tag(&account_id);
        let supplied_tag = req
            .account_tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if require_account_tag && supplied_tag.is_none() {
            return Err((
                403,
                "LAN remote unlock initiation requires matching `account_tag`".into(),
            ));
        }
        if let Some(req_tag) = supplied_tag {
            if !req_tag.eq_ignore_ascii_case(&local_tag) {
                return Err((
                    403,
                    "account_tag mismatch: this computer belongs to a different KuroPass account"
                        .into(),
                ));
            }
        }

        if already_unlocked {
            return Ok(json!({
                "ok": true,
                "already_unlocked": true,
                "unlocked": true,
                "email": mask_email_hint(&email),
            }));
        }

        let now = now_unix();
        let ttl = req
            .ttl_sec
            .unwrap_or(DEFAULT_UNLOCK_TTL_SEC)
            .clamp(30, MAX_UNLOCK_TTL_SEC);

        let challenge_id = Uuid::new_v4().to_string();
        let ephemeral_sk = SecretBytes32::random();
        let ephemeral_pk = x25519_public_from_secret(&ephemeral_sk);
        let ephemeral_pk_b64 = STANDARD.encode(ephemeral_pk);
        let verification_code = compute_remote_unlock_code(&challenge_id, &ephemeral_pk);
        let requester_name = req
            .requester_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(default_host_label);

        let challenge = PendingUnlockChallenge {
            challenge_id: challenge_id.clone(),
            requester_name,
            account_id,
            email,
            keyset_version,
            ephemeral_sk: Some(ephemeral_sk),
            ephemeral_pk_b64,
            verification_code,
            created_at: now,
            expires_at: now + ttl,
            failed_attempts: 0,
            status: UnlockChallengeStatus::Pending,
            approved_by: None,
        };
        let pub_json = challenge.to_public_json();

        {
            let mut map = self.pending_unlocks.write().await;
            // Prune expired / finished challenges older than 60s
            map.retain(|_, c| {
                (c.status == UnlockChallengeStatus::Pending && c.expires_at > now)
                    || (c.expires_at + 60 > now)
            });
            // Cap active pending challenges so LAN polling stays tidy
            let mut active_ids: Vec<(i64, String)> = map
                .iter()
                .filter(|(_, c)| c.status == UnlockChallengeStatus::Pending)
                .map(|(id, c)| (c.created_at, id.clone()))
                .collect();
            active_ids.sort_by_key(|(ts, _)| *ts);
            while active_ids.len() >= MAX_PENDING_UNLOCKS {
                if let Some((_, oldest)) = active_ids.first().cloned() {
                    map.remove(&oldest);
                    active_ids.remove(0);
                } else {
                    break;
                }
            }
            map.insert(challenge_id, challenge);
        }

        Ok(json!({
            "ok": true,
            "already_unlocked": false,
            "challenge": pub_json,
        }))
    }

    /// Lists active pending LAN unlock challenges (public metadata only; never exposes ephemeral_sk).
    pub async fn list_pending_unlock_challenges(&self) -> Vec<Value> {
        let now = now_unix();
        let mut map = self.pending_unlocks.write().await;
        for c in map.values_mut() {
            if c.status == UnlockChallengeStatus::Pending && c.expires_at <= now {
                c.status = UnlockChallengeStatus::Expired;
                c.ephemeral_sk = None;
            }
        }
        let mut list: Vec<Value> = map
            .values()
            .filter(|c| c.status == UnlockChallengeStatus::Pending)
            .map(PendingUnlockChallenge::to_public_json)
            .collect();
        list.sort_by(|a, b| b["created_at"].as_i64().cmp(&a["created_at"].as_i64()));
        list
    }

    /// Checks status of a specific LAN unlock challenge (used by desktop lock screen / CLI polling).
    pub async fn get_unlock_challenge_status(&self, challenge_id: &str) -> Result<Value, (u16, String)> {
        let now = now_unix();
        let unlocked = self.is_vault_unlocked().await;
        let mut map = self.pending_unlocks.write().await;
        let Some(c) = map.get_mut(challenge_id) else {
            return Err((404, "unlock challenge not found".into()));
        };
        if c.status == UnlockChallengeStatus::Pending && c.expires_at <= now {
            c.status = UnlockChallengeStatus::Expired;
            c.ephemeral_sk = None;
        }
        Ok(json!({
            "ok": true,
            "unlocked": unlocked,
            "challenge": c.to_public_json(),
        }))
    }

    /// Processes an encrypted approval or denial sent by a trusted unlocked phone on the LAN.
    pub async fn resolve_remote_unlock_challenge(
        &self,
        challenge_id: &str,
        req: ApproveUnlockChallengeReq,
    ) -> Result<Value, (u16, String)> {
        let now = now_unix();
        let decision = req.decision.trim().to_ascii_lowercase();
        let approver = req
            .approver_device
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("mobile-device")
            .to_string();

        if decision == "deny" {
            let mut map = self.pending_unlocks.write().await;
            let Some(c) = map.get_mut(challenge_id) else {
                return Err((404, "unlock challenge not found".into()));
            };
            if c.status != UnlockChallengeStatus::Pending {
                return Err((409, format!("challenge already {}", c.status.as_str())));
            }
            c.status = UnlockChallengeStatus::Denied;
            c.ephemeral_sk = None;
            c.approved_by = Some(approver.clone());
            drop(map);
            self.record_audit(
                &approver,
                "remote_unlock_denied",
                None,
                None,
                None,
                None,
                Some(403),
                &format!("challenge_id={challenge_id}"),
            )
            .await;
            return Ok(json!({ "ok": true, "status": "denied" }));
        }

        if decision != "approve" {
            return Err((400, "decision must be `approve` or `deny`".into()));
        }

        let Some(sealed_b64) = req
            .sealed_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err((400, "missing `sealed_b64` payload for approval".into()));
        };

        // Snapshot challenge material under lock without holding lock across decryption.
        let (ephemeral_sk, account_id, keyset_version, verification_code) = {
            let mut map = self.pending_unlocks.write().await;
            let Some(c) = map.get_mut(challenge_id) else {
                return Err((404, "unlock challenge not found or expired".into()));
            };
            if c.status != UnlockChallengeStatus::Pending {
                return Err((409, format!("challenge already {}", c.status.as_str())));
            }
            if c.expires_at <= now {
                c.status = UnlockChallengeStatus::Expired;
                c.ephemeral_sk = None;
                return Err((410, "unlock challenge expired".into()));
            }
            if c.failed_attempts >= MAX_FAILED_ATTEMPTS {
                c.status = UnlockChallengeStatus::Expired;
                c.ephemeral_sk = None;
                return Err((429, "too many failed attempts; challenge invalidated".into()));
            }
            let Some(sk) = c.ephemeral_sk.clone() else {
                return Err((409, "challenge key already consumed".into()));
            };
            (
                sk,
                c.account_id.clone(),
                c.keyset_version,
                c.verification_code.clone(),
            )
        };

        let decrypt_res = open_remote_unlock_bundle(
            &ephemeral_sk,
            challenge_id,
            &account_id,
            keyset_version,
            &verification_code,
            sealed_b64,
        );
        let plaintext = match decrypt_res {
            Ok(pt) => pt,
            Err(_) => {
                self.note_unlock_failure(challenge_id, &approver, "aead_open_failed")
                    .await;
                return Err((403, "failed to decrypt remote unlock payload".into()));
            }
        };

        let inner: RemoteUnlockInnerPayload = match serde_json::from_slice(&plaintext) {
            Ok(v) => v,
            Err(_) => {
                self.note_unlock_failure(challenge_id, &approver, "invalid_payload_json")
                    .await;
                return Err((400, "malformed remote unlock payload".into()));
            }
        };

        if inner.challenge_id != challenge_id || inner.keyset_version != keyset_version {
            self.note_unlock_failure(challenge_id, &approver, "challenge_or_version_mismatch")
                .await;
            return Err((403, "challenge or keyset version mismatch".into()));
        }

        let Some(ref store_arc) = self.store else {
            return Err((503, "no vault store attached to proxy".into()));
        };

        let unlock_res = {
            let mut guard = store_arc.lock().await;
            guard.unlock_with_biometric_bundle(
                &inner.auk_b64,
                &inner.server_auth_key_b64,
                Some(keyset_version),
            )
        };
        if let Err(e) = unlock_res {
            self.note_unlock_failure(challenge_id, &approver, "keyset_unwrap_failed")
                .await;
            return Err((
                403,
                format!("remote unlock rejected (account key mismatch): {e}"),
            ));
        }

        // Consume and zeroize challenge immediately so replay is impossible.
        {
            let mut map = self.pending_unlocks.write().await;
            if let Some(c) = map.get_mut(challenge_id) {
                c.status = UnlockChallengeStatus::Approved;
                c.ephemeral_sk = None;
                c.approved_by = Some(approver.clone());
            }
        }

        let routes_count = self.sync_from_store().await;
        self.reload_seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.record_audit(
            &approver,
            "remote_unlock_approved",
            None,
            None,
            None,
            None,
            Some(200),
            &format!("challenge_id={challenge_id} routes={routes_count}"),
        )
        .await;

        Ok(json!({
            "ok": true,
            "status": "approved",
            "unlocked": true,
            "routes_count": routes_count,
        }))
    }

    async fn note_unlock_failure(&self, challenge_id: &str, actor: &str, reason: &str) {
        let mut invalidated = false;
        {
            let mut map = self.pending_unlocks.write().await;
            if let Some(c) = map.get_mut(challenge_id) {
                c.failed_attempts = c.failed_attempts.saturating_add(1);
                if c.failed_attempts >= MAX_FAILED_ATTEMPTS {
                    c.status = UnlockChallengeStatus::Expired;
                    c.ephemeral_sk = None;
                    invalidated = true;
                }
            }
        }
        self.record_audit(
            actor,
            "remote_unlock_failed",
            None,
            None,
            None,
            None,
            Some(403),
            &format!("challenge_id={challenge_id} reason={reason} invalidated={invalidated}"),
        )
        .await;
    }
}

fn default_host_label() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::process::Command::new("scutil")
                .args(["--get", "ComputerName"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| format!("KuroPass ({})", std::env::consts::OS))
}

/// Runs a lightweight UDP LAN discovery responder on `0.0.0.0:47890` until `shutdown_rx` fires.
/// Responds ONLY with privacy-preserving `account_tag` + masked `email_hint` + device name + lock status.
pub async fn serve_lan_discovery_with_shutdown(
    state: Arc<ProxyState>,
    http_port: u16,
    mut shutdown_rx: oneshot::Receiver<()>,
) {
    let Ok(sock) = UdpSocket::bind(("0.0.0.0", LAN_DISCOVERY_PORT)).await else {
        return;
    };
    let _ = sock.set_broadcast(true);
    let mut buf = [0u8; 512];
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown_rx => break,
            recv = sock.recv_from(&mut buf) => {
                let Ok((n, peer)) = recv else {
                    continue;
                };
                let msg = std::str::from_utf8(&buf[..n]).unwrap_or("").trim();
                if !msg.starts_with(LAN_DISCOVERY_MAGIC) {
                    continue;
                }
                let (account_tag, email_hint, device_name) = state.lan_identity_snapshot().await;
                let Some(tag) = account_tag else {
                    continue;
                };
                let unlocked = state.is_vault_unlocked().await;
                let pending_unlocks = state.pending_unlocks_count().await;
                let pending_approvals = state.pending_approvals_count().await;
                let reply = json!({
                    "proto": "kuropass-lan-v1",
                    "device_name": device_name,
                    "os": std::env::consts::OS,
                    "source": state.source_label(),
                    "port": http_port,
                    "account_tag": tag,
                    "email_hint": email_hint.unwrap_or_else(|| "***".into()),
                    "unlocked": unlocked,
                    "pending_unlocks": pending_unlocks,
                    "pending_approvals": pending_approvals,
                });
                let bytes = reply.to_string();
                let _ = sock.send_to(bytes.as_bytes(), peer).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tempfile::tempdir;
    use tokio::sync::Mutex;
    use veyl_crypto::seal_remote_unlock_bundle;
    use veyl_store::VaultStore;

    #[tokio::test]
    async fn lan_remote_unlock_e2ee_roundtrip_blocks_replay_and_wrong_account() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("mac.db");

        // 1. Setup initialized & locked Mac vault, plus unlocked phone bundle from same account
        let mut mac_store = VaultStore::open(&db_path).unwrap();
        mac_store
            .init_account("owner@example.com", "Strong#Passw0rd!99", "mac", "macos")
            .unwrap();
        let phone_bundle = mac_store.export_biometric_unlock_bundle().unwrap();
        mac_store.lock();
        assert!(!mac_store.is_unlocked());

        let state = ProxyState::new(Some(Arc::new(Mutex::new(mac_store))), true);

        // 2. Non-loopback LAN caller without account_tag is rejected
        let lan_no_tag = state
            .create_remote_unlock_challenge(
                CreateUnlockChallengeReq {
                    requester_name: Some("LAN Stranger".into()),
                    ttl_sec: Some(120),
                    account_tag: None,
                },
                true,
            )
            .await;
        assert!(lan_no_tag.is_err());

        // 2b. Mac (loopback) creates remote unlock challenge; public JSON masks email
        let created = state
            .create_remote_unlock_challenge(
                CreateUnlockChallengeReq {
                    requester_name: Some("Cheng's MacBook".into()),
                    ttl_sec: Some(120),
                    account_tag: None,
                },
                false,
            )
            .await
            .unwrap();
        assert_eq!(created["already_unlocked"], false);
        assert_eq!(created["challenge"]["email"], "ow***@example.com");
        let ch = &created["challenge"];
        let cid = ch["challenge_id"].as_str().unwrap();
        let epk_b64 = ch["ephemeral_pk_b64"].as_str().unwrap();
        let mac_code = ch["verification_code"].as_str().unwrap();
        let aid = ch["account_id"].as_str().unwrap();
        let kver = ch["keyset_version"].as_u64().unwrap() as u32;

        assert_eq!(state.list_pending_unlock_challenges().await.len(), 1);

        // 3. Attacker with wrong AUK on same LAN is rejected
        let fake_auk = STANDARD.encode([7u8; 32]);
        let fake_auth = STANDARD.encode([9u8; 32]);
        let (fake_sealed, _) =
            seal_remote_unlock_bundle(cid, aid, kver, epk_b64, &fake_auk, &fake_auth).unwrap();
        let atk_res = state
            .resolve_remote_unlock_challenge(
                cid,
                ApproveUnlockChallengeReq {
                    decision: "approve".into(),
                    sealed_b64: Some(fake_sealed),
                    approver_device: Some("attacker".into()),
                },
            )
            .await;
        assert!(atk_res.is_err());
        assert!(!state.is_vault_unlocked().await);

        // 4. Legitimate phone seals its same-account bundle; verification code matches Mac
        let (sealed_b64, phone_code) = seal_remote_unlock_bundle(
            cid,
            aid,
            kver,
            epk_b64,
            &phone_bundle.auk_b64,
            &phone_bundle.server_auth_key_b64,
        )
        .unwrap();
        assert_eq!(phone_code, mac_code);
        assert!(!sealed_b64.contains(&phone_bundle.auk_b64));

        // 5. Phone submits approval -> Mac unlocks immediately
        let ok = state
            .resolve_remote_unlock_challenge(
                cid,
                ApproveUnlockChallengeReq {
                    decision: "approve".into(),
                    sealed_b64: Some(sealed_b64.clone()),
                    approver_device: Some("chen的iPhone".into()),
                },
            )
            .await
            .unwrap();
        assert_eq!(ok["unlocked"], true);
        assert!(state.is_vault_unlocked().await);

        // 6. Replay of the exact same approval payload MUST fail
        let replay = state
            .resolve_remote_unlock_challenge(
                cid,
                ApproveUnlockChallengeReq {
                    decision: "approve".into(),
                    sealed_b64: Some(sealed_b64),
                    approver_device: Some("replay".into()),
                },
            )
            .await;
        assert!(replay.is_err());
    }
}

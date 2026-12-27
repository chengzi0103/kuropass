use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use veyl_crypto::{sign_ed25519, verify_ed25519, SecretBytes32};

use crate::policy::{
    RelayQuotaLimits, FREE_MAX_DEVICES, FREE_MAX_DEVICE_REVOKES_PER_WINDOW,
    FREE_MAX_SHARE_PAYLOAD_B64_BYTES, FREE_MAX_SHARE_TTL_SEC, FREE_MAX_STORAGE_BYTES,
    FULL_MAX_SHARE_TTL_SEC, FULL_SHARE_PAYLOAD_B64_BYTES, PRO_MAX_DEVICES, PRO_MAX_STORAGE_BYTES,
    TEAM_MAX_STORAGE_BYTES,
};

pub const ENTITLEMENT_SCHEMA_V1: &str = "kuropass.entitlement.v1";
pub const DEFAULT_GRACE_PERIOD_SEC: i64 = 7 * 86_400;
const ENTITLEMENT_SIGN_DOMAIN: &[u8] = b"kuropass:entitlement:v1|";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntitlementTier {
    Free,
    Founder,
    Pro,
    Team,
    Enterprise,
    SelfHosted,
}

impl EntitlementTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Founder => "founder",
            Self::Pro => "pro",
            Self::Team => "team",
            Self::Enterprise => "enterprise",
            Self::SelfHosted => "self_hosted",
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementQuotas {
    pub max_devices: Option<u32>,
    pub max_storage_bytes: Option<u64>,
    pub max_share_bytes: usize,
    pub share_max_ttl_sec: i64,
    pub history_days: Option<u32>,
    pub wss_enabled: bool,
    pub push_enabled: bool,
    pub delegated_proxy_monthly_reqs: u64,
    #[serde(default = "default_true")]
    pub cloud_write_allowed: bool,
}

impl EntitlementQuotas {
    pub fn free() -> Self {
        Self {
            max_devices: Some(FREE_MAX_DEVICES),
            max_storage_bytes: Some(FREE_MAX_STORAGE_BYTES),
            max_share_bytes: FREE_MAX_SHARE_PAYLOAD_B64_BYTES,
            share_max_ttl_sec: FREE_MAX_SHARE_TTL_SEC,
            history_days: Some(7),
            wss_enabled: false,
            push_enabled: false,
            delegated_proxy_monthly_reqs: 0,
            cloud_write_allowed: true,
        }
    }

    pub fn pro() -> Self {
        Self {
            max_devices: Some(PRO_MAX_DEVICES),
            max_storage_bytes: Some(PRO_MAX_STORAGE_BYTES),
            max_share_bytes: FULL_SHARE_PAYLOAD_B64_BYTES,
            share_max_ttl_sec: FULL_MAX_SHARE_TTL_SEC,
            history_days: Some(365),
            wss_enabled: true,
            push_enabled: true,
            delegated_proxy_monthly_reqs: 0,
            cloud_write_allowed: true,
        }
    }

    pub fn team() -> Self {
        Self {
            max_devices: None,
            max_storage_bytes: Some(TEAM_MAX_STORAGE_BYTES),
            max_share_bytes: FULL_SHARE_PAYLOAD_B64_BYTES,
            share_max_ttl_sec: FULL_MAX_SHARE_TTL_SEC,
            history_days: None,
            wss_enabled: true,
            push_enabled: true,
            delegated_proxy_monthly_reqs: 100_000,
            cloud_write_allowed: true,
        }
    }

    pub fn self_hosted() -> Self {
        Self {
            max_devices: None,
            max_storage_bytes: None,
            max_share_bytes: FULL_SHARE_PAYLOAD_B64_BYTES,
            share_max_ttl_sec: FULL_MAX_SHARE_TTL_SEC,
            history_days: None,
            wss_enabled: false,
            push_enabled: false,
            delegated_proxy_monthly_reqs: 0,
            cloud_write_allowed: true,
        }
    }

    pub fn to_relay_limits(&self, tier: EntitlementTier) -> RelayQuotaLimits {
        let max_share_claims = match tier {
            EntitlementTier::Free => crate::policy::FREE_MAX_SHARE_CLAIMS,
            _ => crate::policy::FULL_MAX_SHARE_CLAIMS,
        };
        let max_device_revokes_per_30d = match tier {
            EntitlementTier::Free => Some(FREE_MAX_DEVICE_REVOKES_PER_WINDOW),
            _ => None,
        };
        let require_device_revoke_otp = !matches!(tier, EntitlementTier::SelfHosted);
        RelayQuotaLimits {
            tier_label: tier.as_str().to_string(),
            max_devices: self.max_devices,
            max_device_revokes_per_30d,
            require_device_revoke_otp,
            cloud_write_allowed: self.cloud_write_allowed,
            trial_expires_at: None,
            max_storage_bytes: self.max_storage_bytes,
            max_share_payload_bytes: self.max_share_bytes,
            max_share_ttl_sec: self.share_max_ttl_sec,
            max_share_claims,
            retain_history_days: self.history_days,
            wss_enabled: self.wss_enabled,
            push_enabled: self.push_enabled,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementPayload {
    pub schema: String,
    pub account_id: String,
    pub tier: EntitlementTier,
    pub founder_seat_no: Option<u32>,
    pub billing_currency: Option<String>,
    pub org_ids: Vec<String>,
    pub features: Vec<String>,
    pub quotas: EntitlementQuotas,
    pub issued_at: i64,
    pub expires_at: Option<i64>,
    pub grace_until: Option<i64>,
    pub key_id: String,
}

impl EntitlementPayload {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        let json_bytes = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        let mut msg = Vec::with_capacity(ENTITLEMENT_SIGN_DOMAIN.len() + json_bytes.len());
        msg.extend_from_slice(ENTITLEMENT_SIGN_DOMAIN);
        msg.extend_from_slice(&json_bytes);
        Ok(msg)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntitlementEvalState {
    Active,
    GracePeriod,
    Expired,
    InvalidSignature,
}

impl EntitlementEvalState {
    /// Fail-Open invariant: local vault decryption, AutoFill, local proxy, and exports are NEVER locked.
    pub fn local_vault_allowed(self) -> bool {
        true
    }

    pub fn cloud_pro_allowed(self) -> bool {
        matches!(self, Self::Active | Self::GracePeriod)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEntitlementPassport {
    pub payload: EntitlementPayload,
    pub signature_b64: String,
}

impl SignedEntitlementPassport {
    pub fn sign(payload: EntitlementPayload, signing_seed: &SecretBytes32) -> Result<Self, String> {
        if payload.schema != ENTITLEMENT_SCHEMA_V1 {
            return Err(format!("unsupported entitlement schema: {}", payload.schema));
        }
        let msg = payload.signing_bytes()?;
        let sig = sign_ed25519(signing_seed, &msg);
        Ok(Self {
            payload,
            signature_b64: STANDARD.encode(sig),
        })
    }

    pub fn verify(&self, verifying_pk: &[u8; 32]) -> Result<(), String> {
        if self.payload.schema != ENTITLEMENT_SCHEMA_V1 {
            return Err(format!(
                "unsupported entitlement schema: {}",
                self.payload.schema
            ));
        }
        let sig = STANDARD
            .decode(self.signature_b64.trim())
            .map_err(|_| "invalid signature_b64".to_string())?;
        let msg = self.payload.signing_bytes()?;
        verify_ed25519(verifying_pk, &msg, &sig).map_err(|e| e.to_string())
    }

    pub fn evaluate(&self, now_unix: i64, verifying_pk: &[u8; 32]) -> EntitlementEvalState {
        if self.verify(verifying_pk).is_err() {
            return EntitlementEvalState::InvalidSignature;
        }
        match self.payload.expires_at {
            None => EntitlementEvalState::Active,
            Some(exp) if now_unix <= exp => EntitlementEvalState::Active,
            Some(exp) => {
                let grace = self
                    .payload
                    .grace_until
                    .unwrap_or_else(|| exp.saturating_add(DEFAULT_GRACE_PERIOD_SEC));
                if now_unix <= grace {
                    EntitlementEvalState::GracePeriod
                } else {
                    EntitlementEvalState::Expired
                }
            }
        }
    }
}

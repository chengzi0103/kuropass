use std::future::Future;
use std::pin::Pin;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub const FREE_MAX_DEVICES: u32 = 2;
pub const PRO_MAX_DEVICES: u32 = 10;
pub const FREE_CLOUD_TRIAL_DAYS: u32 = 60;
pub const FREE_CLOUD_TRIAL_SEC: i64 = 60 * 86_400; // 60 days
pub const FREE_DEVICE_REVOKE_WINDOW_SEC: i64 = 30 * 86_400; // 30 days
pub const FREE_MAX_DEVICE_REVOKES_PER_WINDOW: u32 = 2;
pub const FREE_MAX_STORAGE_BYTES: u64 = 100 * 1024 * 1024; // 100 MiB
pub const FREE_MAX_SHARE_PAYLOAD_B64_BYTES: usize = 5 * 1024 * 1024; // 5 MiB
pub const FREE_MAX_SHARE_TTL_SEC: i64 = 7 * 86_400; // 7 days
pub const FREE_MAX_SHARE_CLAIMS: i64 = 5;

pub const PRO_MAX_STORAGE_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
pub const TEAM_MAX_STORAGE_BYTES: u64 = 10 * 1024 * 1024 * 1024; // 10 GiB
pub const FULL_SHARE_PAYLOAD_B64_BYTES: usize = 64 * 1024 * 1024; // 64 MiB
pub const FULL_MAX_SHARE_TTL_SEC: i64 = 30 * 86_400; // 30 days
pub const FULL_MAX_SHARE_CLAIMS: i64 = 100;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QuotaRejectCode {
    DeviceLimitExceeded,
    DeviceRevokeLimitExceeded,
    CloudTrialExpired,
    StorageQuotaExceeded,
    SharePayloadTooLarge,
    ShareTtlExceeded,
    ShareClaimsExceeded,
    FeatureRequiresPro,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayDeviceRecord {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub last_seen_at: i64,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayQuotaLimits {
    pub tier_label: String,
    pub max_devices: Option<u32>,
    #[serde(default)]
    pub max_device_revokes_per_30d: Option<u32>,
    #[serde(default)]
    pub require_device_revoke_otp: bool,
    #[serde(default = "default_true")]
    pub cloud_write_allowed: bool,
    #[serde(default)]
    pub trial_expires_at: Option<i64>,
    pub max_storage_bytes: Option<u64>,
    pub max_share_payload_bytes: usize,
    pub max_share_ttl_sec: i64,
    pub max_share_claims: i64,
    pub retain_history_days: Option<u32>,
    pub wss_enabled: bool,
    pub push_enabled: bool,
}

impl RelayQuotaLimits {
    pub fn unlimited() -> Self {
        Self {
            tier_label: "self_hosted".to_string(),
            max_devices: None,
            max_device_revokes_per_30d: None,
            require_device_revoke_otp: false,
            cloud_write_allowed: true,
            trial_expires_at: None,
            max_storage_bytes: None,
            max_share_payload_bytes: FULL_SHARE_PAYLOAD_B64_BYTES,
            max_share_ttl_sec: FULL_MAX_SHARE_TTL_SEC,
            max_share_claims: FULL_MAX_SHARE_CLAIMS,
            retain_history_days: None,
            wss_enabled: false,
            push_enabled: false,
        }
    }

    pub fn free_cloud() -> Self {
        Self {
            tier_label: "free".to_string(),
            max_devices: Some(FREE_MAX_DEVICES),
            max_device_revokes_per_30d: Some(FREE_MAX_DEVICE_REVOKES_PER_WINDOW),
            require_device_revoke_otp: true,
            cloud_write_allowed: true,
            trial_expires_at: None,
            max_storage_bytes: Some(FREE_MAX_STORAGE_BYTES),
            max_share_payload_bytes: FREE_MAX_SHARE_PAYLOAD_B64_BYTES,
            max_share_ttl_sec: FREE_MAX_SHARE_TTL_SEC,
            max_share_claims: FREE_MAX_SHARE_CLAIMS,
            retain_history_days: Some(7),
            wss_enabled: false,
            push_enabled: false,
        }
    }

    pub fn pro_cloud() -> Self {
        Self {
            tier_label: "pro".to_string(),
            max_devices: Some(PRO_MAX_DEVICES),
            max_device_revokes_per_30d: None,
            require_device_revoke_otp: true,
            cloud_write_allowed: true,
            trial_expires_at: None,
            max_storage_bytes: Some(PRO_MAX_STORAGE_BYTES),
            max_share_payload_bytes: FULL_SHARE_PAYLOAD_B64_BYTES,
            max_share_ttl_sec: FULL_MAX_SHARE_TTL_SEC,
            max_share_claims: FULL_MAX_SHARE_CLAIMS,
            retain_history_days: Some(365),
            wss_enabled: true,
            push_enabled: true,
        }
    }

    pub fn team_cloud() -> Self {
        Self {
            tier_label: "team".to_string(),
            max_devices: None,
            max_device_revokes_per_30d: None,
            require_device_revoke_otp: true,
            cloud_write_allowed: true,
            trial_expires_at: None,
            max_storage_bytes: Some(TEAM_MAX_STORAGE_BYTES),
            max_share_payload_bytes: FULL_SHARE_PAYLOAD_B64_BYTES,
            max_share_ttl_sec: FULL_MAX_SHARE_TTL_SEC,
            max_share_claims: FULL_MAX_SHARE_CLAIMS,
            retain_history_days: None,
            wss_enabled: true,
            push_enabled: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct QuotaCheckError {
    pub status: StatusCode,
    pub code: QuotaRejectCode,
    pub message: String,
    pub details: Option<Value>,
}

impl QuotaCheckError {
    pub fn new(status: StatusCode, code: QuotaRejectCode, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            details: None,
        }
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn into_response(self) -> Response {
        let mut body = Map::new();
        body.insert("ok".into(), json!(false));
        body.insert("code".into(), json!(self.code));
        body.insert("error".into(), json!(self.message));
        if let Some(Value::Object(extra)) = self.details {
            for (k, v) in extra {
                body.insert(k, v);
            }
        }
        (self.status, Json(Value::Object(body))).into_response()
    }
}

/// Pluggable quota and commercial policy hook for `veyl-relay`.
/// The open-source binary defaults to [`UnlimitedSelfHostPolicy`].
pub trait QuotaPolicy: Send + Sync + 'static {
    fn limits_for_account<'a>(
        &'a self,
        account_id: &'a str,
    ) -> BoxFuture<'a, Result<RelayQuotaLimits, String>>;

    fn check_device_access<'a>(
        &'a self,
        account_id: &'a str,
        device_id: &'a str,
        active_devices: &'a [RelayDeviceRecord],
    ) -> BoxFuture<'a, Result<(), QuotaCheckError>>;

    fn check_device_revoke<'a>(
        &'a self,
        _account_id: &'a str,
        _revokes_in_window: u32,
    ) -> BoxFuture<'a, Result<(), QuotaCheckError>> {
        Box::pin(async { Ok(()) })
    }

    fn check_storage_push<'a>(
        &'a self,
        account_id: &'a str,
        current_bytes: u64,
        projected_bytes: u64,
    ) -> BoxFuture<'a, Result<(), QuotaCheckError>>;

    fn health_extensions<'a>(&'a self) -> BoxFuture<'a, Map<String, Value>> {
        Box::pin(async { Map::new() })
    }
}

/// Default open-source self-hosted policy: zero artificial caps and zero commercial checks.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnlimitedSelfHostPolicy;

impl QuotaPolicy for UnlimitedSelfHostPolicy {
    fn limits_for_account<'a>(
        &'a self,
        _account_id: &'a str,
    ) -> BoxFuture<'a, Result<RelayQuotaLimits, String>> {
        Box::pin(async { Ok(RelayQuotaLimits::unlimited()) })
    }

    fn check_device_access<'a>(
        &'a self,
        _account_id: &'a str,
        _device_id: &'a str,
        _active_devices: &'a [RelayDeviceRecord],
    ) -> BoxFuture<'a, Result<(), QuotaCheckError>> {
        Box::pin(async { Ok(()) })
    }

    fn check_storage_push<'a>(
        &'a self,
        _account_id: &'a str,
        _current_bytes: u64,
        _projected_bytes: u64,
    ) -> BoxFuture<'a, Result<(), QuotaCheckError>> {
        Box::pin(async { Ok(()) })
    }
}

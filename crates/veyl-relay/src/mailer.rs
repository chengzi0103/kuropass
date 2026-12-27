use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::Client;
use serde_json::json;
use time::OffsetDateTime;
use tokio::sync::Semaphore;

const MAX_ASYNC_MAIL_IN_FLIGHT: usize = 16;

/// Supported transactional outbound mail providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailProvider {
    Cloudflare,
    Resend,
}

/// Configuration for zero-secret security alert emails sent by `kuropass-relay`.
#[derive(Debug, Clone)]
pub struct MailerConfig {
    pub provider: MailProvider,
    pub api_token: String,
    pub account_id: Option<String>,
    pub from: String,
    pub reply_to: Option<String>,
    /// Optional recipient override (useful on Cloudflare Free when only verified addresses can receive).
    pub alert_to_override: Option<String>,
    /// Optional endpoint override for integration tests / custom gateways.
    pub endpoint_override: Option<String>,
    /// Per-account cooldown window (seconds) for repeated failure alerts.
    pub cooldown_sec: i64,
}

/// Security lifecycle metadata events (never contains vault secrets or ciphertexts).
#[derive(Debug, Clone)]
pub enum SecurityMailEvent {
    SyncActivated {
        account_email: String,
        item_count: usize,
    },
    NewDeviceLogin {
        account_email: String,
        user_agent: String,
        item_count: usize,
    },
    AuthFailed {
        account_email: String,
        reason: String,
    },
    TestAlert {
        account_email: String,
    },
    RegistrationCode {
        account_email: String,
        code: String,
        expires_minutes: u32,
    },
    ResetAccountCode {
        account_email: String,
        code: String,
        expires_minutes: u32,
    },
    PasswordChanged {
        account_email: String,
        keyset_version: u32,
    },
    AccountResetCompleted {
        account_email: String,
    },
    DeviceRevokeCode {
        account_email: String,
        code: String,
        expires_minutes: u32,
    },
    DeviceRevokedAlert {
        account_email: String,
        device_name: String,
        platform: String,
        device_id: String,
    },
}

struct MailerInner {
    config: MailerConfig,
    client: Client,
    cooldowns: Mutex<HashMap<String, i64>>,
    async_semaphore: Arc<Semaphore>,
}

/// Asynchronous outbound security alert dispatcher for `kuropass-relay`.
#[derive(Clone)]
pub struct RelayMailer {
    inner: Option<Arc<MailerInner>>,
}

impl RelayMailer {
    /// Returns a no-op mailer when outbound notifications are not configured.
    pub fn disabled() -> Self {
        Self { inner: None }
    }

    /// Initializes the mailer from environment variables, falling back cleanly to disabled.
    pub fn from_env() -> Self {
        match resolve_config_from_env(|name| std::env::var(name).ok()) {
            Some(cfg) => Self::new(cfg),
            None => Self::disabled(),
        }
    }

    /// Builds an enabled mailer from explicit configuration.
    pub fn new(config: MailerConfig) -> Self {
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(4))
            .timeout(Duration::from_secs(8))
            .user_agent(concat!("kuropass-relay/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("reqwest client");
        Self {
            inner: Some(Arc::new(MailerInner {
                config,
                client,
                cooldowns: Mutex::new(HashMap::new()),
                async_semaphore: Arc::new(Semaphore::new(MAX_ASYNC_MAIL_IN_FLIGHT)),
            })),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.is_some()
    }

    /// Returns a safe, secret-free summary of the active mail configuration for startup logs.
    pub fn status_summary(&self) -> String {
        let Some(inner) = self.inner.as_ref() else {
            return "disabled".to_string();
        };
        let provider = match inner.config.provider {
            MailProvider::Cloudflare => "cloudflare",
            MailProvider::Resend => "resend",
        };
        let from = sanitize_header_value(&inner.config.from);
        match inner
            .config
            .alert_to_override
            .as_deref()
            .map(sanitize_header_value)
            .filter(|s| !s.is_empty())
        {
            Some(ov) => format!("enabled (provider={provider}, from={from}, alert_to_override={ov})"),
            None => format!("enabled (provider={provider}, from={from})"),
        }
    }

    /// Dispatches a non-blocking alert on the active Tokio runtime; never delays sync callers.
    pub fn notify_async(&self, event: SecurityMailEvent) {
        let Some(inner) = self.inner.clone() else {
            return;
        };
        if let Some((key, window_sec)) = rate_limit_rule(&event, inner.config.cooldown_sec) {
            if !claim_cooldown(&inner.cooldowns, &key, window_sec) {
                return;
            }
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let Ok(permit) = inner.async_semaphore.clone().try_acquire_owned() else {
            eprintln!("[kuropass-relay][mail] dropped async alert: concurrency limit reached");
            return;
        };
        handle.spawn(async move {
            let _permit = permit;
            if let Err(err) = dispatch(&inner, event).await {
                eprintln!("[kuropass-relay][mail] alert failed: {err}");
            }
        });
    }

    /// Sends one security alert immediately and awaits provider acknowledgment.
    pub async fn send_now(&self, event: SecurityMailEvent) -> Result<String, String> {
        let Some(inner) = self.inner.as_ref() else {
            return Err("email notifications are not configured".into());
        };
        dispatch(inner, event).await
    }
}

fn resolve_config_from_env<F>(get_env: F) -> Option<MailerConfig>
where
    F: Fn(&str) -> Option<String>,
{
    let get_trimmed = |name: &str| -> Option<String> {
        get_env(name)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    let provider_raw = get_trimmed("KUROPASS_MAIL_PROVIDER").unwrap_or_default();
    let provider_lc = provider_raw.to_ascii_lowercase();
    if matches!(provider_lc.as_str(), "disabled" | "none" | "off") {
        return None;
    }

    let provider = match provider_lc.as_str() {
        "resend" => MailProvider::Resend,
        "cloudflare" => MailProvider::Cloudflare,
        "" => {
            let mail_tok = get_trimmed("KUROPASS_MAIL_API_TOKEN");
            if mail_tok.as_deref().is_some_and(|t| t.starts_with("re_")) {
                MailProvider::Resend
            } else if get_trimmed("RESEND_API_KEY").is_some()
                && get_trimmed("CLOUDFLARE_API_TOKEN").is_none()
                && get_trimmed("KUROPASS_MAIL_ACCOUNT_ID").is_none()
                && get_trimmed("CLOUDFLARE_ACCOUNT_ID").is_none()
            {
                MailProvider::Resend
            } else {
                MailProvider::Cloudflare
            }
        }
        _ => {
            eprintln!(
                "[kuropass-relay][mail] disabled: unsupported KUROPASS_MAIL_PROVIDER={provider_raw:?} (expected 'cloudflare', 'resend', or 'disabled')"
            );
            return None;
        }
    };

    let api_token = match provider {
        MailProvider::Resend => {
            get_trimmed("KUROPASS_MAIL_API_TOKEN").or_else(|| get_trimmed("RESEND_API_KEY"))
        }
        MailProvider::Cloudflare => {
            get_trimmed("KUROPASS_MAIL_API_TOKEN").or_else(|| get_trimmed("CLOUDFLARE_API_TOKEN"))
        }
    }?;

    let account_id =
        get_trimmed("KUROPASS_MAIL_ACCOUNT_ID").or_else(|| get_trimmed("CLOUDFLARE_ACCOUNT_ID"));
    let endpoint_override = get_trimmed("KUROPASS_MAIL_ENDPOINT");

    if provider == MailProvider::Cloudflare && account_id.is_none() && endpoint_override.is_none() {
        eprintln!(
            "[kuropass-relay][mail] disabled: KUROPASS_MAIL_ACCOUNT_ID missing for cloudflare provider"
        );
        return None;
    }

    let from = get_trimmed("KUROPASS_MAIL_FROM")
        .or_else(|| get_trimmed("KUROPASS_ALERT_FROM"))
        .map(|s| sanitize_header_value(&s))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "KuroPass <noreply@kuropass.com>".to_string());

    let reply_to = get_trimmed("KUROPASS_MAIL_REPLY_TO")
        .map(|s| sanitize_header_value(&s))
        .filter(|s| !s.is_empty());

    let alert_to_override = get_trimmed("KUROPASS_MAIL_ALERT_TO")
        .map(|s| sanitize_header_value(&s))
        .filter(|s| !s.is_empty());

    let cooldown_sec = get_trimmed("KUROPASS_MAIL_COOLDOWN_SEC")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(300)
        .max(0);

    Some(MailerConfig {
        provider,
        api_token,
        account_id,
        from,
        reply_to,
        alert_to_override,
        endpoint_override,
        cooldown_sec,
    })
}

async fn dispatch(inner: &MailerInner, event: SecurityMailEvent) -> Result<String, String> {
    let rendered = render_event(&inner.config, event);
    let to = sanitize_header_value(&rendered.to);
    if to.is_empty() {
        return Err("recipient address is empty".into());
    }
    let from = sanitize_header_value(&inner.config.from);
    if from.is_empty() {
        return Err("sender address is empty".into());
    }
    let subject = sanitize_header_value(&rendered.subject);
    let reply_to = inner
        .config
        .reply_to
        .as_deref()
        .map(sanitize_header_value)
        .filter(|s| !s.is_empty());

    let url = resolve_endpoint(&inner.config)?;
    let mut payload = match inner.config.provider {
        MailProvider::Cloudflare => json!({
            "to": to,
            "from": from,
            "subject": subject,
            "text": rendered.text,
            "html": rendered.html,
        }),
        MailProvider::Resend => json!({
            "from": from,
            "to": [to],
            "subject": subject,
            "text": rendered.text,
            "html": rendered.html,
        }),
    };
    if let (Some(rt), Some(obj)) = (reply_to, payload.as_object_mut()) {
        obj.insert("reply_to".to_string(), json!(rt));
    }

    let idempotency_key = uuid::Uuid::new_v4().to_string();
    for attempt in 0..2u8 {
        let mut req = inner
            .client
            .post(&url)
            .bearer_auth(&inner.config.api_token)
            .json(&payload);
        if inner.config.provider == MailProvider::Resend {
            req = req.header("Idempotency-Key", &idempotency_key);
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                if attempt == 0 {
                    tokio::time::sleep(Duration::from_millis(350)).await;
                    continue;
                }
                return Err(format!("mail transport error: {e}"));
            }
        };

        let status = resp.status();
        if !status.is_success() {
            let snippet = resp
                .text()
                .await
                .unwrap_or_default()
                .chars()
                .take(240)
                .collect::<String>();
            if attempt == 0 && (status.as_u16() == 429 || status.is_server_error()) {
                tokio::time::sleep(Duration::from_millis(350)).await;
                continue;
            }
            return Err(format!("provider returned HTTP {status}: {snippet}"));
        }

        let resp_text = resp.text().await.unwrap_or_default();
        validate_provider_response(inner.config.provider, &resp_text)?;
        return Ok(to);
    }

    Err("mail dispatch failed".into())
}

fn validate_provider_response(provider: MailProvider, resp_text: &str) -> Result<(), String> {
    let trimmed = resp_text.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Ok(());
    };
    match provider {
        MailProvider::Cloudflare => {
            if val.get("success").and_then(|b| b.as_bool()) == Some(false) {
                let err_detail = val
                    .get("errors")
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "unknown error".into());
                let snippet: String = err_detail.chars().take(240).collect();
                return Err(format!(
                    "cloudflare mail API returned success=false: {snippet}"
                ));
            }
            if let Some(res) = val.get("result") {
                let delivered = res
                    .get("delivered")
                    .and_then(|v| v.as_array())
                    .map_or(0, |a| a.len());
                let queued = res
                    .get("queued")
                    .and_then(|v| v.as_array())
                    .map_or(0, |a| a.len());
                let bounces = res
                    .get("permanent_bounces")
                    .and_then(|v| v.as_array())
                    .map_or(0, |a| a.len());
                let suppressed = res
                    .get("suppressed_recipients")
                    .and_then(|v| v.as_array())
                    .map_or(0, |a| a.len());
                if (bounces > 0 || suppressed > 0) && delivered == 0 && queued == 0 {
                    return Err(
                        "cloudflare provider rejected recipient (bounced or suppressed)".into(),
                    );
                }
            }
        }
        MailProvider::Resend => {
            if let Some(code) = val.get("statusCode").and_then(|c| c.as_u64()) {
                if code >= 400 {
                    let msg = val
                        .get("message")
                        .and_then(|m| m.as_str())
                        .unwrap_or("unknown error");
                    let snippet: String = msg.chars().take(240).collect();
                    return Err(format!("resend API returned statusCode {code}: {snippet}"));
                }
            }
            if let Some(err) = val.get("error").filter(|e| !e.is_null()) {
                let snippet: String = err.to_string().chars().take(240).collect();
                return Err(format!("resend API returned error: {snippet}"));
            }
        }
    }
    Ok(())
}

fn resolve_endpoint(cfg: &MailerConfig) -> Result<String, String> {
    if let Some(ref custom) = cfg.endpoint_override {
        return Ok(custom.clone());
    }
    match cfg.provider {
        MailProvider::Cloudflare => {
            let acct = cfg
                .account_id
                .as_deref()
                .ok_or_else(|| "missing Cloudflare account_id".to_string())?;
            Ok(format!(
                "https://api.cloudflare.com/client/v4/accounts/{acct}/email/sending/send"
            ))
        }
        MailProvider::Resend => Ok("https://api.resend.com/emails".to_string()),
    }
}

struct RenderedEmail {
    to: String,
    subject: String,
    text: String,
    html: String,
}

#[derive(Clone, Copy)]
enum MailTone {
    Brand,
    Success,
    Warning,
    Danger,
}

struct TonePalette {
    accent: &'static str,
    badge_bg: &'static str,
    badge_ink: &'static str,
    badge_class: &'static str,
    otp_bg: &'static str,
    otp_border: &'static str,
    otp_ink: &'static str,
    otp_class: &'static str,
    note_bg: &'static str,
    note_border: &'static str,
    note_ink: &'static str,
    note_class: &'static str,
}

impl MailTone {
    fn palette(self) -> TonePalette {
        match self {
            MailTone::Brand => TonePalette {
                accent: "#111214",
                badge_bg: "#EDF7F5",
                badge_ink: "#0F766E",
                badge_class: "kp-badge-brand",
                otp_bg: "#F7F6F2",
                otp_border: "#BCE3DC",
                otp_ink: "#111214",
                otp_class: "kp-otp-brand",
                note_bg: "#F8F7F4",
                note_border: "#E6E4DD",
                note_ink: "#4B4D54",
                note_class: "kp-note-neutral",
            },
            MailTone::Success => TonePalette {
                accent: "#157347",
                badge_bg: "#ECF7F0",
                badge_ink: "#157347",
                badge_class: "kp-badge-success",
                otp_bg: "#F7F6F2",
                otp_border: "#BCE3DC",
                otp_ink: "#111214",
                otp_class: "kp-otp-brand",
                note_bg: "#F8F7F4",
                note_border: "#E6E4DD",
                note_ink: "#4B4D54",
                note_class: "kp-note-neutral",
            },
            MailTone::Warning => TonePalette {
                accent: "#A15C07",
                badge_bg: "#FDF6E9",
                badge_ink: "#A15C07",
                badge_class: "kp-badge-warn",
                otp_bg: "#F7F6F2",
                otp_border: "#BCE3DC",
                otp_ink: "#111214",
                otp_class: "kp-otp-brand",
                note_bg: "#FDF6E9",
                note_border: "#F3D9A4",
                note_ink: "#A15C07",
                note_class: "kp-note-warn",
            },
            MailTone::Danger => TonePalette {
                accent: "#B42318",
                badge_bg: "#FEF2F2",
                badge_ink: "#B42318",
                badge_class: "kp-badge-danger",
                otp_bg: "#FEF2F2",
                otp_border: "#FECACA",
                otp_ink: "#B42318",
                otp_class: "kp-otp-danger",
                note_bg: "#FEF2F2",
                note_border: "#FECACA",
                note_ink: "#B42318",
                note_class: "kp-note-danger",
            },
        }
    }
}

struct MetaRow {
    label: &'static str,
    value: String,
    mono: bool,
}

struct OtpHighlight {
    code: String,
    html_label: &'static str,
    text_key: &'static str,
    expires_minutes: u32,
}

struct EmailSpec {
    account_email: String,
    tone: MailTone,
    badge: &'static str,
    subject: &'static str,
    preheader: String,
    title: &'static str,
    lead: &'static str,
    otp: Option<OtpHighlight>,
    rows: Vec<MetaRow>,
    security_note: &'static str,
}

fn render_event(cfg: &MailerConfig, event: SecurityMailEvent) -> RenderedEmail {
    let ts_str = format_utc_timestamp(now_unix_utc());
    let spec = build_event_spec(event, &ts_str);

    let recipient = cfg
        .alert_to_override
        .as_deref()
        .map(sanitize_header_value)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| sanitize_header_value(&sanitize_meta(&spec.account_email, 120)));

    RenderedEmail {
        to: recipient,
        subject: sanitize_header_value(spec.subject),
        text: render_plain_text(&spec),
        html: render_html(&spec),
    }
}

fn build_event_spec(event: SecurityMailEvent, ts_str: &str) -> EmailSpec {
    match event {
        SecurityMailEvent::RegistrationCode {
            account_email,
            code,
            expires_minutes,
        } => {
            let safe_email = sanitize_meta(&account_email, 120);
            let safe_code = sanitize_meta(&code, 12);
            EmailSpec {
                account_email: safe_email.clone(),
                tone: MailTone::Brand,
                badge: "邮箱验证",
                subject: "[KuroPass] 注册邮箱验证码",
                preheader: format!(
                    "您的 KuroPass 注册验证码为 {safe_code}，{expires_minutes} 分钟内有效。"
                ),
                title: "验证你的邮箱地址",
                lead: "请使用下方 6 位一次性安全验证码完成 KuroPass 云端零知识账号注册。",
                otp: Some(OtpHighlight {
                    code: safe_code,
                    html_label: "一次性 6 位注册验证码",
                    text_key: "验证码",
                    expires_minutes,
                }),
                rows: vec![
                    MetaRow {
                        label: "账号邮箱",
                        value: safe_email,
                        mono: true,
                    },
                    MetaRow {
                        label: "操作类型",
                        value: "云端账号注册验证".to_string(),
                        mono: false,
                    },
                    MetaRow {
                        label: "有效期限",
                        value: format!("{expires_minutes} 分钟"),
                        mono: false,
                    },
                    MetaRow {
                        label: "发送时间",
                        value: ts_str.to_string(),
                        mono: true,
                    },
                ],
                security_note: "如非本人发起注册，请直接忽略此邮件，切勿向任何人透露验证码。",
            }
        }
        SecurityMailEvent::ResetAccountCode {
            account_email,
            code,
            expires_minutes,
        } => {
            let safe_email = sanitize_meta(&account_email, 120);
            let safe_code = sanitize_meta(&code, 12);
            EmailSpec {
                account_email: safe_email.clone(),
                tone: MailTone::Danger,
                badge: "高危操作确认",
                subject: "[KuroPass 安全警告] 账号重置与清空验证码",
                preheader: format!(
                    "高危操作：KuroPass 账号重置验证码 {safe_code}，提交后将永久清空云端密文库。"
                ),
                title: "确认清空并重置云端账号",
                lead: "我们收到了清空并重置该 KuroPass 云端加密库的请求。请仅在确认放弃原有云端密文数据后输入下方验证码。",
                otp: Some(OtpHighlight {
                    code: safe_code,
                    html_label: "账号清空重置验证码",
                    text_key: "重置验证码",
                    expires_minutes,
                }),
                rows: vec![
                    MetaRow {
                        label: "目标账号",
                        value: safe_email,
                        mono: true,
                    },
                    MetaRow {
                        label: "操作类型",
                        value: "永久清空云端密文并重置账号".to_string(),
                        mono: false,
                    },
                    MetaRow {
                        label: "有效期限",
                        value: format!("{expires_minutes} 分钟"),
                        mono: false,
                    },
                    MetaRow {
                        label: "发送时间",
                        value: ts_str.to_string(),
                        mono: true,
                    },
                ],
                security_note: "高危提醒：提交此验证码后，云端全部加密条目将被永久清除且不可恢复。如非本人操作，请勿泄露验证码并立即检查邮箱安全。",
            }
        }
        SecurityMailEvent::SyncActivated {
            account_email,
            item_count,
        } => {
            let safe_email = sanitize_meta(&account_email, 120);
            EmailSpec {
                account_email: safe_email.clone(),
                tone: MailTone::Success,
                badge: "同步已启用",
                subject: "[KuroPass] 云端零知识同步已启用",
                preheader: "你的 KuroPass 账号已完成云端零知识同步初始化。".to_string(),
                title: "云端零知识同步已启用",
                lead: "你的账号已完成云端同步初始化，所有条目均在本地加密后以密文信封形式托管。",
                otp: None,
                rows: vec![
                    MetaRow {
                        label: "同步账号",
                        value: safe_email,
                        mono: true,
                    },
                    MetaRow {
                        label: "初始密文",
                        value: format!("{item_count} 条加密信封"),
                        mono: false,
                    },
                    MetaRow {
                        label: "启用时间",
                        value: ts_str.to_string(),
                        mono: true,
                    },
                ],
                security_note: "请妥善保存主密码与离线恢复码；KuroPass 服务端不存储明文密钥，无法代为找回。",
            }
        }
        SecurityMailEvent::NewDeviceLogin {
            account_email,
            user_agent,
            item_count,
        } => {
            let safe_email = sanitize_meta(&account_email, 120);
            EmailSpec {
                account_email: safe_email.clone(),
                tone: MailTone::Brand,
                badge: "新设备登录",
                subject: "[KuroPass] 新设备同步登录提醒",
                preheader: "检测到新设备已通过零知识凭据登录并拉取同步库。".to_string(),
                title: "检测到新设备同步登录",
                lead: "有一台设备已通过零知识凭据登录你的 KuroPass 云端账号并同步加密库。",
                otp: None,
                rows: vec![
                    MetaRow {
                        label: "同步账号",
                        value: safe_email,
                        mono: true,
                    },
                    MetaRow {
                        label: "客户端标识",
                        value: format_user_agent(&user_agent),
                        mono: true,
                    },
                    MetaRow {
                        label: "已同步密文",
                        value: format!("{item_count} 条加密信封"),
                        mono: false,
                    },
                    MetaRow {
                        label: "登录时间",
                        value: ts_str.to_string(),
                        mono: true,
                    },
                ],
                security_note: "如非本人授权的新设备，请立即修改主密码以轮换云端密钥集与同步凭据。",
            }
        }
        SecurityMailEvent::AuthFailed {
            account_email,
            reason,
        } => {
            let safe_email = sanitize_meta(&account_email, 120);
            EmailSpec {
                account_email: safe_email.clone(),
                tone: MailTone::Danger,
                badge: "安全告警",
                subject: "[KuroPass 安全告警] 检测到同步鉴权失败",
                preheader: "有设备尝试使用错误凭据访问你的 KuroPass 云端同步账号。".to_string(),
                title: "检测到同步鉴权失败",
                lead: "有设备尝试访问你的 KuroPass 云端同步账号，但提供的零知识凭据未通过校验，请求已被拦截。",
                otp: None,
                rows: vec![
                    MetaRow {
                        label: "目标账号",
                        value: safe_email,
                        mono: true,
                    },
                    MetaRow {
                        label: "拦截原因",
                        value: format_auth_failed_reason(&reason),
                        mono: false,
                    },
                    MetaRow {
                        label: "发生时间",
                        value: ts_str.to_string(),
                        mono: true,
                    },
                ],
                security_note: "如非本人输错密码，说明可能有他人尝试访问你的同步账号。由于零知识架构，对方无法解密密文，但仍建议留意账号安全。",
            }
        }
        SecurityMailEvent::PasswordChanged {
            account_email,
            keyset_version,
        } => {
            let safe_email = sanitize_meta(&account_email, 120);
            EmailSpec {
                account_email: safe_email.clone(),
                tone: MailTone::Brand,
                badge: "密码已更新",
                subject: "[KuroPass] 主密码已更新提醒",
                preheader: "你的 KuroPass 云端账号主密码及密钥集已完成零知识轮换。".to_string(),
                title: "主密码与密钥集已完成轮换",
                lead: "你的 KuroPass 云端账号主密码已完成更新，旧同步凭据已自动失效。",
                otp: None,
                rows: vec![
                    MetaRow {
                        label: "同步账号",
                        value: safe_email,
                        mono: true,
                    },
                    MetaRow {
                        label: "密钥集版本",
                        value: format!("v{keyset_version}"),
                        mono: true,
                    },
                    MetaRow {
                        label: "更新时间",
                        value: ts_str.to_string(),
                        mono: true,
                    },
                ],
                security_note: "其他已登录设备需使用新主密码重新验证同步。如非本人操作，请立即检查已授权设备与邮箱安全。",
            }
        }
        SecurityMailEvent::AccountResetCompleted { account_email } => {
            let safe_email = sanitize_meta(&account_email, 120);
            EmailSpec {
                account_email: safe_email.clone(),
                tone: MailTone::Warning,
                badge: "账号已重置",
                subject: "[KuroPass] 云端加密库已重置清空",
                preheader: "你的 KuroPass 云端同步加密库已按验证请求全部清除。".to_string(),
                title: "云端加密库已永久清空",
                lead: "该邮箱对应的云端密文库、设备密钥与分享记录已按重置验证请求全部清除，现可重新注册。",
                otp: None,
                rows: vec![
                    MetaRow {
                        label: "账号邮箱",
                        value: safe_email,
                        mono: true,
                    },
                    MetaRow {
                        label: "处理状态",
                        value: "云端密文已永久清除".to_string(),
                        mono: false,
                    },
                    MetaRow {
                        label: "完成时间",
                        value: ts_str.to_string(),
                        mono: true,
                    },
                ],
                security_note: "如非本人操作，请立即核查你的邮箱账号安全并启用邮箱二次验证。",
            }
        }
        SecurityMailEvent::DeviceRevokeCode {
            account_email,
            code,
            expires_minutes,
        } => {
            let safe_email = sanitize_meta(&account_email, 120);
            let safe_code = sanitize_meta(&code, 12);
            EmailSpec {
                account_email: safe_email.clone(),
                tone: MailTone::Warning,
                badge: "设备解绑验证",
                subject: "[KuroPass] 解绑或更换同步设备验证码",
                preheader: format!(
                    "您的 KuroPass 设备解绑验证码为 {safe_code}，{expires_minutes} 分钟内有效。"
                ),
                title: "验证解绑同步设备操作",
                lead: "我们收到了解绑或更换同步设备的请求。请输入下方 6 位一次性验证码确认本次操作。",
                otp: Some(OtpHighlight {
                    code: safe_code,
                    html_label: "设备解绑 6 位安全验证码",
                    text_key: "解绑验证码",
                    expires_minutes,
                }),
                rows: vec![
                    MetaRow {
                        label: "账号邮箱",
                        value: safe_email,
                        mono: true,
                    },
                    MetaRow {
                        label: "操作类型",
                        value: "解绑 / 更换已授权同步设备".to_string(),
                        mono: false,
                    },
                    MetaRow {
                        label: "有效期限",
                        value: format!("{expires_minutes} 分钟"),
                        mono: false,
                    },
                    MetaRow {
                        label: "发送时间",
                        value: ts_str.to_string(),
                        mono: true,
                    },
                ],
                security_note: "如非本人发起设备解绑，请勿泄露此验证码，并建议立即修改主密码以保障同步安全。",
            }
        }
        SecurityMailEvent::DeviceRevokedAlert {
            account_email,
            device_name,
            platform,
            device_id,
        } => {
            let safe_email = sanitize_meta(&account_email, 120);
            let safe_dev = sanitize_meta(&device_name, 80);
            let safe_plat = sanitize_meta(&platform, 40);
            let safe_id = sanitize_meta(&device_id, 64);
            EmailSpec {
                account_email: safe_email.clone(),
                tone: MailTone::Warning,
                badge: "设备已解绑",
                subject: "[KuroPass 安全提醒] 已解绑一台同步设备",
                preheader: format!("设备 {safe_dev} ({safe_plat}) 已从你的 KuroPass 云端账号解绑。"),
                title: "已解绑一台云端同步设备",
                lead: "一台已授权的同步设备刚刚被移出你的 KuroPass 云端设备列表；该设备本地已缓存密文不会丢失（Fail-Open），但需重新验证方可再次同步。",
                otp: None,
                rows: vec![
                    MetaRow {
                        label: "同步账号",
                        value: safe_email,
                        mono: true,
                    },
                    MetaRow {
                        label: "被解绑设备",
                        value: format!("{safe_dev} ({safe_plat})"),
                        mono: false,
                    },
                    MetaRow {
                        label: "设备标识",
                        value: safe_id,
                        mono: true,
                    },
                    MetaRow {
                        label: "操作时间",
                        value: ts_str.to_string(),
                        mono: true,
                    },
                ],
                security_note: "如非本人解绑该设备，请立即修改主密码并检查邮箱账号安全。",
            }
        }
        SecurityMailEvent::TestAlert { account_email } => {
            let safe_email = sanitize_meta(&account_email, 120);
            EmailSpec {
                account_email: safe_email.clone(),
                tone: MailTone::Success,
                badge: "通道测试",
                subject: "[KuroPass] 中继安全邮件通道验证成功",
                preheader: "KuroPass 零知识同步中继安全通知通道工作正常。".to_string(),
                title: "安全邮件通道验证成功",
                lead: "当你收到这封邮件时，说明 KuroPass 零知识同步中继的出站邮件通知通道已正确配置并正常工作。",
                otp: None,
                rows: vec![
                    MetaRow {
                        label: "触发账号",
                        value: safe_email,
                        mono: true,
                    },
                    MetaRow {
                        label: "通道状态",
                        value: "正常（仅传输安全元信息）".to_string(),
                        mono: false,
                    },
                    MetaRow {
                        label: "测试时间",
                        value: ts_str.to_string(),
                        mono: true,
                    },
                ],
                security_note: "此邮件为手动触发的连通性测试，无需任何额外操作。",
            }
        }
    }
}

fn render_plain_text(spec: &EmailSpec) -> String {
    let mut sections = vec![format!("{}\n\n{}", spec.title, spec.lead)];

    if let Some(ref otp) = spec.otp {
        sections.push(format!(
            "{}: {}\n有效期: {} 分钟（单次有效，请勿泄露）",
            otp.text_key, otp.code, otp.expires_minutes
        ));
    }

    let meta_block = spec
        .rows
        .iter()
        .map(|row| format!("{}: {}", row.label, row.value))
        .collect::<Vec<_>>()
        .join("\n");
    sections.push(meta_block);

    sections.push(format!("提示：{}", spec.security_note));
    sections.push(
        "--\nKuroPass 零知识同步中继 (sync.kuropass.com)\n服务端仅存密文，此邮件不含任何主密码或明文凭据。"
            .to_string(),
    );

    sections.join("\n\n")
}

fn render_html(spec: &EmailSpec) -> String {
    let palette = spec.tone.palette();

    let otp_html = spec
        .otp
        .as_ref()
        .map(|otp| {
            format!(
                r#"<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 22px;">
  <tr>
    <td class="kp-otp {otp_class}" style="background-color:{otp_bg};border:1px solid {otp_border};border-radius:12px;padding:20px 16px;text-align:center;">
      <div class="kp-otp-sub" style="font-size:12px;font-weight:600;color:#63646B;margin:0 0 10px;">{label}</div>
      <div class="kp-otp-code" style="font-size:34px;line-height:1.2;font-weight:700;letter-spacing:8px;padding-left:8px;font-family:'SF Mono','JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:{otp_ink};">{code}</div>
      <div class="kp-otp-sub" style="font-size:12px;color:#63646B;margin:10px 0 0;">有效期 {minutes} 分钟 · 单次有效 · 请勿转发给任何人</div>
    </td>
  </tr>
</table>"#,
                otp_class = palette.otp_class,
                otp_bg = palette.otp_bg,
                otp_border = palette.otp_border,
                otp_ink = palette.otp_ink,
                label = escape_html(otp.html_label),
                code = escape_html(&otp.code),
                minutes = otp.expires_minutes,
            )
        })
        .unwrap_or_default();

    let row_count = spec.rows.len();
    let rows_html: String = spec
        .rows
        .iter()
        .enumerate()
        .map(|(idx, row)| {
            let border_style = if idx + 1 < row_count {
                "border-bottom:1px solid #ECEAE3;"
            } else {
                ""
            };
            let row_class = if idx + 1 < row_count {
                " class=\"kp-meta-row\""
            } else {
                ""
            };
            let mono_font = if row.mono {
                "font-family:'SF Mono','JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;"
            } else {
                ""
            };
            format!(
                "<tr>\
                 <td{row_class} style=\"padding:10px 12px 10px 0;font-size:13px;line-height:1.5;color:#63646B;white-space:nowrap;vertical-align:top;{border_style}\"><span class=\"kp-meta-k\">{label}</span></td>\
                 <td{row_class} style=\"padding:10px 0;font-size:13px;line-height:1.5;font-weight:500;color:#111214;text-align:right;word-break:break-word;vertical-align:top;{mono_font}{border_style}\"><span class=\"kp-meta-v\">{val}</span></td>\
                 </tr>",
                label = escape_html(row.label),
                val = escape_html(&row.value),
            )
        })
        .collect();

    format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="color-scheme" content="light dark" />
  <meta name="supported-color-schemes" content="light dark" />
  <title>{subject}</title>
  <style>
    :root {{ color-scheme: light dark; supported-color-schemes: light dark; }}
    @media only screen and (max-width: 600px) {{
      .kp-outer {{ padding: 20px 12px !important; }}
      .kp-head {{ padding: 16px 20px !important; }}
      .kp-body {{ padding: 22px 20px 20px !important; }}
      .kp-otp-code {{ font-size: 28px !important; letter-spacing: 6px !important; padding-left: 6px !important; }}
    }}
    @media (prefers-color-scheme: dark) {{
      .kp-bg {{ background-color: #09090B !important; }}
      .kp-card {{ background-color: #151619 !important; border-color: #26272C !important; }}
      .kp-head {{ border-bottom-color: #26272C !important; }}
      .kp-logo {{ background-color: #F4F2EC !important; color: #09090B !important; }}
      .kp-wordmark, .kp-title, .kp-meta-v {{ color: #F4F2EC !important; }}
      .kp-lead, .kp-meta-k, .kp-otp-sub, .kp-footer {{ color: #A1A1AA !important; }}
      .kp-meta {{ background-color: #101113 !important; border-color: #26272C !important; }}
      .kp-meta-row {{ border-bottom-color: #26272C !important; }}
      .kp-otp-brand {{ background-color: #101214 !important; border-color: #264640 !important; }}
      .kp-otp-brand .kp-otp-code {{ color: #F4F2EC !important; }}
      .kp-otp-danger {{ background-color: #2A1215 !important; border-color: #7F1D1D !important; }}
      .kp-otp-danger .kp-otp-code {{ color: #FCA5A5 !important; }}
      .kp-badge-brand {{ background-color: #132623 !important; color: #7CE0CA !important; }}
      .kp-badge-success {{ background-color: #0F261A !important; color: #6EE7B7 !important; }}
      .kp-badge-warn {{ background-color: #2B1F0B !important; color: #FCD34D !important; }}
      .kp-badge-danger {{ background-color: #2B1214 !important; color: #FCA5A5 !important; }}
      .kp-note-neutral {{ background-color: #101113 !important; border-color: #26272C !important; color: #A1A1AA !important; }}
      .kp-note-warn {{ background-color: #2B1F0B !important; border-color: #78350F !important; color: #FDE68A !important; }}
      .kp-note-danger {{ background-color: #2B1214 !important; border-color: #7F1D1D !important; color: #FECACA !important; }}
    }}
  </style>
</head>
<body class="kp-bg" style="margin:0;padding:0;background-color:#F5F4F0;font-family:-apple-system,BlinkMacSystemFont,'PingFang SC','Noto Sans SC','Segoe UI',Roboto,Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased;">
  <div style="display:none;max-height:0;overflow:hidden;opacity:0;mso-hide:all;">{preheader}&nbsp;&zwnj;&nbsp;&zwnj;&nbsp;&zwnj;&nbsp;&zwnj;&nbsp;&zwnj;&nbsp;&zwnj;&nbsp;&zwnj;&nbsp;&zwnj;</div>
  <table role="presentation" class="kp-bg" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#F5F4F0;">
    <tr>
      <td class="kp-outer" align="center" style="padding:36px 16px;">
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:520px;">
          <tr>
            <td class="kp-card" style="background-color:#FFFFFF;border:1px solid #E3E1DA;border-radius:14px;overflow:hidden;">
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
                <tr>
                  <td style="height:3px;line-height:3px;font-size:1px;background-color:{accent};">&nbsp;</td>
                </tr>
                <tr>
                  <td class="kp-head" style="padding:20px 28px;border-bottom:1px solid #ECEAE3;">
                    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
                      <tr>
                        <td align="left" style="vertical-align:middle;">
                          <table role="presentation" cellpadding="0" cellspacing="0" border="0">
                            <tr>
                              <td class="kp-logo" style="width:28px;height:28px;background-color:#111214;border-radius:7px;color:#F4F2EC;font-size:15px;font-weight:700;line-height:28px;text-align:center;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;">K</td>
                              <td style="width:10px;">&nbsp;</td>
                              <td class="kp-wordmark" style="font-size:16px;font-weight:700;color:#111214;letter-spacing:-0.02em;line-height:1;">KuroPass</td>
                            </tr>
                          </table>
                        </td>
                        <td align="right" style="vertical-align:middle;">
                          <span class="{badge_class}" style="display:inline-block;padding:4px 10px;border-radius:999px;background-color:{badge_bg};color:{badge_ink};font-size:12px;font-weight:600;line-height:1.4;white-space:nowrap;">{badge}</span>
                        </td>
                      </tr>
                    </table>
                  </td>
                </tr>
                <tr>
                  <td class="kp-body" style="padding:28px 28px 26px;">
                    <h1 class="kp-title" style="margin:0 0 8px;font-size:20px;line-height:1.35;font-weight:700;color:#111214;letter-spacing:-0.015em;">{title}</h1>
                    <p class="kp-lead" style="margin:0 0 22px;font-size:14px;line-height:1.65;color:#4B4D54;">{lead}</p>
                    {otp_html}
                    <table role="presentation" class="kp-meta" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#F8F7F4;border:1px solid #E6E4DD;border-radius:10px;margin:0 0 20px;">
                      <tr>
                        <td style="padding:4px 18px;">
                          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
                            {rows_html}
                          </table>
                        </td>
                      </tr>
                    </table>
                    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
                      <tr>
                        <td class="{note_class}" style="background-color:{note_bg};border:1px solid {note_border};border-radius:10px;padding:12px 14px;font-size:12.5px;line-height:1.6;color:{note_ink};">{security_note}</td>
                      </tr>
                    </table>
                  </td>
                </tr>
              </table>
            </td>
          </tr>
          <tr>
            <td class="kp-footer" style="padding:18px 12px 0;text-align:center;font-size:12px;line-height:1.6;color:#8A8A8E;">
              <div>KuroPass · 零知识同步中继 (sync.kuropass.com)</div>
              <div>服务端仅存储端到端密文，所有系统邮件均不包含主密码或明文条目。</div>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"#,
        subject = escape_html(spec.subject),
        preheader = escape_html(&spec.preheader),
        accent = palette.accent,
        badge_class = palette.badge_class,
        badge_bg = palette.badge_bg,
        badge_ink = palette.badge_ink,
        badge = escape_html(spec.badge),
        title = escape_html(spec.title),
        lead = escape_html(spec.lead),
        otp_html = otp_html,
        rows_html = rows_html,
        note_class = palette.note_class,
        note_bg = palette.note_bg,
        note_border = palette.note_border,
        note_ink = palette.note_ink,
        security_note = escape_html(spec.security_note),
    )
}

fn format_utc_timestamp(ts: i64) -> String {
    match OffsetDateTime::from_unix_timestamp(ts) {
        Ok(dt) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
            dt.year(),
            dt.month() as u8,
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        ),
        Err(_) => ts.to_string(),
    }
}

fn format_auth_failed_reason(reason: &str) -> String {
    let clean = sanitize_meta(reason, 80);
    match clean.as_str() {
        "invalid sync auth token" => "同步凭据校验失败（主密码不匹配）".to_string(),
        "bootstrap credential mismatch" => "初始化凭据与云端已有账号不匹配".to_string(),
        _ => clean,
    }
}

fn format_user_agent(user_agent: &str) -> String {
    let clean = sanitize_meta(user_agent, 120);
    if clean.is_empty() || clean.eq_ignore_ascii_case("unknown") {
        "未上报客户端标识".to_string()
    } else {
        clean
    }
}

fn rate_limit_rule(event: &SecurityMailEvent, cooldown_sec: i64) -> Option<(String, i64)> {
    match event {
        SecurityMailEvent::AuthFailed { account_email, .. } => Some((
            format!("auth_failed:{}", account_email.trim().to_ascii_lowercase()),
            cooldown_sec,
        )),
        SecurityMailEvent::NewDeviceLogin {
            account_email,
            user_agent,
            ..
        } => Some((
            format!(
                "new_device_login:{}:{}",
                account_email.trim().to_ascii_lowercase(),
                sanitize_meta(user_agent, 80).to_ascii_lowercase()
            ),
            cooldown_sec.min(60),
        )),
        _ => None,
    }
}

fn claim_cooldown(map: &Mutex<HashMap<String, i64>>, key: &str, cooldown_sec: i64) -> bool {
    if cooldown_sec <= 0 {
        return true;
    }
    let now = now_unix_utc();
    let Ok(mut guard) = map.lock() else {
        return true;
    };
    if let Some(&last) = guard.get(key) {
        if now - last < cooldown_sec {
            return false;
        }
    }
    if guard.len() > 2048 {
        guard.retain(|_, ts| now - *ts < cooldown_sec);
    }
    guard.insert(key.to_string(), now);
    true
}

fn sanitize_meta(input: &str, max_len: usize) -> String {
    input
        .chars()
        .filter(|c| !c.is_control())
        .take(max_len)
        .collect::<String>()
        .trim()
        .to_string()
}

fn sanitize_header_value(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn now_unix_utc() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::{Json, Router};
    use tokio::net::TcpListener;

    fn test_cfg() -> MailerConfig {
        MailerConfig {
            provider: MailProvider::Resend,
            api_token: "re_test_token".into(),
            account_id: None,
            from: "KuroPass <noreply@kuropass.com>".into(),
            reply_to: None,
            alert_to_override: None,
            endpoint_override: None,
            cooldown_sec: 300,
        }
    }

    #[test]
    fn rendered_emails_omit_ip_and_use_brand_html() {
        let cfg = test_cfg();
        let events = vec![
            SecurityMailEvent::RegistrationCode {
                account_email: "alice@kuropass.com".into(),
                code: "654321".into(),
                expires_minutes: 10,
            },
            SecurityMailEvent::ResetAccountCode {
                account_email: "alice@kuropass.com".into(),
                code: "654321".into(),
                expires_minutes: 10,
            },
            SecurityMailEvent::SyncActivated {
                account_email: "alice@kuropass.com".into(),
                item_count: 12,
            },
            SecurityMailEvent::NewDeviceLogin {
                account_email: "alice@kuropass.com".into(),
                user_agent: "KuroPass-iOS/1.0".into(),
                item_count: 12,
            },
            SecurityMailEvent::AuthFailed {
                account_email: "alice@kuropass.com".into(),
                reason: "invalid sync auth token".into(),
            },
            SecurityMailEvent::PasswordChanged {
                account_email: "alice@kuropass.com".into(),
                keyset_version: 2,
            },
            SecurityMailEvent::AccountResetCompleted {
                account_email: "alice@kuropass.com".into(),
            },
            SecurityMailEvent::TestAlert {
                account_email: "alice@kuropass.com".into(),
            },
        ];

        for (idx, ev) in events.into_iter().enumerate() {
            let mail = render_event(&cfg, ev);
            for forbidden in ["来源 IP", "请求 IP", "IP:", "IP "] {
                assert!(!mail.subject.contains(forbidden), "subject[{idx}] leaked {forbidden}");
                assert!(!mail.text.contains(forbidden), "text[{idx}] leaked {forbidden}");
                assert!(!mail.html.contains(forbidden), "html[{idx}] leaked {forbidden}");
            }
            assert!(mail.html.starts_with("<!DOCTYPE html>"), "html[{idx}] missing doctype");
            assert!(mail.html.contains("role=\"presentation\""), "html[{idx}] missing email tables");
            assert!(mail.html.contains("KuroPass"), "html[{idx}] missing brand");
            assert!(mail.html.contains(" UTC"), "html[{idx}] missing readable UTC time");
            assert!(mail.text.contains(" UTC"), "text[{idx}] missing readable UTC time");
            assert!(!mail.html.contains("UTC 时间戳"), "html[{idx}] had old raw timestamp label");
        }

        let reg = render_event(
            &cfg,
            SecurityMailEvent::RegistrationCode {
                account_email: "alice@kuropass.com".into(),
                code: "654321".into(),
                expires_minutes: 10,
            },
        );
        assert!(reg.text.contains("验证码: 654321"));
        assert!(reg.html.contains("#0F766E"));
        assert!(!reg.html.contains("#1D4ED8"));
        assert!(!reg.html.contains("#3B82F6"));

        let reset = render_event(
            &cfg,
            SecurityMailEvent::ResetAccountCode {
                account_email: "alice@kuropass.com".into(),
                code: "654321".into(),
                expires_minutes: 10,
            },
        );
        assert!(reset.text.contains("重置验证码: 654321"));
        assert!(reset.html.contains("#B42318"));

        let failed = render_event(
            &cfg,
            SecurityMailEvent::AuthFailed {
                account_email: "alice@kuropass.com".into(),
                reason: "invalid sync auth token".into(),
            },
        );
        assert!(failed.text.contains("同步凭据校验失败（主密码不匹配）"));
        assert!(failed.html.contains("同步凭据校验失败（主密码不匹配）"));

        let xss = render_event(
            &cfg,
            SecurityMailEvent::NewDeviceLogin {
                account_email: "alice+<script>@kuropass.com".into(),
                user_agent: "<script>alert(1)</script>".into(),
                item_count: 1,
            },
        );
        assert!(!xss.html.contains("<script>"));
        assert!(xss.html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }

    #[test]
    fn env_config_resolution_and_validation() {
        let map_lookup = |pairs: &[(&str, &str)]| {
            let owned: HashMap<String, String> = pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            move |key: &str| owned.get(key).cloned()
        };

        // 1. RESEND_API_KEY + KUROPASS_ALERT_FROM documented on sync.html auto-detects Resend
        let cfg = resolve_config_from_env(map_lookup(&[
            ("RESEND_API_KEY", "re_live_abc"),
            ("KUROPASS_ALERT_FROM", "KuroPass <alerts@kuropass.com>"),
            ("KUROPASS_MAIL_REPLY_TO", "support@kuropass.com\r\nBcc: evil@example.com"),
        ]))
        .expect("resend auto-detect should succeed");
        assert_eq!(cfg.provider, MailProvider::Resend);
        assert_eq!(cfg.api_token, "re_live_abc");
        assert_eq!(cfg.from, "KuroPass <alerts@kuropass.com>");
        assert_eq!(
            cfg.reply_to.as_deref(),
            Some("support@kuropass.comBcc: evil@example.com")
        );

        // 2. KUROPASS_MAIL_API_TOKEN=re_* auto-detects Resend
        let cfg2 = resolve_config_from_env(map_lookup(&[("KUROPASS_MAIL_API_TOKEN", "re_test_123")]))
            .expect("re_ prefix should auto-detect Resend");
        assert_eq!(cfg2.provider, MailProvider::Resend);

        // 3. Explicit Cloudflare config
        let cfg3 = resolve_config_from_env(map_lookup(&[
            ("KUROPASS_MAIL_PROVIDER", "cloudflare"),
            ("CLOUDFLARE_API_TOKEN", "cf_tok"),
            ("CLOUDFLARE_ACCOUNT_ID", "acct_123"),
        ]))
        .expect("cloudflare config should succeed");
        assert_eq!(cfg3.provider, MailProvider::Cloudflare);
        assert_eq!(cfg3.account_id.as_deref(), Some("acct_123"));

        // 4. Unknown provider fails closed instead of falling back to Cloudflare
        assert!(resolve_config_from_env(map_lookup(&[
            ("KUROPASS_MAIL_PROVIDER", "bogus"),
            ("KUROPASS_MAIL_API_TOKEN", "tok"),
            ("KUROPASS_MAIL_ACCOUNT_ID", "acct"),
        ]))
        .is_none());

        // 5. Disabled provider stays disabled even when tokens are present
        assert!(resolve_config_from_env(map_lookup(&[
            ("KUROPASS_MAIL_PROVIDER", "disabled"),
            ("RESEND_API_KEY", "re_live_abc"),
        ]))
        .is_none());
    }

    #[tokio::test]
    async fn dispatch_resend_retries_503_with_same_idempotency_key_and_no_retry_400() {
        let hits = Arc::new(AtomicUsize::new(0));
        let seen_keys: Arc<tokio::sync::Mutex<Vec<String>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let seen_bodies: Arc<tokio::sync::Mutex<Vec<serde_json::Value>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));

        let hits_srv = hits.clone();
        let keys_srv = seen_keys.clone();
        let bodies_srv = seen_bodies.clone();
        let hits_400 = Arc::new(AtomicUsize::new(0));
        let hits_400_srv = hits_400.clone();
        let mock = Router::new()
            .route(
                "/retry-then-ok",
                post(move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                    let hits = hits_srv.clone();
                    let keys = keys_srv.clone();
                    let bodies = bodies_srv.clone();
                    async move {
                        let attempt = hits.fetch_add(1, Ordering::SeqCst);
                        if let Some(k) = headers.get("idempotency-key").and_then(|v| v.to_str().ok())
                        {
                            keys.lock().await.push(k.to_string());
                        }
                        bodies.lock().await.push(body);
                        if attempt == 0 {
                            (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "message": "busy" })))
                        } else {
                            (StatusCode::OK, Json(json!({ "id": "re_msg_1" })))
                        }
                    }
                }),
            )
            .route(
                "/perm-400",
                post(move |Json(_): Json<serde_json::Value>| {
                    let hits_400 = hits_400_srv.clone();
                    async move {
                        hits_400.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::BAD_REQUEST, Json(json!({ "message": "bad domain" })))
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, mock).await.unwrap();
        });

        let mailer = RelayMailer::new(MailerConfig {
            provider: MailProvider::Resend,
            api_token: "re_secret".into(),
            account_id: None,
            from: "KuroPass <noreply@kuropass.com>".into(),
            reply_to: Some("support@kuropass.com".into()),
            alert_to_override: None,
            endpoint_override: Some(format!("http://{addr}/retry-then-ok")),
            cooldown_sec: 0,
        });

        let sent_to = mailer
            .send_now(SecurityMailEvent::TestAlert {
                account_email: "alice@kuropass.com".into(),
            })
            .await
            .expect("transient 503 should succeed on retry");
        assert_eq!(sent_to, "alice@kuropass.com");
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        let keys = seen_keys.lock().await.clone();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0], keys[1], "retry must reuse Idempotency-Key");
        let bodies = seen_bodies.lock().await.clone();
        assert_eq!(bodies[0]["to"], json!(["alice@kuropass.com"]));
        assert_eq!(bodies[0]["reply_to"], json!("support@kuropass.com"));

        let mailer_400 = RelayMailer::new(MailerConfig {
            endpoint_override: Some(format!("http://{addr}/perm-400")),
            ..test_cfg()
        });
        let err = mailer_400
            .send_now(SecurityMailEvent::TestAlert {
                account_email: "alice@kuropass.com".into(),
            })
            .await
            .expect_err("HTTP 400 should fail without retrying");
        assert!(err.contains("400"));
        assert_eq!(hits_400.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn dispatch_cloudflare_checks_json_success_and_bounces() {
        let mock = Router::new()
            .route(
                "/cf-false",
                post(|| async {
                    Json(json!({
                        "success": false,
                        "errors": [{"code": 10208, "message": "restricted"}]
                    }))
                }),
            )
            .route(
                "/cf-bounce",
                post(|| async {
                    Json(json!({
                        "success": true,
                        "result": {
                            "delivered": [],
                            "queued": [],
                            "permanent_bounces": ["bad@example.com"],
                            "suppressed_recipients": []
                        }
                    }))
                }),
            )
            .route(
                "/cf-ok",
                post(|| async {
                    Json(json!({
                        "success": true,
                        "result": {
                            "delivered": ["ok@example.com"],
                            "queued": [],
                            "permanent_bounces": [],
                            "suppressed_recipients": []
                        }
                    }))
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, mock).await.unwrap();
        });

        let make_cf = |path: &str| {
            RelayMailer::new(MailerConfig {
                provider: MailProvider::Cloudflare,
                api_token: "cf_tok".into(),
                account_id: Some("acct".into()),
                from: "KuroPass <noreply@kuropass.com>".into(),
                reply_to: None,
                alert_to_override: None,
                endpoint_override: Some(format!("http://{addr}/{path}")),
                cooldown_sec: 0,
            })
        };

        let err_false = make_cf("cf-false")
            .send_now(SecurityMailEvent::TestAlert {
                account_email: "bad@example.com".into(),
            })
            .await
            .unwrap_err();
        assert!(err_false.contains("success=false"));

        let err_bounce = make_cf("cf-bounce")
            .send_now(SecurityMailEvent::TestAlert {
                account_email: "bad@example.com".into(),
            })
            .await
            .unwrap_err();
        assert!(err_bounce.contains("bounced or suppressed"));

        let ok = make_cf("cf-ok")
            .send_now(SecurityMailEvent::TestAlert {
                account_email: "ok@example.com".into(),
            })
            .await
            .unwrap();
        assert_eq!(ok, "ok@example.com");
    }
}

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VaultType {
    Personal,
    Team,
    SharedIn,
}

impl VaultType {
    pub fn as_str(&self) -> &'static str {
        match self {
            VaultType::Personal => "personal",
            VaultType::Team => "team",
            VaultType::SharedIn => "shared_in",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s {
            "team" => VaultType::Team,
            "shared_in" => VaultType::SharedIn,
            _ => VaultType::Personal,
        }
    }

    pub fn precedence(&self) -> u8 {
        match self {
            VaultType::Personal => 3,
            VaultType::Team => 2,
            VaultType::SharedIn => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ShareRole {
    Editor,
    Viewer,
    NoRevealUi,
    DelegatedProxy,
}

impl ShareRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            ShareRole::Editor => "editor",
            ShareRole::Viewer => "viewer",
            ShareRole::NoRevealUi => "no_reveal_ui",
            ShareRole::DelegatedProxy => "delegated_proxy",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UriMatchMode {
    Domain,
    Host,
    Exact,
    Regex,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LoginUri {
    pub uri: String,
    pub match_mode: UriMatchMode,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TotpConfig {
    pub secret_b32: String,
    #[serde(default = "default_digits")]
    pub digits: u8,
    #[serde(default = "default_period")]
    pub period: u64,
    #[serde(default = "default_alg")]
    pub algorithm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}

fn default_digits() -> u8 {
    6
}
fn default_period() -> u64 {
    30
}
fn default_alg() -> String {
    "SHA1".to_string()
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InjectMode {
    Header,
    Query,
    Basic,
    Env,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    Allow,
    RequireApproval,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BodyConstraint {
    pub json_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_number: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_number: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_values: Option<Vec<serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_values: Option<Vec<serde_json::Value>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PolicyRule {
    pub methods: Vec<String>,
    pub path_prefix: String,
    pub action: PolicyAction,
    pub max_ttl_sec: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body_constraints: Vec<BodyConstraint>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitRepoBinding {
    pub repo_id: String,
    #[serde(default)]
    pub branch_env_map: BTreeMap<String, String>,
    #[serde(default = "default_auto_inject")]
    pub auto_inject_mode: String,
}

fn default_auto_inject() -> String {
    "proxy_placeholder".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretHistoryEntry {
    pub value: String,
    pub rotated_at: i64,
}

pub const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;
pub const MAX_TOTAL_FILE_BYTES: u64 = 50 * 1024 * 1024;

fn default_mime_type() -> String {
    "application/octet-stream".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileAttachment {
    pub blob_id: String,
    pub file_name: String,
    #[serde(default = "default_mime_type")]
    pub mime_type: String,
    pub size_bytes: u64,
    pub sha256_hex: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecureFilePayload {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub file: FileAttachment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<FileAttachment>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LoginPayload {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub uris: Vec<LoginUri>,
    #[serde(default)]
    pub totp: Option<TotpConfig>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<FileAttachment>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasskeyPayload {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub rp_id: String,
    pub rp_name: String,
    pub user_handle: String,
    pub user_name: String,
    pub credential_id: String,
    pub private_key_pkcs8: String,
    pub sign_count: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<FileAttachment>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApiSecretPayload {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default = "default_env")]
    pub env: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub value: String,
    pub env_var: String,
    pub inject_mode: InjectMode,
    #[serde(default)]
    pub header_name: Option<String>,
    #[serde(default)]
    pub header_prefix: Option<String>,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    pub risk_tier: RiskTier,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub previous_value: Option<String>,
    #[serde(default)]
    pub rotation_grace_until: Option<i64>,
    #[serde(default)]
    pub history: Vec<SecretHistoryEntry>,
    #[serde(default)]
    pub git_repos: Vec<GitRepoBinding>,
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<FileAttachment>,
}

fn default_env() -> String {
    "dev".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OAuthCredentialPayload {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub provider: String,
    pub token_url: String,
    pub client_id: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    pub expires_at: i64,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    pub risk_tier: RiskTier,
    #[serde(default)]
    pub git_repos: Vec<GitRepoBinding>,
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<FileAttachment>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnvEntry {
    pub key: String,
    pub value: String,
    #[serde(default = "default_true")]
    pub secret: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnvBundlePayload {
    pub title: String,
    pub project: String,
    #[serde(default = "default_env")]
    pub env: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub git_repos: Vec<GitRepoBinding>,
    #[serde(default)]
    pub entries: Vec<EnvEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<FileAttachment>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshHostConfig {
    pub alias: String,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub identity_file: Option<String>,
    #[serde(default)]
    pub proxy_jump: Option<String>,
    #[serde(default)]
    pub extra_lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshKeyPayload {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub algorithm: String,
    pub private_key: String,
    pub public_key: String,
    #[serde(default)]
    pub passphrase: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub source_path: Option<String>,
    #[serde(default)]
    pub hosts: Vec<SshHostConfig>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<FileAttachment>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomField {
    pub label: String,
    pub value: String,
    #[serde(default)]
    pub hidden: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecureNotePayload {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub markdown: String,
    #[serde(default)]
    pub custom_fields: Vec<CustomField>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<FileAttachment>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ItemPayload {
    Login(LoginPayload),
    Passkey(PasskeyPayload),
    ApiSecret(ApiSecretPayload),
    OauthCredential(OAuthCredentialPayload),
    EnvBundle(EnvBundlePayload),
    SshKey(SshKeyPayload),
    SecureNote(SecureNotePayload),
    SecureFile(SecureFilePayload),
}

impl ItemPayload {
    pub fn kind_name(&self) -> &'static str {
        match self {
            ItemPayload::Login(_) => "login",
            ItemPayload::Passkey(_) => "passkey",
            ItemPayload::ApiSecret(_) => "api_secret",
            ItemPayload::OauthCredential(_) => "oauth_credential",
            ItemPayload::EnvBundle(_) => "env_bundle",
            ItemPayload::SshKey(_) => "ssh_key",
            ItemPayload::SecureNote(_) => "secure_note",
            ItemPayload::SecureFile(_) => "secure_file",
        }
    }

    pub fn title(&self) -> &str {
        match self {
            ItemPayload::Login(p) => &p.title,
            ItemPayload::Passkey(p) => &p.title,
            ItemPayload::ApiSecret(p) => &p.title,
            ItemPayload::OauthCredential(p) => &p.title,
            ItemPayload::EnvBundle(p) => &p.title,
            ItemPayload::SshKey(p) => &p.title,
            ItemPayload::SecureNote(p) => &p.title,
            ItemPayload::SecureFile(p) => &p.title,
        }
    }

    pub fn set_title(&mut self, new_title: String) {
        match self {
            ItemPayload::Login(p) => p.title = new_title,
            ItemPayload::Passkey(p) => p.title = new_title,
            ItemPayload::ApiSecret(p) => p.title = new_title,
            ItemPayload::OauthCredential(p) => p.title = new_title,
            ItemPayload::EnvBundle(p) => p.title = new_title,
            ItemPayload::SshKey(p) => p.title = new_title,
            ItemPayload::SecureNote(p) => p.title = new_title,
            ItemPayload::SecureFile(p) => p.title = new_title,
        }
    }

    pub fn tags(&self) -> &[String] {
        match self {
            ItemPayload::Login(p) => &p.tags,
            ItemPayload::Passkey(p) => &p.tags,
            ItemPayload::ApiSecret(p) => &p.tags,
            ItemPayload::OauthCredential(_) => &[],
            ItemPayload::EnvBundle(p) => &p.tags,
            ItemPayload::SshKey(p) => &p.tags,
            ItemPayload::SecureNote(p) => &p.tags,
            ItemPayload::SecureFile(p) => &p.tags,
        }
    }

    pub fn set_project(&mut self, project: Option<String>) {
        let clean = project
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        match self {
            ItemPayload::Login(p) => p.project = clean,
            ItemPayload::Passkey(p) => p.project = clean,
            ItemPayload::ApiSecret(p) => p.project = clean,
            ItemPayload::OauthCredential(p) => p.project = clean,
            ItemPayload::EnvBundle(p) => {
                if let Some(name) = clean {
                    p.project = name;
                }
            }
            ItemPayload::SshKey(p) => p.project = clean,
            ItemPayload::SecureNote(p) => p.project = clean,
            ItemPayload::SecureFile(p) => p.project = clean,
        }
    }

    pub fn add_tags(&mut self, tags: &[String]) {
        let target: Option<&mut Vec<String>> = match self {
            ItemPayload::Login(p) => Some(&mut p.tags),
            ItemPayload::Passkey(p) => Some(&mut p.tags),
            ItemPayload::ApiSecret(p) => Some(&mut p.tags),
            ItemPayload::OauthCredential(_) => None,
            ItemPayload::EnvBundle(p) => Some(&mut p.tags),
            ItemPayload::SshKey(p) => Some(&mut p.tags),
            ItemPayload::SecureNote(p) => Some(&mut p.tags),
            ItemPayload::SecureFile(p) => Some(&mut p.tags),
        };
        if let Some(vec) = target {
            for t in tags {
                let clean = t.trim();
                if !clean.is_empty() && !vec.iter().any(|x| x.eq_ignore_ascii_case(clean)) {
                    vec.push(clean.to_string());
                }
            }
        }
    }

    pub fn remove_tags(&mut self, tags: &[String]) {
        let target: Option<&mut Vec<String>> = match self {
            ItemPayload::Login(p) => Some(&mut p.tags),
            ItemPayload::Passkey(p) => Some(&mut p.tags),
            ItemPayload::ApiSecret(p) => Some(&mut p.tags),
            ItemPayload::OauthCredential(_) => None,
            ItemPayload::EnvBundle(p) => Some(&mut p.tags),
            ItemPayload::SshKey(p) => Some(&mut p.tags),
            ItemPayload::SecureNote(p) => Some(&mut p.tags),
            ItemPayload::SecureFile(p) => Some(&mut p.tags),
        };
        if let Some(vec) = target {
            vec.retain(|x| !tags.iter().any(|r| x.eq_ignore_ascii_case(r.trim())));
        }
    }

    pub fn bind_git_repo(&mut self, repo_id: &str) {
        let clean = repo_id.trim();
        if clean.is_empty() {
            return;
        }
        let target: Option<&mut Vec<GitRepoBinding>> = match self {
            ItemPayload::ApiSecret(p) => Some(&mut p.git_repos),
            ItemPayload::OauthCredential(p) => Some(&mut p.git_repos),
            ItemPayload::EnvBundle(p) => Some(&mut p.git_repos),
            _ => None,
        };
        if let Some(vec) = target {
            if !vec.iter().any(|g| g.repo_id.eq_ignore_ascii_case(clean)) {
                vec.push(GitRepoBinding {
                    repo_id: clean.to_string(),
                    branch_env_map: BTreeMap::new(),
                    auto_inject_mode: "proxy_placeholder".into(),
                });
            }
        }
    }

    pub fn env(&self) -> Option<&str> {
        match self {
            ItemPayload::ApiSecret(p) => Some(&p.env),
            ItemPayload::EnvBundle(p) => Some(&p.env),
            ItemPayload::SecureFile(p) => p.env.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            _ => None,
        }
    }

    pub fn allowed_hosts(&self) -> &[String] {
        match self {
            ItemPayload::ApiSecret(p) => &p.allowed_hosts,
            ItemPayload::OauthCredential(p) => &p.allowed_hosts,
            _ => &[],
        }
    }

    pub fn git_repos(&self) -> &[GitRepoBinding] {
        match self {
            ItemPayload::ApiSecret(p) => &p.git_repos,
            ItemPayload::OauthCredential(p) => &p.git_repos,
            ItemPayload::EnvBundle(p) => &p.git_repos,
            _ => &[],
        }
    }

    pub fn explicit_project(&self) -> Option<&str> {
        let raw = match self {
            ItemPayload::Login(p) => p.project.as_deref(),
            ItemPayload::Passkey(p) => p.project.as_deref(),
            ItemPayload::ApiSecret(p) => p.project.as_deref(),
            ItemPayload::OauthCredential(p) => p.project.as_deref(),
            ItemPayload::EnvBundle(p) => Some(p.project.as_str()),
            ItemPayload::SshKey(p) => p.project.as_deref(),
            ItemPayload::SecureNote(p) => p.project.as_deref(),
            ItemPayload::SecureFile(p) => p.project.as_deref(),
        };
        raw.map(str::trim).filter(|s| !s.is_empty())
    }

    pub fn effective_project(&self) -> Option<String> {
        if let Some(proj) = self.explicit_project() {
            return Some(proj.to_string());
        }
        self.git_repos()
            .first()
            .and_then(|g| {
                let trimmed = g.repo_id.trim().trim_end_matches('/');
                let trimmed = trimmed.strip_suffix(".git").unwrap_or(trimmed);
                trimmed.rsplit('/').next()
            })
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    }
    pub fn attachments(&self) -> &[FileAttachment] {
        match self {
            ItemPayload::Login(p) => &p.attachments,
            ItemPayload::Passkey(p) => &p.attachments,
            ItemPayload::ApiSecret(p) => &p.attachments,
            ItemPayload::OauthCredential(p) => &p.attachments,
            ItemPayload::EnvBundle(p) => &p.attachments,
            ItemPayload::SshKey(p) => &p.attachments,
            ItemPayload::SecureNote(p) => &p.attachments,
            ItemPayload::SecureFile(p) => &p.attachments,
        }
    }

    pub fn attachments_mut(&mut self) -> &mut Vec<FileAttachment> {
        match self {
            ItemPayload::Login(p) => &mut p.attachments,
            ItemPayload::Passkey(p) => &mut p.attachments,
            ItemPayload::ApiSecret(p) => &mut p.attachments,
            ItemPayload::OauthCredential(p) => &mut p.attachments,
            ItemPayload::EnvBundle(p) => &mut p.attachments,
            ItemPayload::SshKey(p) => &mut p.attachments,
            ItemPayload::SecureNote(p) => &mut p.attachments,
            ItemPayload::SecureFile(p) => &mut p.attachments,
        }
    }
    pub fn all_attachments(&self) -> Vec<&FileAttachment> {
        let mut out = Vec::new();
        if let ItemPayload::SecureFile(sf) = self {
            out.push(&sf.file);
        }
        out.extend(self.attachments().iter());
        out
    }

    pub fn blob_ids(&self) -> Vec<String> {
        let mut ids = Vec::new();
        for att in self.all_attachments() {
            if !ids.iter().any(|existing| existing == &att.blob_id) {
                ids.push(att.blob_id.clone());
            }
        }
        ids
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultMeta {
    pub name: String,
    pub icon: Option<String>,
    pub color: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemSummary {
    pub item_id: String,
    pub vault_id: String,
    pub vault_type: VaultType,
    pub revision: u64,
    pub kind: String,
    pub title: String,
    #[serde(default)]
    pub project: Option<String>,
    pub env: Option<String>,
    pub allowed_hosts: Vec<String>,
    pub git_repos: Vec<String>,
    pub tags: Vec<String>,
    #[serde(default)]
    pub has_totp: bool,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub attachment_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageUsageSnapshot {
    pub used_bytes: u64,
    pub max_total_bytes: u64,
    pub max_file_bytes: u64,
    pub file_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncBlobRecord {
    pub blob_id: String,
    pub vault_id: String,
    pub crypto_version: u16,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub size_bytes: u64,
    pub deleted: bool,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedWorkspace {
    pub workspace_realpath: String,
    pub repo_id: String,
    pub root_commit_sha: Option<String>,
    pub default_env: String,
    pub trusted_at: i64,
}

#[derive(Debug, Clone)]
pub struct ResolvedEnvVar {
    pub key: String,
    pub value: String,
    pub is_secret: bool,
    pub handle: String,
    pub item_id: String,
    pub vault_type: VaultType,
    pub allowed_hosts: Vec<String>,
    pub inject_mode: InjectMode,
}

fn default_share_scope() -> String {
    "repo".to_string()
}

fn default_snapshot_immutable() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareBlobEntry {
    pub blob_id: String,
    pub file_name: String,
    #[serde(default = "default_mime_type")]
    pub mime_type: String,
    pub data_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareBundle {
    pub version: u16,
    #[serde(default = "default_share_scope")]
    pub share_scope: String,
    #[serde(default)]
    pub repo_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_email: Option<String>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    #[serde(default = "default_snapshot_immutable")]
    pub snapshot_immutable: bool,
    pub items: Vec<ItemPayload>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blobs: Vec<ShareBlobEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareItemPreview {
    pub kind: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_var: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub git_repos: Vec<String>,
    #[serde(default)]
    pub has_totp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharePreviewResult {
    pub share_scope: String,
    pub repo_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_email: Option<String>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub snapshot_immutable: bool,
    pub item_count: usize,
    pub items: Vec<ShareItemPreview>,
    pub env_vars: Vec<String>,
    pub allowed_hosts: Vec<String>,
    pub has_higher_trust_conflict: bool,
    pub warning: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ExportedProtectedShare {
    pub count: usize,
    pub share_scope: String,
    pub repo_id: String,
    pub title: String,
    pub share_key: Option<String>,
    pub sealed_bytes: Vec<u8>,
    pub fragment_key: String,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSharePubkeyBundle {
    pub account_id: String,
    pub email: String,
    pub enc_public_key_b64: String,
    pub sign_public_key_b64: String,
    pub key_proof_sig_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedDirectShare {
    pub share_id: String,
    pub sender_account_id: String,
    pub sender_email: String,
    pub sender_sign_pk_b64: String,
    pub recipient_account_id: String,
    pub recipient_email: String,
    #[serde(default)]
    pub share_scope: String,
    #[serde(default)]
    pub requires_share_key: bool,
    pub repo_id: String,
    pub title: String,
    pub item_count: usize,
    pub expires_at: Option<i64>,
    pub sealed_b64: String,
    pub sender_sig_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectSharePreview {
    pub share_id: String,
    pub sender_account_id: String,
    pub sender_email: String,
    #[serde(default = "default_share_scope")]
    pub share_scope: String,
    #[serde(default)]
    pub requires_share_key: bool,
    #[serde(default = "default_true")]
    pub unlocked: bool,
    pub repo_id: String,
    pub title: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub item_count: usize,
    #[serde(default)]
    pub items: Vec<ShareItemPreview>,
    pub env_vars: Vec<String>,
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub file_count: usize,
    #[serde(default)]
    pub file_names: Vec<String>,
    pub has_higher_trust_conflict: bool,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VeylTomlManifest {
    pub project: String,
    #[serde(default = "default_env")]
    pub default_env: String,
    #[serde(default)]
    pub required_handles: Vec<String>,
    #[serde(default)]
    pub env_mapping: BTreeMap<String, String>,
    #[serde(default)]
    pub proxy_routes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogRecord {
    pub seq: i64,
    pub event_id: String,
    pub ts: i64,
    pub actor: String,
    pub event_type: String,
    pub item_id: Option<String>,
    pub target_host: Option<String>,
    pub http_method: Option<String>,
    pub http_path: Option<String>,
    pub status_code: Option<i64>,
    pub detail_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawCiphertextBlob {
    pub item_id: String,
    pub vault_id: String,
    pub revision: i64,
    pub nonce_hex: String,
    pub ciphertext_prefix_hex: String,
    pub ciphertext_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratorDraftRecord {
    pub draft_id: String,
    pub domain: String,
    pub generated_password: String,
    pub source_device: String,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpItemRecord {
    pub item_id: String,
    pub title: String,
    pub username: String,
    pub issuer: Option<String>,
    pub account: Option<String>,
    pub secret_b32: String,
    pub digits: u8,
    pub period: u64,
    pub algorithm: String,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncAccountBundle {
    pub account_id: String,
    pub email: String,
    pub account_salt_b64: String,
    pub kdf_params_json: String,
    pub keyset_version: u32,
    pub encrypted_keyset_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_salt_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_encrypted_keyset_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncVaultRecord {
    pub vault_id: String,
    pub account_id: String,
    pub vault_type: String,
    pub source_account_id: Option<String>,
    pub share_role: Option<String>,
    pub expires_at: Option<i64>,
    pub wrapped_vault_key_b64: String,
    pub encrypted_meta_b64: String,
    pub server_revision: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncItemRecord {
    pub item_id: String,
    pub vault_id: String,
    pub revision: u64,
    pub crypto_version: u16,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub deleted: bool,
    pub server_seq: Option<i64>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncExportState {
    pub account_id: String,
    pub email: String,
    pub auth_token_b64: String,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
    pub bundle: SyncAccountBundle,
    pub vaults: Vec<SyncVaultRecord>,
    pub items: Vec<SyncItemRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncMetaSnapshot {
    pub relay_url: Option<String>,
    pub cursor: i64,
    pub last_sync_at: Option<i64>,
    pub dirty_count: usize,
    pub account_id: Option<String>,
    pub email: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncConflictCopy {
    pub primary_item_id: String,
    pub conflict_copy_item_id: String,
    pub conflict_copy_title: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncApplyResult {
    pub applied: usize,
    pub deleted: usize,
    pub conflicts: Vec<SyncConflictCopy>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BiometricUnlockBundle {
    pub account_id: String,
    pub email: String,
    pub keyset_version: u32,
    pub auk_b64: String,
    pub server_auth_key_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangePasswordResult {
    pub account_id: String,
    pub email: String,
    pub keyset_version: u32,
    pub old_auth_token_b64: String,
    pub new_auth_token_b64: String,
    pub bundle: SyncAccountBundle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_auth_token_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverySetupResult {
    pub account_id: String,
    pub email: String,
    pub recovery_code: String,
    pub recovery_version: u32,
    pub recovery_salt_b64: String,
    pub recovery_encrypted_keyset_b64: String,
    pub recovery_auth_token_b64: String,
}

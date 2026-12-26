use std::collections::BTreeMap;

use crate::{
    canonicalize_git_url, ApiSecretPayload, EnvBundlePayload, EnvEntry, GitRepoBinding,
    InjectMode, ItemPayload, PolicyAction, PolicyRule, RiskTier, StoreError, VaultStore,
};

pub struct ClassifiedEnv {
    pub api_secrets: Vec<ApiSecretPayload>,
    pub bundle_entries: Vec<EnvEntry>,
}

pub struct ImportedSecretSummary {
    pub title: String,
    pub allowed_hosts: Vec<String>,
    pub risk_tier: RiskTier,
    pub updated: bool,
}

pub struct ImportDotenvResult {
    pub api_secrets: Vec<ImportedSecretSummary>,
    pub bundle_entries: usize,
}

/// Parses a `.env` document with quote/escape/inline-comment support and classifies
/// known API provider secrets separately from general bundle variables.
pub fn parse_and_classify_dotenv(
    content: &str,
    env_name: &str,
    repo_id: Option<&str>,
) -> ClassifiedEnv {
    parse_and_classify_dotenv_with_project(content, env_name, repo_id, None)
}

/// Parses a `.env` document and attaches explicit or repo-derived `project` metadata.
pub fn parse_and_classify_dotenv_with_project(
    content: &str,
    env_name: &str,
    repo_id: Option<&str>,
    project: Option<&str>,
) -> ClassifiedEnv {
    let mut api_secrets = Vec::new();
    let mut bundle_entries = Vec::new();

    let norm_repo = normalize_repo_id(repo_id);
    let explicit_proj = project.map(str::trim).filter(|s| !s.is_empty());
    let repo_tail = norm_repo
        .as_deref()
        .and_then(|r| r.rsplit('/').next())
        .filter(|s| !s.is_empty());
    let effective_proj_owned = explicit_proj.or(repo_tail).map(ToString::to_string);

    let git_repos = norm_repo
        .map(|r| {
            vec![GitRepoBinding {
                repo_id: r,
                branch_env_map: BTreeMap::new(),
                auto_inject_mode: "proxy_placeholder".to_string(),
            }]
        })
        .unwrap_or_default();

    let clean_content = content.strip_prefix('\u{feff}').unwrap_or(content);

    for raw_line in clean_content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let line = strip_export_prefix(trimmed);
        let Some((k, v_raw)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_string();
        if key.is_empty() {
            continue;
        }
        let value = parse_dotenv_value(v_raw);

        if let Some(secret) = classify_api_secret(
            &key,
            &value,
            env_name,
            &git_repos,
            effective_proj_owned.as_deref(),
        ) {
            api_secrets.push(secret);
        } else {
            let secret = is_likely_secret(&key, &value);
            bundle_entries.push(EnvEntry { key, value, secret });
        }
    }

    ClassifiedEnv {
        api_secrets,
        bundle_entries,
    }
}

/// Parses and idempotently upserts classified `.env` secrets and bundle variables into `vault_id`.
pub fn import_dotenv_into_vault(
    store: &mut VaultStore,
    vault_id: &str,
    content: &str,
    env_name: &str,
    repo_id: Option<&str>,
    default_project_name: &str,
) -> Result<ImportDotenvResult, StoreError> {
    import_dotenv_for_project(
        store,
        vault_id,
        content,
        env_name,
        repo_id,
        None,
        default_project_name,
    )
}

/// Parses and idempotently upserts classified `.env` secrets and bundle variables for a specific project.
pub fn import_dotenv_for_project(
    store: &mut VaultStore,
    vault_id: &str,
    content: &str,
    env_name: &str,
    repo_id: Option<&str>,
    project_name: Option<&str>,
    default_project_name: &str,
) -> Result<ImportDotenvResult, StoreError> {
    let norm_repo = normalize_repo_id(repo_id);
    let explicit_project = project_name.map(str::trim).filter(|s| !s.is_empty());
    let classified = parse_and_classify_dotenv_with_project(
        content,
        env_name,
        norm_repo.as_deref(),
        explicit_project,
    );
    let existing = store.all_unlocked_items()?;

    let mut secret_summaries = Vec::with_capacity(classified.api_secrets.len());
    for sec in classified.api_secrets {
        let existing_id = existing.iter().find_map(|(id, v_id, _, payload)| {
            if v_id == vault_id {
                if let ItemPayload::ApiSecret(cur) = payload {
                    let project_matches = if norm_repo.is_some() {
                        true
                    } else {
                        match (cur.project.as_deref(), sec.project.as_deref()) {
                            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                            (None, None) => true,
                            _ => false,
                        }
                    };
                    if cur.env == sec.env
                        && cur.env_var == sec.env_var
                        && repo_binding_matches(&cur.git_repos, norm_repo.as_deref())
                        && project_matches
                    {
                        return Some(id.clone());
                    }
                }
            }
            None
        });
        let updated = existing_id.is_some();
        secret_summaries.push(ImportedSecretSummary {
            title: sec.title.clone(),
            allowed_hosts: sec.allowed_hosts.clone(),
            risk_tier: sec.risk_tier,
            updated,
        });
        store.put_item(vault_id, existing_id.as_deref(), ItemPayload::ApiSecret(sec))?;
    }

    let bundle_count = classified.bundle_entries.len();
    if bundle_count > 0 {
        let project_name = explicit_project
            .map(ToString::to_string)
            .or_else(|| {
                norm_repo
                    .as_deref()
                    .and_then(|r| r.rsplit('/').next())
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
            })
            .unwrap_or_else(|| default_project_name.to_string());
        let bundle_title = format!("{project_name} ({env_name})");
        let git_repos = norm_repo
            .as_deref()
            .map(|r| {
                vec![GitRepoBinding {
                    repo_id: r.to_string(),
                    branch_env_map: BTreeMap::new(),
                    auto_inject_mode: "proxy_placeholder".into(),
                }]
            })
            .unwrap_or_default();

        let existing_bundle_id = existing.iter().find_map(|(id, v_id, _, payload)| {
            if v_id == vault_id {
                if let ItemPayload::EnvBundle(cur) = payload {
                    if cur.env == env_name
                        && cur.title == bundle_title
                        && repo_binding_matches(&cur.git_repos, norm_repo.as_deref())
                    {
                        return Some(id.clone());
                    }
                }
            }
            None
        });

        store.put_item(
            vault_id,
            existing_bundle_id.as_deref(),
            ItemPayload::EnvBundle(EnvBundlePayload {
                attachments: Vec::new(),
                title: bundle_title,
                project: project_name,
                env: env_name.to_string(),
                tags: vec!["imported-env".into()],
                git_repos,
                entries: classified.bundle_entries,
            }),
        )?;
    }

    Ok(ImportDotenvResult {
        api_secrets: secret_summaries,
        bundle_entries: bundle_count,
    })
}

fn normalize_repo_id(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("://") || trimmed.contains(':') {
        canonicalize_git_url(trimmed)
    } else {
        Some(
            trimmed
                .trim_end_matches('/')
                .trim_end_matches(".git")
                .to_ascii_lowercase(),
        )
    }
}

fn repo_binding_matches(existing_repos: &[GitRepoBinding], target_repo: Option<&str>) -> bool {
    match target_repo {
        Some(r) => existing_repos
            .iter()
            .any(|g| g.repo_id.eq_ignore_ascii_case(r)),
        None => existing_repos.is_empty(),
    }
}

fn strip_export_prefix(trimmed: &str) -> &str {
    if let Some(rest) = trimmed.strip_prefix("export") {
        if rest.starts_with(|c: char| c.is_ascii_whitespace()) {
            return rest.trim_start();
        }
    }
    trimmed
}

fn parse_dotenv_value(raw: &str) -> String {
    let s = raw.trim_start();
    if let Some(after_open) = s.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = after_open.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '"' => break,
                '\\' => match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => break,
                },
                other => out.push(other),
            }
        }
        return out;
    }

    if let Some(after_open) = s.strip_prefix('\'') {
        if let Some(end_idx) = after_open.find('\'') {
            return after_open[..end_idx].to_string();
        }
        return after_open.to_string();
    }

    let mut end_idx = s.len();
    let mut prev_was_ws = false;
    for (idx, ch) in s.char_indices() {
        if ch == '#' && (idx == 0 || prev_was_ws) {
            end_idx = idx;
            break;
        }
        prev_was_ws = ch == ' ' || ch == '\t';
    }
    s[..end_idx].trim_end().to_string()
}

fn is_likely_secret(key: &str, value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    if value.starts_with("pk_test_") || value.starts_with("pk_live_") {
        return false;
    }

    let k = key.to_ascii_uppercase();
    if k.contains("PUBLISHABLE_KEY") || k.contains("PUBLIC_KEY") {
        return false;
    }
    let has_public_prefix = [
        "NEXT_PUBLIC_",
        "VITE_",
        "PUBLIC_",
        "NUXT_PUBLIC_",
        "EXPO_PUBLIC_",
    ]
    .iter()
    .any(|p| k.starts_with(p));
    if has_public_prefix && !k.contains("SECRET") && !k.contains("PRIVATE") {
        return false;
    }

    let secret_keywords = [
        "SECRET",
        "KEY",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "PRIVATE",
        "CREDENTIAL",
        "AUTH",
        "DATABASE_URL",
        "REDIS_URL",
        "MONGO_URI",
        "MONGODB_URI",
        "DSN",
        "WEBHOOK",
        "BEARER",
        "SIGNING",
    ];
    if secret_keywords.iter().any(|kw| k.contains(kw)) {
        return true;
    }

    has_url_userinfo(value)
}

fn has_url_userinfo(value: &str) -> bool {
    let Some(pos) = value.find("://") else {
        return false;
    };
    let after_scheme = &value[pos + 3..];
    let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
    if let Some((userinfo, _host)) = authority.split_once('@') {
        return userinfo.contains(':');
    }
    false
}

fn classify_api_secret(
    key: &str,
    value: &str,
    env_name: &str,
    git_repos: &[GitRepoBinding],
    project: Option<&str>,
) -> Option<ApiSecretPayload> {
    if value.is_empty() {
        return None;
    }

    let project = project.map(ToString::to_string);
    let base_rules = vec![PolicyRule {
        methods: vec!["GET".into(), "HEAD".into(), "POST".into()],
        path_prefix: "/".into(),
        action: PolicyAction::Allow,
        max_ttl_sec: 3600,
        body_constraints: vec![],
    }];

    if value.starts_with("sk-ant-") {
        return Some(ApiSecretPayload {
            attachments: Vec::new(),
            title: format!("Anthropic ({key})"),
            project,
            env: env_name.to_string(),
            tags: vec!["imported-env".into(), "anthropic".into()],
            value: value.to_string(),
            env_var: key.to_string(),
            inject_mode: InjectMode::Header,
            header_name: Some("x-api-key".into()),
            header_prefix: Some(String::new()),
            allowed_hosts: vec!["api.anthropic.com".into()],
            risk_tier: RiskTier::Medium,
            expires_at: None,
            previous_value: None,
            rotation_grace_until: None,
            history: vec![],
            git_repos: git_repos.to_vec(),
            rules: base_rules,
        });
    }

    if value.starts_with("sk_live_") || value.starts_with("rk_live_") {
        return Some(ApiSecretPayload {
            attachments: Vec::new(),
            title: format!("Stripe Live ({key})"),
            project,
            env: env_name.to_string(),
            tags: vec!["imported-env".into(), "stripe".into()],
            value: value.to_string(),
            env_var: key.to_string(),
            inject_mode: InjectMode::Header,
            header_name: Some("Authorization".into()),
            header_prefix: Some("Bearer ".into()),
            allowed_hosts: vec!["api.stripe.com".into()],
            risk_tier: RiskTier::High,
            expires_at: None,
            previous_value: None,
            rotation_grace_until: None,
            history: vec![],
            git_repos: git_repos.to_vec(),
            rules: vec![
                PolicyRule {
                    methods: vec!["GET".into(), "HEAD".into()],
                    path_prefix: "/v1/".into(),
                    action: PolicyAction::Allow,
                    max_ttl_sec: 3600,
                    body_constraints: vec![],
                },
                PolicyRule {
                    methods: vec!["POST".into(), "DELETE".into()],
                    path_prefix: "/v1/".into(),
                    action: PolicyAction::RequireApproval,
                    max_ttl_sec: 300,
                    body_constraints: vec![],
                },
            ],
        });
    }

    if value.starts_with("sk_test_") || value.starts_with("rk_test_") {
        return Some(ApiSecretPayload {
            attachments: Vec::new(),
            title: format!("Stripe Test ({key})"),
            project,
            env: env_name.to_string(),
            tags: vec!["imported-env".into(), "stripe".into()],
            value: value.to_string(),
            env_var: key.to_string(),
            inject_mode: InjectMode::Header,
            header_name: Some("Authorization".into()),
            header_prefix: Some("Bearer ".into()),
            allowed_hosts: vec!["api.stripe.com".into()],
            risk_tier: RiskTier::Low,
            expires_at: None,
            previous_value: None,
            rotation_grace_until: None,
            history: vec![],
            git_repos: git_repos.to_vec(),
            rules: base_rules,
        });
    }

    let key_upper = key.to_ascii_uppercase();

    if value.starts_with("sk-or-") || (value.starts_with("sk-") && key_upper.contains("OPENROUTER"))
    {
        return Some(ApiSecretPayload {
            attachments: Vec::new(),
            title: format!("OpenRouter ({key})"),
            project,
            env: env_name.to_string(),
            tags: vec!["imported-env".into(), "openrouter".into()],
            value: value.to_string(),
            env_var: key.to_string(),
            inject_mode: InjectMode::Header,
            header_name: Some("Authorization".into()),
            header_prefix: Some("Bearer ".into()),
            allowed_hosts: vec!["openrouter.ai".into()],
            risk_tier: RiskTier::Medium,
            expires_at: None,
            previous_value: None,
            rotation_grace_until: None,
            history: vec![],
            git_repos: git_repos.to_vec(),
            rules: base_rules,
        });
    }

    if value.starts_with("sk-") && key_upper.contains("DEEPSEEK") {
        return Some(ApiSecretPayload {
            attachments: Vec::new(),
            title: format!("DeepSeek ({key})"),
            project,
            env: env_name.to_string(),
            tags: vec!["imported-env".into(), "deepseek".into()],
            value: value.to_string(),
            env_var: key.to_string(),
            inject_mode: InjectMode::Header,
            header_name: Some("Authorization".into()),
            header_prefix: Some("Bearer ".into()),
            allowed_hosts: vec!["api.deepseek.com".into()],
            risk_tier: RiskTier::Medium,
            expires_at: None,
            previous_value: None,
            rotation_grace_until: None,
            history: vec![],
            git_repos: git_repos.to_vec(),
            rules: base_rules,
        });
    }

    if value.starts_with("sk-") && key_upper.contains("MOONSHOT") {
        return Some(ApiSecretPayload {
            attachments: Vec::new(),
            title: format!("Moonshot ({key})"),
            project,
            env: env_name.to_string(),
            tags: vec!["imported-env".into(), "moonshot".into()],
            value: value.to_string(),
            env_var: key.to_string(),
            inject_mode: InjectMode::Header,
            header_name: Some("Authorization".into()),
            header_prefix: Some("Bearer ".into()),
            allowed_hosts: vec!["api.moonshot.cn".into()],
            risk_tier: RiskTier::Medium,
            expires_at: None,
            previous_value: None,
            rotation_grace_until: None,
            history: vec![],
            git_repos: git_repos.to_vec(),
            rules: base_rules,
        });
    }

    if value.starts_with("AIza")
        && (key_upper.contains("GEMINI") || key_upper.contains("GOOGLE"))
    {
        return Some(ApiSecretPayload {
            attachments: Vec::new(),
            title: format!("Google Gemini ({key})"),
            project,
            env: env_name.to_string(),
            tags: vec!["imported-env".into(), "gemini".into()],
            value: value.to_string(),
            env_var: key.to_string(),
            inject_mode: InjectMode::Header,
            header_name: Some("x-goog-api-key".into()),
            header_prefix: Some(String::new()),
            allowed_hosts: vec!["generativelanguage.googleapis.com".into()],
            risk_tier: RiskTier::Medium,
            expires_at: None,
            previous_value: None,
            rotation_grace_until: None,
            history: vec![],
            git_repos: git_repos.to_vec(),
            rules: base_rules,
        });
    }

    if key_upper.contains("CLOUDFLARE") && (key_upper.contains("TOKEN") || key_upper.contains("API_KEY"))
    {
        return Some(ApiSecretPayload {
            attachments: Vec::new(),
            title: format!("Cloudflare ({key})"),
            project,
            env: env_name.to_string(),
            tags: vec!["imported-env".into(), "cloudflare".into()],
            value: value.to_string(),
            env_var: key.to_string(),
            inject_mode: InjectMode::Header,
            header_name: Some("Authorization".into()),
            header_prefix: Some("Bearer ".into()),
            allowed_hosts: vec!["api.cloudflare.com".into()],
            risk_tier: RiskTier::High,
            expires_at: None,
            previous_value: None,
            rotation_grace_until: None,
            history: vec![],
            git_repos: git_repos.to_vec(),
            rules: base_rules,
        });
    }

    if key_upper.contains("RAILWAY") && key_upper.contains("TOKEN") {
        return Some(ApiSecretPayload {
            attachments: Vec::new(),
            title: format!("Railway ({key})"),
            project,
            env: env_name.to_string(),
            tags: vec!["imported-env".into(), "railway".into()],
            value: value.to_string(),
            env_var: key.to_string(),
            inject_mode: InjectMode::Header,
            header_name: Some("Authorization".into()),
            header_prefix: Some("Bearer ".into()),
            allowed_hosts: vec!["backboard.railway.com".into()],
            risk_tier: RiskTier::High,
            expires_at: None,
            previous_value: None,
            rotation_grace_until: None,
            history: vec![],
            git_repos: git_repos.to_vec(),
            rules: base_rules,
        });
    }

    if key_upper.contains("CREEM") && key_upper.contains("API_KEY") {
        return Some(ApiSecretPayload {
            attachments: Vec::new(),
            title: format!("Creem ({key})"),
            project,
            env: env_name.to_string(),
            tags: vec!["imported-env".into(), "creem".into()],
            value: value.to_string(),
            env_var: key.to_string(),
            inject_mode: InjectMode::Header,
            header_name: Some("x-api-key".into()),
            header_prefix: Some(String::new()),
            allowed_hosts: vec!["api.creem.io".into(), "test-api.creem.io".into()],
            risk_tier: RiskTier::High,
            expires_at: None,
            previous_value: None,
            rotation_grace_until: None,
            history: vec![],
            git_repos: git_repos.to_vec(),
            rules: base_rules,
        });
    }

    if value.starts_with("sk-proj-") || value.starts_with("sk-") {
        return Some(ApiSecretPayload {
            attachments: Vec::new(),
            title: format!("OpenAI ({key})"),
            project,
            env: env_name.to_string(),
            tags: vec!["imported-env".into(), "openai".into()],
            value: value.to_string(),
            env_var: key.to_string(),
            inject_mode: InjectMode::Header,
            header_name: Some("Authorization".into()),
            header_prefix: Some("Bearer ".into()),
            allowed_hosts: vec!["api.openai.com".into()],
            risk_tier: RiskTier::Medium,
            expires_at: None,
            previous_value: None,
            rotation_grace_until: None,
            history: vec![],
            git_repos: git_repos.to_vec(),
            rules: base_rules,
        });
    }

    if value.starts_with("ghp_")
        || value.starts_with("github_pat_")
        || value.starts_with("gho_")
        || value.starts_with("ghu_")
    {
        return Some(ApiSecretPayload {
            attachments: Vec::new(),
            title: format!("GitHub Token ({key})"),
            project,
            env: env_name.to_string(),
            tags: vec!["imported-env".into(), "github".into()],
            value: value.to_string(),
            env_var: key.to_string(),
            inject_mode: InjectMode::Header,
            header_name: Some("Authorization".into()),
            header_prefix: Some("Bearer ".into()),
            allowed_hosts: vec!["api.github.com".into()],
            risk_tier: RiskTier::Medium,
            expires_at: None,
            previous_value: None,
            rotation_grace_until: None,
            history: vec![],
            git_repos: git_repos.to_vec(),
            rules: base_rules,
        });
    }

    if value.starts_with("AKIA") && value.len() >= 16 {
        return Some(ApiSecretPayload {
            attachments: Vec::new(),
            title: format!("AWS IAM ({key})"),
            project,
            env: env_name.to_string(),
            tags: vec!["imported-env".into(), "aws".into()],
            value: value.to_string(),
            env_var: key.to_string(),
            inject_mode: InjectMode::Env,
            header_name: None,
            header_prefix: None,
            allowed_hosts: vec!["sts.amazonaws.com".into()],
            risk_tier: RiskTier::High,
            expires_at: None,
            previous_value: None,
            rotation_grace_until: None,
            history: vec![],
            git_repos: git_repos.to_vec(),
            rules: vec![PolicyRule {
                methods: vec!["*".into()],
                path_prefix: "/".into(),
                action: PolicyAction::RequireApproval,
                max_ttl_sec: 300,
                body_constraints: vec![],
            }],
        });
    }

    if value.starts_with("xoxb-") || value.starts_with("xoxp-") {
        return Some(ApiSecretPayload {
            attachments: Vec::new(),
            title: format!("Slack Token ({key})"),
            project,
            env: env_name.to_string(),
            tags: vec!["imported-env".into(), "slack".into()],
            value: value.to_string(),
            env_var: key.to_string(),
            inject_mode: InjectMode::Header,
            header_name: Some("Authorization".into()),
            header_prefix: Some("Bearer ".into()),
            allowed_hosts: vec!["slack.com".into()],
            risk_tier: RiskTier::Medium,
            expires_at: None,
            previous_value: None,
            rotation_grace_until: None,
            history: vec![],
            git_repos: git_repos.to_vec(),
            rules: base_rules,
        });
    }

    if value.starts_with("re_") && key.to_ascii_uppercase().contains("RESEND") {
        return Some(ApiSecretPayload {
            attachments: Vec::new(),
            title: format!("Resend ({key})"),
            project,
            env: env_name.to_string(),
            tags: vec!["imported-env".into(), "resend".into()],
            value: value.to_string(),
            env_var: key.to_string(),
            inject_mode: InjectMode::Header,
            header_name: Some("Authorization".into()),
            header_prefix: Some("Bearer ".into()),
            allowed_hosts: vec!["api.resend.com".into()],
            risk_tier: RiskTier::Medium,
            expires_at: None,
            previous_value: None,
            rotation_grace_until: None,
            history: vec![],
            git_repos: git_repos.to_vec(),
            rules: base_rules,
        });
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parses_quotes_escapes_comments_and_public_vs_secret_keys() {
        let dotenv = "\u{feff}\n\
            # Full line comment\n\
            export   STRIPE_PUBLISHABLE_KEY=pk_test_51QApublic001 # client public key\n\
            NEXT_PUBLIC_API_KEY=pk_live_public999\n\
            STRIPE_SECRET_KEY=sk_test_51QASecret999 # server secret\n\
            STRIPE_WEBHOOK_SECRET=whsec_SecretWebhook123\n\
            STATIC_DIR=../../client/html # static dir\n\
            PAYMENT_METHOD_TYPES=\"card\" # quoted value with trailing comment\n\
            MULTILINE_ESC=\"line1\\nline2\\\\tail\\\"q\"\n\
            LITERAL_SINGLE='no\\nescape' # comment\n\
            DB_CONN=postgres://app:p#ssword@127.0.0.1:5432/db # keep # in password\n\
            EMPTY_KEY=\n\
            EMPTY_WITH_COMMENT= # blank\n\
            RESEND_API_KEY=re_1234567890\n\
            SLACK_BOT_TOKEN=xoxb-123456-7890\n";

        let out = parse_and_classify_dotenv(dotenv, "dev", Some("https://github.com/Acme/App.git"));
        assert_eq!(out.api_secrets.len(), 3);
        let stripe = out
            .api_secrets
            .iter()
            .find(|s| s.env_var == "STRIPE_SECRET_KEY")
            .unwrap();
        assert_eq!(stripe.value, "sk_test_51QASecret999");
        assert_eq!(stripe.allowed_hosts, vec!["api.stripe.com"]);
        assert_eq!(stripe.git_repos[0].repo_id, "github.com/acme/app");

        let resend = out
            .api_secrets
            .iter()
            .find(|s| s.env_var == "RESEND_API_KEY")
            .unwrap();
        assert_eq!(resend.allowed_hosts, vec!["api.resend.com"]);

        let slack = out
            .api_secrets
            .iter()
            .find(|s| s.env_var == "SLACK_BOT_TOKEN")
            .unwrap();
        assert_eq!(slack.allowed_hosts, vec!["slack.com"]);

        let get_entry = |k: &str| {
            out.bundle_entries
                .iter()
                .find(|e| e.key == k)
                .unwrap_or_else(|| panic!("missing {k}"))
        };
        assert_eq!(get_entry("STRIPE_PUBLISHABLE_KEY").value, "pk_test_51QApublic001");
        assert!(!get_entry("STRIPE_PUBLISHABLE_KEY").secret);
        assert!(!get_entry("NEXT_PUBLIC_API_KEY").secret);
        assert!(get_entry("STRIPE_WEBHOOK_SECRET").secret);
        assert_eq!(get_entry("STATIC_DIR").value, "../../client/html");
        assert!(!get_entry("STATIC_DIR").secret);
        assert_eq!(get_entry("PAYMENT_METHOD_TYPES").value, "card");
        assert_eq!(get_entry("MULTILINE_ESC").value, "line1\nline2\\tail\"q");
        assert_eq!(get_entry("LITERAL_SINGLE").value, "no\\nescape");
        assert_eq!(
            get_entry("DB_CONN").value,
            "postgres://app:p#ssword@127.0.0.1:5432/db"
        );
        assert!(get_entry("DB_CONN").secret);
        assert_eq!(get_entry("EMPTY_KEY").value, "");
        assert!(!get_entry("EMPTY_KEY").secret);
        assert_eq!(get_entry("EMPTY_WITH_COMMENT").value, "");
        assert!(!get_entry("EMPTY_WITH_COMMENT").secret);
    }

    #[test]
    fn import_dotenv_into_vault_is_idempotent_upsert() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let mut store = VaultStore::open(&db_path).unwrap();
        store
            .init_account("qa@kuropass.com", "CorrectHorse!2026", "Mac", "macos")
            .unwrap();
        let vault_id = store.default_personal_vault_id().unwrap();

        let env_v1 = "STRIPE_SECRET_KEY=sk_test_FirstValue\nSTATIC_DIR=../../client/html\n";
        import_dotenv_into_vault(
            &mut store,
            &vault_id,
            env_v1,
            "dev",
            Some("github.com/stripe-samples/accept-a-payment"),
            "imported",
        )
        .unwrap();
        assert_eq!(store.list_summaries(None, None).unwrap().len(), 2);

        let env_v2 = "STRIPE_SECRET_KEY=sk_test_UpdatedValue\nSTATIC_DIR=../../client/html_v2\n";
        let res2 = import_dotenv_into_vault(
            &mut store,
            &vault_id,
            env_v2,
            "dev",
            Some("github.com/stripe-samples/accept-a-payment"),
            "imported",
        )
        .unwrap();
        assert!(res2.api_secrets[0].updated);
        let items = store.all_unlocked_items().unwrap();
        assert_eq!(items.len(), 2);

        let sec = items
            .iter()
            .find_map(|(_, _, _, p)| match p {
                ItemPayload::ApiSecret(s) => Some(s),
                _ => None,
            })
            .unwrap();
        assert_eq!(sec.value, "sk_test_UpdatedValue");
        assert_eq!(sec.project.as_deref(), Some("accept-a-payment"));
    }

    #[test]
    fn import_dotenv_for_project_separates_repoless_projects() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let mut store = VaultStore::open(&db_path).unwrap();
        store
            .init_account("qa@kuropass.com", "CorrectHorse!2026", "Mac", "macos")
            .unwrap();
        let vault_id = store.default_personal_vault_id().unwrap();

        let env_alpha = "OPENAI_API_KEY=sk-proj-alpha111\nPORT=3000\n";
        let env_beta = "OPENAI_API_KEY=sk-proj-beta222\nPORT=4000\n";

        import_dotenv_for_project(
            &mut store,
            &vault_id,
            env_alpha,
            "prod",
            None,
            Some("project-alpha"),
            "imported",
        )
        .unwrap();
        import_dotenv_for_project(
            &mut store,
            &vault_id,
            env_beta,
            "prod",
            None,
            Some("project-beta"),
            "imported",
        )
        .unwrap();

        let summaries = store.list_summaries(None, None).unwrap();
        assert_eq!(summaries.len(), 4);
        assert_eq!(
            summaries
                .iter()
                .filter(|s| s.project.as_deref() == Some("project-alpha"))
                .count(),
            2
        );
        assert_eq!(
            summaries
                .iter()
                .filter(|s| s.project.as_deref() == Some("project-beta"))
                .count(),
            2
        );
    }
}

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use rand::Rng;
use serde_json::{json, Value};
use veyl_store::{
    canonicalize_git_url, ApiSecretPayload, EnvBundlePayload, EnvEntry, GitRepoBinding,
    InjectMode, ItemPayload, ItemSummary, LoginPayload, LoginUri, PolicyAction, PolicyRule,
    RiskTier, SecretHistoryEntry, SecureNotePayload, SshKeyPayload, TotpConfig, UriMatchMode,
    VaultStore,
};

fn compute_totp(cfg: &TotpConfig) -> Result<(String, u64)> {
    veyl_store::totp::compute_totp_code(&cfg.secret_b32, cfg.digits, cfg.period, &cfg.algorithm)
        .map_err(|e| anyhow::anyhow!(e))
}

pub const MASKED_VALUE: &str = "••••••••";

#[derive(Debug, Clone)]
pub struct ResolvedItem {
    pub item_id: String,
    pub vault_id: String,
    pub revision: u64,
    pub summary: ItemSummary,
    pub payload: ItemPayload,
}

#[derive(Debug, Clone, Default)]
pub struct EditPatch {
    pub title: Option<String>,
    pub project: Option<String>,
    pub clear_project: bool,
    pub env: Option<String>,
    pub tags: Option<Vec<String>>,
    pub clear_tags: bool,
    pub add_tags: Vec<String>,
    pub remove_tags: Vec<String>,
    pub notes: Option<String>,
    pub clear_notes: bool,
    // Login
    pub username: Option<String>,
    pub password: Option<String>,
    pub urls: Option<Vec<String>>,
    pub add_urls: Vec<String>,
    pub clear_urls: bool,
    pub totp: Option<String>,
    pub clear_totp: bool,
    // ApiSecret
    pub value: Option<String>,
    pub env_var: Option<String>,
    pub hosts: Option<Vec<String>>,
    pub add_hosts: Vec<String>,
    pub remove_hosts: Vec<String>,
    pub header_name: Option<String>,
    pub header_prefix: Option<String>,
    pub inject_mode: Option<InjectMode>,
    pub repo: Option<String>,
    pub clear_repos: bool,
    pub risk_tier: Option<RiskTier>,
    // SecureNote
    pub content: Option<String>,
    // EnvBundle
    pub set_secrets: Vec<(String, String)>,
    pub set_public: Vec<(String, String)>,
    pub unset: Vec<String>,
    // SshKey
    pub private_key: Option<String>,
    pub public_key: Option<String>,
    pub algorithm: Option<String>,
    pub passphrase: Option<String>,
    pub clear_passphrase: bool,
}

pub fn normalize_kind_name(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "secret" | "api_secret" | "apisecret" => "api_secret".to_string(),
        "note" | "secure_note" | "securenote" => "secure_note".to_string(),
        "env" | "env_bundle" | "envbundle" => "env_bundle".to_string(),
        "ssh" | "ssh_key" | "sshkey" => "ssh_key".to_string(),
        "file" | "secure_file" | "securefile" => "secure_file".to_string(),
        "oauth" | "oauth_credential" => "oauth_credential".to_string(),
        other => other.to_string(),
    }
}

pub fn matches_project_filter(item_project: Option<&str>, filter: Option<&str>) -> bool {
    let Some(f) = filter.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    if f.eq_ignore_ascii_case("unassigned") || f == "未归类" || f == "__unassigned__" {
        return item_project.is_none();
    }
    item_project
        .map(|p| p.eq_ignore_ascii_case(f))
        .unwrap_or(false)
}

pub fn parse_kv_pair(raw: &str) -> Result<(String, String)> {
    let Some((k, v)) = raw.split_once('=') else {
        bail!("expected KEY=VALUE format, got `{raw}`");
    };
    let key = k.trim().to_string();
    if key.is_empty() {
        bail!("empty environment variable key in `{raw}`");
    }
    Ok((key, v.to_string()))
}

pub fn parse_totp_input(raw: &str) -> Result<TotpConfig> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("TOTP input cannot be empty");
    }
    let entries = veyl_store::totp::parse_otpauth_uri(trimmed).map_err(|e| anyhow::anyhow!(e))?;
    let first = entries
        .into_iter()
        .next()
        .context("no TOTP entry found in input")?;
    let cfg = TotpConfig {
        secret_b32: first.secret_b32,
        digits: first.digits,
        period: first.period,
        algorithm: first.algorithm,
        issuer: first.issuer,
        account: first.account,
    };
    let _ = compute_totp(&cfg)?;
    Ok(cfg)
}

pub fn parse_inject_mode(raw: &str) -> Result<InjectMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "header" => Ok(InjectMode::Header),
        "query" => Ok(InjectMode::Query),
        "basic" => Ok(InjectMode::Basic),
        "env" => Ok(InjectMode::Env),
        other => bail!("unsupported inject_mode `{other}`; expected header, query, basic, or env"),
    }
}

pub fn parse_risk_tier(raw: &str) -> Result<RiskTier> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "low" => Ok(RiskTier::Low),
        "medium" | "med" => Ok(RiskTier::Medium),
        "high" => Ok(RiskTier::High),
        other => bail!("unsupported risk_tier `{other}`; expected low, medium, or high"),
    }
}

pub fn normalize_repo_id(raw: &str) -> Result<String> {
    if raw.contains("://") || raw.contains(':') {
        canonicalize_git_url(raw).context("invalid git repository URL")
    } else {
        Ok(raw.trim().trim_end_matches(".git").to_ascii_lowercase())
    }
}

pub fn generate_cli_password(length: usize, symbols: bool) -> String {
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const DIGIT: &[u8] = b"23456789";
    const SYM: &[u8] = b"!@#$%^&*-_=+";

    let target_len = length.clamp(8, 64);
    let mut rng = rand::thread_rng();
    let mut pool = Vec::new();
    pool.extend_from_slice(LOWER);
    pool.extend_from_slice(UPPER);
    pool.extend_from_slice(DIGIT);
    if symbols {
        pool.extend_from_slice(SYM);
    }

    let mut chars = Vec::with_capacity(target_len);
    chars.push(LOWER[rng.gen_range(0..LOWER.len())]);
    chars.push(UPPER[rng.gen_range(0..UPPER.len())]);
    chars.push(DIGIT[rng.gen_range(0..DIGIT.len())]);
    if symbols {
        chars.push(SYM[rng.gen_range(0..SYM.len())]);
    }
    while chars.len() < target_len {
        chars.push(pool[rng.gen_range(0..pool.len())]);
    }
    for i in (1..chars.len()).rev() {
        let j = rng.gen_range(0..=i);
        chars.swap(i, j);
    }
    String::from_utf8(chars).unwrap_or_default()
}

pub fn infer_ssh_algorithm(public_key: &str, explicit: Option<&str>) -> String {
    if let Some(alg) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return alg.to_string();
    }
    let pk = public_key.trim();
    if pk.starts_with("ssh-ed25519") {
        "ed25519".to_string()
    } else if pk.starts_with("ssh-rsa") {
        "rsa".to_string()
    } else if pk.starts_with("ecdsa-sha2-") {
        "ecdsa".to_string()
    } else {
        "ed25519".to_string()
    }
}

pub fn read_ssh_public_key(
    priv_path: &Path,
    pub_file: Option<&Path>,
    pub_inline: Option<&str>,
) -> Result<String> {
    if let Some(inline) = pub_inline.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(inline.to_string());
    }
    if let Some(p) = pub_file {
        let text = fs::read_to_string(p)
            .with_context(|| format!("failed to read SSH public key file {}", p.display()))?;
        return Ok(text.trim().to_string());
    }
    let auto_pub = Path::new(&format!("{}.pub", priv_path.display())).to_path_buf();
    if auto_pub.is_file() {
        let text = fs::read_to_string(&auto_pub)
            .with_context(|| format!("failed to read {}", auto_pub.display()))?;
        return Ok(text.trim().to_string());
    }
    Ok(String::new())
}

pub fn make_login_payload(
    title: String,
    username: String,
    password: String,
    project: Option<String>,
    urls: Vec<String>,
    totp: Option<&str>,
    tags: Vec<String>,
    notes: Option<String>,
) -> Result<ItemPayload> {
    let clean_title = title.trim().to_string();
    if clean_title.is_empty() {
        bail!("title cannot be empty");
    }
    let uris = urls
        .into_iter()
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
        .map(|uri| LoginUri {
            uri,
            match_mode: UriMatchMode::Domain,
        })
        .collect();
    let totp_cfg = match totp.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(parse_totp_input(raw)?),
        None => None,
    };
    Ok(ItemPayload::Login(LoginPayload {
        title: clean_title,
        project: clean_opt(project.as_deref()),
        tags: clean_vec(tags),
        username,
        password,
        uris,
        totp: totp_cfg,
        notes: clean_opt(notes.as_deref()),
        attachments: vec![],
    }))
}

#[allow(clippy::too_many_arguments)]
pub fn make_api_secret_payload(
    title: String,
    env_var: String,
    value: String,
    hosts: Vec<String>,
    project: Option<String>,
    env: String,
    repo: Option<&str>,
    inject_mode: InjectMode,
    header_name: Option<String>,
    header_prefix: Option<String>,
    risk_tier: RiskTier,
    tags: Vec<String>,
) -> Result<ItemPayload> {
    let clean_title = title.trim().to_string();
    if clean_title.is_empty() {
        bail!("title cannot be empty");
    }
    let clean_var = env_var.trim().to_string();
    if clean_var.is_empty() {
        bail!("env_var cannot be empty");
    }
    let git_repos = match repo.map(str::trim).filter(|s| !s.is_empty()) {
        Some(r) => vec![GitRepoBinding {
            repo_id: normalize_repo_id(r)?,
            branch_env_map: BTreeMap::new(),
            auto_inject_mode: "proxy_placeholder".to_string(),
        }],
        None => vec![],
    };
    let clean_hosts = clean_vec(hosts);
    let clean_env = env.trim();
    let default_hn = match inject_mode {
        InjectMode::Header => Some(
            clean_opt(header_name.as_deref()).unwrap_or_else(|| "Authorization".to_string()),
        ),
        InjectMode::Query => Some(
            clean_opt(header_name.as_deref()).unwrap_or_else(|| "api_key".to_string()),
        ),
        _ => clean_opt(header_name.as_deref()),
    };
    let default_hp = match inject_mode {
        InjectMode::Header => Some(
            header_prefix.unwrap_or_else(|| "Bearer ".to_string()),
        ),
        _ => header_prefix,
    };

    Ok(ItemPayload::ApiSecret(ApiSecretPayload {
        title: clean_title,
        project: clean_opt(project.as_deref()),
        env: if clean_env.is_empty() {
            "dev".to_string()
        } else {
            clean_env.to_string()
        },
        tags: clean_vec(tags),
        value,
        env_var: clean_var,
        inject_mode,
        header_name: default_hn,
        header_prefix: default_hp,
        allowed_hosts: clean_hosts,
        risk_tier,
        expires_at: None,
        previous_value: None,
        rotation_grace_until: None,
        history: vec![],
        git_repos,
        rules: vec![PolicyRule {
            methods: vec!["GET".into(), "POST".into()],
            path_prefix: "/".into(),
            action: PolicyAction::Allow,
            max_ttl_sec: 3600,
            body_constraints: vec![],
        }],
        attachments: vec![],
    }))
}

pub fn make_note_payload(
    title: String,
    markdown: String,
    project: Option<String>,
    tags: Vec<String>,
) -> Result<ItemPayload> {
    let clean_title = title.trim().to_string();
    if clean_title.is_empty() {
        bail!("title cannot be empty");
    }
    Ok(ItemPayload::SecureNote(SecureNotePayload {
        title: clean_title,
        project: clean_opt(project.as_deref()),
        tags: clean_vec(tags),
        markdown,
        custom_fields: vec![],
        attachments: vec![],
    }))
}

pub fn make_env_bundle_payload(
    title: Option<String>,
    project: String,
    env: String,
    repo: Option<&str>,
    secret_pairs: Vec<(String, String)>,
    public_pairs: Vec<(String, String)>,
    tags: Vec<String>,
) -> Result<ItemPayload> {
    let clean_proj = project.trim().to_string();
    if clean_proj.is_empty() {
        bail!("project cannot be empty for env_bundle");
    }
    let clean_env = {
        let e = env.trim();
        if e.is_empty() {
            "dev".to_string()
        } else {
            e.to_string()
        }
    };
    let clean_title = clean_opt(title.as_deref())
        .unwrap_or_else(|| format!("{clean_proj} ({clean_env})"));

    let git_repos = match repo.map(str::trim).filter(|s| !s.is_empty()) {
        Some(r) => vec![GitRepoBinding {
            repo_id: normalize_repo_id(r)?,
            branch_env_map: BTreeMap::new(),
            auto_inject_mode: "proxy_placeholder".to_string(),
        }],
        None => vec![],
    };

    let mut entries: Vec<EnvEntry> = Vec::new();
    for (k, v) in secret_pairs {
        upsert_env_entry(&mut entries, k, v, true);
    }
    for (k, v) in public_pairs {
        upsert_env_entry(&mut entries, k, v, false);
    }

    Ok(ItemPayload::EnvBundle(EnvBundlePayload {
        title: clean_title,
        project: clean_proj,
        env: clean_env,
        tags: clean_vec(tags),
        git_repos,
        entries,
        attachments: vec![],
    }))
}

pub fn make_ssh_key_payload(
    title: String,
    private_key: String,
    public_key: String,
    algorithm: Option<&str>,
    passphrase: Option<String>,
    project: Option<String>,
    tags: Vec<String>,
) -> Result<ItemPayload> {
    let clean_title = title.trim().to_string();
    if clean_title.is_empty() {
        bail!("title cannot be empty");
    }
    if private_key.trim().is_empty() {
        bail!("SSH private key cannot be empty");
    }
    let alg = infer_ssh_algorithm(&public_key, algorithm);
    Ok(ItemPayload::SshKey(SshKeyPayload {
        title: clean_title,
        project: clean_opt(project.as_deref()),
        tags: clean_vec(tags),
        algorithm: alg,
        private_key,
        public_key: public_key.trim().to_string(),
        passphrase: clean_opt(passphrase.as_deref()),
        fingerprint: None,
        source_path: None,
        hosts: vec![],
        notes: None,
        attachments: vec![],
    }))
}

pub fn resolve_item(
    store: &VaultStore,
    id_or_title: &str,
    project_filter: Option<&str>,
    kind_filter: Option<&str>,
    env_filter: Option<&str>,
) -> Result<ResolvedItem> {
    let query_key = id_or_title.trim();
    if query_key.is_empty() {
        bail!("item identifier or title cannot be empty");
    }

    let all_summaries = store.list_summaries(None, None)?;
    if let Some(exact_id) = all_summaries.into_iter().find(|it| it.item_id == query_key) {
        let payload = store.get_item(&exact_id.item_id)?;
        return Ok(ResolvedItem {
            item_id: exact_id.item_id.clone(),
            vault_id: exact_id.vault_id.clone(),
            revision: exact_id.revision,
            summary: exact_id,
            payload,
        });
    }

    let env_clean = clean_opt(env_filter);
    let kind_clean = clean_opt(kind_filter).map(|k| normalize_kind_name(&k));
    let summaries = store.list_summaries(None, env_clean.as_deref())?;
    let filtered: Vec<ItemSummary> = summaries
        .into_iter()
        .filter(|it| matches_project_filter(it.project.as_deref(), project_filter))
        .filter(|it| match kind_clean.as_deref() {
            Some(k) => it.kind.eq_ignore_ascii_case(k),
            None => true,
        })
        .collect();

    let exact_matches: Vec<ItemSummary> = filtered
        .iter()
        .filter(|it| it.title.eq_ignore_ascii_case(query_key))
        .cloned()
        .collect();
    if exact_matches.len() == 1 {
        let s = exact_matches.into_iter().next().unwrap();
        let payload = store.get_item(&s.item_id)?;
        return Ok(ResolvedItem {
            item_id: s.item_id.clone(),
            vault_id: s.vault_id.clone(),
            revision: s.revision,
            summary: s,
            payload,
        });
    } else if exact_matches.len() > 1 {
        bail!(
            "multiple items match title `{query_key}`:\n{}",
            format_ambiguous_candidates(&exact_matches)
        );
    }

    let needle = query_key.to_ascii_lowercase();
    let partial_matches: Vec<ItemSummary> = filtered
        .into_iter()
        .filter(|it| it.title.to_ascii_lowercase().contains(&needle))
        .collect();
    match partial_matches.len() {
        0 => bail!("item not found: `{query_key}`"),
        1 => {
            let s = partial_matches.into_iter().next().unwrap();
            let payload = store.get_item(&s.item_id)?;
            Ok(ResolvedItem {
                item_id: s.item_id.clone(),
                vault_id: s.vault_id.clone(),
                revision: s.revision,
                summary: s,
                payload,
            })
        }
        _ => bail!(
            "multiple items match `{query_key}`:\n{}",
            format_ambiguous_candidates(&partial_matches)
        ),
    }
}

fn format_ambiguous_candidates(candidates: &[ItemSummary]) -> String {
    let mut lines = Vec::with_capacity(candidates.len() + 1);
    for c in candidates {
        lines.push(format!(
            "  {} | {} | {} | project={}",
            c.item_id,
            c.title,
            c.kind,
            c.project.as_deref().unwrap_or("未归类")
        ));
    }
    lines.push("Specify exact item_id or narrow with --project / --kind.".to_string());
    lines.join("\n")
}

pub fn apply_edit_patch(payload: &mut ItemPayload, patch: &EditPatch) -> Result<Vec<&'static str>> {
    validate_patch_for_kind(payload, patch)?;

    let mut changed: Vec<&'static str> = Vec::new();
    let mut record = |field: &'static str| {
        if !changed.contains(&field) {
            changed.push(field);
        }
    };

    if let Some(ref title) = patch.title {
        let clean = title.trim().to_string();
        if clean.is_empty() {
            bail!("title cannot be empty");
        }
        payload.set_title(clean);
        record("title");
    }

    if patch.clear_project {
        match payload {
            ItemPayload::Login(p) => p.project = None,
            ItemPayload::Passkey(p) => p.project = None,
            ItemPayload::ApiSecret(p) => p.project = None,
            ItemPayload::OauthCredential(p) => p.project = None,
            ItemPayload::SshKey(p) => p.project = None,
            ItemPayload::SecureNote(p) => p.project = None,
            ItemPayload::SecureFile(p) => p.project = None,
            ItemPayload::EnvBundle(_) => {
                bail!("env_bundle requires a project; pass --project <name> instead of --clear-project");
            }
        }
        record("project");
    } else if let Some(ref proj) = patch.project {
        let clean = clean_opt(Some(proj.as_str()));
        match payload {
            ItemPayload::Login(p) => p.project = clean,
            ItemPayload::Passkey(p) => p.project = clean,
            ItemPayload::ApiSecret(p) => p.project = clean,
            ItemPayload::OauthCredential(p) => p.project = clean,
            ItemPayload::EnvBundle(p) => {
                let Some(val) = clean else {
                    bail!("env_bundle project cannot be empty");
                };
                p.project = val;
            }
            ItemPayload::SshKey(p) => p.project = clean,
            ItemPayload::SecureNote(p) => p.project = clean,
            ItemPayload::SecureFile(p) => p.project = clean,
        }
        record("project");
    }

    if let Some(ref env) = patch.env {
        let clean = env.trim().to_string();
        if clean.is_empty() {
            bail!("env cannot be empty");
        }
        match payload {
            ItemPayload::ApiSecret(p) => p.env = clean,
            ItemPayload::EnvBundle(p) => p.env = clean,
            ItemPayload::SecureFile(p) => p.env = Some(clean),
            other => bail!("--env is not supported on item kind `{}`", other.kind_name()),
        }
        record("env");
    }

    if patch.clear_tags
        || patch.tags.is_some()
        || !patch.add_tags.is_empty()
        || !patch.remove_tags.is_empty()
    {
        let tags_vec = match payload {
            ItemPayload::Login(p) => &mut p.tags,
            ItemPayload::Passkey(p) => &mut p.tags,
            ItemPayload::ApiSecret(p) => &mut p.tags,
            ItemPayload::EnvBundle(p) => &mut p.tags,
            ItemPayload::SshKey(p) => &mut p.tags,
            ItemPayload::SecureNote(p) => &mut p.tags,
            ItemPayload::SecureFile(p) => &mut p.tags,
            ItemPayload::OauthCredential(_) => {
                bail!("tags are not supported on oauth_credential");
            }
        };
        if patch.clear_tags {
            tags_vec.clear();
        } else if let Some(ref replace) = patch.tags {
            *tags_vec = clean_vec(replace.clone());
        }
        for t in clean_vec(patch.add_tags.clone()) {
            if !tags_vec.iter().any(|existing| existing == &t) {
                tags_vec.push(t);
            }
        }
        if !patch.remove_tags.is_empty() {
            let removals: Vec<String> = clean_vec(patch.remove_tags.clone());
            tags_vec.retain(|t| !removals.iter().any(|r| r == t));
        }
        record("tags");
    }

    if patch.clear_notes {
        match payload {
            ItemPayload::Login(p) => p.notes = None,
            ItemPayload::SecureFile(p) => p.notes = None,
            ItemPayload::SecureNote(_) => {
                bail!("use --content to update secure_note markdown body");
            }
            other => bail!("--clear-notes is not supported on `{}`", other.kind_name()),
        }
        record("notes");
    } else if let Some(ref notes) = patch.notes {
        let clean = clean_opt(Some(notes.as_str()));
        match payload {
            ItemPayload::Login(p) => p.notes = clean,
            ItemPayload::SecureFile(p) => p.notes = clean,
            ItemPayload::SecureNote(_) => {
                bail!("use --content to update secure_note markdown body");
            }
            other => bail!("--notes is not supported on `{}`", other.kind_name()),
        }
        record("notes");
    }

    match payload {
        ItemPayload::Login(l) => {
            if let Some(ref u) = patch.username {
                l.username = u.clone();
                record("username");
            }
            if let Some(ref pw) = patch.password {
                l.password = pw.clone();
                record("password");
            }
            if patch.clear_urls || patch.urls.is_some() || !patch.add_urls.is_empty() {
                if patch.clear_urls {
                    l.uris.clear();
                } else if let Some(ref urls) = patch.urls {
                    l.uris = clean_vec(urls.clone())
                        .into_iter()
                        .map(|uri| LoginUri {
                            uri,
                            match_mode: UriMatchMode::Domain,
                        })
                        .collect();
                }
                for u in clean_vec(patch.add_urls.clone()) {
                    if !l.uris.iter().any(|existing| existing.uri == u) {
                        l.uris.push(LoginUri {
                            uri: u,
                            match_mode: UriMatchMode::Domain,
                        });
                    }
                }
                record("urls");
            }
            if patch.clear_totp {
                l.totp = None;
                record("totp");
            } else if let Some(ref raw) = patch.totp {
                l.totp = Some(parse_totp_input(raw)?);
                record("totp");
            }
        }
        ItemPayload::ApiSecret(sec) => {
            if let Some(ref new_val) = patch.value {
                if !sec.value.is_empty() && sec.value != *new_val {
                    sec.previous_value = Some(sec.value.clone());
                    sec.history.push(SecretHistoryEntry {
                        value: sec.value.clone(),
                        rotated_at: now_unix(),
                    });
                }
                sec.value = new_val.clone();
                record("value");
            }
            if let Some(ref var) = patch.env_var {
                let clean = var.trim().to_string();
                if clean.is_empty() {
                    bail!("env_var cannot be empty");
                }
                sec.env_var = clean;
                record("env_var");
            }
            if patch.hosts.is_some() || !patch.add_hosts.is_empty() || !patch.remove_hosts.is_empty()
            {
                if let Some(ref replace) = patch.hosts {
                    sec.allowed_hosts = clean_vec(replace.clone());
                }
                for h in clean_vec(patch.add_hosts.clone()) {
                    if !sec.allowed_hosts.iter().any(|existing| existing == &h) {
                        sec.allowed_hosts.push(h);
                    }
                }
                if !patch.remove_hosts.is_empty() {
                    let removals = clean_vec(patch.remove_hosts.clone());
                    sec.allowed_hosts.retain(|h| !removals.iter().any(|r| r == h));
                }
                record("allowed_hosts");
            }
            if let Some(ref hn) = patch.header_name {
                sec.header_name = clean_opt(Some(hn.as_str()));
                record("header_name");
            }
            if let Some(ref hp) = patch.header_prefix {
                sec.header_prefix = Some(hp.clone());
                record("header_prefix");
            }
            if let Some(im) = patch.inject_mode {
                sec.inject_mode = im;
                record("inject_mode");
            }
            if patch.clear_repos {
                sec.git_repos.clear();
                record("git_repos");
            } else if let Some(ref repo) = patch.repo {
                let norm = normalize_repo_id(repo)?;
                sec.git_repos = vec![GitRepoBinding {
                    repo_id: norm,
                    branch_env_map: BTreeMap::new(),
                    auto_inject_mode: "proxy_placeholder".to_string(),
                }];
                record("git_repos");
            }
            if let Some(rt) = patch.risk_tier {
                sec.risk_tier = rt;
                record("risk_tier");
            }
        }
        ItemPayload::SecureNote(sn) => {
            if let Some(ref md) = patch.content {
                sn.markdown = md.clone();
                record("content");
            }
        }
        ItemPayload::EnvBundle(eb) => {
            if patch.clear_repos {
                eb.git_repos.clear();
                record("git_repos");
            } else if let Some(ref repo) = patch.repo {
                let norm = normalize_repo_id(repo)?;
                eb.git_repos = vec![GitRepoBinding {
                    repo_id: norm,
                    branch_env_map: BTreeMap::new(),
                    auto_inject_mode: "proxy_placeholder".to_string(),
                }];
                record("git_repos");
            }
            if !patch.set_secrets.is_empty() {
                for (k, v) in &patch.set_secrets {
                    upsert_env_entry(&mut eb.entries, k.clone(), v.clone(), true);
                }
                record("entries");
            }
            if !patch.set_public.is_empty() {
                for (k, v) in &patch.set_public {
                    upsert_env_entry(&mut eb.entries, k.clone(), v.clone(), false);
                }
                record("entries");
            }
            if !patch.unset.is_empty() {
                let removals: Vec<String> = patch
                    .unset
                    .iter()
                    .map(|k| k.trim().to_string())
                    .filter(|k| !k.is_empty())
                    .collect();
                eb.entries
                    .retain(|e| !removals.iter().any(|r| r == &e.key));
                record("entries");
            }
        }
        ItemPayload::SshKey(sk) => {
            if let Some(ref pk) = patch.private_key {
                if pk.trim().is_empty() {
                    bail!("SSH private key cannot be empty");
                }
                sk.private_key = pk.clone();
                record("private_key");
            }
            if let Some(ref pubk) = patch.public_key {
                sk.public_key = pubk.trim().to_string();
                record("public_key");
            }
            if let Some(ref alg) = patch.algorithm {
                let clean = alg.trim().to_string();
                if clean.is_empty() {
                    bail!("SSH algorithm cannot be empty");
                }
                sk.algorithm = clean;
                record("algorithm");
            }
            if patch.clear_passphrase {
                sk.passphrase = None;
                record("passphrase");
            } else if let Some(ref pp) = patch.passphrase {
                sk.passphrase = clean_opt(Some(pp.as_str()));
                record("passphrase");
            }
        }
        ItemPayload::SecureFile(_) | ItemPayload::OauthCredential(_) | ItemPayload::Passkey(_) => {}
    }

    if changed.is_empty() {
        bail!("no changes specified; pass one or more edit flags (see `kuropass edit --help`)");
    }
    Ok(changed)
}

fn validate_patch_for_kind(payload: &ItemPayload, patch: &EditPatch) -> Result<()> {
    let kind = payload.kind_name();
    let has_login_fields = patch.username.is_some()
        || patch.password.is_some()
        || patch.urls.is_some()
        || !patch.add_urls.is_empty()
        || patch.clear_urls
        || patch.totp.is_some()
        || patch.clear_totp;
    if has_login_fields && !matches!(payload, ItemPayload::Login(_)) {
        bail!("login-specific flags (--username, --login-password, --url, --totp) cannot be applied to item kind `{kind}`");
    }

    let has_api_fields = patch.value.is_some()
        || patch.env_var.is_some()
        || patch.hosts.is_some()
        || !patch.add_hosts.is_empty()
        || !patch.remove_hosts.is_empty()
        || patch.header_name.is_some()
        || patch.header_prefix.is_some()
        || patch.inject_mode.is_some()
        || patch.risk_tier.is_some();
    if has_api_fields && !matches!(payload, ItemPayload::ApiSecret(_)) {
        bail!("api_secret-specific flags (--value, --env-var, --hosts, --inject-mode, --risk-tier) cannot be applied to item kind `{kind}`");
    }

    if (patch.repo.is_some() || patch.clear_repos)
        && !matches!(payload, ItemPayload::ApiSecret(_) | ItemPayload::EnvBundle(_))
    {
        bail!("--repo/--clear-repos is only supported on api_secret and env_bundle, not `{kind}`");
    }

    if patch.content.is_some() && !matches!(payload, ItemPayload::SecureNote(_)) {
        bail!("--content/--content-file is only supported on secure_note, not `{kind}`");
    }

    let has_env_fields =
        !patch.set_secrets.is_empty() || !patch.set_public.is_empty() || !patch.unset.is_empty();
    if has_env_fields && !matches!(payload, ItemPayload::EnvBundle(_)) {
        bail!("--set/--set-public/--unset flags are only supported on env_bundle, not `{kind}`");
    }

    let has_ssh_fields = patch.private_key.is_some()
        || patch.public_key.is_some()
        || patch.algorithm.is_some()
        || patch.passphrase.is_some()
        || patch.clear_passphrase;
    if has_ssh_fields && !matches!(payload, ItemPayload::SshKey(_)) {
        bail!("ssh_key-specific flags (--private-key-file, --public-key, --algorithm, --passphrase) cannot be applied to item kind `{kind}`");
    }

    Ok(())
}

pub fn render_item_json(resolved: &ResolvedItem, reveal: bool) -> Value {
    let eff_project = resolved.payload.effective_project();
    let kind = resolved.payload.kind_name();
    match &resolved.payload {
        ItemPayload::Login(l) => {
            let totp_val = match &l.totp {
                Some(cfg) => {
                    let live = compute_totp(cfg).ok();
                    if reveal {
                        json!({
                            "secret_b32": cfg.secret_b32,
                            "digits": cfg.digits,
                            "period": cfg.period,
                            "algorithm": cfg.algorithm,
                            "issuer": cfg.issuer,
                            "account": cfg.account,
                            "code": live.as_ref().map(|(c, _)| c.as_str()),
                            "remaining_sec": live.as_ref().map(|(_, rem)| *rem),
                        })
                    } else {
                        json!({
                            "configured": true,
                            "digits": cfg.digits,
                            "period": cfg.period,
                            "algorithm": cfg.algorithm,
                            "code": live.as_ref().map(|(c, _)| c.as_str()),
                            "remaining_sec": live.as_ref().map(|(_, rem)| *rem),
                        })
                    }
                }
                None => Value::Null,
            };
            json!({
                "item_id": resolved.item_id,
                "vault_id": resolved.vault_id,
                "revision": resolved.revision,
                "kind": kind,
                "title": l.title,
                "project": eff_project,
                "tags": l.tags,
                "username": l.username,
                "password": if reveal { l.password.as_str() } else { MASKED_VALUE },
                "urls": l.uris.iter().map(|u| &u.uri).collect::<Vec<_>>(),
                "totp": totp_val,
                "notes": if reveal {
                    l.notes.clone().map(Value::String).unwrap_or(Value::Null)
                } else {
                    l.notes.as_ref().map(|_| Value::String(MASKED_VALUE.to_string())).unwrap_or(Value::Null)
                },
                "attachments": l.attachments,
                "revealed": reveal,
            })
        }
        ItemPayload::ApiSecret(sec) => json!({
            "item_id": resolved.item_id,
            "vault_id": resolved.vault_id,
            "revision": resolved.revision,
            "kind": kind,
            "title": sec.title,
            "project": eff_project,
            "env": sec.env,
            "tags": sec.tags,
            "env_var": sec.env_var,
            "value": if reveal { sec.value.as_str() } else { MASKED_VALUE },
            "inject_mode": sec.inject_mode,
            "header_name": sec.header_name,
            "header_prefix": sec.header_prefix,
            "allowed_hosts": sec.allowed_hosts,
            "risk_tier": sec.risk_tier,
            "git_repos": sec.git_repos.iter().map(|r| &r.repo_id).collect::<Vec<_>>(),
            "rules_count": sec.rules.len(),
            "previous_value": if reveal {
                sec.previous_value.clone().map(Value::String).unwrap_or(Value::Null)
            } else {
                sec.previous_value.as_ref().map(|_| Value::String(MASKED_VALUE.to_string())).unwrap_or(Value::Null)
            },
            "history_count": sec.history.len(),
            "history": if reveal { json!(sec.history) } else { Value::Null },
            "attachments": sec.attachments,
            "revealed": reveal,
        }),
        ItemPayload::SecureNote(sn) => {
            let cfs: Vec<Value> = sn
                .custom_fields
                .iter()
                .map(|cf| {
                    json!({
                        "label": cf.label,
                        "value": if reveal { cf.value.as_str() } else { MASKED_VALUE },
                        "hidden": cf.hidden,
                    })
                })
                .collect();
            json!({
                "item_id": resolved.item_id,
                "vault_id": resolved.vault_id,
                "revision": resolved.revision,
                "kind": kind,
                "title": sn.title,
                "project": eff_project,
                "tags": sn.tags,
                "markdown": if reveal { sn.markdown.as_str() } else { MASKED_VALUE },
                "custom_fields": cfs,
                "attachments": sn.attachments,
                "revealed": reveal,
            })
        }
        ItemPayload::EnvBundle(eb) => {
            let entries: Vec<Value> = eb
                .entries
                .iter()
                .map(|e| {
                    json!({
                        "key": e.key,
                        "value": if e.secret && !reveal { MASKED_VALUE } else { e.value.as_str() },
                        "secret": e.secret,
                    })
                })
                .collect();
            json!({
                "item_id": resolved.item_id,
                "vault_id": resolved.vault_id,
                "revision": resolved.revision,
                "kind": kind,
                "title": eb.title,
                "project": eb.project,
                "env": eb.env,
                "tags": eb.tags,
                "git_repos": eb.git_repos.iter().map(|r| &r.repo_id).collect::<Vec<_>>(),
                "entries": entries,
                "attachments": eb.attachments,
                "revealed": reveal,
            })
        }
        ItemPayload::SshKey(sk) => json!({
            "item_id": resolved.item_id,
            "vault_id": resolved.vault_id,
            "revision": resolved.revision,
            "kind": kind,
            "title": sk.title,
            "project": eff_project,
            "tags": sk.tags,
            "algorithm": sk.algorithm,
            "public_key": sk.public_key,
            "private_key": if reveal { sk.private_key.as_str() } else { MASKED_VALUE },
            "passphrase": if reveal {
                sk.passphrase.clone().map(Value::String).unwrap_or(Value::Null)
            } else {
                sk.passphrase.as_ref().map(|_| Value::String(MASKED_VALUE.to_string())).unwrap_or(Value::Null)
            },
            "attachments": sk.attachments,
            "revealed": reveal,
        }),
        ItemPayload::SecureFile(sf) => json!({
            "item_id": resolved.item_id,
            "vault_id": resolved.vault_id,
            "revision": resolved.revision,
            "kind": kind,
            "title": sf.title,
            "project": eff_project,
            "env": sf.env,
            "tags": sf.tags,
            "file": sf.file,
            "notes": if reveal {
                sf.notes.clone().map(Value::String).unwrap_or(Value::Null)
            } else {
                sf.notes.as_ref().map(|_| Value::String(MASKED_VALUE.to_string())).unwrap_or(Value::Null)
            },
            "attachments": sf.attachments,
            "revealed": reveal,
        }),
        ItemPayload::OauthCredential(o) => json!({
            "item_id": resolved.item_id,
            "vault_id": resolved.vault_id,
            "revision": resolved.revision,
            "kind": kind,
            "title": o.title,
            "project": eff_project,
            "provider": o.provider,
            "token_url": o.token_url,
            "client_id": o.client_id,
            "scopes": o.scopes,
            "access_token": if reveal { o.access_token.as_str() } else { MASKED_VALUE },
            "refresh_token": if reveal {
                o.refresh_token.clone().map(Value::String).unwrap_or(Value::Null)
            } else {
                o.refresh_token.as_ref().map(|_| Value::String(MASKED_VALUE.to_string())).unwrap_or(Value::Null)
            },
            "expires_at": o.expires_at,
            "allowed_hosts": o.allowed_hosts,
            "git_repos": o.git_repos.iter().map(|r| &r.repo_id).collect::<Vec<_>>(),
            "attachments": o.attachments,
            "revealed": reveal,
        }),
        ItemPayload::Passkey(pk) => json!({
            "item_id": resolved.item_id,
            "vault_id": resolved.vault_id,
            "revision": resolved.revision,
            "kind": kind,
            "title": pk.title,
            "project": eff_project,
            "tags": pk.tags,
            "rp_id": pk.rp_id,
            "rp_name": pk.rp_name,
            "user_name": pk.user_name,
            "credential_id": pk.credential_id,
            "sign_count": pk.sign_count,
            "private_key_pkcs8": if reveal { pk.private_key_pkcs8.as_str() } else { MASKED_VALUE },
            "attachments": pk.attachments,
            "revealed": reveal,
        }),
    }
}

pub fn render_item_text(resolved: &ResolvedItem, reveal: bool) -> String {
    let v = render_item_json(resolved, reveal);
    let mut lines = vec![
        format!("Item ID  : {}", v["item_id"].as_str().unwrap_or("-")),
        format!("Title    : {}", v["title"].as_str().unwrap_or("-")),
        format!("Kind     : {}", v["kind"].as_str().unwrap_or("-")),
        format!(
            "Project  : {}",
            v["project"].as_str().unwrap_or("未归类")
        ),
    ];
    if let Some(env) = v["env"].as_str() {
        lines.push(format!("Env      : {env}"));
    }
    if let Some(tags) = v["tags"].as_array() {
        if !tags.is_empty() {
            let joined: Vec<&str> = tags.iter().filter_map(|t| t.as_str()).collect();
            lines.push(format!("Tags     : {}", joined.join(", ")));
        }
    }

    match &resolved.payload {
        ItemPayload::Login(_) => {
            lines.push(format!("Username : {}", v["username"].as_str().unwrap_or("")));
            lines.push(format!("Password : {}", v["password"].as_str().unwrap_or(MASKED_VALUE)));
            if let Some(urls) = v["urls"].as_array() {
                if !urls.is_empty() {
                    let joined: Vec<&str> = urls.iter().filter_map(|u| u.as_str()).collect();
                    lines.push(format!("URLs     : {}", joined.join(", ")));
                }
            }
            if !v["totp"].is_null() {
                let code = v["totp"]["code"].as_str().unwrap_or("------");
                let rem = v["totp"]["remaining_sec"].as_u64().unwrap_or(0);
                lines.push(format!("TOTP     : {code} ({rem}s remaining)"));
                if reveal {
                    if let Some(s) = v["totp"]["secret_b32"].as_str() {
                        lines.push(format!("TOTP Key : {s}"));
                    }
                }
            }
            if let Some(n) = v["notes"].as_str() {
                lines.push(format!("Notes    : {n}"));
            }
        }
        ItemPayload::ApiSecret(_) => {
            lines.push(format!("Env Var  : {}", v["env_var"].as_str().unwrap_or("")));
            lines.push(format!("Value    : {}", v["value"].as_str().unwrap_or(MASKED_VALUE)));
            lines.push(format!("Hosts    : {}", v["allowed_hosts"]));
            lines.push(format!("Repos    : {}", v["git_repos"]));
            lines.push(format!("Inject   : {}", v["inject_mode"].as_str().unwrap_or("-")));
            if let Some(hn) = v["header_name"].as_str() {
                let hp = v["header_prefix"].as_str().unwrap_or("");
                lines.push(format!("Header   : {hn}: {hp}<secret>"));
            }
        }
        ItemPayload::SecureNote(_) => {
            lines.push(format!("Content  : {}", v["markdown"].as_str().unwrap_or(MASKED_VALUE)));
        }
        ItemPayload::EnvBundle(_) => {
            if let Some(entries) = v["entries"].as_array() {
                lines.push(format!("Entries  : {} variable(s)", entries.len()));
                for e in entries {
                    let k = e["key"].as_str().unwrap_or("");
                    let val = e["value"].as_str().unwrap_or(MASKED_VALUE);
                    let tag = if e["secret"].as_bool().unwrap_or(true) {
                        "secret"
                    } else {
                        "public"
                    };
                    lines.push(format!("  [{tag}] {k}={val}"));
                }
            }
        }
        ItemPayload::SshKey(_) => {
            lines.push(format!("Algo     : {}", v["algorithm"].as_str().unwrap_or("-")));
            lines.push(format!("Public   : {}", v["public_key"].as_str().unwrap_or("")));
            lines.push(format!("Private  : {}", v["private_key"].as_str().unwrap_or(MASKED_VALUE)));
            if !v["passphrase"].is_null() {
                lines.push(format!(
                    "Passphr  : {}",
                    v["passphrase"].as_str().unwrap_or(MASKED_VALUE)
                ));
            }
        }
        ItemPayload::SecureFile(sf) => {
            lines.push(format!(
                "File     : {} ({} bytes, blob_id={})",
                sf.file.file_name, sf.file.size_bytes, sf.file.blob_id
            ));
            if let Some(n) = v["notes"].as_str() {
                lines.push(format!("Notes    : {n}"));
            }
        }
        ItemPayload::OauthCredential(_) => {
            lines.push(format!("Provider : {}", v["provider"].as_str().unwrap_or("-")));
            lines.push(format!("ClientID : {}", v["client_id"].as_str().unwrap_or("-")));
            lines.push(format!(
                "Token    : {}",
                v["access_token"].as_str().unwrap_or(MASKED_VALUE)
            ));
        }
        ItemPayload::Passkey(_) => {
            lines.push(format!("RP ID    : {}", v["rp_id"].as_str().unwrap_or("-")));
            lines.push(format!("User     : {}", v["user_name"].as_str().unwrap_or("-")));
        }
    }

    let atts = resolved.payload.attachments();
    if !atts.is_empty() {
        let names: Vec<String> = atts
            .iter()
            .map(|a| format!("{}:{}", a.blob_id, a.file_name))
            .collect();
        lines.push(format!("Attached : [{}]", names.join(", ")));
    }
    if !reveal {
        lines.push("Hint     : secret fields are masked; pass --reveal to inspect plaintext.".to_string());
    }
    lines.join("\n")
}

pub fn extract_item_field(resolved: &ResolvedItem, field: &str, reveal: bool) -> Result<String> {
    let clean = field.trim();
    if let Some(env_key) = clean
        .strip_prefix("env:")
        .or_else(|| clean.strip_prefix("env."))
    {
        let ItemPayload::EnvBundle(eb) = &resolved.payload else {
            bail!("field `{clean}` is only valid on env_bundle items");
        };
        let entry = eb
            .entries
            .iter()
            .find(|e| e.key == env_key)
            .with_context(|| format!("env key `{env_key}` not found in bundle"))?;
        if entry.secret && !reveal {
            bail!("Pass --reveal to read secret field `{clean}`");
        }
        return Ok(entry.value.clone());
    }

    match clean.to_ascii_lowercase().as_str() {
        "id" | "item_id" => Ok(resolved.item_id.clone()),
        "title" => Ok(resolved.payload.title().to_string()),
        "kind" => Ok(resolved.payload.kind_name().to_string()),
        "project" => Ok(resolved
            .payload
            .effective_project()
            .unwrap_or_else(|| "未归类".to_string())),
        "env" => Ok(resolved.payload.env().unwrap_or("").to_string()),
        "username" => match &resolved.payload {
            ItemPayload::Login(l) => Ok(l.username.clone()),
            ItemPayload::Passkey(p) => Ok(p.user_name.clone()),
            other => bail!("field `username` not available on `{}`", other.kind_name()),
        },
        "password" => {
            let ItemPayload::Login(l) = &resolved.payload else {
                bail!("field `password` is only available on login items");
            };
            if !reveal {
                bail!("Pass --reveal to read secret field `password`");
            }
            Ok(l.password.clone())
        }
        "value" => {
            if !reveal {
                bail!("Pass --reveal to read secret field `value`");
            }
            match &resolved.payload {
                ItemPayload::ApiSecret(sec) => Ok(sec.value.clone()),
                ItemPayload::OauthCredential(o) => Ok(o.access_token.clone()),
                ItemPayload::Login(l) => Ok(l.password.clone()),
                ItemPayload::SecureNote(sn) => Ok(sn.markdown.clone()),
                other => bail!("field `value` not available on `{}`", other.kind_name()),
            }
        }
        "url" | "uri" => {
            let ItemPayload::Login(l) = &resolved.payload else {
                bail!("field `url` is only available on login items");
            };
            Ok(l.uris
                .first()
                .map(|u| u.uri.clone())
                .unwrap_or_default())
        }
        "hosts" | "allowed_hosts" => Ok(resolved.payload.allowed_hosts().join(",")),
        "env_var" => match &resolved.payload {
            ItemPayload::ApiSecret(sec) => Ok(sec.env_var.clone()),
            other => bail!("field `env_var` not available on `{}`", other.kind_name()),
        },
        "public_key" => match &resolved.payload {
            ItemPayload::SshKey(sk) => Ok(sk.public_key.clone()),
            other => bail!("field `public_key` not available on `{}`", other.kind_name()),
        },
        "private_key" => {
            let ItemPayload::SshKey(sk) = &resolved.payload else {
                bail!("field `private_key` is only available on ssh_key items");
            };
            if !reveal {
                bail!("Pass --reveal to read secret field `private_key`");
            }
            Ok(sk.private_key.clone())
        }
        "passphrase" => {
            let ItemPayload::SshKey(sk) = &resolved.payload else {
                bail!("field `passphrase` is only available on ssh_key items");
            };
            if !reveal {
                bail!("Pass --reveal to read secret field `passphrase`");
            }
            Ok(sk.passphrase.clone().unwrap_or_default())
        }
        "totp" => {
            let ItemPayload::Login(l) = &resolved.payload else {
                bail!("field `totp` is only available on login items");
            };
            let cfg = l.totp.as_ref().context("item has no TOTP configured")?;
            let (code, _) = compute_totp(cfg)?;
            Ok(code)
        }
        "totp_secret" => {
            let ItemPayload::Login(l) = &resolved.payload else {
                bail!("field `totp_secret` is only available on login items");
            };
            if !reveal {
                bail!("Pass --reveal to read secret field `totp_secret`");
            }
            let cfg = l.totp.as_ref().context("item has no TOTP configured")?;
            Ok(cfg.secret_b32.clone())
        }
        "notes" => {
            if !reveal {
                bail!("Pass --reveal to read secret field `notes`");
            }
            match &resolved.payload {
                ItemPayload::Login(l) => Ok(l.notes.clone().unwrap_or_default()),
                ItemPayload::SecureFile(sf) => Ok(sf.notes.clone().unwrap_or_default()),
                ItemPayload::SecureNote(sn) => Ok(sn.markdown.clone()),
                other => bail!("field `notes` not available on `{}`", other.kind_name()),
            }
        }
        "markdown" | "content" => {
            if !reveal {
                bail!("Pass --reveal to read secret field `markdown`");
            }
            match &resolved.payload {
                ItemPayload::SecureNote(sn) => Ok(sn.markdown.clone()),
                other => bail!("field `markdown` not available on `{}`", other.kind_name()),
            }
        }
        other => bail!(
            "unknown field `{other}`; supported: id, title, kind, project, env, username, password, value, url, hosts, env_var, public_key, private_key, passphrase, totp, totp_secret, notes, markdown, env:<KEY>"
        ),
    }
}

fn upsert_env_entry(entries: &mut Vec<EnvEntry>, key: String, value: String, secret: bool) {
    if let Some(existing) = entries.iter_mut().find(|e| e.key == key) {
        existing.value = value;
        existing.secret = secret;
    } else {
        entries.push(EnvEntry { key, value, secret });
    }
}

fn clean_opt(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn clean_vec(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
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
    use tempfile::tempdir;

    fn unlocked_test_store() -> (tempfile::TempDir, VaultStore, String) {
        let dir = tempdir().unwrap();
        let db = dir.path().join("item_ops.db");
        let mut store = VaultStore::open(&db).unwrap();
        store
            .init_account("cli@kuropass.com", "CliPass#2026!", "Mac", "macos")
            .unwrap();
        store.lock();
        store.unlock("CliPass#2026!").unwrap();
        let vid = store.default_personal_vault_id().unwrap();
        (dir, store, vid)
    }

    #[test]
    fn add_resolve_get_mask_reveal_and_edit_lifecycle() {
        let (dir, mut store, vid) = unlocked_test_store();

        let login_p = make_login_payload(
            "GitHub Personal".into(),
            "chenzi".into(),
            "GhSecret#2026!".into(),
            Some("core".into()),
            vec!["https://github.com".into()],
            Some("JBSWY3DPEHPK3PXP"),
            vec!["dev".into()],
            Some("backup note".into()),
        )
        .unwrap();
        let login_id = store.put_item(&vid, None, login_p).unwrap();

        let api_p = make_api_secret_payload(
            "OpenAI Key".into(),
            "OPENAI_API_KEY".into(),
            "sk-live-initial-value-111".into(),
            vec!["api.openai.com".into()],
            Some("core".into()),
            "prod".into(),
            Some("github.com/chenzi/kuropass"),
            InjectMode::Header,
            None,
            None,
            RiskTier::High,
            vec!["ai".into()],
        )
        .unwrap();
        let api_id = store.put_item(&vid, None, api_p).unwrap();

        let note_p = make_note_payload(
            "Deploy Checklist".into(),
            "TOP-SECRET-RUNBOOK".into(),
            Some("ops".into()),
            vec![],
        )
        .unwrap();
        let note_id = store.put_item(&vid, None, note_p).unwrap();

        let env_p = make_env_bundle_payload(
            None,
            "ops".into(),
            "staging".into(),
            None,
            vec![("DB_PASS".into(), "pg-secret-999".into())],
            vec![("LOG_LEVEL".into(), "info".into())],
            vec![],
        )
        .unwrap();
        let env_id = store.put_item(&vid, None, env_p).unwrap();

        let key_path = dir.path().join("id_test");
        let pub_path = dir.path().join("id_test.pub");
        fs::write(&key_path, "-----BEGIN OPENSSH PRIVATE KEY-----\nTEST\n-----END OPENSSH PRIVATE KEY-----").unwrap();
        fs::write(&pub_path, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@mac").unwrap();
        let pk = read_ssh_public_key(&key_path, None, None).unwrap();
        let ssh_p = make_ssh_key_payload(
            "Prod Bastion".into(),
            fs::read_to_string(&key_path).unwrap(),
            pk,
            None,
            Some("ssh-passphrase-123".into()),
            Some("ops".into()),
            vec![],
        )
        .unwrap();
        let ssh_id = store.put_item(&vid, None, ssh_p).unwrap();

        // 1. Resolve by exact ID, exact title, and unique substring.
        assert_eq!(
            resolve_item(&store, &login_id, None, None, None)
                .unwrap()
                .item_id,
            login_id
        );
        assert_eq!(
            resolve_item(&store, "openai key", Some("core"), None, None)
                .unwrap()
                .item_id,
            api_id
        );
        assert_eq!(
            resolve_item(&store, "Checklist", None, Some("note"), None)
                .unwrap()
                .item_id,
            note_id
        );
        assert_eq!(
            resolve_item(&store, &ssh_id, None, None, None)
                .unwrap()
                .payload
                .kind_name(),
            "ssh_key"
        );

        // Ambiguity check: add another item containing "GitHub".
        let login2 = make_login_payload(
            "GitHub Work".into(),
            "work".into(),
            "WorkPw#2026!".into(),
            Some("core".into()),
            vec![],
            None,
            vec![],
            None,
        )
        .unwrap();
        store.put_item(&vid, None, login2).unwrap();
        let amb_err = resolve_item(&store, "GitHub", None, None, None)
            .unwrap_err()
            .to_string();
        assert!(amb_err.contains("multiple items match"));

        // 2. Masking vs --reveal & --field checks.
        let r_login = resolve_item(&store, &login_id, None, None, None).unwrap();
        let masked_txt = render_item_text(&r_login, false);
        assert!(!masked_txt.contains("GhSecret#2026!"));
        assert!(!masked_txt.contains("JBSWY3DPEHPK3PXP"));
        assert!(!masked_txt.contains("backup note"));
        assert!(masked_txt.contains(MASKED_VALUE));

        let revealed_json = render_item_json(&r_login, true);
        assert_eq!(revealed_json["password"], "GhSecret#2026!");
        assert_eq!(revealed_json["totp"]["secret_b32"], "JBSWY3DPEHPK3PXP");

        // Live 6-digit TOTP works without --reveal; secret fields require --reveal.
        let totp_code = extract_item_field(&r_login, "totp", false).unwrap();
        assert_eq!(totp_code.len(), 6);
        assert!(extract_item_field(&r_login, "password", false)
            .unwrap_err()
            .to_string()
            .contains("--reveal"));
        assert_eq!(
            extract_item_field(&r_login, "password", true).unwrap(),
            "GhSecret#2026!"
        );

        let r_env = resolve_item(&store, &env_id, None, None, None).unwrap();
        assert_eq!(extract_item_field(&r_env, "env:LOG_LEVEL", false).unwrap(), "info");
        assert!(extract_item_field(&r_env, "env:DB_PASS", false)
            .unwrap_err()
            .to_string()
            .contains("--reveal"));
        assert_eq!(
            extract_item_field(&r_env, "env:DB_PASS", true).unwrap(),
            "pg-secret-999"
        );

        // 3. Edit patch updates partially, preserves API secret history, and rejects wrong kind flags.
        let mut api_payload = r_login.payload.clone();
        let bad_patch = EditPatch {
            value: Some("sk-wrong".into()),
            ..Default::default()
        };
        assert!(apply_edit_patch(&mut api_payload, &bad_patch).is_err());

        let mut r_api = resolve_item(&store, &api_id, None, None, None).unwrap();
        let changed = apply_edit_patch(
            &mut r_api.payload,
            &EditPatch {
                value: Some("sk-live-rotated-222".into()),
                add_hosts: vec!["chat.openai.com".into()],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(changed, vec!["value", "allowed_hosts"]);
        store.put_item(&vid, Some(&api_id), r_api.payload).unwrap();

        let after_api = resolve_item(&store, &api_id, None, None, None).unwrap();
        let ItemPayload::ApiSecret(sec) = after_api.payload else {
            panic!("expected api_secret");
        };
        assert_eq!(sec.value, "sk-live-rotated-222");
        assert_eq!(sec.previous_value.as_deref(), Some("sk-live-initial-value-111"));
        assert_eq!(sec.history.len(), 1);
        assert!(sec.allowed_hosts.contains(&"chat.openai.com".to_string()));
    }
}

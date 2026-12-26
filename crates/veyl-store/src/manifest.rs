use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{ResolvedEnvVar, StoreError};

pub const MANIFEST_FILE_NAME: &str = ".kuropass.toml";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectManifest {
    pub path: PathBuf,
    pub root_dir: PathBuf,
    pub project: String,
    pub default_env: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default)]
    pub required_env: Vec<String>,
    #[serde(default)]
    pub handles: BTreeMap<String, String>,
    #[serde(default)]
    pub files: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct WorkspaceEnvResolution {
    pub vars: Vec<ResolvedEnvVar>,
    pub project: Option<String>,
    pub env: String,
    pub source: String,
    pub manifest_path: Option<PathBuf>,
    pub repo_id: Option<String>,
    pub repo_trusted: bool,
    pub raw_inject_authorized: bool,
    pub missing_required: Vec<String>,
}

/// Discovers the nearest `.kuropass.toml` starting from `start_dir` and walking upward.
/// Stops after checking a Git repository root (`.git` directory or worktree file) so manifests
/// outside the active repository are never accidentally inherited.
pub fn discover_project_manifest(start_dir: &Path) -> Result<Option<ProjectManifest>, StoreError> {
    let base = if start_dir.is_file() {
        start_dir.parent().unwrap_or(start_dir)
    } else {
        start_dir
    };
    let mut cur = fs::canonicalize(base).unwrap_or_else(|_| base.to_path_buf());

    loop {
        let candidate = cur.join(MANIFEST_FILE_NAME);
        if candidate.is_file() {
            let content = fs::read_to_string(&candidate)?;
            let manifest = parse_project_manifest(&content, candidate)?;
            return Ok(Some(manifest));
        }

        if cur.join(".git").exists() {
            return Ok(None);
        }

        match cur.parent() {
            Some(parent) if parent != cur => cur = parent.to_path_buf(),
            _ => return Ok(None),
        }
    }
}

/// Parses a zero-plaintext `.kuropass.toml` manifest file.
pub fn parse_project_manifest(content: &str, path: PathBuf) -> Result<ProjectManifest, StoreError> {
    let clean = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut section = String::new();
    let mut project: Option<String> = None;
    let mut default_env: Option<String> = None;
    let mut repo: Option<String> = None;
    let mut required_env: Vec<String> = Vec::new();
    let mut handles: BTreeMap<String, String> = BTreeMap::new();
    let mut files: BTreeMap<String, String> = BTreeMap::new();

    let mut lines = clean.lines().enumerate().peekable();
    while let Some((idx, raw_line)) = lines.next() {
        let line_no = idx + 1;
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let sec = line[1..line.len() - 1].trim();
            if sec.is_empty() {
                return Err(StoreError::InvalidInput(format!(
                    "{}:{line_no}: empty TOML section header",
                    path.display()
                )));
            }
            section = sec.to_ascii_lowercase();
            continue;
        }

        let Some((k_raw, v_raw)) = line.split_once('=') else {
            return Err(StoreError::InvalidInput(format!(
                "{}:{line_no}: expected `key = value`",
                path.display()
            )));
        };
        let key = unquote_toml_key(k_raw.trim());
        let mut val_buf = v_raw.trim().to_string();

        // Support multiline TOML arrays such as `required = [\n  "A",\n  "B",\n]`
        if val_buf.starts_with('[') && !has_closing_bracket(&val_buf) {
            for (_, cont_raw) in lines.by_ref() {
                let cont = strip_toml_comment(cont_raw).trim();
                if cont.is_empty() {
                    continue;
                }
                val_buf.push(' ');
                val_buf.push_str(cont);
                if has_closing_bracket(&val_buf) {
                    break;
                }
            }
        }

        match section.as_str() {
            "" => match key.as_str() {
                "project" => {
                    let s = parse_toml_string(&val_buf, &path, line_no)?;
                    if !s.trim().is_empty() {
                        project = Some(s.trim().to_string());
                    }
                }
                "default_env" | "env" => {
                    let s = parse_toml_string(&val_buf, &path, line_no)?;
                    if !s.trim().is_empty() {
                        default_env = Some(s.trim().to_string());
                    }
                }
                "repo" => {
                    let s = parse_toml_string(&val_buf, &path, line_no)?;
                    if !s.trim().is_empty() {
                        repo = Some(s.trim().to_string());
                    }
                }
                _ => {}
            },
            "env" => {
                if key == "required" {
                    required_env = parse_toml_string_array(&val_buf, &path, line_no)?;
                }
            }
            "handles" => {
                let s = parse_toml_string(&val_buf, &path, line_no)?;
                if !key.is_empty() && !s.trim().is_empty() {
                    handles.insert(key, s.trim().to_string());
                }
            }
            "files" => {
                let s = parse_toml_string(&val_buf, &path, line_no)?;
                if !key.is_empty() && !s.trim().is_empty() {
                    files.insert(key, s.trim().to_string());
                }
            }
            _ => {}
        }
    }

    let project = project.ok_or_else(|| {
        StoreError::InvalidInput(format!(
            "{}: missing required `project = \"...\"` field",
            path.display()
        ))
    })?;

    let root_dir = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));

    // Deduplicate required env keys while preserving order.
    let mut dedup_req = Vec::with_capacity(required_env.len());
    for k in required_env {
        let trimmed = k.trim();
        if !trimmed.is_empty() && !dedup_req.iter().any(|x| x == trimmed) {
            dedup_req.push(trimmed.to_string());
        }
    }

    Ok(ProjectManifest {
        path,
        root_dir,
        project,
        default_env: default_env.unwrap_or_else(|| "dev".to_string()),
        repo,
        required_env: dedup_req,
        handles,
        files,
    })
}

/// Renders a clean, zero-plaintext `.kuropass.toml` safe to commit into Git.
pub fn render_project_manifest(
    project: &str,
    default_env: &str,
    repo: Option<&str>,
    required_env: &[String],
    handles: &BTreeMap<String, String>,
    files: &BTreeMap<String, String>,
) -> String {
    let mut out = String::new();
    out.push_str("# KuroPass zero-plaintext project manifest (safe to commit to Git)\n");
    out.push_str("# Docs: run `kuropass status`, `kuropass doctor`, or `kuropass run -- <cmd>`\n");
    out.push_str(&format!("project = {}\n", toml_quote(project.trim())));
    out.push_str(&format!(
        "default_env = {}\n",
        toml_quote(if default_env.trim().is_empty() {
            "dev"
        } else {
            default_env.trim()
        })
    ));
    if let Some(r) = repo.map(str::trim).filter(|s| !s.is_empty()) {
        out.push_str(&format!("repo = {}\n", toml_quote(r)));
    }

    if !required_env.is_empty() {
        out.push_str("\n[env]\n");
        let mut sorted: Vec<&str> = required_env
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        sorted.sort();
        sorted.dedup();
        if sorted.len() <= 3 {
            let joined = sorted
                .iter()
                .map(|k| toml_quote(k))
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("required = [{joined}]\n"));
        } else {
            out.push_str("required = [\n");
            for k in sorted {
                out.push_str(&format!("  {},\n", toml_quote(k)));
            }
            out.push_str("]\n");
        }
    }

    if !handles.is_empty() {
        out.push_str("\n[handles]\n");
        for (alias, handle) in handles {
            out.push_str(&format!(
                "{} = {}\n",
                format_toml_key(alias),
                toml_quote(handle)
            ));
        }
    }

    if !files.is_empty() {
        out.push_str("\n[files]\n");
        for (alias, fname) in files {
            out.push_str(&format!(
                "{} = {}\n",
                format_toml_key(alias),
                toml_quote(fname)
            ));
        }
    }

    out
}

fn toml_quote(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn format_toml_key(k: &str) -> String {
    let valid_bare = !k.is_empty()
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if valid_bare {
        k.to_string()
    } else {
        toml_quote(k)
    }
}

fn unquote_toml_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            continue;
        }
        if !in_single && ch == '"' {
            in_double = !in_double;
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = !in_single;
            continue;
        }
        if !in_double && !in_single && ch == '#' {
            return &line[..i];
        }
    }
    line
}

fn has_closing_bracket(s: &str) -> bool {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            continue;
        }
        if !in_single && ch == '"' {
            in_double = !in_double;
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = !in_single;
            continue;
        }
        if !in_double && !in_single && ch == ']' {
            return true;
        }
    }
    false
}

fn parse_toml_string(raw: &str, path: &Path, line_no: usize) -> Result<String, StoreError> {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let mut out = String::with_capacity(s.len() - 2);
        let mut chars = s[1..s.len() - 1].chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return Ok(out);
    }
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return Ok(s[1..s.len() - 1].to_string());
    }
    Err(StoreError::InvalidInput(format!(
        "{}:{line_no}: expected quoted TOML string, got `{s}`",
        path.display()
    )))
}

fn parse_toml_string_array(
    raw: &str,
    path: &Path,
    line_no: usize,
) -> Result<Vec<String>, StoreError> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return Err(StoreError::InvalidInput(format!(
            "{}:{line_no}: expected TOML array `[...]`, got `{trimmed}`",
            path.display()
        )));
    }
    let inner = trimmed[1..trimmed.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }

    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            cur.push(ch);
            escaped = true;
            continue;
        }
        if !in_single && ch == '"' {
            in_double = !in_double;
            cur.push(ch);
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = !in_single;
            cur.push(ch);
            continue;
        }
        if !in_double && !in_single && ch == ',' {
            let piece = cur.trim();
            if !piece.is_empty() {
                items.push(parse_toml_string(piece, path, line_no)?);
            }
            cur.clear();
            continue;
        }
        cur.push(ch);
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        items.push(parse_toml_string(tail, path, line_no)?);
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ApiSecretPayload, EnvBundlePayload, EnvEntry, InjectMode, ItemPayload, RiskTier,
        VaultStore,
    };
    use tempfile::tempdir;

    #[test]
    fn manifest_roundtrip_and_multiline_array() {
        let mut handles = BTreeMap::new();
        handles.insert("deepseek".into(), "deepseek_api_key_dev".into());
        let mut files = BTreeMap::new();
        files.insert("kubeconfig".into(), "cluster-dev.yaml".into());
        let required = vec![
            "DATABASE_URL".into(),
            "JWT_SECRET".into(),
            "REDIS_URL".into(),
            "DEEPSEEK_API_KEY".into(),
        ];

        let rendered = render_project_manifest(
            "AcmeApp",
            "dev",
            Some("github.com/org/acme-app"),
            &required,
            &handles,
            &files,
        );
        let parsed = parse_project_manifest(&rendered, PathBuf::from("/tmp/.kuropass.toml"))
            .expect("rendered manifest must parse cleanly");
        assert_eq!(parsed.project, "AcmeApp");
        assert_eq!(parsed.default_env, "dev");
        assert_eq!(parsed.repo.as_deref(), Some("github.com/org/acme-app"));
        assert_eq!(parsed.required_env.len(), 4);
        assert!(parsed.required_env.contains(&"DATABASE_URL".to_string()));
        assert_eq!(
            parsed.handles.get("deepseek").map(String::as_str),
            Some("deepseek_api_key_dev")
        );
        assert_eq!(
            parsed.files.get("kubeconfig").map(String::as_str),
            Some("cluster-dev.yaml")
        );
    }

    #[test]
    fn discover_manifest_walks_up_and_stops_at_git_root() {
        let dir = tempdir().unwrap();
        // Outer manifest above git repo should NOT be inherited inside repo without its own manifest.
        fs::write(
            dir.path().join(MANIFEST_FILE_NAME),
            "project = \"Outer\"\ndefault_env = \"dev\"\n",
        )
        .unwrap();

        let repo_a = dir.path().join("repo-a");
        fs::create_dir_all(repo_a.join(".git")).unwrap();
        fs::create_dir_all(repo_a.join("apps/api")).unwrap();
        assert!(discover_project_manifest(&repo_a.join("apps/api"))
            .unwrap()
            .is_none());

        // Manifest at repo root IS discovered from nested subdir.
        fs::write(
            repo_a.join(MANIFEST_FILE_NAME),
            "project = \"RepoA\"\ndefault_env = \"staging\"\n",
        )
        .unwrap();
        let found = discover_project_manifest(&repo_a.join("apps/api"))
            .unwrap()
            .expect("should find repo manifest");
        assert_eq!(found.project, "RepoA");
        assert_eq!(found.default_env, "staging");
    }

    #[test]
    fn resolve_workspace_env_supports_manifest_project_and_a2_raw_inject_policy() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let mut store = VaultStore::open(&db_path).unwrap();
        store
            .init_account("dev@example.com", "Strong#Passw0rd!99", "mac", "macos")
            .unwrap();
        let vid = store.default_personal_vault_id().unwrap();

        store
            .put_item(
                &vid,
                None,
                ItemPayload::ApiSecret(ApiSecretPayload {
                    attachments: Vec::new(),
                    title: "OpenAI Dev".into(),
                    project: Some("AlphaApp".into()),
                    env: "dev".into(),
                    env_var: "OPENAI_API_KEY".into(),
                    value: "sk-alpha-dev-123".into(),
                    inject_mode: InjectMode::Header,
                    header_name: Some("Authorization".into()),
                    header_prefix: Some("Bearer ".into()),
                    allowed_hosts: vec!["api.openai.com".into()],
                    rules: Vec::new(),
                    risk_tier: RiskTier::Medium,
                    tags: Vec::new(),
                    git_repos: Vec::new(),
                    expires_at: None,
                    previous_value: None,
                    rotation_grace_until: None,
                    history: Vec::new(),
                }),
            )
            .unwrap();

        store
            .put_item(
                &vid,
                None,
                ItemPayload::EnvBundle(EnvBundlePayload {
                    attachments: Vec::new(),
                    title: "AlphaApp (dev)".into(),
                    project: "AlphaApp".into(),
                    env: "dev".into(),
                    tags: Vec::new(),
                    git_repos: Vec::new(),
                    entries: vec![
                        EnvEntry {
                            key: "DATABASE_URL".into(),
                            value: "postgres://alpha:secret@localhost/db".into(),
                            secret: true,
                        },
                        EnvEntry {
                            key: "APP_ENV".into(),
                            value: "development".into(),
                            secret: false,
                        },
                    ],
                }),
            )
            .unwrap();

        // Prod item must NOT leak unless explicitly requested with env_override == Some("prod")
        store
            .put_item(
                &vid,
                None,
                ItemPayload::EnvBundle(EnvBundlePayload {
                    attachments: Vec::new(),
                    title: "AlphaApp (prod)".into(),
                    project: "AlphaApp".into(),
                    env: "prod".into(),
                    tags: Vec::new(),
                    git_repos: Vec::new(),
                    entries: vec![EnvEntry {
                        key: "PROD_SECRET".into(),
                        value: "prod-only-val".into(),
                        secret: true,
                    }],
                }),
            )
            .unwrap();

        // 1. Workspace with `.kuropass.toml` authorizes raw_inject and computes missing required keys.
        let ws = dir.path().join("alpha-ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(
            ws.join(MANIFEST_FILE_NAME),
            "project = \"AlphaApp\"\ndefault_env = \"dev\"\n[env]\nrequired = [\"DATABASE_URL\", \"MISSING_KEY\"]\n",
        )
        .unwrap();

        let res = store.resolve_workspace_env(&ws, None, None).unwrap();
        assert_eq!(res.project.as_deref(), Some("AlphaApp"));
        assert_eq!(res.source, "manifest");
        assert!(res.raw_inject_authorized);
        assert_eq!(res.missing_required, vec!["MISSING_KEY".to_string()]);
        assert!(res.vars.iter().any(|v| v.key == "OPENAI_API_KEY"));
        assert!(res.vars.iter().any(|v| v.key == "DATABASE_URL"));
        assert!(!res.vars.iter().any(|v| v.key == "PROD_SECRET"));

        // 2. Unbound directory with explicit `--project AlphaApp` resolves vars,
        //    but does NOT authorize passwordless `--raw-inject` (A2 policy).
        let unbound = dir.path().join("other-dir");
        fs::create_dir_all(&unbound).unwrap();
        let res_unbound = store
            .resolve_workspace_env(&unbound, Some("AlphaApp"), None)
            .unwrap();
        assert_eq!(res_unbound.source, "explicit_project");
        assert!(!res_unbound.raw_inject_authorized);
        assert_eq!(res_unbound.vars.len(), 3);

        // 3. Explicit `--env prod` loads prod items.
        let res_prod = store
            .resolve_workspace_env(&ws, None, Some("prod"))
            .unwrap();
        assert!(res_prod.vars.iter().any(|v| v.key == "PROD_SECRET"));
    }
}

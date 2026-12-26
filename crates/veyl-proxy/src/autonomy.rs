use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::Rng;
use serde::Deserialize;
use serde_json::{json, Value};
use veyl_store::{
    canonicalize_git_url, detect_git_workspace, discover_project_manifest,
    import_dotenv_for_project, render_project_manifest, EnvBundlePayload, EnvEntry, GitRepoBinding,
    ItemPayload, VaultType, MANIFEST_FILE_NAME,
};
use zeroize::Zeroizing;

use crate::ProxyState;

#[derive(Debug, Deserialize)]
pub struct OnboardWorkspaceReq {
    pub cwd: String,
    pub project: Option<String>,
    pub env: Option<String>,
    pub env_file: Option<String>,
    #[serde(default = "default_true")]
    pub import_dotenv: bool,
    #[serde(default = "default_true")]
    pub trust: bool,
    #[serde(default = "default_true")]
    pub write_manifest: bool,
    #[serde(default)]
    pub force_manifest: bool,
}

#[derive(Debug, Deserialize)]
pub struct UpdateMetadataReq {
    #[serde(default)]
    pub item_ids: Vec<String>,
    pub project: Option<String>,
    #[serde(default)]
    pub clear_project: bool,
    #[serde(default)]
    pub add_tags: Vec<String>,
    #[serde(default)]
    pub remove_tags: Vec<String>,
    pub repo: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SecretGenSpec {
    pub key: String,
    #[serde(default = "default_true")]
    pub generate: bool,
    /// Optional non-secret public default value (e.g. `PAYMENT_MODE=sandbox` or local sqlite path).
    /// Rejected if the key/value looks like a real secret or contains URL credentials.
    pub public_value: Option<String>,
    /// `"base64url"` (default), `"hex"`, or `"alnum"`.
    pub format: Option<String>,
    /// Random byte count (16..=64, default 32).
    pub bytes: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct GenerateSecretReq {
    pub project: String,
    pub env: Option<String>,
    pub repo: Option<String>,
    #[serde(default)]
    pub entries: Vec<SecretGenSpec>,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub allow_prod: bool,
}

fn default_true() -> bool {
    true
}

impl ProxyState {
    /// Zero-plaintext autonomous workspace onboarding:
    /// optionally encrypts & imports local `.env` files straight from disk into the vault,
    /// TOFU-trusts the Git repo, writes `.kuropass.toml`, and reloads routes — never returning plaintext.
    pub async fn onboard_workspace(
        &self,
        req: OnboardWorkspaceReq,
    ) -> Result<Value, (u16, String)> {
        self.sync_from_store_if_changed().await;
        let Some(ref store_arc) = self.store else {
            return Err((503, "no vault store attached to proxy".into()));
        };

        let target_dir = PathBuf::from(req.cwd.trim());
        if req.cwd.trim().is_empty() || !target_dir.exists() {
            return Err((400, format!("workspace directory does not exist: {}", req.cwd)));
        }
        let target_abs = fs::canonicalize(&target_dir).unwrap_or(target_dir);
        let env_name = req
            .env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("dev")
            .to_string();

        let existing_manifest = discover_project_manifest(&target_abs)
            .map_err(|e| (400, e.to_string()))?;
        let detected_git = detect_git_workspace(&target_abs).ok().flatten();
        let repo_id = detected_git.as_ref().map(|g| g.repo_id.clone());

        let project_name = req
            .project
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| existing_manifest.as_ref().map(|m| m.project.clone()))
            .or_else(|| {
                repo_id
                    .as_deref()
                    .and_then(|r| r.rsplit('/').next())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
            })
            .or_else(|| {
                target_abs
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
            })
            .unwrap_or_else(|| "default-project".to_string());

        let env_files_to_import: Vec<PathBuf> = if !req.import_dotenv {
            Vec::new()
        } else if let Some(ref explicit) = req.env_file {
            let p = PathBuf::from(explicit.trim());
            let resolved = if p.is_absolute() { p } else { target_abs.join(p) };
            if !resolved.is_file() {
                return Err((400, format!("env_file not found: {}", resolved.display())));
            }
            vec![resolved]
        } else {
            let mut auto = Vec::new();
            for cand in [".env", ".env.local"] {
                let p = target_abs.join(cand);
                if p.is_file() {
                    auto.push(p);
                }
            }
            auto
        };

        let mut imported_files: Vec<String> = Vec::new();
        let mut imported_api_secrets = 0usize;
        let mut imported_bundle_entries = 0usize;
        let mut trusted_now = false;
        let mut mutated_store = false;

        let (required_keys, files_map) = {
            let mut guard = store_arc.lock().await;
            if !guard.is_unlocked() {
                return Err((
                    423,
                    "vault is locked; unlock KuroPass App or run `kuropass unlock` first".into(),
                ));
            }
            let _ = guard.reload_in_memory_index();

            if !env_files_to_import.is_empty() {
                let vault_id = guard
                    .default_personal_vault_id()
                    .map_err(|e| (500, e.to_string()))?;
                for path in &env_files_to_import {
                    let content = Zeroizing::new(
                        fs::read_to_string(path)
                            .map_err(|e| (400, format!("failed to read {}: {e}", path.display())))?,
                    );
                    let res = import_dotenv_for_project(
                        &mut guard,
                        &vault_id,
                        &content,
                        &env_name,
                        repo_id.as_deref(),
                        Some(&project_name),
                        &project_name,
                    )
                    .map_err(|e| (500, e.to_string()))?;
                    imported_api_secrets += res.api_secrets.len();
                    imported_bundle_entries += res.bundle_entries;
                    imported_files.push(path.display().to_string());
                    mutated_store = true;
                }
            }

            if req.trust && detected_git.is_some() {
                if guard.trust_workspace(&target_abs, Some(&env_name)).is_ok() {
                    trusted_now = true;
                    mutated_store = true;
                }
            }

            let resolved = guard
                .resolve_project_env(&project_name, Some(&env_name))
                .unwrap_or_default();
            let mut keys: Vec<String> = resolved.into_iter().map(|v| v.key).collect();
            if let Some(ref m) = existing_manifest {
                for rk in &m.required_env {
                    keys.push(rk.clone());
                }
            }
            keys.sort();
            keys.dedup();

            let mut files_map = BTreeMap::new();
            if let Ok(all_items) = guard.all_unlocked_items() {
                for (_id, _vid, _vt, payload) in all_items {
                    if let ItemPayload::SecureFile(sf) = payload {
                        if sf
                            .project
                            .as_deref()
                            .map(|p| p.eq_ignore_ascii_case(&project_name))
                            .unwrap_or(false)
                        {
                            let alias = sf
                                .file
                                .file_name
                                .split('.')
                                .next()
                                .unwrap_or(&sf.file.file_name)
                                .to_ascii_lowercase();
                            files_map.entry(alias).or_insert(sf.file.file_name);
                        }
                    }
                }
            }
            (keys, files_map)
        };

        let manifest_path = target_abs.join(MANIFEST_FILE_NAME);
        let mut manifest_written = false;
        if req.write_manifest && (!manifest_path.exists() || req.force_manifest) {
            let handles = existing_manifest
                .as_ref()
                .map(|m| m.handles.clone())
                .unwrap_or_default();
            let merged_files = if files_map.is_empty() {
                existing_manifest
                    .as_ref()
                    .map(|m| m.files.clone())
                    .unwrap_or_default()
            } else {
                files_map
            };
            let rendered = render_project_manifest(
                &project_name,
                &env_name,
                repo_id.as_deref(),
                &required_keys,
                &handles,
                &merged_files,
            );
            fs::write(&manifest_path, rendered)
                .map_err(|e| (500, format!("failed to write {}: {e}", manifest_path.display())))?;
            manifest_written = true;
        }

        if mutated_store {
            self.sync_from_store().await;
            self.reload_seq.fetch_add(1, Ordering::Relaxed);
        }

        self.record_audit(
            "kuropass-autonomy",
            "autonomy_onboard",
            None,
            None,
            None,
            Some(&target_abs.to_string_lossy()),
            Some(200),
            &format!(
                "project={project_name} env={env_name} imported_api={imported_api_secrets} imported_bundle={imported_bundle_entries} trusted={trusted_now} manifest_written={manifest_written}"
            ),
        )
        .await;

        Ok(json!({
            "ok": true,
            "project": project_name,
            "env": env_name,
            "repo_id": repo_id,
            "manifest_path": manifest_path.display().to_string(),
            "manifest_written": manifest_written,
            "trusted": trusted_now,
            "imported_files": imported_files,
            "imported_api_secrets": imported_api_secrets,
            "imported_bundle_entries": imported_bundle_entries,
            "required_env_keys": required_keys,
        }))
    }

    /// Updates ONLY non-secret organizational metadata (`project`, `tags`, `repo`) on vault items.
    /// Never reads, mutates, or returns any secret values, passwords, or private keys.
    pub async fn update_items_metadata(
        &self,
        req: UpdateMetadataReq,
    ) -> Result<Value, (u16, String)> {
        self.sync_from_store_if_changed().await;
        if req.item_ids.is_empty() {
            return Err((400, "`item_ids` must contain at least one item_id".into()));
        }
        let Some(ref store_arc) = self.store else {
            return Err((503, "no vault store attached to proxy".into()));
        };

        let target_project = if req.clear_project {
            Some(None)
        } else {
            req.project
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| Some(s.to_string()))
        };
        let norm_repo = req
            .repo
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|r| {
                if r.contains("://") || r.contains(':') {
                    canonicalize_git_url(r)
                } else {
                    Some(
                        r.trim_end_matches('/')
                            .trim_end_matches(".git")
                            .to_ascii_lowercase(),
                    )
                }
            });

        let mut updated = Vec::new();
        let mut skipped = Vec::new();

        {
            let mut guard = store_arc.lock().await;
            if !guard.is_unlocked() {
                return Err((
                    423,
                    "vault is locked; unlock KuroPass App or run `kuropass unlock` first".into(),
                ));
            }
            let _ = guard.reload_in_memory_index();
            let all = guard
                .all_unlocked_items()
                .map_err(|e| (500, e.to_string()))?;

            for target_id in &req.item_ids {
                let id_clean = target_id.trim();
                let found = all.iter().find(|(id, _, _, _)| id == id_clean);
                let Some((item_id, vault_id, vault_type, payload_ref)) = found else {
                    skipped.push(json!({ "item_id": id_clean, "reason": "not_found" }));
                    continue;
                };
                if *vault_type == VaultType::SharedIn {
                    skipped.push(json!({
                        "item_id": item_id,
                        "title": payload_ref.title(),
                        "reason": "shared_in_readonly"
                    }));
                    continue;
                }

                let mut payload = payload_ref.clone();
                if let Some(ref proj_opt) = target_project {
                    payload.set_project(proj_opt.clone());
                }
                if !req.add_tags.is_empty() {
                    payload.add_tags(&req.add_tags);
                }
                if !req.remove_tags.is_empty() {
                    payload.remove_tags(&req.remove_tags);
                }
                if let Some(ref rid) = norm_repo {
                    payload.bind_git_repo(rid);
                }

                let title = payload.title().to_string();
                let kind = payload.kind_name().to_string();
                let eff_project = payload.effective_project();
                let tags = payload.tags().to_vec();

                guard
                    .put_item(vault_id, Some(item_id), payload)
                    .map_err(|e| (500, e.to_string()))?;

                updated.push(json!({
                    "item_id": item_id,
                    "title": title,
                    "kind": kind,
                    "project": eff_project,
                    "tags": tags,
                }));
            }
        }

        if !updated.is_empty() {
            self.sync_from_store().await;
            self.reload_seq.fetch_add(1, Ordering::Relaxed);
            self.record_audit(
                "kuropass-autonomy",
                "autonomy_update_metadata",
                None,
                None,
                None,
                None,
                Some(200),
                &format!(
                    "updated={} project={} skipped={}",
                    updated.len(),
                    req.project.as_deref().unwrap_or("-"),
                    skipped.len()
                ),
            )
            .await;
        }

        Ok(json!({
            "ok": true,
            "updated_count": updated.len(),
            "updated": updated,
            "skipped": skipped,
        }))
    }

    /// Generates CSPRNG secret env vars (or stores explicitly public non-secret defaults)
    /// directly inside the encrypted vault without ever returning plaintext values to the caller.
    pub async fn generate_secret_env(
        &self,
        req: GenerateSecretReq,
    ) -> Result<Value, (u16, String)> {
        self.sync_from_store_if_changed().await;
        let project = req.project.trim();
        if project.is_empty() {
            return Err((400, "`project` cannot be empty".into()));
        }
        if req.entries.is_empty() {
            return Err((400, "`entries` must contain at least one env spec".into()));
        }
        let env_name = req
            .env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("dev")
            .to_string();
        if env_name.eq_ignore_ascii_case("prod") && !req.allow_prod {
            return Err((
                403,
                "refusing to auto-generate secrets in `prod` without `allow_prod: true`".into(),
            ));
        }

        let Some(ref store_arc) = self.store else {
            return Err((503, "no vault store attached to proxy".into()));
        };

        let norm_repo = req
            .repo
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|r| {
                if r.contains("://") || r.contains(':') {
                    canonicalize_git_url(r)
                } else {
                    Some(
                        r.trim_end_matches('/')
                            .trim_end_matches(".git")
                            .to_ascii_lowercase(),
                    )
                }
            });

        let mut created_keys: Vec<String> = Vec::new();
        let mut updated_keys: Vec<String> = Vec::new();
        let mut skipped_existing: Vec<String> = Vec::new();

        {
            let mut guard = store_arc.lock().await;
            if !guard.is_unlocked() {
                return Err((
                    423,
                    "vault is locked; unlock KuroPass App or run `kuropass unlock` first".into(),
                ));
            }
            let _ = guard.reload_in_memory_index();
            let vault_id = guard
                .default_personal_vault_id()
                .map_err(|e| (500, e.to_string()))?;
            let existing_items = guard
                .all_unlocked_items()
                .map_err(|e| (500, e.to_string()))?;

            // Collect keys already defined by ApiSecret / EnvBundle in this project+env.
            let existing_project_vars = guard
                .resolve_project_env(project, Some(&env_name))
                .unwrap_or_default();

            let bundle_title = format!("{project} ({env_name})");
            let existing_bundle = existing_items.iter().find_map(|(id, vid, _, payload)| {
                if vid == &vault_id {
                    if let ItemPayload::EnvBundle(b) = payload {
                        if b.project.eq_ignore_ascii_case(project)
                            && b.env.eq_ignore_ascii_case(&env_name)
                        {
                            return Some((id.clone(), b.clone()));
                        }
                    }
                }
                None
            });

            let (bundle_id_opt, mut bundle) = match existing_bundle {
                Some((id, b)) => (Some(id), b),
                None => (
                    None,
                    EnvBundlePayload {
                        attachments: Vec::new(),
                        title: bundle_title,
                        project: project.to_string(),
                        env: env_name.clone(),
                        tags: vec!["auto-managed".into()],
                        git_repos: norm_repo
                            .as_ref()
                            .map(|r| {
                                vec![GitRepoBinding {
                                    repo_id: r.clone(),
                                    branch_env_map: BTreeMap::new(),
                                    auto_inject_mode: "proxy_placeholder".into(),
                                }]
                            })
                            .unwrap_or_default(),
                        entries: Vec::new(),
                    },
                ),
            };

            if let Some(ref rid) = norm_repo {
                if !bundle
                    .git_repos
                    .iter()
                    .any(|g| g.repo_id.eq_ignore_ascii_case(rid))
                {
                    bundle.git_repos.push(GitRepoBinding {
                        repo_id: rid.clone(),
                        branch_env_map: BTreeMap::new(),
                        auto_inject_mode: "proxy_placeholder".into(),
                    });
                }
            }

            for spec in &req.entries {
                let key = spec.key.trim();
                if key.is_empty()
                    || !key
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    return Err((400, format!("invalid env var name `{}`", spec.key)));
                }

                let already_present = existing_project_vars.iter().any(|v| v.key == key)
                    || bundle.entries.iter().any(|e| e.key == key);
                if already_present && !req.overwrite {
                    skipped_existing.push(key.to_string());
                    continue;
                }

                let (value, is_secret) = if let Some(ref pub_val) = spec.public_value {
                    if looks_like_secret_value(key, pub_val) {
                        return Err((
                            400,
                            format!(
                                "`{key}` appears to be a secret credential; omit `public_value` and use `generate: true` (for CSPRNG internal secrets) or have the user add external API keys in KuroPass App"
                            ),
                        ));
                    }
                    (pub_val.clone(), false)
                } else if spec.generate {
                    let bytes = spec.bytes.unwrap_or(32).clamp(16, 64);
                    let fmt = spec.format.as_deref().unwrap_or("base64url");
                    (generate_csprng_secret(fmt, bytes), true)
                } else {
                    return Err((
                        400,
                        format!("entry `{key}` must set either `generate: true` or `public_value`"),
                    ));
                };

                if let Some(pos) = bundle.entries.iter().position(|e| e.key == key) {
                    bundle.entries[pos] = EnvEntry {
                        key: key.to_string(),
                        value,
                        secret: is_secret,
                    };
                    updated_keys.push(key.to_string());
                } else {
                    bundle.entries.push(EnvEntry {
                        key: key.to_string(),
                        value,
                        secret: is_secret,
                    });
                    created_keys.push(key.to_string());
                }
            }

            if !created_keys.is_empty() || !updated_keys.is_empty() {
                guard
                    .put_item(
                        &vault_id,
                        bundle_id_opt.as_deref(),
                        ItemPayload::EnvBundle(bundle),
                    )
                    .map_err(|e| (500, e.to_string()))?;
            }
        }

        if !created_keys.is_empty() || !updated_keys.is_empty() {
            self.sync_from_store().await;
            self.reload_seq.fetch_add(1, Ordering::Relaxed);
            self.record_audit(
                "kuropass-autonomy",
                "autonomy_generate_secret",
                None,
                None,
                None,
                None,
                Some(200),
                &format!(
                    "project={project} env={env_name} created={} updated={} skipped={}",
                    created_keys.len(),
                    updated_keys.len(),
                    skipped_existing.len()
                ),
            )
            .await;
        }

        Ok(json!({
            "ok": true,
            "project": project,
            "env": env_name,
            "created_keys": created_keys,
            "updated_keys": updated_keys,
            "skipped_existing_keys": skipped_existing,
        }))
    }
}

fn generate_csprng_secret(format: &str, byte_len: usize) -> String {
    let mut raw = vec![0u8; byte_len];
    rand::thread_rng().fill(&mut raw[..]);
    match format.to_ascii_lowercase().as_str() {
        "hex" => {
            let mut out = String::with_capacity(byte_len * 2);
            for b in raw {
                out.push_str(&format!("{b:02x}"));
            }
            out
        }
        "alnum" => {
            const ALNUM: &[u8; 62] =
                b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
            let mut rng = rand::thread_rng();
            let mut out = String::with_capacity(byte_len);
            for _ in 0..byte_len {
                out.push(ALNUM[rng.gen_range(0..62)] as char);
            }
            out
        }
        _ => URL_SAFE_NO_PAD.encode(raw),
    }
}

fn looks_like_secret_value(key: &str, value: &str) -> bool {
    let k = key.to_ascii_uppercase();
    // Reject obvious secret keys passed as plaintext `public_value`.
    let secret_key_markers = [
        "SECRET", "API_KEY", "TOKEN", "PASSWORD", "PASSWD", "PRIVATE_KEY", "SIGNING", "WEBHOOK",
    ];
    if secret_key_markers.iter().any(|m| k.contains(m)) {
        return true;
    }
    // Reject URLs containing embedded `user:pass@host` credentials.
    if let Some(pos) = value.find("://") {
        let after = &value[pos + 3..];
        let authority = after.split('/').next().unwrap_or(after);
        if let Some((userinfo, _)) = authority.split_once('@') {
            if userinfo.contains(':') {
                return true;
            }
        }
    }
    // Reject known API token prefixes.
    let v = value.trim();
    v.starts_with("sk-")
        || v.starts_with("sk_")
        || v.starts_with("ghp_")
        || v.starts_with("github_pat_")
        || v.starts_with("xoxb-")
        || v.starts_with("AKIA")
}

/// Helper used by IPC to execute `onboard_workspace` directly over Unix socket.
pub async fn handle_onboard_ipc(state: &Arc<ProxyState>, req: &Value) -> Value {
    let parsed: OnboardWorkspaceReq = match serde_json::from_value(req.clone()) {
        Ok(r) => r,
        Err(e) => return json!({ "ok": false, "error": format!("invalid onboard request: {e}") }),
    };
    match state.onboard_workspace(parsed).await {
        Ok(v) => v,
        Err((_code, msg)) => json!({ "ok": false, "error": msg }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use tokio::sync::Mutex;
    use veyl_store::{LoginPayload, VaultStore};

    #[tokio::test]
    async fn autonomy_onboard_metadata_and_csprng_generation_are_zero_plaintext() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let ws = dir.path().join("my-service");
        fs::create_dir_all(ws.join(".git")).unwrap();
        fs::write(
            ws.join(".git/config"),
            "[remote \"origin\"]\n\turl = https://github.com/acme/my-service.git\n",
        )
        .unwrap();
        fs::write(
            ws.join(".env"),
            "DEEPSEEK_API_KEY=sk-deepseek-ultra-secret-888\nAPP_PORT=8080\n",
        )
        .unwrap();

        let mut store = VaultStore::open(&db_path).unwrap();
        store
            .init_account("owner@example.com", "Strong#Passw0rd!99", "mac", "macos")
            .unwrap();
        let vid = store.default_personal_vault_id().unwrap();
        let login_id = store
            .put_item(
                &vid,
                None,
                ItemPayload::Login(LoginPayload {
                    attachments: Vec::new(),
                    title: "SSH Account · my-service-eu".into(),
                    project: None,
                    tags: Vec::new(),
                    username: "root".into(),
                    password: "NEVER_RETURN_THIS_PASSWORD".into(),
                    uris: Vec::new(),
                    totp: None,
                    notes: None,
                }),
            )
            .unwrap();

        let state = ProxyState::new(Some(Arc::new(Mutex::new(store))), true);
        state.sync_from_store().await;

        // 1. Autonomous onboard imports .env without returning secret values and writes .kuropass.toml
        let ob = state
            .onboard_workspace(OnboardWorkspaceReq {
                cwd: ws.to_string_lossy().to_string(),
                project: Some("MyService".into()),
                env: Some("dev".into()),
                env_file: None,
                import_dotenv: true,
                trust: true,
                write_manifest: true,
                force_manifest: false,
            })
            .await
            .unwrap();
        let ob_str = ob.to_string();
        assert_eq!(ob["ok"], true);
        assert_eq!(ob["imported_api_secrets"], 1);
        assert_eq!(ob["imported_bundle_entries"], 1);
        assert_eq!(ob["manifest_written"], true);
        assert_eq!(ob["trusted"], true);
        assert!(!ob_str.contains("sk-deepseek-ultra-secret-888"));
        assert!(ws.join(MANIFEST_FILE_NAME).is_file());

        // 2. Autonomous metadata assignment classifies login without exposing password
        let md = state
            .update_items_metadata(UpdateMetadataReq {
                item_ids: vec![login_id.clone()],
                project: Some("MyService".into()),
                clear_project: false,
                add_tags: vec!["infra".into()],
                remove_tags: Vec::new(),
                repo: None,
            })
            .await
            .unwrap();
        assert_eq!(md["updated_count"], 1);
        assert_eq!(md["updated"][0]["project"], "MyService");
        assert!(!md.to_string().contains("NEVER_RETURN_THIS_PASSWORD"));

        // 3. Autonomous CSPRNG secret + public default generation (zero plaintext, idempotent)
        let gen = state
            .generate_secret_env(GenerateSecretReq {
                project: "MyService".into(),
                env: Some("dev".into()),
                repo: None,
                entries: vec![
                    SecretGenSpec {
                        key: "JWT_SECRET_KEY".into(),
                        generate: true,
                        public_value: None,
                        format: Some("base64url".into()),
                        bytes: Some(32),
                    },
                    SecretGenSpec {
                        key: "PAYMENT_MODE".into(),
                        generate: false,
                        public_value: Some("sandbox".into()),
                        format: None,
                        bytes: None,
                    },
                ],
                overwrite: false,
                allow_prod: false,
            })
            .await
            .unwrap();
        assert_eq!(gen["created_keys"], json!(["JWT_SECRET_KEY", "PAYMENT_MODE"]));

        // Re-running without overwrite skips existing keys safely
        let gen2 = state
            .generate_secret_env(GenerateSecretReq {
                project: "MyService".into(),
                env: Some("dev".into()),
                repo: None,
                entries: vec![SecretGenSpec {
                    key: "JWT_SECRET_KEY".into(),
                    generate: true,
                    public_value: None,
                    format: None,
                    bytes: None,
                }],
                overwrite: false,
                allow_prod: false,
            })
            .await
            .unwrap();
        assert_eq!(gen2["skipped_existing_keys"], json!(["JWT_SECRET_KEY"]));

        // Passing a secret key via public_value must be rejected
        let bad = state
            .generate_secret_env(GenerateSecretReq {
                project: "MyService".into(),
                env: Some("dev".into()),
                repo: None,
                entries: vec![SecretGenSpec {
                    key: "STRIPE_API_KEY".into(),
                    generate: false,
                    public_value: Some("sk_live_fake".into()),
                    format: None,
                    bytes: None,
                }],
                overwrite: false,
                allow_prod: false,
            })
            .await;
        assert!(bad.is_err());

        // Prod generation blocked unless allow_prod: true
        let prod_blocked = state
            .generate_secret_env(GenerateSecretReq {
                project: "MyService".into(),
                env: Some("prod".into()),
                repo: None,
                entries: vec![SecretGenSpec {
                    key: "JWT_SECRET_KEY".into(),
                    generate: true,
                    public_value: None,
                    format: None,
                    bytes: None,
                }],
                overwrite: false,
                allow_prod: false,
            })
            .await;
        assert!(prod_blocked.is_err());

        // Verify generated secret actually exists in resolved project env
        let ctx = state
            .project_context_metadata(Some(&ws.to_string_lossy()), None, None)
            .await;
        let keys: Vec<&str> = ctx["env_keys"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v["key"].as_str())
            .collect();
        assert!(keys.contains(&"DEEPSEEK_API_KEY"));
        assert!(keys.contains(&"JWT_SECRET_KEY"));
        assert!(keys.contains(&"PAYMENT_MODE"));
        assert_eq!(ctx["logins"].as_array().unwrap().len(), 1);
    }
}

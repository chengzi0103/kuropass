use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use rand::Rng;
use serde_json::{json, Value};

use crate::ProxyState;

/// Default per-user Unix IPC socket path shared by `kuropassd` and `KuroPass.app`.
pub fn default_ipc_sock_path() -> PathBuf {
    #[cfg(unix)]
    if let Some(home) = dirs::home_dir() {
        return home.join(".kuropass").join("kuropassd.sock");
    }
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("kuropass")
        .join("kuropassd.sock")
}

/// Handles local IPC commands shared by both `kuropassd` and the desktop `KuroPass.app` embedded daemon.
/// Returns `None` when the command should be handled by the outer daemon (e.g. `unlock`, `lock`, `mcp_rpc`).
pub async fn handle_shared_ipc_request(
    state: &Arc<ProxyState>,
    proxy_base_url: &str,
    db_path: Option<&Path>,
    req: &Value,
) -> Option<Value> {
    match req["cmd"].as_str() {
        Some("status") => Some(handle_status_ipc(state, proxy_base_url, db_path).await),
        Some("reload") => {
            let routes = state.sync_from_store().await;
            let unlocked = state.is_vault_unlocked().await;
            Some(json!({
                "ok": true,
                "source": state.source_label(),
                "unlocked": unlocked,
                "routes": routes,
            }))
        }
        Some("hook_env") => Some(handle_hook_env_ipc(state, proxy_base_url, req).await),
        Some("resolve_run_env") => {
            Some(handle_resolve_run_env_ipc(state, proxy_base_url, req).await)
        }
        Some("audit_run") => Some(handle_audit_run_ipc(state, req).await),
        Some("project_context") => {
            let cwd = req["cwd"].as_str();
            let project = req["project"].as_str();
            let env = req["env"].as_str();
            let ctx = state.project_context_metadata(cwd, project, env).await;
            Some(json!({
                "ok": true,
                "context": ctx,
            }))
        }
        Some("onboard_workspace") => Some(crate::autonomy::handle_onboard_ipc(state, req).await),
        _ => None,
    }
}

async fn handle_status_ipc(
    state: &Arc<ProxyState>,
    proxy_base_url: &str,
    db_path: Option<&Path>,
) -> Value {
    state.sync_from_store_if_changed().await;
    let (initialized, unlocked, email) = match state.store {
        Some(ref store_arc) => {
            let g = store_arc.lock().await;
            (
                g.is_initialized().unwrap_or(false),
                g.is_unlocked(),
                g.account_email().ok(),
            )
        }
        None => (false, false, None),
    };
    let routes = state.routes.read().await.len();
    let active_leases = state.placeholders.read().await.len();
    let pending_approvals = state.pending_approvals_count().await;
    let total_requests = state.total_requests.load(Ordering::Relaxed);
    let blocked_exfils = state.blocked_exfils.load(Ordering::Relaxed);
    json!({
        "ok": true,
        "source": state.source_label(),
        "initialized": initialized,
        "unlocked": unlocked,
        "email": email,
        "routes": routes,
        "active_leases": active_leases,
        "pending_approvals": pending_approvals,
        "total_requests": total_requests,
        "blocked_exfils": blocked_exfils,
        "proxy_base_url": proxy_base_url,
        "db_path": db_path.map(|p| p.to_string_lossy().to_string()),
        "pid": std::process::id(),
    })
}

async fn handle_hook_env_ipc(
    state: &Arc<ProxyState>,
    proxy_base_url: &str,
    req: &Value,
) -> Value {
    state.sync_from_store_if_changed().await;
    if !state.is_vault_unlocked().await {
        return json!({
            "ok": false,
            "locked": true,
            "error": "vault locked"
        });
    }
    let Some(dir_str) = req["dir"].as_str() else {
        return json!({ "ok": false, "error": "missing `dir`" });
    };
    let project_opt = req["project"].as_str();
    let env_opt = req["env"].as_str();
    let proxy_connect = req["proxy_connect"].as_bool().unwrap_or(false);

    let Some(ref store_arc) = state.store else {
        return json!({ "ok": false, "error": "no vault store attached" });
    };

    let resolution = {
        let g = store_arc.lock().await;
        match g.resolve_workspace_env(Path::new(dir_str), project_opt, env_opt) {
            Ok(r) => r,
            Err(veyl_store::StoreError::UntrustedWorkspace(_)) => {
                // Shell prompts enter arbitrary directories; silently emit zero exports when unbound.
                return json!({
                    "ok": true,
                    "bound": false,
                    "exports": [],
                });
            }
            Err(e) => return json!({ "ok": false, "error": e.to_string() }),
        }
    };

    let (exports, _non_http_masked) = build_placeholder_exports(
        state,
        &resolution.vars,
        proxy_base_url,
        proxy_connect,
    )
    .await;

    json!({
        "ok": true,
        "bound": true,
        "project": resolution.project,
        "env": resolution.env,
        "source": resolution.source,
        "missing_required": resolution.missing_required,
        "exports": exports,
    })
}

async fn handle_resolve_run_env_ipc(
    state: &Arc<ProxyState>,
    proxy_base_url: &str,
    req: &Value,
) -> Value {
    state.sync_from_store_if_changed().await;
    if !state.is_vault_unlocked().await {
        return json!({
            "ok": false,
            "locked": true,
            "error": "vault locked; unlock KuroPass App or run `kuropass unlock`"
        });
    }
    let dir_str = req["dir"].as_str().unwrap_or(".");
    let project_opt = req["project"].as_str();
    let env_opt = req["env"].as_str();
    let raw_inject = req["raw_inject"].as_bool().unwrap_or(false);
    let proxy_connect = req["proxy_connect"].as_bool().unwrap_or(false);

    let Some(ref store_arc) = state.store else {
        return json!({ "ok": false, "error": "no vault store attached" });
    };

    let resolution = {
        let g = store_arc.lock().await;
        match g.resolve_workspace_env(Path::new(dir_str), project_opt, env_opt) {
            Ok(r) => r,
            Err(e) => return json!({ "ok": false, "error": e.to_string() }),
        }
    };

    if raw_inject {
        // Security Policy A2: passwordless `--raw-inject` over local IPC is only permitted when
        // the directory is bound to the target project via `.kuropass.toml` or `kuropass trust`.
        if !resolution.raw_inject_authorized {
            state
                .record_audit(
                    "kuropass-cli",
                    "run_raw_inject_denied",
                    None,
                    None,
                    None,
                    Some(dir_str),
                    Some(403),
                    &format!(
                        "project={} source={}",
                        resolution.project.as_deref().unwrap_or("-"),
                        resolution.source
                    ),
                )
                .await;
            return json!({
                "ok": false,
                "denied": true,
                "error": format!(
                    "`--raw-inject` blocked by A2 policy: `{dir_str}` is not bound to project `{}` via `.kuropass.toml` or `kuropass trust`. Run `kuropass project onboard` or `kuropass trust` in the project directory, or omit `--raw-inject` for placeholder proxy mode.",
                    resolution.project.as_deref().unwrap_or("unknown")
                )
            });
        }

        let exports: Vec<(String, String)> = resolution
            .vars
            .iter()
            .map(|v| (v.key.clone(), v.value.clone()))
            .collect();
        let redactor_seeds: Vec<(String, String)> = resolution
            .vars
            .iter()
            .filter(|v| v.is_secret)
            .map(|v| (v.handle.clone(), v.value.clone()))
            .collect();

        state
            .record_audit(
                "kuropass-cli",
                "run_raw_inject_ipc",
                None,
                None,
                None,
                Some(dir_str),
                Some(200),
                &format!(
                    "project={} env={} source={} vars={}",
                    resolution.project.as_deref().unwrap_or("-"),
                    resolution.env,
                    resolution.source,
                    exports.len()
                ),
            )
            .await;

        return json!({
            "ok": true,
            "mode": "raw_inject",
            "project": resolution.project,
            "env": resolution.env,
            "source": resolution.source,
            "daemon_source": state.source_label(),
            "manifest_path": resolution.manifest_path.map(|p| p.to_string_lossy().to_string()),
            "missing_required": resolution.missing_required,
            "var_count": resolution.vars.len(),
            "exports": exports,
            "redactor_seeds": redactor_seeds,
            "non_http_masked": [],
        });
    }

    // Default placeholder-proxy mode: zero plaintext secrets ever cross the IPC socket.
    let (exports, non_http_masked) = build_placeholder_exports(
        state,
        &resolution.vars,
        proxy_base_url,
        proxy_connect,
    )
    .await;

    json!({
        "ok": true,
        "mode": "placeholder_proxy",
        "project": resolution.project,
        "env": resolution.env,
        "source": resolution.source,
        "daemon_source": state.source_label(),
        "manifest_path": resolution.manifest_path.map(|p| p.to_string_lossy().to_string()),
        "missing_required": resolution.missing_required,
        "var_count": resolution.vars.len(),
        "exports": exports,
        "redactor_seeds": [],
        "non_http_masked": non_http_masked,
    })
}

async fn handle_audit_run_ipc(state: &Arc<ProxyState>, req: &Value) -> Value {
    let actor = req["actor"].as_str().unwrap_or("kuropass-run");
    let raw_inject = req["raw_inject"].as_bool().unwrap_or(false);
    let redactions = req["redactions"].as_u64().unwrap_or(0);
    let var_count = req["var_count"].as_u64().unwrap_or(0);
    let exit_code = req["exit_code"].as_i64();
    let project = req["project"].as_str().unwrap_or("-");
    let event_type = if redactions > 0 {
        "redacted_output"
    } else {
        "run_exec"
    };
    state
        .record_audit(
            actor,
            event_type,
            None,
            None,
            None,
            None,
            exit_code,
            &format!(
                "project={project} raw_inject={raw_inject} redactions={redactions} var_count={var_count}"
            ),
        )
        .await;
    json!({ "ok": true })
}

async fn build_placeholder_exports(
    state: &Arc<ProxyState>,
    vars: &[veyl_store::ResolvedEnvVar],
    proxy_base_url: &str,
    proxy_connect: bool,
) -> (Vec<(String, String)>, Vec<String>) {
    let clean_proxy = proxy_base_url.trim().trim_end_matches('/').to_string();
    let mut explicit_keys: HashSet<String> = vars.iter().map(|v| v.key.clone()).collect();
    let mut exports: Vec<(String, String)> = Vec::with_capacity(vars.len() * 2 + 12);
    let mut non_http_masked: Vec<String> = Vec::new();

    for v in vars {
        if !v.is_secret {
            exports.push((v.key.clone(), v.value.clone()));
            continue;
        }
        if v.allowed_hosts.is_empty() {
            non_http_masked.push(v.key.clone());
            exports.push((v.key.clone(), make_placeholder()));
            continue;
        }
        if let Some(lease) = state.mint_lease_by_item_id(&v.item_id, 3600).await {
            exports.push((v.key.clone(), lease.placeholder));
            let route_url = format!("{clean_proxy}/r/{}", lease.route_alias);
            exports.push((format!("KUROPASS_ROUTE_{}", v.key), route_url.clone()));
            if !proxy_connect {
                match v.key.as_str() {
                    "OPENAI_API_KEY" => push_export_if_unset(
                        &mut exports,
                        &mut explicit_keys,
                        "OPENAI_BASE_URL",
                        format!("{route_url}/v1"),
                    ),
                    "DEEPSEEK_API_KEY" => push_export_if_unset(
                        &mut exports,
                        &mut explicit_keys,
                        "DEEPSEEK_BASE_URL",
                        route_url,
                    ),
                    "ANTHROPIC_API_KEY" => push_export_if_unset(
                        &mut exports,
                        &mut explicit_keys,
                        "ANTHROPIC_BASE_URL",
                        route_url,
                    ),
                    "GITHUB_TOKEN" | "GH_TOKEN" => push_export_if_unset(
                        &mut exports,
                        &mut explicit_keys,
                        "GITHUB_API_URL",
                        route_url,
                    ),
                    _ => {}
                }
            }
        } else {
            exports.push((v.key.clone(), make_placeholder()));
        }
    }

    push_export_if_unset(
        &mut exports,
        &mut explicit_keys,
        "KUROPASS_PROXY_URL",
        clean_proxy.clone(),
    );

    if proxy_connect {
        let (mut ca_cert_path, mut ca_bundle_path) = {
            let guard = state.local_ca.read().await;
            match guard.as_ref() {
                Some(ca) => (
                    Some(ca.cert_path().display().to_string()),
                    Some(ca.bundle_path().display().to_string()),
                ),
                None => (None, None),
            }
        };
        let default_dir = crate::default_ca_dir();
        if ca_cert_path.is_none() {
            let p = default_dir.join("kuropass-root-ca.pem");
            if p.is_file() {
                ca_cert_path = Some(p.display().to_string());
            }
        }
        if ca_bundle_path.is_none() {
            let p = default_dir.join("kuropass-ca-bundle.pem");
            if p.is_file() {
                ca_bundle_path = Some(p.display().to_string());
            }
        }

        let mut no_proxy_list = vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "::1".to_string(),
        ];
        no_proxy_list.retain(|candidate| {
            !vars.iter().any(|v| {
                v.allowed_hosts
                    .iter()
                    .any(|h| host_only_lower(h) == *candidate)
            })
        });
        let no_proxy_val = no_proxy_list.join(",");

        push_export_if_unset(&mut exports, &mut explicit_keys, "HTTPS_PROXY", clean_proxy.clone());
        push_export_if_unset(&mut exports, &mut explicit_keys, "HTTP_PROXY", clean_proxy.clone());
        push_export_if_unset(&mut exports, &mut explicit_keys, "https_proxy", clean_proxy.clone());
        push_export_if_unset(&mut exports, &mut explicit_keys, "http_proxy", clean_proxy);
        push_export_if_unset(&mut exports, &mut explicit_keys, "NO_PROXY", no_proxy_val.clone());
        push_export_if_unset(&mut exports, &mut explicit_keys, "no_proxy", no_proxy_val);
        push_export_if_unset(
            &mut exports,
            &mut explicit_keys,
            "NODE_USE_ENV_PROXY",
            "1".to_string(),
        );
        if let Some(cert_p) = ca_cert_path {
            push_export_if_unset(
                &mut exports,
                &mut explicit_keys,
                "NODE_EXTRA_CA_CERTS",
                cert_p,
            );
        }
        if let Some(bundle_p) = ca_bundle_path {
            push_export_if_unset(
                &mut exports,
                &mut explicit_keys,
                "SSL_CERT_FILE",
                bundle_p.clone(),
            );
            push_export_if_unset(
                &mut exports,
                &mut explicit_keys,
                "REQUESTS_CA_BUNDLE",
                bundle_p.clone(),
            );
            push_export_if_unset(&mut exports, &mut explicit_keys, "CURL_CA_BUNDLE", bundle_p);
        }
    }

    (exports, non_http_masked)
}

fn push_export_if_unset(
    exports: &mut Vec<(String, String)>,
    explicit_keys: &mut HashSet<String>,
    key: &str,
    val: String,
) {
    if explicit_keys.insert(key.to_string()) {
        exports.push((key.to_string(), val));
    }
}

fn host_only_lower(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let after = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(&trimmed);
    let auth = after.split('/').next().unwrap_or(after);
    if auth.starts_with('[') {
        auth.find(']')
            .map(|i| &auth[1..i])
            .unwrap_or(auth)
            .to_string()
    } else {
        auth.split(':').next().unwrap_or(auth).trim().to_string()
    }
}

fn make_placeholder() -> String {
    const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut rng = rand::thread_rng();
    let mut out = String::from("veyl_ph_");
    for _ in 0..32 {
        out.push(BASE62[rng.gen_range(0..62)] as char);
    }
    out
}

/// Runs a same-UID `0600` Unix IPC server for the desktop app's embedded daemon until `shutdown_rx` fires.
#[cfg(unix)]
pub async fn serve_local_ipc_with_shutdown(
    sock_path: PathBuf,
    state: Arc<ProxyState>,
    proxy_base_url: String,
    db_path: Option<PathBuf>,
    mut shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) -> std::io::Result<()> {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};

    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }

    // Do not hijack a live external `kuropassd` socket.
    if sock_path.exists() {
        if UnixStream::connect(&sock_path).await.is_ok() {
            return Ok(());
        }
        let _ = fs::remove_file(&sock_path);
    }

    let listener = UnixListener::bind(&sock_path)?;
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
    let meta = fs::metadata(&sock_path)?;
    let owner_uid = meta.uid();
    let bound_ino = meta.ino();

    loop {
        tokio::select! {
            _ = &mut shutdown_rx => {
                break;
            }
            accepted = listener.accept() => {
                let (stream, _) = match accepted {
                    Ok(v) => v,
                    Err(_) => break,
                };
                let Ok(cred) = stream.peer_cred() else {
                    continue;
                };
                if cred.uid() != owner_uid {
                    continue;
                }
                let st = state.clone();
                let proxy_url = proxy_base_url.clone();
                let db_opt = db_path.clone();
                tokio::spawn(async move {
                    let (read_half, mut write_half) = stream.into_split();
                    let mut lines = BufReader::new(read_half).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let req: Value = serde_json::from_str(&line).unwrap_or_else(|_| json!({}));
                        let resp = match handle_shared_ipc_request(
                            &st,
                            &proxy_url,
                            db_opt.as_deref(),
                            &req,
                        )
                        .await
                        {
                            Some(v) => v,
                            None => json!({ "ok": false, "error": "unsupported ipc cmd on embedded daemon" }),
                        };
                        if write_half.write_all(format!("{resp}\n").as_bytes()).await.is_err() {
                            break;
                        }
                        if write_half.flush().await.is_err() {
                            break;
                        }
                    }
                });
            }
        }
    }

    // Only remove the socket file if it is still the inode we created.
    if let Ok(cur_meta) = fs::metadata(&sock_path) {
        if cur_meta.ino() == bound_ino {
            let _ = fs::remove_file(&sock_path);
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;
    use tokio::sync::{oneshot, Mutex};
    use veyl_store::{
        ApiSecretPayload, EnvBundlePayload, EnvEntry, InjectMode, ItemPayload, RiskTier,
        VaultStore, MANIFEST_FILE_NAME,
    };

    async fn roundtrip(sock: &Path, req: Value) -> Value {
        let mut s = UnixStream::connect(sock).await.unwrap();
        s.write_all(format!("{req}\n").as_bytes()).await.unwrap();
        s.flush().await.unwrap();
        let mut r = BufReader::new(s);
        let mut line = String::new();
        r.read_line(&mut line).await.unwrap();
        serde_json::from_str(&line).unwrap()
    }

    #[tokio::test]
    async fn embedded_ipc_serves_status_placeholder_and_enforces_a2_raw_inject() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let sock_path = dir.path().join("kuropassd.sock");

        let mut store = VaultStore::open(&db_path).unwrap();
        store
            .init_account("owner@example.com", "Strong#Passw0rd!99", "mac", "macos")
            .unwrap();
        let vid = store.default_personal_vault_id().unwrap();
        store
            .put_item(
                &vid,
                None,
                ItemPayload::ApiSecret(ApiSecretPayload {
                    attachments: Vec::new(),
                    title: "DeepSeek Dev".into(),
                    project: Some("DemoProj".into()),
                    env: "dev".into(),
                    env_var: "DEEPSEEK_API_KEY".into(),
                    value: "sk-deepseek-real-secret-999".into(),
                    inject_mode: InjectMode::Header,
                    header_name: Some("Authorization".into()),
                    header_prefix: Some("Bearer ".into()),
                    allowed_hosts: vec!["api.deepseek.com".into()],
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
                    title: "DemoProj (dev)".into(),
                    project: "DemoProj".into(),
                    env: "dev".into(),
                    tags: Vec::new(),
                    git_repos: Vec::new(),
                    entries: vec![EnvEntry {
                        key: "DATABASE_URL".into(),
                        value: "postgres://user:supersecret@localhost/demo".into(),
                        secret: true,
                    }],
                }),
            )
            .unwrap();

        let store_arc = Arc::new(Mutex::new(store));
        let state = ProxyState::new(Some(store_arc), true);
        state.set_source_label("kuropass-app");
        state.sync_from_store().await;

        let (tx, rx) = oneshot::channel();
        let srv_sock = sock_path.clone();
        let srv_state = state.clone();
        let handle = tokio::spawn(async move {
            let _ = serve_local_ipc_with_shutdown(
                srv_sock,
                srv_state,
                "http://127.0.0.1:4789".into(),
                Some(db_path),
                rx,
            )
            .await;
        });

        for _ in 0..30 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        // 1. status reports kuropass-app unlocked
        let st = roundtrip(&sock_path, json!({ "cmd": "status" })).await;
        assert_eq!(st["ok"], true);
        assert_eq!(st["source"], "kuropass-app");
        assert_eq!(st["unlocked"], true);

        // 2. unbound dir with explicit project: placeholder mode allowed (zero plaintext)
        let unbound_dir = dir.path().join("unbound");
        fs::create_dir_all(&unbound_dir).unwrap();
        let ph_resp = roundtrip(
            &sock_path,
            json!({
                "cmd": "resolve_run_env",
                "dir": unbound_dir.to_string_lossy(),
                "project": "DemoProj",
                "raw_inject": false
            }),
        )
        .await;
        assert_eq!(ph_resp["ok"], true);
        assert_eq!(ph_resp["mode"], "placeholder_proxy");
        let ph_dump = ph_resp.to_string();
        assert!(!ph_dump.contains("sk-deepseek-real-secret-999"));
        assert!(!ph_dump.contains("supersecret"));

        // 3. unbound dir with explicit project + raw_inject: DENIED by A2 policy
        let denied = roundtrip(
            &sock_path,
            json!({
                "cmd": "resolve_run_env",
                "dir": unbound_dir.to_string_lossy(),
                "project": "DemoProj",
                "raw_inject": true
            }),
        )
        .await;
        assert_eq!(denied["ok"], false);
        assert_eq!(denied["denied"], true);

        // 4. bound dir with `.kuropass.toml` + raw_inject: ALLOWED with redactor_seeds
        let bound_dir = dir.path().join("bound");
        fs::create_dir_all(&bound_dir).unwrap();
        fs::write(
            bound_dir.join(MANIFEST_FILE_NAME),
            "project = \"DemoProj\"\ndefault_env = \"dev\"\n",
        )
        .unwrap();
        let raw_resp = roundtrip(
            &sock_path,
            json!({
                "cmd": "resolve_run_env",
                "dir": bound_dir.to_string_lossy(),
                "raw_inject": true
            }),
        )
        .await;
        assert_eq!(raw_resp["ok"], true);
        assert_eq!(raw_resp["mode"], "raw_inject");
        assert!(raw_resp["redactor_seeds"].as_array().unwrap().len() >= 2);

        let _ = tx.send(());
        let _ = handle.await;
        assert!(!sock_path.exists());
    }
}

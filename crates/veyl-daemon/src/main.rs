mod ssh_agent;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Result;
use clap::Parser;
#[cfg(unix)]
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::sync::Mutex;
use veyl_mcp::McpServer;
use veyl_proxy::{build_router, handle_shared_ipc_request, ProxyState};
use veyl_relay::{sync_router, RelayState, RelayStore};
use veyl_store::VaultStore;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "kuropassd",
    version,
    about = "KuroPass local daemon (proxy + sync relay + IPC + SSH agent)"
)]
struct Args {
    #[arg(long, env = "KUROPASS_DB")]
    db: Option<PathBuf>,

    #[arg(long, env = "KUROPASS_RELAY_DB")]
    relay_db: Option<PathBuf>,

    #[arg(long, env = "KUROPASS_MASTER_PASSWORD")]
    password: Option<String>,

    #[arg(long, default_value = "127.0.0.1:4789")]
    bind: String,

    /// Directory holding the persistent Local Proxy Root CA (`kuropass-root-ca.pem`)
    #[arg(long, env = "KUROPASS_CA_DIR")]
    ca_dir: Option<PathBuf>,

    /// Unix IPC socket path (defaults to ~/.kuropass/kuropassd.sock)
    #[arg(long, env = "KUROPASS_SOCK")]
    sock: Option<PathBuf>,

    /// PID file path (defaults to <sock>.pid)
    #[arg(long)]
    pid_file: Option<PathBuf>,

    /// Bind 0.0.0.0:4789 so iPhone/iPad/Android on the same LAN can approve live challenges
    #[arg(long)]
    lan: bool,

    /// Interactively prompt for missing master password and SecretKey without shell-history exposure
    #[arg(long)]
    prompt: bool,
}

#[cfg_attr(not(unix), allow(dead_code))]
struct DaemonIpcContext {
    db_path: PathBuf,
    proxy_base_url: String,
    proxy_state: Arc<ProxyState>,
    mcp_server: Arc<McpServer>,
    store: Arc<Mutex<VaultStore>>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let db_path = args.db.unwrap_or_else(default_db_path);

    let mut store = VaultStore::open(&db_path)?;
    if store.is_initialized()? {
        let mut pw_opt = args.password.clone();
        if args.prompt && pw_opt.is_none() {
            let entered = rpassword::prompt_password("Master Password: ")?;
            if entered.is_empty() {
                anyhow::bail!("master password is required when using --prompt");
            }
            pw_opt = Some(entered);
        }
        if let Some(pw) = &pw_opt {
            store.unlock(pw)?;
            println!("kuropassd unlocked vault at {}", db_path.display());
            if let Ok(meta) = store.get_sync_meta() {
                if let Some(relay) = meta
                    .relay_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    println!("kuropassd cloud sync relay: {relay}");
                }
            }
        } else {
            eprintln!(
                "kuropassd started locked (pass --prompt or KUROPASS_MASTER_PASSWORD to unlock routes)"
            );
        }
    }
    let store_arc = Arc::new(Mutex::new(store));
    let store_opt = Some(store_arc.clone());

    let proxy_state = ProxyState::new(store_opt.clone(), true);
    proxy_state.attach_db_path(db_path.clone()).await;
    let loaded_routes = proxy_state.sync_from_store().await;
    println!("kuropassd loaded {loaded_routes} proxy route(s)");

    let ca_dir = args.ca_dir.unwrap_or_else(veyl_proxy::default_ca_dir);
    let local_ca = veyl_proxy::LocalCa::load_or_create(&ca_dir).map_err(|e| anyhow::anyhow!(e))?;
    proxy_state.attach_local_ca(local_ca.clone()).await;
    println!(
        "kuropassd local CA ready: {} (SHA-256 {})",
        local_ca.cert_path().display(),
        local_ca.fingerprint_sha256()
    );
    println!(
        "kuropassd CA bundle ready: {}",
        local_ca.bundle_path().display()
    );

    let bind_addr = if args.lan {
        let port = args.bind.rsplit(':').next().unwrap_or("4789");
        format!("0.0.0.0:{port}")
    } else {
        args.bind.clone()
    };
    let local_port = bind_addr.rsplit(':').next().unwrap_or("4789");
    let local_proxy_base_url = format!("http://127.0.0.1:{local_port}");
    let mcp_server = McpServer::new(proxy_state.clone(), local_proxy_base_url.clone());

    let kuro_dir = dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".kuropass");
    let ipc_sock = args.sock.unwrap_or_else(|| kuro_dir.join("kuropassd.sock"));
    let ssh_sock = kuro_dir.join("ssh-agent.sock");
    let pid_path = args
        .pid_file
        .unwrap_or_else(|| ipc_sock.with_extension("pid"));
    if let Some(parent) = pid_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(&pid_path, format!("{}\n", std::process::id()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&pid_path, fs::Permissions::from_mode(0o600));
    }

    let ipc_ctx = Arc::new(DaemonIpcContext {
        db_path: db_path.clone(),
        proxy_base_url: local_proxy_base_url,
        proxy_state: proxy_state.clone(),
        mcp_server,
        store: store_arc,
    });
    tokio::spawn(async move {
        if let Err(e) = run_ipc_socket(&ipc_sock, ipc_ctx).await {
            eprintln!("kuropassd IPC socket warning: {e}");
        }
    });

    let ssh_store = store_opt.clone();
    tokio::spawn(async move {
        if let Err(e) = ssh_agent::run_ssh_agent(&ssh_sock, ssh_store).await {
            eprintln!("kuropassd SSH agent warning: {e}");
        }
    });

    let relay_db_path = args.relay_db.unwrap_or_else(|| {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".kuropass")
            .join("relay.db")
    });
    let relay_store = RelayStore::open(&relay_db_path).map_err(|e| anyhow::anyhow!(e))?;
    let relay_state = RelayState::new(relay_store);

    let listener = TcpListener::bind(&bind_addr).await?;
    if args.lan || bind_addr.starts_with("0.0.0.0:") || bind_addr.starts_with("[::]:") {
        let http_port: u16 = local_port.parse().unwrap_or(4789);
        let st_disc = proxy_state.clone();
        let (_dtx, drx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            veyl_proxy::serve_lan_discovery_with_shutdown(st_disc, http_port, drx).await;
        });
    }
    println!("kuropassd listening on http://{bind_addr} (local proxy + HTTPS CONNECT + optional LAN sync)");
    let app = build_router(proxy_state.clone()).merge(sync_router(relay_state));
    veyl_proxy::serve_proxy_with_connect(listener, proxy_state, app).await?;
    Ok(())
}

#[cfg(unix)]
async fn run_ipc_socket(sock_path: &Path, ctx: Arc<DaemonIpcContext>) -> Result<()> {
    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    if sock_path.exists() {
        let _ = fs::remove_file(sock_path);
    }
    let listener = UnixListener::bind(sock_path)?;
    #[cfg(unix)]
    let owner_uid = {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let _ = fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600));
        fs::metadata(sock_path)?.uid()
    };

    loop {
        let (stream, _) = listener.accept().await?;
        #[cfg(unix)]
        {
            let Ok(cred) = stream.peer_cred() else {
                continue;
            };
            if cred.uid() != owner_uid {
                continue;
            }
        }
        let ctx_conn = ctx.clone();
        tokio::spawn(async move {
            let (read_half, mut write_half) = stream.into_split();
            let mut lines = BufReader::new(read_half).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let req: serde_json::Value =
                    serde_json::from_str(&line).unwrap_or_else(|_| serde_json::json!({}));
                let resp = handle_ipc_request(&ctx_conn, req).await;
                if write_half
                    .write_all(format!("{resp}\n").as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
                if write_half.flush().await.is_err() {
                    break;
                }
            }
        });
    }
}

#[cfg(not(unix))]
async fn run_ipc_socket(_sock_path: &Path, _ctx: Arc<DaemonIpcContext>) -> Result<()> {
    Ok(())
}

#[cfg_attr(not(unix), allow(dead_code))]
async fn handle_ipc_request(ctx: &DaemonIpcContext, req: serde_json::Value) -> serde_json::Value {
    match req["cmd"].as_str() {
        Some("unlock") => {
            let Some(pw_raw) = req["password"].as_str() else {
                return serde_json::json!({ "ok": false, "error": "missing `password`" });
            };
            let password = Zeroizing::new(pw_raw.to_string());

            let email_res = {
                let mut g = ctx.store.lock().await;
                if !g.is_initialized().unwrap_or(false) {
                    Err(format!(
                        "vault not initialized at {}; run `kuropass register --email <email>` first",
                        ctx.db_path.display()
                    ))
                } else {
                    match g.unlock(&password) {
                        Ok(()) => Ok(g.account_email().ok()),
                        Err(e) => Err(e.to_string()),
                    }
                }
            };

            let email = match email_res {
                Ok(em) => em,
                Err(err) => return serde_json::json!({ "ok": false, "error": err }),
            };

            let routes = ctx.proxy_state.sync_from_store().await;
            serde_json::json!({
                "ok": true,
                "unlocked": true,
                "routes": routes,
                "email": email,
                "proxy_base_url": ctx.proxy_base_url,
            })
        }
        Some("lock") => {
            ctx.store.lock().await.lock();
            ctx.proxy_state.clear_runtime_state_on_lock().await;
            serde_json::json!({ "ok": true, "locked": true })
        }
        Some("mcp_rpc") => {
            let Some(payload) = req["payload"].as_str() else {
                return serde_json::json!({ "ok": false, "error": "missing `payload`" });
            };
            let reply = ctx.mcp_server.handle_line(payload).await;
            serde_json::json!({
                "ok": true,
                "reply": reply,
            })
        }
        _ => match handle_shared_ipc_request(
            &ctx.proxy_state,
            &ctx.proxy_base_url,
            Some(&ctx.db_path),
            &req,
        )
        .await
        {
            Some(v) => v,
            None => serde_json::json!({ "ok": false, "error": "unknown ipc cmd" }),
        },
    }
}

fn default_db_path() -> PathBuf {
    #[cfg(target_os = "macos")]
    if let Some(home) = dirs::home_dir() {
        return home.join(".kuropass").join("kuropass.db");
    }
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("kuropass")
        .join("kuropass.db")
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use axum::{routing::any, Router};
    use std::collections::BTreeMap;
    use tempfile::tempdir;
    use tokio::net::UnixStream;
    use veyl_store::{ApiSecretPayload, GitRepoBinding, InjectMode, ItemPayload, PolicyAction, PolicyRule, RiskTier};

    async fn ipc_roundtrip(sock_path: &Path, req: serde_json::Value) -> serde_json::Value {
        let mut stream = UnixStream::connect(sock_path).await.unwrap();
        let line = format!("{req}\n");
        stream.write_all(line.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut out = String::new();
        reader.read_line(&mut out).await.unwrap();
        serde_json::from_str(&out).unwrap()
    }

    #[tokio::test]
    async fn daemon_ipc_lifecycle_shares_proxy_state_for_mcp_and_hook_env() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("kuropass.db");
        let sock_path = dir.path().join("kuropassd.sock");
        let repo_dir = dir.path().join("demo-repo");
        fs::create_dir_all(repo_dir.join(".git")).unwrap();
        fs::write(
            repo_dir.join(".git/config"),
            "[remote \"origin\"]\n\turl = https://github.com/acme/demo-app.git\n",
        )
        .unwrap();

        let upstream_app = Router::new().fallback(any(|headers: axum::http::HeaderMap| async move {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            format!("upstream_auth={auth}")
        }));
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(upstream_listener, upstream_app).await.unwrap() });

        let mut store = VaultStore::open(&db_path).unwrap();
        store
            .init_account("daemon@kuropass.com", "StrongDaemonPass!99", "Mac", "macos")
            .unwrap();
        let vid = store.default_personal_vault_id().unwrap();
        store
            .put_item(
                &vid,
                None,
                ItemPayload::ApiSecret(ApiSecretPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "Local Echo".into(),
                    env: "dev".into(),
                    tags: vec![],
                    value: "sk_daemon_TOPSECRET_12345".into(),
                    env_var: "OPENAI_API_KEY".into(),
                    inject_mode: InjectMode::Header,
                    header_name: Some("Authorization".into()),
                    header_prefix: Some("Bearer ".into()),
                    allowed_hosts: vec![format!("127.0.0.1:{}", upstream_addr.port())],
                    risk_tier: RiskTier::Low,
                    expires_at: None,
                    previous_value: None,
                    rotation_grace_until: None,
                    history: vec![],
                    git_repos: vec![GitRepoBinding {
                        repo_id: "github.com/acme/demo-app".into(),
                        branch_env_map: BTreeMap::new(),
                        auto_inject_mode: "proxy_placeholder".into(),
                    }],
                    rules: vec![PolicyRule {
                        methods: vec!["GET".into(), "POST".into()],
                        path_prefix: "/".into(),
                        action: PolicyAction::Allow,
                        max_ttl_sec: 3600,
                        body_constraints: vec![],
                    }],
                }),
            )
            .unwrap();
        store.trust_workspace(&repo_dir, Some("dev")).unwrap();
        store.lock();

        let store_arc = Arc::new(Mutex::new(store));
        let proxy_state = ProxyState::new(Some(store_arc.clone()), true);
        proxy_state.attach_db_path(db_path.clone()).await;

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_base_url = format!("http://{proxy_addr}");
        let ps_serve = proxy_state.clone();
        tokio::spawn(async move {
            axum::serve(proxy_listener, build_router(ps_serve))
                .await
                .unwrap();
        });

        let mcp_server = McpServer::new(proxy_state.clone(), proxy_base_url.clone());
        let ctx = Arc::new(DaemonIpcContext {
            db_path: db_path.clone(),
            proxy_base_url: proxy_base_url.clone(),
            proxy_state: proxy_state.clone(),
            mcp_server,
            store: store_arc,
        });
        let sock_clone = sock_path.clone();
        tokio::spawn(async move {
            let _ = run_ipc_socket(&sock_clone, ctx).await;
        });
        for _ in 0..40 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }

        // 1. Locked status & locked MCP response
        let st1 = ipc_roundtrip(&sock_path, serde_json::json!({ "cmd": "status" })).await;
        assert_eq!(st1["ok"], true);
        assert_eq!(st1["unlocked"], false);

        let mcp_locked = ipc_roundtrip(
            &sock_path,
            serde_json::json!({
                "cmd": "mcp_rpc",
                "payload": r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"veyl_status","arguments":{}}}"#
            }),
        )
        .await;
        assert!(mcp_locked["reply"].as_str().unwrap().contains("locked"));

        // 2. Unlock via IPC
        let unl = ipc_roundtrip(
            &sock_path,
            serde_json::json!({ "cmd": "unlock", "password": "StrongDaemonPass!99" }),
        )
        .await;
        assert_eq!(unl["ok"], true);
        assert_eq!(unl["routes"], 1);

        // 3. MCP list_handles & request_lease share live ProxyState
        let handles_ipc = ipc_roundtrip(
            &sock_path,
            serde_json::json!({
                "cmd": "mcp_rpc",
                "payload": r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"veyl_list_handles","arguments":{}}}"#
            }),
        )
        .await;
        assert!(handles_ipc["reply"].as_str().unwrap().contains("local_echo"));

        let lease_ipc = ipc_roundtrip(
            &sock_path,
            serde_json::json!({
                "cmd": "mcp_rpc",
                "payload": r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"veyl_request_lease","arguments":{"handle":"local_echo","reason":"test"}}}"#
            }),
        )
        .await;
        let lease_rpc: serde_json::Value =
            serde_json::from_str(lease_ipc["reply"].as_str().unwrap()).unwrap();
        let lease_json: serde_json::Value = serde_json::from_str(
            lease_rpc["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        let placeholder = lease_json["placeholder"].as_str().unwrap().to_string();
        let leased_proxy_url = lease_json["proxy_base_url"].as_str().unwrap().to_string();
        assert!(placeholder.starts_with("veyl_ph_"));

        // 4. Send HTTP request with minted placeholder to live proxy server
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let resp = http
            .get(format!("{leased_proxy_url}/v1/models"))
            .header("Authorization", format!("Bearer {placeholder}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body = resp.text().await.unwrap();
        assert!(!body.contains("sk_daemon_TOPSECRET_12345"));
        assert!(body.contains("[REDACTED:veyl:local_echo]"));

        // 5. hook_env via IPC returns placeholder (never raw secret)
        let hook_res = ipc_roundtrip(
            &sock_path,
            serde_json::json!({
                "cmd": "hook_env",
                "dir": repo_dir.to_string_lossy(),
                "env": "dev",
                "proxy_connect": false
            }),
        )
        .await;
        assert_eq!(hook_res["ok"], true);
        let exports_str = hook_res["exports"].to_string();
        assert!(exports_str.contains("OPENAI_API_KEY"));
        assert!(exports_str.contains("veyl_ph_"));
        assert!(!exports_str.contains("sk_daemon_TOPSECRET_12345"));

        // 6. Lock clears state
        let lck = ipc_roundtrip(&sock_path, serde_json::json!({ "cmd": "lock" })).await;
        assert_eq!(lck["locked"], true);
        let hook_after_lock = ipc_roundtrip(
            &sock_path,
            serde_json::json!({
                "cmd": "hook_env",
                "dir": repo_dir.to_string_lossy(),
                "env": "dev",
                "proxy_connect": false
            }),
        )
        .await;
        assert_eq!(hook_after_lock["ok"], false);
        assert_eq!(hook_after_lock["locked"], true);
    }
}

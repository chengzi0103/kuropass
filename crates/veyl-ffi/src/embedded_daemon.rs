use std::path::Path;
use std::sync::Arc;

use serde_json::{json, Value};
use veyl_store::VaultStore;

#[cfg(all(feature = "embedded-daemon", not(any(target_os = "ios", target_os = "android"))))]
mod desktop {
    use super::*;
    use std::io::ErrorKind;
    use std::path::PathBuf;
    use std::time::Duration;

    use tokio::net::TcpListener;
    use tokio::sync::{oneshot, Mutex};
    use veyl_proxy::{build_router, serve_proxy_with_connect_shutdown, LocalCa, ProxyState};

    pub type SharedStore = Arc<Mutex<VaultStore>>;

    pub fn new_shared_store(store: VaultStore) -> SharedStore {
        Arc::new(Mutex::new(store))
    }

    pub fn lock_store(store: &SharedStore) -> tokio::sync::MutexGuard<'_, VaultStore> {
        store.blocking_lock()
    }

    struct EmbeddedDaemon {
        runtime: Option<tokio::runtime::Runtime>,
        proxy_state: Arc<ProxyState>,
        shutdown_tx: Option<oneshot::Sender<()>>,
        task_handle: Option<tokio::task::JoinHandle<()>>,
        lan_discovery_shutdown_tx: Option<oneshot::Sender<()>>,
        lan_discovery_task_handle: Option<tokio::task::JoinHandle<()>>,
        #[cfg(unix)]
        ipc_shutdown_tx: Option<oneshot::Sender<()>>,
        #[cfg(unix)]
        ipc_task_handle: Option<tokio::task::JoinHandle<()>>,
        bind_addr: String,
        requested_bind_addr: String,
    }

    impl EmbeddedDaemon {
        fn shutdown(&mut self) {
            if let Some(tx) = self.shutdown_tx.take() {
                let _ = tx.send(());
            }
            if let Some(tx) = self.lan_discovery_shutdown_tx.take() {
                let _ = tx.send(());
            }
            #[cfg(unix)]
            if let Some(tx) = self.ipc_shutdown_tx.take() {
                let _ = tx.send(());
            }
            if let Some(rt) = self.runtime.take() {
                rt.block_on(self.proxy_state.clear_sensitive_state());
                if let Some(handle) = self.task_handle.take() {
                    rt.block_on(async {
                        let _ = tokio::time::timeout(Duration::from_millis(500), handle).await;
                    });
                }
                if let Some(handle) = self.lan_discovery_task_handle.take() {
                    rt.block_on(async {
                        let _ = tokio::time::timeout(Duration::from_millis(300), handle).await;
                    });
                }
                #[cfg(unix)]
                if let Some(handle) = self.ipc_task_handle.take() {
                    rt.block_on(async {
                        let _ = tokio::time::timeout(Duration::from_millis(500), handle).await;
                    });
                }
                rt.shutdown_timeout(Duration::from_millis(500));
            }
        }
    }

    impl Drop for EmbeddedDaemon {
        fn drop(&mut self) {
            self.shutdown();
        }
    }

    pub struct EmbeddedDaemonController {
        inner: std::sync::Mutex<Option<EmbeddedDaemon>>,
    }

    impl EmbeddedDaemonController {
        pub fn new() -> Self {
            Self {
                inner: std::sync::Mutex::new(None),
            }
        }

        pub fn start(
            &self,
            store: SharedStore,
            bind_addr: &str,
            ca_dir: Option<&Path>,
            allow_locked: bool,
        ) -> Result<Value, String> {
            let bind_addr = bind_addr.trim();
            let bind_addr = if bind_addr.is_empty() {
                "127.0.0.1:4789"
            } else {
                bind_addr
            };

            let unlocked = {
                let guard = lock_store(&store);
                guard.is_unlocked()
            };
            if !unlocked && !allow_locked {
                return Err("vault must be unlocked before starting embedded MCP daemon".to_string());
            }

            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.as_mut() {
                let finished = existing
                    .task_handle
                    .as_ref()
                    .map(|h| h.is_finished())
                    .unwrap_or(false);
                if !finished && existing.requested_bind_addr == bind_addr {
                    let routes_count = existing
                        .runtime
                        .as_ref()
                        .map(|rt| rt.block_on(existing.proxy_state.sync_from_store()))
                        .unwrap_or(0);
                    return Ok(json!({
                        "supported": true,
                        "running": true,
                        "mode": "embedded",
                        "source": existing.proxy_state.source_label(),
                        "bind_addr": existing.bind_addr,
                        "url": format!("http://{}", existing.bind_addr),
                        "routes_count": routes_count,
                    }));
                }
                if let Some(mut old) = guard.take() {
                    old.shutdown();
                }
            }

            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("kuropass-embedded-mcp")
                .enable_all()
                .build()
                .map_err(|e| format!("failed to create embedded MCP runtime: {e}"))?;

            let bind_res = runtime.block_on(TcpListener::bind(bind_addr));
            match bind_res {
                Ok(listener) => {
                    let actual_addr = listener
                        .local_addr()
                        .map(|a| a.to_string())
                        .unwrap_or_else(|_| bind_addr.to_string());
                    let proxy_state = ProxyState::new(Some(store), true);
                    proxy_state.set_source_label("kuropass-app");

                    let resolved_ca_dir = ca_dir
                        .map(PathBuf::from)
                        .unwrap_or_else(veyl_proxy::default_ca_dir);
                    if let Ok(local_ca) = LocalCa::load_or_create(&resolved_ca_dir) {
                        runtime.block_on(proxy_state.attach_local_ca(local_ca));
                    }

                    let routes_count = runtime.block_on(proxy_state.sync_from_store());
                    let (shutdown_tx, shutdown_rx) = oneshot::channel();
                    let st_srv = proxy_state.clone();
                    let task_handle = runtime.spawn(async move {
                        let app = build_router(st_srv.clone());
                        let _ = serve_proxy_with_connect_shutdown(
                            listener,
                            st_srv,
                            app,
                            shutdown_rx,
                        )
                        .await;
                    });

                    let is_lan_bind =
                        actual_addr.starts_with("0.0.0.0:") || actual_addr.starts_with("[::]:");
                    let (lan_discovery_shutdown_tx, lan_discovery_task_handle) = if is_lan_bind {
                        let (dtx, drx) = oneshot::channel();
                        let http_port: u16 = actual_addr
                            .rsplit(':')
                            .next()
                            .and_then(|p| p.parse().ok())
                            .unwrap_or(4789);
                        let st_disc = proxy_state.clone();
                        let dhandle = runtime.spawn(async move {
                            veyl_proxy::serve_lan_discovery_with_shutdown(st_disc, http_port, drx)
                                .await;
                        });
                        (Some(dtx), Some(dhandle))
                    } else {
                        (None, None)
                    };

                    #[cfg(unix)]
                    let (ipc_shutdown_tx, ipc_task_handle) = {
                        let (itx, irx) = oneshot::channel();
                        let sock_path = veyl_proxy::default_ipc_sock_path();
                        let st_ipc = proxy_state.clone();
                        let local_port = actual_addr.rsplit(':').next().unwrap_or("4789");
                        let local_proxy_url = format!("http://127.0.0.1:{local_port}");
                        let ihandle = runtime.spawn(async move {
                            let _ = veyl_proxy::serve_local_ipc_with_shutdown(
                                sock_path,
                                st_ipc,
                                local_proxy_url,
                                None,
                                irx,
                            )
                            .await;
                        });
                        (Some(itx), Some(ihandle))
                    };

                    *guard = Some(EmbeddedDaemon {
                        runtime: Some(runtime),
                        proxy_state,
                        shutdown_tx: Some(shutdown_tx),
                        task_handle: Some(task_handle),
                        lan_discovery_shutdown_tx,
                        lan_discovery_task_handle,
                        #[cfg(unix)]
                        ipc_shutdown_tx,
                        #[cfg(unix)]
                        ipc_task_handle,
                        bind_addr: actual_addr.clone(),
                        requested_bind_addr: bind_addr.to_string(),
                    });

                    Ok(json!({
                        "supported": true,
                        "running": true,
                        "mode": "embedded",
                        "source": "kuropass-app",
                        "bind_addr": actual_addr,
                        "url": format!("http://{actual_addr}"),
                        "routes_count": routes_count,
                    }))
                }
                Err(e) if e.kind() == ErrorKind::AddrInUse => {
                    let probe = runtime.block_on(probe_existing_daemon(bind_addr));
                    runtime.shutdown_timeout(Duration::from_millis(200));
                    match probe {
                        Some(v) => {
                            let routes_count = v["routes_count"].as_u64().unwrap_or(0);
                            let external_unlocked =
                                v["unlocked"].as_bool().unwrap_or(false) || routes_count > 0;
                            let source = v["source"]
                                .as_str()
                                .unwrap_or("kuropassd")
                                .to_string();
                            Ok(json!({
                                "supported": true,
                                "running": true,
                                "mode": if external_unlocked { "external" } else { "external_locked" },
                                "source": source,
                                "bind_addr": bind_addr,
                                "url": format!("http://{bind_addr}"),
                                "routes_count": routes_count,
                                "external_unlocked": external_unlocked,
                            }))
                        }
                        None => Err(format!("端口 {bind_addr} 已被其他程序占用")),
                    }
                }
                Err(e) => {
                    runtime.shutdown_timeout(Duration::from_millis(200));
                    Err(format!("启动内置 MCP 服务失败 ({bind_addr}): {e}"))
                }
            }
        }

        pub fn stop(&self) -> Value {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let was_running = guard.is_some();
            if let Some(mut daemon) = guard.take() {
                daemon.shutdown();
            }
            json!({
                "supported": true,
                "running": false,
                "stopped": was_running,
            })
        }

        pub fn sync_routes(&self) -> usize {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(daemon) = guard.as_ref() {
                if let Some(ref rt) = daemon.runtime {
                    return rt.block_on(daemon.proxy_state.sync_from_store());
                }
            }
            0
        }

        pub fn status(&self) -> Value {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(daemon) = guard.as_ref() {
                let routes_count = daemon
                    .runtime
                    .as_ref()
                    .map(|rt| rt.block_on(async { daemon.proxy_state.routes.read().await.len() }))
                    .unwrap_or(0);
                json!({
                    "supported": true,
                    "running": true,
                    "mode": "embedded",
                    "source": daemon.proxy_state.source_label(),
                    "bind_addr": daemon.bind_addr,
                    "url": format!("http://{}", daemon.bind_addr),
                    "routes_count": routes_count,
                })
            } else {
                json!({
                    "supported": true,
                    "running": false,
                    "mode": "stopped",
                })
            }
        }
    }

    async fn probe_existing_daemon(bind_addr: &str) -> Option<Value> {
        let probe_addr = if let Some(port) = bind_addr.strip_prefix("0.0.0.0:") {
            format!("127.0.0.1:{port}")
        } else {
            bind_addr.to_string()
        };
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_millis(500))
            .build()
            .ok()?;
        let resp = client
            .get(format!("http://{probe_addr}/_veyl/health"))
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let body: Value = resp.json().await.ok()?;
        if body["status"].as_str() == Some("ok") {
            Some(body)
        } else {
            None
        }
    }
}

#[cfg(not(all(feature = "embedded-daemon", not(any(target_os = "ios", target_os = "android")))))]
mod mobile {
    use super::*;

    pub type SharedStore = Arc<std::sync::Mutex<VaultStore>>;

    pub fn new_shared_store(store: VaultStore) -> SharedStore {
        Arc::new(std::sync::Mutex::new(store))
    }

    pub fn lock_store(store: &SharedStore) -> std::sync::MutexGuard<'_, VaultStore> {
        store.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub struct EmbeddedDaemonController;

    impl EmbeddedDaemonController {
        pub fn new() -> Self {
            Self
        }

        pub fn start(
            &self,
            _store: SharedStore,
            _bind_addr: &str,
            _ca_dir: Option<&Path>,
            _allow_locked: bool,
        ) -> Result<Value, String> {
            Ok(json!({
                "supported": false,
                "running": false,
                "mode": "unsupported",
            }))
        }

        pub fn stop(&self) -> Value {
            json!({
                "supported": false,
                "running": false,
                "stopped": false,
                "mode": "unsupported",
            })
        }

        pub fn sync_routes(&self) -> usize {
            0
        }

        pub fn status(&self) -> Value {
            json!({
                "supported": false,
                "running": false,
                "mode": "unsupported",
            })
        }
    }
}

#[cfg(all(feature = "embedded-daemon", not(any(target_os = "ios", target_os = "android"))))]
pub use desktop::{lock_store, new_shared_store, EmbeddedDaemonController, SharedStore};

#[cfg(not(all(feature = "embedded-daemon", not(any(target_os = "ios", target_os = "android")))))]
pub use mobile::{lock_store, new_shared_store, EmbeddedDaemonController, SharedStore};

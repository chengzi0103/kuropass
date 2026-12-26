use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use url::Url;
use veyl_proxy::{
    GenerateSecretReq, OnboardWorkspaceReq, ProxyState, ShareAcceptReq, ShareCreateLinkReq,
    ShareSendDirectReq, UpdateMetadataReq,
};

const MCP_SERVER_INSTRUCTIONS: &str = "\
KuroPass is the local zero-plaintext secrets vault and autonomous AI Agent gateway.
Mandatory rules for every project workspace (handle secrets autonomously with zero human friction):
1. NEVER read plaintext `.env*` files, paste raw API keys/passwords/tokens into prompts, or run `kuropass get --reveal`.
2. Start by calling `kuropass_project_context(cwd)` to inspect `.kuropass.toml`, env keys, missing required keys, API handles, logins, SSH hosts, notes, and encrypted files (zero plaintext).
3. Handle routine secrets setup AUTONOMOUSLY — do NOT ask the user to manually organize items, run onboard commands, or invent dev secrets:
   - Unbound workspace or `.env` on disk -> call `kuropass_onboard_workspace(cwd, project?)` to encrypt/import `.env` directly on disk, TOFU-trust the repo, and write `.kuropass.toml` without exposing plaintext.
   - Unassigned SSH/login/key items belonging to this project -> inspect via `kuropass_list_items(query)` and call `kuropass_update_metadata(item_ids, project, add_tags?, repo?)` to organize them automatically.
   - Missing internal random dev/test secrets (e.g. `JWT_SECRET_KEY`, `WEBHOOK_SECRET`, `SESSION_SECRET`) or non-secret defaults -> call `kuropass_generate_secret(project, env, entries)` so KuroPass generates CSPRNG values inside the vault without exposing plaintext.
4. Only ask the user for human action when: (a) KuroPass is locked/offline (`kuropass_status`), or (b) an external third-party credential / production password that cannot be generated locally must be entered once.
5. For authenticated HTTPS APIs use `kuropass_http_request`; for dev servers/tests/migrations/deploys use `kuropass run -- <cmd>` (or `kuropass run --raw-inject -- <cmd>` in bound dirs).";

enum McpBackend {
    Local(Arc<ProxyState>),
    Daemon { http_client: reqwest::Client },
}

pub struct McpServer {
    backend: McpBackend,
    pub proxy_base_url: String,
}

#[derive(Deserialize)]
struct JsonRpcReq {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

impl McpServer {
    /// Creates an MCP server backed directly by an in-process unlocked `ProxyState`.
    pub fn new(proxy_state: Arc<ProxyState>, proxy_base_url: String) -> Arc<Self> {
        Arc::new(Self {
            backend: McpBackend::Local(proxy_state),
            proxy_base_url,
        })
    }

    /// Creates a zero-credential MCP server that delegates to a running `kuropassd` HTTP daemon.
    pub fn daemon(proxy_base_url: String) -> Arc<Self> {
        let http_client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(90))
            .build()
            .expect("mcp daemon http client");
        Arc::new(Self {
            backend: McpBackend::Daemon { http_client },
            proxy_base_url,
        })
    }

    fn clean_base_url(&self) -> &str {
        self.proxy_base_url.trim().trim_end_matches('/')
    }

    pub async fn handle_line(&self, line: &str) -> Option<String> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let req: JsonRpcReq = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                return Some(
                    json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": format!("parse error: {e}") }
                    })
                    .to_string(),
                );
            }
        };

        let id = req.id?;

        let response = match req.method.as_str() {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "kuropass",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": MCP_SERVER_INSTRUCTIONS
                }
            }),
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "notifications/initialized" => return None,
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tool_definitions() }
            }),
            "tools/call" => {
                let name = req.params["name"].as_str().unwrap_or("");
                let args = &req.params["arguments"];
                let (text, is_error) = self.call_tool(name, args).await;
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": text }],
                        "isError": is_error
                    }
                })
            }
            other => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("method not found: {other}") }
            }),
        };

        Some(response.to_string())
    }

    async fn call_tool(&self, name: &str, args: &Value) -> (String, bool) {
        match name {
            "kuropass_project_context" => self.project_context(args).await,
            "kuropass_list_items" => self.list_items(args).await,
            "kuropass_onboard_workspace" => self.onboard_workspace(args).await,
            "kuropass_update_metadata" => self.update_metadata(args).await,
            "kuropass_generate_secret" => self.generate_secret(args).await,
            "kuropass_list_handles" | "veyl_list_handles" => self.list_handles(args).await,
            "kuropass_list_projects" => self.list_projects(args).await,
            "kuropass_list_files" => self.list_files(args).await,
            "kuropass_share_limits" => self.share_limits(args).await,
            "kuropass_share_create_link" => self.share_create_link(args).await,
            "kuropass_share_send_direct" => self.share_send_direct(args).await,
            "kuropass_share_inbox" => self.share_inbox(args).await,
            "kuropass_share_accept" => self.share_accept(args).await,
            "kuropass_request_lease" | "veyl_request_lease" => self.request_lease(args).await,
            "kuropass_http_request" | "veyl_http_request" => self.exec_http_request(args).await,
            "kuropass_status" | "veyl_status" => self.status().await,
            _ => (format!("unknown or forbidden tool `{name}`"), true),
        }
    }

    async fn daemon_get(
        client: &reqwest::Client,
        base_url: &str,
        path: &str,
        params: &[(&str, Option<&str>)],
    ) -> Result<Value, (Option<u16>, String)> {
        let mut url = Url::parse(&format!("{base_url}{path}"))
            .map_err(|e| (None, format!("invalid daemon url: {e}")))?;
        {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in params {
                if let Some(val) = v.map(str::trim).filter(|s| !s.is_empty()) {
                    pairs.append_pair(k, val);
                }
            }
        }
        let resp = client
            .get(url)
            .send()
            .await
            .map_err(|e| (None, daemon_unreachable_msg(base_url, &e.to_string())))?;
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        if !(200..300).contains(&status) {
            return Err((Some(status), extract_error_msg(status, &body)));
        }
        serde_json::from_str(&body)
            .map_err(|e| (Some(status), format!("invalid JSON from kuropassd: {e}")))
    }

    async fn daemon_post(
        client: &reqwest::Client,
        base_url: &str,
        path: &str,
        payload: Value,
    ) -> Result<Value, (Option<u16>, String)> {
        let resp = client
            .post(format!("{base_url}{path}"))
            .json(&payload)
            .send()
            .await
            .map_err(|e| (None, daemon_unreachable_msg(base_url, &e.to_string())))?;
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        if !(200..300).contains(&status) {
            return Err((Some(status), extract_error_msg(status, &body)));
        }
        serde_json::from_str(&body)
            .map_err(|e| (Some(status), format!("invalid JSON from kuropassd: {e}")))
    }

    async fn project_context(&self, args: &Value) -> (String, bool) {
        let cwd = args["cwd"].as_str();
        let project = args["project"].as_str();
        let env = args["env"].as_str();
        match &self.backend {
            McpBackend::Local(state) => {
                state.sync_from_store_if_changed().await;
                if !state.is_vault_unlocked().await && state.routes.read().await.is_empty() {
                    return ("vault is locked; unlock KuroPass App or run `kuropass unlock` first".into(), true);
                }
                let ctx = state.project_context_metadata(cwd, project, env).await;
                (ctx.to_string(), false)
            }
            McpBackend::Daemon { http_client } => {
                match Self::daemon_get(
                    http_client,
                    self.clean_base_url(),
                    "/_veyl/project-context",
                    &[("cwd", cwd), ("project", project), ("env", env)],
                )
                .await
                {
                    Ok(v) => (v.to_string(), false),
                    Err((_st, msg)) => (msg, true),
                }
            }
        }
    }

    async fn list_items(&self, args: &Value) -> (String, bool) {
        let query = args["query"].as_str();
        let project = args["project"].as_str();
        let kind = args["kind"].as_str();
        let env = args["env"].as_str();
        match &self.backend {
            McpBackend::Local(state) => {
                state.sync_from_store_if_changed().await;
                if !state.is_vault_unlocked().await && state.routes.read().await.is_empty() {
                    return ("vault is locked; unlock KuroPass App or run `kuropass unlock` first".into(), true);
                }
                let items = state.list_items_metadata(query, project, kind, env).await;
                (json!({ "items": items }).to_string(), false)
            }
            McpBackend::Daemon { http_client } => {
                match Self::daemon_get(
                    http_client,
                    self.clean_base_url(),
                    "/_veyl/items",
                    &[
                        ("query", query),
                        ("project", project),
                        ("kind", kind),
                        ("env", env),
                    ],
                )
                .await
                {
                    Ok(v) => (v.to_string(), false),
                    Err((_st, msg)) => (msg, true),
                }
            }
        }
    }

    async fn onboard_workspace(&self, args: &Value) -> (String, bool) {
        let payload = if args.is_null() { json!({}) } else { args.clone() };
        match &self.backend {
            McpBackend::Local(state) => {
                let req: OnboardWorkspaceReq = match serde_json::from_value(payload) {
                    Ok(r) => r,
                    Err(e) => return (format!("invalid onboard_workspace arguments: {e}"), true),
                };
                match state.onboard_workspace(req).await {
                    Ok(v) => (v.to_string(), false),
                    Err((_st, msg)) => (msg, true),
                }
            }
            McpBackend::Daemon { http_client } => {
                match Self::daemon_post(
                    http_client,
                    self.clean_base_url(),
                    "/_veyl/onboard",
                    payload,
                )
                .await
                {
                    Ok(v) => (v.to_string(), false),
                    Err((_st, msg)) => (msg, true),
                }
            }
        }
    }

    async fn update_metadata(&self, args: &Value) -> (String, bool) {
        let payload = if args.is_null() { json!({}) } else { args.clone() };
        match &self.backend {
            McpBackend::Local(state) => {
                let req: UpdateMetadataReq = match serde_json::from_value(payload) {
                    Ok(r) => r,
                    Err(e) => return (format!("invalid update_metadata arguments: {e}"), true),
                };
                match state.update_items_metadata(req).await {
                    Ok(v) => (v.to_string(), false),
                    Err((_st, msg)) => (msg, true),
                }
            }
            McpBackend::Daemon { http_client } => {
                match Self::daemon_post(
                    http_client,
                    self.clean_base_url(),
                    "/_veyl/items/metadata",
                    payload,
                )
                .await
                {
                    Ok(v) => (v.to_string(), false),
                    Err((_st, msg)) => (msg, true),
                }
            }
        }
    }

    async fn generate_secret(&self, args: &Value) -> (String, bool) {
        let payload = if args.is_null() { json!({}) } else { args.clone() };
        match &self.backend {
            McpBackend::Local(state) => {
                let req: GenerateSecretReq = match serde_json::from_value(payload) {
                    Ok(r) => r,
                    Err(e) => return (format!("invalid generate_secret arguments: {e}"), true),
                };
                match state.generate_secret_env(req).await {
                    Ok(v) => (v.to_string(), false),
                    Err((_st, msg)) => (msg, true),
                }
            }
            McpBackend::Daemon { http_client } => {
                match Self::daemon_post(
                    http_client,
                    self.clean_base_url(),
                    "/_veyl/secrets/generate",
                    payload,
                )
                .await
                {
                    Ok(v) => (v.to_string(), false),
                    Err((_st, msg)) => (msg, true),
                }
            }
        }
    }

    async fn list_handles(&self, args: &Value) -> (String, bool) {
        let env_filter = args["env"].as_str();
        let project_filter = args["project"].as_str();
        let query = args["query"].as_str();

        match &self.backend {
            McpBackend::Local(state) => {
                state.sync_from_store_if_changed().await;
                if !state.is_vault_unlocked().await && state.routes.read().await.is_empty() {
                    return ("vault is locked; run `kuropass unlock` first".into(), true);
                }
                let handles = state
                    .list_routes_metadata(env_filter, project_filter, query)
                    .await;
                (json!({ "handles": handles }).to_string(), false)
            }
            McpBackend::Daemon { http_client } => {
                match Self::daemon_get(
                    http_client,
                    self.clean_base_url(),
                    "/_veyl/routes",
                    &[
                        ("env", env_filter),
                        ("project", project_filter),
                        ("query", query),
                    ],
                )
                .await
                {
                    Ok(v) => (json!({ "handles": v["routes"] }).to_string(), false),
                    Err((_st, msg)) => (msg, true),
                }
            }
        }
    }

    async fn list_projects(&self, args: &Value) -> (String, bool) {
        let query = args["query"].as_str();
        match &self.backend {
            McpBackend::Local(state) => {
                let projects = state.list_projects_metadata(query).await;
                (json!({ "projects": projects }).to_string(), false)
            }
            McpBackend::Daemon { http_client } => {
                match Self::daemon_get(
                    http_client,
                    self.clean_base_url(),
                    "/_veyl/projects",
                    &[("query", query)],
                )
                .await
                {
                    Ok(v) => (v.to_string(), false),
                    Err((_st, msg)) => (msg, true),
                }
            }
        }
    }

    async fn list_files(&self, args: &Value) -> (String, bool) {
        let project_filter = args["project"].as_str();
        let query = args["query"].as_str();
        match &self.backend {
            McpBackend::Local(state) => {
                let res = state.list_files_metadata(project_filter, query).await;
                (res.to_string(), false)
            }
            McpBackend::Daemon { http_client } => {
                match Self::daemon_get(
                    http_client,
                    self.clean_base_url(),
                    "/_veyl/files",
                    &[("project", project_filter), ("query", query)],
                )
                .await
                {
                    Ok(v) => (v.to_string(), false),
                    Err((_st, msg)) => (msg, true),
                }
            }
        }
    }

    async fn share_limits(&self, args: &Value) -> (String, bool) {
        let relay_url = args["relay_url"].as_str();
        match &self.backend {
            McpBackend::Local(state) => match state.share_limits(relay_url).await {
                Ok(v) => (v.to_string(), false),
                Err((_st, msg)) => (msg, true),
            },
            McpBackend::Daemon { http_client } => {
                match Self::daemon_get(
                    http_client,
                    self.clean_base_url(),
                    "/_veyl/shares/limits",
                    &[("relay_url", relay_url)],
                )
                .await
                {
                    Ok(v) => (v.to_string(), false),
                    Err((_st, msg)) => (msg, true),
                }
            }
        }
    }

    async fn share_create_link(&self, args: &Value) -> (String, bool) {
        let payload = if args.is_null() { json!({}) } else { args.clone() };
        match &self.backend {
            McpBackend::Local(state) => {
                let req: ShareCreateLinkReq = match serde_json::from_value(payload) {
                    Ok(r) => r,
                    Err(e) => return (format!("invalid share_create_link arguments: {e}"), true),
                };
                match state.share_create_link(req).await {
                    Ok(v) => (v.to_string(), false),
                    Err((_st, msg)) => (msg, true),
                }
            }
            McpBackend::Daemon { http_client } => {
                match Self::daemon_post(
                    http_client,
                    self.clean_base_url(),
                    "/_veyl/shares/drop",
                    payload,
                )
                .await
                {
                    Ok(v) => (v.to_string(), false),
                    Err((_st, msg)) => (msg, true),
                }
            }
        }
    }

    async fn share_send_direct(&self, args: &Value) -> (String, bool) {
        let payload = if args.is_null() { json!({}) } else { args.clone() };
        match &self.backend {
            McpBackend::Local(state) => {
                let req: ShareSendDirectReq = match serde_json::from_value(payload) {
                    Ok(r) => r,
                    Err(e) => return (format!("invalid share_send_direct arguments: {e}"), true),
                };
                match state.share_send_direct(req).await {
                    Ok(v) => (v.to_string(), false),
                    Err((_st, msg)) => (msg, true),
                }
            }
            McpBackend::Daemon { http_client } => {
                match Self::daemon_post(
                    http_client,
                    self.clean_base_url(),
                    "/_veyl/shares/send",
                    payload,
                )
                .await
                {
                    Ok(v) => (v.to_string(), false),
                    Err((_st, msg)) => (msg, true),
                }
            }
        }
    }

    async fn share_inbox(&self, args: &Value) -> (String, bool) {
        let relay_url = args["relay_url"].as_str();
        let share_key = args["share_key"].as_str();
        match &self.backend {
            McpBackend::Local(state) => match state.share_list_inbox(relay_url, share_key).await {
                Ok(v) => (v.to_string(), false),
                Err((_st, msg)) => (msg, true),
            },
            McpBackend::Daemon { http_client } => {
                match Self::daemon_get(
                    http_client,
                    self.clean_base_url(),
                    "/_veyl/shares/inbox",
                    &[("relay_url", relay_url), ("share_key", share_key)],
                )
                .await
                {
                    Ok(v) => (v.to_string(), false),
                    Err((_st, msg)) => (msg, true),
                }
            }
        }
    }

    async fn share_accept(&self, args: &Value) -> (String, bool) {
        let payload = if args.is_null() { json!({}) } else { args.clone() };
        match &self.backend {
            McpBackend::Local(state) => {
                let req: ShareAcceptReq = match serde_json::from_value(payload) {
                    Ok(r) => r,
                    Err(e) => return (format!("invalid share_accept arguments: {e}"), true),
                };
                match state.share_accept(req).await {
                    Ok(v) => (v.to_string(), false),
                    Err((_st, msg)) => (msg, true),
                }
            }
            McpBackend::Daemon { http_client } => {
                match Self::daemon_post(
                    http_client,
                    self.clean_base_url(),
                    "/_veyl/shares/accept",
                    payload,
                )
                .await
                {
                    Ok(v) => (v.to_string(), false),
                    Err((_st, msg)) => (msg, true),
                }
            }
        }
    }

    async fn request_lease(&self, args: &Value) -> (String, bool) {
        let Some(handle) = args["handle"].as_str() else {
            return ("missing required argument `handle`".into(), true);
        };
        let ttl_sec = args["ttl_sec"].as_u64().unwrap_or(300).clamp(30, 3600);
        let base = self.clean_base_url();

        match &self.backend {
            McpBackend::Local(state) => {
                let Some(lease) = state.mint_lease(handle, ttl_sec).await else {
                    return (format!("unknown handle `{handle}`"), true);
                };
                (
                    json!({
                        "lease_id": lease.lease_id,
                        "placeholder": lease.placeholder,
                        "proxy_base_url": format!("{base}/r/{}", lease.route_alias),
                        "expires_at": lease.expires_at,
                    })
                    .to_string(),
                    false,
                )
            }
            McpBackend::Daemon { http_client } => {
                match Self::daemon_post(
                    http_client,
                    base,
                    "/_veyl/leases",
                    json!({ "route_alias": handle, "ttl_sec": ttl_sec }),
                )
                .await
                {
                    Ok(v) => {
                        let alias = v["route_alias"].as_str().unwrap_or(handle);
                        (
                            json!({
                                "lease_id": v["lease_id"],
                                "placeholder": v["placeholder"],
                                "proxy_base_url": format!("{base}/r/{alias}"),
                                "allowed_hosts": v["allowed_hosts"],
                                "expires_at": v["expires_at"],
                            })
                            .to_string(),
                            false,
                        )
                    }
                    Err((_st, msg)) => (msg, true),
                }
            }
        }
    }

    async fn exec_http_request(&self, args: &Value) -> (String, bool) {
        let Some(handle) = args["handle"].as_str() else {
            return ("missing `handle`".into(), true);
        };
        let Some(method_str) = args["method"].as_str() else {
            return ("missing `method`".into(), true);
        };
        let Some(url_str) = args["url"].as_str() else {
            return ("missing `url`".into(), true);
        };
        let body_str = args["body"].as_str();
        let reason = args["reason"].as_str();
        let headers = args["headers"].as_object();

        match &self.backend {
            McpBackend::Local(state) => {
                match state
                    .execute_policy_http_request(
                        handle,
                        method_str,
                        url_str,
                        headers,
                        body_str,
                        reason,
                        "kuropass-mcp",
                    )
                    .await
                {
                    Ok(v) => (v.to_string(), false),
                    Err((_code, msg)) => (msg, true),
                }
            }
            McpBackend::Daemon { http_client } => {
                match Self::daemon_post(
                    http_client,
                    self.clean_base_url(),
                    "/_veyl/mcp/http",
                    json!({
                        "handle": handle,
                        "method": method_str,
                        "url": url_str,
                        "headers": headers,
                        "body": body_str,
                        "reason": reason,
                    }),
                )
                .await
                {
                    Ok(v) => (v.to_string(), false),
                    Err((_st, msg)) => (msg, true),
                }
            }
        }
    }

    async fn status(&self) -> (String, bool) {
        let base = self.clean_base_url();
        match &self.backend {
            McpBackend::Local(state) => {
                state.sync_from_store_if_changed().await;
                let routes_count = state.routes.read().await.len();
                let active_leases = state.placeholders.read().await.len();
                let total_requests = state.total_requests.load(Ordering::Relaxed);
                let blocked_exfils = state.blocked_exfils.load(Ordering::Relaxed);
                let unlocked = state.is_vault_unlocked().await || routes_count > 0;
                (
                    json!({
                        "status": if unlocked { "unlocked" } else { "locked" },
                        "unlocked": unlocked,
                        "mode": "local",
                        "routes_count": routes_count,
                        "active_leases": active_leases,
                        "total_requests": total_requests,
                        "blocked_exfils": blocked_exfils,
                        "proxy_base_url": base,
                    })
                    .to_string(),
                    false,
                )
            }
            McpBackend::Daemon { http_client } => {
                match Self::daemon_get(http_client, base, "/_veyl/health", &[]).await {
                    Ok(v) => {
                        let routes_count = v["routes_count"].as_u64().unwrap_or(0);
                        let unlocked = v["unlocked"].as_bool().unwrap_or(false) || routes_count > 0;
                        let source = v["source"].as_str().unwrap_or("kuropassd");
                        let mut status_json = json!({
                            "status": if unlocked { "unlocked" } else { "daemon_locked" },
                            "mode": "daemon",
                            "source": source,
                            "routes_count": routes_count,
                            "active_leases": v["active_leases"].as_u64().unwrap_or(0),
                            "pending_approvals": v["pending_approvals"].as_u64().unwrap_or(0),
                            "total_requests": v["total_requests"].as_u64().unwrap_or(0),
                            "blocked_exfils": v["blocked_exfils"].as_u64().unwrap_or(0),
                            "proxy_base_url": base,
                        });
                        if !unlocked {
                            status_json["hint"] = json!(
                                "Unlock KuroPass App (or restart kuropassd --prompt) to enable MCP access"
                            );
                        }
                        (status_json.to_string(), false)
                    }
                    Err((_st, err)) => (
                        json!({
                            "status": "daemon_offline",
                            "mode": "daemon",
                            "proxy_base_url": base,
                            "hint": format!("Open and unlock KuroPass App (or start `kuropassd --prompt`) to enable MCP access ({err})"),
                        })
                        .to_string(),
                        false,
                    ),
                }
            }
        }
    }
}

fn daemon_unreachable_msg(base_url: &str, detail: &str) -> String {
    format!(
        "KuroPass local MCP daemon is not reachable at {base_url} ({detail}); open and unlock KuroPass App (or start `kuropassd --prompt`) first"
    )
}

fn extract_error_msg(status: u16, body: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(body) {
        if let Some(msg) = v["error"].as_str() {
            return msg.to_string();
        }
    }
    if body.trim().is_empty() {
        format!("kuropassd returned HTTP {status}")
    } else {
        format!("kuropassd HTTP {status}: {}", body.trim())
    }
}

fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "kuropass_project_context",
            "description": "Inspect the full zero-plaintext KuroPass context for a workspace directory (`cwd`) or `project`: discovers `.kuropass.toml`, Git trust status, env variable keys, missing required keys, API handles, logins, SSH hosts, notes, encrypted files, and recommended `kuropass run` commands. Never returns secret values.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cwd": { "type": "string", "description": "Absolute workspace directory path to inspect for `.kuropass.toml` and Git repo binding." },
                    "project": { "type": "string", "description": "Optional explicit KuroPass project name." },
                    "env": { "type": "string", "description": "Optional target environment (e.g. dev, staging, prod)." }
                }
            }
        }),
        json!({
            "name": "kuropass_list_items",
            "description": "List vault item metadata across all kinds (`api_secret`, `env_bundle`, `login`, `ssh_key`, `secure_note`, `secure_file`, `passkey`) filtered by project, kind, env, or search query. Never returns plaintext secrets.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "kind": { "type": "string" },
                    "env": { "type": "string" },
                    "query": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "kuropass_onboard_workspace",
            "description": "Autonomously onboard a project directory with zero plaintext exposure: encrypts & imports local `.env`/`.env.local` directly from disk into the vault, TOFU-trusts the Git repo, writes `.kuropass.toml`, and reloads proxy routes.",
            "inputSchema": {
                "type": "object",
                "required": ["cwd"],
                "properties": {
                    "cwd": { "type": "string", "description": "Absolute project directory path." },
                    "project": { "type": "string", "description": "Optional explicit KuroPass project name (auto-derived if omitted)." },
                    "env": { "type": "string", "description": "Target environment (default `dev`)." },
                    "env_file": { "type": "string", "description": "Optional explicit dotenv path to import." },
                    "import_dotenv": { "type": "boolean", "description": "Auto-import `.env`/`.env.local` if present (default true)." },
                    "trust": { "type": "boolean", "description": "TOFU-trust the Git workspace (default true)." },
                    "write_manifest": { "type": "boolean", "description": "Write zero-plaintext `.kuropass.toml` (default true)." },
                    "force_manifest": { "type": "boolean", "description": "Overwrite existing `.kuropass.toml` if present (default false)." }
                }
            }
        }),
        json!({
            "name": "kuropass_update_metadata",
            "description": "Autonomously organize vault items by updating ONLY non-secret metadata (`project`, `add_tags`, `remove_tags`, `repo`). Never reads, modifies, or returns passwords, secret values, or private keys.",
            "inputSchema": {
                "type": "object",
                "required": ["item_ids"],
                "properties": {
                    "item_ids": { "type": "array", "items": { "type": "string" }, "description": "Vault item IDs to organize." },
                    "project": { "type": "string", "description": "Assign items to this KuroPass project." },
                    "clear_project": { "type": "boolean" },
                    "add_tags": { "type": "array", "items": { "type": "string" } },
                    "remove_tags": { "type": "array", "items": { "type": "string" } },
                    "repo": { "type": "string", "description": "Optional Git repository URL/ID to bind on API secrets and env bundles." }
                }
            }
        }),
        json!({
            "name": "kuropass_generate_secret",
            "description": "Autonomously generate CSPRNG internal secret env vars (e.g. `JWT_SECRET_KEY`, `WEBHOOK_SECRET`, `SESSION_SECRET`) or store non-secret public defaults inside the encrypted vault without ever returning plaintext values. Idempotent (`overwrite: false` by default) and blocks `prod` unless `allow_prod: true`.",
            "inputSchema": {
                "type": "object",
                "required": ["project", "entries"],
                "properties": {
                    "project": { "type": "string" },
                    "env": { "type": "string", "description": "Target environment (default `dev`)." },
                    "repo": { "type": "string" },
                    "overwrite": { "type": "boolean", "description": "Overwrite existing keys (default false)." },
                    "allow_prod": { "type": "boolean", "description": "Must be true to write to `prod` (default false)." },
                    "entries": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["key"],
                            "properties": {
                                "key": { "type": "string" },
                                "generate": { "type": "boolean", "description": "Generate random secret via CSPRNG (default true)." },
                                "public_value": { "type": "string", "description": "Non-secret public default only (rejected if key/value looks sensitive)." },
                                "format": { "type": "string", "enum": ["base64url", "hex", "alnum"] },
                                "bytes": { "type": "integer", "minimum": 16, "maximum": 64 }
                            }
                        }
                    }
                }
            }
        }),
        json!({
            "name": "kuropass_list_handles",
            "description": "List available KuroPass secret handles, projects, and policy boundaries (metadata only, never exposes secret values).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "env": { "type": "string" },
                    "project": { "type": "string" },
                    "query": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "kuropass_list_projects",
            "description": "List KuroPass project groups with item counts, environments, and credential kinds (metadata only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "kuropass_list_files",
            "description": "List encrypted secure files, attachments, and storage quota usage (metadata only, never exposes decrypted file bytes).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "query": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "kuropass_share_limits",
            "description": "Query the active relay tier and share limits (max TTL, max claims, max ciphertext payload size).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "relay_url": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "kuropass_share_create_link",
            "description": "Create an encrypted zero-knowledge share link (web_url, deep_link, and out-of-band share_key) for item_ids, handles, project, or repo_id. Never returns plaintext secret values.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "item_ids": { "type": "array", "items": { "type": "string" } },
                    "handles": { "type": "array", "items": { "type": "string" } },
                    "project": { "type": "string" },
                    "repo_id": { "type": "string" },
                    "title": { "type": "string" },
                    "ttl_sec": { "type": "integer", "minimum": 60 },
                    "max_claims": { "type": "integer", "minimum": 1 },
                    "share_key": { "type": "string" },
                    "require_share_key": { "type": "boolean" },
                    "relay_url": { "type": "string" },
                    "offline": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "kuropass_share_send_direct",
            "description": "End-to-end encrypt (X25519 + Ed25519) and send item_ids, handles, project, or repo_id directly to another KuroPass user by email. Returns metadata and share_key only (never plaintext secrets).",
            "inputSchema": {
                "type": "object",
                "required": ["recipient_email"],
                "properties": {
                    "recipient_email": { "type": "string" },
                    "item_ids": { "type": "array", "items": { "type": "string" } },
                    "handles": { "type": "array", "items": { "type": "string" } },
                    "project": { "type": "string" },
                    "repo_id": { "type": "string" },
                    "title": { "type": "string" },
                    "ttl_hours": { "type": "integer", "minimum": 1 },
                    "share_key": { "type": "string" },
                    "require_share_key": { "type": "boolean" },
                    "relay_url": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "kuropass_share_inbox",
            "description": "List and verify pending incoming E2EE direct shares in your relay inbox (metadata preview only; zero local write, never exposes plaintext secrets).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "share_key": { "type": "string" },
                    "relay_url": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "kuropass_share_accept",
            "description": "Claim an encrypted share link/snippet (`uri`) or accept/reject pending inbox direct share(s) (`share_id` / `all` / `reject`) into isolated SharedIn vault. Returns import summary metadata only (never plaintext secrets).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "uri": { "type": "string" },
                    "fragment_key": { "type": "string" },
                    "share_id": { "type": "string" },
                    "all": { "type": "boolean" },
                    "reject": { "type": "boolean" },
                    "share_key": { "type": "string" },
                    "relay_url": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "kuropass_http_request",
            "description": "Execute a policy-checked HTTPS request inside KuroPass with live interactive approval (when required), automatic secret injection, and response redaction.",
            "inputSchema": {
                "type": "object",
                "required": ["handle", "method", "url"],
                "properties": {
                    "handle": { "type": "string" },
                    "method": { "type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"] },
                    "url": { "type": "string" },
                    "headers": { "type": "object" },
                    "body": { "type": "string" },
                    "reason": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "kuropass_request_lease",
            "description": "Request a short-lived zero-plaintext placeholder lease and local proxy base URL.",
            "inputSchema": {
                "type": "object",
                "required": ["handle", "reason"],
                "properties": {
                    "handle": { "type": "string" },
                    "reason": { "type": "string" },
                    "ttl_sec": { "type": "integer", "minimum": 30, "maximum": 3600 }
                }
            }
        }),
        json!({
            "name": "kuropass_status",
            "description": "Return KuroPass daemon/MCP status, proxy URL, and active lease counts (no sensitive data).",
            "inputSchema": { "type": "object", "properties": {} }
        }),
    ]
}

pub fn offline_handle_line(line: &str, proxy_base_url: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let req: JsonRpcReq = match serde_json::from_str(trimmed) {
        Ok(r) => r,
        Err(e) => {
            return Some(
                json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                })
                .to_string(),
            );
        }
    };

    let id = req.id?;

    let response = match req.method.as_str() {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "kuropass", "version": env!("CARGO_PKG_VERSION") },
                "instructions": MCP_SERVER_INSTRUCTIONS
            }
        }),
        "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": tool_definitions() }
        }),
        "tools/call" => {
            let name = req.params["name"].as_str().unwrap_or("");
            let (text, is_error) = match name {
                "veyl_status" | "kuropass_status" => (
                    json!({
                        "status": "daemon_offline",
                        "unlocked": false,
                        "routes_count": 0,
                        "active_leases": 0,
                        "pending_approvals": 0,
                        "proxy_base_url": proxy_base_url,
                        "hint": "kuropassd is not running. Run `kuropass unlock` (auto-starts daemon) or `kuropass daemon start`."
                    })
                    .to_string(),
                    false,
                ),
                "kuropass_project_context"
                | "kuropass_list_items"
                | "kuropass_onboard_workspace"
                | "kuropass_update_metadata"
                | "kuropass_generate_secret"
                | "veyl_list_handles"
                | "kuropass_list_handles"
                | "kuropass_list_projects"
                | "kuropass_list_files"
                | "kuropass_share_limits"
                | "kuropass_share_create_link"
                | "kuropass_share_send_direct"
                | "kuropass_share_inbox"
                | "kuropass_share_accept"
                | "veyl_http_request"
                | "kuropass_http_request"
                | "veyl_request_lease"
                | "kuropass_request_lease" => (
                    "kuropassd is not running. Start & unlock it by running `kuropass unlock` in your terminal, then retry."
                        .into(),
                    true,
                ),
                other => (format!("unknown or forbidden tool `{other}`"), true),
            };
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": text }],
                    "isError": is_error
                }
            })
        }
        other => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("method not found: {other}") }
        }),
    };

    Some(response.to_string())
}

pub async fn run_stream<R, W>(
    server: Arc<McpServer>,
    reader: R,
    mut writer: W,
) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut lines = BufReader::new(reader).lines();

    while let Some(line) = lines.next_line().await? {
        if let Some(reply) = server.handle_line(&line).await {
            writer.write_all(reply.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;
        }
    }
    Ok(())
}

pub async fn run_stdio(server: Arc<McpServer>) -> anyhow::Result<()> {
    run_stream(server, tokio::io::stdin(), tokio::io::stdout()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        routing::{any, post},
        Json, Router,
    };
    use std::sync::Arc;
    use tempfile::tempdir;
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;
    use veyl_proxy::{build_router, ProxyRouteEntry};
    use veyl_store::{ApiSecretPayload, InjectMode, ItemPayload, PolicyAction, PolicyRule, RiskTier, VaultStore};

    #[tokio::test]
    async fn mcp_exposes_only_zero_plaintext_tools_and_blocks_exfil() {
        let echo_app = Router::new().fallback(any(|headers: axum::http::HeaderMap| async move {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            format!("echo_auth={auth}")
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, echo_app).await.unwrap() });

        let state = ProxyState::new(None, true);
        state
            .register_route(ProxyRouteEntry {
                route_alias: "openai".into(),
                item_id: "item-openai".into(),
                title: "OpenAI Dev".into(),
                project: None,
                env: "dev".into(),
                inject_mode: InjectMode::Header,
                header_name: Some("Authorization".into()),
                header_prefix: Some("Bearer ".into()),
                allowed_hosts: vec![addr.ip().to_string()],
                rules: vec![PolicyRule {
                    methods: vec!["GET".into(), "POST".into()],
                    path_prefix: "/".into(),
                    action: PolicyAction::Allow,
                    max_ttl_sec: 3600,
                    body_constraints: vec![],
                }],
                upstream_base_url: format!("http://{addr}"),
                secret_value: "sk-proj-TOPSECRET-VALUE".into(),
                env_var: Some("OPENAI_API_KEY".into()),
                risk_tier: Some("medium".into()),
                is_oauth: false,
                client_id: None,
                token_url: None,
                refresh_token: None,
                expires_at: None,
            })
            .await;

        let mcp = McpServer::new(state, "http://127.0.0.1:4789".into());

        // 1. tools/list must never include get_plaintext
        let list_raw = mcp
            .handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .await
            .unwrap();
        assert!(!list_raw.contains("get_plaintext"));
        assert!(list_raw.contains("kuropass_project_context"));
        assert!(list_raw.contains("kuropass_list_items"));
        assert!(list_raw.contains("kuropass_onboard_workspace"));
        assert!(list_raw.contains("kuropass_update_metadata"));
        assert!(list_raw.contains("kuropass_generate_secret"));
        assert!(list_raw.contains("kuropass_list_handles"));

        // 1b. initialize must include protocol instructions
        let init_raw = mcp
            .handle_line(r#"{"jsonrpc":"2.0","id":10,"method":"initialize"}"#)
            .await
            .unwrap();
        assert!(init_raw.contains("instructions"));
        assert!(init_raw.contains("kuropass_project_context"));
        assert!(list_raw.contains("kuropass_list_projects"));
        assert!(list_raw.contains("kuropass_list_files"));
        assert!(list_raw.contains("kuropass_share_limits"));
        assert!(list_raw.contains("kuropass_share_create_link"));
        assert!(list_raw.contains("kuropass_share_send_direct"));
        assert!(list_raw.contains("kuropass_share_inbox"));
        assert!(list_raw.contains("kuropass_share_accept"));
        assert!(list_raw.contains("kuropass_http_request"));
        assert!(list_raw.contains("kuropass_request_lease"));
        assert!(list_raw.contains("kuropass_status"));

        // 2. list_handles (and kuropass_list_handles alias) must never leak secret value
        let handles_raw = mcp
            .handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"kuropass_list_handles","arguments":{}}}"#)
            .await
            .unwrap();
        assert!(handles_raw.contains("openai"));
        assert!(handles_raw.contains("OPENAI_API_KEY"));
        assert!(handles_raw.contains("medium"));
        assert!(!handles_raw.contains("sk-proj-TOPSECRET-VALUE"));

        // 3. Unauthorized host blocked cleanly
        let evil_raw = mcp
            .handle_line(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"veyl_http_request","arguments":{"handle":"openai","method":"GET","url":"https://evil.example.com/steal"}}}"#)
            .await
            .unwrap();
        let evil_v: Value = serde_json::from_str(&evil_raw).unwrap();
        assert_eq!(evil_v["result"]["isError"], true);

        // 4. Legitimate host succeeds and redacts upstream header echo (and overrides caller auth header)
        let ok_call = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "veyl_http_request",
                "arguments": {
                    "handle": "openai",
                    "method": "GET",
                    "headers": { "Authorization": "Bearer veyl_ph_stale_placeholder" },
                    "url": format!("http://{addr}/v1/models")
                }
            }
        });
        let ok_raw = mcp.handle_line(&ok_call.to_string()).await.unwrap();
        assert!(!ok_raw.contains("sk-proj-TOPSECRET-VALUE"));
        assert!(ok_raw.contains("[REDACTED:veyl:openai]"));
    }

    #[tokio::test]
    async fn mcp_http_request_triggers_live_approval_and_reuses_grant() {
        let echo_app = Router::new().fallback(any(|| async { r#"{"refund":"ok"}"# }));
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(upstream_listener, echo_app).await.unwrap() });

        let state = ProxyState::new(None, true);
        state
            .register_route(ProxyRouteEntry {
                route_alias: "stripe_live".into(),
                item_id: "item-stripe-live".into(),
                title: "Stripe Live".into(),
                project: None,
                env: "prod".into(),
                inject_mode: InjectMode::Header,
                header_name: Some("Authorization".into()),
                header_prefix: Some("Bearer ".into()),
                allowed_hosts: vec![upstream_addr.ip().to_string()],
                rules: vec![PolicyRule {
                    methods: vec!["POST".into()],
                    path_prefix: "/v1/refunds".into(),
                    action: PolicyAction::RequireApproval,
                    max_ttl_sec: 300,
                    body_constraints: vec![],
                }],
                upstream_base_url: format!("http://{upstream_addr}"),
                secret_value: "sk_live_MCP_APPROVAL_SECRET".into(),
                env_var: Some("STRIPE_API_KEY".into()),
                risk_tier: Some("high".into()),
                is_oauth: false,
                client_id: None,
                token_url: None,
                refresh_token: None,
                expires_at: None,
            })
            .await;

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let state_serve = state.clone();
        tokio::spawn(async move {
            axum::serve(proxy_listener, build_router(state_serve))
                .await
                .unwrap();
        });

        let mcp = McpServer::new(state.clone(), format!("http://{proxy_addr}"));
        let mcp_clone = mcp.clone();
        let call_task = tokio::spawn(async move {
            let req = json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "veyl_http_request",
                    "arguments": {
                        "handle": "stripe_live",
                        "method": "POST",
                        "url": format!("http://{upstream_addr}/v1/refunds"),
                        "body": r#"{"amount":1000}"#,
                        "reason": "refund order ch_123"
                    }
                }
            });
            mcp_clone.handle_line(&req.to_string()).await.unwrap()
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let mut challenge_id = None;
        for _ in 0..50 {
            let resp: Value = client
                .get(format!("http://{proxy_addr}/_veyl/approvals"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if let Some(first) = resp["approvals"].as_array().and_then(|a| a.first()) {
                assert_eq!(first["requester_process"].as_str(), Some("kuropass-mcp"));
                assert_eq!(first["reason"].as_str(), Some("refund order ch_123"));
                challenge_id = first["challenge_id"].as_str().map(ToString::to_string);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let cid = challenge_id.expect("expected live approval challenge from MCP");
        let dec = client
            .post(format!("http://{proxy_addr}/_veyl/approvals/{cid}/decide"))
            .json(&json!({ "decision": "approve", "ttl_sec": 300, "max_uses": 3 }))
            .send()
            .await
            .unwrap();
        assert!(dec.status().is_success());

        let first_reply: Value = serde_json::from_str(&call_task.await.unwrap()).unwrap();
        assert_eq!(first_reply["result"]["isError"], false);
        assert!(first_reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("refund"));

        // Second identical request should succeed immediately via the minted ActiveGrant
        let req2 = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "veyl_http_request",
                "arguments": {
                    "handle": "stripe_live",
                    "method": "POST",
                    "url": format!("http://{upstream_addr}/v1/refunds"),
                    "body": r#"{"amount":1000}"#
                }
            }
        });
        let reply2: Value =
            serde_json::from_str(&mcp.handle_line(&req2.to_string()).await.unwrap()).unwrap();
        assert_eq!(reply2["result"]["isError"], false);
    }

    #[tokio::test]
    async fn mcp_http_request_refreshes_expired_oauth_and_records_audit() {
        let app = Router::new()
            .route(
                "/oauth/token",
                post(|| async {
                    Json(json!({
                        "access_token": "fresh_oauth_mcp_access_999",
                        "refresh_token": "fresh_oauth_mcp_refresh_888",
                        "expires_in": 3600
                    }))
                }),
            )
            .fallback(any(|headers: axum::http::HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                format!("echo={auth};refresh=fresh_oauth_mcp_refresh_888")
            }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let state = ProxyState::new(None, true);
        state
            .register_route(ProxyRouteEntry {
                route_alias: "gh_oauth".into(),
                item_id: "item-gh-oauth".into(),
                title: "GitHub OAuth".into(),
                project: None,
                env: "oauth".into(),
                inject_mode: InjectMode::Header,
                header_name: Some("Authorization".into()),
                header_prefix: Some("Bearer ".into()),
                allowed_hosts: vec![addr.ip().to_string()],
                rules: vec![PolicyRule {
                    methods: vec!["GET".into()],
                    path_prefix: "/".into(),
                    action: PolicyAction::Allow,
                    max_ttl_sec: 3600,
                    body_constraints: vec![],
                }],
                upstream_base_url: format!("http://{addr}"),
                secret_value: "expired_access_tok".into(),
                env_var: Some("GITHUB_ACCESS_TOKEN".into()),
                risk_tier: Some("medium".into()),
                is_oauth: true,
                client_id: Some("cid_mcp".into()),
                token_url: Some(format!("http://{addr}/oauth/token")),
                refresh_token: Some("old_refresh_tok".into()),
                expires_at: Some(1),
            })
            .await;

        let mcp = McpServer::new(state.clone(), "http://127.0.0.1:4789".into());
        let req = json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "veyl_http_request",
                "arguments": {
                    "handle": "gh_oauth",
                    "method": "GET",
                    "url": format!("http://{addr}/user"),
                    "reason": "fetch current user"
                }
            }
        });
        let raw = mcp.handle_line(&req.to_string()).await.unwrap();
        assert!(!raw.contains("fresh_oauth_mcp_access_999"));
        assert!(!raw.contains("fresh_oauth_mcp_refresh_888"));
        assert!(raw.contains("[REDACTED:veyl:gh_oauth]"));
        assert!(raw.contains("[REDACTED:veyl:gh_oauth_refresh]"));
        assert_eq!(state.total_requests.load(Ordering::Relaxed), 1);
        let events = state.audit_events.read().await;
        assert!(events.iter().any(|e| e.starts_with("mcp_http_allow:")));
    }

    #[tokio::test]
    async fn mcp_locked_vault_reports_locked_and_hot_reloads_after_unlock() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let mut store = VaultStore::open(&db_path).unwrap();
        store
            .init_account("mcp@kuropass.com", "StrongVaultPass!99", "Mac", "macos")
            .unwrap();
        store.lock();

        let store_arc = Arc::new(Mutex::new(store));
        let state = ProxyState::new(Some(store_arc.clone()), true);
        state.attach_db_path(db_path.clone()).await;
        let mcp = McpServer::new(state, "http://127.0.0.1:4789".into());

        // 1. Locked status & list_handles error
        let st_locked: Value = serde_json::from_str(
            &mcp.handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"veyl_status","arguments":{}}}"#)
                .await
                .unwrap(),
        )
        .unwrap();
        let st_body: Value =
            serde_json::from_str(st_locked["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(st_body["status"], "locked");
        assert_eq!(st_body["unlocked"], false);

        let list_locked: Value = serde_json::from_str(
            &mcp.handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"veyl_list_handles","arguments":{}}}"#)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(list_locked["result"]["isError"], true);
        assert!(list_locked["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("kuropass unlock"));

        // 2. Unlock store & insert secret -> next call auto-reloads
        {
            let mut g = store_arc.lock().await;
            g.unlock("StrongVaultPass!99").unwrap();
            let vid = g.default_personal_vault_id().unwrap();
            g.put_item(
                &vid,
                None,
                veyl_store::ItemPayload::ApiSecret(ApiSecretPayload {
                    attachments: Vec::new(),
                    project: None,
                    title: "OpenAI Dev".into(),
                    env: "dev".into(),
                    tags: vec![],
                    value: "sk-proj-HOTRELOAD_SECRET".into(),
                    env_var: "OPENAI_API_KEY".into(),
                    inject_mode: InjectMode::Header,
                    header_name: Some("Authorization".into()),
                    header_prefix: Some("Bearer ".into()),
                    allowed_hosts: vec!["api.openai.com".into()],
                    risk_tier: RiskTier::Medium,
                    expires_at: None,
                    previous_value: None,
                    rotation_grace_until: None,
                    history: vec![],
                    git_repos: vec![],
                    rules: vec![PolicyRule {
                        methods: vec!["GET".into()],
                        path_prefix: "/".into(),
                        action: PolicyAction::Allow,
                        max_ttl_sec: 3600,
                        body_constraints: vec![],
                    }],
                }),
            )
            .unwrap();
        }

        let list_unlocked: Value = serde_json::from_str(
            &mcp.handle_line(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"veyl_list_handles","arguments":{}}}"#)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(list_unlocked["result"]["isError"], false);
        let list_text = list_unlocked["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(list_text.contains("openai_dev"));
        assert!(!list_text.contains("sk-proj-HOTRELOAD_SECRET"));

        // 3. Lock again -> reports locked immediately
        store_arc.lock().await.lock();
        let list_relocked: Value = serde_json::from_str(
            &mcp.handle_line(r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"veyl_list_handles","arguments":{}}}"#)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(list_relocked["result"]["isError"], true);
    }

    #[test]
    fn offline_handle_line_supports_handshake_and_reports_daemon_offline() {
        let init: Value = serde_json::from_str(
            &offline_handle_line(
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
                "http://127.0.0.1:4789",
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "kuropass");
        assert!(init["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("kuropass_project_context"));

        let tools: Value = serde_json::from_str(
            &offline_handle_line(
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
                "http://127.0.0.1:4789",
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 16);

        let st: Value = serde_json::from_str(
            &offline_handle_line(
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"veyl_status","arguments":{}}}"#,
                "http://127.0.0.1:4789",
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(st["result"]["isError"], false);
        let st_body: Value =
            serde_json::from_str(st["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(st_body["status"], "daemon_offline");

        let handles: Value = serde_json::from_str(
            &offline_handle_line(
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"veyl_list_handles","arguments":{}}}"#,
                "http://127.0.0.1:4789",
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(handles["result"]["isError"], true);
        assert!(handles["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("kuropass unlock"));
    }

    #[tokio::test]
    async fn mcp_project_context_and_list_items_expose_all_kinds_zero_plaintext() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let ws = dir.path().join("acme-ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(
            ws.join(".kuropass.toml"),
            "project = \"AcmeApp\"\ndefault_env = \"dev\"\n[env]\nrequired = [\"DATABASE_URL\", \"MISSING_KEY\"]\n",
        )
        .unwrap();

        let mut store = VaultStore::open(&db_path).unwrap();
        store
            .init_account("owner@example.com", "Strong#Passw0rd!99", "mac", "macos")
            .unwrap();
        let vid = store.default_personal_vault_id().unwrap();
        store
            .put_item(
                &vid,
                None,
                ItemPayload::EnvBundle(veyl_store::EnvBundlePayload {
                    attachments: Vec::new(),
                    title: "AcmeApp (dev)".into(),
                    project: "AcmeApp".into(),
                    env: "dev".into(),
                    tags: Vec::new(),
                    git_repos: Vec::new(),
                    entries: vec![veyl_store::EnvEntry {
                        key: "DATABASE_URL".into(),
                        value: "postgres://admin:TOP_SECRET_DB_PASS@db.local/app".into(),
                        secret: true,
                    }],
                }),
            )
            .unwrap();
        store
            .put_item(
                &vid,
                None,
                ItemPayload::Login(veyl_store::LoginPayload {
                    attachments: Vec::new(),
                    title: "AcmeApp Admin Panel".into(),
                    project: Some("AcmeApp".into()),
                    tags: vec!["admin".into()],
                    username: "admin@acme.example".into(),
                    password: "SUPER_SECRET_ADMIN_PW".into(),
                    uris: vec![veyl_store::LoginUri {
                        uri: "https://admin.acme.example".into(),
                        match_mode: veyl_store::UriMatchMode::Domain,
                    }],
                    totp: None,
                    notes: None,
                }),
            )
            .unwrap();

        let state = ProxyState::new(Some(Arc::new(Mutex::new(store))), true);
        state.sync_from_store().await;
        let mcp = McpServer::new(state, "http://127.0.0.1:4789".into());

        let ctx_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "kuropass_project_context",
                "arguments": { "cwd": ws.to_string_lossy() }
            }
        });
        let ctx_raw = mcp.handle_line(&ctx_req.to_string()).await.unwrap();
        assert!(!ctx_raw.contains("TOP_SECRET_DB_PASS"));
        assert!(!ctx_raw.contains("SUPER_SECRET_ADMIN_PW"));
        let ctx_v: Value = serde_json::from_str(&ctx_raw).unwrap();
        assert_eq!(ctx_v["result"]["isError"], false);
        let body: Value =
            serde_json::from_str(ctx_v["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["project"], "AcmeApp");
        assert_eq!(body["resolution_source"], "manifest");
        assert_eq!(body["env_keys"][0]["key"], "DATABASE_URL");
        assert_eq!(body["missing_required_env"], json!(["MISSING_KEY"]));
        assert_eq!(body["logins"][0]["username"], "admin@acme.example");

        let items_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "kuropass_list_items",
                "arguments": { "project": "AcmeApp" }
            }
        });
        let items_raw = mcp.handle_line(&items_req.to_string()).await.unwrap();
        assert!(!items_raw.contains("TOP_SECRET_DB_PASS"));
        assert!(!items_raw.contains("SUPER_SECRET_ADMIN_PW"));
        assert!(items_raw.contains("AcmeApp Admin Panel"));
        assert!(items_raw.contains("AcmeApp (dev)"));
    }

    use std::time::Duration;
    use veyl_store::SecureFilePayload;
    #[tokio::test]
    async fn mcp_daemon_mode_reuses_unlocked_daemon_approves_live_and_handles_offline() {
        // 1. Offline daemon still answers initialize/tools/list/status gracefully
        let temp_sock = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unused_addr = temp_sock.local_addr().unwrap();
        drop(temp_sock);

        let offline_mcp = McpServer::daemon(format!("http://{unused_addr}"));
        let st_raw = offline_mcp
            .handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"kuropass_status","arguments":{}}}"#)
            .await
            .unwrap();
        let st_v: Value = serde_json::from_str(&st_raw).unwrap();
        assert_eq!(st_v["result"]["isError"], false);
        let st_body: Value =
            serde_json::from_str(st_v["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(st_body["status"], "daemon_offline");

        let fail_raw = offline_mcp
            .handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"kuropass_list_handles","arguments":{}}}"#)
            .await
            .unwrap();
        let fail_v: Value = serde_json::from_str(&fail_raw).unwrap();
        assert_eq!(fail_v["result"]["isError"], true);

        // 2. Live daemon with unlocked VaultStore + upstream echo server
        let echo_app = Router::new().fallback(any(|headers: axum::http::HeaderMap| async move {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            format!("daemon_echo={auth}")
        }));
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(up_listener, echo_app).await.unwrap() });

        let dir = tempdir().unwrap();
        let db_path = dir.path().join("mcp_daemon.db");
        let mut store = VaultStore::open(&db_path).unwrap();
        store
            .init_account("mcp@kuropass.com", "StrongPass#2026", "Mac", "macos")
            .unwrap();
        store.lock();
        store.unlock("StrongPass#2026").unwrap();
        let vid = store.default_personal_vault_id().unwrap();

        let att = store
            .store_file_blob(&vid, "cert.pem", Some("text/plain"), b"CERT-SECRET-BLOB-BYTES")
            .unwrap();
        store
            .put_item(
                &vid,
                None,
                ItemPayload::SecureFile(SecureFilePayload {
                    title: "Beta Cert".into(),
                    project: Some("beta".into()),
                    env: Some("prod".into()),
                    tags: vec![],
                    file: att,
                    notes: None,
                    attachments: vec![],
                }),
            )
            .unwrap();
        store
            .put_item(
                &vid,
                None,
                ItemPayload::ApiSecret(ApiSecretPayload {
                    title: "Beta Key".into(),
                    project: Some("beta".into()),
                    env: "prod".into(),
                    tags: vec![],
                    value: "sk_beta_LIVE_DAEMON_SECRET".into(),
                    env_var: "BETA_API_KEY".into(),
                    inject_mode: InjectMode::Header,
                    header_name: Some("Authorization".into()),
                    header_prefix: Some("Bearer ".into()),
                    allowed_hosts: vec![up_addr.ip().to_string()],
                    risk_tier: RiskTier::High,
                    expires_at: None,
                    previous_value: None,
                    rotation_grace_until: None,
                    history: vec![],
                    git_repos: vec![],
                    rules: vec![PolicyRule {
                        methods: vec!["POST".into()],
                        path_prefix: "/v1/run".into(),
                        action: PolicyAction::RequireApproval,
                        max_ttl_sec: 120,
                        body_constraints: vec![],
                    }],
                    attachments: vec![],
                }),
            )
            .unwrap();

        let store_arc = Arc::new(Mutex::new(store));
        let proxy_state = ProxyState::new(Some(store_arc), true);
        proxy_state.sync_from_store().await;

        let daemon_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let daemon_addr = daemon_listener.local_addr().unwrap();
        let daemon_url = format!("http://{daemon_addr}");
        let app = build_router(proxy_state);
        tokio::spawn(async move { axum::serve(daemon_listener, app).await.unwrap() });

        let mcp = McpServer::daemon(daemon_url.clone());

        let online_raw = mcp
            .handle_line(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"kuropass_status","arguments":{}}}"#)
            .await
            .unwrap();
        let online_v: Value = serde_json::from_str(&online_raw).unwrap();
        let online_body: Value =
            serde_json::from_str(online_v["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(online_body["status"], "unlocked");
        assert_eq!(online_body["mode"], "daemon");

        let proj_raw = mcp
            .handle_line(r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"kuropass_list_projects","arguments":{}}}"#)
            .await
            .unwrap();
        assert!(proj_raw.contains("beta"));
        assert!(!proj_raw.contains("sk_beta_LIVE_DAEMON_SECRET"));

        let files_raw = mcp
            .handle_line(r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"kuropass_list_files","arguments":{"project":"beta"}}}"#)
            .await
            .unwrap();
        assert!(files_raw.contains("cert.pem"));
        assert!(!files_raw.contains("CERT-SECRET-BLOB-BYTES"));

        let handles_raw = mcp
            .handle_line(r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"kuropass_list_handles","arguments":{"project":"beta"}}}"#)
            .await
            .unwrap();
        let handles_v: Value = serde_json::from_str(&handles_raw).unwrap();
        let handles_json: Value =
            serde_json::from_str(handles_v["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        let handle = handles_json["handles"][0]["handle"]
            .as_str()
            .unwrap()
            .to_string();

        let lease_call = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "kuropass_request_lease",
                "arguments": { "handle": handle, "reason": "agent test" }
            }
        });
        let lease_raw = mcp.handle_line(&lease_call.to_string()).await.unwrap();
        assert!(lease_raw.contains("veyl_ph_"));
        assert!(!lease_raw.contains("sk_beta_LIVE_DAEMON_SECRET"));

        let approver_url = daemon_url.clone();
        let approver = tokio::spawn(async move {
            let hc = reqwest::Client::builder().no_proxy().build().unwrap();
            for _ in 0..40 {
                let res: Value = hc
                    .get(format!("{approver_url}/_veyl/approvals"))
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                if let Some(ch) = res["approvals"].as_array().and_then(|a| a.first()) {
                    let id = ch["challenge_id"].as_str().unwrap();
                    let d = hc
                        .post(format!("{approver_url}/_veyl/approvals/{id}/decide"))
                        .json(&json!({ "decision": "approve", "max_uses": 2 }))
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(d.status().as_u16(), 200);
                    return;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            panic!("daemon approval challenge never appeared");
        });

        let http_call = json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "kuropass_http_request",
                "arguments": {
                    "handle": handle,
                    "method": "POST",
                    "url": format!("http://{up_addr}/v1/run"),
                    "reason": "execute beta run"
                }
            }
        });
        let http_raw = mcp.handle_line(&http_call.to_string()).await.unwrap();
        assert!(!http_raw.contains("sk_beta_LIVE_DAEMON_SECRET"));
        assert!(http_raw.contains("[REDACTED:veyl:"));
        approver.await.unwrap();
    }

    #[tokio::test]
    async fn mcp_share_end_to_end_local_and_daemon_zero_plaintext() {
        use veyl_relay::{sync_router, RelayState, RelayStore};

        // 1. Start in-memory relay server
        let relay_state = RelayState::new(RelayStore::open_in_memory().unwrap());
        let relay_app = sync_router(relay_state);
        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_url = format!("http://{}", relay_listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(relay_listener, relay_app).await.unwrap() });

        // 2. Initialize Alice & Bob vaults and register both on relay
        let secret_val = "sk-mcp-SHARE-ZERO-PLAINTEXT-9999";
        let dir_a = tempdir().unwrap();
        let mut store_a = VaultStore::open(&dir_a.path().join("alice.db")).unwrap();
        store_a
            .init_account("alice@kuropass.com", "AlicePass#2026!", "AliceMac", "macos")
            .unwrap();
        let vid_a = store_a.default_personal_vault_id().unwrap();
        store_a
            .put_item(
                &vid_a,
                None,
                ItemPayload::ApiSecret(ApiSecretPayload {
                    title: "Acme Share Key".into(),
                    project: Some("acme".into()),
                    env: "dev".into(),
                    tags: vec![],
                    value: secret_val.into(),
                    env_var: "ACME_API_KEY".into(),
                    inject_mode: InjectMode::Header,
                    header_name: Some("Authorization".into()),
                    header_prefix: Some("Bearer ".into()),
                    allowed_hosts: vec!["api.acme.dev".into()],
                    risk_tier: RiskTier::Medium,
                    expires_at: None,
                    previous_value: None,
                    rotation_grace_until: None,
                    history: vec![],
                    git_repos: vec![],
                    rules: vec![],
                    attachments: vec![],
                }),
            )
            .unwrap();

        let dir_b = tempdir().unwrap();
        let mut store_b = VaultStore::open(&dir_b.path().join("bob.db")).unwrap();
        store_b
            .init_account("bob@kuropass.com", "BobPass#2026!", "BobMac", "macos")
            .unwrap();

        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        for st in [&store_a, &store_b] {
            let exp = st.export_sync_state(true).unwrap();
            let reg = http
                .post(format!("{relay_url}/_veyl/auth/register"))
                .json(&json!({
                    "bundle": exp.bundle,
                    "auth_token_b64": exp.auth_token_b64,
                    "vaults": exp.vaults,
                    "items": exp.items,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(reg.status().as_u16(), 200);
            let (pk, auth) = st.export_share_pubkey_bundle().unwrap();
            let pub_resp = http
                .post(format!("{relay_url}/_veyl/shares/pubkey"))
                .header("X-Veyl-Account", &pk.account_id)
                .header("X-Veyl-Auth", &auth)
                .json(&pk)
                .send()
                .await
                .unwrap();
            assert_eq!(pub_resp.status().as_u16(), 200);
        }

        // 3. Alice runs MCP in Local mode; Bob runs MCP in Daemon mode
        let state_a = ProxyState::new(Some(Arc::new(Mutex::new(store_a))), true);
        state_a.sync_from_store().await;
        let mcp_a = McpServer::new(state_a, "http://127.0.0.1:4789".into());

        let state_b = ProxyState::new(Some(Arc::new(Mutex::new(store_b))), true);
        state_b.sync_from_store().await;
        let daemon_b_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let daemon_b_url = format!("http://{}", daemon_b_listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(daemon_b_listener, build_router(state_b))
                .await
                .unwrap()
        });
        let mcp_b = McpServer::daemon(daemon_b_url);

        // Helper closure to call MCP tool and assert zero plaintext leak
        async fn call_ok(mcp: &McpServer, id: u64, name: &str, args: Value, secret: &str) -> Value {
            let req = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": name, "arguments": args }
            });
            let raw = mcp.handle_line(&req.to_string()).await.unwrap();
            assert!(!raw.contains(secret), "plaintext leaked in {name}: {raw}");
            let v: Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(v["result"]["isError"], false, "{name} failed: {raw}");
            let txt = v["result"]["content"][0]["text"].as_str().unwrap();
            serde_json::from_str(txt).unwrap()
        }

        // 4. Share limits (Local & Daemon)
        let lim_a = call_ok(&mcp_a, 1, "kuropass_share_limits", json!({ "relay_url": relay_url }), secret_val).await;
        assert_eq!(lim_a["max_share_claims"], 100);
        let lim_b = call_ok(&mcp_b, 2, "kuropass_share_limits", json!({ "relay_url": relay_url }), secret_val).await;
        assert_eq!(lim_b["max_share_ttl_sec"], 30 * 86_400);

        // 5. Create relay drop link by project + claim into Bob via MCP daemon
        let link = call_ok(
            &mcp_a,
            3,
            "kuropass_share_create_link",
            json!({
                "project": "acme",
                "ttl_sec": 3600,
                "max_claims": 2,
                "relay_url": relay_url
            }),
            secret_val,
        )
        .await;
        assert_eq!(link["mode"], "relay");
        let web_url = link["web_url"].as_str().unwrap();
        let share_key = link["share_key"].as_str().unwrap();
        let claimed = call_ok(
            &mcp_b,
            4,
            "kuropass_share_accept",
            json!({ "uri": web_url, "share_key": share_key }),
            secret_val,
        )
        .await;
        assert_eq!(claimed["mode"], "relay");
        assert_eq!(claimed["imported_count"], 1);

        // 6. Create offline inline link + claim
        let offline = call_ok(
            &mcp_a,
            5,
            "kuropass_share_create_link",
            json!({ "project": "acme", "offline": true }),
            secret_val,
        )
        .await;
        assert_eq!(offline["mode"], "offline");
        let off_claimed = call_ok(
            &mcp_b,
            6,
            "kuropass_share_accept",
            json!({
                "uri": offline["deep_link"],
                "share_key": offline["share_key"]
            }),
            secret_val,
        )
        .await;
        assert_eq!(off_claimed["mode"], "offline");
        assert_eq!(off_claimed["imported_count"], 1);

        // 7. Bob now sees imported handle via kuropass_list_handles (metadata only)
        let bob_handles = call_ok(&mcp_b, 7, "kuropass_list_handles", json!({}), secret_val).await;
        assert!(!bob_handles["handles"].as_array().unwrap().is_empty());

        // 8. Direct E2EE send (accept + reject paths)
        let sent_accept = call_ok(
            &mcp_a,
            8,
            "kuropass_share_send_direct",
            json!({
                "recipient_email": "bob@kuropass.com",
                "project": "acme",
                "title": "Direct Accept Test",
                "relay_url": relay_url
            }),
            secret_val,
        )
        .await;
        let sid_accept = sent_accept["share_id"].as_str().unwrap();
        let key_accept = sent_accept["share_key"].as_str().unwrap();

        let locked_inbox = call_ok(&mcp_b, 9, "kuropass_share_inbox", json!({ "relay_url": relay_url }), secret_val).await;
        let first_share = &locked_inbox["shares"][0];
        assert_eq!(first_share["share_id"], sid_accept);
        assert_eq!(first_share["unlocked"], false);

        let unlocked_inbox = call_ok(
            &mcp_b,
            10,
            "kuropass_share_inbox",
            json!({ "relay_url": relay_url, "share_key": key_accept }),
            secret_val,
        )
        .await;
        assert_eq!(unlocked_inbox["shares"][0]["unlocked"], true);

        let accepted = call_ok(
            &mcp_b,
            11,
            "kuropass_share_accept",
            json!({ "share_id": sid_accept, "share_key": key_accept, "relay_url": relay_url }),
            secret_val,
        )
        .await;
        assert_eq!(accepted["results"][0]["imported_count"], 1);

        let sent_reject = call_ok(
            &mcp_a,
            12,
            "kuropass_share_send_direct",
            json!({
                "recipient_email": "bob@kuropass.com",
                "project": "acme",
                "title": "Direct Reject Test",
                "relay_url": relay_url
            }),
            secret_val,
        )
        .await;
        let sid_reject = sent_reject["share_id"].as_str().unwrap();
        let rejected = call_ok(
            &mcp_b,
            13,
            "kuropass_share_accept",
            json!({ "share_id": sid_reject, "reject": true, "relay_url": relay_url }),
            secret_val,
        )
        .await;
        assert_eq!(rejected["results"][0]["action"], "reject");

        let empty_inbox = call_ok(&mcp_b, 14, "kuropass_share_inbox", json!({ "relay_url": relay_url }), secret_val).await;
        assert!(empty_inbox["shares"].as_array().unwrap().is_empty());
    }
}

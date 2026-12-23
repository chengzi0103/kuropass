use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use url::Url;
use veyl_proxy::ProxyState;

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
                    }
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
            "kuropass_list_handles" | "veyl_list_handles" => self.list_handles(args).await,
            "kuropass_list_projects" => self.list_projects(args).await,
            "kuropass_list_files" => self.list_files(args).await,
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
                "serverInfo": { "name": "kuropass", "version": env!("CARGO_PKG_VERSION") }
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
                "veyl_list_handles"
                | "kuropass_list_handles"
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
        assert!(list_raw.contains("kuropass_list_handles"));
        assert!(list_raw.contains("kuropass_list_projects"));
        assert!(list_raw.contains("kuropass_list_files"));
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

        let tools: Value = serde_json::from_str(
            &offline_handle_line(
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
                "http://127.0.0.1:4789",
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 6);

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
}

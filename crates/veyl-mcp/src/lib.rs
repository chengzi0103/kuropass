use std::sync::atomic::Ordering;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use url::Url;
use veyl_policy::StreamingRedactor;
use veyl_proxy::ProxyState;
use veyl_store::{InjectMode, PolicyAction};

pub struct McpServer {
    pub proxy_state: Arc<ProxyState>,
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
    pub fn new(proxy_state: Arc<ProxyState>, proxy_base_url: String) -> Arc<Self> {
        Arc::new(Self {
            proxy_state,
            proxy_base_url,
        })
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
        self.proxy_state.sync_from_store_if_changed().await;

        if matches!(name, "veyl_status" | "kuropass_status") {
            let unlocked = self.proxy_state.is_vault_unlocked().await;
            let routes_count = self.proxy_state.routes.read().await.len();
            let active_leases = self.proxy_state.placeholders.read().await.len();
            let total_requests = self.proxy_state.total_requests.load(Ordering::Relaxed);
            let blocked_exfils = self.proxy_state.blocked_exfils.load(Ordering::Relaxed);
            let mut payload = json!({
                "status": if unlocked { "unlocked" } else { "locked" },
                "unlocked": unlocked,
                "routes_count": routes_count,
                "active_leases": active_leases,
                "total_requests": total_requests,
                "blocked_exfils": blocked_exfils,
                "proxy_base_url": self.proxy_base_url,
            });
            if !unlocked {
                payload["hint"] = json!(
                    "KuroPass vault is locked. Run `kuropass unlock` in your terminal to unlock kuropassd."
                );
            }
            return (payload.to_string(), false);
        }

        if matches!(
            name,
            "veyl_list_handles"
                | "kuropass_list_handles"
                | "veyl_request_lease"
                | "kuropass_request_lease"
                | "veyl_http_request"
                | "kuropass_http_request"
        ) && !self.proxy_state.is_vault_unlocked().await
        {
            return (
                "KuroPass vault is locked. Run `kuropass unlock` in your terminal to unlock kuropassd, then retry."
                    .into(),
                true,
            );
        }

        match name {
            "veyl_list_handles" | "kuropass_list_handles" => {
                let env_filter = args["env"].as_str();
                let query = args["query"].as_str().map(|s| s.to_ascii_lowercase());
                let routes = self.proxy_state.routes.read().await;
                let mut handles = Vec::new();
                for r in routes.values() {
                    if let Some(ef) = env_filter {
                        if r.env != ef {
                            continue;
                        }
                    }
                    if let Some(ref q) = query {
                        if !r.route_alias.to_ascii_lowercase().contains(q)
                            && !r.title.to_ascii_lowercase().contains(q)
                            && !r
                                .allowed_hosts
                                .iter()
                                .any(|h| h.to_ascii_lowercase().contains(q))
                        {
                            continue;
                        }
                    }
                    let requires_approval_for: Vec<String> = r
                        .rules
                        .iter()
                        .filter(|rule| rule.action == PolicyAction::RequireApproval)
                        .map(|rule| format!("{} {}", rule.methods.join(","), rule.path_prefix))
                        .collect();
                    handles.push(json!({
                        "handle": r.route_alias,
                        "item_id": r.item_id,
                        "title": r.title,
                        "env": r.env,
                        "env_var": r.env_var,
                        "risk_tier": r.risk_tier,
                        "allowed_hosts": r.allowed_hosts,
                        "requires_approval_for": requires_approval_for,
                        "is_oauth": r.is_oauth,
                        "expires_at": r.expires_at,
                    }));
                }
                (json!({ "handles": handles }).to_string(), false)
            }
            "veyl_request_lease" | "kuropass_request_lease" => {
                let Some(handle) = args["handle"].as_str() else {
                    return ("missing required argument `handle`".into(), true);
                };
                let ttl_sec = args["ttl_sec"].as_u64().unwrap_or(300).clamp(30, 3600);
                let Some(lease) = self.proxy_state.mint_lease(handle, ttl_sec).await else {
                    return (format!("unknown handle `{handle}`"), true);
                };
                let (env_var_name, allowed_hosts) = {
                    let routes = self.proxy_state.routes.read().await;
                    match routes.get(handle) {
                        Some(r) => (r.env_var.clone(), r.allowed_hosts.clone()),
                        None => (None, Vec::new()),
                    }
                };
                self.proxy_state
                    .record_audit(
                        "kuropass-mcp",
                        "mcp_lease_minted",
                        Some(&lease.item_id),
                        None,
                        None,
                        None,
                        Some(201),
                        args["reason"].as_str().unwrap_or("mcp lease"),
                    )
                    .await;
                (
                    json!({
                        "lease_id": lease.lease_id,
                        "placeholder": lease.placeholder,
                        "proxy_base_url": format!("{}/r/{}", self.proxy_base_url.trim_end_matches('/'), lease.route_alias),
                        "env_var_name": env_var_name,
                        "allowed_hosts": allowed_hosts,
                        "expires_at": lease.expires_at,
                    })
                    .to_string(),
                    false,
                )
            }
            "veyl_http_request" | "kuropass_http_request" => self.exec_http_request(args).await,
            _ => (format!("unknown or forbidden tool `{name}`"), true),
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

        let Ok(parsed_url) = Url::parse(url_str) else {
            return (format!("invalid url `{url_str}`"), true);
        };
        let Some(host) = parsed_url.host_str() else {
            return ("url missing host".into(), true);
        };

        let mut entry = {
            let routes = self.proxy_state.routes.read().await;
            match routes.get(handle) {
                Some(r) => r.clone(),
                None => return (format!("unknown handle `{handle}`"), true),
            }
        };

        self.proxy_state
            .total_requests
            .fetch_add(1, Ordering::Relaxed);

        let body_str = args["body"].as_str();
        let body_json: Option<Value> = body_str.and_then(|s| serde_json::from_str(s).ok());
        if let Err(err) = self
            .proxy_state
            .authorize_request_detailed(
                &entry,
                "kuropass-mcp",
                method_str,
                host,
                parsed_url.path(),
                body_json.as_ref(),
                args["reason"].as_str(),
            )
            .await
        {
            return (err.message, true);
        }

        if let Err(e) = self.proxy_state.refresh_oauth_if_needed(&mut entry).await {
            return (format!("oauth refresh failed: {e}"), true);
        }

        let req_method = reqwest::Method::from_bytes(method_str.as_bytes())
            .unwrap_or(reqwest::Method::GET);
        let mut builder = self.proxy_state.http_client.request(req_method, url_str);
        let injected_header_lower = match entry.inject_mode {
            InjectMode::Header | InjectMode::Env => entry
                .header_name
                .as_deref()
                .unwrap_or("Authorization")
                .to_ascii_lowercase(),
            InjectMode::Basic => "authorization".to_string(),
            InjectMode::Query => String::new(),
        };
        if let Some(hdrs) = args["headers"].as_object() {
            for (k, v) in hdrs {
                let kl = k.to_ascii_lowercase();
                if kl == "host"
                    || kl == "content-length"
                    || (!injected_header_lower.is_empty() && kl == injected_header_lower)
                {
                    continue;
                }
                if let Some(vs) = v.as_str() {
                    builder = builder.header(k, vs);
                }
            }
        }
        match entry.inject_mode {
            InjectMode::Header | InjectMode::Env => {
                let hn = entry.header_name.as_deref().unwrap_or("Authorization");
                let hp = entry.header_prefix.as_deref().unwrap_or("");
                builder = builder.header(hn, format!("{hp}{}", entry.secret_value));
            }
            InjectMode::Query => {
                let qp = entry.header_name.as_deref().unwrap_or("api_key");
                builder = builder.query(&[(qp, entry.secret_value.as_str())]);
            }
            InjectMode::Basic => {
                builder = builder.header("Authorization", format!("Basic {}", entry.secret_value));
            }
        }
        if let Some(b) = body_str {
            builder = builder.body(b.to_string());
        }

        let resp = match builder.send().await {
            Ok(r) => r,
            Err(e) => return (format!("request failed: {e}"), true),
        };
        let status = resp.status().as_u16();
        let raw_bytes = resp.bytes().await.unwrap_or_default();

        let mut seeds = vec![(handle.to_string(), entry.secret_value.clone())];
        if let Some(ref rt) = entry.refresh_token {
            seeds.push((format!("{handle}_refresh"), rt.clone()));
        }
        let mut redactor = StreamingRedactor::new(&seeds);
        let mut clean = redactor.push(&raw_bytes);
        clean.extend_from_slice(&redactor.finish());
        let body_text = String::from_utf8_lossy(&clean).to_string();

        self.proxy_state
            .record_audit(
                "kuropass-mcp",
                "mcp_http_allow",
                Some(&entry.item_id),
                Some(host),
                Some(method_str),
                Some(parsed_url.path()),
                Some(i64::from(status)),
                args["reason"].as_str().unwrap_or("ok"),
            )
            .await;

        (
            json!({ "status": status, "body": body_text }).to_string(),
            false,
        )
    }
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

pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "veyl_list_handles",
            "description": "List available secret handles and policy boundaries (metadata only, never exposes secret values).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "env": { "type": "string" },
                    "query": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "veyl_http_request",
            "description": "Execute a policy-checked HTTPS request inside veyld with automatic secret injection and response redaction.",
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
            "name": "veyl_request_lease",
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
            "name": "veyl_status",
            "description": "Return veyld status, proxy URL, and active lease counts (no sensitive data).",
            "inputSchema": { "type": "object", "properties": {} }
        }),
    ]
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
    use veyl_store::{ApiSecretPayload, PolicyAction, PolicyRule, RiskTier, VaultStore};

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
        assert!(list_raw.contains("veyl_list_handles"));
        assert!(list_raw.contains("veyl_http_request"));
        assert!(list_raw.contains("veyl_request_lease"));
        assert!(list_raw.contains("veyl_status"));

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
        assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 4);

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
}

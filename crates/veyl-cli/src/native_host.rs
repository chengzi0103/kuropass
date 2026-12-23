use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{bail, Context, Result};
use rand::Rng;
use serde_json::{json, Value};
use url::Url;
use veyl_store::{totp, ItemPayload, LoginPayload, LoginUri, TotpConfig, UriMatchMode, VaultStore};

pub const DEFAULT_CHROME_EXTENSION_ID: &str = "hieaflimiejemeenlmlnmoaffinlfmnf";
pub const STORE_CHROME_EXTENSION_ID: &str = "mgnijabmmeifggloicngnhidmifokfpm";
pub const NATIVE_HOST_NAME: &str = "com.kuropass.native";
const MAX_NATIVE_MSG_BYTES: usize = 1_048_576;

pub fn default_db_path() -> PathBuf {
    #[cfg(target_os = "macos")]
    if let Some(home) = dirs::home_dir() {
        return home.join(".kuropass").join("kuropass.db");
    }
    #[cfg(target_os = "windows")]
    if let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
        return PathBuf::from(appdata).join("KuroPass").join("kuropass.db");
    }
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("kuropass")
        .join("kuropass.db")
}

pub fn read_native_message<R: Read>(reader: &mut R) -> Result<Option<Value>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let msg_len = u32::from_le_bytes(len_buf) as usize;
    if msg_len == 0 || msg_len > MAX_NATIVE_MSG_BYTES {
        bail!("invalid Chrome Native Messaging frame length: {msg_len}");
    }
    let mut payload = vec![0u8; msg_len];
    reader.read_exact(&mut payload)?;
    let val: Value = serde_json::from_slice(&payload).context("invalid JSON native message")?;
    Ok(Some(val))
}

pub fn write_native_message<W: Write>(writer: &mut W, val: &Value) -> Result<()> {
    let bytes = serde_json::to_vec(val)?;
    if bytes.len() > MAX_NATIVE_MSG_BYTES {
        bail!("response exceeds Native Messaging 1MB frame limit");
    }
    let len = (bytes.len() as u32).to_le_bytes();
    writer.write_all(&len)?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

pub struct NativeHostState {
    db_path: PathBuf,
    store: VaultStore,
    last_db_mtime: Option<SystemTime>,
    last_wal_mtime: Option<SystemTime>,
}

impl NativeHostState {
    pub fn open(db_path: PathBuf) -> Result<Self> {
        let store = VaultStore::open(&db_path)?;
        let (last_db_mtime, last_wal_mtime) = snapshot_mtimes(&db_path);
        Ok(Self {
            db_path,
            store,
            last_db_mtime,
            last_wal_mtime,
        })
    }

    fn reload_if_changed(&mut self) {
        if !self.store.is_unlocked() {
            return;
        }
        let (db_m, wal_m) = snapshot_mtimes(&self.db_path);
        if db_m != self.last_db_mtime || wal_m != self.last_wal_mtime {
            let _ = self.store.reload_in_memory_index();
            self.last_db_mtime = db_m;
            self.last_wal_mtime = wal_m;
        }
    }

    fn record_mtimes(&mut self) {
        let (db_m, wal_m) = snapshot_mtimes(&self.db_path);
        self.last_db_mtime = db_m;
        self.last_wal_mtime = wal_m;
    }

    pub fn handle_request(&mut self, req: Value) -> Value {
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let Some(cmd) = req.get("cmd").and_then(|v| v.as_str()) else {
            return json!({ "id": id, "ok": false, "error": "missing `cmd`" });
        };
        let args = req.get("args").cloned().unwrap_or_else(|| json!({}));

        match self.dispatch(cmd, args) {
            Ok(data) => json!({ "id": id, "ok": true, "data": data }),
            Err(e) => json!({ "id": id, "ok": false, "error": e }),
        }
    }

    fn dispatch(&mut self, cmd: &str, args: Value) -> Result<Value, String> {
        self.reload_if_changed();

        match cmd {
            "status" => {
                let initialized = self.store.is_initialized().map_err(|e| e.to_string())?;
                let unlocked = self.store.is_unlocked();
                let email = self.store.account_email().ok();
                let item_count = if unlocked {
                    self.store.list_summaries(None, None).map(|v| v.len()).unwrap_or(0)
                } else {
                    0
                };
                Ok(json!({
                    "initialized": initialized,
                    "unlocked": unlocked,
                    "email": email,
                    "item_count": item_count,
                    "db_path": self.db_path.to_string_lossy(),
                    "extension_id": DEFAULT_CHROME_EXTENSION_ID,
                    "store_extension_id": STORE_CHROME_EXTENSION_ID,
                }))
            }
            "unlock" => {
                let password = req_str(&args, "master_password")?;
                self.store.unlock(&password).map_err(|e| e.to_string())?;
                self.record_mtimes();
                let email = self.store.account_email().ok();
                let item_count = self.store.list_summaries(None, None).map(|v| v.len()).unwrap_or(0);
                Ok(json!({
                    "unlocked": true,
                    "email": email,
                    "item_count": item_count,
                }))
            }
            "lock" => {
                self.store.lock();
                Ok(json!({ "locked": true }))
            }
            "match_url" => {
                let url = req_str(&args, "url")?;
                let items = self.store.all_unlocked_items().map_err(|e| e.to_string())?;
                let mut matches = Vec::new();
                for (item_id, _vault_id, vt, payload) in items {
                    if let ItemPayload::Login(l) = payload {
                        if url_matches_login(&url, &l.uris) {
                            let (totp_code, totp_remaining) = match l.totp.as_ref() {
                                Some(cfg) => totp::compute_totp_code(
                                    &cfg.secret_b32,
                                    cfg.digits,
                                    cfg.period,
                                    &cfg.algorithm,
                                )
                                .map(|(c, r)| (Some(c), Some(r)))
                                .unwrap_or((None, None)),
                                None => (None, None),
                            };
                            matches.push(json!({
                                "item_id": item_id,
                                "vault_type": vt,
                                "title": l.title,
                                "username": l.username,
                                "has_password": !l.password.is_empty(),
                                "has_totp": l.totp.is_some(),
                                "totp_code": totp_code,
                                "totp_remaining": totp_remaining,
                                "uris": l.uris.iter().map(|u| u.uri.clone()).collect::<Vec<_>>(),
                            }));
                        }
                    }
                }
                matches.sort_by(|a, b| {
                    a["title"]
                        .as_str()
                        .unwrap_or("")
                        .cmp(b["title"].as_str().unwrap_or(""))
                });
                Ok(json!({ "matches": matches }))
            }
            "list_items" => {
                let query = args["query"].as_str();
                let kind_f = args["kind"].as_str();
                let mut items = self.store.list_summaries(query, None).map_err(|e| e.to_string())?;
                if let Some(k) = kind_f {
                    items.retain(|it| it.kind == k);
                }
                Ok(json!({ "items": items }))
            }
            "list_totp" => {
                let raw = self.store.list_totp_items().map_err(|e| e.to_string())?;
                let mut out = Vec::with_capacity(raw.len());
                for item in raw {
                    let (code, remaining_sec) = totp::compute_totp_code(
                        &item.secret_b32,
                        item.digits,
                        item.period,
                        &item.algorithm,
                    )
                    .unwrap_or_else(|_| ("------".into(), item.period.max(1)));
                    out.push(json!({
                        "item_id": item.item_id,
                        "title": item.title,
                        "username": item.username,
                        "issuer": item.issuer,
                        "account": item.account,
                        "digits": item.digits,
                        "period": item.period.max(1),
                        "algorithm": item.algorithm,
                        "code": code,
                        "remaining_sec": remaining_sec,
                    }));
                }
                Ok(json!({ "items": out }))
            }
            "get_fill_payload" => {
                let item_id = req_str(&args, "item_id")?;
                let page_url = args["page_url"].as_str();
                let payload = self.store.get_item(&item_id).map_err(|e| e.to_string())?;
                let ItemPayload::Login(l) = payload else {
                    return Err("仅网页登录条目支持自动填充".into());
                };
                let (totp_code, totp_remaining) = match l.totp.as_ref() {
                    Some(cfg) => totp::compute_totp_code(
                        &cfg.secret_b32,
                        cfg.digits,
                        cfg.period,
                        &cfg.algorithm,
                    )
                    .map(|(c, r)| (Some(c), Some(r)))
                    .unwrap_or((None, None)),
                    None => (None, None),
                };
                let host = page_url.and_then(|u| Url::parse(u).ok().and_then(|p| p.host_str().map(ToString::to_string)));
                let _ = self.store.append_audit(
                    "chrome-extension",
                    "browser_autofill",
                    Some(&item_id),
                    host.as_deref(),
                    None,
                    None,
                    Some(200),
                    "{}",
                );
                Ok(json!({
                    "item_id": item_id,
                    "title": l.title,
                    "username": l.username,
                    "password": l.password,
                    "totp_code": totp_code,
                    "totp_remaining": totp_remaining,
                }))
            }
            "get_item_secret" => {
                let item_id = req_str(&args, "item_id")?;
                let field = req_str(&args, "field")?;
                let payload = self.store.get_item(&item_id).map_err(|e| e.to_string())?;
                let ItemPayload::Login(l) = payload else {
                    return Err("仅支持获取网页登录字段".into());
                };
                let val = match field.as_str() {
                    "username" => l.username,
                    "password" => l.password,
                    "totp" => {
                        let cfg = l.totp.as_ref().ok_or("该条目无 TOTP 配置")?;
                        totp::compute_totp_code(
                            &cfg.secret_b32,
                            cfg.digits,
                            cfg.period,
                            &cfg.algorithm,
                        )?
                        .0
                    }
                    other => return Err(format!("未知字段 `{other}`")),
                };
                let _ = self.store.append_audit(
                    "chrome-extension",
                    "browser_copy",
                    Some(&item_id),
                    None,
                    None,
                    None,
                    Some(200),
                    &json!({ "field": field }).to_string(),
                );
                Ok(json!({ "value": val }))
            }
            "save_login" => {
                let raw_url = args["url"].as_str().unwrap_or("").trim().to_string();
                let username = args["username"].as_str().unwrap_or("").trim().to_string();
                let password = args["password"].as_str().unwrap_or("").to_string();
                let totp_raw = args["totp_uri"].as_str().map(str::trim).filter(|s| !s.is_empty());

                let parsed_url = Url::parse(&raw_url).ok();
                let host_label = parsed_url
                    .as_ref()
                    .and_then(|u| u.host_str())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "网页登录".to_string());
                let title = args["title"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| host_label.clone());

                let totp_cfg = if let Some(t_str) = totp_raw {
                    let mut parsed = totp::parse_otpauth_uri(t_str)?;
                    parsed.pop().map(|e| TotpConfig {
                        secret_b32: e.secret_b32,
                        digits: e.digits,
                        period: e.period,
                        algorithm: e.algorithm,
                        issuer: e.issuer.or_else(|| Some(title.clone())),
                        account: e.account.or_else(|| {
                            if username.is_empty() {
                                None
                            } else {
                                Some(username.clone())
                            }
                        }),
                    })
                } else {
                    None
                };

                // Update existing login if same host & username exist in personal vault
                let personal_vault_id = self
                    .store
                    .default_personal_vault_id()
                    .map_err(|e| e.to_string())?;
                let existing = self.store.all_unlocked_items().map_err(|e| e.to_string())?;
                let mut existing_match: Option<(String, String, LoginPayload)> = None;
                for (id, vid, _vt, p) in existing {
                    if let ItemPayload::Login(l) = p {
                        if vid == personal_vault_id
                            && l.username.eq_ignore_ascii_case(&username)
                            && !raw_url.is_empty()
                            && url_matches_login(&raw_url, &l.uris)
                        {
                            existing_match = Some((id, vid, l));
                            break;
                        }
                    }
                }

                let (saved_id, created) = if let Some((eid, evid, mut prev)) = existing_match {
                    if !password.is_empty() {
                        prev.password = password;
                    }
                    if let Some(cfg) = totp_cfg {
                        prev.totp = Some(cfg);
                    }
                    let id = self
                        .store
                        .put_item(&evid, Some(&eid), ItemPayload::Login(prev))
                        .map_err(|e| e.to_string())?;
                    (id, false)
                } else {
                    let origin_uri = parsed_url
                        .as_ref()
                        .map(|u| format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")))
                        .filter(|s| !s.ends_with("://"))
                        .unwrap_or(raw_url.clone());
                    let uris = if origin_uri.is_empty() {
                        vec![]
                    } else {
                        vec![LoginUri {
                            uri: origin_uri,
                            match_mode: UriMatchMode::Domain,
                        }]
                    };
                    let id = self
                        .store
                        .put_item(
                            &personal_vault_id,
                            None,
                            ItemPayload::Login(LoginPayload {
                                title: title.clone(),
                                project: None,
                                tags: vec!["browser".into()],
                                username,
                                password,
                                uris,
                                totp: totp_cfg,
                                notes: None,
                                attachments: vec![],
                            }),
                        )
                        .map_err(|e| e.to_string())?;
                    (id, true)
                };

                self.record_mtimes();
                let _ = self.store.append_audit(
                    "chrome-extension",
                    if created {
                        "browser_save_login"
                    } else {
                        "browser_update_login"
                    },
                    Some(&saved_id),
                    Some(&host_label),
                    None,
                    None,
                    Some(200),
                    "{}",
                );
                Ok(json!({ "item_id": saved_id, "created": created }))
            }
            "add_totp" => {
                let uri = req_str(&args, "uri")?;
                let parsed = totp::parse_otpauth_uri(&uri)?;
                let vault_id = self
                    .store
                    .default_personal_vault_id()
                    .map_err(|e| e.to_string())?;
                let mut count = 0usize;
                for (i, entry) in parsed.iter().enumerate() {
                    let custom_title = if i == 0 {
                        args["title"]
                            .as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    } else {
                        None
                    };
                    let custom_acct = if i == 0 {
                        args["account"]
                            .as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    } else {
                        None
                    };
                    let title = custom_title
                        .map(ToString::to_string)
                        .unwrap_or_else(|| entry.title.clone());
                    let acct = custom_acct
                        .map(ToString::to_string)
                        .or_else(|| entry.account.clone())
                        .unwrap_or_default();
                    self.store
                        .put_item(
                            &vault_id,
                            None,
                            ItemPayload::Login(LoginPayload {
                                title: title.clone(),
                                project: None,
                                tags: vec!["2fa".into(), "browser".into()],
                                username: acct.clone(),
                                password: String::new(),
                                uris: vec![],
                                totp: Some(TotpConfig {
                                    secret_b32: entry.secret_b32.clone(),
                                    digits: entry.digits,
                                    period: entry.period,
                                    algorithm: entry.algorithm.clone(),
                                    issuer: entry.issuer.clone().or(Some(title)),
                                    account: Some(acct).filter(|s| !s.is_empty()),
                                }),
                                notes: None,
                                attachments: vec![],
                            }),
                        )
                        .map_err(|e| e.to_string())?;
                    count += 1;
                }
                self.record_mtimes();
                Ok(json!({ "added_count": count }))
            }
            "generate_password" => {
                let len = args["length"].as_u64().unwrap_or(20).clamp(10, 64) as usize;
                let symbols = args["symbols"].as_bool().unwrap_or(true);
                let domain = args["domain"].as_str().unwrap_or("chrome");
                let pw = generate_strong_password(len, symbols);
                if self.store.is_unlocked() {
                    let _ = self.store.save_generator_draft(domain, &pw, "Chrome");
                    self.record_mtimes();
                }
                Ok(json!({ "password": pw }))
            }
            other => Err(format!("unknown native host command `{other}`")),
        }
    }
}

pub fn run_stdio_host(db_override: Option<PathBuf>) -> Result<()> {
    let db_path = db_override.unwrap_or_else(default_db_path);
    let mut state = NativeHostState::open(db_path)?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    while let Some(req) = read_native_message(&mut reader)? {
        let resp = state.handle_request(req);
        write_native_message(&mut writer, &resp)?;
    }
    Ok(())
}

pub fn url_matches_login(page_url: &str, uris: &[LoginUri]) -> bool {
    let Ok(parsed_page) = Url::parse(page_url) else {
        return false;
    };
    if !matches!(parsed_page.scheme(), "http" | "https") {
        return false;
    }
    let Some(page_host) = parsed_page.host_str().map(|h| h.to_ascii_lowercase()) else {
        return false;
    };
    let page_base = registrable_domain(&page_host);

    for entry in uris {
        let raw = entry.uri.trim();
        if raw.is_empty() {
            continue;
        }
        let normalized_raw = if raw.contains("://") {
            raw.to_string()
        } else {
            format!("https://{raw}")
        };
        let Ok(parsed_entry) = Url::parse(&normalized_raw) else {
            continue;
        };
        let Some(entry_host) = parsed_entry.host_str().map(|h| h.to_ascii_lowercase()) else {
            continue;
        };

        let matched = match entry.match_mode {
            UriMatchMode::Exact => {
                parsed_page.as_str().trim_end_matches('/')
                    == parsed_entry.as_str().trim_end_matches('/')
            }
            UriMatchMode::Host => page_host == entry_host,
            UriMatchMode::Domain => {
                page_host == entry_host || (!page_base.is_empty() && page_base == registrable_domain(&entry_host))
            }
            UriMatchMode::Regex => page_url.contains(raw),
        };
        if matched {
            return true;
        }
    }
    false
}

fn registrable_domain(host: &str) -> String {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean == "localhost" || clean.parse::<std::net::IpAddr>().is_ok() {
        return clean;
    }
    let parts: Vec<&str> = clean.split('.').collect();
    if parts.len() <= 2 {
        return clean;
    }
    let tail2 = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    const MULTI_TLD: &[&str] = &[
        "co.uk", "org.uk", "gov.uk", "ac.uk", "com.cn", "net.cn", "org.cn", "edu.cn", "com.hk",
        "com.tw", "com.au", "net.au", "co.jp", "ne.jp", "or.jp", "co.kr", "com.sg",
    ];
    if MULTI_TLD.contains(&tail2.as_str()) && parts.len() >= 3 {
        parts[parts.len() - 3..].join(".")
    } else {
        tail2
    }
}

pub fn install_chrome_native_host(
    host_binary: &Path,
    extra_extension_ids: &[String],
) -> Result<Vec<PathBuf>> {
    let mut allowed = vec![
        format!("chrome-extension://{DEFAULT_CHROME_EXTENSION_ID}/"),
        format!("chrome-extension://{STORE_CHROME_EXTENSION_ID}/"),
    ];
    for id in extra_extension_ids {
        let trimmed = id.trim();
        if !trimmed.is_empty() {
            let origin = if trimmed.starts_with("chrome-extension://") {
                if trimmed.ends_with('/') {
                    trimmed.to_string()
                } else {
                    format!("{trimmed}/")
                }
            } else {
                format!("chrome-extension://{trimmed}/")
            };
            if !allowed.contains(&origin) {
                allowed.push(origin);
            }
        }
    }

    let manifest = json!({
        "name": NATIVE_HOST_NAME,
        "description": "KuroPass zero-plaintext vault & 2FA native messaging bridge",
        "path": host_binary.to_string_lossy(),
        "type": "stdio",
        "allowed_origins": allowed,
    });
    let serialized = serde_json::to_string_pretty(&manifest)?;

    let mut written = Vec::new();
    let targets = native_messaging_dirs();
    for dir in targets {
        fs::create_dir_all(&dir)?;
        let stale = dir.join("sh.veyl.native.json");
        if stale.exists() {
            let _ = fs::remove_file(&stale);
        }
        let file = dir.join(format!("{NATIVE_HOST_NAME}.json"));
        fs::write(&file, &serialized)?;
        written.push(file);
    }
    Ok(written)
}

fn native_messaging_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    #[cfg(target_os = "macos")]
    if let Some(home) = dirs::home_dir() {
        let app_sup = home.join("Library").join("Application Support");
        let chrome_dir = app_sup.join("Google").join("Chrome");
        dirs.push(chrome_dir.join("NativeMessagingHosts"));

        for rel in [
            "BraveSoftware/Brave-Browser",
            "Microsoft Edge",
            "Chromium",
            "Arc/User Data",
        ] {
            let browser_root = app_sup.join(rel);
            if browser_root.exists() {
                dirs.push(browser_root.join("NativeMessagingHosts"));
            }
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(home) = dirs::home_dir() {
        let cfg = home.join(".config");
        dirs.push(cfg.join("google-chrome").join("NativeMessagingHosts"));
        if cfg.join("chromium").exists() {
            dirs.push(cfg.join("chromium").join("NativeMessagingHosts"));
        }
    }
    #[cfg(target_os = "windows")]
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        dirs.push(PathBuf::from(local).join("KuroPass"));
    }
    dirs
}

fn snapshot_mtimes(db_path: &Path) -> (Option<SystemTime>, Option<SystemTime>) {
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    let db_m = fs::metadata(db_path).and_then(|m| m.modified()).ok();
    let wal_m = fs::metadata(wal_path).and_then(|m| m.modified()).ok();
    (db_m, wal_m)
}

fn req_str(args: &Value, key: &str) -> Result<String, String> {
    args[key]
        .as_str()
        .map(ToString::to_string)
        .ok_or_else(|| format!("missing string argument `{key}`"))
}

fn generate_strong_password(length: usize, symbols: bool) -> String {
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const DIGIT: &[u8] = b"23456789";
    const SYM: &[u8] = b"!@#$%^&*-_=+";

    let mut rng = rand::thread_rng();
    let mut pool = Vec::new();
    pool.extend_from_slice(LOWER);
    pool.extend_from_slice(UPPER);
    pool.extend_from_slice(DIGIT);
    if symbols {
        pool.extend_from_slice(SYM);
    }

    let mut chars = Vec::with_capacity(length);
    chars.push(LOWER[rng.gen_range(0..LOWER.len())]);
    chars.push(UPPER[rng.gen_range(0..UPPER.len())]);
    chars.push(DIGIT[rng.gen_range(0..DIGIT.len())]);
    if symbols {
        chars.push(SYM[rng.gen_range(0..SYM.len())]);
    }
    while chars.len() < length {
        chars.push(pool[rng.gen_range(0..pool.len())]);
    }
    for i in (1..chars.len()).rev() {
        let j = rng.gen_range(0..=i);
        chars.swap(i, j);
    }
    String::from_utf8(chars).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use tempfile::TempDir;

    #[test]
    fn native_messaging_le32_framing_roundtrip() {
        let mut buf = Vec::new();
        let req = json!({ "id": 7, "cmd": "status" });
        write_native_message(&mut buf, &req).unwrap();
        assert_eq!(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize, buf.len() - 4);

        let mut cursor = Cursor::new(buf);
        let decoded = read_native_message(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded["id"], 7);
        assert_eq!(decoded["cmd"], "status");
        assert!(read_native_message(&mut cursor).unwrap().is_none());

        // Reject oversized frame length (> 1 MB)
        let mut bad = (2_000_000u32).to_le_bytes().to_vec();
        bad.extend_from_slice(b"{}");
        assert!(read_native_message(&mut Cursor::new(bad)).is_err());
    }

    #[test]
    fn strict_domain_matching_rejects_lookalikes() {
        let uris = vec![LoginUri {
            uri: "https://github.com/login".into(),
            match_mode: UriMatchMode::Domain,
        }];
        assert!(url_matches_login("https://accounts.github.com/signin", &uris));
        assert!(url_matches_login("https://github.com/settings", &uris));
        assert!(!url_matches_login("https://evil-github.com/login", &uris));
        assert!(!url_matches_login("https://github.com.evil.com/login", &uris));

        let host_only = vec![LoginUri {
            uri: "https://app.example.co.uk".into(),
            match_mode: UriMatchMode::Host,
        }];
        assert!(url_matches_login("https://app.example.co.uk/dash", &host_only));
        assert!(!url_matches_login("https://other.example.co.uk/dash", &host_only));
    }

    #[test]
    fn native_host_handler_unlock_save_match_fill_and_audit() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("kuropass.db");
        {
            let mut store = VaultStore::open(&db).unwrap();
            store
                .init_account("chrome@kuropass.com", "MasterPass#2026", "ChromeMac", "macos")
                .unwrap();
        }

        let mut host = NativeHostState::open(db.clone()).unwrap();
        let st1 = host.handle_request(json!({ "id": 1, "cmd": "status" }));
        assert_eq!(st1["ok"], true);
        assert_eq!(st1["data"]["initialized"], true);
        assert_eq!(st1["data"]["unlocked"], false);

        let unl = host.handle_request(json!({
            "id": 2,
            "cmd": "unlock",
            "args": { "master_password": "MasterPass#2026" }
        }));
        assert_eq!(unl["ok"], true);
        assert_eq!(unl["data"]["unlocked"], true);

        let saved = host.handle_request(json!({
            "id": 3,
            "cmd": "save_login",
            "args": {
                "title": "GitHub",
                "url": "https://github.com/login",
                "username": "chenzi",
                "password": "gh-password-xyz",
                "totp_uri": "otpauth://totp/GitHub:chenzi?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
            }
        }));
        assert_eq!(saved["ok"], true);
        let item_id = saved["data"]["item_id"].as_str().unwrap().to_string();

        let matched = host.handle_request(json!({
            "id": 4,
            "cmd": "match_url",
            "args": { "url": "https://gist.github.com/" }
        }));
        assert_eq!(matched["ok"], true);
        let arr = matched["data"]["matches"].as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["has_totp"], true);
        assert!(arr[0].get("password").is_none());

        let fill = host.handle_request(json!({
            "id": 5,
            "cmd": "get_fill_payload",
            "args": { "item_id": item_id, "page_url": "https://github.com/login" }
        }));
        assert_eq!(fill["ok"], true);
        assert_eq!(fill["data"]["username"], "chenzi");
        assert_eq!(fill["data"]["password"], "gh-password-xyz");
        assert_eq!(fill["data"]["totp_code"].as_str().unwrap().len(), 6);

        // Re-unlock with Master Password works cleanly
        host.handle_request(json!({ "id": 6, "cmd": "lock" }));
        let relock = host.handle_request(json!({
            "id": 7,
            "cmd": "unlock",
            "args": { "master_password": "MasterPass#2026" }
        }));
        assert_eq!(relock["ok"], true);

        let verify_store = VaultStore::open(&db).unwrap();
        assert!(verify_store.verify_audit_chain().unwrap() >= 3);
    }

    #[test]
    fn default_extension_ids_are_valid_and_distinct() {
        for id in [DEFAULT_CHROME_EXTENSION_ID, STORE_CHROME_EXTENSION_ID] {
            assert_eq!(id.len(), 32, "extension ID {id} must be 32 chars");
            assert!(
                id.bytes().all(|b| matches!(b, b'a'..=b'p')),
                "extension ID {id} must contain only a..p base16 chars"
            );
        }
        assert_ne!(DEFAULT_CHROME_EXTENSION_ID, STORE_CHROME_EXTENSION_ID);
    }
}

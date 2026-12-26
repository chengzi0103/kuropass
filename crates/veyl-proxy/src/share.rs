use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Mutex;
use veyl_crypto::validate_email;
use veyl_store::{AccountSharePubkeyBundle, VaultStore};

use crate::{now_unix, ProxyState};

pub const DEFAULT_RELAY_URL: &str = "https://sync.kuropass.com";
pub const FREE_MAX_SHARE_TTL_SEC: i64 = 7 * 86_400;
pub const FREE_MAX_SHARE_CLAIMS: i64 = 5;
pub const FREE_MAX_SHARE_PAYLOAD_BYTES: usize = 5 * 1024 * 1024;
pub const FULL_MAX_SHARE_TTL_SEC: i64 = 30 * 86_400;
pub const FULL_MAX_SHARE_CLAIMS: i64 = 100;
pub const FULL_MAX_SHARE_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedShareLink {
    RelayDrop {
        share_id: String,
        fragment_key: Option<String>,
        relay_url: Option<String>,
        share_key: Option<String>,
    },
    InlineArchive {
        sealed_b64: String,
        fragment_key: Option<String>,
        share_key: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
pub struct ShareCreateLinkReq {
    pub item_ids: Option<Vec<String>>,
    pub handles: Option<Vec<String>>,
    pub project: Option<String>,
    pub repo_id: Option<String>,
    pub title: Option<String>,
    pub ttl_sec: Option<i64>,
    pub max_claims: Option<i64>,
    pub share_key: Option<String>,
    pub require_share_key: Option<bool>,
    pub relay_url: Option<String>,
    pub offline: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct ShareSendDirectReq {
    pub recipient_email: String,
    pub item_ids: Option<Vec<String>>,
    pub handles: Option<Vec<String>>,
    pub project: Option<String>,
    pub repo_id: Option<String>,
    pub title: Option<String>,
    pub ttl_hours: Option<u64>,
    pub share_key: Option<String>,
    pub require_share_key: Option<bool>,
    pub relay_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ShareAcceptReq {
    pub uri: Option<String>,
    pub fragment_key: Option<String>,
    pub share_id: Option<String>,
    pub all: Option<bool>,
    pub reject: Option<bool>,
    pub share_key: Option<String>,
    pub relay_url: Option<String>,
}

fn format_byte_limit(bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    if bytes >= MIB && bytes % MIB == 0 {
        format!("{} MB", bytes / MIB)
    } else if bytes >= MIB {
        format!("{:.1} MB", bytes as f64 / MIB as f64)
    } else {
        format!("{bytes} 字节")
    }
}

fn format_ttl_limit(seconds: i64) -> String {
    if seconds <= 0 {
        return "0 秒".to_string();
    }
    if seconds % 86_400 == 0 {
        format!("{} 天", seconds / 86_400)
    } else if seconds % 3_600 == 0 {
        format!("{} 小时", seconds / 3_600)
    } else if seconds % 60 == 0 {
        format!("{} 分钟", seconds / 60)
    } else {
        format!("{seconds} 秒")
    }
}

fn default_ttl_for_tier(tier: &str) -> Option<i64> {
    if tier.is_empty() {
        return None;
    }
    Some(if tier == "free" {
        FREE_MAX_SHARE_TTL_SEC
    } else {
        FULL_MAX_SHARE_TTL_SEC
    })
}

fn default_claims_for_tier(tier: &str) -> Option<i64> {
    if tier.is_empty() {
        return None;
    }
    Some(if tier == "free" {
        FREE_MAX_SHARE_CLAIMS
    } else {
        FULL_MAX_SHARE_CLAIMS
    })
}

fn default_payload_bytes_for_tier(tier: &str) -> Option<usize> {
    if tier.is_empty() {
        return None;
    }
    Some(if tier == "free" {
        FREE_MAX_SHARE_PAYLOAD_BYTES
    } else {
        FULL_MAX_SHARE_PAYLOAD_BYTES
    })
}

pub fn format_relay_share_error(status: u16, body: &str, fallback: &str) -> String {
    if let Ok(decoded) = serde_json::from_str::<Value>(body) {
        if let Some(code) = decoded["code"].as_str() {
            match code {
                "DEVICE_LIMIT_EXCEEDED" => {
                    return "该同步节点已达设备数量上限，请先解绑闲置设备或切换其他同步节点"
                        .to_string();
                }
                "STORAGE_QUOTA_EXCEEDED" => {
                    return "该同步节点密文存储空间已达上限，请清理旧条目或切换其他同步节点"
                        .to_string();
                }
                "SHARE_PAYLOAD_TOO_LARGE" => {
                    let limit = decoded["max_share_payload_bytes"]
                        .as_u64()
                        .map(|b| format!("（当前上限 {}）", format_byte_limit(b)))
                        .unwrap_or_default();
                    return format!("分享内容超出当前套餐上限{limit}，请缩减分享内容后重试");
                }
                "SHARE_TTL_EXCEEDED" => {
                    let limit = decoded["max_share_ttl_sec"]
                        .as_i64()
                        .map(|s| format!("（最长 {}）", format_ttl_limit(s)))
                        .unwrap_or_default();
                    return format!("分享有效期超出当前套餐上限{limit}，请缩短有效期后重试");
                }
                "SHARE_CLAIMS_EXCEEDED" => {
                    let limit = decoded["max_share_claims"]
                        .as_i64()
                        .map(|c| format!("（最多 {c} 次）"))
                        .unwrap_or_default();
                    return format!("可提取次数超出当前套餐上限{limit}，请减少可提取次数后重试");
                }
                _ => {}
            }
        }
        if status == 413 {
            return "分享内容过大，超出服务端载荷上限，请缩减内容或附件后重试".to_string();
        }
        if status == 410 {
            let lower = body.to_ascii_lowercase();
            if lower.contains("claim limit") {
                return "该分享链接的提取次数已用完".to_string();
            }
            return "该分享链接已过期".to_string();
        }
        if status == 404 {
            return "该分享链接不存在或已被提取完".to_string();
        }
        if let Some(err) = decoded["error"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
            return format!("{fallback}: {err}");
        }
    }

    if status == 413 {
        return "分享内容过大，超出服务端载荷上限，请缩减内容或附件后重试".to_string();
    }
    if status == 410 {
        let lower = body.to_ascii_lowercase();
        if lower.contains("claim limit") {
            return "该分享链接的提取次数已用完".to_string();
        }
        return "该分享链接已过期".to_string();
    }
    if status == 404 {
        return "该分享链接不存在或已被提取完".to_string();
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        format!("{fallback} (HTTP {status})")
    } else {
        format!("{fallback} (HTTP {status}): {trimmed}")
    }
}

fn is_word_boundary(bytes: &[u8], idx: usize) -> bool {
    if idx >= bytes.len() {
        return true;
    }
    !bytes[idx].is_ascii_alphanumeric() && bytes[idx] != b'_'
}

fn extract_kp_share_key(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    if bytes.len() < 12 {
        return None;
    }
    for i in 0..=(bytes.len() - 12) {
        if i > 0 && !is_word_boundary(bytes, i - 1) {
            continue;
        }
        if !is_word_boundary(bytes, i + 12) {
            continue;
        }
        let s = &bytes[i..i + 12];
        if (s[0] == b'K' || s[0] == b'k')
            && (s[1] == b'P' || s[1] == b'p')
            && s[2] == b'-'
            && s[3..7].iter().all(|c| c.is_ascii_alphanumeric())
            && s[7] == b'-'
            && s[8..12].iter().all(|c| c.is_ascii_alphanumeric())
        {
            return std::str::from_utf8(s)
                .ok()
                .map(|m| m.to_ascii_uppercase());
        }
    }
    None
}

fn extract_labeled_share_key(text: &str) -> Option<String> {
    let labels = [
        "提取密钥",
        "分享密钥",
        "密钥",
        "access key",
        "share key",
        "accesskey",
        "sharekey",
    ];
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        for label in &labels {
            let search_pos = if label.is_ascii() {
                lower.find(label)
            } else {
                line.find(label)
            };
            if let Some(pos) = search_pos {
                let after = if label.is_ascii() {
                    &line[pos + label.len()..]
                } else {
                    &line[pos + label.len()..]
                };
                let after_trim = after.trim_start();
                if let Some(rest) = after_trim
                    .strip_prefix(':')
                    .or_else(|| after_trim.strip_prefix('：'))
                {
                    let val = rest.split_whitespace().next().unwrap_or("").trim();
                    if !val.is_empty() {
                        return Some(normalize_key_hint(val));
                    }
                }
            }
        }
    }
    None
}

fn normalize_key_hint(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() == 12 {
        if let Some(kp) = extract_kp_share_key(trimmed) {
            return kp;
        }
    }
    trimmed.to_string()
}

fn extract_first_url(text: &str) -> Option<String> {
    let prefixes = ["https://", "http://", "kuropass://", "kuroshare://"];
    let lower = text.to_ascii_lowercase();
    let mut best_start: Option<usize> = None;
    for prefix in &prefixes {
        if let Some(pos) = lower.find(prefix) {
            match best_start {
                None => best_start = Some(pos),
                Some(prev) if pos < prev => best_start = Some(pos),
                _ => {}
            }
        }
    }
    let start = best_start?;
    let tail = &text[start..];
    let end = tail
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>'))
        .unwrap_or(tail.len());
    Some(tail[..end].trim().to_string())
}

fn decode_b64_flexible(raw: &str) -> Option<Vec<u8>> {
    let clean = raw.trim();
    if clean.is_empty() {
        return None;
    }
    if clean.contains('-') || clean.contains('_') {
        URL_SAFE_NO_PAD
            .decode(clean.trim_end_matches('='))
            .ok()
    } else {
        STANDARD
            .decode(clean)
            .or_else(|_| URL_SAFE_NO_PAD.decode(clean.trim_end_matches('=')))
            .ok()
    }
}

fn is_uuid_like(raw: &str) -> bool {
    let b = raw.as_bytes();
    b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter().enumerate().all(|(i, c)| {
            matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit()
        })
}

pub fn parse_share_link_or_snippet(raw: &str) -> Result<ParsedShareLink, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("invalid share URI or share_id".to_string());
    }

    let extracted_key = extract_kp_share_key(text).or_else(|| extract_labeled_share_key(text));
    let candidate = extract_first_url(text).unwrap_or_else(|| text.to_string());

    let (raw_left, frag_from_uri) = match candidate.split_once('#') {
        Some((l, f)) => (
            l.trim(),
            Some(f.trim().to_string()).filter(|s| !s.is_empty()),
        ),
        None => (candidate.trim(), None),
    };
    let lower_left = raw_left.to_ascii_lowercase();

    if lower_left.starts_with("kuropass://share-inline")
        || lower_left.starts_with("kuroshare://v2")
    {
        let mut key_param: Option<String> = None;
        if let Ok(parsed) = Url::parse(raw_left) {
            for (k, v) in parsed.query_pairs() {
                if (k == "k" || k == "share_key") && !v.trim().is_empty() {
                    key_param = Some(normalize_key_hint(&v));
                }
            }
        }
        let frag = frag_from_uri.ok_or_else(|| "inline share link missing #sealed.fragment".to_string())?;
        let (sealed_b64u, frag_key) = frag
            .split_once('.')
            .ok_or_else(|| "inline share link missing `.` separator between ciphertext and fragment key".to_string())?;
        let sealed_bytes = decode_b64_flexible(sealed_b64u)
            .filter(|b| !b.is_empty())
            .ok_or_else(|| "inline share link has invalid base64 ciphertext".to_string())?;
        let clean_frag = frag_key.trim();
        if clean_frag.is_empty() {
            return Err("inline share link missing fragment key".to_string());
        }
        return Ok(ParsedShareLink::InlineArchive {
            sealed_b64: STANDARD.encode(sealed_bytes),
            fragment_key: Some(clean_frag.to_string()),
            share_key: extracted_key.or(key_param),
        });
    }

    if lower_left.starts_with("kuropass://share/") {
        let parsed = Url::parse(raw_left).map_err(|e| format!("invalid kuropass:// share link: {e}"))?;
        let share_id = parsed.path().trim_matches('/').to_string();
        if share_id.is_empty() {
            return Err("missing share_id in kuropass:// share link".to_string());
        }
        let mut relay_param: Option<String> = None;
        let mut key_param: Option<String> = None;
        for (k, v) in parsed.query_pairs() {
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            match k.as_ref() {
                "relay" => relay_param = Some(val.trim_end_matches('/').to_string()),
                "k" | "share_key" => key_param = Some(normalize_key_hint(val)),
                _ => {}
            }
        }
        return Ok(ParsedShareLink::RelayDrop {
            share_id,
            fragment_key: frag_from_uri,
            relay_url: relay_param,
            share_key: extracted_key.or(key_param),
        });
    }

    if lower_left.starts_with("http://") || lower_left.starts_with("https://") {
        let parsed = Url::parse(raw_left).map_err(|e| format!("invalid share web URL: {e}"))?;
        let mut id_param: Option<String> = None;
        let mut relay_param: Option<String> = None;
        let mut key_param: Option<String> = None;
        for (k, v) in parsed.query_pairs() {
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            match k.as_ref() {
                "id" => id_param = Some(val.to_string()),
                "relay" => relay_param = Some(val.trim_end_matches('/').to_string()),
                "k" | "share_key" => key_param = Some(normalize_key_hint(val)),
                _ => {}
            }
        }
        let share_id = id_param
            .or_else(|| {
                parsed
                    .path_segments()
                    .and_then(|mut s| s.next_back())
                    .filter(|seg| !seg.is_empty() && !seg.ends_with(".html"))
                    .map(ToString::to_string)
            })
            .ok_or_else(|| "missing `id` query parameter in share URL".to_string())?;
        let inferred_relay = relay_param.or_else(|| {
            let host = parsed.host_str()?;
            if host.eq_ignore_ascii_case("kuropass.com")
                || host.eq_ignore_ascii_case("www.kuropass.com")
            {
                return Some(DEFAULT_RELAY_URL.to_string());
            }
            let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
            Some(format!("{}://{host}{port_part}", parsed.scheme()))
        });
        return Ok(ParsedShareLink::RelayDrop {
            share_id,
            fragment_key: frag_from_uri,
            relay_url: inferred_relay,
            share_key: extracted_key.or(key_param),
        });
    }

    if frag_from_uri.is_some() && !is_uuid_like(raw_left) {
        if let Some(decoded) = decode_b64_flexible(raw_left) {
            if decoded.len() >= 32 {
                return Ok(ParsedShareLink::InlineArchive {
                    sealed_b64: STANDARD.encode(decoded),
                    fragment_key: frag_from_uri,
                    share_key: extracted_key,
                });
            }
        }
    }

    let share_id = raw_left.trim_matches('/').to_string();
    if share_id.is_empty() {
        return Err("invalid share URI or share_id".to_string());
    }
    Ok(ParsedShareLink::RelayDrop {
        share_id,
        fragment_key: frag_from_uri,
        relay_url: None,
        share_key: extracted_key,
    })
}

pub fn build_share_drop_links(
    relay: &str,
    share_id: &str,
    fragment_key: &str,
) -> Result<(String, String), String> {
    let clean_relay = relay.trim().trim_end_matches('/');
    let is_custom_relay =
        !clean_relay.is_empty() && !clean_relay.eq_ignore_ascii_case(DEFAULT_RELAY_URL);

    let mut web_url = Url::parse("https://kuropass.com/share.html")
        .map_err(|e| format!("failed to construct share web URL: {e}"))?;
    {
        let mut qp = web_url.query_pairs_mut();
        qp.append_pair("id", share_id);
        if is_custom_relay {
            qp.append_pair("relay", clean_relay);
        }
    }
    web_url.set_fragment(Some(fragment_key));

    let mut app_url = Url::parse(&format!("kuropass://share/{share_id}"))
        .map_err(|e| format!("failed to construct kuropass:// share link: {e}"))?;
    if is_custom_relay {
        app_url.query_pairs_mut().append_pair("relay", clean_relay);
    }
    app_url.set_fragment(Some(fragment_key));

    Ok((web_url.to_string(), app_url.to_string()))
}

fn validate_explicit_share_key(share_key: Option<&str>) -> Result<Option<String>, (u16, String)> {
    let Some(raw) = share_key.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.chars().count() < 4 {
        return Err((400, "提取密钥至少需要 4 个字符".to_string()));
    }
    Ok(Some(raw.to_string()))
}

fn clean_opt<'a>(raw: Option<&'a str>) -> Option<&'a str> {
    raw.map(str::trim).filter(|s| !s.is_empty())
}

impl ProxyState {
    async fn require_unlocked_store(&self) -> Result<Arc<Mutex<VaultStore>>, (u16, String)> {
        let Some(ref store_arc) = self.store else {
            return Err((
                503,
                "vault store is not attached; unlock KuroPass first".to_string(),
            ));
        };
        if !store_arc.lock().await.is_unlocked() {
            return Err((
                423,
                "vault is locked; unlock KuroPass first".to_string(),
            ));
        }
        Ok(store_arc.clone())
    }

    async fn resolve_relay_url_for_share(
        &self,
        store_arc: &Arc<Mutex<VaultStore>>,
        override_relay: Option<&str>,
    ) -> String {
        if let Some(ov) = clean_opt(override_relay) {
            return ov.trim_end_matches('/').to_string();
        }
        let guard = store_arc.lock().await;
        if let Ok(meta) = guard.get_sync_meta() {
            if let Some(url) = meta
                .relay_url
                .map(|u| u.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty())
            {
                return url;
            }
        }
        DEFAULT_RELAY_URL.to_string()
    }

    async fn resolve_share_target(
        &self,
        item_ids: Option<&[String]>,
        handles: Option<&[String]>,
        project: Option<&str>,
        repo_id: Option<&str>,
    ) -> Result<(Option<Vec<String>>, Option<String>), (u16, String)> {
        let clean_proj = clean_opt(project);
        let clean_repo = clean_opt(repo_id);
        if clean_proj.is_some() && clean_repo.is_some() {
            return Err((400, "pass either `project` or `repo_id`, not both".to_string()));
        }
        let target_opt = clean_proj
            .map(ToString::to_string)
            .or_else(|| clean_repo.map(|r| r.to_ascii_lowercase()));

        let mut merged_ids: Vec<String> = item_ids
            .unwrap_or(&[])
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        if let Some(hs) = handles.filter(|s| !s.is_empty()) {
            let mut unresolved = Vec::new();
            {
                let routes = self.routes.read().await;
                for h in hs {
                    let clean = h.trim();
                    if clean.is_empty() {
                        continue;
                    }
                    if let Some(entry) = routes.get(clean) {
                        merged_ids.push(entry.item_id.clone());
                    } else {
                        unresolved.push(clean.to_string());
                    }
                }
            }
            if !unresolved.is_empty() {
                self.sync_from_store().await;
                let routes = self.routes.read().await;
                for h in unresolved {
                    if let Some(entry) = routes.get(&h) {
                        merged_ids.push(entry.item_id.clone());
                    } else {
                        return Err((404, format!("unknown handle `{h}`")));
                    }
                }
            }
        }

        merged_ids.sort();
        merged_ids.dedup();
        if !merged_ids.is_empty() {
            return Ok((Some(merged_ids), target_opt));
        }
        if target_opt.is_some() {
            return Ok((None, target_opt));
        }
        Err((
            400,
            "provide `item_ids`, `handles`, `project`, or `repo_id`".to_string(),
        ))
    }

    async fn publish_share_pubkey_to_relay(
        &self,
        relay: &str,
        pubkey: &AccountSharePubkeyBundle,
        auth_token_b64: &str,
        silent: bool,
    ) -> Result<(), (u16, String)> {
        let resp = self
            .http_client
            .post(format!("{relay}/_veyl/shares/pubkey"))
            .timeout(Duration::from_secs(10))
            .header("X-Veyl-Account", &pubkey.account_id)
            .header("X-Veyl-Auth", auth_token_b64)
            .json(pubkey)
            .send()
            .await;
        match resp {
            Ok(r) => {
                let st = r.status().as_u16();
                if !(200..300).contains(&st) {
                    if silent {
                        return Ok(());
                    }
                    let body = r.text().await.unwrap_or_default();
                    return Err((st, format_relay_share_error(st, &body, "发布分享公钥失败")));
                }
                Ok(())
            }
            Err(e) => {
                if silent {
                    Ok(())
                } else {
                    Err((502, format!("failed to reach relay pubkey endpoint: {e}")))
                }
            }
        }
    }

    async fn fetch_inbox_raw_from_relay(
        &self,
        relay: &str,
        account_id: &str,
        auth_token_b64: &str,
    ) -> Result<Vec<Value>, (u16, String)> {
        let resp = self
            .http_client
            .get(format!("{relay}/_veyl/shares/inbox"))
            .timeout(Duration::from_secs(60))
            .header("X-Veyl-Account", account_id)
            .header("X-Veyl-Auth", auth_token_b64)
            .send()
            .await
            .map_err(|e| (502, format!("failed to reach relay inbox endpoint: {e}")))?;
        let st = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        if !(200..300).contains(&st) {
            return Err((st, format_relay_share_error(st, &body, "读取分享收件箱失败")));
        }
        let parsed: Value = serde_json::from_str(&body)
            .map_err(|e| (502, format!("invalid inbox JSON: {e}")))?;
        Ok(parsed["shares"].as_array().cloned().unwrap_or_default())
    }

    async fn ack_inbox_on_relay(
        &self,
        relay: &str,
        account_id: &str,
        auth_token_b64: &str,
        share_id: &str,
        action: &str,
    ) -> Result<(), (u16, String)> {
        let resp = self
            .http_client
            .post(format!("{relay}/_veyl/shares/inbox/{share_id}/ack"))
            .timeout(Duration::from_secs(15))
            .header("X-Veyl-Account", account_id)
            .header("X-Veyl-Auth", auth_token_b64)
            .json(&json!({ "action": action }))
            .send()
            .await
            .map_err(|e| (502, format!("failed to acknowledge inbox share: {e}")))?;
        let st = resp.status().as_u16();
        if !(200..300).contains(&st) {
            let body = resp.text().await.unwrap_or_default();
            return Err((st, format_relay_share_error(st, &body, "确认分享收件箱失败")));
        }
        Ok(())
    }

    pub async fn share_limits(&self, relay_override: Option<&str>) -> Result<Value, (u16, String)> {
        let store_arc = self.require_unlocked_store().await?;
        let relay = self
            .resolve_relay_url_for_share(&store_arc, relay_override)
            .await;
        let (my_pub, auth_token_b64) = {
            let guard = store_arc.lock().await;
            guard
                .export_share_pubkey_bundle()
                .map_err(|e| (500, e.to_string()))?
        };
        let resp = self
            .http_client
            .get(format!("{relay}/_veyl/devices"))
            .timeout(Duration::from_secs(10))
            .header("X-Veyl-Account", &my_pub.account_id)
            .header("X-Veyl-Auth", &auth_token_b64)
            .send()
            .await
            .map_err(|e| (502, format!("failed to fetch relay share limits: {e}")))?;
        let st = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        if !(200..300).contains(&st) {
            return Err((st, format_relay_share_error(st, &body, "读取分享套餐上限失败")));
        }
        let decoded: Value = serde_json::from_str(&body)
            .map_err(|e| (502, format!("invalid relay devices JSON: {e}")))?;
        let tier = decoded["tier"].as_str().unwrap_or("").trim().to_ascii_lowercase();
        let max_ttl = decoded["max_share_ttl_sec"]
            .as_i64()
            .or_else(|| default_ttl_for_tier(&tier));
        let max_claims = decoded["max_share_claims"]
            .as_i64()
            .or_else(|| default_claims_for_tier(&tier));
        let max_bytes = decoded["max_share_payload_bytes"]
            .as_u64()
            .or_else(|| default_payload_bytes_for_tier(&tier).map(|v| v as u64));
        Ok(json!({
            "ok": true,
            "relay_url": relay,
            "tier": tier,
            "max_share_ttl_sec": max_ttl,
            "max_share_claims": max_claims,
            "max_share_payload_bytes": max_bytes,
        }))
    }

    pub async fn share_create_link(&self, req: ShareCreateLinkReq) -> Result<Value, (u16, String)> {
        let store_arc = self.require_unlocked_store().await?;
        let (item_ids_opt, target_opt) = self
            .resolve_share_target(
                req.item_ids.as_deref(),
                req.handles.as_deref(),
                req.project.as_deref(),
                req.repo_id.as_deref(),
            )
            .await?;
        let share_key_opt = validate_explicit_share_key(req.share_key.as_deref())?;
        let use_share_key = req.require_share_key.unwrap_or(true);
        let ttl_sec = req.ttl_sec.unwrap_or(FREE_MAX_SHARE_TTL_SEC).max(60);
        let max_claims = req.max_claims.unwrap_or(FREE_MAX_SHARE_CLAIMS).max(1);
        let expires_at = now_unix().saturating_add(ttl_sec);
        let offline = req.offline.unwrap_or(false);

        let (exported, my_pub, auth_token_b64) = {
            let guard = store_arc.lock().await;
            let exp = guard
                .export_protected_share_bytes(
                    item_ids_opt.as_deref(),
                    target_opt.as_deref(),
                    clean_opt(req.title.as_deref()),
                    Some(expires_at),
                    share_key_opt.as_deref(),
                    use_share_key,
                )
                .map_err(|e| (400, e.to_string()))?;
            if offline {
                (exp, None, None)
            } else {
                let (pk, tok) = guard
                    .export_share_pubkey_bundle()
                    .map_err(|e| (500, e.to_string()))?;
                (exp, Some(pk), Some(tok))
            }
        };

        if offline {
            let sealed_b64u = URL_SAFE_NO_PAD.encode(&exported.sealed_bytes);
            return Ok(json!({
                "ok": true,
                "mode": "offline",
                "deep_link": format!("kuropass://share-inline#{sealed_b64u}.{}", exported.fragment_key),
                "share_key": exported.share_key,
                "requires_share_key": use_share_key,
                "share_scope": exported.share_scope,
                "repo_id": exported.repo_id,
                "title": exported.title,
                "item_count": exported.count,
                "expires_at": exported.expires_at,
                "max_claims": 0,
            }));
        }

        let relay = self
            .resolve_relay_url_for_share(&store_arc, req.relay_url.as_deref())
            .await;
        let my_pub = my_pub.expect("present in relay mode");
        let auth_token_b64 = auth_token_b64.expect("present in relay mode");
        let sealed_b64 = STANDARD.encode(&exported.sealed_bytes);

        let resp = self
            .http_client
            .post(format!("{relay}/_veyl/shares/drop"))
            .timeout(Duration::from_secs(60))
            .header("X-Veyl-Account", &my_pub.account_id)
            .header("X-Veyl-Auth", &auth_token_b64)
            .json(&json!({
                "sealed_b64": sealed_b64,
                "ttl_sec": ttl_sec,
                "max_claims": max_claims,
            }))
            .send()
            .await
            .map_err(|e| (502, format!("failed to create zero-knowledge share drop: {e}")))?;
        let st = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        if !(200..300).contains(&st) {
            return Err((
                st,
                format_relay_share_error(st, &body, "创建云端加密分享链接失败"),
            ));
        }
        let dj: Value = serde_json::from_str(&body)
            .map_err(|e| (502, format!("invalid share drop JSON: {e}")))?;
        let share_id = dj["share_id"]
            .as_str()
            .ok_or_else(|| (502, "missing share_id in relay response".to_string()))?;
        let (web_url, deep_link) =
            build_share_drop_links(&relay, share_id, &exported.fragment_key)
                .map_err(|e| (500, e))?;

        Ok(json!({
            "ok": true,
            "mode": "relay",
            "share_id": share_id,
            "web_url": web_url,
            "deep_link": deep_link,
            "relay_url": relay,
            "share_key": exported.share_key,
            "requires_share_key": use_share_key,
            "share_scope": exported.share_scope,
            "repo_id": exported.repo_id,
            "title": exported.title,
            "item_count": exported.count,
            "expires_at": dj["expires_at"],
            "max_claims": dj["max_claims"].as_i64().unwrap_or(max_claims),
        }))
    }

    pub async fn share_send_direct(&self, req: ShareSendDirectReq) -> Result<Value, (u16, String)> {
        let store_arc = self.require_unlocked_store().await?;
        let recipient_norm =
            validate_email(&req.recipient_email).map_err(|e| (400, e.to_string()))?;
        let (item_ids_opt, target_opt) = self
            .resolve_share_target(
                req.item_ids.as_deref(),
                req.handles.as_deref(),
                req.project.as_deref(),
                req.repo_id.as_deref(),
            )
            .await?;
        let share_key_opt = validate_explicit_share_key(req.share_key.as_deref())?;
        let use_share_key = req.require_share_key.unwrap_or(true);
        let relay = self
            .resolve_relay_url_for_share(&store_arc, req.relay_url.as_deref())
            .await;

        let (sender_pub, auth_token_b64) = {
            let guard = store_arc.lock().await;
            guard
                .export_share_pubkey_bundle()
                .map_err(|e| (500, e.to_string()))?
        };
        self.publish_share_pubkey_to_relay(&relay, &sender_pub, &auth_token_b64, false)
            .await?;

        let mut lookup_url = Url::parse(&format!("{relay}/_veyl/shares/pubkey"))
            .map_err(|e| (400, format!("invalid relay url: {e}")))?;
        lookup_url
            .query_pairs_mut()
            .append_pair("email", &recipient_norm);
        let lookup_resp = self
            .http_client
            .get(lookup_url)
            .timeout(Duration::from_secs(10))
            .header("X-Veyl-Account", &sender_pub.account_id)
            .header("X-Veyl-Auth", &auth_token_b64)
            .send()
            .await
            .map_err(|e| (502, format!("failed to lookup recipient share pubkey: {e}")))?;
        let lookup_st = lookup_resp.status().as_u16();
        let lookup_body = lookup_resp.text().await.unwrap_or_default();
        if !(200..300).contains(&lookup_st) {
            return Err((
                lookup_st,
                format_relay_share_error(lookup_st, &lookup_body, "查询接收方公钥失败"),
            ));
        }
        let lookup_json: Value = serde_json::from_str(&lookup_body)
            .map_err(|e| (502, format!("invalid pubkey lookup JSON: {e}")))?;
        let recipient_pub: AccountSharePubkeyBundle =
            serde_json::from_value(lookup_json["pubkey"].clone())
                .map_err(|e| (502, format!("invalid recipient pubkey bundle: {e}")))?;

        let expires_at = req
            .ttl_hours
            .filter(|&h| h > 0)
            .map(|h| now_unix().saturating_add((h as i64).saturating_mul(3600)));

        let (sealed, resolved_key) = {
            let guard = store_arc.lock().await;
            guard
                .seal_direct_share_with_key(
                    item_ids_opt.as_deref(),
                    target_opt.as_deref(),
                    clean_opt(req.title.as_deref()),
                    expires_at,
                    share_key_opt.as_deref(),
                    use_share_key,
                    &recipient_pub,
                )
                .map_err(|e| (400, e.to_string()))?
        };

        let send_resp = self
            .http_client
            .post(format!("{relay}/_veyl/shares/send"))
            .timeout(Duration::from_secs(60))
            .header("X-Veyl-Account", &sender_pub.account_id)
            .header("X-Veyl-Auth", &auth_token_b64)
            .json(&json!({
                "share_id": sealed.share_id,
                "recipient_email": recipient_norm,
                "sealed_b64": sealed.sealed_b64,
                "sender_sig_b64": sealed.sender_sig_b64,
                "expires_at": sealed.expires_at,
            }))
            .send()
            .await
            .map_err(|e| (502, format!("failed to send direct share: {e}")))?;
        let send_st = send_resp.status().as_u16();
        let send_body = send_resp.text().await.unwrap_or_default();
        if !(200..300).contains(&send_st) {
            return Err((
                send_st,
                format_relay_share_error(send_st, &send_body, "发送端到端加密分享失败"),
            ));
        }
        let send_json: Value = serde_json::from_str(&send_body)
            .map_err(|e| (502, format!("invalid send share JSON: {e}")))?;

        Ok(json!({
            "ok": true,
            "share_id": send_json["share_id"].as_str().unwrap_or(&sealed.share_id),
            "recipient_email": sealed.recipient_email,
            "share_scope": sealed.share_scope,
            "repo_id": sealed.repo_id,
            "title": sealed.title,
            "item_count": sealed.item_count,
            "requires_share_key": sealed.requires_share_key,
            "share_key": resolved_key,
            "relay_url": relay,
        }))
    }

    pub async fn share_list_inbox(
        &self,
        relay_override: Option<&str>,
        share_key: Option<&str>,
    ) -> Result<Value, (u16, String)> {
        let store_arc = self.require_unlocked_store().await?;
        let relay = self
            .resolve_relay_url_for_share(&store_arc, relay_override)
            .await;
        let (my_pub, auth_token_b64) = {
            let guard = store_arc.lock().await;
            guard
                .export_share_pubkey_bundle()
                .map_err(|e| (500, e.to_string()))?
        };
        let _ = self
            .publish_share_pubkey_to_relay(&relay, &my_pub, &auth_token_b64, true)
            .await;
        let raw_shares = self
            .fetch_inbox_raw_from_relay(&relay, &my_pub.account_id, &auth_token_b64)
            .await?;

        let key_opt = clean_opt(share_key);
        let mut previews = Vec::new();
        let mut invalid = Vec::new();
        {
            let guard = store_arc.lock().await;
            for entry in &raw_shares {
                let (Some(sid), Some(sender_acct), Some(sender_email), Some(sender_pk), Some(sealed_b64), Some(sender_sig)) = (
                    entry["share_id"].as_str(),
                    entry["sender_account_id"].as_str(),
                    entry["sender_email"].as_str(),
                    entry["sender_sign_pk_b64"].as_str(),
                    entry["sealed_b64"].as_str(),
                    entry["sender_sig_b64"].as_str(),
                ) else {
                    continue;
                };
                match guard.preview_direct_share_with_key(
                    sid,
                    sender_acct,
                    sender_email,
                    sender_pk,
                    sealed_b64,
                    sender_sig,
                    key_opt,
                ) {
                    Ok(p) => previews.push(p),
                    Err(e) => invalid.push(json!({ "share_id": sid, "error": e.to_string() })),
                }
            }
        }

        Ok(json!({
            "ok": true,
            "relay_url": relay,
            "shares": previews,
            "invalid": invalid,
        }))
    }

    pub async fn share_accept(&self, req: ShareAcceptReq) -> Result<Value, (u16, String)> {
        let store_arc = self.require_unlocked_store().await?;

        if let Some(uri_raw) = clean_opt(req.uri.as_deref()) {
            let parsed = parse_share_link_or_snippet(uri_raw).map_err(|e| (400, e))?;
            let (mode, share_id_opt, remaining_claims, sealed_bytes, parsed_frag, parsed_key) =
                match parsed {
                    ParsedShareLink::InlineArchive {
                        sealed_b64,
                        fragment_key,
                        share_key,
                    } => {
                        let bytes = STANDARD
                            .decode(sealed_b64.trim())
                            .map_err(|_| (400, "invalid inline share sealed_b64".to_string()))?;
                        ("offline", None, None, bytes, fragment_key, share_key)
                    }
                    ParsedShareLink::RelayDrop {
                        share_id,
                        fragment_key,
                        relay_url,
                        share_key,
                    } => {
                        let eff_relay = if clean_opt(req.relay_url.as_deref()).is_some() {
                            self.resolve_relay_url_for_share(&store_arc, req.relay_url.as_deref())
                                .await
                        } else {
                            self.resolve_relay_url_for_share(&store_arc, relay_url.as_deref())
                                .await
                        };
                        let resp = self
                            .http_client
                            .post(format!("{eff_relay}/_veyl/shares/drop/{share_id}/claim"))
                            .timeout(Duration::from_secs(60))
                            .send()
                            .await
                            .map_err(|e| (502, format!("failed to claim share drop: {e}")))?;
                        let st = resp.status().as_u16();
                        let body = resp.text().await.unwrap_or_default();
                        if !(200..300).contains(&st) {
                            return Err((
                                st,
                                format_relay_share_error(st, &body, "提取云端分享密文失败"),
                            ));
                        }
                        let claim_json: Value = serde_json::from_str(&body)
                            .map_err(|e| (502, format!("invalid claim response JSON: {e}")))?;
                        let sealed_b64 = claim_json["sealed_b64"].as_str().ok_or_else(|| {
                            (502, "missing sealed_b64 in claim response".to_string())
                        })?;
                        let bytes = STANDARD
                            .decode(sealed_b64.trim())
                            .map_err(|_| (502, "invalid sealed_b64 from relay".to_string()))?;
                        (
                            "relay",
                            Some(share_id),
                            claim_json["remaining_claims"].as_i64(),
                            bytes,
                            fragment_key,
                            share_key,
                        )
                    }
                };

            let fragment = clean_opt(req.fragment_key.as_deref())
                .map(ToString::to_string)
                .or(parsed_frag)
                .ok_or_else(|| {
                    (
                        400,
                        "missing fragment key (pass share URL with `#<frag>` or `fragment_key`)"
                            .to_string(),
                    )
                })?;
            let resolved_key = clean_opt(req.share_key.as_deref())
                .map(ToString::to_string)
                .or(parsed_key);

            let res = {
                let mut guard = store_arc.lock().await;
                guard
                    .accept_share_bytes_with_key(&sealed_bytes, &fragment, resolved_key.as_deref())
                    .map_err(|e| (400, e.to_string()))?
            };
            self.sync_from_store().await;

            return Ok(json!({
                "ok": true,
                "mode": mode,
                "share_id": share_id_opt,
                "remaining_claims": remaining_claims,
                "vault_id": res.vault_id,
                "share_scope": res.share_scope,
                "repo_id": res.repo_id,
                "title": res.title,
                "imported_count": res.imported_count,
                "imported_blobs": res.imported_blobs,
                "imported_item_ids": res.imported_item_ids,
                "has_higher_trust_conflict": res.has_higher_trust_conflict,
                "warning": res.warning,
            }));
        }

        let target_share_id = clean_opt(req.share_id.as_deref());
        let accept_all = req.all.unwrap_or(false);
        if target_share_id.is_none() && !accept_all {
            return Err((
                400,
                "provide `uri` (share link/snippet) or `share_id` / `all: true` (inbox direct share)"
                    .to_string(),
            ));
        }
        let reject = req.reject.unwrap_or(false);
        let relay = self
            .resolve_relay_url_for_share(&store_arc, req.relay_url.as_deref())
            .await;
        let (my_pub, auth_token_b64) = {
            let guard = store_arc.lock().await;
            guard
                .export_share_pubkey_bundle()
                .map_err(|e| (500, e.to_string()))?
        };
        let raw_shares = self
            .fetch_inbox_raw_from_relay(&relay, &my_pub.account_id, &auth_token_b64)
            .await?;

        let selected: Vec<Value> = if let Some(tid) = target_share_id {
            let matches: Vec<Value> = raw_shares
                .into_iter()
                .filter(|e| e["share_id"].as_str() == Some(tid))
                .collect();
            if matches.is_empty() {
                return Err((404, format!("share `{tid}` not found in inbox")));
            }
            matches
        } else {
            raw_shares
        };

        let key_opt = clean_opt(req.share_key.as_deref());
        let mut results = Vec::new();
        for entry in selected {
            let sid = entry["share_id"]
                .as_str()
                .ok_or_else(|| (502, "missing share_id in inbox entry".to_string()))?;
            if reject {
                self.ack_inbox_on_relay(&relay, &my_pub.account_id, &auth_token_b64, sid, "reject")
                    .await?;
                results.push(json!({ "share_id": sid, "action": "reject" }));
                continue;
            }
            let (Some(sender_acct), Some(sender_email), Some(sender_pk), Some(sealed_b64), Some(sender_sig)) = (
                entry["sender_account_id"].as_str(),
                entry["sender_email"].as_str(),
                entry["sender_sign_pk_b64"].as_str(),
                entry["sealed_b64"].as_str(),
                entry["sender_sig_b64"].as_str(),
            ) else {
                return Err((502, format!("incomplete direct share payload for `{sid}`")));
            };

            let res = {
                let mut guard = store_arc.lock().await;
                guard
                    .accept_direct_share_with_key(
                        sid,
                        sender_acct,
                        sender_email,
                        sender_pk,
                        sealed_b64,
                        sender_sig,
                        key_opt,
                    )
                    .map_err(|e| (400, e.to_string()))?
            };
            self.ack_inbox_on_relay(&relay, &my_pub.account_id, &auth_token_b64, sid, "accept")
                .await?;
            results.push(serde_json::to_value(&res).map_err(|e| (500, e.to_string()))?);
        }

        if !reject {
            self.sync_from_store().await;
        }

        Ok(json!({
            "ok": true,
            "relay_url": relay,
            "results": results,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_relay_quota_and_plain_413_errors() {
        let ttl_body = json!({
            "code": "SHARE_TTL_EXCEEDED",
            "max_share_ttl_sec": 604800
        })
        .to_string();
        assert!(format_relay_share_error(402, &ttl_body, "fail").contains("7 天"));

        let claims_body = json!({
            "code": "SHARE_CLAIMS_EXCEEDED",
            "max_share_claims": 5
        })
        .to_string();
        assert!(format_relay_share_error(402, &claims_body, "fail").contains("最多 5 次"));

        let bytes_body = json!({
            "code": "SHARE_PAYLOAD_TOO_LARGE",
            "max_share_payload_bytes": 5 * 1024 * 1024
        })
        .to_string();
        assert!(format_relay_share_error(413, &bytes_body, "fail").contains("5 MB"));

        assert_eq!(
            format_relay_share_error(
                413,
                "Failed to buffer the request body: length limit exceeded",
                "fail"
            ),
            "分享内容过大，超出服务端载荷上限，请缩减内容或附件后重试"
        );
        assert_eq!(
            format_relay_share_error(410, r#"{"error":"share drop claim limit reached"}"#, "fail"),
            "该分享链接的提取次数已用完"
        );
        assert_eq!(
            format_relay_share_error(410, r#"{"error":"share drop expired"}"#, "fail"),
            "该分享链接已过期"
        );
        assert_eq!(
            format_relay_share_error(404, r#"{"error":"not found"}"#, "fail"),
            "该分享链接不存在或已被提取完"
        );
    }

    #[test]
    fn parses_inline_archive_and_multiline_snippet() {
        let sample_bytes = b"kuropass-inline-ciphertext-sample-payload-123456";
        let b64u = URL_SAFE_NO_PAD.encode(sample_bytes);
        let inline_uri = format!("kuropass://share-inline#{b64u}.fragKey99");
        match parse_share_link_or_snippet(&inline_uri).unwrap() {
            ParsedShareLink::InlineArchive {
                sealed_b64,
                fragment_key,
                share_key,
            } => {
                assert_eq!(STANDARD.decode(sealed_b64).unwrap(), sample_bytes);
                assert_eq!(fragment_key.as_deref(), Some("fragKey99"));
                assert_eq!(share_key, None);
            }
            other => panic!("expected InlineArchive, got {other:?}"),
        }

        let snippet = "KuroPass 加密分享（Demo）\n打开或导入：https://kuropass.com/share.html?id=drop-abc#FragX\n提取密钥：kp-abcd-ef23";
        match parse_share_link_or_snippet(snippet).unwrap() {
            ParsedShareLink::RelayDrop {
                share_id,
                fragment_key,
                relay_url,
                share_key,
            } => {
                assert_eq!(share_id, "drop-abc");
                assert_eq!(fragment_key.as_deref(), Some("FragX"));
                assert_eq!(relay_url.as_deref(), Some(DEFAULT_RELAY_URL));
                assert_eq!(share_key.as_deref(), Some("KP-ABCD-EF23"));
            }
            other => panic!("expected RelayDrop, got {other:?}"),
        }
    }
}

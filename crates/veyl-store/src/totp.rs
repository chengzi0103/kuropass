use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

use crate::TotpConfig;

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedTotpEntry {
    pub title: String,
    pub issuer: Option<String>,
    pub account: Option<String>,
    pub secret_b32: String,
    pub digits: u8,
    pub period: u64,
    pub algorithm: String,
}

/// Computes an RFC 6238 TOTP code using SHA1, SHA256, or SHA512.
pub fn compute_totp_code(
    secret_b32: &str,
    digits: u8,
    period: u64,
    algorithm: &str,
) -> Result<(String, u64), String> {
    let key = decode_base32(secret_b32)?;
    if key.is_empty() {
        return Err("empty TOTP secret".into());
    }
    let period = period.max(1);
    let digits = digits.clamp(6, 8);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    compute_totp_at(&key, digits, period, algorithm, now)
}

pub fn compute_totp_at(
    key: &[u8],
    digits: u8,
    period: u64,
    algorithm: &str,
    unix_sec: u64,
) -> Result<(String, u64), String> {
    let period = period.max(1);
    let digits = digits.clamp(6, 8);
    let counter = unix_sec / period;
    let remaining = period - (unix_sec % period);
    let counter_bytes = counter.to_be_bytes();

    let digest: Vec<u8> = match algorithm.trim().to_ascii_uppercase().as_str() {
        "" | "SHA1" | "SHA-1" => {
            let mut mac = HmacSha1::new_from_slice(key).map_err(|e| e.to_string())?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        "SHA256" | "SHA-256" => {
            let mut mac = HmacSha256::new_from_slice(key).map_err(|e| e.to_string())?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        "SHA512" | "SHA-512" => {
            let mut mac = HmacSha512::new_from_slice(key).map_err(|e| e.to_string())?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        other => return Err(format!("unsupported TOTP algorithm `{other}`")),
    };

    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let bin = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let modulo = 10u32.pow(u32::from(digits));
    let code = format!("{:0width$}", bin % modulo, width = digits as usize);
    Ok((code, remaining))
}

/// Parses `otpauth://totp/...`, `otpauth-migration://offline?data=...`, `steam://...`, or raw Base32.
pub fn parse_otpauth_uri(raw: &str) -> Result<Vec<ParsedTotpEntry>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty 2FA input".into());
    }

    if trimmed
        .to_ascii_lowercase()
        .starts_with("otpauth-migration://")
    {
        return parse_google_migration_uri(trimmed);
    }

    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        let parsed = Url::parse(trimmed).map_err(|e| format!("invalid otpauth URL: {e}"))?;
        let host = parsed.host_str().unwrap_or("totp").to_ascii_lowercase();
        if host != "totp" {
            return Err(format!("unsupported otpauth type `{host}` (only TOTP supported)"));
        }

        let label_raw = percent_decode(parsed.path().trim_start_matches('/'));
        let (label_issuer, label_account) = if let Some(idx) = label_raw.find(':') {
            (
                Some(label_raw[..idx].trim().to_string()).filter(|s| !s.is_empty()),
                Some(label_raw[idx + 1..].trim().to_string()).filter(|s| !s.is_empty()),
            )
        } else {
            (
                None,
                Some(label_raw.trim().to_string()).filter(|s| !s.is_empty()),
            )
        };

        let mut secret = None;
        let mut issuer_param = None;
        let mut digits: u8 = 6;
        let mut period: u64 = 30;
        let mut algorithm = "SHA1".to_string();

        for (k, v) in parsed.query_pairs() {
            match k.to_ascii_lowercase().as_str() {
                "secret" => secret = Some(v.to_string()),
                "issuer" => {
                    let t = v.trim().to_string();
                    if !t.is_empty() {
                        issuer_param = Some(t);
                    }
                }
                "digits" => {
                    if let Ok(d) = v.parse::<u8>() {
                        digits = d.clamp(6, 8);
                    }
                }
                "period" => {
                    if let Ok(p) = v.parse::<u64>() {
                        if p > 0 {
                            period = p;
                        }
                    }
                }
                "algorithm" => {
                    let up = v.trim().to_ascii_uppercase();
                    if matches!(up.as_str(), "SHA1" | "SHA256" | "SHA512") {
                        algorithm = up;
                    }
                }
                _ => {}
            }
        }

        let secret_clean = normalize_base32(&secret.ok_or("missing `secret` in otpauth URI")?)?;
        let issuer = issuer_param.or(label_issuer);
        let title = match (&issuer, &label_account) {
            (Some(iss), Some(acc)) if !acc.eq_ignore_ascii_case(iss) => format!("{iss} ({acc})"),
            (Some(iss), _) => iss.clone(),
            (None, Some(acc)) => acc.clone(),
            (None, None) => "2FA 验证码".to_string(),
        };

        return Ok(vec![ParsedTotpEntry {
            title,
            issuer,
            account: label_account,
            secret_b32: secret_clean,
            digits,
            period,
            algorithm,
        }]);
    }

    if let Some(rest) = trimmed.strip_prefix("steam://") {
        let clean = normalize_base32(rest)?;
        return Ok(vec![ParsedTotpEntry {
            title: "Steam Guard".into(),
            issuer: Some("Steam".into()),
            account: None,
            secret_b32: clean,
            digits: 6,
            period: 30,
            algorithm: "SHA1".into(),
        }]);
    }

    // Raw Base32 fallback
    let clean = normalize_base32(trimmed)?;
    Ok(vec![ParsedTotpEntry {
        title: "2FA 密钥".into(),
        issuer: None,
        account: None,
        secret_b32: clean,
        digits: 6,
        period: 30,
        algorithm: "SHA1".into(),
    }])
}

pub fn build_otpauth_uri(title: &str, username: &str, cfg: &TotpConfig) -> String {
    let issuer = cfg
        .issuer
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(title);
    let account = cfg
        .account
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(if username.trim().is_empty() {
            "user"
        } else {
            username
        });
    let label = format!(
        "{}:{}",
        percent_encode_component(issuer),
        percent_encode_component(account)
    );
    let secret = cfg
        .secret_b32
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_ascii_uppercase();
    let alg = if cfg.algorithm.trim().is_empty() {
        "SHA1"
    } else {
        cfg.algorithm.trim()
    };
    format!(
        "otpauth://totp/{label}?secret={secret}&issuer={}&algorithm={alg}&digits={}&period={}",
        percent_encode_component(issuer),
        cfg.digits.clamp(6, 8),
        cfg.period.max(1)
    )
}

fn parse_google_migration_uri(raw: &str) -> Result<Vec<ParsedTotpEntry>, String> {
    let parsed = Url::parse(raw).map_err(|e| format!("invalid migration URL: {e}"))?;
    let data_param = parsed
        .query_pairs()
        .find(|(k, _)| k == "data")
        .map(|(_, v)| v.to_string())
        .ok_or("missing `data` parameter in otpauth-migration URI")?;

    let mut b64 = data_param.replace(' ', "+").replace('-', "+").replace('_', "/");
    while b64.len() % 4 != 0 {
        b64.push('=');
    }
    let bytes = STANDARD
        .decode(&b64)
        .or_else(|_| URL_SAFE_NO_PAD.decode(data_param.trim()))
        .map_err(|e| format!("invalid base64 migration payload: {e}"))?;

    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let (tag, next) = read_varint(&bytes, pos)?;
        pos = next;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        match (field_num, wire_type) {
            (1, 2) => {
                let (len, start) = read_varint(&bytes, pos)?;
                let end = start
                    .checked_add(len as usize)
                    .filter(|e| *e <= bytes.len())
                    .ok_or("truncated migration entry")?;
                pos = end;
                if let Some(entry) = decode_migration_otp_params(&bytes[start..end])? {
                    entries.push(entry);
                }
            }
            (_, 0) => {
                let (_, next_p) = read_varint(&bytes, pos)?;
                pos = next_p;
            }
            (_, 2) => {
                let (len, start) = read_varint(&bytes, pos)?;
                pos = start
                    .checked_add(len as usize)
                    .filter(|e| *e <= bytes.len())
                    .ok_or("truncated migration payload field")?;
            }
            (_, 5) => pos = pos.checked_add(4).ok_or("truncated fixed32")?,
            (_, 1) => pos = pos.checked_add(8).ok_or("truncated fixed64")?,
            _ => return Err("unsupported wire type in migration protobuf".into()),
        }
    }

    if entries.is_empty() {
        return Err("no TOTP entries found in otpauth-migration payload".into());
    }
    Ok(entries)
}

fn decode_migration_otp_params(buf: &[u8]) -> Result<Option<ParsedTotpEntry>, String> {
    let mut pos = 0usize;
    let mut secret_bytes = Vec::new();
    let mut name = String::new();
    let mut issuer = String::new();
    let mut alg = "SHA1".to_string();
    let mut digits = 6u8;
    let mut otp_type = 2u64; // default TOTP

    while pos < buf.len() {
        let (tag, next) = read_varint(buf, pos)?;
        pos = next;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        match (field_num, wire_type) {
            (1, 2) => {
                let (len, start) = read_varint(buf, pos)?;
                let end = start + len as usize;
                if end > buf.len() {
                    return Err("truncated otp secret".into());
                }
                secret_bytes = buf[start..end].to_vec();
                pos = end;
            }
            (2, 2) => {
                let (len, start) = read_varint(buf, pos)?;
                let end = start + len as usize;
                if end > buf.len() {
                    return Err("truncated otp name".into());
                }
                name = String::from_utf8_lossy(&buf[start..end]).to_string();
                pos = end;
            }
            (3, 2) => {
                let (len, start) = read_varint(buf, pos)?;
                let end = start + len as usize;
                if end > buf.len() {
                    return Err("truncated otp issuer".into());
                }
                issuer = String::from_utf8_lossy(&buf[start..end]).to_string();
                pos = end;
            }
            (4, 0) => {
                let (val, next_p) = read_varint(buf, pos)?;
                pos = next_p;
                alg = match val {
                    2 => "SHA256".into(),
                    3 => "SHA512".into(),
                    _ => "SHA1".into(),
                };
            }
            (5, 0) => {
                let (val, next_p) = read_varint(buf, pos)?;
                pos = next_p;
                digits = match val {
                    2 => 8,
                    _ => 6,
                };
            }
            (6, 0) => {
                let (val, next_p) = read_varint(buf, pos)?;
                pos = next_p;
                otp_type = val;
            }
            (_, 0) => {
                let (_, next_p) = read_varint(buf, pos)?;
                pos = next_p;
            }
            (_, 2) => {
                let (len, start) = read_varint(buf, pos)?;
                pos = (start + len as usize).min(buf.len());
            }
            (_, 5) => pos = (pos + 4).min(buf.len()),
            (_, 1) => pos = (pos + 8).min(buf.len()),
            _ => break,
        }
    }

    // Ignore HOTP-only entries (type == 1) without failing the whole batch unless empty
    if otp_type == 1 || secret_bytes.is_empty() {
        return Ok(None);
    }

    let (parsed_iss, account) = if let Some(idx) = name.find(':') {
        (
            name[..idx].trim().to_string(),
            Some(name[idx + 1..].trim().to_string()).filter(|s| !s.is_empty()),
        )
    } else {
        (
            String::new(),
            Some(name.trim().to_string()).filter(|s| !s.is_empty()),
        )
    };
    let final_issuer = if !issuer.trim().is_empty() {
        Some(issuer.trim().to_string())
    } else if !parsed_iss.is_empty() {
        Some(parsed_iss)
    } else {
        None
    };

    let title = match (&final_issuer, &account) {
        (Some(iss), Some(acc)) if !acc.eq_ignore_ascii_case(iss) => format!("{iss} ({acc})"),
        (Some(iss), _) => iss.clone(),
        (None, Some(acc)) => acc.clone(),
        (None, None) => "Google Authenticator".to_string(),
    };

    Ok(Some(ParsedTotpEntry {
        title,
        issuer: final_issuer,
        account,
        secret_b32: encode_base32(&secret_bytes),
        digits,
        period: 30,
        algorithm: alg,
    }))
}

fn read_varint(buf: &[u8], mut pos: usize) -> Result<(u64, usize), String> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = *buf.get(pos).ok_or("unexpected EOF reading varint")?;
        pos += 1;
        val |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok((val, pos));
        }
        shift += 7;
    }
    Err("malformed varint".into())
}

fn normalize_base32(input: &str) -> Result<String, String> {
    let decoded = decode_base32(input)?;
    if decoded.is_empty() {
        return Err("empty Base32 TOTP secret".into());
    }
    Ok(encode_base32(&decoded))
}

pub fn decode_base32(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;

    for ch in input.chars() {
        if ch.is_whitespace() || ch == '=' || ch == '-' {
            continue;
        }
        let val = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u8) - b'A',
            '2'..='7' => (ch as u8) - b'2' + 26,
            _ => return Err(format!("invalid base32 char `{ch}`")),
        };
        buffer = (buffer << 5) | u32::from(val);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xFF) as u8);
        }
    }
    Ok(out)
}

pub fn encode_base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1F) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1F) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(val) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(val);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode_component(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_sha256_sha512_vectors() {
        // RFC 6238 test secret ASCII "12345678901234567890" at T = 59
        let key_sha1 = b"12345678901234567890";
        let (code1, _) = compute_totp_at(key_sha1, 8, 30, "SHA1", 59).unwrap();
        assert_eq!(code1, "94287082");

        let key_sha256 = b"12345678901234567890123456789012";
        let (code256, _) = compute_totp_at(key_sha256, 8, 30, "SHA256", 59).unwrap();
        assert_eq!(code256, "46119246");

        let key_sha512 = b"1234567890123456789012345678901234567890123456789012345678901234";
        let (code512, _) = compute_totp_at(key_sha512, 8, 30, "SHA512", 59).unwrap();
        assert_eq!(code512, "90693936");
    }

    #[test]
    fn parse_otpauth_and_build_roundtrip() {
        let uri = "otpauth://totp/GitHub:chenzi%40veyl.sh?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=6&period=30";
        let entries = parse_otpauth_uri(uri).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].issuer.as_deref(), Some("GitHub"));
        assert_eq!(entries[0].account.as_deref(), Some("chenzi@veyl.sh"));
        assert_eq!(entries[0].secret_b32, "JBSWY3DPEHPK3PXP");
        assert_eq!(entries[0].algorithm, "SHA256");

        let cfg = TotpConfig {
            secret_b32: entries[0].secret_b32.clone(),
            digits: entries[0].digits,
            period: entries[0].period,
            algorithm: entries[0].algorithm.clone(),
            issuer: entries[0].issuer.clone(),
            account: entries[0].account.clone(),
        };
        let rebuilt = build_otpauth_uri(&entries[0].title, "", &cfg);
        let reparsed = parse_otpauth_uri(&rebuilt).unwrap();
        assert_eq!(reparsed[0], entries[0]);
    }

    #[test]
    fn parse_google_authenticator_migration_protobuf() {
        // Construct a valid MigrationPayload containing 1 TOTP entry (secret = "Hello!", name = "alice@example.com", issuer = "GitLab")
        let mut otp = Vec::new();
        // field 1 secret: b"Hello!\xde\xad\xbe\xef"
        let sec = b"Hello!\xde\xad\xbe\xef";
        otp.push((1 << 3) | 2);
        otp.push(sec.len() as u8);
        otp.extend_from_slice(sec);
        // field 2 name
        let name = b"alice@example.com";
        otp.push((2 << 3) | 2);
        otp.push(name.len() as u8);
        otp.extend_from_slice(name);
        // field 3 issuer
        let iss = b"GitLab";
        otp.push((3 << 3) | 2);
        otp.push(iss.len() as u8);
        otp.extend_from_slice(iss);
        // field 4 algorithm = 2 (SHA256)
        otp.push((4 << 3) | 0);
        otp.push(2);
        // field 5 digits = 1 (6)
        otp.push((5 << 3) | 0);
        otp.push(1);
        // field 6 type = 2 (TOTP)
        otp.push((6 << 3) | 0);
        otp.push(2);

        let mut payload = Vec::new();
        payload.push((1 << 3) | 2);
        payload.push(otp.len() as u8);
        payload.extend_from_slice(&otp);

        let encoded = STANDARD.encode(&payload);
        let uri = format!("otpauth-migration://offline?data={encoded}");
        let entries = parse_otpauth_uri(&uri).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].issuer.as_deref(), Some("GitLab"));
        assert_eq!(entries[0].account.as_deref(), Some("alice@example.com"));
        assert_eq!(entries[0].algorithm, "SHA256");
        assert_eq!(entries[0].secret_b32, encode_base32(sec));
    }
}

use std::collections::HashMap;

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::totp::parse_otpauth_uri;
use crate::{
    CustomField, ItemPayload, LoginPayload, LoginUri, SecureNotePayload, SshKeyPayload,
    TotpConfig, UriMatchMode,
};

type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BitwardenPreview {
    pub format: String,
    pub encrypted: bool,
    pub needs_password: bool,
    pub total_items: usize,
    pub login_count: usize,
    pub totp_count: usize,
    pub note_count: usize,
    pub ssh_count: usize,
    pub card_count: usize,
    pub identity_count: usize,
}

#[derive(Debug, Deserialize)]
struct BwExportFile {
    #[serde(default)]
    encrypted: bool,
    #[serde(rename = "passwordProtected", default)]
    password_protected: bool,
    #[serde(default)]
    salt: Option<String>,
    #[serde(rename = "kdfType", default)]
    kdf_type: Option<u32>,
    #[serde(rename = "kdfIterations", default)]
    kdf_iterations: Option<u32>,
    #[serde(rename = "kdfMemory", default)]
    kdf_memory: Option<u32>,
    #[serde(rename = "kdfParallelism", default)]
    kdf_parallelism: Option<u32>,
    #[serde(rename = "encKeyValidation_DO_NOT_EDIT", default)]
    enc_validation: Option<String>,
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    folders: Vec<BwFolder>,
    #[serde(default)]
    items: Vec<BwItem>,
}

#[derive(Debug, Deserialize)]
struct BwFolder {
    id: String,
    name: String,
}

#[derive(Debug, Deserialize)]
struct BwItem {
    #[serde(rename = "type")]
    item_type: u8,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(rename = "folderId", default)]
    folder_id: Option<String>,
    #[serde(default)]
    favorite: bool,
    #[serde(default)]
    fields: Vec<BwField>,
    #[serde(default)]
    login: Option<BwLogin>,
    #[serde(default)]
    card: Option<serde_json::Value>,
    #[serde(default)]
    identity: Option<serde_json::Value>,
    #[serde(rename = "sshKey", default)]
    ssh_key: Option<BwSshKey>,
}

#[derive(Debug, Deserialize)]
struct BwField {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(rename = "type", default)]
    field_type: u8,
}

#[derive(Debug, Deserialize)]
struct BwLogin {
    #[serde(default)]
    uris: Vec<BwUri>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    totp: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BwUri {
    #[serde(default)]
    uri: Option<String>,
    #[serde(rename = "match", default)]
    match_mode: Option<u8>,
}

#[derive(Debug, Deserialize)]
struct BwSshKey {
    #[serde(rename = "privateKey", default)]
    private_key: Option<String>,
    #[serde(rename = "publicKey", default)]
    public_key: Option<String>,
}

pub fn preview_bitwarden(content: &str, password: Option<&str>) -> Result<BitwardenPreview, String> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err("文件内容为空".into());
    }
    if trimmed.starts_with('{') {
        let outer: BwExportFile =
            serde_json::from_str(trimmed).map_err(|e| format!("无效的 Bitwarden JSON: {e}"))?;
        if outer.encrypted && password.map(|p| p.is_empty()).unwrap_or(true) {
            return Ok(BitwardenPreview {
                format: if outer.password_protected {
                    "encrypted_json".into()
                } else {
                    "account_encrypted_json".into()
                },
                encrypted: true,
                needs_password: outer.password_protected,
                total_items: 0,
                login_count: 0,
                totp_count: 0,
                note_count: 0,
                ssh_count: 0,
                card_count: 0,
                identity_count: 0,
            });
        }
    }
    let (preview, _) = parse_bitwarden_items(content, password)?;
    Ok(preview)
}

pub fn parse_bitwarden_items(
    content: &str,
    password: Option<&str>,
) -> Result<(BitwardenPreview, Vec<ItemPayload>), String> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err("文件内容为空".into());
    }

    if trimmed.starts_with('{') {
        let outer: BwExportFile =
            serde_json::from_str(trimmed).map_err(|e| format!("无效的 Bitwarden JSON: {e}"))?;
        if outer.encrypted {
            if !outer.password_protected {
                return Err(
                    "检测到未设密码的 Bitwarden 账户绑定加密 JSON（Account-restricted）。请在 Bitwarden 导出时选择「.json（未加密）」或「.json（受密码保护）」或「.csv」"
                        .into(),
                );
            }
            let pw = password
                .filter(|p| !p.is_empty())
                .ok_or("该 Bitwarden 备份已设密码保护，请输入导出密码")?;
            let decrypted_json = decrypt_bitwarden_protected_json(&outer, pw)?;
            let inner: BwExportFile = serde_json::from_str(&decrypted_json)
                .map_err(|e| format!("解密成功但内部 JSON 解析失败: {e}"))?;
            return convert_bw_json(inner, "encrypted_json", true);
        }
        return convert_bw_json(outer, "json", false);
    }

    convert_bw_csv(trimmed)
}

fn convert_bw_json(
    export: BwExportFile,
    format: &str,
    was_encrypted: bool,
) -> Result<(BitwardenPreview, Vec<ItemPayload>), String> {
    let folders: HashMap<String, String> = export
        .folders
        .into_iter()
        .map(|f| (f.id, f.name))
        .collect();

    let mut payloads = Vec::new();
    let mut login_count = 0usize;
    let mut totp_count = 0usize;
    let mut note_count = 0usize;
    let mut ssh_count = 0usize;
    let mut card_count = 0usize;
    let mut identity_count = 0usize;

    for item in export.items {
        let title = item
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("未命名条目")
            .to_string();

        let mut tags = Vec::new();
        if let Some(fid) = item.folder_id.as_deref() {
            if let Some(folder_name) = folders.get(fid) {
                if !folder_name.trim().is_empty() {
                    tags.push(folder_name.trim().to_string());
                }
            }
        }
        if item.favorite {
            tags.push("favorite".into());
        }
        tags.push("bitwarden".into());

        match item.item_type {
            1 => {
                // Login
                let login = item.login.unwrap_or(BwLogin {
                    uris: Vec::new(),
                    username: None,
                    password: None,
                    totp: None,
                });
                let uris = login
                    .uris
                    .into_iter()
                    .filter_map(|u| {
                        let raw = u.uri?.trim().to_string();
                        if raw.is_empty() {
                            return None;
                        }
                        let mode = match u.match_mode {
                            Some(1) => UriMatchMode::Host,
                            Some(3) => UriMatchMode::Exact,
                            Some(4) => UriMatchMode::Regex,
                            _ => UriMatchMode::Domain,
                        };
                        Some(LoginUri {
                            uri: raw,
                            match_mode: mode,
                        })
                    })
                    .collect();

                let totp = parse_optional_totp(login.totp.as_deref(), &title);
                if totp.is_some() {
                    totp_count += 1;
                }
                let mut notes_buf = item.notes.unwrap_or_default();
                append_fields_to_notes(&mut notes_buf, &item.fields);
                let notes = if notes_buf.trim().is_empty() {
                    None
                } else {
                    Some(notes_buf)
                };

                payloads.push(ItemPayload::Login(LoginPayload {
                    attachments: Vec::new(),
                    project: None,
                    title,
                    tags,
                    username: login.username.unwrap_or_default(),
                    password: login.password.unwrap_or_default(),
                    uris,
                    totp,
                    notes,
                }));
                login_count += 1;
            }
            2 => {
                // Secure Note
                let mut md = item.notes.unwrap_or_default();
                let custom_fields = map_custom_fields(&item.fields);
                if md.trim().is_empty() && !custom_fields.is_empty() {
                    md = format!("# {title}");
                }
                payloads.push(ItemPayload::SecureNote(SecureNotePayload {
                    attachments: Vec::new(),
                    project: None,
                    title,
                    tags,
                    markdown: md,
                    custom_fields,
                }));
                note_count += 1;
            }
            3 => {
                // Card -> SecureNote preserving fields cleanly
                let mut custom_fields = map_custom_fields(&item.fields);
                if let Some(serde_json::Value::Object(map)) = item.card {
                    for (k, v) in map {
                        if let Some(s) = v.as_str().filter(|s| !s.is_empty()) {
                            custom_fields.push(CustomField {
                                label: k.clone(),
                                value: s.to_string(),
                                hidden: matches!(k.as_str(), "number" | "code"),
                            });
                        }
                    }
                }
                tags.push("card".into());
                payloads.push(ItemPayload::SecureNote(SecureNotePayload {
                    attachments: Vec::new(),
                    project: None,
                    title,
                    tags,
                    markdown: item.notes.unwrap_or_default(),
                    custom_fields,
                }));
                card_count += 1;
            }
            4 => {
                // Identity -> SecureNote
                let mut custom_fields = map_custom_fields(&item.fields);
                if let Some(serde_json::Value::Object(map)) = item.identity {
                    for (k, v) in map {
                        if let Some(s) = v.as_str().filter(|s| !s.is_empty()) {
                            custom_fields.push(CustomField {
                                label: k.clone(),
                                value: s.to_string(),
                                hidden: matches!(
                                    k.as_str(),
                                    "ssn" | "passportNumber" | "licenseNumber"
                                ),
                            });
                        }
                    }
                }
                tags.push("identity".into());
                payloads.push(ItemPayload::SecureNote(SecureNotePayload {
                    attachments: Vec::new(),
                    project: None,
                    title,
                    tags,
                    markdown: item.notes.unwrap_or_default(),
                    custom_fields,
                }));
                identity_count += 1;
            }
            5 => {
                // SSH Key
                let ssh = item.ssh_key.unwrap_or(BwSshKey {
                    private_key: None,
                    public_key: None,
                });
                let priv_k = ssh.private_key.unwrap_or_default();
                let algo = if priv_k.contains("RSA") {
                    "rsa"
                } else {
                    "ed25519"
                }
                .to_string();
                payloads.push(ItemPayload::SshKey(SshKeyPayload {
                    attachments: Vec::new(),
                    project: None,
                    title,
                    tags,
                    algorithm: algo,
                    private_key: priv_k,
                    public_key: ssh.public_key.unwrap_or_default(),
                    passphrase: None,
                    fingerprint: None,
                    source_path: None,
                    hosts: Vec::new(),
                    notes: item.notes.clone(),
                }));
                ssh_count += 1;
            }
            _ => {}
        }
    }

    let preview = BitwardenPreview {
        format: format.into(),
        encrypted: was_encrypted,
        needs_password: false,
        total_items: payloads.len(),
        login_count,
        totp_count,
        note_count,
        ssh_count,
        card_count,
        identity_count,
    };
    Ok((preview, payloads))
}

fn convert_bw_csv(csv_text: &str) -> Result<(BitwardenPreview, Vec<ItemPayload>), String> {
    let rows = parse_csv_rows(csv_text)?;
    if rows.is_empty() {
        return Err("CSV 文件为空".into());
    }
    let headers: Vec<String> = rows[0]
        .iter()
        .map(|h| h.trim().trim_start_matches('\u{feff}').to_ascii_lowercase())
        .collect();
    let idx = |name: &str| headers.iter().position(|h| h == name);

    let i_folder = idx("folder");
    let i_fav = idx("favorite");
    let i_type = idx("type").ok_or("无效 Bitwarden CSV：缺少 `type` 列")?;
    let i_name = idx("name").ok_or("无效 Bitwarden CSV：缺少 `name` 列")?;
    let i_notes = idx("notes");
    let i_fields = idx("fields");
    let i_uri = idx("login_uri");
    let i_user = idx("login_username");
    let i_pass = idx("login_password");
    let i_totp = idx("login_totp");

    let get_col = |row: &[String], col: Option<usize>| -> String {
        col.and_then(|c| row.get(c))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };

    let mut payloads = Vec::new();
    let mut login_count = 0usize;
    let mut totp_count = 0usize;
    let mut note_count = 0usize;

    for row in rows.iter().skip(1) {
        if row.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        let kind = get_col(row, Some(i_type)).to_ascii_lowercase();
        let title_raw = get_col(row, Some(i_name));
        let title = if title_raw.is_empty() {
            "未命名条目".to_string()
        } else {
            title_raw
        };
        let mut tags = Vec::new();
        let folder = get_col(row, i_folder);
        if !folder.is_empty() {
            tags.push(folder);
        }
        if get_col(row, i_fav) == "1" {
            tags.push("favorite".into());
        }
        tags.push("bitwarden".into());

        let notes_raw = get_col(row, i_notes);
        let fields_raw = get_col(row, i_fields);

        if kind == "note" || kind == "card" || kind == "identity" {
            let mut md = notes_raw;
            if !fields_raw.is_empty() {
                if !md.is_empty() {
                    md.push_str("\n\n");
                }
                md.push_str(&fields_raw);
            }
            payloads.push(ItemPayload::SecureNote(SecureNotePayload {
                attachments: Vec::new(),
                project: None,
                title,
                tags,
                markdown: md,
                custom_fields: Vec::new(),
            }));
            note_count += 1;
        } else {
            let uri_raw = get_col(row, i_uri);
            let uris = uri_raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|u| LoginUri {
                    uri: u.to_string(),
                    match_mode: UriMatchMode::Domain,
                })
                .collect();
            let totp_raw = get_col(row, i_totp);
            let totp = parse_optional_totp(Some(totp_raw.as_str()), &title);
            if totp.is_some() {
                totp_count += 1;
            }
            let mut combined_notes = notes_raw;
            if !fields_raw.is_empty() {
                if !combined_notes.is_empty() {
                    combined_notes.push_str("\n\n");
                }
                combined_notes.push_str(&fields_raw);
            }
            payloads.push(ItemPayload::Login(LoginPayload {
                attachments: Vec::new(),
                project: None,
                title,
                tags,
                username: get_col(row, i_user),
                password: get_col(row, i_pass),
                uris,
                totp,
                notes: if combined_notes.is_empty() {
                    None
                } else {
                    Some(combined_notes)
                },
            }));
            login_count += 1;
        }
    }

    let preview = BitwardenPreview {
        format: "csv".into(),
        encrypted: false,
        needs_password: false,
        total_items: payloads.len(),
        login_count,
        totp_count,
        note_count,
        ssh_count: 0,
        card_count: 0,
        identity_count: 0,
    };
    Ok((preview, payloads))
}

fn parse_optional_totp(raw_opt: Option<&str>, fallback_title: &str) -> Option<TotpConfig> {
    let raw = raw_opt?.trim();
    if raw.is_empty() {
        return None;
    }
    let parsed = parse_otpauth_uri(raw).ok()?;
    let first = parsed.into_iter().next()?;
    Some(TotpConfig {
        secret_b32: first.secret_b32,
        digits: first.digits,
        period: first.period,
        algorithm: first.algorithm,
        issuer: first.issuer.or_else(|| Some(fallback_title.to_string())),
        account: first.account,
    })
}

fn append_fields_to_notes(notes: &mut String, fields: &[BwField]) {
    for f in fields {
        let k = f.name.as_deref().unwrap_or("").trim();
        let v = f.value.as_deref().unwrap_or("");
        if k.is_empty() && v.is_empty() {
            continue;
        }
        if !notes.is_empty() {
            notes.push('\n');
        }
        notes.push_str(&format!("{k}: {v}"));
    }
}

fn map_custom_fields(fields: &[BwField]) -> Vec<CustomField> {
    fields
        .iter()
        .filter_map(|f| {
            let label = f.name.as_deref().unwrap_or("").trim().to_string();
            let value = f.value.as_deref().unwrap_or("").to_string();
            if label.is_empty() && value.is_empty() {
                return None;
            }
            Some(CustomField {
                label,
                value,
                hidden: f.field_type == 1,
            })
        })
        .collect()
}

fn decrypt_bitwarden_protected_json(outer: &BwExportFile, password: &str) -> Result<String, String> {
    let salt = outer
        .salt
        .as_deref()
        .ok_or("加密 JSON 缺少 salt 字段")?;
    let kdf_type = outer.kdf_type.unwrap_or(0);
    let iterations = outer.kdf_iterations.unwrap_or(600_000).max(1);

    let mut master_key = [0u8; 32];
    match kdf_type {
        0 => {
            pbkdf2_hmac::<Sha256>(password.as_bytes(), salt.as_bytes(), iterations, &mut master_key);
        }
        1 => {
            let mem_kib = outer.kdf_memory.unwrap_or(64).saturating_mul(1024).max(1024);
            let par = outer.kdf_parallelism.unwrap_or(4).max(1);
            let params = Params::new(mem_kib, iterations, par, Some(32))
                .map_err(|e| format!("Argon2 参数错误: {e}"))?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            let salt_hash = Sha256::digest(salt.as_bytes());
            argon2
                .hash_password_into(password.as_bytes(), &salt_hash, &mut master_key)
                .map_err(|e| format!("Argon2id 派生失败: {e}"))?;
        }
        other => return Err(format!("不支持的 Bitwarden KDF 类型 {other}")),
    }

    // Bitwarden HKDF-Expand(PRK = master_key, info = "enc" | "mac")
    let hk = Hkdf::<Sha256>::from_prk(&master_key)
        .map_err(|_| "HKDF-Expand PRK 长度无效".to_string())?;
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    hk.expand(b"enc", &mut enc_key)
        .map_err(|_| "HKDF enc 失败")?;
    hk.expand(b"mac", &mut mac_key)
        .map_err(|_| "HKDF mac 失败")?;

    if let Some(val_cipher) = outer.enc_validation.as_deref() {
        decrypt_bitwarden_cipherstring(val_cipher, &enc_key, &mac_key)
            .map_err(|_| "Bitwarden 导出密码错误（校验失败）".to_string())?;
    }

    let data_cipher = outer
        .data
        .as_deref()
        .ok_or("加密 JSON 缺少 data 密文段")?;
    let pt = decrypt_bitwarden_cipherstring(data_cipher, &enc_key, &mac_key)
        .map_err(|_| "Bitwarden 导出密码错误或密文损坏".to_string())?;
    String::from_utf8(pt).map_err(|e| format!("解密内容非有效 UTF-8: {e}"))
}

pub fn decrypt_bitwarden_cipherstring(
    cipher_str: &str,
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let (enc_type, rest) = cipher_str
        .split_once('.')
        .ok_or("无效 Bitwarden CipherString 格式")?;
    if enc_type != "2" {
        return Err(format!("仅支持 CipherType 2 (AES-256-CBC + HMAC)，收到 `{enc_type}`"));
    }
    let parts: Vec<&str> = rest.split('|').collect();
    if parts.len() != 3 {
        return Err("CipherString 缺少 iv|ct|mac 分段".into());
    }
    let iv = STANDARD.decode(parts[0]).map_err(|e| e.to_string())?;
    let mut ct = STANDARD.decode(parts[1]).map_err(|e| e.to_string())?;
    let mac = STANDARD.decode(parts[2]).map_err(|e| e.to_string())?;

    let mut verifier = <HmacSha256 as Mac>::new_from_slice(mac_key).map_err(|e| e.to_string())?;
    verifier.update(&iv);
    verifier.update(&ct);
    let expected_mac = verifier.finalize().into_bytes();
    if mac.len() != expected_mac.len() || mac.ct_eq(expected_mac.as_slice()).unwrap_u8() != 1 {
        return Err("HMAC-SHA256 验签失败".into());
    }

    let iv_arr: [u8; 16] = iv
        .try_into()
        .map_err(|_| "AES-CBC IV 长度非 16 字节".to_string())?;
    let pt = Aes256CbcDec::new(enc_key.into(), &iv_arr.into())
        .decrypt_padded_mut::<Pkcs7>(&mut ct)
        .map_err(|_| "AES-256-CBC PKCS7 解密失败".to_string())?;
    Ok(pt.to_vec())
}

fn parse_csv_rows(input: &str) -> Result<Vec<Vec<String>>, String> {
    let mut rows = Vec::new();
    let mut cur_row = Vec::new();
    let mut cur_field = String::new();
    let mut chars = input.chars().peekable();
    let mut in_quotes = false;

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur_field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur_field.push(c);
            }
        } else {
            match c {
                '"' if cur_field.is_empty() => in_quotes = true,
                ',' => {
                    cur_row.push(std::mem::take(&mut cur_field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    cur_row.push(std::mem::take(&mut cur_field));
                    rows.push(std::mem::take(&mut cur_row));
                }
                '\n' => {
                    cur_row.push(std::mem::take(&mut cur_field));
                    rows.push(std::mem::take(&mut cur_row));
                }
                _ => cur_field.push(c),
            }
        }
    }
    if in_quotes {
        return Err("CSV 引号未闭合".into());
    }
    if !cur_field.is_empty() || !cur_row.is_empty() {
        cur_row.push(cur_field);
        rows.push(cur_row);
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{block_padding::Pkcs7 as EncPkcs7, BlockEncryptMut};
    type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;

    #[test]
    fn parses_unencrypted_bitwarden_json_with_totp_and_folders() {
        let json = r#"{
          "encrypted": false,
          "folders": [{"id": "f1", "name": "Work"}],
          "items": [
            {
              "type": 1,
              "name": "GitHub",
              "folderId": "f1",
              "favorite": true,
              "notes": "Main dev account",
              "fields": [{"name": "Recovery", "value": "code-123", "type": 1}],
              "login": {
                "username": "chenzi",
                "password": "s3cr3tPassword!",
                "uris": [{"uri": "https://github.com/login", "match": 0}],
                "totp": "otpauth://totp/GitHub:chenzi?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
              }
            },
            {
              "type": 2,
              "name": "Server Note",
              "notes": "SSH bastions"
            }
          ]
        }"#;
        let (preview, items) = parse_bitwarden_items(json, None).unwrap();
        assert_eq!(preview.format, "json");
        assert_eq!(preview.total_items, 2);
        assert_eq!(preview.login_count, 1);
        assert_eq!(preview.totp_count, 1);
        assert_eq!(preview.note_count, 1);

        match &items[0] {
            ItemPayload::Login(l) => {
                assert_eq!(l.username, "chenzi");
                assert!(l.tags.contains(&"Work".to_string()));
                assert_eq!(l.totp.as_ref().unwrap().secret_b32, "JBSWY3DPEHPK3PXP");
            }
            _ => panic!("expected login"),
        }
    }

    #[test]
    fn decrypts_password_protected_bitwarden_json() {
        let inner_json = r#"{
          "encrypted": false,
          "folders": [],
          "items": [{
            "type": 1,
            "name": "Cloudflare",
            "login": {"username": "ops@veyl.sh", "password": "cf-pass-999", "totp": "JBSWY3DPEHPK3PXP"}
          }]
        }"#;
        let pw = "BitwardenExport#2026";
        let salt = "salt-uuid-1234";
        let iters = 1000u32;
        let mut mk = [0u8; 32];
        pbkdf2_hmac::<Sha256>(pw.as_bytes(), salt.as_bytes(), iters, &mut mk);
        let hk = Hkdf::<Sha256>::from_prk(&mk).unwrap();
        let mut enc_k = [0u8; 32];
        let mut mac_k = [0u8; 32];
        hk.expand(b"enc", &mut enc_k).unwrap();
        hk.expand(b"mac", &mut mac_k).unwrap();

        let seal = |pt: &[u8]| -> String {
            let iv = [7u8; 16];
            let mut buf = vec![0u8; pt.len() + 16];
            buf[..pt.len()].copy_from_slice(pt);
            let ct = Aes256CbcEnc::new(&enc_k.into(), &iv.into())
                .encrypt_padded_mut::<EncPkcs7>(&mut buf, pt.len())
                .unwrap()
                .to_vec();
            let mut m = <HmacSha256 as Mac>::new_from_slice(&mac_k).unwrap();
            m.update(&iv);
            m.update(&ct);
            let mac = m.finalize().into_bytes();
            format!(
                "2.{}|{}|{}",
                STANDARD.encode(iv),
                STANDARD.encode(ct),
                STANDARD.encode(mac)
            )
        };

        let outer = serde_json::json!({
            "encrypted": true,
            "passwordProtected": true,
            "salt": salt,
            "kdfType": 0,
            "kdfIterations": iters,
            "encKeyValidation_DO_NOT_EDIT": seal(b"guid-validation-check"),
            "data": seal(inner_json.as_bytes()),
        })
        .to_string();

        let preview_locked = preview_bitwarden(&outer, None).unwrap();
        assert!(preview_locked.encrypted);
        assert!(preview_locked.needs_password);

        let wrong = parse_bitwarden_items(&outer, Some("wrong-pass"));
        assert!(wrong.is_err());

        let (preview, items) = parse_bitwarden_items(&outer, Some(pw)).unwrap();
        assert_eq!(preview.format, "encrypted_json");
        assert_eq!(preview.login_count, 1);
        assert_eq!(preview.totp_count, 1);
        assert_eq!(items[0].title(), "Cloudflare");
    }

    #[test]
    fn parses_bitwarden_csv_with_multiline_notes() {
        let csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\"Finance\",1,login,\"Stripe\",\"line 1\n\"\"quoted\"\" line 2\",\"\",0,https://dashboard.stripe.com,fin@veyl.sh,pw-stripe,JBSWY3DPEHPK3PXP\n";
        let (preview, items) = parse_bitwarden_items(csv, None).unwrap();
        assert_eq!(preview.format, "csv");
        assert_eq!(preview.total_items, 1);
        assert_eq!(preview.totp_count, 1);
        match &items[0] {
            ItemPayload::Login(l) => {
                assert!(l.notes.as_ref().unwrap().contains("\"quoted\" line 2"));
                assert_eq!(l.uris[0].uri, "https://dashboard.stripe.com");
            }
            _ => panic!("expected login"),
        }
    }
}

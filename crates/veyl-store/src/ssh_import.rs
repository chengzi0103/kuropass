use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    ItemPayload, LoginPayload, LoginUri, SshHostConfig, SshKeyPayload, UriMatchMode, VaultStore,
};

const MAX_KEY_FILE_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshKeySummary {
    pub filename: String,
    pub title: String,
    pub algorithm: String,
    pub fingerprint: Option<String>,
    pub comment: Option<String>,
    pub encrypted: bool,
    pub has_public_key: bool,
    pub bound_hosts: Vec<String>,
    pub already_imported: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshHostSummary {
    pub alias: String,
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub port: u16,
    pub identity_file: Option<String>,
    pub ssh_command: String,
    pub already_imported: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshScanPreview {
    pub ssh_dir: String,
    pub exists: bool,
    pub keys: Vec<SshKeySummary>,
    pub hosts: Vec<SshHostSummary>,
    pub total_keys: usize,
    pub total_hosts: usize,
    pub new_keys: usize,
    pub new_hosts: usize,
    pub skipped_keys: usize,
    pub skipped_hosts: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshImportResult {
    pub ssh_dir: String,
    pub imported_keys: usize,
    pub imported_hosts: usize,
    pub skipped_keys: usize,
    pub skipped_hosts: usize,
    pub key_titles: Vec<String>,
    pub host_aliases: Vec<String>,
}

struct ParsedSshKeyFile {
    filename: String,
    file_path: PathBuf,
    title: String,
    algorithm: String,
    private_key: Zeroizing<String>,
    public_key: String,
    fingerprint: Option<String>,
    comment: Option<String>,
    encrypted: bool,
    hosts: Vec<SshHostConfig>,
}

struct ExistingVaultKeys {
    pub_keys: HashSet<(String, String)>,
    fingerprints: HashSet<String>,
    private_keys: HashSet<String>,
    host_tags: HashSet<String>,
}

/// Returns the default user `~/.ssh` directory if resolvable.
pub fn default_ssh_dir() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() {
            return Some(PathBuf::from(home).join(".ssh"));
        }
    }
    #[cfg(windows)]
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        if !profile.is_empty() {
            return Some(PathBuf::from(profile).join(".ssh"));
        }
    }
    None
}

/// Parses OpenSSH `~/.ssh/config` host blocks, skipping wildcards, negations, and Match sections.
pub fn parse_ssh_config(content: &str) -> Vec<SshHostConfig> {
    let mut hosts = Vec::new();
    let mut active_indices: Vec<usize> = Vec::new();

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let clean = strip_inline_comment(trimmed);
        if clean.is_empty() {
            continue;
        }
        let Some((key, val)) = split_config_directive(clean) else {
            continue;
        };
        let key_lower = key.to_ascii_lowercase();
        if key_lower == "host" {
            active_indices.clear();
            for token in split_ssh_tokens(val) {
                if token.is_empty()
                    || token.contains('*')
                    || token.contains('?')
                    || token.starts_with('!')
                {
                    continue;
                }
                let idx = hosts.len();
                hosts.push(SshHostConfig {
                    alias: token,
                    hostname: None,
                    user: None,
                    port: None,
                    identity_file: None,
                    proxy_jump: None,
                    extra_lines: Vec::new(),
                });
                active_indices.push(idx);
            }
            continue;
        }
        if key_lower == "match" {
            active_indices.clear();
            continue;
        }
        if active_indices.is_empty() {
            continue;
        }

        let unquoted_val = unquote_token(val);
        for &idx in &active_indices {
            let entry = &mut hosts[idx];
            entry.extra_lines.push(clean.to_string());
            match key_lower.as_str() {
                "hostname" if entry.hostname.is_none() => {
                    if !unquoted_val.is_empty() {
                        entry.hostname = Some(unquoted_val.clone());
                    }
                }
                "user" if entry.user.is_none() => {
                    if !unquoted_val.is_empty() {
                        entry.user = Some(unquoted_val.clone());
                    }
                }
                "port" if entry.port.is_none() => {
                    if let Ok(p) = unquoted_val.parse::<u16>() {
                        entry.port = Some(p);
                    }
                }
                "identityfile" if entry.identity_file.is_none() => {
                    if !unquoted_val.is_empty() {
                        entry.identity_file = Some(unquoted_val.clone());
                    }
                }
                "proxyjump" if entry.proxy_jump.is_none() => {
                    if !unquoted_val.is_empty() {
                        entry.proxy_jump = Some(unquoted_val.clone());
                    }
                }
                _ => {}
            }
        }
    }

    hosts
}

fn strip_inline_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (i, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => {
                if i == 0 || line[..i].chars().last().is_some_and(char::is_whitespace) {
                    return line[..i].trim();
                }
            }
            _ => {}
        }
    }
    line.trim()
}

fn split_config_directive(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
        i += 1;
    }
    if i == 0 {
        return None;
    }
    let key = &line[..i];
    let mut rest = line[i..].trim_start();
    if let Some(after_eq) = rest.strip_prefix('=') {
        rest = after_eq.trim_start();
    }
    if rest.is_empty() {
        return None;
    }
    Some((key, rest))
}

fn split_ssh_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    for ch in input.chars() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            c if c.is_whitespace() && !in_single && !in_double => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn unquote_token(val: &str) -> String {
    let trimmed = val.trim();
    if (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
        || (trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2)
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

fn read_ssh_string(input: &[u8]) -> Option<(&[u8], &[u8])> {
    if input.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes(input[..4].try_into().ok()?) as usize;
    if input.len() < 4 + len {
        return None;
    }
    Some((&input[4..4 + len], &input[4 + len..]))
}

fn normalize_algorithm_name(wire_keytype: &str) -> String {
    match wire_keytype {
        "ssh-ed25519" => "ed25519".to_string(),
        "ssh-rsa" | "rsa-sha2-256" | "rsa-sha2-512" => "rsa".to_string(),
        "sk-ssh-ed25519@openssh.com" => "sk-ed25519".to_string(),
        "sk-ecdsa-sha2-nistp256@openssh.com" => "sk-ecdsa".to_string(),
        "ssh-dss" => "dsa".to_string(),
        other if other.starts_with("ecdsa-sha2-") => "ecdsa".to_string(),
        other => other.to_string(),
    }
}

fn format_sha256_fingerprint(pub_blob: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(pub_blob)))
}

struct OpenSshHeaderInfo {
    algorithm: String,
    encrypted: bool,
    public_key: String,
    fingerprint: String,
    comment: Option<String>,
}

fn parse_openssh_private_key_header(private_key_pem: &str) -> Option<OpenSshHeaderInfo> {
    let mut in_body = false;
    let mut b64 = String::new();
    for line in private_key_pem.lines() {
        let t = line.trim();
        if t == "-----BEGIN OPENSSH PRIVATE KEY-----" {
            in_body = true;
            continue;
        }
        if t == "-----END OPENSSH PRIVATE KEY-----" {
            break;
        }
        if in_body && !t.is_empty() {
            b64.push_str(t);
        }
    }
    if b64.is_empty() {
        return None;
    }
    let raw = STANDARD.decode(b64).ok()?;
    let magic = b"openssh-key-v1\0";
    if !raw.starts_with(magic) {
        return None;
    }
    let mut cur = &raw[magic.len()..];
    let (cipher, next) = read_ssh_string(cur)?;
    cur = next;
    let encrypted = cipher != b"none";

    let (_kdfname, next) = read_ssh_string(cur)?;
    cur = next;
    let (_kdfopts, next) = read_ssh_string(cur)?;
    cur = next;
    if cur.len() < 4 {
        return None;
    }
    let num_keys = u32::from_be_bytes(cur[..4].try_into().ok()?);
    cur = &cur[4..];
    if num_keys == 0 {
        return None;
    }

    let (first_pub_blob, next) = read_ssh_string(cur)?;
    cur = next;
    for _ in 1..num_keys {
        let (_other_pub, next) = read_ssh_string(cur)?;
        cur = next;
    }

    let (ktype_bytes, _) = read_ssh_string(first_pub_blob)?;
    let wire_keytype = std::str::from_utf8(ktype_bytes).ok()?;
    let algorithm = normalize_algorithm_name(wire_keytype);
    let fingerprint = format_sha256_fingerprint(first_pub_blob);

    let mut comment: Option<String> = None;
    if !encrypted && wire_keytype == "ssh-ed25519" {
        if let Some((priv_section, _)) = read_ssh_string(cur) {
            if priv_section.len() >= 8 {
                let p_cur = &priv_section[8..];
                if let Some((priv_ktype, p_cur)) = read_ssh_string(p_cur) {
                    if priv_ktype == b"ssh-ed25519" {
                        if let Some((_pk_copy, p_cur)) = read_ssh_string(p_cur) {
                            if let Some((_sk64, p_cur)) = read_ssh_string(p_cur) {
                                if let Some((comment_bytes, _)) = read_ssh_string(p_cur) {
                                    let c = String::from_utf8_lossy(comment_bytes).trim().to_string();
                                    if !c.is_empty() {
                                        comment = Some(c);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let pub_b64 = STANDARD.encode(first_pub_blob);
    let public_key = match &comment {
        Some(c) => format!("{wire_keytype} {pub_b64} {c}"),
        None => format!("{wire_keytype} {pub_b64}"),
    };

    Some(OpenSshHeaderInfo {
        algorithm,
        encrypted,
        public_key,
        fingerprint,
        comment,
    })
}

fn parse_public_key_line(content: &str) -> Option<(String, String, String, Option<String>)> {
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut iter = line.split_whitespace();
        let keytype = iter.next()?;
        let b64_part = iter.next()?;
        let comment_joined = iter.collect::<Vec<_>>().join(" ");
        let comment_part = if comment_joined.is_empty() {
            None
        } else {
            Some(comment_joined)
        };
        let Ok(blob) = STANDARD.decode(b64_part) else {
            continue;
        };
        if blob.is_empty() {
            continue;
        }
        let fingerprint = format_sha256_fingerprint(&blob);
        let comment = comment_part;
        let clean_line = match &comment {
            Some(c) => format!("{keytype} {b64_part} {c}"),
            None => format!("{keytype} {b64_part}"),
        };
        return Some((
            normalize_algorithm_name(keytype),
            clean_line,
            fingerprint,
            comment,
        ));
    }
    None
}

fn detect_pem_algorithm_and_encryption(private_key: &str) -> (String, bool) {
    let upper: String = private_key.chars().take(512).collect();
    let encrypted = upper.contains("BEGIN ENCRYPTED PRIVATE KEY")
        || upper.contains("Proc-Type: 4,ENCRYPTED");
    let algo = if upper.contains("BEGIN OPENSSH PRIVATE KEY") {
        "ed25519"
    } else if upper.contains("BEGIN RSA PRIVATE KEY") {
        "rsa"
    } else if upper.contains("BEGIN EC PRIVATE KEY") {
        "ecdsa"
    } else if upper.contains("BEGIN DSA PRIVATE KEY") {
        "dsa"
    } else {
        "pem"
    };
    (algo.to_string(), encrypted)
}

fn normalized_pubkey_pair(pub_line: &str) -> Option<(String, String)> {
    let mut ws = pub_line.split_whitespace();
    let ktype = ws.next()?.trim();
    let b64 = ws.next()?.trim();
    if ktype.is_empty() || b64.is_empty() {
        return None;
    }
    Some((ktype.to_string(), b64.to_string()))
}

fn should_skip_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "config"
            | "known_hosts"
            | "known_hosts.old"
            | "authorized_keys"
            | "authorized_keys2"
            | "environment"
            | "rc"
            | ".ds_store"
    ) {
        return true;
    }
    lower.starts_with("known_hosts.")
        || lower.starts_with("authorized_keys.")
        || lower.ends_with(".pub")
        || lower.ends_with(".bak")
        || lower.contains(".bak.")
        || lower.ends_with(".old")
}

fn host_matches_key(identity_file: &str, key_path: &Path, ssh_dir: &Path, key_filename: &str) -> bool {
    let raw = unquote_token(identity_file);
    if raw.is_empty() {
        return false;
    }
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let expanded = if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(ref h) = home {
            h.join(rest)
        } else {
            PathBuf::from(&raw)
        }
    } else if raw == "~" {
        home.unwrap_or_else(|| PathBuf::from(&raw))
    } else if Path::new(&raw).is_relative() {
        ssh_dir.join(&raw)
    } else {
        PathBuf::from(&raw)
    };

    if expanded == key_path {
        return true;
    }
    if let (Ok(canon_exp), Ok(canon_key)) = (fs::canonicalize(&expanded), fs::canonicalize(key_path))
    {
        if canon_exp == canon_key {
            return true;
        }
    }
    // Also support `~/.ssh/<filename>` when scanning an alternate/synthetic ssh_dir, or plain filename
    if let Some(stripped) = raw.strip_prefix("~/.ssh/") {
        if stripped == key_filename {
            return true;
        }
    }
    false
}

fn collect_existing_vault_keys(store: Option<&VaultStore>) -> ExistingVaultKeys {
    let mut res = ExistingVaultKeys {
        pub_keys: HashSet::new(),
        fingerprints: HashSet::new(),
        private_keys: HashSet::new(),
        host_tags: HashSet::new(),
    };
    let Some(s) = store else {
        return res;
    };
    let Ok(items) = s.all_unlocked_items() else {
        return res;
    };
    for (_id, _vid, _vt, payload) in items {
        match payload {
            ItemPayload::SshKey(sk) => {
                if let Some(pair) = normalized_pubkey_pair(&sk.public_key) {
                    res.pub_keys.insert(pair);
                }
                if let Some(fp) = sk.fingerprint.as_deref() {
                    let clean = fp.trim();
                    if !clean.is_empty() {
                        res.fingerprints.insert(clean.to_string());
                    }
                }
                let clean_priv = sk.private_key.trim();
                if !clean_priv.is_empty() {
                    res.private_keys.insert(clean_priv.to_string());
                }
            }
            ItemPayload::Login(lp) => {
                for tag in lp.tags {
                    if let Some(rest) = tag.strip_prefix("ssh-host:") {
                        res.host_tags.insert(rest.to_ascii_lowercase());
                    }
                }
            }
            _ => {}
        }
    }
    res
}

fn scan_ssh_dir(ssh_dir: &Path) -> Result<(bool, Vec<ParsedSshKeyFile>, Vec<SshHostConfig>), String> {
    if !ssh_dir.exists() {
        return Ok((false, Vec::new(), Vec::new()));
    }
    if !ssh_dir.is_dir() {
        return Err(format!("SSH path is not a directory: {}", ssh_dir.display()));
    }

    let config_path = ssh_dir.join("config");
    let hosts = if config_path.is_file() {
        let cfg = fs::read_to_string(&config_path)
            .map_err(|e| format!("failed to read {}: {e}", config_path.display()))?;
        parse_ssh_config(&cfg)
    } else {
        Vec::new()
    };

    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    let read_dir = fs::read_dir(ssh_dir)
        .map_err(|e| format!("failed to read {}: {e}", ssh_dir.display()))?;
    for entry_res in read_dir {
        let entry = entry_res.map_err(|e| format!("failed to read directory entry: {e}"))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name_os) = path.file_name() else {
            continue;
        };
        let filename = name_os.to_string_lossy().to_string();
        if should_skip_filename(&filename) {
            continue;
        }
        entries.push((filename, path));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut parsed_keys = Vec::new();
    for (filename, path) in entries {
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if meta.len() == 0 || meta.len() > MAX_KEY_FILE_BYTES {
            continue;
        }
        let Ok(raw_bytes) = fs::read(&path) else {
            continue;
        };
        let Ok(raw_str) = String::from_utf8(raw_bytes) else {
            continue;
        };
        let prefix: String = raw_str.chars().take(256).collect();
        if !(prefix.contains("-----BEGIN ") && prefix.contains("PRIVATE KEY-----")) {
            continue;
        }
        let private_key = Zeroizing::new(raw_str);

        let pub_path = ssh_dir.join(format!("{filename}.pub"));
        let paired_pub = if pub_path.is_file() {
            fs::read_to_string(&pub_path)
                .ok()
                .and_then(|c| parse_public_key_line(&c))
        } else {
            None
        };

        let openssh_info = parse_openssh_private_key_header(&private_key);
        let (pem_algo, pem_enc) = detect_pem_algorithm_and_encryption(&private_key);

        let algorithm = paired_pub
            .as_ref()
            .map(|p| p.0.clone())
            .or_else(|| openssh_info.as_ref().map(|i| i.algorithm.clone()))
            .unwrap_or(pem_algo);

        let encrypted = openssh_info
            .as_ref()
            .map(|i| i.encrypted)
            .unwrap_or(pem_enc);

        let comment = paired_pub
            .as_ref()
            .and_then(|p| p.3.clone())
            .or_else(|| openssh_info.as_ref().and_then(|i| i.comment.clone()));

        let (public_key, fingerprint) = match (paired_pub, openssh_info) {
            (Some((_, line, fp, _)), _) => (line, Some(fp)),
            (None, Some(info)) => (info.public_key, Some(info.fingerprint)),
            (None, None) => (String::new(), None),
        };

        let bound_hosts: Vec<SshHostConfig> = hosts
            .iter()
            .filter(|h| {
                h.identity_file
                    .as_deref()
                    .is_some_and(|idf| host_matches_key(idf, &path, ssh_dir, &filename))
            })
            .cloned()
            .collect();

        parsed_keys.push(ParsedSshKeyFile {
            title: format!("SSH 密钥 · {filename}"),
            filename,
            file_path: path,
            algorithm,
            private_key,
            public_key,
            fingerprint,
            comment,
            encrypted,
            hosts: bound_hosts,
        });
    }

    Ok((true, parsed_keys, hosts))
}

fn is_key_already_imported(key: &ParsedSshKeyFile, existing: &ExistingVaultKeys) -> bool {
    if let Some(pair) = normalized_pubkey_pair(&key.public_key) {
        if existing.pub_keys.contains(&pair) {
            return true;
        }
    }
    if let Some(fp) = key.fingerprint.as_deref() {
        if existing.fingerprints.contains(fp.trim()) {
            return true;
        }
    }
    let clean_priv = key.private_key.trim();
    !clean_priv.is_empty() && existing.private_keys.contains(clean_priv)
}

fn is_host_already_imported(host: &SshHostConfig, existing: &ExistingVaultKeys) -> bool {
    existing.host_tags.contains(&host.alias.to_ascii_lowercase())
}

fn format_ssh_command(host: &SshHostConfig) -> String {
    let target_host = host.hostname.as_deref().unwrap_or(&host.alias);
    let user_part = host
        .user
        .as_deref()
        .filter(|u| !u.is_empty())
        .map(|u| format!("{u}@"))
        .unwrap_or_default();
    let port_part = match host.port {
        Some(p) if p != 22 => format!("-p {p} "),
        _ => String::new(),
    };
    format!("ssh {port_part}{user_part}{target_host}")
}

/// Scans `~/.ssh` and returns safe non-secret metadata + duplicate detection status.
pub fn preview_local_ssh(store: Option<&VaultStore>, ssh_dir: &Path) -> Result<SshScanPreview, String> {
    let dir_str = ssh_dir.to_string_lossy().to_string();
    let (exists, parsed_keys, hosts) = scan_ssh_dir(ssh_dir)?;
    if !exists {
        return Ok(SshScanPreview {
            ssh_dir: dir_str,
            exists: false,
            keys: Vec::new(),
            hosts: Vec::new(),
            total_keys: 0,
            total_hosts: 0,
            new_keys: 0,
            new_hosts: 0,
            skipped_keys: 0,
            skipped_hosts: 0,
        });
    }

    let existing = collect_existing_vault_keys(store);
    let mut key_summaries = Vec::with_capacity(parsed_keys.len());
    let mut skipped_keys = 0usize;
    for k in &parsed_keys {
        let already = is_key_already_imported(k, &existing);
        if already {
            skipped_keys += 1;
        }
        key_summaries.push(SshKeySummary {
            filename: k.filename.clone(),
            title: k.title.clone(),
            algorithm: k.algorithm.clone(),
            fingerprint: k.fingerprint.clone(),
            comment: k.comment.clone(),
            encrypted: k.encrypted,
            has_public_key: !k.public_key.trim().is_empty(),
            bound_hosts: k.hosts.iter().map(|h| h.alias.clone()).collect(),
            already_imported: already,
        });
    }

    let mut host_summaries = Vec::with_capacity(hosts.len());
    let mut skipped_hosts = 0usize;
    for h in &hosts {
        let already = is_host_already_imported(h, &existing);
        if already {
            skipped_hosts += 1;
        }
        host_summaries.push(SshHostSummary {
            alias: h.alias.clone(),
            hostname: h.hostname.clone(),
            user: h.user.clone(),
            port: h.port.unwrap_or(22),
            identity_file: h.identity_file.clone(),
            ssh_command: format_ssh_command(h),
            already_imported: already,
        });
    }

    let total_keys = key_summaries.len();
    let total_hosts = host_summaries.len();
    Ok(SshScanPreview {
        ssh_dir: dir_str,
        exists: true,
        keys: key_summaries,
        hosts: host_summaries,
        total_keys,
        total_hosts,
        new_keys: total_keys.saturating_sub(skipped_keys),
        new_hosts: total_hosts.saturating_sub(skipped_hosts),
        skipped_keys,
        skipped_hosts,
    })
}

/// Imports non-duplicate SSH keys (`ssh_key`) and host accounts (`login`) from `ssh_dir` into the unlocked vault.
pub fn import_local_ssh_into_vault(
    store: &mut VaultStore,
    ssh_dir: &Path,
) -> Result<SshImportResult, String> {
    let dir_str = ssh_dir.to_string_lossy().to_string();
    let existing = collect_existing_vault_keys(Some(store));
    let vault_id = store
        .default_personal_vault_id()
        .map_err(|e| e.to_string())?;
    let (exists, parsed_keys, hosts) = scan_ssh_dir(ssh_dir)?;
    if !exists {
        return Err(format!("找不到 SSH 目录: {}", ssh_dir.display()));
    }

    let mut imported_keys = 0usize;
    let mut skipped_keys = 0usize;
    let mut key_titles = Vec::new();

    for k in parsed_keys {
        if is_key_already_imported(&k, &existing) {
            skipped_keys += 1;
            continue;
        }
        let mut tags = vec!["ssh".to_string(), "ssh-key".to_string()];
        let mut seen_tags: HashSet<String> = tags.iter().cloned().collect();
        for h in &k.hosts {
            if seen_tags.insert(h.alias.clone()) {
                tags.push(h.alias.clone());
            }
        }

        let mut note_parts = Vec::new();
        if let Some(ref c) = k.comment {
            note_parts.push(format!("备注: {c}"));
        }
        if k.encrypted {
            note_parts.push("私钥已设置口令保护 (passphrase-protected)".to_string());
        }
        if !k.hosts.is_empty() {
            let aliases: Vec<&str> = k.hosts.iter().map(|h| h.alias.as_str()).collect();
            note_parts.push(format!("关联主机别名: {}", aliases.join(", ")));
        }
        let notes = if note_parts.is_empty() {
            None
        } else {
            Some(note_parts.join("\n"))
        };

        let title = k.title.clone();
        let source_path = format!(
            "~/.ssh/{}",
            k.file_path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| k.filename.clone())
        );

        let payload = ItemPayload::SshKey(SshKeyPayload {
            attachments: Vec::new(),
            project: None,
            title: title.clone(),
            tags,
            algorithm: k.algorithm,
            private_key: k.private_key.to_string(),
            public_key: k.public_key.trim().to_string(),
            passphrase: None,
            fingerprint: k.fingerprint,
            source_path: Some(source_path),
            hosts: k.hosts,
            notes,
        });
        store.put_item(&vault_id, None, payload).map_err(|e| e.to_string())?;
        imported_keys += 1;
        key_titles.push(title);
    }

    let mut imported_hosts = 0usize;
    let mut skipped_hosts = 0usize;
    let mut host_aliases = Vec::new();

    for h in hosts {
        if is_host_already_imported(&h, &existing) {
            skipped_hosts += 1;
            continue;
        }
        let port = h.port.unwrap_or(22);
        let target_host = h.hostname.as_deref().unwrap_or(&h.alias);
        let user = h.user.clone().unwrap_or_default();
        let user_prefix = if user.is_empty() {
            String::new()
        } else {
            format!("{user}@")
        };
        let ssh_uri = format!("ssh://{user_prefix}{target_host}:{port}");
        let direct_cmd = format_ssh_command(&h);

        let mut note_lines = vec![
            format!("快捷命令: ssh {}", h.alias),
            format!("直连命令: {direct_cmd}"),
        ];
        if let Some(ref idf) = h.identity_file {
            note_lines.push(format!("IdentityFile: {idf}"));
        }
        if let Some(ref pj) = h.proxy_jump {
            note_lines.push(format!("ProxyJump: {pj}"));
        }
        if !h.extra_lines.is_empty() {
            note_lines.push(String::new());
            note_lines.push("~/.ssh/config 原始配置:".to_string());
            note_lines.push(format!("Host {}", h.alias));
            for l in &h.extra_lines {
                note_lines.push(format!("  {l}"));
            }
        }

        let alias = h.alias.clone();
        let payload = ItemPayload::Login(LoginPayload {
            attachments: Vec::new(),
            project: None,
            title: format!("SSH 账户 · {alias}"),
            tags: vec![
                "ssh".to_string(),
                "ssh-host".to_string(),
                alias.clone(),
                format!("ssh-host:{}", alias.to_ascii_lowercase()),
            ],
            username: user,
            password: String::new(),
            uris: vec![LoginUri {
                uri: ssh_uri,
                match_mode: UriMatchMode::Host,
            }],
            totp: None,
            notes: Some(note_lines.join("\n")),
        });
        store.put_item(&vault_id, None, payload).map_err(|e| e.to_string())?;
        imported_hosts += 1;
        host_aliases.push(alias);
    }

    let _ = store.append_audit(
        "app",
        "import_local_ssh",
        None,
        None,
        None,
        None,
        Some(200),
        &serde_json::json!({
            "imported_keys": imported_keys,
            "imported_hosts": imported_hosts,
            "skipped_keys": skipped_keys,
            "skipped_hosts": skipped_hosts,
        })
        .to_string(),
    );

    Ok(SshImportResult {
        ssh_dir: dir_str,
        imported_keys,
        imported_hosts,
        skipped_keys,
        skipped_hosts,
        key_titles,
        host_aliases,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_ssh_string(out: &mut Vec<u8>, data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(data);
    }

    fn build_synthetic_openssh_ed25519(seed: [u8; 32], pk: [u8; 32], comment: &str) -> (String, String) {
        let mut pub_blob = Vec::new();
        push_ssh_string(&mut pub_blob, b"ssh-ed25519");
        push_ssh_string(&mut pub_blob, &pk);

        let mut priv_sec = Vec::new();
        priv_sec.extend_from_slice(&0x11223344u32.to_be_bytes());
        priv_sec.extend_from_slice(&0x11223344u32.to_be_bytes());
        push_ssh_string(&mut priv_sec, b"ssh-ed25519");
        push_ssh_string(&mut priv_sec, &pk);
        let mut sk64 = Vec::with_capacity(64);
        sk64.extend_from_slice(&seed);
        sk64.extend_from_slice(&pk);
        push_ssh_string(&mut priv_sec, &sk64);
        push_ssh_string(&mut priv_sec, comment.as_bytes());
        // Pad to block size 8
        let mut pad = 1u8;
        while priv_sec.len() % 8 != 0 {
            priv_sec.push(pad);
            pad += 1;
        }

        let mut raw = Vec::new();
        raw.extend_from_slice(b"openssh-key-v1\0");
        push_ssh_string(&mut raw, b"none");
        push_ssh_string(&mut raw, b"none");
        push_ssh_string(&mut raw, b"");
        raw.extend_from_slice(&1u32.to_be_bytes());
        push_ssh_string(&mut raw, &pub_blob);
        push_ssh_string(&mut raw, &priv_sec);

        let b64 = STANDARD.encode(&raw);
        let mut wrapped = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
        for chunk in b64.as_bytes().chunks(70) {
            wrapped.push_str(std::str::from_utf8(chunk).unwrap());
            wrapped.push('\n');
        }
        wrapped.push_str("-----END OPENSSH PRIVATE KEY-----\n");

        let fp = format_sha256_fingerprint(&pub_blob);
        (wrapped, fp)
    }

    #[test]
    fn parses_openssh_ed25519_without_pub_file_and_extracts_comment_and_fingerprint() {
        let seed = [9u8; 32];
        let pk = [42u8; 32];
        let (pem, expected_fp) =
            build_synthetic_openssh_ed25519(seed, pk, "team-deploy");

        let info = parse_openssh_private_key_header(&pem).expect("parses openssh key");
        assert_eq!(info.algorithm, "ed25519");
        assert!(!info.encrypted);
        assert_eq!(info.fingerprint, expected_fp);
        assert!(info.fingerprint.starts_with("SHA256:"));
        assert_eq!(info.comment.as_deref(), Some("team-deploy"));
        assert!(info.public_key.starts_with("ssh-ed25519 "));
        assert!(info.public_key.ends_with(" team-deploy"));
    }

    #[test]
    fn parses_ssh_config_hosts_wildcards_ports_and_identity_files() {
        let cfg = r#"
# Top comment
Host *
  ServerAliveInterval 60
  AddKeysToAgent yes

Host prod-api
  HostName 203.0.113.10
  User root
  Port=2222
  IdentityFile "~/.ssh/id_ed25519"

Host staging bastion
  HostName 10.0.0.8
  User deploy
  ProxyJump jump.internal
  IdentityFile ~/.ssh/staging_key # inline comment

Match host *.internal
  User matchuser

Host eu-box
  HostName 198.51.100.20
  User ubuntu
  IdentityFile /Users/alice/.ssh/id_ed25519
"#;
        let hosts = parse_ssh_config(cfg);
        assert_eq!(hosts.len(), 4);

        assert_eq!(hosts[0].alias, "prod-api");
        assert_eq!(hosts[0].hostname.as_deref(), Some("203.0.113.10"));
        assert_eq!(hosts[0].user.as_deref(), Some("root"));
        assert_eq!(hosts[0].port, Some(2222));
        assert_eq!(hosts[0].identity_file.as_deref(), Some("~/.ssh/id_ed25519"));

        assert_eq!(hosts[1].alias, "staging");
        assert_eq!(hosts[1].proxy_jump.as_deref(), Some("jump.internal"));
        assert_eq!(hosts[1].identity_file.as_deref(), Some("~/.ssh/staging_key"));
        assert_eq!(hosts[2].alias, "bastion");
        assert_eq!(hosts[3].alias, "eu-box");
        assert_eq!(hosts[3].user.as_deref(), Some("ubuntu"));
    }

    #[test]
    fn preview_import_and_idempotent_dedup_work_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let ssh_dir = dir.path().join(".ssh");
        fs::create_dir_all(&ssh_dir).unwrap();

        let (pem1, _fp1) = build_synthetic_openssh_ed25519([1u8; 32], [2u8; 32], "mac-main");
        let (pem2, fp2) = build_synthetic_openssh_ed25519([3u8; 32], [4u8; 32], "team-key");

        let info1 = parse_openssh_private_key_header(&pem1).unwrap();
        fs::write(ssh_dir.join("id_ed25519"), &pem1).unwrap();
        fs::write(ssh_dir.join("id_ed25519.pub"), format!("{}\n", info1.public_key)).unwrap();
        // Second key intentionally has NO .pub file
        fs::write(ssh_dir.join("team_deploy_key"), &pem2).unwrap();
        // Ignored files
        fs::write(ssh_dir.join("known_hosts"), "github.com ssh-ed25519 AAA...\n").unwrap();
        fs::write(ssh_dir.join("known_hosts.old"), "old...\n").unwrap();
        fs::write(ssh_dir.join("config"), format!(
            "Host prod\n  HostName 1.2.3.4\n  User root\n  IdentityFile {}\n\nHost deploy-box\n  HostName 5.6.7.8\n  User root\n  Port 2202\n  IdentityFile ~/.ssh/team_deploy_key\n",
            ssh_dir.join("id_ed25519").display()
        )).unwrap();

        let db_path = dir.path().join("vault.db");
        let mut store = VaultStore::open(&db_path).unwrap();
        store
            .init_account(
                "ssh@kuropass.com",
                "CorrectHorseBatteryStaple!99",
                "Mac",
                "macos",
            )
            .unwrap();

        let prev1 = preview_local_ssh(Some(&store), &ssh_dir).unwrap();
        assert!(prev1.exists);
        assert_eq!(prev1.total_keys, 2);
        assert_eq!(prev1.total_hosts, 2);
        assert_eq!(prev1.new_keys, 2);
        assert_eq!(prev1.new_hosts, 2);
        assert_eq!(prev1.skipped_keys, 0);
        assert_eq!(prev1.skipped_hosts, 0);

        let col = prev1.keys.iter().find(|k| k.filename == "team_deploy_key").unwrap();
        assert_eq!(col.fingerprint.as_deref(), Some(fp2.as_str()));
        assert_eq!(col.comment.as_deref(), Some("team-key"));
        assert!(col.has_public_key);
        assert_eq!(col.bound_hosts, vec!["deploy-box".to_string()]);

        let res1 = import_local_ssh_into_vault(&mut store, &ssh_dir).unwrap();
        assert_eq!(res1.imported_keys, 2);
        assert_eq!(res1.imported_hosts, 2);
        assert_eq!(res1.skipped_keys, 0);
        assert_eq!(res1.skipped_hosts, 0);

        // Verify stored payloads & SSH host URIs
        let all = store.all_unlocked_items().unwrap();
        assert_eq!(all.len(), 4);
        let ssh_keys: Vec<_> = all
            .iter()
            .filter_map(|(_, _, _, p)| match p {
                ItemPayload::SshKey(k) => Some(k),
                _ => None,
            })
            .collect();
        assert_eq!(ssh_keys.len(), 2);
        assert!(ssh_keys.iter().any(|k| k.hosts.iter().any(|h| h.alias == "prod")));
        assert!(ssh_keys.iter().any(|k| k.hosts.iter().any(|h| h.alias == "deploy-box")));

        // Verify list_summaries searches SSH hostnames and URIs cleanly
        let ip_matches = store.list_summaries(Some("1.2.3.4"), None).unwrap();
        assert_eq!(ip_matches.len(), 2);

        // Idempotent second preview & import
        let prev2 = preview_local_ssh(Some(&store), &ssh_dir).unwrap();
        assert_eq!(prev2.new_keys, 0);
        assert_eq!(prev2.new_hosts, 0);
        assert_eq!(prev2.skipped_keys, 2);
        assert_eq!(prev2.skipped_hosts, 2);

        let res2 = import_local_ssh_into_vault(&mut store, &ssh_dir).unwrap();
        assert_eq!(res2.imported_keys, 0);
        assert_eq!(res2.imported_hosts, 0);
        assert_eq!(res2.skipped_keys, 2);
        assert_eq!(res2.skipped_hosts, 2);
        assert_eq!(store.all_unlocked_items().unwrap().len(), 4);
    }
}

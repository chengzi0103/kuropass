use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::ValueEnum;
use serde::Serialize;
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum McpClientTarget {
    Print,
    Claude,
    ClaudeCode,
    Cursor,
    Codex,
    Antigravity,
    All,
}

#[derive(Debug, Clone, Serialize)]
pub struct McpInstallCheck {
    pub client: String,
    pub path: String,
    pub detected: bool,
    pub configured: bool,
}

#[derive(Debug, Clone)]
pub struct InstallResult {
    pub client_name: String,
    pub path: Option<PathBuf>,
    pub snippet: String,
    pub dry_run: bool,
}

pub fn resolve_kuropass_bin(override_bin: Option<&Path>) -> PathBuf {
    if let Some(p) = override_bin {
        return p.to_path_buf();
    }
    if let Ok(exe) = std::env::current_exe() {
        return exe;
    }
    if let Some(home) = dirs::home_dir() {
        return home.join(".local").join("bin").join(if cfg!(windows) {
            "kuropass.exe"
        } else {
            "kuropass"
        });
    }
    PathBuf::from("kuropass")
}

/// Upserts `mcpServers.kuropass` into a Claude/Cursor/Antigravity JSON config without storing credentials.
pub fn upsert_mcp_json(existing: Option<&str>, bin_path: &str, proxy_url: &str) -> Result<String> {
    let mut root: Value = match existing.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => serde_json::from_str(raw).context("existing MCP JSON config is invalid")?,
        None => json!({}),
    };
    let root_obj = root
        .as_object_mut()
        .context("MCP JSON config root must be an object")?;
    let servers_val = root_obj
        .entry("mcpServers".to_string())
        .or_insert_with(|| json!({}));
    if !servers_val.is_object() {
        *servers_val = json!({});
    }
    let servers = servers_val
        .as_object_mut()
        .expect("mcpServers checked as object");
    servers.insert(
        "kuropass".to_string(),
        json!({
            "command": bin_path,
            "args": ["mcp", "--proxy-url", proxy_url],
        }),
    );
    Ok(format!("{}\n", serde_json::to_string_pretty(&root)?))
}

/// Idempotently upserts `[mcp_servers.kuropass]` into Codex's `config.toml` preserving sibling sections.
pub fn upsert_codex_toml(existing: Option<&str>, bin_path: &str, proxy_url: &str) -> String {
    let esc_bin = toml_escape_basic_string(bin_path);
    let esc_proxy = toml_escape_basic_string(proxy_url);
    let block = format!(
        "[mcp_servers.kuropass]\ncommand = \"{esc_bin}\"\nargs = [\"mcp\", \"--proxy-url\", \"{esc_proxy}\"]\n"
    );

    let Some(raw) = existing else {
        return block;
    };

    let mut out_lines: Vec<String> = Vec::new();
    let mut in_kuropass_section = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_kuropass_section = trimmed == "[mcp_servers.kuropass]";
            if in_kuropass_section {
                continue;
            }
        }
        if !in_kuropass_section {
            out_lines.push(line.to_string());
        }
    }

    while out_lines.last().is_some_and(|l| l.trim().is_empty()) {
        out_lines.pop();
    }

    if out_lines.is_empty() {
        block
    } else {
        format!("{}\n\n{block}", out_lines.join("\n"))
    }
}

fn toml_escape_basic_string(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

pub fn resolve_antigravity_config_path(home: &Path) -> PathBuf {
    let primary = home.join(".gemini").join("config").join("mcp_config.json");
    let legacy = home.join(".gemini").join("antigravity").join("mcp_config.json");
    if primary.exists() || home.join(".gemini").join("config").exists() {
        primary
    } else if legacy.exists() || home.join(".gemini").join("antigravity").exists() {
        legacy
    } else {
        primary
    }
}

fn client_config_path(target: McpClientTarget) -> Option<(&'static str, PathBuf, bool)> {
    let home = dirs::home_dir()?;
    match target {
        McpClientTarget::Claude => {
            let cfg_dir = if cfg!(target_os = "macos") {
                home.join("Library")
                    .join("Application Support")
                    .join("Claude")
            } else {
                dirs::config_dir()
                    .unwrap_or_else(|| home.join(".config"))
                    .join("Claude")
            };
            Some(("Claude Desktop", cfg_dir.join("claude_desktop_config.json"), false))
        }
        McpClientTarget::ClaudeCode => Some(("Claude Code", home.join(".claude.json"), false)),
        McpClientTarget::Cursor => Some(("Cursor", home.join(".cursor").join("mcp.json"), false)),
        McpClientTarget::Antigravity => {
            Some(("Antigravity", resolve_antigravity_config_path(&home), false))
        }
        McpClientTarget::Codex => Some(("Codex CLI", home.join(".codex").join("config.toml"), true)),
        McpClientTarget::Print | McpClientTarget::All => None,
    }
}

pub fn install_mcp_configs(
    target: McpClientTarget,
    override_bin: Option<&Path>,
    proxy_url: &str,
    dry_run: bool,
) -> Result<Vec<InstallResult>> {
    let bin_path = resolve_kuropass_bin(override_bin);
    let bin_str = bin_path.to_string_lossy().to_string();
    let clean_proxy = proxy_url.trim().trim_end_matches('/').to_string();

    if target == McpClientTarget::Print {
        let json_snip = upsert_mcp_json(None, &bin_str, &clean_proxy)?;
        let toml_snip = upsert_codex_toml(None, &bin_str, &clean_proxy);
        return Ok(vec![
            InstallResult {
                client_name: "JSON (Claude Desktop / Cursor / Antigravity)".into(),
                path: None,
                snippet: json_snip,
                dry_run: true,
            },
            InstallResult {
                client_name: "TOML (Codex ~/.codex/config.toml)".into(),
                path: None,
                snippet: toml_snip,
                dry_run: true,
            },
        ]);
    }

    let targets: Vec<McpClientTarget> = if target == McpClientTarget::All {
        let mut present = Vec::new();
        for t in [
            McpClientTarget::Claude,
            McpClientTarget::ClaudeCode,
            McpClientTarget::Cursor,
            McpClientTarget::Codex,
            McpClientTarget::Antigravity,
        ] {
            if let Some((_, path, _)) = client_config_path(t) {
                let detected = if t == McpClientTarget::ClaudeCode {
                    path.exists()
                        || dirs::home_dir()
                            .map(|h| h.join(".claude").exists())
                            .unwrap_or(false)
                } else {
                    path.exists() || path.parent().is_some_and(|p| p.exists())
                };
                if detected {
                    present.push(t);
                }
            }
        }
        if present.is_empty() {
            return install_mcp_configs(McpClientTarget::Print, override_bin, &clean_proxy, true);
        }
        present
    } else {
        vec![target]
    };

    let mut results = Vec::with_capacity(targets.len());
    for t in targets {
        let (client_name, path, is_toml) =
            client_config_path(t).context("cannot resolve home/config directory")?;
        let existing = if path.exists() {
            Some(
                fs::read_to_string(&path)
                    .with_context(|| format!("failed to read {}", path.display()))?,
            )
        } else {
            None
        };
        let next_content = if is_toml {
            upsert_codex_toml(existing.as_deref(), &bin_str, &clean_proxy)
        } else {
            upsert_mcp_json(existing.as_deref(), &bin_str, &clean_proxy)?
        };
        if !dry_run {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&path, &next_content)
                .with_context(|| format!("failed to write {}", path.display()))?;
        }
        results.push(InstallResult {
            client_name: client_name.to_string(),
            path: Some(path),
            snippet: next_content,
            dry_run,
        });
    }
    Ok(results)
}

pub fn inspect_mcp_installations() -> Vec<McpInstallCheck> {
    let home = dirs::home_dir();
    let mut out = Vec::new();
    for t in [
        McpClientTarget::Claude,
        McpClientTarget::ClaudeCode,
        McpClientTarget::Cursor,
        McpClientTarget::Codex,
        McpClientTarget::Antigravity,
    ] {
        let Some((name, path, is_toml)) = client_config_path(t) else {
            continue;
        };
        let detected = if t == McpClientTarget::ClaudeCode {
            path.exists()
                || home
                    .as_ref()
                    .map(|h| h.join(".claude").exists())
                    .unwrap_or(false)
        } else {
            path.exists() || path.parent().is_some_and(|p| p.exists())
        };
        let configured = if path.is_file() {
            fs::read_to_string(&path)
                .map(|raw| {
                    if is_toml {
                        raw.contains("[mcp_servers.kuropass]")
                    } else {
                        serde_json::from_str::<Value>(&raw)
                            .ok()
                            .and_then(|v| v["mcpServers"].get("kuropass").cloned())
                            .is_some()
                    }
                })
                .unwrap_or(false)
        } else {
            false
        };
        out.push(McpInstallCheck {
            client: name.to_string(),
            path: path.display().to_string(),
            detected,
            configured,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_json_upsert_preserves_siblings_and_embeds_no_secrets() {
        let existing = r#"{
  "theme": "dark",
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem"]
    }
  }
}"#;
        let updated = upsert_mcp_json(
            Some(existing),
            "/Users/demo/.local/bin/kuropass",
            "http://127.0.0.1:4789",
        )
        .unwrap();
        let v: Value = serde_json::from_str(&updated).unwrap();
        assert_eq!(v["theme"], "dark");
        assert_eq!(v["mcpServers"]["filesystem"]["command"], "npx");
        assert_eq!(
            v["mcpServers"]["kuropass"]["command"],
            "/Users/demo/.local/bin/kuropass"
        );
        assert_eq!(
            v["mcpServers"]["kuropass"]["args"],
            json!(["mcp", "--proxy-url", "http://127.0.0.1:4789"])
        );
        assert!(!updated.contains("KUROPASS_MASTER_PASSWORD"));
        assert!(!updated.contains("KUROPASS_SECRET_KEY"));
    }

    #[test]
    fn codex_toml_upsert_is_idempotent_and_preserves_other_sections() {
        let existing = r#"model = "gpt-5.4"

[mcp_servers.other]
command = "other-mcp"

[mcp_servers.kuropass]
command = "/old/path/kuropass"
args = ["mcp"]
"#;
        let once = upsert_codex_toml(existing.into(), "/new/bin/kuropass", "http://127.0.0.1:4789");
        assert!(once.contains("model = \"gpt-5.4\""));
        assert!(once.contains("[mcp_servers.other]"));
        assert!(!once.contains("/old/path/kuropass"));
        assert!(once.contains("command = \"/new/bin/kuropass\""));
        assert_eq!(once.matches("[mcp_servers.kuropass]").count(), 1);
        assert!(!once.contains("KUROPASS_MASTER_PASSWORD"));

        let twice = upsert_codex_toml(Some(&once), "/new/bin/kuropass", "http://127.0.0.1:4789");
        assert_eq!(once, twice);
    }

    #[test]
    fn antigravity_config_path_prefers_gemini_config_dir() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        assert_eq!(
            resolve_antigravity_config_path(home),
            home.join(".gemini").join("config").join("mcp_config.json")
        );

        let legacy_dir = home.join(".gemini").join("antigravity");
        fs::create_dir_all(&legacy_dir).unwrap();
        assert_eq!(
            resolve_antigravity_config_path(home),
            legacy_dir.join("mcp_config.json")
        );

        let config_dir = home.join(".gemini").join("config");
        fs::create_dir_all(&config_dir).unwrap();
        assert_eq!(
            resolve_antigravity_config_path(home),
            config_dir.join("mcp_config.json")
        );
    }
}

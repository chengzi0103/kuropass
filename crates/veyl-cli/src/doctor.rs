use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::Result;
use serde::Serialize;
use serde_json::{json, Value};

use crate::daemon_ipc;
use crate::mcp_install::inspect_mcp_installations;
use crate::skill_install::inspect_skill_installations;

#[derive(Debug, Clone, Serialize)]
pub struct ShellHookCheck {
    pub shell: String,
    pub rc_path: String,
    pub configured: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DotenvRisk {
    pub path: String,
    pub gitignored: bool,
}

pub fn probe_http_health(proxy_url: &str) -> Option<Value> {
    let clean = proxy_url.trim().trim_end_matches('/');
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    rt.block_on(async {
        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_millis(500))
            .timeout(Duration::from_secs(2))
            .build()
            .ok()?;
        let resp = client.get(format!("{clean}/_veyl/health")).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        resp.json::<Value>().await.ok()
    })
}

pub fn fetch_http_project_context(
    proxy_url: &str,
    cwd: &Path,
    project: Option<&str>,
    env: Option<&str>,
) -> Option<Value> {
    let clean = proxy_url.trim().trim_end_matches('/');
    let cwd_abs = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let cwd_str = cwd_abs.to_string_lossy().to_string();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    rt.block_on(async {
        let mut url = reqwest::Url::parse(&format!("{clean}/_veyl/project-context")).ok()?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("cwd", &cwd_str);
            if let Some(p) = project.map(str::trim).filter(|s| !s.is_empty()) {
                pairs.append_pair("project", p);
            }
            if let Some(e) = env.map(str::trim).filter(|s| !s.is_empty()) {
                pairs.append_pair("env", e);
            }
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_millis(500))
            .timeout(Duration::from_secs(3))
            .build()
            .ok()?;
        let resp = client.get(url).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        resp.json::<Value>().await.ok()
    })
}

pub fn inspect_shell_hooks() -> Vec<ShellHookCheck> {
    let Some(home) = dirs::home_dir() else {
        return Vec::new();
    };
    inspect_shell_hooks_in_home(&home)
}

pub fn inspect_shell_hooks_in_home(home: &Path) -> Vec<ShellHookCheck> {
    let candidates = [
        ("zsh", home.join(".zshrc")),
        ("bash", home.join(".bashrc")),
        ("fish", home.join(".config/fish/config.fish")),
    ];
    let mut out = Vec::new();
    for (shell, path) in candidates {
        if !path.is_file() {
            continue;
        }
        let configured = fs::read_to_string(&path)
            .map(|raw| raw.contains("kuropass hook") || raw.contains("kuropass hook-env"))
            .unwrap_or(false);
        out.push(ShellHookCheck {
            shell: shell.to_string(),
            rc_path: path.display().to_string(),
            configured,
        });
    }
    out
}

pub fn find_plaintext_dotenv_files(dir: &Path) -> Vec<DotenvRisk> {
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let is_dotenv = name == ".env" || (name.starts_with(".env.") && !is_example_dotenv(name));
        if !is_dotenv {
            continue;
        }
        let gitignored = is_gitignored(dir, name);
        found.push(DotenvRisk {
            path: path.display().to_string(),
            gitignored,
        });
    }
    found.sort_by(|a, b| a.path.cmp(&b.path));
    found
}

fn is_example_dotenv(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".example")
        || lower.ends_with(".sample")
        || lower.ends_with(".template")
        || lower.ends_with(".dist")
}

fn is_gitignored(dir: &Path, file_name: &str) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["check-ignore", "-q", file_name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn run_status_command(
    sock_path: &Path,
    proxy_url: &str,
    db_path: &Path,
    dir: Option<&Path>,
    project: Option<&str>,
    env: Option<&str>,
    json_out: bool,
) -> Result<()> {
    let target_dir = dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let target_abs = fs::canonicalize(&target_dir).unwrap_or(target_dir);

    let ipc_status = daemon_ipc::ipc_call(sock_path, &json!({ "cmd": "status" })).ok();
    let http_health = probe_http_health(proxy_url);

    let ipc_online = ipc_status
        .as_ref()
        .and_then(|v| v["ok"].as_bool())
        .unwrap_or(false);
    let http_online = http_health.is_some();

    let source = ipc_status
        .as_ref()
        .and_then(|v| v["source"].as_str())
        .or_else(|| http_health.as_ref().and_then(|v| v["source"].as_str()))
        .unwrap_or(if ipc_online || http_online {
            "kuropassd"
        } else {
            "offline"
        })
        .to_string();

    let unlocked = ipc_status
        .as_ref()
        .and_then(|v| v["unlocked"].as_bool())
        .or_else(|| http_health.as_ref().and_then(|v| v["unlocked"].as_bool()))
        .unwrap_or(false);

    let routes = ipc_status
        .as_ref()
        .and_then(|v| v["routes"].as_u64())
        .or_else(|| http_health.as_ref().and_then(|v| v["routes_count"].as_u64()))
        .unwrap_or(0);

    let active_leases = ipc_status
        .as_ref()
        .and_then(|v| v["active_leases"].as_u64())
        .or_else(|| http_health.as_ref().and_then(|v| v["active_leases"].as_u64()))
        .unwrap_or(0);

    let email = ipc_status
        .as_ref()
        .and_then(|v| v["email"].as_str())
        .map(ToString::to_string);

    let manifest = veyl_store::discover_project_manifest(&target_abs).ok().flatten();
    let project_ctx = if unlocked {
        if ipc_online {
            daemon_ipc::ipc_call(
                sock_path,
                &json!({
                    "cmd": "project_context",
                    "cwd": target_abs.to_string_lossy(),
                    "project": project,
                    "env": env,
                }),
            )
            .ok()
            .and_then(|v| v.get("context").cloned())
            .or_else(|| fetch_http_project_context(proxy_url, &target_abs, project, env))
        } else {
            fetch_http_project_context(proxy_url, &target_abs, project, env)
        }
    } else {
        None
    };

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "online": ipc_online || http_online,
                "ipc_online": ipc_online,
                "http_online": http_online,
                "source": source,
                "unlocked": unlocked,
                "email": email,
                "routes": routes,
                "active_leases": active_leases,
                "proxy_url": proxy_url,
                "sock_path": sock_path.display().to_string(),
                "db_path": db_path.display().to_string(),
                "cwd": target_abs.display().to_string(),
                "manifest": manifest,
                "project_context": project_ctx,
            }))?
        );
        return Ok(());
    }

    let state_badge = if unlocked {
        format!("UNLOCKED ({source})")
    } else if ipc_online || http_online {
        format!("LOCKED ({source})")
    } else {
        "OFFLINE".to_string()
    };

    println!("KuroPass Status: {state_badge}");
    println!("  Proxy HTTP : {} ({})", proxy_url, if http_online { "online" } else { "offline" });
    println!(
        "  Local IPC  : {} ({})",
        sock_path.display(),
        if ipc_online { "online" } else { "offline" }
    );
    if let Some(em) = email {
        println!("  Account    : {em}");
    }
    println!("  Routes     : {routes}   Active Leases: {active_leases}");

    if let Some(ctx) = project_ctx {
        let proj = ctx["project"].as_str().unwrap_or("(unbound)");
        let eff_env = ctx["env"].as_str().unwrap_or("dev");
        let res_src = ctx["resolution_source"].as_str().unwrap_or("unbound");
        let env_count = ctx["env_keys"].as_array().map(|a| a.len()).unwrap_or(0);
        let handle_count = ctx["handles"].as_array().map(|a| a.len()).unwrap_or(0);
        let login_count = ctx["logins"].as_array().map(|a| a.len()).unwrap_or(0);
        let ssh_count = ctx["ssh_keys"].as_array().map(|a| a.len()).unwrap_or(0);
        let file_count = ctx["files"].as_array().map(|a| a.len()).unwrap_or(0);
        let raw_ok = ctx["raw_inject_authorized"].as_bool().unwrap_or(false);

        println!("\nWorkspace ({}):", target_abs.display());
        println!("  Project    : {proj} (env={eff_env}, via={res_src})");
        if let Some(mpath) = ctx["manifest"]["path"].as_str() {
            println!("  Manifest   : {mpath}");
        }
        println!(
            "  Assets     : {env_count} env keys, {handle_count} API handles, {login_count} logins, {ssh_count} SSH keys, {file_count} files"
        );
        println!(
            "  Raw Inject : {}",
            if raw_ok {
                "authorized (bound via .kuropass.toml or trust)"
            } else {
                "placeholder-only (run `kuropass project onboard` or `kuropass trust` to enable --raw-inject)"
            }
        );
        if let Some(missing) = ctx["missing_required_env"].as_array() {
            if !missing.is_empty() {
                let names: Vec<&str> = missing.iter().filter_map(|v| v.as_str()).collect();
                println!("  Missing    : {}", names.join(", "));
            }
        }
        if let Some(cmds) = ctx["recommended_commands"].as_array() {
            if let Some(first) = cmds.first().and_then(|v| v.as_str()) {
                println!("  Next       : {first}");
            }
        }
    } else {
        println!("\nWorkspace ({}):", target_abs.display());
        if let Some(m) = manifest {
            println!(
                "  Manifest   : {} (project={}, default_env={})",
                m.path.display(),
                m.project,
                m.default_env
            );
        } else {
            println!("  Manifest   : none (run `kuropass project onboard` to bind this project)");
        }
        if !unlocked {
            println!("  Next       : Unlock KuroPass App or run `kuropass unlock`");
        }
    }

    Ok(())
}

pub fn run_doctor_command(
    sock_path: &Path,
    proxy_url: &str,
    db_path: &Path,
    dir: Option<&Path>,
    json_out: bool,
) -> Result<()> {
    let target_dir = dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let target_abs = fs::canonicalize(&target_dir).unwrap_or(target_dir);

    let db_exists = db_path.is_file();
    let ipc_status = daemon_ipc::ipc_call(sock_path, &json!({ "cmd": "status" })).ok();
    let http_health = probe_http_health(proxy_url);
    let ipc_online = ipc_status
        .as_ref()
        .and_then(|v| v["ok"].as_bool())
        .unwrap_or(false);
    let http_online = http_health.is_some();
    let unlocked = ipc_status
        .as_ref()
        .and_then(|v| v["unlocked"].as_bool())
        .or_else(|| http_health.as_ref().and_then(|v| v["unlocked"].as_bool()))
        .unwrap_or(false);
    let source = ipc_status
        .as_ref()
        .and_then(|v| v["source"].as_str())
        .or_else(|| http_health.as_ref().and_then(|v| v["source"].as_str()))
        .unwrap_or("offline");

    let mcp_checks = inspect_mcp_installations();
    let skill_checks = inspect_skill_installations();
    let shell_hooks = inspect_shell_hooks();
    let manifest = veyl_store::discover_project_manifest(&target_abs).ok().flatten();
    let dotenv_risks = find_plaintext_dotenv_files(&target_abs);
    let project_ctx = if unlocked {
        fetch_http_project_context(proxy_url, &target_abs, None, None)
    } else {
        None
    };

    let mut actions: Vec<String> = Vec::new();
    if !db_exists {
        actions.push("kuropass init --email you@example.com".into());
    } else if !unlocked {
        actions.push("Open and unlock KuroPass App (or run `kuropass unlock`)".into());
    } else if http_online && !ipc_online {
        actions.push(
            "Restart updated KuroPass App (or run `kuropass unlock`) so local Unix IPC is online for passwordless `kuropass run`"
                .into(),
        );
    }
    if mcp_checks.iter().any(|c| c.detected && !c.configured) {
        actions.push("kuropass install-mcp --client all".into());
    }
    if skill_checks
        .iter()
        .any(|c| (c.detected_dir || c.client.contains("Shared Agents")) && !c.up_to_date)
    {
        actions.push("kuropass install-skill --client all".into());
    }
    if !shell_hooks.is_empty() && !shell_hooks.iter().any(|h| h.configured) {
        actions.push("echo 'eval \"$(kuropass hook zsh)\"' >> ~/.zshrc".into());
    }
    if manifest.is_none() {
        actions.push("kuropass project onboard".into());
    }

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "vault_db_exists": db_exists,
                "db_path": db_path.display().to_string(),
                "daemon": {
                    "source": source,
                    "unlocked": unlocked,
                    "http_online": http_online,
                    "ipc_online": ipc_online,
                    "proxy_url": proxy_url,
                    "sock_path": sock_path.display().to_string(),
                },
                "mcp_clients": mcp_checks,
                "skills": skill_checks,
                "shell_hooks": shell_hooks,
                "workspace": {
                    "cwd": target_abs.display().to_string(),
                    "manifest": manifest,
                    "plaintext_dotenv_files": dotenv_risks,
                    "missing_required_env": project_ctx
                        .as_ref()
                        .and_then(|c| c.get("missing_required_env"))
                        .cloned()
                        .unwrap_or_else(|| json!([])),
                },
                "recommended_actions": actions,
            }))?
        );
        return Ok(());
    }

    println!("KuroPass Doctor");
    println!(
        "  [{}] Vault DB      : {}",
        if db_exists { "OK" } else { "MISS" },
        db_path.display()
    );
    println!(
        "  [{}] Runtime       : source={} unlocked={} http={} ipc={}",
        if unlocked && ipc_online && http_online {
            "OK"
        } else if unlocked {
            "WARN"
        } else {
            "MISS"
        },
        source,
        unlocked,
        if http_online { "on" } else { "off" },
        if ipc_online { "on" } else { "off" }
    );

    println!("\nMCP Clients:");
    for c in &mcp_checks {
        if !c.detected && !c.configured {
            continue;
        }
        let tag = if c.configured { "OK" } else { "MISS" };
        println!("  [{tag}] {:<16} {}", c.client, c.path);
    }

    println!("\nGlobal Agent Skill (`kuropass`):");
    for s in &skill_checks {
        if !s.detected_dir && !s.installed && !s.client.contains("Shared Agents") {
            continue;
        }
        let tag = if s.up_to_date {
            "OK"
        } else if s.installed {
            "WARN"
        } else {
            "MISS"
        };
        println!("  [{tag}] {:<36} {}", s.client, s.path);
    }

    if !shell_hooks.is_empty() {
        println!("\nShell Auto-Hook:");
        for h in &shell_hooks {
            let tag = if h.configured { "OK" } else { "WARN" };
            println!("  [{tag}] {:<6} {}", h.shell, h.rc_path);
        }
    }

    println!("\nCurrent Workspace ({}):", target_abs.display());
    if let Some(m) = &manifest {
        println!(
            "  [OK] .kuropass.toml -> project=`{}` default_env=`{}` ({} required keys)",
            m.project,
            m.default_env,
            m.required_env.len()
        );
    } else {
        println!("  [MISS] .kuropass.toml not found (run `kuropass project onboard`)");
    }
    if let Some(missing) = project_ctx
        .as_ref()
        .and_then(|c| c["missing_required_env"].as_array())
    {
        if !missing.is_empty() {
            let names: Vec<&str> = missing.iter().filter_map(|v| v.as_str()).collect();
            println!("  [WARN] Missing required env keys in vault: {}", names.join(", "));
        }
    }
    if dotenv_risks.is_empty() {
        println!("  [OK] No plaintext .env files detected in workspace root");
    } else {
        for r in &dotenv_risks {
            let tag = if r.gitignored { "WARN" } else { "RISK" };
            println!(
                "  [{tag}] Plaintext dotenv on disk: {} (gitignored={})",
                r.path, r.gitignored
            );
        }
    }

    if !actions.is_empty() {
        println!("\nRecommended Fixes:");
        for (i, act) in actions.iter().enumerate() {
            println!("  {}. {act}", i + 1);
        }
    } else {
        println!("\nAll checks passed.");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn finds_plaintext_dotenv_but_skips_examples() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join(".env"), "SECRET=1\n").unwrap();
        fs::write(dir.path().join(".env.local"), "SECRET=2\n").unwrap();
        fs::write(dir.path().join(".env.example"), "SECRET=\n").unwrap();
        fs::write(dir.path().join(".env.template"), "SECRET=\n").unwrap();

        let risks = find_plaintext_dotenv_files(dir.path());
        assert_eq!(risks.len(), 2);
        assert!(risks.iter().any(|r| r.path.ends_with(".env")));
        assert!(risks.iter().any(|r| r.path.ends_with(".env.local")));
    }

    #[test]
    fn inspects_shell_hooks_in_home() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join(".zshrc"), "eval \"$(kuropass hook zsh)\"\n").unwrap();
        fs::write(dir.path().join(".bashrc"), "export FOO=1\n").unwrap();
        let checks = inspect_shell_hooks_in_home(dir.path());
        assert_eq!(checks.len(), 2);
        assert!(checks.iter().find(|c| c.shell == "zsh").unwrap().configured);
        assert!(!checks.iter().find(|c| c.shell == "bash").unwrap().configured);
    }
}

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

pub fn default_sock_path() -> PathBuf {
    #[cfg(unix)]
    if let Some(home) = dirs::home_dir() {
        return home.join(".kuropass").join("kuropassd.sock");
    }
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("kuropass")
        .join("kuropassd.sock")
}

pub fn pid_path_for_sock(sock_path: &Path) -> PathBuf {
    sock_path.with_extension("pid")
}

pub fn log_path_for_sock(sock_path: &Path) -> PathBuf {
    sock_path.with_extension("log")
}

#[cfg(unix)]
pub async fn ipc_call_async(sock_path: &Path, req: &Value) -> Result<Value> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    let stream = tokio::time::timeout(Duration::from_secs(2), UnixStream::connect(sock_path))
        .await
        .context("kuropassd IPC connect timed out")?
        .with_context(|| format!("failed to connect to kuropassd at {}", sock_path.display()))?;

    let (read_half, mut write_half) = stream.into_split();
    let payload = format!("{req}\n");
    write_half.write_all(payload.as_bytes()).await?;
    write_half.flush().await?;

    let read_timeout = if req["cmd"].as_str() == Some("mcp_rpc") {
        Duration::from_secs(130)
    } else {
        Duration::from_secs(5)
    };

    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let n = tokio::time::timeout(read_timeout, reader.read_line(&mut line))
        .await
        .context("kuropassd IPC response timed out")??;
    if n == 0 {
        bail!("kuropassd closed IPC connection");
    }
    serde_json::from_str(&line).context("invalid JSON response from kuropassd")
}

#[cfg(not(unix))]
pub async fn ipc_call_async(_sock_path: &Path, _req: &Value) -> Result<Value> {
    bail!("kuropassd Unix socket IPC is only supported on Unix platforms");
}

pub fn ipc_call(sock_path: &Path, req: &Value) -> Result<Value> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(ipc_call_async(sock_path, req))
}

pub fn resolve_daemon_binary() -> PathBuf {
    let bin_name = if cfg!(windows) {
        "kuropassd.exe"
    } else {
        "kuropassd"
    };
    if let Ok(exe) = std::env::current_exe() {
        let sibling = exe.parent().unwrap_or_else(|| Path::new(".")).join(bin_name);
        if sibling.exists() {
            return sibling;
        }
    }
    PathBuf::from(bin_name)
}

pub fn ensure_daemon_started(
    sock_path: &Path,
    db_path: &Path,
    bind: Option<&str>,
    lan: bool,
) -> Result<Value> {
    if let Ok(st) = ipc_call(sock_path, &json!({ "cmd": "status" })) {
        if st["ok"].as_bool() == Some(true) {
            return Ok(st);
        }
    }

    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    if sock_path.exists() {
        let _ = fs::remove_file(sock_path);
    }

    let log_path = log_path_for_sock(sock_path);
    let log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("failed to open daemon log {}", log_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&log_path, fs::Permissions::from_mode(0o600));
    }
    let log_stdout = log_file.try_clone()?;

    let bin = resolve_daemon_binary();
    let mut cmd = Command::new(&bin);
    cmd.arg("--db")
        .arg(db_path)
        .arg("--sock")
        .arg(sock_path);
    if let Some(b) = bind {
        cmd.arg("--bind").arg(b);
    }
    if lan {
        cmd.arg("--lan");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(log_stdout))
        .stderr(Stdio::from(log_file));

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn {}", bin.display()))?;

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Some(exit_status) = child.try_wait()? {
            bail!(
                "kuropassd exited early ({exit_status}); inspect {}",
                log_path.display()
            );
        }
        if let Ok(st) = ipc_call(sock_path, &json!({ "cmd": "status" })) {
            if st["ok"].as_bool() == Some(true) {
                return Ok(st);
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    bail!(
        "timed out waiting for kuropassd on {}; inspect {}",
        sock_path.display(),
        log_path.display()
    );
}

pub fn stop_daemon(sock_path: &Path) -> Result<bool> {
    let pid_from_ipc = ipc_call(sock_path, &json!({ "cmd": "status" }))
        .ok()
        .and_then(|v| v["pid"].as_u64());
    let pid_path = pid_path_for_sock(sock_path);
    let pid_from_file = fs::read_to_string(&pid_path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    let pid_opt = pid_from_ipc.or(pid_from_file);

    #[cfg(unix)]
    if let Some(pid) = pid_opt {
        let _ = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if ipc_call(sock_path, &json!({ "cmd": "status" })).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    let existed = pid_opt.is_some() || sock_path.exists() || pid_path.exists();
    if sock_path.exists() {
        let _ = fs::remove_file(sock_path);
    }
    if pid_path.exists() {
        let _ = fs::remove_file(pid_path);
    }
    Ok(existed)
}

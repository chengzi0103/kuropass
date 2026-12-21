use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const DEFAULT_UPDATE_MANIFEST_URL: &str = "https://kuropass.com/downloads/latest.json";

const CLI_BINARIES: &[&str] = &[
    "kuropass",
    "kuropassd",
    "kuropass-native-host",
    "kuropass-relay",
];

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ReleaseManifest {
    #[serde(default)]
    pub schema_version: Option<u32>,
    pub version: String,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub release_notes_url: Option<String>,
    #[serde(default)]
    pub downloads_page_url: Option<String>,
    #[serde(default)]
    pub min_supported_version: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub platforms: BTreeMap<String, PlatformArtifact>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PlatformArtifact {
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
    pub url: String,
    #[serde(default)]
    pub github_url: Option<String>,
    pub sha256: String,
    #[serde(default)]
    pub size_bytes: Option<u64>,
    #[serde(default)]
    pub size_human: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateOutcome {
    pub current_version: String,
    pub latest_version: String,
    pub tag: String,
    pub platform: String,
    pub update_available: bool,
    pub updated: bool,
    pub forced: bool,
    pub sha256: String,
    pub download_url: String,
    pub release_notes_url: Option<String>,
    pub install_dir: Option<String>,
    pub installed_binaries: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Semver {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Option<String>,
}

pub fn parse_semver(raw: &str) -> Result<Semver> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    if stripped.is_empty() {
        bail!("empty version string");
    }
    let no_build = stripped.split('+').next().unwrap_or(stripped);
    let (core, prerelease) = match no_build.split_once('-') {
        Some((c, p)) => (c, Some(p.to_string()).filter(|s| !s.is_empty())),
        None => (no_build, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        bail!("invalid semver version: {raw}");
    }
    let major = parts[0]
        .parse::<u64>()
        .with_context(|| format!("invalid major version in {raw}"))?;
    let minor = parts
        .get(1)
        .map(|p| p.parse::<u64>())
        .transpose()
        .with_context(|| format!("invalid minor version in {raw}"))?
        .unwrap_or(0);
    let patch = parts
        .get(2)
        .map(|p| p.parse::<u64>())
        .transpose()
        .with_context(|| format!("invalid patch version in {raw}"))?
        .unwrap_or(0);

    Ok(Semver {
        major,
        minor,
        patch,
        prerelease,
    })
}

fn compare_prerelease(a: &str, b: &str) -> Ordering {
    for (pa, pb) in a.split('.').zip(b.split('.')) {
        let ord = match (pa.parse::<u64>(), pb.parse::<u64>()) {
            (Ok(na), Ok(nb)) => na.cmp(&nb),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => pa.cmp(pb),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.split('.').count().cmp(&b.split('.').count())
}

pub fn compare_semver(a: &str, b: &str) -> Result<Ordering> {
    let va = parse_semver(a)?;
    let vb = parse_semver(b)?;
    let core_ord = (va.major, va.minor, va.patch).cmp(&(vb.major, vb.minor, vb.patch));
    if core_ord != Ordering::Equal {
        return Ok(core_ord);
    }
    Ok(match (&va.prerelease, &vb.prerelease) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(pa), Some(pb)) => compare_prerelease(pa, pb),
    })
}

pub fn is_newer_version(current: &str, latest: &str) -> Result<bool> {
    Ok(compare_semver(latest, current)? == Ordering::Greater)
}

pub fn current_cli_platform_key() -> Result<String> {
    if let Ok(override_key) = std::env::var("KUROPASS_UPDATE_PLATFORM") {
        let trimmed = override_key.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Ok("macos-cli-arm64".to_string()),
        ("linux", "x86_64") => Ok("linux-cli-x86_64".to_string()),
        ("windows", "x86_64") => Ok("windows-x64".to_string()),
        (os, arch) => bail!(
            "No prebuilt CLI self-update archive for {os}/{arch}; build from source or see https://kuropass.com/downloads.html"
        ),
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn verify_sha256(bytes: &[u8], expected_hex: &str, label: &str) -> Result<String> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid SHA-256 digest in release manifest for {label}");
    }
    let actual = sha256_hex(bytes);
    if actual != expected {
        bail!("SHA-256 verification failed for {label}: expected {expected}, got {actual}");
    }
    Ok(actual)
}

pub fn atomic_install_file(src: &Path, dst: &Path) -> Result<()> {
    let parent = dst
        .parent()
        .context("destination binary path has no parent directory")?;
    fs::create_dir_all(parent)
        .with_context(|| format!("create install directory {}", parent.display()))?;
    let fname = dst
        .file_name()
        .and_then(|n| n.to_str())
        .context("destination path missing filename")?;
    let tmp = parent.join(format!(".{fname}.new.{}", uuid::Uuid::now_v7().simple()));

    let write_res = (|| -> Result<()> {
        let mut src_file =
            fs::File::open(src).with_context(|| format!("open extracted binary {}", src.display()))?;
        let mut dst_tmp = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)
            .with_context(|| format!("create staging binary {}", tmp.display()))?;
        std::io::copy(&mut src_file, &mut dst_tmp)?;
        dst_tmp.flush()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = fs::Permissions::from_mode(0o755);
            fs::set_permissions(&tmp, perms)?;
        }
        fs::rename(&tmp, dst)
            .with_context(|| format!("atomically replace {}", dst.display()))?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self> {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", uuid::Uuid::now_v7().simple()));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn find_extracted_binaries(extract_dir: &Path) -> Result<Vec<(String, PathBuf)>> {
    let mut search_roots = vec![extract_dir.to_path_buf()];
    for entry in fs::read_dir(extract_dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            search_roots.push(entry.path());
        }
    }

    let suffix = if cfg!(windows) { ".exe" } else { "" };
    let mut found = Vec::new();
    for &bin in CLI_BINARIES {
        let target_name = format!("{bin}{suffix}");
        for root in &search_roots {
            let cand = root.join(&target_name);
            if cand.is_file() {
                found.push((target_name.clone(), cand));
                break;
            }
        }
    }
    Ok(found)
}

fn extract_tar_gz(archive_path: &Path, extract_dir: &Path) -> Result<()> {
    fs::create_dir_all(extract_dir)?;
    let status = Command::new("tar")
        .arg("-xzf")
        .arg(archive_path)
        .arg("-C")
        .arg(extract_dir)
        .status()
        .context("failed to execute `tar` for update extraction")?;
    if !status.success() {
        bail!("`tar -xzf` exited with status {status}");
    }
    Ok(())
}

fn extract_zip(archive_path: &Path, extract_dir: &Path) -> Result<()> {
    fs::create_dir_all(extract_dir)?;
    #[cfg(windows)]
    let status = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!(
                "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
                archive_path.display(),
                extract_dir.display()
            ),
        ])
        .status()
        .context("failed to execute powershell Expand-Archive")?;
    #[cfg(not(windows))]
    let status = Command::new("unzip")
        .arg("-q")
        .arg("-o")
        .arg(archive_path)
        .arg("-d")
        .arg(extract_dir)
        .status()
        .context("failed to execute `unzip` for update extraction")?;

    if !status.success() {
        bail!("zip extraction failed with status {status}");
    }
    Ok(())
}

fn resolve_install_dir(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(dir) = explicit {
        return Ok(dir.to_path_buf());
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            return Ok(parent.to_path_buf());
        }
    }
    dirs::home_dir()
        .map(|h| h.join(".local/bin"))
        .context("cannot determine target installation directory; pass --install-dir")
}

pub fn run_update(
    check_only: bool,
    manifest_url: &str,
    install_dir: Option<&Path>,
    force: bool,
    json_out: bool,
) -> Result<()> {
    let current_version = env!("CARGO_PKG_VERSION").to_string();
    let platform = current_cli_platform_key()?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(120))
        .user_agent(format!("kuropass-cli/{current_version}"))
        .build()?;

    let manifest: ReleaseManifest = rt.block_on(async {
        let resp = client
            .get(manifest_url)
            .send()
            .await
            .with_context(|| format!("fetch update manifest {manifest_url}"))?;
        if !resp.status().is_success() {
            bail!(
                "update manifest request failed: HTTP {} from {}",
                resp.status(),
                manifest_url
            );
        }
        resp.json::<ReleaseManifest>()
            .await
            .context("parse release manifest JSON")
    })?;

    let artifact = manifest.platforms.get(&platform).with_context(|| {
        format!(
            "platform `{platform}` missing in manifest {}",
            manifest_url
        )
    })?;

    let update_available = is_newer_version(&current_version, &manifest.version)?;
    let tag = manifest
        .tag
        .clone()
        .unwrap_or_else(|| format!("v{}", manifest.version));

    if check_only || (!update_available && !force) {
        let out = UpdateOutcome {
            current_version: current_version.clone(),
            latest_version: manifest.version.clone(),
            tag: tag.clone(),
            platform: platform.clone(),
            update_available,
            updated: false,
            forced: false,
            sha256: artifact.sha256.clone(),
            download_url: artifact.url.clone(),
            release_notes_url: manifest.release_notes_url.clone(),
            install_dir: None,
            installed_binaries: vec![],
        };
        if json_out {
            println!("{}", serde_json::to_string_pretty(&out)?);
        } else if update_available {
            println!(
                "Update available: v{current_version} -> v{} ({platform})",
                manifest.version
            );
            println!("  Download : {}", artifact.url);
            println!("  SHA-256  : {}", artifact.sha256);
            println!("  Install  : run `kuropass update`");
        } else {
            println!("kuropass is already up to date (v{current_version}, {platform}).");
        }
        return Ok(());
    }

    if !json_out {
        println!(
            "Downloading KuroPass {} for {platform} from {}...",
            tag, artifact.url
        );
    }

    let bytes = rt.block_on(async {
        let resp = client
            .get(&artifact.url)
            .send()
            .await
            .with_context(|| format!("download release artifact {}", artifact.url))?;
        if !resp.status().is_success() {
            bail!(
                "release artifact download failed: HTTP {} from {}",
                resp.status(),
                artifact.url
            );
        }
        resp.bytes()
            .await
            .context("read downloaded artifact bytes")
    })?;

    let verified_sha = verify_sha256(
        &bytes,
        &artifact.sha256,
        artifact.filename.as_deref().unwrap_or(&artifact.url),
    )?;

    let work = TempDirGuard::new("kuropass-update")?;
    let fname_hint = artifact
        .filename
        .as_deref()
        .unwrap_or(artifact.url.as_str())
        .to_ascii_lowercase();
    let extract_dir = work.path().join("extracted");

    if fname_hint.ends_with(".zip") {
        let archive_path = work.path().join("update.zip");
        fs::write(&archive_path, &bytes)?;
        extract_zip(&archive_path, &extract_dir)?;
    } else {
        let archive_path = work.path().join("update.tar.gz");
        fs::write(&archive_path, &bytes)?;
        extract_tar_gz(&archive_path, &extract_dir)?;
    }

    let found_bins = find_extracted_binaries(&extract_dir)?;
    if found_bins.is_empty() || !found_bins.iter().any(|(name, _)| name.starts_with("kuropass")) {
        bail!("downloaded archive did not contain expected `kuropass` binaries");
    }

    let target_dir = resolve_install_dir(install_dir)?;
    let mut installed = Vec::with_capacity(found_bins.len());
    for (name, src_path) in &found_bins {
        let dst_path = target_dir.join(name);
        atomic_install_file(src_path, &dst_path)?;
        installed.push(name.clone());
    }

    let out = UpdateOutcome {
        current_version: current_version.clone(),
        latest_version: manifest.version.clone(),
        tag: tag.clone(),
        platform: platform.clone(),
        update_available,
        updated: true,
        forced: force && !update_available,
        sha256: verified_sha.clone(),
        download_url: artifact.url.clone(),
        release_notes_url: manifest.release_notes_url.clone(),
        install_dir: Some(target_dir.to_string_lossy().to_string()),
        installed_binaries: installed.clone(),
    };

    if json_out {
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "Updated KuroPass to v{} in {} (SHA-256 verified: {}).",
            manifest.version,
            target_dir.display(),
            verified_sha
        );
        println!("  Binaries: {}", installed.join(", "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_ordering_handles_v_prefix_and_prerelease() {
        assert!(is_newer_version("1.0.0", "1.0.1").unwrap());
        assert!(is_newer_version("1.0.0", "v1.2.0").unwrap());
        assert!(is_newer_version("1.0.0-rc.1", "1.0.0").unwrap());
        assert!(!is_newer_version("1.0.0", "1.0.0").unwrap());
        assert!(!is_newer_version("1.1.0", "1.0.9").unwrap());
        assert!(!is_newer_version("1.0.0", "1.0.0-beta.1").unwrap());
    }

    #[test]
    fn sha256_verification_passes_and_rejects_tampering() {
        let payload = b"kuropass-release-tarball-bytes";
        let expected = sha256_hex(payload);
        assert_eq!(
            verify_sha256(payload, &expected, "test.tar.gz").unwrap(),
            expected
        );

        let mut tampered = payload.to_vec();
        tampered[0] ^= 0xff;
        let err = verify_sha256(&tampered, &expected, "test.tar.gz").unwrap_err();
        assert!(err.to_string().contains("SHA-256 verification failed"));
    }

    #[test]
    fn atomic_install_replaces_existing_file_cleanly() {
        let dir = TempDirGuard::new("kuropass-atomic-test").unwrap();
        let src = dir.path().join("kuropass-new");
        let dst = dir.path().join("bin").join("kuropass");
        fs::create_dir_all(dst.parent().unwrap()).unwrap();
        fs::write(&dst, b"old-binary-v1").unwrap();
        fs::write(&src, b"new-binary-v2").unwrap();

        atomic_install_file(&src, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"new-binary-v2");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dst).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }
    }

    #[test]
    fn parses_release_manifest_json() {
        let raw = r#"{
          "schema_version": 1,
          "version": "1.0.1",
          "tag": "v1.0.1",
          "platforms": {
            "macos-cli-arm64": {
              "filename": "KuroPass-cli-macos-arm64.tar.gz",
              "url": "https://kuropass.com/downloads/KuroPass-cli-macos-arm64.tar.gz",
              "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            }
          }
        }"#;
        let parsed: ReleaseManifest = serde_json::from_str(raw).unwrap();
        assert_eq!(parsed.version, "1.0.1");
        assert!(parsed.platforms.contains_key("macos-cli-arm64"));
    }
}

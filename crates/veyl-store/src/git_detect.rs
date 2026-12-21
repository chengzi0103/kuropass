use std::fs;
use std::path::{Path, PathBuf};

use url::Url;

use crate::StoreError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedGitRepo {
    pub workspace_root: PathBuf,
    pub repo_id: String,
    pub branch: Option<String>,
    pub root_commit_sha: Option<String>,
}

/// Normalizes SSH / HTTPS / Git remote URLs into lowercase `host/owner/repo`.
pub fn canonicalize_git_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }

    // SCP-style: git@github.com:Owner/Repo.git
    if !trimmed.contains("://") {
        if let Some((host_part, path_part)) = trimmed.split_once(':') {
            let host = host_part
                .rsplit_once('@')
                .map(|(_, h)| h)
                .unwrap_or(host_part)
                .trim()
                .to_ascii_lowercase();
            let path = clean_repo_path(path_part)?;
            if !host.is_empty() {
                return Some(format!("{host}/{path}"));
            }
        }
        return None;
    }

    let parsed = Url::parse(trimmed).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let path = clean_repo_path(parsed.path())?;
    Some(format!("{host}/{path}"))
}

fn clean_repo_path(raw_path: &str) -> Option<String> {
    let p = raw_path
        .trim_start_matches('/')
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .to_ascii_lowercase();
    if p.is_empty() {
        None
    } else {
        Some(p)
    }
}

/// Pure-Rust Git workspace detector supporting standard repos and Git Worktrees without spawning `git`.
pub fn detect_git_workspace(start_dir: &Path) -> Result<Option<DetectedGitRepo>, StoreError> {
    let canonical = fs::canonicalize(start_dir)?;
    let mut cur = canonical.as_path();

    loop {
        let dot_git = cur.join(".git");
        if dot_git.exists() {
            let workspace_root = cur.to_path_buf();
            let (git_dir, common_dir) = resolve_git_dirs(&workspace_root, &dot_git)?;

            let config_path = common_dir.join("config");
            let config_text = match fs::read_to_string(&config_path) {
                Ok(s) => s,
                Err(_) => return Ok(None),
            };
            let Some(origin_url) = parse_origin_url(&config_text) else {
                return Ok(None);
            };
            let Some(repo_id) = canonicalize_git_url(&origin_url) else {
                return Ok(None);
            };

            let head_path = git_dir.join("HEAD");
            let head_text = fs::read_to_string(&head_path).unwrap_or_default();
            let branch = parse_branch(&head_text);
            let root_commit_sha = read_initial_ref_fingerprint(&common_dir);

            return Ok(Some(DetectedGitRepo {
                workspace_root,
                repo_id,
                branch,
                root_commit_sha,
            }));
        }
        match cur.parent() {
            Some(parent) => cur = parent,
            None => return Ok(None),
        }
    }
}

fn resolve_git_dirs(workspace_root: &Path, dot_git: &Path) -> Result<(PathBuf, PathBuf), StoreError> {
    if dot_git.is_dir() {
        return Ok((dot_git.to_path_buf(), dot_git.to_path_buf()));
    }

    // Worktree or submodule: `.git` is a file containing `gitdir: <path>`
    let content = fs::read_to_string(dot_git)?;
    let gitdir_line = content
        .lines()
        .find_map(|l| l.trim().strip_prefix("gitdir:"))
        .map(str::trim)
        .ok_or_else(|| {
            StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid .git file missing gitdir",
            ))
        })?;

    let raw_git_dir = Path::new(gitdir_line);
    let git_dir = if raw_git_dir.is_absolute() {
        raw_git_dir.to_path_buf()
    } else {
        workspace_root.join(raw_git_dir)
    };
    let git_dir = fs::canonicalize(&git_dir).unwrap_or(git_dir);

    let commondir_file = git_dir.join("commondir");
    let common_dir = if commondir_file.is_file() {
        let rel = fs::read_to_string(&commondir_file)?;
        let rel_path = Path::new(rel.trim());
        let joined = if rel_path.is_absolute() {
            rel_path.to_path_buf()
        } else {
            git_dir.join(rel_path)
        };
        fs::canonicalize(&joined).unwrap_or(joined)
    } else {
        git_dir.clone()
    };

    Ok((git_dir, common_dir))
}

fn parse_origin_url(config: &str) -> Option<String> {
    let mut in_origin = false;
    let mut first_remote_url: Option<String> = None;
    let mut in_any_remote = false;

    for raw_line in config.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_origin = line.eq_ignore_ascii_case("[remote \"origin\"]");
            in_any_remote = line.to_ascii_lowercase().starts_with("[remote \"");
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if k.trim().eq_ignore_ascii_case("url") {
                let val = v.trim().trim_matches('"').to_string();
                if in_origin {
                    return Some(val);
                }
                if in_any_remote && first_remote_url.is_none() {
                    first_remote_url = Some(val);
                }
            }
        }
    }
    first_remote_url
}

fn parse_branch(head: &str) -> Option<String> {
    let trimmed = head.trim();
    trimmed
        .strip_prefix("ref: refs/heads/")
        .map(ToString::to_string)
}

fn read_initial_ref_fingerprint(_common_dir: &Path) -> Option<String> {
    // Only populated if explicitly pinned to an immutable root commit SHA;
    // mutating `.git/config` (e.g., `git checkout -b`) must not break `veyl trust`.
    None
}

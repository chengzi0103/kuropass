use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::ValueEnum;
use serde::Serialize;

pub const KUROPASS_SKILL_MD: &str = include_str!("../../../skills/kuropass/SKILL.md");

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SkillClientTarget {
    Print,
    Agents,
    Claude,
    Codex,
    Cursor,
    Antigravity,
    All,
}

#[derive(Debug, Clone)]
pub struct SkillInstallResult {
    pub client_name: String,
    pub path: Option<PathBuf>,
    pub content: String,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SkillInstallCheck {
    pub client: String,
    pub path: String,
    pub detected_dir: bool,
    pub installed: bool,
    pub up_to_date: bool,
}

fn skill_path_for(home: &Path, target: SkillClientTarget) -> Option<(&'static str, PathBuf, PathBuf)> {
    match target {
        SkillClientTarget::Agents => Some((
            "Shared Agents (~/.agents/skills)",
            home.join(".agents"),
            home.join(".agents").join("skills").join("kuropass").join("SKILL.md"),
        )),
        SkillClientTarget::Claude => Some((
            "Claude Code (~/.claude/skills)",
            home.join(".claude"),
            home.join(".claude").join("skills").join("kuropass").join("SKILL.md"),
        )),
        SkillClientTarget::Codex => Some((
            "Codex CLI (~/.codex/skills)",
            home.join(".codex"),
            home.join(".codex").join("skills").join("kuropass").join("SKILL.md"),
        )),
        SkillClientTarget::Cursor => Some((
            "Cursor (~/.cursor/skills)",
            home.join(".cursor"),
            home.join(".cursor").join("skills").join("kuropass").join("SKILL.md"),
        )),
        SkillClientTarget::Antigravity => Some((
            "Antigravity (~/.gemini/config/skills)",
            home.join(".gemini").join("config"),
            home.join(".gemini")
                .join("config")
                .join("skills")
                .join("kuropass")
                .join("SKILL.md"),
        )),
        SkillClientTarget::Print | SkillClientTarget::All => None,
    }
}

pub fn install_skill_files(
    target: SkillClientTarget,
    dry_run: bool,
) -> Result<Vec<SkillInstallResult>> {
    let home = dirs::home_dir().context("cannot resolve home directory")?;
    install_skill_files_in_home(&home, target, dry_run)
}

pub fn install_skill_files_in_home(
    home: &Path,
    target: SkillClientTarget,
    dry_run: bool,
) -> Result<Vec<SkillInstallResult>> {
    if target == SkillClientTarget::Print {
        return Ok(vec![SkillInstallResult {
            client_name: "KuroPass Global Skill (SKILL.md)".into(),
            path: None,
            content: KUROPASS_SKILL_MD.to_string(),
            dry_run: true,
        }]);
    }

    let targets: Vec<SkillClientTarget> = if target == SkillClientTarget::All {
        let mut selected = vec![SkillClientTarget::Agents];
        for t in [
            SkillClientTarget::Claude,
            SkillClientTarget::Codex,
            SkillClientTarget::Cursor,
            SkillClientTarget::Antigravity,
        ] {
            if let Some((_, root_dir, _)) = skill_path_for(home, t) {
                if root_dir.exists() {
                    selected.push(t);
                }
            }
        }
        selected
    } else {
        vec![target]
    };

    let mut results = Vec::with_capacity(targets.len());
    for t in targets {
        let (client_name, _, path) =
            skill_path_for(home, t).context("invalid skill target")?;
        if !dry_run {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("failed to create {}", parent.display()))?;
            }
            fs::write(&path, KUROPASS_SKILL_MD)
                .with_context(|| format!("failed to write {}", path.display()))?;
        }
        results.push(SkillInstallResult {
            client_name: client_name.to_string(),
            path: Some(path),
            content: KUROPASS_SKILL_MD.to_string(),
            dry_run,
        });
    }
    Ok(results)
}

pub fn inspect_skill_installations() -> Vec<SkillInstallCheck> {
    let Some(home) = dirs::home_dir() else {
        return Vec::new();
    };
    inspect_skill_installations_in_home(&home)
}

pub fn inspect_skill_installations_in_home(home: &Path) -> Vec<SkillInstallCheck> {
    let mut out = Vec::new();
    for t in [
        SkillClientTarget::Agents,
        SkillClientTarget::Claude,
        SkillClientTarget::Codex,
        SkillClientTarget::Cursor,
        SkillClientTarget::Antigravity,
    ] {
        let Some((name, root_dir, skill_path)) = skill_path_for(home, t) else {
            continue;
        };
        let detected_dir = root_dir.exists();
        let installed = skill_path.is_file();
        let up_to_date = installed
            && fs::read_to_string(&skill_path)
                .map(|raw| raw.trim() == KUROPASS_SKILL_MD.trim())
                .unwrap_or(false);
        out.push(SkillInstallCheck {
            client: name.to_string(),
            path: skill_path.display().to_string(),
            detected_dir,
            installed,
            up_to_date,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn install_all_writes_agents_and_detected_client_dirs() {
        let dir = tempdir().unwrap();
        let home = dir.path();
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::create_dir_all(home.join(".gemini/config")).unwrap();

        let results = install_skill_files_in_home(home, SkillClientTarget::All, false).unwrap();
        assert_eq!(results.len(), 3);
        assert!(home.join(".agents/skills/kuropass/SKILL.md").is_file());
        assert!(home.join(".claude/skills/kuropass/SKILL.md").is_file());
        assert!(home
            .join(".gemini/config/skills/kuropass/SKILL.md")
            .is_file());
        assert!(!home.join(".codex/skills/kuropass/SKILL.md").exists());

        let checks = inspect_skill_installations_in_home(home);
        assert!(checks
            .iter()
            .find(|c| c.client.contains("Shared Agents"))
            .unwrap()
            .up_to_date);
        assert!(checks
            .iter()
            .find(|c| c.client.contains("Claude Code"))
            .unwrap()
            .up_to_date);
    }
}

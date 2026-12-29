//! Embedded `sm` Agent Skill management (`sm skill install|status|uninstall`).
//!
//! Operates directly on the local filesystem without requiring a running daemon,
//! an initialized `$SM_HOME`, or an unlocked vault.

use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::anyhow;
use clap::{Args, Subcommand, ValueEnum};
use data_encoding::HEXLOWER;
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Embedded `skills/sm/SKILL.md` compiled directly into the `sm` binary.
pub const EMBEDDED_SKILL_MD: &str = include_str!("../../../skills/sm/SKILL.md");

/// Managed skill directory name under each tool's `skills/` directory.
pub const SKILL_DIR_NAME: &str = "sm";
/// Managed skill file name.
pub const SKILL_FILE_NAME: &str = "SKILL.md";

#[derive(Subcommand, Debug)]
pub enum SkillCmd {
    /// Install or update the embedded `sm` Agent Skill into detected or selected tool directories
    Install(SkillInstallArgs),
    /// Show installation status of the embedded `sm` Agent Skill (compares SHA-256)
    Status(SkillSelectArgs),
    /// Remove the managed `sm` `SKILL.md` file (preserves any non-empty custom files)
    Uninstall(SkillSelectArgs),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SkillTarget {
    /// `<HOME>/.agents/skills/sm`
    Agents,
    /// `<HOME>/.claude/skills/sm`
    Claude,
    /// `<HOME>/.codex/skills/sm`
    Codex,
    /// `<HOME>/.gemini/config/skills/sm`
    Gemini,
}

impl SkillTarget {
    pub const ALL: [SkillTarget; 4] = [
        SkillTarget::Agents,
        SkillTarget::Claude,
        SkillTarget::Codex,
        SkillTarget::Gemini,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agents => "agents",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Gemini => "gemini",
        }
    }

    /// Tool parent directory that must exist for auto-detection.
    pub fn parent_dir(self, home: &Path) -> PathBuf {
        match self {
            Self::Agents => home.join(".agents"),
            Self::Claude => home.join(".claude"),
            Self::Codex => home.join(".codex"),
            Self::Gemini => home.join(".gemini").join("config"),
        }
    }

    /// `<tool-parent>/skills/sm`
    pub fn skill_dir(self, home: &Path) -> PathBuf {
        self.parent_dir(home).join("skills").join(SKILL_DIR_NAME)
    }
}

#[derive(Args, Debug, Clone)]
pub struct SkillSelectArgs {
    /// Built-in Agent tool targets (repeatable or comma-separated: agents,claude,codex,gemini)
    #[arg(long = "target", value_enum, value_delimiter = ',')]
    pub targets: Vec<SkillTarget>,
    /// Custom skills root directory (writes `<DIR>/sm/SKILL.md`; repeatable)
    #[arg(long = "dir", value_name = "SKILLS_ROOT")]
    pub dirs: Vec<PathBuf>,
    /// Emit machine-readable JSON report
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct SkillInstallArgs {
    /// Built-in Agent tool targets (repeatable or comma-separated: agents,claude,codex,gemini)
    #[arg(long = "target", value_enum, value_delimiter = ',')]
    pub targets: Vec<SkillTarget>,
    /// Custom skills root directory (writes `<DIR>/sm/SKILL.md`; repeatable)
    #[arg(long = "dir", value_name = "SKILLS_ROOT")]
    pub dirs: Vec<PathBuf>,
    /// Replace an unmanaged/outdated symlink at the destination with a regular managed file/directory
    #[arg(long)]
    pub force: bool,
    /// Emit machine-readable JSON report
    #[arg(long)]
    pub json: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SkillStatus {
    Installed,
    UpToDate,
    Outdated,
    Missing,
    Linked,
    Skipped,
    Removed,
    Conflict,
}

impl SkillStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Installed => "installed",
            Self::UpToDate => "up-to-date",
            Self::Outdated => "outdated",
            Self::Missing => "missing",
            Self::Linked => "linked",
            Self::Skipped => "skipped",
            Self::Removed => "removed",
            Self::Conflict => "conflict",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SkillTargetReport {
    pub target: String,
    pub path: String,
    pub status: SkillStatus,
    pub embedded_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SkillCommandReport {
    pub action: &'static str,
    pub skill: &'static str,
    pub version: &'static str,
    pub embedded_sha256: String,
    pub results: Vec<SkillTargetReport>,
}

#[derive(Debug, Clone)]
struct ResolvedTarget {
    label: String,
    parent_dir: Option<PathBuf>,
    skill_dir: PathBuf,
    explicit: bool,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    HEXLOWER.encode(&digest)
}

pub fn embedded_sha256() -> String {
    sha256_hex(EMBEDDED_SKILL_MD.as_bytes())
}

pub fn run_skill_cmd(cmd: SkillCmd) -> anyhow::Result<()> {
    match cmd {
        SkillCmd::Install(args) => {
            let needs_home = args.dirs.is_empty() || !args.targets.is_empty();
            let home = if needs_home {
                Some(resolve_home_dir()?)
            } else {
                None
            };
            let report = install_skills(home.as_deref(), &args.targets, &args.dirs, args.force)?;
            print_report(&report, args.json)?;
            if report
                .results
                .iter()
                .any(|r| r.status == SkillStatus::Conflict)
            {
                return Err(anyhow!(
                    "one or more skill targets have symlink or path conflicts; see details above"
                ));
            }
            Ok(())
        }
        SkillCmd::Status(args) => {
            let needs_home = args.dirs.is_empty() || !args.targets.is_empty();
            let home = if needs_home {
                Some(resolve_home_dir()?)
            } else {
                None
            };
            let report = status_skills(home.as_deref(), &args.targets, &args.dirs)?;
            print_report(&report, args.json)?;
            Ok(())
        }
        SkillCmd::Uninstall(args) => {
            let needs_home = args.dirs.is_empty() || !args.targets.is_empty();
            let home = if needs_home {
                Some(resolve_home_dir()?)
            } else {
                None
            };
            let report = uninstall_skills(home.as_deref(), &args.targets, &args.dirs)?;
            print_report(&report, args.json)?;
            Ok(())
        }
    }
}

fn resolve_home_dir() -> anyhow::Result<PathBuf> {
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(home));
    }
    if let Some(home) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(home));
    }
    let drive = std::env::var_os("HOMEDRIVE").unwrap_or_default();
    let path = std::env::var_os("HOMEPATH").unwrap_or_default();
    if !drive.is_empty() && !path.is_empty() {
        let mut combined = PathBuf::from(drive);
        combined.push(path);
        return Ok(combined);
    }
    Err(anyhow!(
        "cannot determine home directory (HOME / USERPROFILE not set); pass --dir <SKILLS_ROOT>"
    ))
}

fn resolve_targets(
    home: Option<&Path>,
    targets: &[SkillTarget],
    dirs: &[PathBuf],
) -> anyhow::Result<Vec<ResolvedTarget>> {
    let mut out = Vec::new();
    if targets.is_empty() && dirs.is_empty() {
        let home = home.ok_or_else(|| anyhow!("home directory required for auto-detection"))?;
        for target in SkillTarget::ALL {
            out.push(ResolvedTarget {
                label: target.as_str().to_string(),
                parent_dir: Some(target.parent_dir(home)),
                skill_dir: target.skill_dir(home),
                explicit: false,
            });
        }
        return Ok(out);
    }

    let mut seen_targets = HashSet::new();
    for &target in targets {
        if seen_targets.insert(target) {
            let home = home.ok_or_else(|| anyhow!("home directory required for --target"))?;
            out.push(ResolvedTarget {
                label: target.as_str().to_string(),
                parent_dir: Some(target.parent_dir(home)),
                skill_dir: target.skill_dir(home),
                explicit: true,
            });
        }
    }

    let mut seen_dirs = HashSet::new();
    for dir in dirs {
        if seen_dirs.insert(dir.clone()) {
            out.push(ResolvedTarget {
                label: "custom".to_string(),
                parent_dir: None,
                skill_dir: dir.join(SKILL_DIR_NAME),
                explicit: true,
            });
        }
    }

    Ok(out)
}

fn install_skills(
    home: Option<&Path>,
    targets: &[SkillTarget],
    dirs: &[PathBuf],
    force: bool,
) -> anyhow::Result<SkillCommandReport> {
    let resolved = resolve_targets(home, targets, dirs)?;
    let embedded_hash = embedded_sha256();
    let mut results = Vec::with_capacity(resolved.len());

    for target in &resolved {
        results.push(install_one(target, &embedded_hash, force)?);
    }

    Ok(SkillCommandReport {
        action: "install",
        skill: SKILL_DIR_NAME,
        version: env!("CARGO_PKG_VERSION"),
        embedded_sha256: embedded_hash,
        results,
    })
}

fn status_skills(
    home: Option<&Path>,
    targets: &[SkillTarget],
    dirs: &[PathBuf],
) -> anyhow::Result<SkillCommandReport> {
    let resolved = resolve_targets(home, targets, dirs)?;
    let embedded_hash = embedded_sha256();
    let mut results = Vec::with_capacity(resolved.len());

    for target in &resolved {
        results.push(status_one(target, &embedded_hash)?);
    }

    Ok(SkillCommandReport {
        action: "status",
        skill: SKILL_DIR_NAME,
        version: env!("CARGO_PKG_VERSION"),
        embedded_sha256: embedded_hash,
        results,
    })
}

fn uninstall_skills(
    home: Option<&Path>,
    targets: &[SkillTarget],
    dirs: &[PathBuf],
) -> anyhow::Result<SkillCommandReport> {
    let resolved = resolve_targets(home, targets, dirs)?;
    let embedded_hash = embedded_sha256();
    let mut results = Vec::with_capacity(resolved.len());

    for target in &resolved {
        results.push(uninstall_one(target, &embedded_hash)?);
    }

    Ok(SkillCommandReport {
        action: "uninstall",
        skill: SKILL_DIR_NAME,
        version: env!("CARGO_PKG_VERSION"),
        embedded_sha256: embedded_hash,
        results,
    })
}

fn make_report(
    target: &ResolvedTarget,
    skill_file: &Path,
    status: SkillStatus,
    embedded_hash: &str,
    disk_sha256: Option<String>,
    link_target: Option<String>,
    detail: Option<String>,
) -> SkillTargetReport {
    SkillTargetReport {
        target: target.label.clone(),
        path: skill_file.display().to_string(),
        status,
        embedded_sha256: embedded_hash.to_string(),
        disk_sha256,
        link_target,
        detail,
    }
}

fn read_regular_file_bytes(path: &Path) -> Option<Vec<u8>> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    std::fs::read(path).ok()
}

fn format_link_target(path: &Path) -> Option<String> {
    std::fs::read_link(path)
        .ok()
        .map(|p| p.display().to_string())
}

fn parent_skills_symlink(skill_dir: &Path) -> Option<String> {
    let skills_root = skill_dir.parent()?;
    let meta = std::fs::symlink_metadata(skills_root).ok()?;
    if meta.file_type().is_symlink() {
        format_link_target(skills_root)
    } else {
        None
    }
}

fn should_skip_auto(target: &ResolvedTarget) -> bool {
    if target.explicit {
        return false;
    }
    let Some(parent) = &target.parent_dir else {
        return false;
    };
    !parent.is_dir()
}

fn status_one(target: &ResolvedTarget, embedded_hash: &str) -> anyhow::Result<SkillTargetReport> {
    let skill_file = target.skill_dir.join(SKILL_FILE_NAME);
    if should_skip_auto(target) {
        return Ok(make_report(
            target,
            &skill_file,
            SkillStatus::Skipped,
            embedded_hash,
            None,
            None,
            Some("parent dir not found".into()),
        ));
    }

    match std::fs::symlink_metadata(&target.skill_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(make_report(
            target,
            &skill_file,
            SkillStatus::Missing,
            embedded_hash,
            None,
            None,
            None,
        )),
        Err(e) => Err(anyhow!(e).context(format!("stat {}", target.skill_dir.display()))),
        Ok(dir_meta) => {
            if dir_meta.file_type().is_symlink() {
                let link_target = format_link_target(&target.skill_dir);
                return Ok(inspect_symlinked_skill(
                    target,
                    &skill_file,
                    embedded_hash,
                    link_target,
                ));
            }
            if !dir_meta.is_dir() {
                return Ok(make_report(
                    target,
                    &skill_file,
                    SkillStatus::Missing,
                    embedded_hash,
                    None,
                    None,
                    Some("skill path exists but is not a directory".into()),
                ));
            }

            match std::fs::symlink_metadata(&skill_file) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(make_report(
                    target,
                    &skill_file,
                    SkillStatus::Missing,
                    embedded_hash,
                    None,
                    None,
                    None,
                )),
                Err(e) => Err(anyhow!(e).context(format!("stat {}", skill_file.display()))),
                Ok(file_meta) => {
                    if file_meta.file_type().is_symlink() {
                        let link_target = format_link_target(&skill_file);
                        return Ok(inspect_symlinked_skill(
                            target,
                            &skill_file,
                            embedded_hash,
                            link_target,
                        ));
                    }
                    if !file_meta.is_file() {
                        return Ok(make_report(
                            target,
                            &skill_file,
                            SkillStatus::Missing,
                            embedded_hash,
                            None,
                            None,
                            Some("SKILL.md exists but is not a regular file".into()),
                        ));
                    }

                    let bytes = fs_err::read(&skill_file)?;
                    let disk_hash = sha256_hex(&bytes);
                    let parent_link = parent_skills_symlink(&target.skill_dir);
                    if bytes == EMBEDDED_SKILL_MD.as_bytes() {
                        if let Some(link) = parent_link {
                            Ok(make_report(
                                target,
                                &skill_file,
                                SkillStatus::Linked,
                                embedded_hash,
                                Some(disk_hash),
                                Some(link),
                                Some("skills directory is a symlink (up-to-date)".into()),
                            ))
                        } else {
                            Ok(make_report(
                                target,
                                &skill_file,
                                SkillStatus::Installed,
                                embedded_hash,
                                Some(disk_hash),
                                None,
                                None,
                            ))
                        }
                    } else {
                        let detail = parent_link
                            .as_ref()
                            .map(|_| "skills directory is a symlink (outdated)".into());
                        Ok(make_report(
                            target,
                            &skill_file,
                            SkillStatus::Outdated,
                            embedded_hash,
                            Some(disk_hash),
                            parent_link,
                            detail,
                        ))
                    }
                }
            }
        }
    }
}

fn inspect_symlinked_skill(
    target: &ResolvedTarget,
    skill_file: &Path,
    embedded_hash: &str,
    link_target: Option<String>,
) -> SkillTargetReport {
    match read_regular_file_bytes(skill_file) {
        Some(bytes) => {
            let disk_hash = sha256_hex(&bytes);
            if bytes == EMBEDDED_SKILL_MD.as_bytes() {
                make_report(
                    target,
                    skill_file,
                    SkillStatus::Linked,
                    embedded_hash,
                    Some(disk_hash),
                    link_target,
                    Some("symlink target is up-to-date".into()),
                )
            } else {
                make_report(
                    target,
                    skill_file,
                    SkillStatus::Outdated,
                    embedded_hash,
                    Some(disk_hash),
                    link_target,
                    Some("symlink target differs from embedded skill".into()),
                )
            }
        }
        None => make_report(
            target,
            skill_file,
            SkillStatus::Missing,
            embedded_hash,
            None,
            link_target,
            Some("symlink target is missing SKILL.md".into()),
        ),
    }
}

fn install_one(
    target: &ResolvedTarget,
    embedded_hash: &str,
    force: bool,
) -> anyhow::Result<SkillTargetReport> {
    let skill_file = target.skill_dir.join(SKILL_FILE_NAME);
    if should_skip_auto(target) {
        return Ok(make_report(
            target,
            &skill_file,
            SkillStatus::Skipped,
            embedded_hash,
            None,
            None,
            Some("parent dir not found".into()),
        ));
    }

    if let Some(parent_link) = parent_skills_symlink(&target.skill_dir) {
        if let Some(bytes) = read_regular_file_bytes(&skill_file) {
            if bytes == EMBEDDED_SKILL_MD.as_bytes() {
                return Ok(make_report(
                    target,
                    &skill_file,
                    SkillStatus::Linked,
                    embedded_hash,
                    Some(embedded_hash.to_string()),
                    Some(parent_link),
                    Some("skills directory is a symlink (already up-to-date)".into()),
                ));
            }
            let disk_hash = sha256_hex(&bytes);
            if !force {
                return Ok(make_report(
                    target,
                    &skill_file,
                    SkillStatus::Conflict,
                    embedded_hash,
                    Some(disk_hash),
                    Some(parent_link),
                    Some(
                        "skills directory is a symlink and target differs; update the link target or re-run with --force"
                            .into(),
                    ),
                ));
            }
        } else if !force {
            return Ok(make_report(
                target,
                &skill_file,
                SkillStatus::Conflict,
                embedded_hash,
                None,
                Some(parent_link),
                Some(
                    "skills directory is a symlink; refusing to write through symlink without --force"
                        .into(),
                ),
            ));
        }
    }

    match std::fs::symlink_metadata(&target.skill_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs_err::create_dir_all(&target.skill_dir)?;
            write_file_atomic_0644(&skill_file, EMBEDDED_SKILL_MD.as_bytes())?;
            return Ok(make_report(
                target,
                &skill_file,
                SkillStatus::Installed,
                embedded_hash,
                Some(embedded_hash.to_string()),
                None,
                None,
            ));
        }
        Err(e) => return Err(anyhow!(e).context(format!("stat {}", target.skill_dir.display()))),
        Ok(dir_meta) => {
            if dir_meta.file_type().is_symlink() {
                let link_target = format_link_target(&target.skill_dir);
                if let Some(bytes) = read_regular_file_bytes(&skill_file) {
                    if bytes == EMBEDDED_SKILL_MD.as_bytes() {
                        return Ok(make_report(
                            target,
                            &skill_file,
                            SkillStatus::Linked,
                            embedded_hash,
                            Some(embedded_hash.to_string()),
                            link_target,
                            Some("symlink target already up-to-date".into()),
                        ));
                    }
                    let disk_hash = sha256_hex(&bytes);
                    if !force {
                        return Ok(make_report(
                            target,
                            &skill_file,
                            SkillStatus::Conflict,
                            embedded_hash,
                            Some(disk_hash),
                            link_target,
                            Some(
                                "refusing to overwrite symlink; update the link target or re-run with --force"
                                    .into(),
                            ),
                        ));
                    }
                } else if !force {
                    return Ok(make_report(
                        target,
                        &skill_file,
                        SkillStatus::Conflict,
                        embedded_hash,
                        None,
                        link_target,
                        Some(
                            "refusing to overwrite symlink; update the link target or re-run with --force"
                                .into(),
                        ),
                    ));
                }

                // `--force`: remove ONLY the symlink entry itself, never the target directory.
                remove_symlink_entry(&target.skill_dir)?;
                fs_err::create_dir_all(&target.skill_dir)?;
                write_file_atomic_0644(&skill_file, EMBEDDED_SKILL_MD.as_bytes())?;
                return Ok(make_report(
                    target,
                    &skill_file,
                    SkillStatus::Installed,
                    embedded_hash,
                    Some(embedded_hash.to_string()),
                    None,
                    Some("replaced symlink with managed directory (--force)".into()),
                ));
            }

            if !dir_meta.is_dir() {
                return Ok(make_report(
                    target,
                    &skill_file,
                    SkillStatus::Conflict,
                    embedded_hash,
                    None,
                    None,
                    Some("skill path exists and is not a directory".into()),
                ));
            }
        }
    }

    match std::fs::symlink_metadata(&skill_file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            write_file_atomic_0644(&skill_file, EMBEDDED_SKILL_MD.as_bytes())?;
            Ok(make_report(
                target,
                &skill_file,
                SkillStatus::Installed,
                embedded_hash,
                Some(embedded_hash.to_string()),
                None,
                None,
            ))
        }
        Err(e) => Err(anyhow!(e).context(format!("stat {}", skill_file.display()))),
        Ok(file_meta) => {
            if file_meta.file_type().is_symlink() {
                let link_target = format_link_target(&skill_file);
                if let Some(bytes) = read_regular_file_bytes(&skill_file) {
                    if bytes == EMBEDDED_SKILL_MD.as_bytes() {
                        return Ok(make_report(
                            target,
                            &skill_file,
                            SkillStatus::Linked,
                            embedded_hash,
                            Some(embedded_hash.to_string()),
                            link_target,
                            Some("symlink target already up-to-date".into()),
                        ));
                    }
                    let disk_hash = sha256_hex(&bytes);
                    if !force {
                        return Ok(make_report(
                            target,
                            &skill_file,
                            SkillStatus::Conflict,
                            embedded_hash,
                            Some(disk_hash),
                            link_target,
                            Some(
                                "refusing to overwrite SKILL.md symlink; update the link target or re-run with --force"
                                    .into(),
                            ),
                        ));
                    }
                } else if !force {
                    return Ok(make_report(
                        target,
                        &skill_file,
                        SkillStatus::Conflict,
                        embedded_hash,
                        None,
                        link_target,
                        Some(
                            "refusing to overwrite SKILL.md symlink; update the link target or re-run with --force"
                                .into(),
                        ),
                    ));
                }

                // Atomic rename replaces the symlink entry without mutating its former target.
                write_file_atomic_0644(&skill_file, EMBEDDED_SKILL_MD.as_bytes())?;
                return Ok(make_report(
                    target,
                    &skill_file,
                    SkillStatus::Installed,
                    embedded_hash,
                    Some(embedded_hash.to_string()),
                    None,
                    Some("replaced SKILL.md symlink (--force)".into()),
                ));
            }

            if !file_meta.is_file() {
                return Ok(make_report(
                    target,
                    &skill_file,
                    SkillStatus::Conflict,
                    embedded_hash,
                    None,
                    None,
                    Some("SKILL.md exists and is not a regular file".into()),
                ));
            }

            let existing = fs_err::read(&skill_file)?;
            let parent_link = parent_skills_symlink(&target.skill_dir);
            if existing == EMBEDDED_SKILL_MD.as_bytes() {
                if let Some(link) = parent_link {
                    Ok(make_report(
                        target,
                        &skill_file,
                        SkillStatus::Linked,
                        embedded_hash,
                        Some(embedded_hash.to_string()),
                        Some(link),
                        Some("skills directory is a symlink (already up-to-date)".into()),
                    ))
                } else {
                    Ok(make_report(
                        target,
                        &skill_file,
                        SkillStatus::UpToDate,
                        embedded_hash,
                        Some(embedded_hash.to_string()),
                        None,
                        None,
                    ))
                }
            } else {
                write_file_atomic_0644(&skill_file, EMBEDDED_SKILL_MD.as_bytes())?;
                Ok(make_report(
                    target,
                    &skill_file,
                    SkillStatus::Installed,
                    embedded_hash,
                    Some(embedded_hash.to_string()),
                    parent_link,
                    Some("updated outdated SKILL.md".into()),
                ))
            }
        }
    }
}

fn uninstall_one(
    target: &ResolvedTarget,
    embedded_hash: &str,
) -> anyhow::Result<SkillTargetReport> {
    let skill_file = target.skill_dir.join(SKILL_FILE_NAME);
    if should_skip_auto(target) {
        return Ok(make_report(
            target,
            &skill_file,
            SkillStatus::Skipped,
            embedded_hash,
            None,
            None,
            Some("parent dir not found".into()),
        ));
    }

    if let Some(parent_link) = parent_skills_symlink(&target.skill_dir) {
        return Ok(make_report(
            target,
            &skill_file,
            SkillStatus::Skipped,
            embedded_hash,
            None,
            Some(parent_link),
            Some("skills directory is a symlink; not modified".into()),
        ));
    }

    match std::fs::symlink_metadata(&target.skill_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(make_report(
                target,
                &skill_file,
                SkillStatus::Missing,
                embedded_hash,
                None,
                None,
                None,
            ));
        }
        Err(e) => return Err(anyhow!(e).context(format!("stat {}", target.skill_dir.display()))),
        Ok(dir_meta) => {
            if dir_meta.file_type().is_symlink() {
                let link_target = format_link_target(&target.skill_dir);
                return Ok(make_report(
                    target,
                    &skill_file,
                    SkillStatus::Skipped,
                    embedded_hash,
                    None,
                    link_target,
                    Some(
                        "sm directory is a symlink; not modified (remove symlink or uninstall target directly)"
                            .into(),
                    ),
                ));
            }
            if !dir_meta.is_dir() {
                return Ok(make_report(
                    target,
                    &skill_file,
                    SkillStatus::Skipped,
                    embedded_hash,
                    None,
                    None,
                    Some("skill path is not a directory".into()),
                ));
            }
        }
    }

    match std::fs::symlink_metadata(&skill_file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(make_report(
            target,
            &skill_file,
            SkillStatus::Missing,
            embedded_hash,
            None,
            None,
            None,
        )),
        Err(e) => Err(anyhow!(e).context(format!("stat {}", skill_file.display()))),
        Ok(file_meta) => {
            if file_meta.file_type().is_symlink() {
                let link_target = format_link_target(&skill_file);
                return Ok(make_report(
                    target,
                    &skill_file,
                    SkillStatus::Skipped,
                    embedded_hash,
                    None,
                    link_target,
                    Some("SKILL.md is a symlink; not modified".into()),
                ));
            }
            if !file_meta.is_file() {
                return Ok(make_report(
                    target,
                    &skill_file,
                    SkillStatus::Skipped,
                    embedded_hash,
                    None,
                    None,
                    Some("SKILL.md is not a regular file".into()),
                ));
            }

            fs_err::remove_file(&skill_file)?;
            let is_empty = fs_err::read_dir(&target.skill_dir)?.next().is_none();
            let detail = if is_empty {
                fs_err::remove_dir(&target.skill_dir)?;
                "removed SKILL.md and empty sm directory".into()
            } else {
                "removed SKILL.md; preserved non-empty sm directory".into()
            };
            Ok(make_report(
                target,
                &skill_file,
                SkillStatus::Removed,
                embedded_hash,
                None,
                None,
                Some(detail),
            ))
        }
    }
}

fn remove_symlink_entry(path: &Path) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        // Directory symlinks on Windows require remove_dir; file symlinks use remove_file.
        if fs_err::remove_file(path).is_err() {
            fs_err::remove_dir(path)?;
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs_err::remove_file(path)?;
        Ok(())
    }
}

fn write_file_atomic_0644(path: &Path, content: &[u8]) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("missing parent directory for {}", path.display()))?;
    let pid = std::process::id();
    let mut created: Option<(PathBuf, std::fs::File)> = None;
    for _ in 0..16 {
        let nonce: u64 = rand::random();
        let candidate = parent.join(format!(".SKILL.md.tmp.{pid}.{nonce:016x}"));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                created = Some((candidate, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(
                    anyhow!(e).context(format!("create temporary file in {}", parent.display()))
                );
            }
        }
    }
    let (tmp_path, mut file) = created.ok_or_else(|| {
        anyhow!(
            "failed to allocate unique temporary file in {}",
            parent.display()
        )
    })?;

    let write_res = (|| -> anyhow::Result<()> {
        file.write_all(content)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o644))?;
        }
        Ok(())
    })();

    drop(file);

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    #[cfg(windows)]
    if fs_err::symlink_metadata(path).is_ok() {
        let _ = fs_err::remove_file(path);
    }

    if let Err(err) = fs_err::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }

    Ok(())
}

fn print_report(report: &SkillCommandReport, json: bool) -> anyhow::Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
        return Ok(());
    }
    let short_sha = &report.embedded_sha256[..12.min(report.embedded_sha256.len())];
    println!(
        "sm skill {} (v{}, sha256: {short_sha})",
        report.action, report.version
    );
    for item in &report.results {
        let mut suffix_parts = Vec::new();
        if let Some(link) = &item.link_target {
            suffix_parts.push(format!("-> {link}"));
        }
        if let Some(detail) = &item.detail {
            suffix_parts.push(detail.clone());
        }
        if suffix_parts.is_empty() {
            println!(
                "  {:<8} {:<10} {}",
                item.target,
                item.status.as_str(),
                item.path
            );
        } else {
            println!(
                "  {:<8} {:<10} {} ({})",
                item.target,
                item.status.as_str(),
                item.path,
                suffix_parts.join("; ")
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn embedded_skill_content_is_valid_and_free_of_deprecated_commands() {
        assert!(EMBEDDED_SKILL_MD.starts_with("---\nname: sm\n"));
        assert!(EMBEDDED_SKILL_MD.contains("description:"));
        assert!(EMBEDDED_SKILL_MD.contains("use_ssh"));
        assert!(EMBEDDED_SKILL_MD.contains("use_transfer"));
        assert!(EMBEDDED_SKILL_MD.contains("use_http"));
        assert!(EMBEDDED_SKILL_MD.contains("use_run"));
        assert!(EMBEDDED_SKILL_MD.contains("workspace_exec"));
        assert!(EMBEDDED_SKILL_MD.contains("machine_list"));
        assert!(EMBEDDED_SKILL_MD.contains("sync_status"));
        assert!(EMBEDDED_SKILL_MD.contains("sync_now"));
        assert!(EMBEDDED_SKILL_MD.contains("sm get <name>"));
        assert!(EMBEDDED_SKILL_MD.contains("sm offline-unlock"));
        assert!(EMBEDDED_SKILL_MD.contains("sm hub rebuild"));
        assert!(EMBEDDED_SKILL_MD.contains("sm disaster-recover"));
        assert!(EMBEDDED_SKILL_MD.contains("sm policy allow-host"));
        assert!(EMBEDDED_SKILL_MD.contains("sm skill status"));
        assert!(EMBEDDED_SKILL_MD.contains("sm skill install"));
        assert!(
            !EMBEDDED_SKILL_MD.contains("secret_get"),
            "SKILL.md must not contain forbidden secret_get tool name"
        );
        assert!(!EMBEDDED_SKILL_MD.contains("sync config git"));
        assert!(!EMBEDDED_SKILL_MD.contains("sync config s3"));
        assert!(!EMBEDDED_SKILL_MD.contains("peer-rpc"));
    }

    #[test]
    fn auto_detect_only_installs_where_parent_tool_dir_exists() {
        let home = tempdir().unwrap();
        fs_err::create_dir_all(home.path().join(".claude")).unwrap();
        fs_err::create_dir_all(home.path().join(".codex")).unwrap();

        let st_before = status_skills(Some(home.path()), &[], &[]).unwrap();
        let map_before: std::collections::HashMap<_, _> = st_before
            .results
            .iter()
            .map(|r| (r.target.as_str(), r.status))
            .collect();
        assert_eq!(map_before["agents"], SkillStatus::Skipped);
        assert_eq!(map_before["claude"], SkillStatus::Missing);
        assert_eq!(map_before["codex"], SkillStatus::Missing);
        assert_eq!(map_before["gemini"], SkillStatus::Skipped);

        let inst = install_skills(Some(home.path()), &[], &[], false).unwrap();
        let map_inst: std::collections::HashMap<_, _> = inst
            .results
            .iter()
            .map(|r| (r.target.as_str(), r.status))
            .collect();
        assert_eq!(map_inst["agents"], SkillStatus::Skipped);
        assert_eq!(map_inst["claude"], SkillStatus::Installed);
        assert_eq!(map_inst["codex"], SkillStatus::Installed);
        assert_eq!(map_inst["gemini"], SkillStatus::Skipped);

        assert!(!home.path().join(".agents").exists());
        assert!(!home.path().join(".gemini").exists());
        assert_eq!(
            fs_err::read_to_string(home.path().join(".claude/skills/sm/SKILL.md")).unwrap(),
            EMBEDDED_SKILL_MD
        );
        assert_eq!(
            fs_err::read_to_string(home.path().join(".codex/skills/sm/SKILL.md")).unwrap(),
            EMBEDDED_SKILL_MD
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(home.path().join(".claude/skills/sm/SKILL.md"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o644);
        }

        // Repeat install is idempotent -> up-to-date.
        let inst2 = install_skills(Some(home.path()), &[], &[], false).unwrap();
        let map_inst2: std::collections::HashMap<_, _> = inst2
            .results
            .iter()
            .map(|r| (r.target.as_str(), r.status))
            .collect();
        assert_eq!(map_inst2["claude"], SkillStatus::UpToDate);
        assert_eq!(map_inst2["codex"], SkillStatus::UpToDate);
    }

    #[test]
    fn status_detects_outdated_and_reinstall_restores() {
        let dir = tempdir().unwrap();
        let skills_root = dir.path().join("custom-skills");

        let r1 = install_skills(None, &[], std::slice::from_ref(&skills_root), false).unwrap();
        assert_eq!(r1.results[0].status, SkillStatus::Installed);

        let skill_file = skills_root.join("sm/SKILL.md");
        fs_err::write(&skill_file, "stale content").unwrap();

        let st = status_skills(None, &[], std::slice::from_ref(&skills_root)).unwrap();
        assert_eq!(st.results[0].status, SkillStatus::Outdated);

        let r2 = install_skills(None, &[], std::slice::from_ref(&skills_root), false).unwrap();
        assert_eq!(r2.results[0].status, SkillStatus::Installed);
        assert_eq!(
            fs_err::read_to_string(&skill_file).unwrap(),
            EMBEDDED_SKILL_MD
        );

        let st2 = status_skills(None, &[], std::slice::from_ref(&skills_root)).unwrap();
        assert_eq!(st2.results[0].status, SkillStatus::Installed);
    }

    #[test]
    fn uninstall_preserves_custom_files_and_removes_empty_dir() {
        let dir = tempdir().unwrap();
        let skills_root = dir.path().join("skills-root");

        install_skills(None, &[], std::slice::from_ref(&skills_root), false).unwrap();
        let custom_file = skills_root.join("sm/notes.md");
        fs_err::write(&custom_file, "user notes").unwrap();

        let un1 = uninstall_skills(None, &[], std::slice::from_ref(&skills_root)).unwrap();
        assert_eq!(un1.results[0].status, SkillStatus::Removed);
        assert!(!skills_root.join("sm/SKILL.md").exists());
        assert!(custom_file.exists());
        assert!(skills_root.join("sm").is_dir());

        // Remove custom file, reinstall, then uninstall -> sm dir should be removed cleanly.
        fs_err::remove_file(&custom_file).unwrap();
        install_skills(None, &[], std::slice::from_ref(&skills_root), false).unwrap();
        let un2 = uninstall_skills(None, &[], std::slice::from_ref(&skills_root)).unwrap();
        assert_eq!(un2.results[0].status, SkillStatus::Removed);
        assert!(!skills_root.join("sm").exists());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_protection_respects_linked_agents_and_blocks_unknown_without_force() {
        use std::os::unix::fs::symlink;

        let home = tempdir().unwrap();
        fs_err::create_dir_all(home.path().join(".agents")).unwrap();
        fs_err::create_dir_all(home.path().join(".claude/skills")).unwrap();
        fs_err::create_dir_all(home.path().join(".codex/skills")).unwrap();

        // claude/skills/sm -> .agents/skills/sm (will be synced first because agents comes first)
        let agents_sm = home.path().join(".agents/skills/sm");
        let claude_sm = home.path().join(".claude/skills/sm");
        symlink(&agents_sm, &claude_sm).unwrap();

        // codex/skills/sm -> external directory with custom SKILL.md
        let external = home.path().join("external-sm");
        fs_err::create_dir_all(&external).unwrap();
        fs_err::write(external.join("SKILL.md"), "custom external skill").unwrap();
        let codex_sm = home.path().join(".codex/skills/sm");
        symlink(&external, &codex_sm).unwrap();

        let inst = install_skills(Some(home.path()), &[], &[], false).unwrap();
        let map: std::collections::HashMap<_, _> = inst
            .results
            .iter()
            .map(|r| (r.target.as_str(), r.status))
            .collect();
        assert_eq!(map["agents"], SkillStatus::Installed);
        assert_eq!(map["claude"], SkillStatus::Linked);
        assert_eq!(map["codex"], SkillStatus::Conflict);
        assert_eq!(map["gemini"], SkillStatus::Skipped);

        // Both symlinks must remain intact and external file must be untouched.
        assert!(std::fs::symlink_metadata(&claude_sm)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(std::fs::symlink_metadata(&codex_sm)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            fs_err::read_to_string(external.join("SKILL.md")).unwrap(),
            "custom external skill"
        );

        // Status reports claude as linked and codex as outdated.
        let st = status_skills(Some(home.path()), &[], &[]).unwrap();
        let st_map: std::collections::HashMap<_, _> = st
            .results
            .iter()
            .map(|r| (r.target.as_str(), r.status))
            .collect();
        assert_eq!(st_map["agents"], SkillStatus::Installed);
        assert_eq!(st_map["claude"], SkillStatus::Linked);
        assert_eq!(st_map["codex"], SkillStatus::Outdated);

        // Uninstall must not follow symlinks or delete external files.
        let un = uninstall_skills(Some(home.path()), &[SkillTarget::Codex], &[]).unwrap();
        assert_eq!(un.results[0].status, SkillStatus::Skipped);
        assert!(external.join("SKILL.md").exists());

        // --force on codex replaces ONLY the symlink with a regular directory; external stays intact.
        let forced = install_skills(Some(home.path()), &[SkillTarget::Codex], &[], true).unwrap();
        assert_eq!(forced.results[0].status, SkillStatus::Installed);
        assert!(!std::fs::symlink_metadata(&codex_sm)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            fs_err::read_to_string(codex_sm.join("SKILL.md")).unwrap(),
            EMBEDDED_SKILL_MD
        );
        assert_eq!(
            fs_err::read_to_string(external.join("SKILL.md")).unwrap(),
            "custom external skill"
        );
    }
}

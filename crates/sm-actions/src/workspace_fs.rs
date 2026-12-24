//! Workspace path guard and safe UTF-8 code file primitives for `workspace.*` actions.
//!
//! Security invariants enforced across all modes (`Readonly`, `WorkspaceDev`, `Full`):
//! - Workspace root must canonicalize to an existing directory outside sensitive directories.
//! - Every resolved target path must stay strictly inside the canonical workspace root;
//!   escaping symlinks (including dangling symlinks) and `..`/`.` in non-existent tails are rejected.
//! - Sensitive directories (`$SM_HOME`, `~/.sm`, `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`,
//!   `~/.config/gcloud`, `~/.docker`) and sensitive filenames (`.env`, `.env.*` except
//!   `.env.example`/`.env.sample`/`.env.template`, `*.pem`, `*.key`, `*.p12`, `*.pfx`,
//!   `*.kdbx`, `*.smpkg`, SSH private keys `id_rsa*`/`id_ed25519*`/`id_ecdsa*`/`id_dsa*`
//!   excluding `*.pub`) are unconditionally blocked.
//! - `.git/config` and `.git/hooks/**` are write-protected to prevent host hook-injection escapes.
//! - All returned text snippets are redacted via [`crate::redact::redact_str`].

use std::collections::hash_map::RandomState;
use std::collections::HashSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::process::Command;
use tokio::time::timeout;

use crate::redact::{redact_str, SecretText};

/// Default byte cap for a single `workspace_read` call (256 KiB).
pub const DEFAULT_READ_MAX_BYTES: usize = 256 * 1024;
/// Hard byte cap for a single `workspace_read` call (1 MiB).
pub const HARD_MAX_READ_BYTES: usize = 1024 * 1024;
/// Default line count returned when `end_line` is omitted.
pub const DEFAULT_READ_MAX_LINES: usize = 400;
/// Hard file size cap when loading a file for read/edit/write in memory (16 MiB).
pub const HARD_MAX_TEXT_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Hard file size cap for edit/write payloads (4 MiB).
pub const HARD_MAX_EDIT_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Default max recursion depth for `workspace_ls`.
pub const DEFAULT_LS_MAX_DEPTH: usize = 3;
/// Hard max recursion depth for `workspace_ls`.
pub const HARD_MAX_LS_DEPTH: usize = 32;
/// Default max entries for `workspace_ls`.
pub const DEFAULT_LS_MAX_ENTRIES: usize = 200;
/// Hard max entries for `workspace_ls`.
pub const HARD_MAX_LS_ENTRIES: usize = 2_000;
/// Default max matches for `workspace_search`.
pub const DEFAULT_SEARCH_MAX_RESULTS: usize = 100;
/// Hard max matches for `workspace_search`.
pub const HARD_MAX_SEARCH_MAX_RESULTS: usize = 500;
/// Hard max context lines before/after a search match.
pub const HARD_MAX_SEARCH_CONTEXT_LINES: usize = 10;
/// Max file size inspected by the pure-Rust fallback search (1 MiB).
pub const MAX_SEARCH_FILE_BYTES: u64 = 1024 * 1024;
/// Timeout for `rg` child process execution.
const RG_TIMEOUT_MS: u64 = 30_000;

/// Subdirectories under `user_home` that are unconditionally sensitive.
const HOME_SENSITIVE_REL_DIRS: &[&str] = &[
    ".sm",
    ".ssh",
    ".aws",
    ".kube",
    ".gnupg",
    ".config/gcloud",
    ".docker",
];

/// Sensitive file extensions (matched case-insensitively).
const SENSITIVE_EXTENSIONS: &[&str] = &[".pem", ".key", ".p12", ".pfx", ".kdbx", ".smpkg"];

/// Allowed `.env.*` template filenames (matched case-insensitively).
const ALLOWED_ENV_TEMPLATES: &[&str] = &[".env.example", ".env.sample", ".env.template"];

/// SSH private key filename prefixes (matched case-insensitively; `.pub` suffix is allowed).
const SSH_PRIVATE_KEY_PREFIXES: &[&str] = &["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"];

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Execution and mutation tier for a workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxMode {
    Readonly,
    #[default]
    WorkspaceDev,
    Full,
}

impl SandboxMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Readonly => "readonly",
            Self::WorkspaceDev => "workspace-dev",
            Self::Full => "full",
        }
    }
}

impl fmt::Display for SandboxMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SandboxMode {
    type Err = WorkspaceError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "readonly" | "read-only" | "read_only" => Ok(Self::Readonly),
            "workspace-dev" | "workspace_dev" | "dev" => Ok(Self::WorkspaceDev),
            "full" => Ok(Self::Full),
            other => Err(WorkspaceError::InvalidParams(format!(
                "invalid sandbox mode '{other}'; expected readonly, workspace-dev, or full"
            ))),
        }
    }
}

/// Execution context for workspace file operations and sandboxed shell execution.
#[derive(Debug, Clone)]
pub struct WorkspaceContext {
    pub root: PathBuf,
    pub sm_home: Option<PathBuf>,
    pub user_home: Option<PathBuf>,
    pub mode: SandboxMode,
    pub secrets_to_redact: Vec<SecretText>,
}

/// Structured errors from workspace file and sandbox operations.
///
/// Each variant maps cleanly to an RPC error code in the daemon layer:
/// - `PolicyDenied` -> `RpcError::policy_denied`
/// - `InvalidParams` -> `RpcError::invalid_params`
/// - `NotFound` -> `RpcError::not_found`
/// - `Conflict` -> conflict / `RpcError::exec_failed`
/// - `Io` -> `RpcError::exec_failed`
#[derive(Debug, Error)]
pub enum WorkspaceError {
    #[error("policy denied: {0}")]
    PolicyDenied(String),
    #[error("invalid params: {0}")]
    InvalidParams(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("io error: {0}")]
    Io(String),
}

pub type WorkspaceResult<T> = Result<T, WorkspaceError>;

impl From<std::io::Error> for WorkspaceError {
    fn from(err: std::io::Error) -> Self {
        match err.kind() {
            std::io::ErrorKind::NotFound => Self::NotFound(err.to_string()),
            std::io::ErrorKind::PermissionDenied => Self::PolicyDenied(err.to_string()),
            _ => Self::Io(err.to_string()),
        }
    }
}

/// One entry returned by [`workspace_ls`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceLsEntry {
    pub path: String,
    pub kind: String,
    pub size_bytes: u64,
    pub blocked_sensitive: bool,
}

/// Result of [`workspace_ls`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceLsResult {
    pub path: String,
    pub entries: Vec<WorkspaceLsEntry>,
    pub truncated: bool,
}

/// One matched line returned by [`workspace_search`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceSearchMatch {
    pub path: String,
    pub line: usize,
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_before: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_after: Vec<String>,
}

/// Result of [`workspace_search`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceSearchResult {
    pub query: String,
    pub backend: String,
    pub matches: Vec<WorkspaceSearchMatch>,
    pub truncated: bool,
    pub redacted: bool,
}

/// Result of [`workspace_read`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceReadResult {
    pub path: String,
    pub content: String,
    pub start_line: usize,
    pub end_line: usize,
    pub total_lines: usize,
    pub truncated: bool,
    pub redacted: bool,
    pub sha256: String,
}

/// Result of [`workspace_edit`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceEditResult {
    pub path: String,
    pub replacements: usize,
    pub sha256: String,
}

/// Result of [`workspace_write`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceWriteResult {
    pub path: String,
    pub bytes_written: usize,
    pub sha256: String,
}

/// Intended operation kind for path guard checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AccessKind {
    Read,
    Write,
}

/// Canonicalized workspace path verified to remain inside `canonical_root`.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedWorkspacePath {
    pub canonical_root: PathBuf,
    pub resolved_path: PathBuf,
    pub rel_path: String,
}

/// Return the effective user home directory (explicit `ctx.user_home` or system fallback).
pub(crate) fn effective_user_home(ctx: &WorkspaceContext) -> Option<PathBuf> {
    if let Some(home) = &ctx.user_home {
        if !home.as_os_str().is_empty() {
            return Some(home.clone());
        }
    }
    sm_core::platform::platform_paths().home_dir().ok()
}

/// Collect all sensitive directories that must be blocked for both file primitives
/// and OS-level sandboxes.
///
/// Both raw and canonicalized variants are included when available so macOS
/// `/var` <-> `/private/var` and `/tmp` <-> `/private/tmp` symlinks are always covered.
pub fn collect_sensitive_dirs(ctx: &WorkspaceContext) -> Vec<PathBuf> {
    let mut raw_dirs = Vec::new();
    if let Some(sm_home) = &ctx.sm_home {
        if !sm_home.as_os_str().is_empty() {
            raw_dirs.push(sm_home.clone());
        }
    } else if let Some(env_sm_home) = std::env::var_os("SM_HOME") {
        if !env_sm_home.is_empty() {
            raw_dirs.push(PathBuf::from(env_sm_home));
        }
    }

    if let Some(home) = effective_user_home(ctx) {
        for rel in HOME_SENSITIVE_REL_DIRS {
            raw_dirs.push(home.join(rel));
        }
    }

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for dir in raw_dirs {
        push_unique_dir(&mut out, &mut seen, dir.clone());
        if let Some(canon) = canonicalize_best_effort(&dir) {
            push_unique_dir(&mut out, &mut seen, canon);
        }
        #[cfg(target_os = "macos")]
        {
            if let Some(private_alias) = macos_private_alias(&dir) {
                push_unique_dir(&mut out, &mut seen, private_alias);
            }
        }
    }
    out
}

fn push_unique_dir(out: &mut Vec<PathBuf>, seen: &mut HashSet<PathBuf>, path: PathBuf) {
    if seen.insert(path.clone()) {
        out.push(path);
    }
}

/// Best-effort canonicalization that works even if the leaf directory does not exist yet
/// by canonicalizing its nearest existing ancestor and re-appending the tail.
pub(crate) fn canonicalize_best_effort(path: &Path) -> Option<PathBuf> {
    if let Ok(c) = fs::canonicalize(path) {
        return Some(c);
    }
    let mut cur = path;
    let mut tail = Vec::new();
    loop {
        let name = cur.file_name()?.to_os_string();
        tail.push(name);
        cur = cur.parent()?;
        if let Ok(canon_parent) = fs::canonicalize(cur) {
            let mut result = canon_parent;
            for part in tail.into_iter().rev() {
                result.push(part);
            }
            return Some(result);
        }
    }
}

#[cfg(target_os = "macos")]
fn macos_private_alias(path: &Path) -> Option<PathBuf> {
    let s = path.to_str()?;
    if s == "/var" || s.starts_with("/var/") || s == "/tmp" || s.starts_with("/tmp/") {
        Some(PathBuf::from(format!("/private{s}")))
    } else {
        None
    }
}

/// Check whether a single filename matches the hard sensitive filename blacklist
/// (case-insensitive).
pub fn is_sensitive_filename(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    if lower == ".env" {
        return true;
    }
    if lower.starts_with(".env.") {
        return !ALLOWED_ENV_TEMPLATES.contains(&lower.as_str());
    }
    if SENSITIVE_EXTENSIONS.iter().any(|ext| lower.ends_with(ext)) {
        return true;
    }
    if SSH_PRIVATE_KEY_PREFIXES
        .iter()
        .any(|prefix| lower == *prefix || lower.starts_with(prefix))
        && !lower.ends_with(".pub")
    {
        return true;
    }
    false
}

/// Validate and canonicalize the workspace root directory.
pub fn canonicalize_workspace_root(ctx: &WorkspaceContext) -> WorkspaceResult<PathBuf> {
    if ctx.root.as_os_str().is_empty() {
        return Err(WorkspaceError::InvalidParams(
            "workspace root path must not be empty".into(),
        ));
    }
    if ctx.root.to_string_lossy().contains('\0') {
        return Err(WorkspaceError::InvalidParams(
            "workspace root path contains NUL byte".into(),
        ));
    }
    let canonical_root = fs::canonicalize(&ctx.root).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => WorkspaceError::NotFound(format!(
            "workspace root does not exist: {}",
            ctx.root.display()
        )),
        _ => WorkspaceError::Io(format!(
            "failed to canonicalize workspace root {}: {e}",
            ctx.root.display()
        )),
    })?;
    let meta = fs::metadata(&canonical_root)?;
    if !meta.is_dir() {
        return Err(WorkspaceError::InvalidParams(format!(
            "workspace root is not a directory: {}",
            canonical_root.display()
        )));
    }
    // Reject workspace roots placed inside sensitive directories.
    let sensitive_dirs = collect_sensitive_dirs(ctx);
    for dir in &sensitive_dirs {
        if canonical_root == *dir || canonical_root.starts_with(dir) {
            return Err(WorkspaceError::PolicyDenied(format!(
                "workspace root falls inside sensitive directory {}",
                dir.display()
            )));
        }
    }
    Ok(canonical_root)
}

/// Check if a path violates any sensitive directory, `.git` write-protection,
/// or sensitive filename rule. Returns `Some(reason)` when blocked.
pub(crate) fn is_sensitive_path_for_access(
    ctx: &WorkspaceContext,
    canonical_root: &Path,
    path: &Path,
    access: AccessKind,
) -> Option<String> {
    let sensitive_dirs = collect_sensitive_dirs(ctx);
    for dir in &sensitive_dirs {
        if path == *dir || path.starts_with(dir) {
            return Some(format!(
                "access to sensitive directory '{}' is forbidden",
                dir.display()
            ));
        }
    }

    // Check every path component inside the workspace for sensitive filenames and `.git` guards.
    let rel = path.strip_prefix(canonical_root).unwrap_or(path);
    let components: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();

    for comp in &components {
        if is_sensitive_filename(comp) {
            return Some(format!("access to sensitive file '{comp}' is forbidden"));
        }
    }

    // `.git/config` and `.git/hooks/**` write protection (prevents host hook injection).
    if access == AccessKind::Write && is_git_protected_write_path(&components) {
        return Some("modifying .git/config or .git/hooks is forbidden".into());
    }

    None
}

/// Returns true if normalized relative path components target a protected `.git` path:
/// - overwriting a `.git` file itself (case-insensitive)
/// - `.git/hooks` or anything under `.git/hooks/**`
/// - `.git/config` or `.git/config.*`
/// - `.git/info/attributes`
/// - `.git/modules/**/hooks/**` or `.git/modules/**/config*`
fn is_git_protected_write_path(components: &[String]) -> bool {
    if let Some(last) = components.last() {
        if last.eq_ignore_ascii_case(".git") {
            return true;
        }
    }
    for (idx, comp) in components.iter().enumerate() {
        if comp.eq_ignore_ascii_case(".git") {
            if let Some(next) = components.get(idx + 1) {
                let next_l = next.to_ascii_lowercase();
                if next_l == "hooks" || next_l == "config" || next_l.starts_with("config.") {
                    return true;
                }
                if next_l == "info"
                    && components
                        .get(idx + 2)
                        .is_some_and(|c| c.eq_ignore_ascii_case("attributes"))
                {
                    return true;
                }
                if next_l == "modules" {
                    for sub in &components[idx + 2..] {
                        let sub_l = sub.to_ascii_lowercase();
                        if sub_l == "hooks" || sub_l == "config" || sub_l.starts_with("config.") {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

/// Resolve and verify a user-supplied workspace path against escape, symlink,
/// and sensitive blacklist rules.
pub(crate) fn resolve_workspace_path(
    ctx: &WorkspaceContext,
    raw_path: &str,
    access: AccessKind,
    allow_root: bool,
) -> WorkspaceResult<ResolvedWorkspacePath> {
    if raw_path.contains('\0') {
        return Err(WorkspaceError::InvalidParams(
            "path must not contain NUL byte".into(),
        ));
    }
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        if allow_root {
            let canonical_root = canonicalize_workspace_root(ctx)?;
            return Ok(ResolvedWorkspacePath {
                resolved_path: canonical_root.clone(),
                canonical_root,
                rel_path: String::new(),
            });
        }
        return Err(WorkspaceError::InvalidParams(
            "path must not be empty".into(),
        ));
    }

    let canonical_root = canonicalize_workspace_root(ctx)?;

    // Check raw path early against sensitive directories (catches explicit `/home/.../.ssh/...`
    // or `$SM_HOME/...` before canonicalization).
    let raw_as_path = Path::new(raw_path);
    if raw_as_path.is_absolute() {
        if let Some(reason) =
            is_sensitive_path_for_access(ctx, &canonical_root, raw_as_path, access)
        {
            return Err(WorkspaceError::PolicyDenied(reason));
        }
    }

    let candidate = if raw_as_path.is_absolute() {
        raw_as_path.to_path_buf()
    } else {
        canonical_root.join(raw_as_path)
    };

    // Lexical sensitive check on the requested path itself (blocks symlinks named `.env`
    // pointing to safe files, or writes targeting `.git/hooks/...` via symlink alias).
    if let Some(reason) = lexical_sensitive_check(&canonical_root, raw_as_path, access) {
        return Err(WorkspaceError::PolicyDenied(reason));
    }

    // Determine whether the target itself exists (using symlink_metadata to catch dangling symlinks).
    let resolved_path = match fs::symlink_metadata(&candidate) {
        Ok(meta) => {
            let canon = match fs::canonicalize(&candidate) {
                Ok(c) => c,
                Err(_) if meta.file_type().is_symlink() => {
                    return Err(WorkspaceError::PolicyDenied(format!(
                        "symlink '{raw_path}' target does not exist or escapes workspace"
                    )));
                }
                Err(e) => return Err(e.into()),
            };
            if !canon.starts_with(&canonical_root) {
                return Err(WorkspaceError::PolicyDenied(format!(
                    "path '{raw_path}' escapes workspace root"
                )));
            }
            if access == AccessKind::Write {
                verify_no_escaping_symlink_ancestors(&canonical_root, &candidate)?;
            }
            canon
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Path does not exist yet: walk up to nearest existing ancestor (via symlink_metadata)
            // and verify the ancestor is inside `canonical_root` and the non-existent tail
            // contains no `.` or `..` components.
            resolve_nonexistent_path(&canonical_root, &candidate, raw_path, access)?
        }
        Err(e) => return Err(e.into()),
    };

    if !resolved_path.starts_with(&canonical_root) {
        return Err(WorkspaceError::PolicyDenied(format!(
            "path '{raw_path}' escapes workspace root"
        )));
    }

    if !allow_root && resolved_path == canonical_root {
        return Err(WorkspaceError::InvalidParams(
            "target path must reference a file inside the workspace, not the workspace root".into(),
        ));
    }

    // Final sensitive check on the canonical resolved path (catches symlinks like `safe -> .env`).
    if let Some(reason) = is_sensitive_path_for_access(ctx, &canonical_root, &resolved_path, access)
    {
        return Err(WorkspaceError::PolicyDenied(reason));
    }

    let rel_path = to_workspace_rel_string(&canonical_root, &resolved_path);
    Ok(ResolvedWorkspacePath {
        canonical_root,
        resolved_path,
        rel_path,
    })
}

fn lexical_sensitive_check(
    canonical_root: &Path,
    raw_as_path: &Path,
    access: AccessKind,
) -> Option<String> {
    let stripped = if raw_as_path.is_absolute() {
        raw_as_path
            .strip_prefix(canonical_root)
            .unwrap_or(raw_as_path)
    } else {
        raw_as_path
    };
    let mut comps = Vec::new();
    for c in stripped.components() {
        if let Component::Normal(os) = c {
            let s = os.to_string_lossy().into_owned();
            if is_sensitive_filename(&s) {
                return Some(format!("access to sensitive file '{s}' is forbidden"));
            }
            comps.push(s);
        }
    }
    if access == AccessKind::Write && is_git_protected_write_path(&comps) {
        return Some("modifying .git/config or .git/hooks is forbidden".into());
    }
    None
}

fn resolve_nonexistent_path(
    canonical_root: &Path,
    candidate: &Path,
    raw_path: &str,
    access: AccessKind,
) -> WorkspaceResult<PathBuf> {
    // Walk up from `candidate` while collecting non-existent tail components.
    // Note: `Path::components` normalizes away redundant `.` in the middle, so check raw_path
    // segments explicitly for `.` and `..` when walking non-existent tails.
    let mut cur = candidate.to_path_buf();
    let mut tail_os: Vec<std::ffi::OsString> = Vec::new();

    loop {
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                let canon_ancestor = match fs::canonicalize(&cur) {
                    Ok(c) => c,
                    Err(_) if meta.file_type().is_symlink() => {
                        return Err(WorkspaceError::PolicyDenied(format!(
                            "ancestor symlink in '{raw_path}' is dangling or escapes workspace"
                        )));
                    }
                    Err(e) => return Err(e.into()),
                };
                if !canon_ancestor.starts_with(canonical_root) {
                    return Err(WorkspaceError::PolicyDenied(format!(
                        "path '{raw_path}' escapes workspace root"
                    )));
                }
                if access == AccessKind::Write {
                    verify_no_escaping_symlink_ancestors(canonical_root, &cur)?;
                }

                // Validate tail components have no `.` or `..` or root prefixes.
                let mut resolved = canon_ancestor;
                for seg in tail_os.into_iter().rev() {
                    let s = seg.to_string_lossy();
                    if s == "." || s == ".." || s.is_empty() {
                        return Err(WorkspaceError::PolicyDenied(format!(
                            "non-existent path segment in '{raw_path}' must not contain '.' or '..'"
                        )));
                    }
                    resolved.push(seg);
                }

                // Also reject explicit `.` or `..` in the non-existent portion of the raw string
                // (because Rust's Path::parent/file_name strips trailing/interior `.`).
                if raw_nonexistent_tail_has_dot_segments(canonical_root, candidate, raw_path) {
                    return Err(WorkspaceError::PolicyDenied(format!(
                        "non-existent path segment in '{raw_path}' must not contain '.' or '..'"
                    )));
                }

                return Ok(resolved);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let Some(file_name) = cur.file_name() else {
                    // Check if the last component was `..` (where `file_name()` returns None).
                    if matches!(cur.components().next_back(), Some(Component::ParentDir)) {
                        return Err(WorkspaceError::PolicyDenied(format!(
                            "non-existent path segment in '{raw_path}' must not contain '..'"
                        )));
                    }
                    return Err(WorkspaceError::PolicyDenied(format!(
                        "path '{raw_path}' escapes workspace root"
                    )));
                };
                tail_os.push(file_name.to_os_string());
                if !cur.pop() {
                    return Err(WorkspaceError::PolicyDenied(format!(
                        "path '{raw_path}' escapes workspace root"
                    )));
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Detect `.` or `..` segments that appear after the last existing ancestor in `raw_path`.
fn raw_nonexistent_tail_has_dot_segments(
    canonical_root: &Path,
    candidate: &Path,
    raw_path: &str,
) -> bool {
    // Split on '/' (and '\\' on Windows) to preserve literal `.` and `..` tokens that
    // `Path::components` might elide.
    let mut probe = if Path::new(raw_path).is_absolute() {
        PathBuf::from("/")
    } else {
        canonical_root.to_path_buf()
    };
    let mut nonexistent_started = false;
    for seg in raw_path.split(['/', '\\']) {
        if seg.is_empty() {
            continue;
        }
        if nonexistent_started {
            if seg == "." || seg == ".." {
                return true;
            }
            probe.push(seg);
            continue;
        }
        if seg == "." {
            // A `.` before we've hit any missing component is harmless (e.g., `./new.txt`).
            continue;
        }
        probe.push(seg);
        if fs::symlink_metadata(&probe).is_err() {
            nonexistent_started = true;
            if seg == ".." {
                return true;
            }
        }
    }
    let _ = candidate;
    false
}

/// Walk from `canonical_root` down to `path`, verifying that no intermediate component
/// is a symlink pointing outside `canonical_root` or dangling.
fn verify_no_escaping_symlink_ancestors(canonical_root: &Path, path: &Path) -> WorkspaceResult<()> {
    let rel = match path.strip_prefix(canonical_root) {
        Ok(r) => r,
        Err(_) => {
            // `path` may use a non-canonical prefix (e.g. `/var/...` vs `/private/var/...`).
            // Canonicalize its parent chain step-by-step from root of candidate.
            let mut cur = PathBuf::new();
            for comp in path.components() {
                cur.push(comp.as_os_str());
                if let Ok(meta) = fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        let Ok(target) = fs::canonicalize(&cur) else {
                            return Err(WorkspaceError::PolicyDenied(format!(
                                "dangling symlink along path: {}",
                                cur.display()
                            )));
                        };
                        // Ignore OS-level root aliases above workspace (like macOS `/var -> /private/var`).
                        if canonical_root.starts_with(&target) {
                            continue;
                        }
                        if !target.starts_with(canonical_root) {
                            return Err(WorkspaceError::PolicyDenied(format!(
                                "symlink '{}' escapes workspace root",
                                cur.display()
                            )));
                        }
                    }
                }
            }
            return Ok(());
        }
    };

    let mut cur = canonical_root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp.as_os_str());
        let meta = match fs::symlink_metadata(&cur) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(e.into()),
        };
        if meta.file_type().is_symlink() {
            let target = fs::canonicalize(&cur).map_err(|_| {
                WorkspaceError::PolicyDenied(format!(
                    "dangling symlink along path: {}",
                    cur.display()
                ))
            })?;
            if !target.starts_with(canonical_root) {
                return Err(WorkspaceError::PolicyDenied(format!(
                    "symlink '{}' escapes workspace root",
                    cur.display()
                )));
            }
        }
    }
    Ok(())
}

/// Convert a path under `canonical_root` to a normalized slash-separated relative string.
pub(crate) fn to_workspace_rel_string(canonical_root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(canonical_root).unwrap_or(path);
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// List directory entries inside a workspace with depth/count caps and sensitive markers.
///
/// Never recurses through symlinks or into sensitive directories.
pub fn workspace_ls(
    ctx: &WorkspaceContext,
    rel_path: Option<&str>,
    max_depth: Option<usize>,
    max_entries: Option<usize>,
) -> WorkspaceResult<WorkspaceLsResult> {
    let requested = rel_path.unwrap_or("");
    let resolved = resolve_workspace_path(ctx, requested, AccessKind::Read, true)?;
    let meta = fs::metadata(&resolved.resolved_path)?;
    if !meta.is_dir() {
        return Err(WorkspaceError::InvalidParams(format!(
            "'{}' is not a directory",
            if resolved.rel_path.is_empty() {
                "."
            } else {
                &resolved.rel_path
            }
        )));
    }

    let max_depth = max_depth
        .unwrap_or(DEFAULT_LS_MAX_DEPTH)
        .min(HARD_MAX_LS_DEPTH);
    let max_entries = max_entries
        .unwrap_or(DEFAULT_LS_MAX_ENTRIES)
        .min(HARD_MAX_LS_ENTRIES);

    let mut entries = Vec::new();
    let mut truncated = false;

    if max_depth > 0 && max_entries > 0 {
        ls_walk(
            ctx,
            &resolved.canonical_root,
            &resolved.resolved_path,
            1,
            max_depth,
            max_entries,
            &mut entries,
            &mut truncated,
        )?;
    }

    let (display_path, _) = redact_str(&resolved.rel_path, &ctx.secrets_to_redact);
    Ok(WorkspaceLsResult {
        path: display_path,
        entries,
        truncated,
    })
}

#[allow(clippy::too_many_arguments)]
fn ls_walk(
    ctx: &WorkspaceContext,
    canonical_root: &Path,
    dir: &Path,
    depth: usize,
    max_depth: usize,
    max_entries: usize,
    entries: &mut Vec<WorkspaceLsEntry>,
    truncated: &mut bool,
) -> WorkspaceResult<()> {
    let mut children: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|de| de.path()))
        .collect();
    children.sort();

    for child in children {
        if entries.len() >= max_entries {
            *truncated = true;
            return Ok(());
        }
        let Ok(sym_meta) = fs::symlink_metadata(&child) else {
            continue;
        };
        let ft = sym_meta.file_type();
        let kind = if ft.is_symlink() {
            "symlink"
        } else if ft.is_dir() {
            "dir"
        } else {
            "file"
        };

        let mut blocked_sensitive =
            is_sensitive_path_for_access(ctx, canonical_root, &child, AccessKind::Read).is_some();

        if ft.is_symlink() {
            // Check symlink target: never recurse through symlinks; mark escaping or sensitive
            // targets as blocked_sensitive.
            match fs::canonicalize(&child) {
                Ok(target) => {
                    if !target.starts_with(canonical_root)
                        || is_sensitive_path_for_access(
                            ctx,
                            canonical_root,
                            &target,
                            AccessKind::Read,
                        )
                        .is_some()
                    {
                        blocked_sensitive = true;
                    }
                }
                Err(_) => {
                    blocked_sensitive = true;
                }
            }
        }

        let raw_rel = to_workspace_rel_string(canonical_root, &child);
        let (safe_rel, _) = redact_str(&raw_rel, &ctx.secrets_to_redact);
        let size_bytes = if ft.is_file() { sym_meta.len() } else { 0 };

        entries.push(WorkspaceLsEntry {
            path: safe_rel,
            kind: kind.to_string(),
            size_bytes,
            blocked_sensitive,
        });

        // Recurse only into real, non-sensitive subdirectories within depth limit.
        if ft.is_dir() && !ft.is_symlink() && !blocked_sensitive && depth < max_depth {
            ls_walk(
                ctx,
                canonical_root,
                &child,
                depth + 1,
                max_depth,
                max_entries,
                entries,
                truncated,
            )?;
            if *truncated {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Search UTF-8 text files in a workspace.
///
/// Uses system `rg` when available (with `--no-config --color=never --line-number`),
/// filtering every hit through the workspace path guard and redacting output via `redact_str`.
/// Automatically falls back to a pure-Rust recursive search when `rg` is unavailable.
pub async fn workspace_search(
    ctx: &WorkspaceContext,
    query: &str,
    subpath: Option<&str>,
    glob: Option<&str>,
    max_results: Option<usize>,
    context_lines: Option<usize>,
) -> WorkspaceResult<WorkspaceSearchResult> {
    if query.is_empty() {
        return Err(WorkspaceError::InvalidParams(
            "search query must not be empty".into(),
        ));
    }
    if query.contains('\0') {
        return Err(WorkspaceError::InvalidParams(
            "search query must not contain NUL byte".into(),
        ));
    }
    if let Some(g) = glob {
        if g.contains('\0') {
            return Err(WorkspaceError::InvalidParams(
                "glob must not contain NUL byte".into(),
            ));
        }
    }

    let resolved = resolve_workspace_path(ctx, subpath.unwrap_or(""), AccessKind::Read, true)?;
    let max_results = max_results
        .unwrap_or(DEFAULT_SEARCH_MAX_RESULTS)
        .clamp(1, HARD_MAX_SEARCH_MAX_RESULTS);
    let context_lines = context_lines
        .unwrap_or(0)
        .min(HARD_MAX_SEARCH_CONTEXT_LINES);

    if let Some(rg_bin) = find_executable_in_path("rg") {
        if let Ok(result) = run_rg_search(
            &rg_bin,
            ctx,
            &resolved,
            query,
            glob,
            max_results,
            context_lines,
        )
        .await
        {
            return Ok(result);
        }
    }

    workspace_search_fallback_inner(ctx, &resolved, query, glob, max_results, context_lines)
}

/// Pure-Rust recursive search fallback (exposed for tests and environments without `rg`).
pub fn workspace_search_fallback(
    ctx: &WorkspaceContext,
    query: &str,
    subpath: Option<&str>,
    glob: Option<&str>,
    max_results: Option<usize>,
    context_lines: Option<usize>,
) -> WorkspaceResult<WorkspaceSearchResult> {
    if query.is_empty() {
        return Err(WorkspaceError::InvalidParams(
            "search query must not be empty".into(),
        ));
    }
    if query.contains('\0') {
        return Err(WorkspaceError::InvalidParams(
            "search query must not contain NUL byte".into(),
        ));
    }
    if let Some(g) = glob {
        if g.contains('\0') {
            return Err(WorkspaceError::InvalidParams(
                "glob must not contain NUL byte".into(),
            ));
        }
    }
    let resolved = resolve_workspace_path(ctx, subpath.unwrap_or(""), AccessKind::Read, true)?;
    let max_results = max_results
        .unwrap_or(DEFAULT_SEARCH_MAX_RESULTS)
        .clamp(1, HARD_MAX_SEARCH_MAX_RESULTS);
    let context_lines = context_lines
        .unwrap_or(0)
        .min(HARD_MAX_SEARCH_CONTEXT_LINES);

    workspace_search_fallback_inner(ctx, &resolved, query, glob, max_results, context_lines)
}

async fn run_rg_search(
    rg_bin: &Path,
    ctx: &WorkspaceContext,
    resolved: &ResolvedWorkspacePath,
    query: &str,
    glob: Option<&str>,
    max_results: usize,
    context_lines: usize,
) -> WorkspaceResult<WorkspaceSearchResult> {
    let run_once = |fixed_strings: bool| async move {
        let mut cmd = Command::new(rg_bin);
        cmd.arg("--no-config")
            .arg("--color=never")
            .arg("--line-number")
            .arg("--with-filename")
            .arg("--json")
            .arg("--hidden")
            .arg("--no-ignore-vcs")
            .arg("--glob=!.git/**")
            .arg("--glob=!.git");
        if fixed_strings {
            cmd.arg("--fixed-strings");
        }
        if context_lines > 0 {
            cmd.arg("-C").arg(context_lines.to_string());
        }
        if let Some(g) = glob {
            if !g.trim().is_empty() {
                cmd.arg(format!("--glob={g}"));
            }
        }
        cmd.arg("--")
            .arg(query)
            .arg(&resolved.resolved_path)
            .current_dir(&resolved.canonical_root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let output = timeout(Duration::from_millis(RG_TIMEOUT_MS), cmd.output())
            .await
            .map_err(|_| WorkspaceError::Io("rg search timed out".into()))?
            .map_err(WorkspaceError::from)?;
        Ok::<std::process::Output, WorkspaceError>(output)
    };

    let mut output = run_once(false).await?;
    // Exit code 2 often indicates regex syntax error (e.g. searching for literal `[foo`);
    // retry cleanly with `--fixed-strings`.
    if output.status.code() == Some(2) {
        output = run_once(true).await?;
    }
    if !matches!(output.status.code(), Some(0) | Some(1)) {
        return Err(WorkspaceError::Io(format!(
            "rg failed with status {:?}",
            output.status.code()
        )));
    }

    parse_rg_json_output(ctx, resolved, query, &output.stdout, max_results)
}

fn parse_rg_json_output(
    ctx: &WorkspaceContext,
    resolved: &ResolvedWorkspacePath,
    query: &str,
    stdout: &[u8],
    max_results: usize,
) -> WorkspaceResult<WorkspaceSearchResult> {
    enum FileEvent {
        Context { line: usize, text: String },
        Match { line: usize, text: String },
    }

    let mut matches = Vec::new();
    let mut truncated = false;
    let mut any_redacted = false;

    let mut current_file_rel: Option<String> = None;
    let mut current_file_allowed = false;
    let mut current_events: Vec<FileEvent> = Vec::new();

    let flush_file = |rel: &Option<String>,
                      events: &mut Vec<FileEvent>,
                      matches: &mut Vec<WorkspaceSearchMatch>,
                      truncated: &mut bool,
                      any_redacted: &mut bool| {
        let Some(rel_path) = rel.as_deref() else {
            events.clear();
            return;
        };
        let (safe_rel, rel_redacted) = redact_str(rel_path, &ctx.secrets_to_redact);
        if rel_redacted {
            *any_redacted = true;
        }
        for i in 0..events.len() {
            let FileEvent::Match { line, text } = &events[i] else {
                continue;
            };
            if matches.len() >= max_results {
                *truncated = true;
                break;
            }
            let mut before = Vec::new();
            let mut j = i;
            while j > 0 {
                j -= 1;
                match &events[j] {
                    FileEvent::Context {
                        line: ctx_line,
                        text: ctx_text,
                    } if *ctx_line < *line => {
                        let (r, did) = redact_str(ctx_text, &ctx.secrets_to_redact);
                        if did {
                            *any_redacted = true;
                        }
                        before.push(r);
                    }
                    _ => break,
                }
            }
            before.reverse();

            let mut after = Vec::new();
            let mut k = i + 1;
            while k < events.len() {
                match &events[k] {
                    FileEvent::Context {
                        line: ctx_line,
                        text: ctx_text,
                    } if *ctx_line > *line => {
                        let (r, did) = redact_str(ctx_text, &ctx.secrets_to_redact);
                        if did {
                            *any_redacted = true;
                        }
                        after.push(r);
                    }
                    _ => break,
                }
                k += 1;
            }

            let (safe_text, did) = redact_str(text, &ctx.secrets_to_redact);
            if did {
                *any_redacted = true;
            }

            matches.push(WorkspaceSearchMatch {
                path: safe_rel.clone(),
                line: *line,
                text: safe_text,
                context_before: before,
                context_after: after,
            });
        }
        events.clear();
    };

    for raw_line in stdout.split(|&b| b == b'\n') {
        if raw_line.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_slice::<Value>(raw_line) else {
            continue;
        };
        let Some(kind) = val.get("type").and_then(Value::as_str) else {
            continue;
        };
        match kind {
            "begin" => {
                flush_file(
                    &current_file_rel,
                    &mut current_events,
                    &mut matches,
                    &mut truncated,
                    &mut any_redacted,
                );
                if truncated {
                    break;
                }
                current_file_rel = None;
                current_file_allowed = false;

                if let Some(p_str) = val.pointer("/data/path/text").and_then(Value::as_str) {
                    if let Ok(verified) =
                        verify_search_hit_path(ctx, &resolved.canonical_root, Path::new(p_str))
                    {
                        current_file_rel = Some(verified);
                        current_file_allowed = true;
                    }
                }
            }
            "match" | "context" => {
                if !current_file_allowed {
                    // Double-check per-event path in case begin was absent.
                    if let Some(p_str) = val.pointer("/data/path/text").and_then(Value::as_str) {
                        if let Ok(verified) =
                            verify_search_hit_path(ctx, &resolved.canonical_root, Path::new(p_str))
                        {
                            current_file_rel = Some(verified);
                            current_file_allowed = true;
                        } else {
                            continue;
                        }
                    } else {
                        continue;
                    }
                }
                let Some(line_num) = val
                    .pointer("/data/line_number")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize)
                else {
                    continue;
                };
                let raw_text = val
                    .pointer("/data/lines/text")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim_end_matches(['\r', '\n'])
                    .to_string();
                if kind == "match" {
                    current_events.push(FileEvent::Match {
                        line: line_num,
                        text: raw_text,
                    });
                } else {
                    current_events.push(FileEvent::Context {
                        line: line_num,
                        text: raw_text,
                    });
                }
            }
            "end" => {
                flush_file(
                    &current_file_rel,
                    &mut current_events,
                    &mut matches,
                    &mut truncated,
                    &mut any_redacted,
                );
                current_file_rel = None;
                current_file_allowed = false;
                if truncated {
                    break;
                }
            }
            _ => {}
        }
    }

    if !truncated {
        flush_file(
            &current_file_rel,
            &mut current_events,
            &mut matches,
            &mut truncated,
            &mut any_redacted,
        );
    }

    let (safe_query, q_redacted) = redact_str(query, &ctx.secrets_to_redact);
    Ok(WorkspaceSearchResult {
        query: safe_query,
        backend: "rg".into(),
        matches,
        truncated,
        redacted: any_redacted || q_redacted,
    })
}

/// Re-validate any path emitted by `rg` using the workspace path guard.
fn verify_search_hit_path(
    ctx: &WorkspaceContext,
    canonical_root: &Path,
    hit_path: &Path,
) -> WorkspaceResult<String> {
    let candidate = if hit_path.is_absolute() {
        hit_path.to_path_buf()
    } else {
        canonical_root.join(hit_path)
    };
    if is_sensitive_path_for_access(ctx, canonical_root, &candidate, AccessKind::Read).is_some() {
        return Err(WorkspaceError::PolicyDenied("sensitive search hit".into()));
    }
    let canon = fs::canonicalize(&candidate)?;
    if !canon.starts_with(canonical_root) {
        return Err(WorkspaceError::PolicyDenied(
            "search hit escapes workspace".into(),
        ));
    }
    if is_sensitive_path_for_access(ctx, canonical_root, &canon, AccessKind::Read).is_some() {
        return Err(WorkspaceError::PolicyDenied("sensitive search hit".into()));
    }
    Ok(to_workspace_rel_string(canonical_root, &canon))
}

fn workspace_search_fallback_inner(
    ctx: &WorkspaceContext,
    resolved: &ResolvedWorkspacePath,
    query: &str,
    glob: Option<&str>,
    max_results: usize,
    context_lines: usize,
) -> WorkspaceResult<WorkspaceSearchResult> {
    let mut matches = Vec::new();
    let mut truncated = false;
    let mut any_redacted = false;

    let meta = fs::metadata(&resolved.resolved_path)?;
    if meta.is_file() {
        search_single_file_fallback(
            ctx,
            &resolved.canonical_root,
            &resolved.resolved_path,
            query,
            glob,
            max_results,
            context_lines,
            &mut matches,
            &mut truncated,
            &mut any_redacted,
        );
    } else if meta.is_dir() {
        search_dir_fallback(
            ctx,
            &resolved.canonical_root,
            &resolved.resolved_path,
            query,
            glob,
            max_results,
            context_lines,
            &mut matches,
            &mut truncated,
            &mut any_redacted,
        )?;
    }

    let (safe_query, q_redacted) = redact_str(query, &ctx.secrets_to_redact);
    Ok(WorkspaceSearchResult {
        query: safe_query,
        backend: "rust-fallback".into(),
        matches,
        truncated,
        redacted: any_redacted || q_redacted,
    })
}

#[allow(clippy::too_many_arguments)]
fn search_dir_fallback(
    ctx: &WorkspaceContext,
    canonical_root: &Path,
    dir: &Path,
    query: &str,
    glob: Option<&str>,
    max_results: usize,
    context_lines: usize,
    matches: &mut Vec<WorkspaceSearchMatch>,
    truncated: &mut bool,
    any_redacted: &mut bool,
) -> WorkspaceResult<()> {
    let mut children: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|de| de.path()))
        .collect();
    children.sort();

    for child in children {
        if *truncated {
            return Ok(());
        }
        let Ok(sym_meta) = fs::symlink_metadata(&child) else {
            continue;
        };
        let ft = sym_meta.file_type();
        // Never follow symlinks during recursive fallback search.
        if ft.is_symlink() {
            continue;
        }
        if let Some(name) = child.file_name().and_then(|n| n.to_str()) {
            if ft.is_dir() && name == ".git" {
                continue;
            }
        }
        if is_sensitive_path_for_access(ctx, canonical_root, &child, AccessKind::Read).is_some() {
            continue;
        }
        if ft.is_dir() {
            search_dir_fallback(
                ctx,
                canonical_root,
                &child,
                query,
                glob,
                max_results,
                context_lines,
                matches,
                truncated,
                any_redacted,
            )?;
        } else if ft.is_file() {
            search_single_file_fallback(
                ctx,
                canonical_root,
                &child,
                query,
                glob,
                max_results,
                context_lines,
                matches,
                truncated,
                any_redacted,
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn search_single_file_fallback(
    ctx: &WorkspaceContext,
    canonical_root: &Path,
    file_path: &Path,
    query: &str,
    glob: Option<&str>,
    max_results: usize,
    context_lines: usize,
    matches: &mut Vec<WorkspaceSearchMatch>,
    truncated: &mut bool,
    any_redacted: &mut bool,
) {
    let Ok(meta) = fs::metadata(file_path) else {
        return;
    };
    if meta.len() > MAX_SEARCH_FILE_BYTES {
        return;
    }
    let rel = to_workspace_rel_string(canonical_root, file_path);
    if let Some(pattern) = glob {
        if !pattern.trim().is_empty() && !simple_glob_matches(pattern.trim(), &rel) {
            return;
        }
    }
    let Ok(bytes) = fs::read(file_path) else {
        return;
    };
    if bytes.contains(&0) {
        return;
    }
    let Ok(text) = String::from_utf8(bytes) else {
        return;
    };

    let lines: Vec<&str> = text.lines().collect();
    let (safe_rel, rel_redacted) = redact_str(&rel, &ctx.secrets_to_redact);
    if rel_redacted {
        *any_redacted = true;
    }

    for (idx, line_str) in lines.iter().enumerate() {
        if !line_str.contains(query) {
            continue;
        }
        if matches.len() >= max_results {
            *truncated = true;
            return;
        }
        let mut before = Vec::new();
        if context_lines > 0 {
            let start = idx.saturating_sub(context_lines);
            for ctx_line in &lines[start..idx] {
                let (r, did) = redact_str(ctx_line, &ctx.secrets_to_redact);
                if did {
                    *any_redacted = true;
                }
                before.push(r);
            }
        }
        let mut after = Vec::new();
        if context_lines > 0 {
            let end = (idx + 1 + context_lines).min(lines.len());
            for ctx_line in &lines[(idx + 1)..end] {
                let (r, did) = redact_str(ctx_line, &ctx.secrets_to_redact);
                if did {
                    *any_redacted = true;
                }
                after.push(r);
            }
        }
        let (safe_line, did) = redact_str(line_str, &ctx.secrets_to_redact);
        if did {
            *any_redacted = true;
        }
        matches.push(WorkspaceSearchMatch {
            path: safe_rel.clone(),
            line: idx + 1,
            text: safe_line,
            context_before: before,
            context_after: after,
        });
    }
}

/// Simple glob matcher supporting `*`, `?`, and `**` for the pure-Rust fallback search.
/// If `pattern` has no `/`, matches against the file basename as well as the full relative path.
fn simple_glob_matches(pattern: &str, rel_path: &str) -> bool {
    if glob_match_str(pattern, rel_path) {
        return true;
    }
    if !pattern.contains('/') {
        if let Some(base) = rel_path.rsplit('/').next() {
            return glob_match_str(pattern, base);
        }
    }
    false
}

fn glob_match_str(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            // Collapse consecutive `*` (including `**`).
            while pi < p.len() && p[pi] == '*' {
                pi += 1;
            }
            star_pi = Some(pi);
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Read a UTF-8 text file slice inside the workspace with byte/line caps and redaction.
pub fn workspace_read(
    ctx: &WorkspaceContext,
    path: &str,
    start_line: Option<usize>,
    end_line: Option<usize>,
    max_bytes: Option<usize>,
) -> WorkspaceResult<WorkspaceReadResult> {
    let resolved = resolve_workspace_path(ctx, path, AccessKind::Read, false)?;
    let meta = fs::metadata(&resolved.resolved_path)?;
    if !meta.is_file() {
        return Err(WorkspaceError::InvalidParams(format!(
            "'{}' is not a regular file",
            resolved.rel_path
        )));
    }

    let effective_max_bytes = match max_bytes {
        Some(0) => {
            return Err(WorkspaceError::InvalidParams(
                "max_bytes must be >= 1".into(),
            ))
        }
        Some(n) => n.min(HARD_MAX_READ_BYTES),
        None => DEFAULT_READ_MAX_BYTES,
    };

    let start = match start_line {
        Some(0) => {
            return Err(WorkspaceError::InvalidParams(
                "start_line must be >= 1".into(),
            ))
        }
        Some(s) => s,
        None => 1,
    };
    if let Some(e) = end_line {
        if e < start {
            return Err(WorkspaceError::InvalidParams(
                "end_line must be >= start_line".into(),
            ));
        }
    }

    // Fast binary probe before reading large files into memory.
    {
        let mut f = fs::File::open(&resolved.resolved_path)?;
        let mut probe = [0u8; 8192];
        let n = f.read(&mut probe)?;
        if probe[..n].contains(&0) {
            return Err(WorkspaceError::InvalidParams(
                "binary file; use transfer action".into(),
            ));
        }
    }

    if meta.len() > HARD_MAX_TEXT_FILE_BYTES {
        return Err(WorkspaceError::InvalidParams(format!(
            "file exceeds {} byte text limit; use transfer action",
            HARD_MAX_TEXT_FILE_BYTES
        )));
    }

    let bytes = fs::read(&resolved.resolved_path)?;
    if bytes.contains(&0) {
        return Err(WorkspaceError::InvalidParams(
            "binary file; use transfer action".into(),
        ));
    }
    let text = String::from_utf8(bytes.clone())
        .map_err(|_| WorkspaceError::InvalidParams("binary file; use transfer action".into()))?;

    let sha256 = sha256_hex(&bytes);
    let lines: Vec<&str> = text.lines().collect();
    let total_lines = lines.len();

    if total_lines == 0 {
        return Ok(WorkspaceReadResult {
            path: resolved.rel_path,
            content: String::new(),
            start_line: 0,
            end_line: 0,
            total_lines: 0,
            truncated: false,
            redacted: false,
            sha256,
        });
    }

    if start > total_lines {
        return Ok(WorkspaceReadResult {
            path: resolved.rel_path,
            content: String::new(),
            start_line: start,
            end_line: start.saturating_sub(1),
            total_lines,
            truncated: false,
            redacted: false,
            sha256,
        });
    }

    let default_end = start
        .saturating_add(DEFAULT_READ_MAX_LINES)
        .saturating_sub(1);
    let target_end = match end_line {
        Some(e) => e.min(total_lines),
        None => default_end.min(total_lines),
    };
    let mut truncated = end_line.is_none() && target_end < total_lines;

    let mut raw_content = String::new();
    let mut actual_end = start.saturating_sub(1);

    for (offset, line_text) in lines[(start - 1)..target_end].iter().enumerate() {
        let current_line_num = start + offset;
        let sep = if raw_content.is_empty() { "" } else { "\n" };
        let needed = sep.len() + line_text.len();

        if raw_content.len() + needed <= effective_max_bytes {
            raw_content.push_str(sep);
            raw_content.push_str(line_text);
            actual_end = current_line_num;
        } else {
            if raw_content.is_empty() {
                // First requested line alone exceeds max_bytes: slice cleanly at UTF-8 boundary.
                let prefix = truncate_utf8_prefix(line_text, effective_max_bytes);
                raw_content.push_str(prefix);
                actual_end = current_line_num;
            }
            truncated = true;
            break;
        }
    }

    let (content, redacted) = redact_str(&raw_content, &ctx.secrets_to_redact);
    Ok(WorkspaceReadResult {
        path: resolved.rel_path,
        content,
        start_line: start,
        end_line: actual_end,
        total_lines,
        truncated,
        redacted,
        sha256,
    })
}

fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Perform an exact-text replacement edit inside an existing UTF-8 workspace file
/// using atomic same-directory temp-file rename while preserving file permissions.
pub fn workspace_edit(
    ctx: &WorkspaceContext,
    path: &str,
    old_text: &str,
    new_text: &str,
    replace_all: bool,
) -> WorkspaceResult<WorkspaceEditResult> {
    if ctx.mode == SandboxMode::Readonly {
        return Err(WorkspaceError::PolicyDenied(
            "workspace is in readonly mode".into(),
        ));
    }
    if old_text.is_empty() {
        return Err(WorkspaceError::InvalidParams(
            "old_text must not be empty".into(),
        ));
    }

    let resolved = resolve_workspace_path(ctx, path, AccessKind::Write, false)?;
    let meta = fs::metadata(&resolved.resolved_path)?;
    if !meta.is_file() {
        return Err(WorkspaceError::InvalidParams(format!(
            "'{}' is not a regular file",
            resolved.rel_path
        )));
    }
    if meta.len() > HARD_MAX_EDIT_FILE_BYTES as u64 {
        return Err(WorkspaceError::InvalidParams(format!(
            "file exceeds {} byte edit limit",
            HARD_MAX_EDIT_FILE_BYTES
        )));
    }

    let bytes = fs::read(&resolved.resolved_path)?;
    if bytes.contains(&0) {
        return Err(WorkspaceError::InvalidParams(
            "binary file; use transfer action".into(),
        ));
    }
    let original = String::from_utf8(bytes)
        .map_err(|_| WorkspaceError::InvalidParams("binary file; use transfer action".into()))?;

    let count = original.matches(old_text).count();
    if count == 0 {
        return Err(WorkspaceError::NotFound(format!(
            "old_text not found in '{}'",
            resolved.rel_path
        )));
    }
    if !replace_all && count > 1 {
        return Err(WorkspaceError::Conflict(format!(
            "old_text matched {count} locations; provide more context or set replace_all"
        )));
    }

    let (updated, replacements) = if replace_all {
        (original.replace(old_text, new_text), count)
    } else {
        (original.replacen(old_text, new_text, 1), 1)
    };
    if updated.len() > HARD_MAX_EDIT_FILE_BYTES {
        return Err(WorkspaceError::InvalidParams(format!(
            "edited content exceeds {} byte limit",
            HARD_MAX_EDIT_FILE_BYTES
        )));
    }

    let orig_perms = Some(meta.permissions());
    atomic_write_file(&resolved.resolved_path, updated.as_bytes(), orig_perms)?;
    let sha256 = sha256_hex(updated.as_bytes());

    Ok(WorkspaceEditResult {
        path: resolved.rel_path,
        replacements,
        sha256,
    })
}

/// Write a UTF-8 file inside the workspace atomically, optionally creating missing parent dirs.
pub fn workspace_write(
    ctx: &WorkspaceContext,
    path: &str,
    content: &str,
    create_dirs: bool,
    overwrite: bool,
) -> WorkspaceResult<WorkspaceWriteResult> {
    if ctx.mode == SandboxMode::Readonly {
        return Err(WorkspaceError::PolicyDenied(
            "workspace is in readonly mode".into(),
        ));
    }
    if content.len() > HARD_MAX_EDIT_FILE_BYTES {
        return Err(WorkspaceError::InvalidParams(format!(
            "content exceeds {} byte write limit",
            HARD_MAX_EDIT_FILE_BYTES
        )));
    }

    let resolved = resolve_workspace_path(ctx, path, AccessKind::Write, false)?;

    let existing_perms = match fs::symlink_metadata(&resolved.resolved_path) {
        Ok(meta) => {
            if meta.file_type().is_dir() {
                return Err(WorkspaceError::InvalidParams(format!(
                    "'{}' is a directory",
                    resolved.rel_path
                )));
            }
            if !overwrite {
                return Err(WorkspaceError::Conflict(format!(
                    "'{}' already exists and overwrite is false",
                    resolved.rel_path
                )));
            }
            if meta.file_type().is_symlink() {
                // Target was already verified to be inside workspace and non-sensitive;
                // use real target's permissions.
                Some(fs::metadata(&resolved.resolved_path)?.permissions())
            } else {
                Some(meta.permissions())
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };

    let parent = resolved.resolved_path.parent().ok_or_else(|| {
        WorkspaceError::InvalidParams("target path has no parent directory".into())
    })?;

    if fs::symlink_metadata(parent).is_err() {
        if !create_dirs {
            return Err(WorkspaceError::NotFound(format!(
                "parent directory for '{}' does not exist and create_dirs is false",
                resolved.rel_path
            )));
        }
        safe_create_workspace_dirs(ctx, &resolved.canonical_root, parent)?;
    } else {
        // Re-verify existing parent is a directory inside canonical_root and not an escaping symlink.
        let canon_parent = fs::canonicalize(parent)?;
        if !canon_parent.starts_with(&resolved.canonical_root) {
            return Err(WorkspaceError::PolicyDenied(
                "parent directory escapes workspace root".into(),
            ));
        }
        if !fs::metadata(&canon_parent)?.is_dir() {
            return Err(WorkspaceError::InvalidParams(
                "parent path is not a directory".into(),
            ));
        }
    }

    atomic_write_file(&resolved.resolved_path, content.as_bytes(), existing_perms)?;
    let sha256 = sha256_hex(content.as_bytes());

    Ok(WorkspaceWriteResult {
        path: resolved.rel_path,
        bytes_written: content.len(),
        sha256,
    })
}

/// Create parent directories step-by-step from `canonical_root`, verifying every level
/// against symlink escapes and sensitive path blacklists.
fn safe_create_workspace_dirs(
    ctx: &WorkspaceContext,
    canonical_root: &Path,
    target_dir: &Path,
) -> WorkspaceResult<()> {
    let rel = target_dir.strip_prefix(canonical_root).map_err(|_| {
        WorkspaceError::PolicyDenied("parent directory escapes workspace root".into())
    })?;

    let mut cur = canonical_root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                if let Some(reason) =
                    is_sensitive_path_for_access(ctx, canonical_root, &cur, AccessKind::Write)
                {
                    return Err(WorkspaceError::PolicyDenied(reason));
                }
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            let target = fs::canonicalize(&cur).map_err(|_| {
                                WorkspaceError::PolicyDenied(
                                    "dangling symlink in parent path".into(),
                                )
                            })?;
                            if !target.starts_with(canonical_root) {
                                return Err(WorkspaceError::PolicyDenied(
                                    "symlink in parent path escapes workspace root".into(),
                                ));
                            }
                            if !fs::metadata(&target)?.is_dir() {
                                return Err(WorkspaceError::InvalidParams(
                                    "parent path component is not a directory".into(),
                                ));
                            }
                        } else if !meta.file_type().is_dir() {
                            return Err(WorkspaceError::InvalidParams(
                                "parent path component is not a directory".into(),
                            ));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        fs::create_dir(&cur)?;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            _ => {
                return Err(WorkspaceError::PolicyDenied(
                    "invalid parent directory component".into(),
                ));
            }
        }
    }
    Ok(())
}

/// Write `bytes` to a unique temp file in the same directory as `target`, sync, preserve
/// permissions if provided, and atomically rename over `target`.
fn atomic_write_file(
    target: &Path,
    bytes: &[u8],
    preserve_perms: Option<fs::Permissions>,
) -> WorkspaceResult<()> {
    let parent = target.parent().ok_or_else(|| {
        WorkspaceError::Io("cannot atomic-write path without parent directory".into())
    })?;

    let mut tmp_path = None;
    let mut file = None;
    for _ in 0..32 {
        let name = format!(".sm-ws-tmp-{}", unique_random_token());
        let candidate = parent.join(name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => {
                tmp_path = Some(candidate);
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }

    let tmp_path = tmp_path
        .ok_or_else(|| WorkspaceError::Io("failed to allocate atomic write temp file".into()))?;
    let mut file = file.expect("file allocated alongside path");

    struct CleanupGuard(Option<PathBuf>);
    impl Drop for CleanupGuard {
        fn drop(&mut self) {
            if let Some(p) = self.0.take() {
                let _ = fs::remove_file(p);
            }
        }
    }
    let mut guard = CleanupGuard(Some(tmp_path.clone()));

    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    if let Some(perms) = preserve_perms {
        fs::set_permissions(&tmp_path, perms)?;
    }

    fs::rename(&tmp_path, target)?;
    guard.0 = None;
    Ok(())
}

pub(crate) fn unique_random_token() -> String {
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(seq);
    hasher.write_u32(std::process::id());
    hasher.write_u128(nanos);
    let h1 = hasher.finish();
    let mut hasher2 = RandomState::new().build_hasher();
    hasher2.write_u64(h1);
    let h2 = hasher2.finish();
    format!("{}-{seq:x}-{h1:016x}{h2:016x}", std::process::id())
}

/// Locate an executable by name in `PATH` (or verify an explicit path).
pub(crate) fn find_executable_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{name}.exe"));
            if is_executable_file(&exe) {
                return Some(exe);
            }
        }
    }
    None
}

pub(crate) fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Zero-dependency FIPS 180-4 SHA-256 raw digest (avoids modifying Cargo.toml).
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.as_chunks::<64>().0 {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut digest = [0u8; 32];
    for (i, word) in h.into_iter().enumerate() {
        digest[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

/// Zero-dependency FIPS 180-4 SHA-256 lowercase hex digest.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = sha256_digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::REDACTED;
    use tempfile::TempDir;

    fn make_test_env() -> (TempDir, PathBuf, PathBuf, PathBuf) {
        let base = TempDir::new().unwrap();
        let ws = base.path().join("workspace");
        let sm_home = base.path().join("fake_sm_home");
        let user_home = base.path().join("fake_home");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&sm_home).unwrap();
        fs::create_dir_all(user_home.join(".ssh")).unwrap();
        fs::create_dir_all(user_home.join(".sm")).unwrap();
        (base, ws, sm_home, user_home)
    }

    fn make_ctx(
        ws: &Path,
        sm_home: &Path,
        user_home: &Path,
        mode: SandboxMode,
        secrets: &[&str],
    ) -> WorkspaceContext {
        WorkspaceContext {
            root: ws.to_path_buf(),
            sm_home: Some(sm_home.to_path_buf()),
            user_home: Some(user_home.to_path_buf()),
            mode,
            secrets_to_redact: secrets.iter().map(|s| SecretText::from(*s)).collect(),
        }
    }

    #[test]
    fn sha256_matches_standard_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn read_edit_write_and_redaction_roundtrip() {
        let (_base, ws, sm_home, user_home) = make_test_env();
        let secret = "sk-live-super-secret-987654321";
        let ctx = make_ctx(
            &ws,
            &sm_home,
            &user_home,
            SandboxMode::WorkspaceDev,
            &[secret],
        );

        // Write new nested file
        let wr = workspace_write(
            &ctx,
            "src/app.txt",
            &format!("line1\ntoken={secret}\nline3\n"),
            true,
            false,
        )
        .unwrap();
        assert_eq!(wr.path, "src/app.txt");
        assert!(wr.bytes_written > 0);
        assert_eq!(wr.sha256.len(), 64);

        // Overwrite=false conflicts
        let conflict = workspace_write(&ctx, "src/app.txt", "new", false, false);
        assert!(matches!(conflict, Err(WorkspaceError::Conflict(_))));

        // Read redacts secret while returning accurate sha256
        let rd = workspace_read(&ctx, "src/app.txt", None, None, None).unwrap();
        assert!(rd.redacted);
        assert!(!rd.content.contains(secret));
        assert!(rd.content.contains(REDACTED));
        assert_eq!(rd.total_lines, 3);
        assert_eq!(rd.start_line, 1);
        assert_eq!(rd.end_line, 3);
        assert_eq!(rd.sha256, wr.sha256);

        // Edit single occurrence
        let ed = workspace_edit(&ctx, "src/app.txt", "line1", "header", false).unwrap();
        assert_eq!(ed.replacements, 1);
        assert_ne!(ed.sha256, wr.sha256);

        // Edit ambiguity returns Conflict when replace_all=false
        workspace_write(&ctx, "dup.txt", "foo\nbar\nfoo\n", false, true).unwrap();
        let ambig = workspace_edit(&ctx, "dup.txt", "foo", "baz", false);
        assert!(matches!(ambig, Err(WorkspaceError::Conflict(_))));
        let all = workspace_edit(&ctx, "dup.txt", "foo", "baz", true).unwrap();
        assert_eq!(all.replacements, 2);
        assert_eq!(
            fs::read_to_string(ws.join("dup.txt")).unwrap(),
            "baz\nbar\nbaz\n"
        );

        // Edit preserves Unix executable mode bits on atomic rename
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let script = ws.join("run.sh");
            fs::write(&script, "#!/bin/sh\necho old\n").unwrap();
            let mut perms = fs::metadata(&script).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&script, perms).unwrap();
            workspace_edit(&ctx, "run.sh", "old", "new", false).unwrap();
            let after_mode = fs::metadata(&script).unwrap().permissions().mode() & 0o777;
            assert_eq!(after_mode, 0o755);
        }
    }

    #[test]
    fn sensitive_files_and_escape_attempts_return_policy_denied() {
        let (base, ws, sm_home, user_home) = make_test_env();
        let ctx = make_ctx(&ws, &sm_home, &user_home, SandboxMode::WorkspaceDev, &[]);

        fs::write(ws.join(".env"), "DB_PASS=secret").unwrap();
        fs::write(ws.join(".env.production"), "DB_PASS=prod").unwrap();
        fs::write(ws.join(".env.example"), "DB_PASS=changeme").unwrap();
        fs::write(ws.join(".env.sample"), "KEY=placeholder").unwrap();
        fs::write(ws.join(".env.template"), "KEY=placeholder").unwrap();
        fs::write(ws.join("id_rsa"), "PRIVATE KEY").unwrap();
        fs::write(ws.join("id_rsa.pub"), "ssh-rsa AAAA...").unwrap();
        fs::write(ws.join("id_ed25519"), "PRIVATE KEY").unwrap();
        fs::write(ws.join("test.pem"), "-----BEGIN KEY-----").unwrap();
        fs::write(ws.join("cert.KEY"), "KEY").unwrap();
        fs::write(ws.join("backup.smpkg"), "PKG").unwrap();

        let outside = base.path().join("outside.txt");
        fs::write(&outside, "outside secret").unwrap();
        fs::write(sm_home.join("manifest.json"), "{}").unwrap();
        fs::write(user_home.join(".ssh/id_ed25519"), "home key").unwrap();

        // Sensitive filenames blocked
        for blocked in [
            ".env",
            ".env.production",
            "id_rsa",
            "id_ed25519",
            "test.pem",
            "cert.KEY",
            "backup.smpkg",
        ] {
            let r = workspace_read(&ctx, blocked, None, None, None);
            assert!(
                matches!(r, Err(WorkspaceError::PolicyDenied(_))),
                "expected PolicyDenied for {blocked}, got {r:?}"
            );
        }

        // Templates and public keys allowed
        assert!(workspace_read(&ctx, ".env.example", None, None, None).is_ok());
        assert!(workspace_read(&ctx, ".env.sample", None, None, None).is_ok());
        assert!(workspace_read(&ctx, ".env.template", None, None, None).is_ok());
        assert!(workspace_read(&ctx, "id_rsa.pub", None, None, None).is_ok());

        // Outside paths & $SM_HOME & ~/.ssh blocked
        assert!(matches!(
            workspace_read(&ctx, "../outside.txt", None, None, None),
            Err(WorkspaceError::PolicyDenied(_))
        ));
        assert!(matches!(
            workspace_read(&ctx, outside.to_str().unwrap(), None, None, None),
            Err(WorkspaceError::PolicyDenied(_))
        ));
        assert!(matches!(
            workspace_read(
                &ctx,
                sm_home.join("manifest.json").to_str().unwrap(),
                None,
                None,
                None
            ),
            Err(WorkspaceError::PolicyDenied(_))
        ));
        assert!(matches!(
            workspace_read(
                &ctx,
                user_home.join(".ssh/id_ed25519").to_str().unwrap(),
                None,
                None,
                None
            ),
            Err(WorkspaceError::PolicyDenied(_))
        ));

        // Symlink escaping workspace or pointing to sensitive file blocked
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(&outside, ws.join("escape_link.txt")).unwrap();
            symlink(ws.join(".env"), ws.join("alias_to_env.txt")).unwrap();
            symlink(
                base.path().join("nonexistent_outside.txt"),
                ws.join("dangling_out.txt"),
            )
            .unwrap();

            assert!(matches!(
                workspace_read(&ctx, "escape_link.txt", None, None, None),
                Err(WorkspaceError::PolicyDenied(_))
            ));
            assert!(matches!(
                workspace_read(&ctx, "alias_to_env.txt", None, None, None),
                Err(WorkspaceError::PolicyDenied(_))
            ));
            assert!(matches!(
                workspace_write(&ctx, "dangling_out.txt", "pwn", false, true),
                Err(WorkspaceError::PolicyDenied(_))
            ));
            assert!(!base.path().join("nonexistent_outside.txt").exists());
        }

        // Non-existent path tail with `..` or `.` rejected
        assert!(matches!(
            workspace_write(&ctx, "newdir/../escape.txt", "x", true, true),
            Err(WorkspaceError::PolicyDenied(_))
        ));
        assert!(matches!(
            workspace_write(&ctx, "newdir/./file.txt", "x", true, true),
            Err(WorkspaceError::PolicyDenied(_))
        ));
    }

    #[test]
    fn git_config_and_hooks_write_protected_but_config_readable_with_redaction() {
        let (_base, ws, sm_home, user_home) = make_test_env();
        let token = "ghp_git_remote_token_12345";
        let ctx = make_ctx(
            &ws,
            &sm_home,
            &user_home,
            SandboxMode::WorkspaceDev,
            &[token],
        );

        fs::create_dir_all(ws.join(".git/hooks")).unwrap();
        fs::write(
            ws.join(".git/config"),
            format!("[remote \"origin\"]\nurl = https://{token}@example.com/repo.git\n"),
        )
        .unwrap();

        // Reading .git/config is permitted and redacted
        let rd = workspace_read(&ctx, ".git/config", None, None, None).unwrap();
        assert!(rd.redacted);
        assert!(!rd.content.contains(token));
        assert!(rd.content.contains(REDACTED));

        // Writing/editing .git/config and .git/hooks/* is denied even in Full mode
        let full_ctx = make_ctx(&ws, &sm_home, &user_home, SandboxMode::Full, &[token]);
        assert!(matches!(
            workspace_edit(&full_ctx, ".git/config", "origin", "evil", false),
            Err(WorkspaceError::PolicyDenied(_))
        ));
        assert!(matches!(
            workspace_write(&full_ctx, ".git/config", "evil", false, true),
            Err(WorkspaceError::PolicyDenied(_))
        ));
        assert!(matches!(
            workspace_write(
                &full_ctx,
                ".git/hooks/pre-commit",
                "#!/bin/sh\nid\n",
                true,
                true
            ),
            Err(WorkspaceError::PolicyDenied(_))
        ));
    }

    #[test]
    fn readonly_mode_blocks_write_and_edit() {
        let (_base, ws, sm_home, user_home) = make_test_env();
        fs::write(ws.join("a.txt"), "hello").unwrap();
        let ctx = make_ctx(&ws, &sm_home, &user_home, SandboxMode::Readonly, &[]);

        assert!(workspace_read(&ctx, "a.txt", None, None, None).is_ok());
        assert!(matches!(
            workspace_edit(&ctx, "a.txt", "hello", "bye", false),
            Err(WorkspaceError::PolicyDenied(_))
        ));
        assert!(matches!(
            workspace_write(&ctx, "b.txt", "new", false, true),
            Err(WorkspaceError::PolicyDenied(_))
        ));
    }

    #[test]
    fn read_rejects_binary_and_respects_line_and_byte_limits() {
        let (_base, ws, sm_home, user_home) = make_test_env();
        let ctx = make_ctx(&ws, &sm_home, &user_home, SandboxMode::Readonly, &[]);

        fs::write(ws.join("bin.dat"), b"abc\0def").unwrap();
        let err = workspace_read(&ctx, "bin.dat", None, None, None).unwrap_err();
        assert!(matches!(err, WorkspaceError::InvalidParams(ref m) if m.contains("binary file")));

        let many_lines = (1..=500)
            .map(|i| format!("line-{i:04}"))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(ws.join("big.txt"), &many_lines).unwrap();

        let rd = workspace_read(&ctx, "big.txt", None, None, None).unwrap();
        assert_eq!(rd.start_line, 1);
        assert_eq!(rd.end_line, DEFAULT_READ_MAX_LINES);
        assert_eq!(rd.total_lines, 500);
        assert!(rd.truncated);

        let rd_bytes = workspace_read(&ctx, "big.txt", Some(1), Some(500), Some(30)).unwrap();
        assert!(rd_bytes.truncated);
        assert!(rd_bytes.content.len() <= 30);
    }

    #[test]
    fn ls_marks_sensitive_and_never_recurses_outside_symlinks() {
        let (base, ws, sm_home, user_home) = make_test_env();
        let ctx = make_ctx(&ws, &sm_home, &user_home, SandboxMode::Readonly, &[]);

        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(ws.join("src/main.rs"), "fn main() {}").unwrap();
        fs::write(ws.join(".env"), "SECRET=1").unwrap();
        fs::write(ws.join(".env.example"), "SECRET=placeholder").unwrap();

        let outside_dir = base.path().join("outside_dir");
        fs::create_dir_all(&outside_dir).unwrap();
        fs::write(outside_dir.join("leak.txt"), "top secret").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside_dir, ws.join("ext_link")).unwrap();

        let res = workspace_ls(&ctx, None, Some(3), Some(100)).unwrap();
        let env_entry = res.entries.iter().find(|e| e.path == ".env").unwrap();
        assert!(env_entry.blocked_sensitive);
        let example_entry = res
            .entries
            .iter()
            .find(|e| e.path == ".env.example")
            .unwrap();
        assert!(!example_entry.blocked_sensitive);

        #[cfg(unix)]
        {
            let link_entry = res.entries.iter().find(|e| e.path == "ext_link").unwrap();
            assert_eq!(link_entry.kind, "symlink");
            assert!(link_entry.blocked_sensitive);
            assert!(!res.entries.iter().any(|e| e.path.contains("leak.txt")));
        }
    }

    #[tokio::test]
    async fn search_rg_and_fallback_filter_sensitive_and_redact() {
        let (_base, ws, sm_home, user_home) = make_test_env();
        let secret = "tok_live_hidden_99999";
        let ctx = make_ctx(&ws, &sm_home, &user_home, SandboxMode::Readonly, &[secret]);

        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("src/lib.rs"),
            format!("// header\nconst K: &str = \"needle {secret}\";\n// footer\n"),
        )
        .unwrap();
        fs::write(ws.join(".env"), "KEY=needle_in_env\n").unwrap();
        fs::write(ws.join("priv.pem"), "needle_in_pem\n").unwrap();
        fs::write(ws.join(".env.example"), "KEY=needle_in_example\n").unwrap();

        // Primary search (uses rg when installed)
        let res = workspace_search(&ctx, "needle", None, None, Some(50), Some(1))
            .await
            .unwrap();
        assert!(res.redacted);
        assert!(res.matches.iter().any(|m| m.path == "src/lib.rs"));
        assert!(res.matches.iter().any(|m| m.path == ".env.example"));
        assert!(!res.matches.iter().any(|m| m.path == ".env"));
        assert!(!res.matches.iter().any(|m| m.path == "priv.pem"));
        for m in &res.matches {
            assert!(!m.text.contains(secret));
        }
        let lib_hit = res.matches.iter().find(|m| m.path == "src/lib.rs").unwrap();
        assert!(lib_hit.text.contains(REDACTED));
        assert_eq!(lib_hit.context_before, vec!["// header"]);
        assert_eq!(lib_hit.context_after, vec!["// footer"]);

        // Explicit pure-Rust fallback test
        let fb = workspace_search_fallback(&ctx, "needle", None, Some("*.rs"), Some(50), Some(1))
            .unwrap();
        assert_eq!(fb.backend, "rust-fallback");
        assert!(fb.redacted);
        assert_eq!(fb.matches.len(), 1);
        assert_eq!(fb.matches[0].path, "src/lib.rs");
        assert!(fb.matches[0].text.contains(REDACTED));
        assert!(!fb.matches[0].text.contains(secret));
        assert_eq!(fb.matches[0].context_before, vec!["// header"]);
        assert_eq!(fb.matches[0].context_after, vec!["// footer"]);
    }
}

//! Three-layer workspace shell execution sandbox (`workspace_exec`).
//!
//! Defense in depth:
//! - Layer 1 (Mode tier): `Readonly` | `WorkspaceDev` (default) | `Full`
//! - Layer 2 (Static command & env guard): dangerous dynamic-loader / shell-hook env vars
//!   are stripped; `Readonly` restricts to a strict read-only argv allowlist (no shell scripts);
//!   `WorkspaceDev` blocks privilege escalation, destructive system commands, destructive git
//!   flags (`push -f`, `reset --hard`, `clean -f`), and recursive `sm` secret extraction.
//! - Layer 3 (OS kernel isolation):
//!   - macOS: `/usr/bin/sandbox-exec` (Seatbelt SBPL with canonicalized paths) denying writes
//!     outside the workspace (and denying `.git/hooks` + `.git/config` writes even inside the
//!     workspace) and denying reads from `$SM_HOME`, `~/.sm`, `~/.ssh`, `~/.aws`, `~/.kube`,
//!     `~/.gnupg`, `~/.config/gcloud`, `~/.docker`.
//!   - Linux: `bwrap` (Bubblewrap) read-only root mount + workspace bind/ro-bind + tmpfs masking
//!     for sensitive directories.
//! - Layer 4 (Async timeout + redaction): hard execution timeout, output byte capping with
//!   `truncated` indicator, per-execution private `0700` temp dir cleanup, and full output
//!   redaction via [`crate::redact::redact_bytes`].

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time::timeout;

use crate::redact::redact_bytes;
use crate::run::{DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_MS};
#[cfg(target_os = "linux")]
use crate::workspace_fs::find_executable_in_path;
#[cfg(target_os = "macos")]
use crate::workspace_fs::is_executable_file;
use crate::workspace_fs::{
    canonicalize_workspace_root, collect_sensitive_dirs, effective_user_home,
    is_sensitive_filename, is_sensitive_path_for_access, resolve_workspace_path,
    unique_random_token, AccessKind, SandboxMode, WorkspaceContext, WorkspaceError,
    WorkspaceResult,
};

/// Backend identifier strings reported in [`SandboxExecOutput::sandbox_backend`].
pub const SANDBOX_BACKEND_MACOS_SEATBELT: &str = "macos-seatbelt";
pub const SANDBOX_BACKEND_LINUX_BWRAP: &str = "linux-bwrap";
pub const SANDBOX_BACKEND_POLICY_ONLY: &str = "policy-only";
pub const SANDBOX_BACKEND_FULL_UNRESTRICTED: &str = "full-unrestricted";

#[cfg(target_os = "macos")]
const MACOS_SANDBOX_EXEC_PATH: &str = "/usr/bin/sandbox-exec";

/// Default build cache environment variables and their relative subdirectories under the
/// isolated workspace-dev cache root.
const BUILD_CACHE_SUBDIRS: &[(&str, &str)] = &[
    ("XDG_CACHE_HOME", "xdg"),
    ("NPM_CONFIG_CACHE", "npm"),
    ("PIP_CACHE_DIR", "pip"),
    ("UV_CACHE_DIR", "uv"),
    ("GOCACHE", "go-build"),
    ("PYTHONPYCACHEPREFIX", "pycache"),
];

/// Optional isolated build-cache and Cargo toolchain paths enforced by OS kernel sandboxes.
#[derive(Debug, Default, Clone)]
struct SandboxDevPaths {
    /// Canonicalized isolated persistent (or per-exec fallback) build cache root (`WorkspaceDev` only).
    cache_root: Option<PathBuf>,
    /// Canonicalized host Cargo home directory (if present and safe).
    cargo_home: Option<PathBuf>,
}

/// Exact-match environment variable names blocked from injection and scrubbed from child env
/// to prevent dynamic-loader, shell-startup, pager, editor, or git-hook execution hijacking.
const DANGEROUS_ENV_KEYS: &[&str] = &[
    "PATH",
    "PAGER",
    "MANPAGER",
    "GIT_PAGER",
    "GIT_EDITOR",
    "EDITOR",
    "VISUAL",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "LD_DEBUG",
    "LD_DYNAMIC_WEAK",
    "LD_ORIGIN_PATH",
    "LD_PROFILE",
    "LD_SHOW_AUXV",
    "LD_USE_LOAD_BIAS",
    "LD_BIND_NOW",
    "LD_ASSUME_KERNEL",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "CDPATH",
    "GLOBIGNORE",
    "SHELLOPTS",
    "BASHOPTS",
    "PROMPT_COMMAND",
    "IFS",
    "FPATH",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_PROXY_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_EXTERNAL_DIFF",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "RIPGREP_CONFIG_PATH",
    "LESSOPEN",
    "LESSCLOSE",
    "PYTHONINSPECT",
    "PERL5OPT",
    "RUBYOPT",
];

/// Fixed safe system PATH directories used in `Readonly` mode (never contains workspace paths).
const SAFE_READONLY_PATH_DIRS: &[&str] = &[
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
    "/opt/homebrew/bin",
    "/usr/local/bin",
];

/// Programs allowed in `Readonly` mode (matched by basename).
const READONLY_ALLOWED_PROGRAMS: &[&str] = &[
    "ls", "pwd", "stat", "wc", "head", "tail", "cat", "rg", "grep", "find", "git",
];

/// `git` subcommands allowed in `Readonly` mode.
const READONLY_ALLOWED_GIT_SUBCOMMANDS: &[&str] = &[
    "status",
    "diff",
    "log",
    "show",
    "branch",
    "tag",
    "rev-parse",
    "ls-files",
    "grep",
    "blame",
];

/// Programs unconditionally blocked in `WorkspaceDev` mode (matched by basename).
const DEV_BLOCKED_PROGRAMS: &[&str] = &[
    "sudo",
    "su",
    "doas",
    "pkexec",
    "eval",
    "chown",
    "chroot",
    "mount",
    "umount",
    "fdisk",
    "dd",
    "shutdown",
    "reboot",
    "halt",
    "poweroff",
    "launchctl",
    "systemctl",
    "crontab",
    "mkfs",
];

/// `sm` subcommands blocked inside sandboxed shells to prevent recursive secret extraction
/// or vault state tampering.
const BLOCKED_SM_SUBCOMMANDS: &[&str] = &[
    "get",
    "set",
    "rm",
    "migrate",
    "lock",
    "unlock",
    "init",
    "passwd",
    "change-password",
    "recovery",
    "daemon",
    "export",
    "import",
    "machine",
    "workspace",
    "sync",
    "profile",
    "hub",
];

/// Specification for executing a command or shell script inside the workspace sandbox.
#[derive(Debug, Clone)]
pub struct SandboxExecSpec {
    pub ctx: WorkspaceContext,
    /// Optional working directory (relative to workspace root or absolute inside workspace).
    pub cwd: Option<String>,
    /// Direct argv invocation (mutually exclusive with `script`).
    pub command: Vec<String>,
    /// POSIX shell script executed via `/bin/sh -c` (mutually exclusive with `command`).
    pub script: Option<String>,
    /// Extra environment variables (dangerous loader/hook variables are filtered out).
    pub env: Vec<(String, String)>,
    pub timeout_ms: u64,
    pub max_output_bytes: usize,
    /// Require an OS-level kernel sandbox (`sandbox-exec` on macOS, `bwrap` on Linux) when
    /// running in `Readonly` or `WorkspaceDev` modes.
    pub require_os_sandbox: bool,
    /// If true, block all `git push` invocations in `WorkspaceDev` (force push is always blocked).
    pub block_git_push: bool,
}

impl SandboxExecSpec {
    /// Construct a spec for direct argv execution with safe defaults.
    pub fn command(ctx: WorkspaceContext, command: Vec<String>) -> Self {
        Self {
            ctx,
            cwd: None,
            command,
            script: None,
            env: Vec::new(),
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            require_os_sandbox: default_require_os_sandbox(),
            block_git_push: false,
        }
    }

    /// Construct a spec for `/bin/sh -c <script>` execution with safe defaults.
    pub fn script(ctx: WorkspaceContext, script: impl Into<String>) -> Self {
        Self {
            ctx,
            cwd: None,
            command: Vec::new(),
            script: Some(script.into()),
            env: Vec::new(),
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            require_os_sandbox: default_require_os_sandbox(),
            block_git_push: false,
        }
    }
}

fn default_require_os_sandbox() -> bool {
    cfg!(any(target_os = "macos", target_os = "linux"))
}

/// Result of [`workspace_exec`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SandboxExecOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub truncated: bool,
    pub redacted: bool,
    pub sandbox_backend: String,
}

/// Returns true if an environment variable key is a dangerous dynamic-loader,
/// shell-startup, pager/editor, or git command-injection variable.
pub fn is_dangerous_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    if upper.starts_with("DYLD_")
        || upper.starts_with("LD_")
        || upper.starts_with("GIT_CONFIG_KEY_")
        || upper.starts_with("GIT_CONFIG_VALUE_")
    {
        return true;
    }
    DANGEROUS_ENV_KEYS.contains(&upper.as_str())
}

fn build_safe_readonly_path(canonical_root: &Path) -> String {
    SAFE_READONLY_PATH_DIRS
        .iter()
        .filter(|dir| {
            let p = Path::new(dir);
            let canon = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
            !canon.starts_with(canonical_root)
        })
        .copied()
        .collect::<Vec<_>>()
        .join(":")
}

fn sanitize_inherited_path(canonical_root: &Path) -> String {
    let mut kept = Vec::new();
    if let Some(raw) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&raw) {
            if dir.as_os_str().is_empty() || !dir.is_absolute() {
                continue;
            }
            let canon = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
            if canon.starts_with(canonical_root) {
                continue;
            }
            if let Some(s) = dir.to_str() {
                kept.push(s.to_string());
            }
        }
    }
    if kept.is_empty() {
        build_safe_readonly_path(canonical_root)
    } else {
        kept.join(":")
    }
}

/// Validate and filter caller-supplied environment bindings, dropping dangerous loader/hook
/// variables (and temporary directory overrides when sandboxed).
pub fn filter_safe_env(
    env: &[(String, String)],
    override_tmp: bool,
) -> WorkspaceResult<Vec<(String, String)>> {
    let mut out = Vec::with_capacity(env.len());
    for (k, v) in env {
        if k.is_empty() || k.contains('=') || k.contains('\0') {
            return Err(WorkspaceError::InvalidParams(format!(
                "invalid environment variable name: '{k}'"
            )));
        }
        if v.contains('\0') {
            return Err(WorkspaceError::InvalidParams(format!(
                "environment variable '{k}' value contains NUL byte"
            )));
        }
        if is_dangerous_env_key(k) {
            continue;
        }
        if override_tmp && matches!(k.to_ascii_uppercase().as_str(), "TMPDIR" | "TMP" | "TEMP") {
            continue;
        }
        out.push((k.clone(), v.clone()));
    }
    Ok(out)
}

/// RAII private temporary directory (`0o700` on Unix) automatically deleted on drop.
struct ExecTempDir {
    raw_path: PathBuf,
    canonical_path: PathBuf,
}

impl ExecTempDir {
    fn create() -> WorkspaceResult<Self> {
        let base = std::env::temp_dir();
        for _ in 0..32 {
            let candidate = base.join(format!("sm-sandbox-{}", unique_random_token()));
            let created = {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    let mut b = fs::DirBuilder::new();
                    b.mode(0o700);
                    b.create(&candidate)
                }
                #[cfg(not(unix))]
                {
                    fs::create_dir(&candidate)
                }
            };
            match created {
                Ok(()) => {
                    let canonical_path =
                        fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
                    return Ok(Self {
                        raw_path: candidate,
                        canonical_path,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(WorkspaceError::Io(format!(
                        "failed to create sandbox temp dir: {e}"
                    )))
                }
            }
        }
        Err(WorkspaceError::Io(
            "failed to allocate unique sandbox temp dir".into(),
        ))
    }

    fn canonical_path(&self) -> &Path {
        &self.canonical_path
    }
}

impl Drop for ExecTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.raw_path);
    }
}

/// Validate execution specification inputs and static command policies (Layers 1 & 2).
///
/// Returns `(canonical_workspace_root, canonical_cwd, program, args)`.
pub fn validate_exec_spec(
    spec: &SandboxExecSpec,
) -> WorkspaceResult<(PathBuf, PathBuf, String, Vec<String>)> {
    let has_cmd = !spec.command.is_empty();
    let has_script = spec.script.is_some();
    if has_cmd == has_script {
        return Err(WorkspaceError::InvalidParams(
            "provide exactly one of `command` or `script`".into(),
        ));
    }

    let canonical_root = canonicalize_workspace_root(&spec.ctx)?;
    let canonical_cwd = match &spec.cwd {
        Some(cwd_raw) if !cwd_raw.trim().is_empty() => {
            let resolved = resolve_workspace_path(&spec.ctx, cwd_raw, AccessKind::Read, true)?;
            let meta = fs::metadata(&resolved.resolved_path)?;
            if !meta.is_dir() {
                return Err(WorkspaceError::InvalidParams(format!(
                    "cwd '{}' is not a directory",
                    cwd_raw
                )));
            }
            resolved.resolved_path
        }
        _ => canonical_root.clone(),
    };

    if has_cmd {
        if spec.command[0].trim().is_empty() {
            return Err(WorkspaceError::InvalidParams(
                "command[0] must not be empty".into(),
            ));
        }
        for arg in &spec.command {
            if arg.contains('\0') {
                return Err(WorkspaceError::InvalidParams(
                    "command argument contains NUL byte".into(),
                ));
            }
        }
    } else if let Some(script) = &spec.script {
        if script.trim().is_empty() {
            return Err(WorkspaceError::InvalidParams(
                "script must not be empty".into(),
            ));
        }
        if script.contains('\0') {
            return Err(WorkspaceError::InvalidParams(
                "script contains NUL byte".into(),
            ));
        }
    }

    // Layer 1 & Layer 2 policy checks.
    match spec.ctx.mode {
        SandboxMode::Readonly => {
            if spec.script.is_some() {
                return Err(WorkspaceError::PolicyDenied(
                    "readonly mode does not allow shell scripts; use command argv".into(),
                ));
            }
            validate_readonly_command(&spec.ctx, &canonical_root, &canonical_cwd, &spec.command)?;
        }
        SandboxMode::WorkspaceDev => {
            if let Some(script) = &spec.script {
                validate_dev_script(script, spec.block_git_push)?;
            } else {
                validate_dev_argv(&spec.command, spec.block_git_push)?;
            }
        }
        SandboxMode::Full => {}
    }

    let (program, args) = if let Some(script) = &spec.script {
        (
            "/bin/sh".to_string(),
            vec!["-c".to_string(), script.clone()],
        )
    } else {
        (spec.command[0].clone(), spec.command[1..].to_vec())
    };

    Ok((canonical_root, canonical_cwd, program, args))
}

/// Execute a command or shell script inside the workspace with layered policy enforcement,
/// OS-level kernel write isolation (Seatbelt on macOS, Bubblewrap on Linux), timeout,
/// and secret redaction.
pub async fn workspace_exec(spec: SandboxExecSpec) -> WorkspaceResult<SandboxExecOutput> {
    let (canonical_root, canonical_cwd, program, args) = validate_exec_spec(&spec)?;
    let use_sandbox = matches!(
        spec.ctx.mode,
        SandboxMode::Readonly | SandboxMode::WorkspaceDev
    );
    let safe_env = filter_safe_env(&spec.env, use_sandbox)?;
    let exec_tmp = ExecTempDir::create()?;
    let sensitive_dirs = collect_sensitive_dirs(&spec.ctx);
    let dev_paths = prepare_sandbox_dev_paths(
        &spec.ctx,
        &safe_env,
        &canonical_root,
        exec_tmp.canonical_path(),
        &sensitive_dirs,
    )?;

    let (mut cmd, sandbox_backend) = build_sandboxed_command(
        &spec,
        &canonical_root,
        &canonical_cwd,
        exec_tmp.canonical_path(),
        &sensitive_dirs,
        &dev_paths,
        &program,
        &args,
    )?;

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    // Scrub dangerous loader / shell-hook / git-config / pager env vars inherited from parent.
    for key in DANGEROUS_ENV_KEYS {
        if *key != "PATH" {
            cmd.env_remove(key);
        }
    }
    for (k, _) in std::env::vars_os() {
        let s = k.to_string_lossy();
        let upper = s.to_ascii_uppercase();
        if upper.starts_with("DYLD_")
            || upper.starts_with("LD_")
            || upper.starts_with("GIT_CONFIG_KEY_")
            || upper.starts_with("GIT_CONFIG_VALUE_")
        {
            cmd.env_remove(&k);
        }
    }

    // Inject isolated build-cache env defaults in `WorkspaceDev` before caller `safe_env`
    // so callers can still override any cache variable explicitly.
    if spec.ctx.mode == SandboxMode::WorkspaceDev {
        if let Some(ref cache_root) = dev_paths.cache_root {
            for (env_key, subdir) in BUILD_CACHE_SUBDIRS {
                cmd.env(env_key, cache_root.join(subdir));
            }
        }
    }

    // Apply caller-supplied safe env vars.
    for (k, v) in &safe_env {
        cmd.env(k, v);
    }

    // Pin or sanitize PATH so workspace-planted executables cannot hijack commands.
    match spec.ctx.mode {
        SandboxMode::Readonly => {
            cmd.env("PATH", build_safe_readonly_path(&canonical_root))
                .env("PAGER", "cat")
                .env("GIT_PAGER", "cat")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_TERMINAL_PROMPT", "0");
        }
        SandboxMode::WorkspaceDev => {
            cmd.env("PATH", sanitize_inherited_path(&canonical_root));
        }
        SandboxMode::Full => {}
    }

    // Force isolated per-execution temp dir for child process.
    let tmp_str = exec_tmp.canonical_path();
    cmd.env("TMPDIR", tmp_str)
        .env("TMP", tmp_str)
        .env("TEMP", tmp_str);

    let mut child = cmd.spawn().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => {
            WorkspaceError::NotFound(format!("failed to spawn command '{program}': {e}"))
        }
        _ => WorkspaceError::Io(format!("failed to spawn command '{program}': {e}")),
    })?;

    let mut stdout_pipe = child.stdout.take().expect("stdout piped");
    let mut stderr_pipe = child.stderr.take().expect("stderr piped");
    let max_bytes = if spec.max_output_bytes == 0 {
        DEFAULT_MAX_OUTPUT_BYTES
    } else {
        spec.max_output_bytes
    };

    let out_task = tokio::spawn(async move { read_capped(&mut stdout_pipe, max_bytes).await });
    let err_task = tokio::spawn(async move { read_capped(&mut stderr_pipe, max_bytes).await });

    let timeout_ms = spec.timeout_ms.max(1);
    let wait_res = timeout(Duration::from_millis(timeout_ms), child.wait()).await;

    let (exit_code, timed_out, raw_stdout, out_trunc, raw_stderr, err_trunc) = match wait_res {
        Ok(Ok(status)) => {
            let (so, st) = join_read_task(out_task, false).await?;
            let (se, et) = join_read_task(err_task, false).await?;
            (status.code(), false, so, st, se, et)
        }
        Ok(Err(e)) => {
            out_task.abort();
            err_task.abort();
            return Err(WorkspaceError::Io(format!("wait failed: {e}")));
        }
        Err(_elapsed) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let (so, st) = join_read_task(out_task, true).await.unwrap_or_default();
            let (se, et) = join_read_task(err_task, true).await.unwrap_or_default();
            (None, true, so, st, se, et)
        }
    };

    // Keep exec_tmp alive until after process exit; it cleans up automatically on return.
    drop(exec_tmp);

    let (stdout, out_redacted) = redact_bytes(&raw_stdout, &spec.ctx.secrets_to_redact);
    let (stderr, err_redacted) = redact_bytes(&raw_stderr, &spec.ctx.secrets_to_redact);

    Ok(SandboxExecOutput {
        exit_code,
        stdout,
        stderr,
        timed_out,
        truncated: out_trunc || err_trunc,
        redacted: out_redacted || err_redacted,
        sandbox_backend: sandbox_backend.to_string(),
    })
}

async fn read_capped<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut truncated = false;
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        let remain = max_bytes.saturating_sub(buf.len());
        if remain == 0 {
            truncated = true;
            continue;
        }
        if n > remain {
            buf.extend_from_slice(&chunk[..remain]);
            truncated = true;
        } else {
            buf.extend_from_slice(&chunk[..n]);
        }
    }
    Ok((buf, truncated))
}

async fn join_read_task(
    mut handle: tokio::task::JoinHandle<std::io::Result<(Vec<u8>, bool)>>,
    short_timeout: bool,
) -> WorkspaceResult<(Vec<u8>, bool)> {
    if short_timeout {
        match timeout(Duration::from_millis(250), &mut handle).await {
            Ok(Ok(Ok(pair))) => Ok(pair),
            _ => {
                handle.abort();
                Ok((Vec::new(), false))
            }
        }
    } else {
        handle
            .await
            .map_err(|e| WorkspaceError::Io(format!("output reader join failed: {e}")))?
            .map_err(WorkspaceError::from)
    }
}

fn paths_overlap_any(path: &Path, others: &[PathBuf]) -> bool {
    others
        .iter()
        .any(|other| path.starts_with(other) || other.starts_with(path))
}

fn current_cache_owner_tag(canonical_exec_tmp: &Path) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = fs::metadata(canonical_exec_tmp) {
            return meta.uid().to_string();
        }
        "0".to_string()
    }
    #[cfg(not(unix))]
    {
        let _ = canonical_exec_tmp;
        let raw = std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_else(|_| "user".to_string());
        let clean: String = raw
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(32)
            .collect();
        if clean.is_empty() {
            "user".to_string()
        } else {
            clean
        }
    }
}

fn workspace_cache_hash_prefix(canonical_root: &Path) -> String {
    let digest = crate::workspace_fs::sha256_hex(canonical_root.as_os_str().as_encoded_bytes());
    digest[..16].to_string()
}

fn try_init_verified_cache_root(
    candidate: &Path,
    canonical_root: &Path,
    sensitive_dirs: &[PathBuf],
) -> std::result::Result<PathBuf, String> {
    let pfs = sm_core::private_fs();
    if let Ok(meta) = fs::symlink_metadata(candidate) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(format!(
                "cache root '{}' is a symlink or non-directory",
                candidate.display()
            ));
        }
    }
    pfs.ensure_private_dir(candidate)
        .map_err(|e| format!("ensure_private_dir failed: {e}"))?;
    pfs.validate_private_dir(candidate)
        .map_err(|e| format!("validate_private_dir failed: {e}"))?;

    let canon = fs::canonicalize(candidate).map_err(|e| format!("canonicalize failed: {e}"))?;
    if canon == Path::new("/")
        || canonical_root.starts_with(&canon)
        || paths_overlap_any(&canon, sensitive_dirs)
    {
        return Err(format!(
            "cache root '{}' overlaps root, workspace ancestor, or sensitive directory",
            canon.display()
        ));
    }

    for &(_, subdir) in BUILD_CACHE_SUBDIRS {
        let sub_path = canon.join(subdir);
        if let Ok(meta) = fs::symlink_metadata(&sub_path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "cache subdir '{}' is a symlink or non-directory",
                    sub_path.display()
                ));
            }
        }
        pfs.ensure_private_dir(&sub_path)
            .map_err(|e| format!("ensure_private_dir({subdir}) failed: {e}"))?;
        pfs.validate_private_dir(&sub_path)
            .map_err(|e| format!("validate_private_dir({subdir}) failed: {e}"))?;
        let canon_sub = fs::canonicalize(&sub_path)
            .map_err(|e| format!("canonicalize({subdir}) failed: {e}"))?;
        if !canon_sub.starts_with(&canon) {
            return Err(format!(
                "cache subdir '{}' escaped cache root",
                sub_path.display()
            ));
        }
    }

    Ok(canon)
}

fn prepare_workspace_dev_cache(
    canonical_root: &Path,
    canonical_exec_tmp: &Path,
    sensitive_dirs: &[PathBuf],
) -> WorkspaceResult<PathBuf> {
    let owner_tag = current_cache_owner_tag(canonical_exec_tmp);
    let ws_hash = workspace_cache_hash_prefix(canonical_root);
    let persistent_candidate =
        std::env::temp_dir().join(format!("sm-ws-cache-{owner_tag}-{ws_hash}"));

    match try_init_verified_cache_root(&persistent_candidate, canonical_root, sensitive_dirs) {
        Ok(canon) => Ok(canon),
        Err(reason) => {
            tracing::warn!(
                path = %persistent_candidate.display(),
                error = %reason,
                "persistent workspace build cache verification failed; falling back to per-exec cache"
            );
            let fallback = canonical_exec_tmp.join("cache");
            try_init_verified_cache_root(&fallback, canonical_root, sensitive_dirs).map_err(|e| {
                WorkspaceError::Io(format!("failed to initialize fallback sandbox cache: {e}"))
            })
        }
    }
}

fn resolve_cargo_home(
    ctx: &WorkspaceContext,
    safe_env: &[(String, String)],
    canonical_root: &Path,
    sensitive_dirs: &[PathBuf],
) -> Option<PathBuf> {
    let explicit_env_cargo = safe_env
        .iter()
        .rev()
        .find(|(k, v)| k == "CARGO_HOME" && !v.trim().is_empty())
        .map(|(_, v)| PathBuf::from(v));

    let raw_candidate = if let Some(p) = explicit_env_cargo {
        p
    } else {
        let system_home = sm_core::platform::platform_paths().home_dir().ok();
        let has_overridden_user_home = match (&ctx.user_home, &system_home) {
            (Some(explicit), Some(sys)) if !explicit.as_os_str().is_empty() => explicit != sys,
            (Some(explicit), None) if !explicit.as_os_str().is_empty() => true,
            _ => false,
        };
        if has_overridden_user_home {
            ctx.user_home.as_ref()?.join(".cargo")
        } else if let Some(env_cargo) = std::env::var_os("CARGO_HOME") {
            if !env_cargo.is_empty() {
                PathBuf::from(env_cargo)
            } else {
                effective_user_home(ctx)?.join(".cargo")
            }
        } else {
            effective_user_home(ctx)?.join(".cargo")
        }
    };

    let meta = fs::metadata(&raw_candidate).ok()?;
    if !meta.is_dir() {
        return None;
    }
    let canon = fs::canonicalize(&raw_candidate).ok()?;
    if canon == Path::new("/")
        || canonical_root.starts_with(&canon)
        || paths_overlap_any(&canon, sensitive_dirs)
    {
        return None;
    }
    if let Some(home) = effective_user_home(ctx) {
        let canon_home = fs::canonicalize(&home).unwrap_or(home);
        if canon == canon_home {
            return None;
        }
    }
    Some(canon)
}

fn prepare_sandbox_dev_paths(
    ctx: &WorkspaceContext,
    safe_env: &[(String, String)],
    canonical_root: &Path,
    canonical_exec_tmp: &Path,
    sensitive_dirs: &[PathBuf],
) -> WorkspaceResult<SandboxDevPaths> {
    match ctx.mode {
        SandboxMode::WorkspaceDev => {
            let cache_root =
                prepare_workspace_dev_cache(canonical_root, canonical_exec_tmp, sensitive_dirs)?;
            let cargo_home = resolve_cargo_home(ctx, safe_env, canonical_root, sensitive_dirs);
            Ok(SandboxDevPaths {
                cache_root: Some(cache_root),
                cargo_home,
            })
        }
        SandboxMode::Readonly => {
            let cargo_home = resolve_cargo_home(ctx, safe_env, canonical_root, sensitive_dirs);
            Ok(SandboxDevPaths {
                cache_root: None,
                cargo_home,
            })
        }
        SandboxMode::Full => Ok(SandboxDevPaths::default()),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_sandboxed_command(
    spec: &SandboxExecSpec,
    canonical_root: &Path,
    canonical_cwd: &Path,
    canonical_exec_tmp: &Path,
    sensitive_dirs: &[PathBuf],
    dev_paths: &SandboxDevPaths,
    program: &str,
    args: &[String],
) -> WorkspaceResult<(Command, &'static str)> {
    if spec.ctx.mode == SandboxMode::Full {
        let mut cmd = Command::new(program);
        cmd.args(args).current_dir(canonical_cwd);
        return Ok((cmd, SANDBOX_BACKEND_FULL_UNRESTRICTED));
    }

    #[cfg(target_os = "macos")]
    {
        let sandbox_exec = Path::new(MACOS_SANDBOX_EXEC_PATH);
        if is_executable_file(sandbox_exec) {
            let profile = build_macos_sbpl_profile_with_dev_paths(
                spec.ctx.mode,
                canonical_root,
                canonical_exec_tmp,
                sensitive_dirs,
                dev_paths,
            )?;
            let mut cmd = Command::new(sandbox_exec);
            cmd.arg("-p")
                .arg(profile)
                .arg("--")
                .arg(program)
                .args(args)
                .current_dir(canonical_cwd);
            return Ok((cmd, SANDBOX_BACKEND_MACOS_SEATBELT));
        }
        if spec.require_os_sandbox {
            return Err(WorkspaceError::PolicyDenied(format!(
                "macOS kernel sandbox ({MACOS_SANDBOX_EXEC_PATH}) is unavailable and require_os_sandbox is true"
            )));
        }
        let mut cmd = Command::new(program);
        cmd.args(args).current_dir(canonical_cwd);
        Ok((cmd, SANDBOX_BACKEND_POLICY_ONLY))
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(bwrap_bin) = find_executable_in_path("bwrap") {
            let bwrap_args = build_linux_bwrap_args_with_dev_paths(
                spec.ctx.mode,
                canonical_root,
                canonical_cwd,
                canonical_exec_tmp,
                sensitive_dirs,
                dev_paths,
                program,
                args,
            )?;
            let mut cmd = Command::new(bwrap_bin);
            cmd.args(bwrap_args);
            return Ok((cmd, SANDBOX_BACKEND_LINUX_BWRAP));
        }
        if spec.require_os_sandbox {
            return Err(WorkspaceError::PolicyDenied(
                "Linux OS sandbox (`bwrap`) is unavailable and require_os_sandbox is true".into(),
            ));
        }
        let mut cmd = Command::new(program);
        cmd.args(args).current_dir(canonical_cwd);
        Ok((cmd, SANDBOX_BACKEND_POLICY_ONLY))
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (
            canonical_root,
            canonical_exec_tmp,
            sensitive_dirs,
            dev_paths,
        );
        if spec.require_os_sandbox {
            return Err(WorkspaceError::PolicyDenied(
                "OS-level kernel sandbox is not supported on this platform and require_os_sandbox is true".into(),
            ));
        }
        let mut cmd = Command::new(program);
        cmd.args(args).current_dir(canonical_cwd);
        Ok((cmd, SANDBOX_BACKEND_POLICY_ONLY))
    }
}

/// Escape a path string for inclusion inside a Seatbelt SBPL double-quoted literal.
pub fn escape_sbpl_string(path: &Path) -> WorkspaceResult<String> {
    let s = path
        .to_str()
        .ok_or_else(|| WorkspaceError::InvalidParams("sandbox path must be valid UTF-8".into()))?;
    if s.contains('\0') || s.contains('\n') || s.contains('\r') {
        return Err(WorkspaceError::InvalidParams(
            "sandbox path contains disallowed control characters".into(),
        ));
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    Ok(out)
}

/// Escape a path as a case-insensitive POSIX ERE literal for inclusion inside a Seatbelt
/// `(regex #"...")` predicate.
///
/// macOS Seatbelt uses POSIX ERE (which does NOT support Perl `(?i)`), so ASCII letters are
/// expanded to `[aA]` character classes to block APFS case-insensitive path bypasses.
/// Inside SBPL `#"..."` regex literals, backslashes are passed directly to the regex engine
/// (so `.` becomes `\.`, NOT `\\.`), while `"` is escaped as `\"`.
fn escape_sbpl_ere_ci(path: &Path) -> WorkspaceResult<String> {
    let s = path
        .to_str()
        .ok_or_else(|| WorkspaceError::InvalidParams("sandbox path must be valid UTF-8".into()))?;
    if s.contains('\0') || s.contains('\n') || s.contains('\r') {
        return Err(WorkspaceError::InvalidParams(
            "sandbox path contains disallowed control characters".into(),
        ));
    }
    let mut ere = String::with_capacity(s.len() * 2);
    for ch in s.chars() {
        if ch.is_ascii_alphabetic() {
            ere.push('[');
            ere.push(ch.to_ascii_lowercase());
            ere.push(ch.to_ascii_uppercase());
            ere.push(']');
        } else if ch == '"' {
            ere.push_str("\\\"");
        } else if matches!(
            ch,
            '\\' | '.' | '^' | '$' | '|' | '?' | '*' | '+' | '(' | ')' | '[' | ']' | '{' | '}'
        ) {
            ere.push('\\');
            ere.push(ch);
        } else {
            ere.push(ch);
        }
    }
    Ok(ere)
}

/// Build a macOS Seatbelt SBPL profile enforcing write isolation and sensitive-directory hiding.
///
/// All paths passed in MUST already be canonicalized so `/var` -> `/private/var` and
/// `/tmp` -> `/private/tmp` resolve cleanly under Seatbelt.
pub fn build_macos_sbpl_profile(
    mode: SandboxMode,
    canonical_workspace: &Path,
    canonical_exec_tmp: &Path,
    sensitive_dirs: &[PathBuf],
) -> WorkspaceResult<String> {
    build_macos_sbpl_profile_with_dev_paths(
        mode,
        canonical_workspace,
        canonical_exec_tmp,
        sensitive_dirs,
        &SandboxDevPaths::default(),
    )
}

fn build_macos_sbpl_profile_with_dev_paths(
    mode: SandboxMode,
    canonical_workspace: &Path,
    canonical_exec_tmp: &Path,
    sensitive_dirs: &[PathBuf],
    dev_paths: &SandboxDevPaths,
) -> WorkspaceResult<String> {
    let ws_esc = escape_sbpl_string(canonical_workspace)?;
    let ws_ere_ci = escape_sbpl_ere_ci(canonical_workspace)?;
    let tmp_esc = escape_sbpl_string(canonical_exec_tmp)?;
    let git_dir_esc = escape_sbpl_string(&canonical_workspace.join(".git"))?;
    let git_hooks_esc = escape_sbpl_string(&canonical_workspace.join(".git/hooks"))?;
    let git_config_esc = escape_sbpl_string(&canonical_workspace.join(".git/config"))?;

    let mut sbpl = String::new();
    sbpl.push_str("(version 1)\n");
    sbpl.push_str("(allow default)\n");
    sbpl.push_str("(deny file-write*)\n");

    if mode == SandboxMode::WorkspaceDev {
        sbpl.push_str(&format!("(allow file-write* (subpath \"{ws_esc}\"))\n"));
        // Last-match wins in Seatbelt: re-deny `.git` unlink/rename and `.git/hooks`,
        // `.git/config*`, `.git/info/attributes`, `.git/modules/**/(hooks|config*)` writes
        // case-insensitively (POSIX ERE character classes) so APFS case variants or `mv .git`
        // cannot bypass host git hook protection while keeping normal `git status/add/commit`.
        sbpl.push_str(&format!(
            "(deny file-write* (subpath \"{git_hooks_esc}\") (literal \"{git_hooks_esc}\") (literal \"{git_config_esc}\") (literal \"{git_dir_esc}\") (regex #\"^{ws_ere_ci}(/.*)?/\\.[gG][iI][tT]$\") (regex #\"^{ws_ere_ci}(/.*)?/\\.[gG][iI][tT]/([hH][oO][oO][kK][sS](/.*)?|[cC][oO][nN][fF][iI][gG]([./].*)?|[iI][nN][fF][oO]/[aA][tT][tT][rR][iI][bB][uU][tT][eE][sS]|[mM][oO][dD][uU][lL][eE][sS](/.*)?/([hH][oO][oO][kK][sS](/.*)?|[cC][oO][nN][fF][iI][gG]([./].*)?))$\"))\n"
        ));
        sbpl.push_str(&format!(
            "(deny file-write-unlink (literal \"{git_dir_esc}\") (regex #\"^{ws_ere_ci}(/.*)?/\\.[gG][iI][tT]$\"))\n"
        ));
        // Also deny modifying/renaming sensitive files inside the workspace so `mv .env safe.txt` cannot bypass read blocks.
        sbpl.push_str(&format!(
            "(deny file-write* (regex #\"^{ws_ere_ci}/(.*/)?\\.[eE][nN][vV](\\.[^/]+)?$\") (regex #\"^{ws_ere_ci}/.*\\.([pP][eE][mM]|[kK][eE][yY]|[pP]12|[pP][fF][xX]|[kK][dD][bB][xX]|[sS][mM][pP][kK][gG])$\") (regex #\"^{ws_ere_ci}/(.*/)?[iI][dD]_([rR][sS][aA]|[eE][dD]25519|[eE][cC][dD][sS][aA]|[dD][sS][aA])[^/]*$\"))\n"
        ));
        sbpl.push_str(&format!(
            "(allow file-write* (regex #\"^{ws_ere_ci}/(.*/)?\\.[eE][nN][vV]\\.([eE][xX][aA][mM][pP][lL][eE]|[sS][aA][mM][pP][lL][eE]|[tT][eE][mM][pP][lL][aA][tT][eE])$\") (regex #\"^{ws_ere_ci}/(.*/)?[iI][dD]_([rR][sS][aA]|[eE][dD]25519|[eE][cC][dD][sS][aA]|[dD][sS][aA])[^/]*\\.[pP][uU][bB]$\"))\n"
        ));

        // Allow writes to the isolated persistent build cache root (physically outside `$SM_HOME`).
        if let Some(ref cache_root) = dev_paths.cache_root {
            let cache_esc = escape_sbpl_string(cache_root)?;
            sbpl.push_str(&format!("(allow file-write* (subpath \"{cache_esc}\"))\n"));
        }

        // Allow Cargo registry/git caches and package-cache lock files so `cargo check/test/build`
        // works inside Seatbelt without opening `$CARGO_HOME/bin`, `config*`, or `credentials*`.
        if let Some(ref cargo_home) = dev_paths.cargo_home {
            let reg_esc = escape_sbpl_string(&cargo_home.join("registry"))?;
            let git_esc = escape_sbpl_string(&cargo_home.join("git"))?;
            let pkg_cache_esc = escape_sbpl_string(&cargo_home.join(".package-cache"))?;
            let pkg_cache_mut_esc = escape_sbpl_string(&cargo_home.join(".package-cache-mutate"))?;
            sbpl.push_str(&format!(
                "(allow file-write* (subpath \"{reg_esc}\") (subpath \"{git_esc}\") (literal \"{pkg_cache_esc}\") (literal \"{pkg_cache_mut_esc}\"))\n"
            ));
        }
    }

    sbpl.push_str(&format!(
        "(allow file-write* (subpath \"{tmp_esc}\") (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/tty\") (literal \"/dev/dtracehelper\"))\n"
    ));

    // Block sensitive secret files from kernel reads (case-insensitive POSIX ERE),
    // exempting safe `.env.(example|sample|template)` and `id_*.pub` templates.
    // Note: `*.pem`/`*.key` are scoped to the workspace so system TLS CA bundles remain readable.
    sbpl.push_str(&format!(
        "(deny file-read* (regex #\"/\\.[eE][nN][vV](\\.[^/]+)?$\") (regex #\"\\.([pP]12|[pP][fF][xX]|[kK][dD][bB][xX]|[sS][mM][pP][kK][gG])$\") (regex #\"/[iI][dD]_([rR][sS][aA]|[eE][dD]25519|[eE][cC][dD][sS][aA]|[dD][sS][aA])[^/]*$\") (regex #\"^{ws_ere_ci}/.*\\.([pP][eE][mM]|[kK][eE][yY])$\"))\n"
    ));
    sbpl.push_str(
        "(allow file-read* (regex #\"/\\.[eE][nN][vV]\\.([eE][xX][aA][mM][pP][lL][eE]|[sS][aA][mM][pP][lL][eE]|[tT][eE][mM][pP][lL][aA][tT][eE])$\") (regex #\"/[iI][dD]_([rR][sS][aA]|[eE][dD]25519|[eE][cC][dD][sS][aA]|[dD][sS][aA])[^/]*\\.[pP][uU][bB]$\"))\n",
    );

    // Explicitly harden Cargo home against binary/config hijacking and crates.io token theft
    // (placed after all `allow` rules, using case-insensitive POSIX ERE for APFS).
    if let Some(ref cargo_home) = dev_paths.cargo_home {
        let cargo_ere_ci = escape_sbpl_ere_ci(cargo_home)?;
        let bin_esc = escape_sbpl_string(&cargo_home.join("bin"))?;
        let cfg_esc = escape_sbpl_string(&cargo_home.join("config"))?;
        let cfg_toml_esc = escape_sbpl_string(&cargo_home.join("config.toml"))?;
        let cred_esc = escape_sbpl_string(&cargo_home.join("credentials"))?;
        let cred_toml_esc = escape_sbpl_string(&cargo_home.join("credentials.toml"))?;
        sbpl.push_str(&format!(
            "(deny file-write* (subpath \"{bin_esc}\") (literal \"{bin_esc}\") (literal \"{cfg_esc}\") (literal \"{cfg_toml_esc}\") (literal \"{cred_esc}\") (literal \"{cred_toml_esc}\") (regex #\"^{cargo_ere_ci}/[bB][iI][nN](/.*)?$\") (regex #\"^{cargo_ere_ci}/[cC][oO][nN][fF][iI][gG](\\.[tT][oO][mM][lL])?$\") (regex #\"^{cargo_ere_ci}/[cC][rR][eE][dD][eE][nN][tT][iI][aA][lL][sS](\\.[tT][oO][mM][lL])?$\"))\n"
        ));
        sbpl.push_str(&format!(
            "(deny file-read* (literal \"{cred_esc}\") (literal \"{cred_toml_esc}\") (regex #\"^{cargo_ere_ci}/[cC][rR][eE][dD][eE][nN][tT][iI][aA][lL][sS](\\.[tT][oO][mM][lL])?$\"))\n"
        ));
    }

    // Block sensitive directories from both reads and writes at the kernel layer (placed last for highest precedence).
    let mut unique_sensitive = Vec::new();
    let mut seen = HashSet::new();
    for dir in sensitive_dirs {
        // Never emit a rule that accidentally blocks the workspace root itself or `/`.
        if dir == Path::new("/") || canonical_workspace.starts_with(dir) {
            continue;
        }
        let esc = escape_sbpl_string(dir)?;
        if seen.insert(esc.clone()) {
            unique_sensitive.push(esc);
        }
    }

    if !unique_sensitive.is_empty() {
        let subpaths = unique_sensitive
            .iter()
            .map(|p| format!("(subpath \"{p}\")"))
            .collect::<Vec<_>>()
            .join(" ");
        sbpl.push_str(&format!("(deny file-read* {subpaths})\n"));
        sbpl.push_str(&format!("(deny file-write* {subpaths})\n"));
    }

    Ok(sbpl)
}

/// Build Linux Bubblewrap (`bwrap`) arguments enforcing root read-only mount, workspace write
/// isolation, `.git/hooks` & `.git/config` read-only protection, and sensitive-dir tmpfs masking.
pub fn build_linux_bwrap_args(
    mode: SandboxMode,
    canonical_workspace: &Path,
    canonical_cwd: &Path,
    canonical_exec_tmp: &Path,
    sensitive_dirs: &[PathBuf],
    program: &str,
    args: &[String],
) -> WorkspaceResult<Vec<String>> {
    build_linux_bwrap_args_with_dev_paths(
        mode,
        canonical_workspace,
        canonical_cwd,
        canonical_exec_tmp,
        sensitive_dirs,
        &SandboxDevPaths::default(),
        program,
        args,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_linux_bwrap_args_with_dev_paths(
    mode: SandboxMode,
    canonical_workspace: &Path,
    canonical_cwd: &Path,
    canonical_exec_tmp: &Path,
    sensitive_dirs: &[PathBuf],
    dev_paths: &SandboxDevPaths,
    program: &str,
    args: &[String],
) -> WorkspaceResult<Vec<String>> {
    let ws = path_to_utf8(canonical_workspace)?;
    let cwd = path_to_utf8(canonical_cwd)?;
    let exec_tmp = path_to_utf8(canonical_exec_tmp)?;

    let mut out = vec![
        "--die-with-parent".to_string(),
        "--ro-bind".to_string(),
        "/".to_string(),
        "/".to_string(),
        "--dev".to_string(),
        "/dev".to_string(),
        "--proc".to_string(),
        "/proc".to_string(),
    ];

    // Mount the isolated /tmp first so it cannot hide a workspace under /tmp.
    out.extend(["--bind".into(), exec_tmp.clone(), "/tmp".into()]);
    if exec_tmp != "/tmp" {
        out.extend(["--bind".into(), exec_tmp.clone(), exec_tmp]);
    }

    match mode {
        SandboxMode::WorkspaceDev => {
            out.extend(["--bind".into(), ws.clone(), ws.clone()]);
            let git_dir = canonical_workspace.join(".git");
            let git_hooks = git_dir.join("hooks");
            if git_hooks.exists() {
                let p = path_to_utf8(&git_hooks)?;
                out.extend(["--ro-bind".into(), p.clone(), p]);
            } else if git_dir.is_dir() {
                // Bind a read-only empty directory over `.git/hooks` when `.git` exists without `hooks/`.
                let empty_hooks = canonical_exec_tmp.join(".sm-ro-empty-hooks");
                let _ = fs::create_dir_all(&empty_hooks);
                if let (Ok(src), Ok(dst)) = (path_to_utf8(&empty_hooks), path_to_utf8(&git_hooks)) {
                    out.extend(["--ro-bind".into(), src, dst]);
                }
            }
            let git_config = git_dir.join("config");
            if git_config.exists() {
                let p = path_to_utf8(&git_config)?;
                out.extend(["--ro-bind".into(), p.clone(), p]);
            }
            let git_attrs = git_dir.join("info/attributes");
            if git_attrs.exists() {
                let p = path_to_utf8(&git_attrs)?;
                out.extend(["--ro-bind".into(), p.clone(), p]);
            }
        }
        SandboxMode::Readonly => {
            out.extend(["--ro-bind".into(), ws.clone(), ws]);
        }
        SandboxMode::Full => {}
    }

    // Mask sensitive regular files inside the workspace (depth <= 2) with `/dev/null`.
    if matches!(mode, SandboxMode::WorkspaceDev | SandboxMode::Readonly) {
        let mut sensitive_files = Vec::new();
        collect_workspace_sensitive_files(canonical_workspace, 0, 2, &mut sensitive_files);
        for file_path in sensitive_files {
            if let Ok(p) = path_to_utf8(&file_path) {
                out.extend(["--ro-bind".into(), "/dev/null".into(), p]);
            }
        }
    }

    // Mount isolated persistent build cache after `/tmp` so `/tmp`-hosted cache paths are not hidden.
    if mode == SandboxMode::WorkspaceDev {
        if let Some(ref cache_root) = dev_paths.cache_root {
            let cache_str = path_to_utf8(cache_root)?;
            out.extend(["--bind".into(), cache_str.clone(), cache_str]);
        }

        // Bind-mount writable Cargo cache subpaths only (rejecting symlinks), while keeping
        // `$CARGO_HOME/bin` and `config*` explicitly read-only.
        if let Some(ref cargo_home) = dev_paths.cargo_home {
            for rel_dir in ["registry", "git"] {
                let sub = cargo_home.join(rel_dir);
                if let Ok(meta) = fs::symlink_metadata(&sub) {
                    if !meta.file_type().is_symlink() && meta.file_type().is_dir() {
                        let p = path_to_utf8(&sub)?;
                        out.extend(["--bind".into(), p.clone(), p]);
                    }
                }
            }
            for rel_file in [".package-cache", ".package-cache-mutate"] {
                let sub = cargo_home.join(rel_file);
                if let Ok(meta) = fs::symlink_metadata(&sub) {
                    if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                        let p = path_to_utf8(&sub)?;
                        out.extend(["--bind".into(), p.clone(), p]);
                    }
                }
            }
            for ro_rel in ["bin", "config", "config.toml"] {
                let sub = cargo_home.join(ro_rel);
                if fs::symlink_metadata(&sub).is_ok() {
                    let p = path_to_utf8(&sub)?;
                    out.extend(["--ro-bind".into(), p.clone(), p]);
                }
            }
        }
    }

    // Mask Cargo credentials files from reads/writes in both `WorkspaceDev` and `Readonly`.
    if matches!(mode, SandboxMode::WorkspaceDev | SandboxMode::Readonly) {
        if let Some(ref cargo_home) = dev_paths.cargo_home {
            for cred_rel in ["credentials", "credentials.toml"] {
                let sub = cargo_home.join(cred_rel);
                if let Ok(meta) = fs::symlink_metadata(&sub) {
                    if !meta.file_type().is_dir() {
                        let p = path_to_utf8(&sub)?;
                        out.extend(["--ro-bind".into(), "/dev/null".into(), p]);
                    }
                }
            }
        }
    }

    let mut seen_masked = HashSet::new();
    for dir in sensitive_dirs {
        if dir == Path::new("/") || canonical_workspace.starts_with(dir) {
            continue;
        }
        if let Ok(meta) = fs::metadata(dir) {
            if meta.is_dir() {
                let p = path_to_utf8(dir)?;
                if seen_masked.insert(p.clone()) {
                    out.extend(["--tmpfs".into(), p]);
                }
            }
        }
    }

    out.extend(["--chdir".into(), cwd, "--".into(), program.to_string()]);
    out.extend(args.iter().cloned());
    Ok(out)
}

fn collect_workspace_sensitive_files(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<PathBuf>,
) {
    if depth > max_depth || out.len() >= 128 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        if out.len() >= 128 {
            break;
        }
        let path = ent.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if meta.file_type().is_file() {
            if is_sensitive_filename(name) {
                out.push(path);
            }
        } else if meta.file_type().is_dir()
            && depth < max_depth
            && !matches!(name, ".git" | "node_modules" | "target" | ".venv" | "venv")
        {
            collect_workspace_sensitive_files(&path, depth + 1, max_depth, out);
        }
    }
}

fn path_to_utf8(path: &Path) -> WorkspaceResult<String> {
    let s = path
        .to_str()
        .ok_or_else(|| WorkspaceError::InvalidParams("sandbox path must be valid UTF-8".into()))?;
    if s.contains('\0') {
        return Err(WorkspaceError::InvalidParams(
            "sandbox path contains NUL byte".into(),
        ));
    }
    Ok(s.to_string())
}

// ============================================================================
// Layer 1 & Layer 2 Static Command Policy Enforcement
// ============================================================================

fn program_basename(prog: &str) -> String {
    Path::new(prog)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| prog.to_string())
}

fn validate_readonly_command(
    ctx: &WorkspaceContext,
    canonical_root: &Path,
    canonical_cwd: &Path,
    command: &[String],
) -> WorkspaceResult<()> {
    if command[0].contains('/') || command[0].contains('\\') {
        return Err(WorkspaceError::PolicyDenied(
            "readonly mode forbids executable paths containing '/' or '\\'; specify bare command name only"
                .into(),
        ));
    }
    let prog = program_basename(&command[0]);
    if !READONLY_ALLOWED_PROGRAMS.contains(&prog.as_str()) {
        return Err(WorkspaceError::PolicyDenied(format!(
            "program '{prog}' is not allowed in readonly mode"
        )));
    }
    let args = &command[1..];

    match prog.as_str() {
        "find" => validate_readonly_find(ctx, canonical_root, canonical_cwd, args)?,
        "git" => validate_readonly_git(ctx, canonical_root, canonical_cwd, args)?,
        "rg" => {
            validate_readonly_search_args(ctx, canonical_root, canonical_cwd, args, true)?;
        }
        "grep" => {
            validate_readonly_search_args(ctx, canonical_root, canonical_cwd, args, false)?;
        }
        "ls" | "pwd" | "stat" | "wc" | "head" | "tail" | "cat" => {
            validate_readonly_file_args(ctx, canonical_root, canonical_cwd, &prog, args)?;
        }
        _ => {
            return Err(WorkspaceError::PolicyDenied(format!(
                "program '{prog}' is not allowed in readonly mode"
            )));
        }
    }

    Ok(())
}

fn validate_readonly_find(
    ctx: &WorkspaceContext,
    canonical_root: &Path,
    canonical_cwd: &Path,
    args: &[String],
) -> WorkspaceResult<()> {
    const FORBIDDEN_FIND_FLAGS: &[&str] = &[
        "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls",
    ];
    let mut seen_expression = false;
    for arg in args {
        let lower = arg.to_ascii_lowercase();
        for forbidden in FORBIDDEN_FIND_FLAGS {
            if lower == *forbidden || lower.starts_with(&format!("{forbidden}=")) {
                return Err(WorkspaceError::PolicyDenied(format!(
                    "find flag '{arg}' is forbidden in readonly mode"
                )));
            }
        }
        if arg.starts_with('-') || arg == "(" || arg == ")" || arg == "!" {
            seen_expression = true;
            continue;
        }
        if !seen_expression {
            validate_readonly_path_arg(ctx, canonical_root, canonical_cwd, arg)?;
        } else {
            // Even in expression operands, reject explicit sensitive path mentions.
            check_arg_not_sensitive_literal(ctx, canonical_root, arg)?;
        }
    }
    Ok(())
}

fn validate_readonly_git(
    ctx: &WorkspaceContext,
    canonical_root: &Path,
    canonical_cwd: &Path,
    args: &[String],
) -> WorkspaceResult<()> {
    const FORBIDDEN_GIT_GLOBAL: &[&str] = &[
        "-p",
        "--paginate",
        "-c",
        "--config-env",
        "--exec-path",
        "--git-dir",
        "--work-tree",
        "--no-index",
        "--namespace",
        "--super-prefix",
        "--bare",
    ];

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        for bad in FORBIDDEN_GIT_GLOBAL {
            if a == *bad || a.starts_with(&format!("{bad}=")) {
                return Err(WorkspaceError::PolicyDenied(format!(
                    "git global flag '{a}' is forbidden in readonly mode"
                )));
            }
        }
        // Reject bundled short options containing `-p` or `-c` before subcommand (e.g. `-pc...`).
        if a.starts_with('-')
            && !a.starts_with("--")
            && a != "-C"
            && !a.starts_with("-C")
            && a.chars().skip(1).any(|c| matches!(c, 'p' | 'c'))
        {
            return Err(WorkspaceError::PolicyDenied(format!(
                "git global flag '{a}' is forbidden in readonly mode"
            )));
        }
        if a == "-C" {
            let Some(dir_arg) = args.get(i + 1) else {
                return Err(WorkspaceError::InvalidParams(
                    "git -C requires a directory argument".into(),
                ));
            };
            validate_readonly_path_arg(ctx, canonical_root, canonical_cwd, dir_arg)?;
            i += 2;
            continue;
        }
        if let Some(dir_arg) = a.strip_prefix("-C") {
            if !dir_arg.is_empty() {
                validate_readonly_path_arg(ctx, canonical_root, canonical_cwd, dir_arg)?;
                i += 1;
                continue;
            }
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }

    let Some(subcmd) = args.get(i).map(String::as_str) else {
        return Err(WorkspaceError::PolicyDenied(
            "git requires an allowed readonly subcommand".into(),
        ));
    };
    if !READONLY_ALLOWED_GIT_SUBCOMMANDS.contains(&subcmd) {
        return Err(WorkspaceError::PolicyDenied(format!(
            "git subcommand '{subcmd}' is forbidden in readonly mode"
        )));
    }

    let sub_args = &args[i + 1..];
    match subcmd {
        "branch" => {
            const FORBIDDEN_BRANCH: &[&str] = &[
                "-d",
                "-D",
                "--delete",
                "-m",
                "-M",
                "--move",
                "-c",
                "-C",
                "--copy",
                "-f",
                "--force",
                "-u",
                "--set-upstream-to",
                "--unset-upstream",
                "--edit-description",
            ];
            let mut list_like = false;
            let mut has_positional = false;
            let mut after_dd = false;
            for a in sub_args {
                if !after_dd && a == "--" {
                    after_dd = true;
                    continue;
                }
                if !after_dd && a.starts_with('-') {
                    if FORBIDDEN_BRANCH
                        .iter()
                        .any(|f| a == *f || a.starts_with(&format!("{f}=")))
                    {
                        return Err(WorkspaceError::PolicyDenied(format!(
                            "git branch flag '{a}' is forbidden in readonly mode"
                        )));
                    }
                    if matches!(
                        a.as_str(),
                        "-l" | "--list"
                            | "-a"
                            | "--all"
                            | "-r"
                            | "--remotes"
                            | "--contains"
                            | "--no-contains"
                            | "--merged"
                            | "--no-merged"
                            | "--points-at"
                            | "--show-current"
                    ) || a.starts_with("--contains=")
                        || a.starts_with("--points-at=")
                    {
                        list_like = true;
                    }
                } else {
                    has_positional = true;
                }
            }
            if has_positional && !list_like {
                return Err(WorkspaceError::PolicyDenied(
                    "creating branches via `git branch <name>` is forbidden in readonly mode"
                        .into(),
                ));
            }
        }
        "tag" => {
            const FORBIDDEN_TAG: &[&str] = &[
                "-d",
                "--delete",
                "-f",
                "--force",
                "-a",
                "--annotate",
                "-s",
                "--sign",
                "-u",
                "--local-user",
                "-m",
                "--message",
                "-F",
                "--file",
            ];
            let mut query_mode = false;
            let mut has_positional = false;
            let mut after_dd = false;
            for a in sub_args {
                if !after_dd && a == "--" {
                    after_dd = true;
                    continue;
                }
                if !after_dd && a.starts_with('-') {
                    if FORBIDDEN_TAG
                        .iter()
                        .any(|f| a == *f || a.starts_with(&format!("{f}=")))
                    {
                        return Err(WorkspaceError::PolicyDenied(format!(
                            "git tag flag '{a}' is forbidden in readonly mode"
                        )));
                    }
                    // Also check bundled short flags like `-df` or `-am`
                    if !a.starts_with("--")
                        && a.chars()
                            .skip(1)
                            .any(|c| matches!(c, 'd' | 'f' | 'a' | 's' | 'u' | 'm' | 'F'))
                    {
                        return Err(WorkspaceError::PolicyDenied(format!(
                            "git tag flag '{a}' is forbidden in readonly mode"
                        )));
                    }
                    if matches!(
                        a.as_str(),
                        "-l" | "--list"
                            | "-v"
                            | "--verify"
                            | "--contains"
                            | "--no-contains"
                            | "--merged"
                            | "--no-merged"
                            | "--points-at"
                    ) || a.starts_with("--contains=")
                        || a.starts_with("--points-at=")
                    {
                        query_mode = true;
                    }
                } else {
                    has_positional = true;
                }
            }
            if has_positional && !query_mode {
                return Err(WorkspaceError::PolicyDenied(
                    "creating tags via `git tag <name>` is forbidden in readonly mode".into(),
                ));
            }
        }
        "diff" | "log" | "show" | "grep" => {
            for a in sub_args {
                if a == "--output"
                    || a.starts_with("--output=")
                    || a == "--ext-diff"
                    || a == "--no-index"
                    || a == "--textconv"
                    || a == "-f"
                    || a.starts_with("-f") && !a.starts_with("--")
                    || a == "--file"
                    || a.starts_with("--file=")
                {
                    return Err(WorkspaceError::PolicyDenied(format!(
                        "git {subcmd} flag '{a}' is forbidden in readonly mode"
                    )));
                }
            }
        }
        _ => {}
    }

    // Reject sensitive path arguments passed to any readonly git subcommand (e.g. `git show HEAD:.env`
    // or `git diff -- .env`).
    for a in sub_args {
        check_arg_not_sensitive_literal(ctx, canonical_root, a)?;
        if let Some((_, file_part)) = a.split_once(':') {
            check_arg_not_sensitive_literal(ctx, canonical_root, file_part)?;
        }
    }
    Ok(())
}

fn validate_readonly_file_args(
    ctx: &WorkspaceContext,
    canonical_root: &Path,
    canonical_cwd: &Path,
    prog: &str,
    args: &[String],
) -> WorkspaceResult<()> {
    let mut after_dd = false;
    let mut skip_next_value = false;

    for a in args {
        if skip_next_value {
            skip_next_value = false;
            continue;
        }
        if !after_dd && a == "--" {
            after_dd = true;
            continue;
        }
        if !after_dd && a.starts_with('-') && a != "-" {
            if prog == "wc" && (a == "--files0-from" || a.starts_with("--files0-from=")) {
                return Err(WorkspaceError::PolicyDenied(
                    "wc --files0-from is forbidden in readonly mode".into(),
                ));
            }
            // Options taking a numeric/format operand rather than a file path.
            if matches!(
                (prog, a.as_str()),
                ("head", "-n" | "-c" | "--lines" | "--bytes")
                    | ("tail", "-n" | "-c" | "--lines" | "--bytes")
                    | ("stat", "-f" | "-c" | "--format" | "--printf")
                    | ("ls", "-T" | "-w" | "--color" | "--time-style")
            ) {
                skip_next_value = true;
            }
            if let Some((_, rhs)) = a.split_once('=') {
                check_arg_not_sensitive_literal(ctx, canonical_root, rhs)?;
            }
            continue;
        }
        validate_readonly_path_arg(ctx, canonical_root, canonical_cwd, a)?;
    }
    Ok(())
}

fn validate_readonly_search_args(
    ctx: &WorkspaceContext,
    canonical_root: &Path,
    canonical_cwd: &Path,
    args: &[String],
    is_rg: bool,
) -> WorkspaceResult<()> {
    let mut after_dd = false;
    let mut pattern_seen = false;
    let mut expect_value_flag: Option<&str> = None;

    for a in args {
        if let Some(flag) = expect_value_flag.take() {
            if matches!(flag, "-e" | "--regexp") {
                pattern_seen = true;
            }
            continue;
        }
        if !after_dd && a == "--" {
            after_dd = true;
            continue;
        }
        if !after_dd && a.starts_with('-') && a != "-" {
            // Block file-reading and preprocessor flags across both `grep` and `rg`.
            if a == "-f"
                || a == "--file"
                || a.starts_with("--file=")
                || a == "--pre"
                || a.starts_with("--pre=")
                || a == "--pre-glob"
                || a.starts_with("--pre-glob=")
                || a == "--ignore-file"
                || a.starts_with("--ignore-file=")
                || a == "--ignore-file-case-insensitive"
                || a == "--exclude-from"
                || a.starts_with("--exclude-from=")
                || (!a.starts_with("--") && a.chars().skip(1).any(|c| c == 'f'))
            {
                return Err(WorkspaceError::PolicyDenied(format!(
                    "search flag '{a}' is forbidden in readonly mode"
                )));
            }
            if matches!(
                a.as_str(),
                "-e" | "--regexp"
                    | "-m"
                    | "--max-count"
                    | "-A"
                    | "-B"
                    | "-C"
                    | "--after-context"
                    | "--before-context"
                    | "--context"
                    | "-g"
                    | "--glob"
                    | "-t"
                    | "--type"
                    | "-T"
                    | "--type-not"
            ) {
                expect_value_flag = Some(a.as_str());
            } else if let Some((lhs, rhs)) = a.split_once('=') {
                if matches!(lhs, "--regexp") {
                    pattern_seen = true;
                } else {
                    check_arg_not_sensitive_literal(ctx, canonical_root, rhs)?;
                }
            } else if (is_rg || a.starts_with("-e")) && a.starts_with("-e") && a.len() > 2 {
                pattern_seen = true;
            }
            continue;
        }

        if !pattern_seen {
            pattern_seen = true;
            // First positional is the search pattern, not a path.
            continue;
        }
        validate_readonly_path_arg(ctx, canonical_root, canonical_cwd, a)?;
    }
    Ok(())
}

/// Validate a file/directory path argument supplied to a `Readonly` command.
fn validate_readonly_path_arg(
    ctx: &WorkspaceContext,
    canonical_root: &Path,
    canonical_cwd: &Path,
    raw_arg: &str,
) -> WorkspaceResult<()> {
    check_arg_not_sensitive_literal(ctx, canonical_root, raw_arg)?;

    let expanded = expand_tilde_for_check(ctx, raw_arg);
    let candidate = if Path::new(&expanded).is_absolute() {
        expanded
    } else {
        // Resolve relative to `canonical_cwd` (which is already verified inside workspace).
        let joined = canonical_cwd.join(&expanded);
        joined.to_string_lossy().into_owned()
    };

    let _ = resolve_workspace_path(ctx, &candidate, AccessKind::Read, true)?;
    Ok(())
}

/// Reject any argument that literally names a sensitive file or sensitive directory
/// (even before filesystem resolution, catching e.g. `cat ~/.ssh/id_rsa` or `git show HEAD:.env`).
fn check_arg_not_sensitive_literal(
    ctx: &WorkspaceContext,
    canonical_root: &Path,
    raw_arg: &str,
) -> WorkspaceResult<()> {
    let expanded = expand_tilde_for_check(ctx, raw_arg);
    let p = Path::new(&expanded);

    if p.is_absolute() {
        if let Some(reason) = is_sensitive_path_for_access(ctx, canonical_root, p, AccessKind::Read)
        {
            return Err(WorkspaceError::PolicyDenied(reason));
        }
    }

    for seg in raw_arg.split('/') {
        if !seg.is_empty() && is_sensitive_filename(seg) {
            return Err(WorkspaceError::PolicyDenied(format!(
                "access to sensitive file '{seg}' is forbidden"
            )));
        }
    }
    Ok(())
}

fn expand_tilde_for_check(ctx: &WorkspaceContext, arg: &str) -> String {
    if arg == "~" {
        if let Some(h) = effective_user_home(ctx) {
            return h.to_string_lossy().into_owned();
        }
    } else if let Some(rest) = arg.strip_prefix("~/") {
        if let Some(h) = effective_user_home(ctx) {
            return h.join(rest).to_string_lossy().into_owned();
        }
    }
    arg.to_string()
}

/// Validate a direct `command` argv in `WorkspaceDev` mode.
fn validate_dev_argv(argv: &[String], block_git_push: bool) -> WorkspaceResult<()> {
    validate_dev_command_tokens(argv, block_git_push, 0)
}

/// Validate a POSIX shell script string in `WorkspaceDev` mode by splitting it into commands
/// (including nested `$(...)` and backtick substitutions) and inspecting every command.
fn validate_dev_script(script: &str, block_git_push: bool) -> WorkspaceResult<()> {
    validate_dev_script_depth(script, block_git_push, 0)
}

fn validate_dev_script_depth(
    script: &str,
    block_git_push: bool,
    depth: usize,
) -> WorkspaceResult<()> {
    if depth > 6 {
        return Err(WorkspaceError::PolicyDenied(
            "excessive nested shell invocation depth".into(),
        ));
    }
    let commands = split_shell_commands(script);
    for cmd_tokens in commands {
        validate_dev_command_tokens(&cmd_tokens, block_git_push, depth)?;
    }
    Ok(())
}

fn validate_dev_command_tokens(
    tokens: &[String],
    block_git_push: bool,
    depth: usize,
) -> WorkspaceResult<()> {
    if tokens.is_empty() {
        return Ok(());
    }

    // Strip leading VAR=val assignments.
    let mut idx = 0;
    while idx < tokens.len() && is_env_assignment(&tokens[idx]) {
        idx += 1;
    }
    if idx >= tokens.len() {
        return Ok(());
    }

    let raw_prog = &tokens[idx];
    let prog = program_basename(raw_prog);
    let rest = &tokens[idx + 1..];

    // Peel transparent command wrappers (`env`, `command`, `exec`, `nohup`, `time`, `nice`, `timeout`).
    if matches!(
        prog.as_str(),
        "env" | "command" | "exec" | "nohup" | "time" | "nice" | "timeout"
    ) {
        let next_start = skip_wrapper_flags(&prog, rest);
        if next_start < rest.len() {
            return validate_dev_command_tokens(&rest[next_start..], block_git_push, depth + 1);
        }
        return Ok(());
    }

    // Handle `xargs` carrying a blocked command.
    if prog == "xargs" {
        let next_start = skip_wrapper_flags("xargs", rest);
        if next_start < rest.len() {
            return validate_dev_command_tokens(&rest[next_start..], block_git_push, depth + 1);
        }
        return Ok(());
    }

    // Check blocked privilege-escalation & destructive system commands.
    if DEV_BLOCKED_PROGRAMS.contains(&prog.as_str()) || prog.starts_with("mkfs.") {
        return Err(WorkspaceError::PolicyDenied(format!(
            "command '{prog}' is forbidden in workspace-dev mode"
        )));
    }

    // Inspect nested shell invocations like `sh -c "..."`, `bash -lc "..."`.
    if matches!(
        prog.as_str(),
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash"
    ) {
        if let Some(inner_script) = extract_shell_c_script(rest) {
            validate_dev_script_depth(inner_script, block_git_push, depth + 1)?;
        }
        return Ok(());
    }

    // Destructive git rules.
    if prog == "git" {
        validate_dev_git(rest, block_git_push)?;
        return Ok(());
    }

    // Recursive `sm` secret extraction / state mutation rules.
    if prog == "sm" {
        validate_dev_sm(rest)?;
        return Ok(());
    }

    Ok(())
}

fn validate_dev_git(args: &[String], block_git_push: bool) -> WorkspaceResult<()> {
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-c" {
            if let Some(cfg) = args.get(i + 1) {
                let lower = cfg.to_ascii_lowercase();
                if lower.starts_with("core.hookspath=")
                    || lower.starts_with("core.sshcommand=")
                    || lower.starts_with("core.fsmonitor=")
                {
                    return Err(WorkspaceError::PolicyDenied(format!(
                        "git config override '{cfg}' is forbidden in workspace-dev mode"
                    )));
                }
            }
            i += 2;
            continue;
        }
        if matches!(
            a.as_str(),
            "-C" | "--git-dir" | "--work-tree" | "--namespace" | "--config-env"
        ) {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }

    let Some(subcmd) = args.get(i).map(String::as_str) else {
        return Ok(());
    };
    let sub_args = &args[i + 1..];

    match subcmd {
        "push" => {
            if block_git_push {
                return Err(WorkspaceError::PolicyDenied(
                    "git push is disabled in workspace-dev policy".into(),
                ));
            }
            let mut after_dd = false;
            for a in sub_args {
                if !after_dd && a == "--" {
                    after_dd = true;
                    continue;
                }
                if !after_dd
                    && (a == "--force"
                        || a == "-f"
                        || a == "--force-with-lease"
                        || a.starts_with("--force-with-lease=")
                        || a == "--force-if-includes"
                        || (a.starts_with('-')
                            && !a.starts_with("--")
                            && a.chars().skip(1).any(|c| c == 'f')))
                {
                    return Err(WorkspaceError::PolicyDenied(format!(
                        "destructive git push option '{a}' is forbidden in workspace-dev mode"
                    )));
                }
                // Reject forced refspec `+branch:branch` or `+HEAD:main`.
                if a.starts_with('+') && a.len() > 1 {
                    return Err(WorkspaceError::PolicyDenied(format!(
                        "forced git push refspec '{a}' is forbidden in workspace-dev mode"
                    )));
                }
            }
        }
        "reset" => {
            if sub_args.iter().any(|a| a == "--hard") {
                return Err(WorkspaceError::PolicyDenied(
                    "`git reset --hard` is forbidden in workspace-dev mode".into(),
                ));
            }
        }
        "clean" => {
            for a in sub_args {
                if a == "--force"
                    || a == "-f"
                    || (a.starts_with('-')
                        && !a.starts_with("--")
                        && a.chars().skip(1).any(|c| c == 'f'))
                {
                    return Err(WorkspaceError::PolicyDenied(format!(
                        "destructive `git clean {a}` is forbidden in workspace-dev mode"
                    )));
                }
            }
        }
        "config" => {
            return Err(WorkspaceError::PolicyDenied(
                "`git config` is forbidden in workspace-dev mode".into(),
            ));
        }
        _ => {}
    }
    Ok(())
}

fn validate_dev_sm(args: &[String]) -> WorkspaceResult<()> {
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if matches!(a.as_str(), "--home" | "--socket" | "--format") {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        if BLOCKED_SM_SUBCOMMANDS.contains(&a.as_str()) {
            return Err(WorkspaceError::PolicyDenied(format!(
                "invoking `sm {a}` inside workspace sandbox is forbidden"
            )));
        }
        break;
    }
    Ok(())
}

fn is_env_assignment(tok: &str) -> bool {
    let Some((lhs, _)) = tok.split_once('=') else {
        return false;
    };
    !lhs.is_empty()
        && lhs.chars().enumerate().all(|(i, c)| {
            (i == 0 && (c.is_ascii_alphabetic() || c == '_'))
                || (i > 0 && (c.is_ascii_alphanumeric() || c == '_'))
        })
}

fn skip_wrapper_flags(wrapper: &str, args: &[String]) -> usize {
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            return i + 1;
        }
        if wrapper == "env" && is_env_assignment(a) {
            i += 1;
            continue;
        }
        if wrapper == "env" && matches!(a.as_str(), "-u" | "--unset" | "-C" | "--chdir") {
            i += 2;
            continue;
        }
        if wrapper == "nice" && a == "-n" {
            i += 2;
            continue;
        }
        if wrapper == "timeout" {
            if a.starts_with('-') {
                if matches!(a.as_str(), "-k" | "-s" | "--kill-after" | "--signal") {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            // Skip duration operand of `timeout`.
            return i + 1;
        }
        if wrapper == "xargs" {
            if matches!(
                a.as_str(),
                "-I" | "-L" | "-n" | "-P" | "-d" | "-s" | "-E" | "-a"
            ) {
                i += 2;
                continue;
            }
            if a.starts_with('-') {
                i += 1;
                continue;
            }
            return i;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        return i;
    }
    i
}

fn extract_shell_c_script(args: &[String]) -> Option<&str> {
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            return None;
        }
        if a == "-c"
            || (a.starts_with('-') && !a.starts_with("--") && a.chars().skip(1).any(|c| c == 'c'))
        {
            return args.get(i + 1).map(String::as_str);
        }
        if !a.starts_with('-') {
            return None;
        }
        i += 1;
    }
    None
}

/// Lightweight POSIX-style shell command splitter used for static policy checks.
///
/// Splits statements across `;`, `&&`, `||`, `|`, `&`, `\n` while respecting single/double quotes
/// and backslash escapes, and also extracts commands inside `$(...)` and backtick substitutions.
fn split_shell_commands(script: &str) -> Vec<Vec<String>> {
    let mut commands = Vec::new();
    let mut current_cmd: Vec<String> = Vec::new();
    let mut current_tok = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    let chars: Vec<char> = script.chars().collect();
    let mut i = 0;

    let push_tok = |tok: &mut String, cmd: &mut Vec<String>| {
        if !tok.is_empty() {
            cmd.push(std::mem::take(tok));
        }
    };
    let push_cmd = |tok: &mut String, cmd: &mut Vec<String>, out: &mut Vec<Vec<String>>| {
        push_tok(tok, cmd);
        if !cmd.is_empty() {
            out.push(std::mem::take(cmd));
        }
    };

    while i < chars.len() {
        let ch = chars[i];

        if escaped {
            current_tok.push(ch);
            escaped = false;
            i += 1;
            continue;
        }

        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current_tok.push(ch);
            }
            i += 1;
            continue;
        }

        if ch == '\\' {
            escaped = true;
            i += 1;
            continue;
        }

        // Extract nested `$(...)` command substitutions (outside single quotes).
        if ch == '$' && i + 1 < chars.len() && chars[i + 1] == '(' {
            if let Some((inner, next_i)) = extract_paren_subst(&chars, i + 2) {
                commands.extend(split_shell_commands(&inner));
                i = next_i;
                continue;
            }
        }

        // Extract nested backtick command substitutions (outside single quotes).
        if ch == '`' {
            if let Some((inner, next_i)) = extract_backtick_subst(&chars, i + 1) {
                commands.extend(split_shell_commands(&inner));
                i = next_i;
                continue;
            }
        }

        if in_double {
            if ch == '"' {
                in_double = false;
            } else {
                current_tok.push(ch);
            }
            i += 1;
            continue;
        }

        match ch {
            '\'' => {
                in_single = true;
                i += 1;
            }
            '"' => {
                in_double = true;
                i += 1;
            }
            '#' if current_tok.is_empty() => {
                // Skip shell comment until newline.
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            ' ' | '\t' | '\r' => {
                push_tok(&mut current_tok, &mut current_cmd);
                i += 1;
            }
            ';' | '\n' | '(' | ')' => {
                push_cmd(&mut current_tok, &mut current_cmd, &mut commands);
                i += 1;
            }
            '|' | '&' => {
                push_cmd(&mut current_tok, &mut current_cmd, &mut commands);
                if i + 1 < chars.len() && chars[i + 1] == ch {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            _ => {
                current_tok.push(ch);
                i += 1;
            }
        }
    }

    push_cmd(&mut current_tok, &mut current_cmd, &mut commands);
    commands
}

fn extract_paren_subst(chars: &[char], start: usize) -> Option<(String, usize)> {
    let mut depth = 1usize;
    let mut i = start;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut inner = String::new();
    while i < chars.len() {
        let ch = chars[i];
        if escaped {
            inner.push(ch);
            escaped = false;
            i += 1;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            inner.push(ch);
            i += 1;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            inner.push(ch);
            i += 1;
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            }
            inner.push(ch);
            i += 1;
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                inner.push(ch);
            }
            '"' => {
                in_double = true;
                inner.push(ch);
            }
            '(' => {
                depth += 1;
                inner.push(ch);
            }
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((inner, i + 1));
                }
                inner.push(ch);
            }
            _ => inner.push(ch),
        }
        i += 1;
    }
    None
}

fn extract_backtick_subst(chars: &[char], start: usize) -> Option<(String, usize)> {
    let mut i = start;
    let mut escaped = false;
    let mut inner = String::new();
    while i < chars.len() {
        let ch = chars[i];
        if escaped {
            inner.push(ch);
            escaped = false;
            i += 1;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if ch == '`' {
            return Some((inner, i + 1));
        }
        inner.push(ch);
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::{SecretText, REDACTED};
    use tempfile::TempDir;

    fn setup_workspace() -> (TempDir, PathBuf, PathBuf, PathBuf, PathBuf) {
        let base = TempDir::new().unwrap();
        let ws = base.path().join("workspace");
        let outside = base.path().join("outside");
        let sm_home = base.path().join("fake_sm_home");
        let user_home = base.path().join("fake_home");
        fs::create_dir_all(ws.join(".git/hooks")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&sm_home).unwrap();
        fs::create_dir_all(user_home.join(".ssh")).unwrap();
        fs::write(
            ws.join(".git/config"),
            "[core]\n\trepositoryformatversion = 0\n",
        )
        .unwrap();
        fs::write(sm_home.join("secret.txt"), "vault-top-secret-data").unwrap();
        fs::write(user_home.join(".ssh/id_ed25519"), "fake-private-key").unwrap();
        (base, ws, outside, sm_home, user_home)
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
    fn filters_dangerous_loader_and_hook_env_vars() {
        let raw = vec![
            ("LD_PRELOAD".into(), "/tmp/evil.so".into()),
            ("DYLD_INSERT_LIBRARIES".into(), "/tmp/evil.dylib".into()),
            ("dyld_library_path".into(), "/tmp/lib".into()),
            ("BASH_ENV".into(), "/tmp/evil.sh".into()),
            ("GIT_SSH_COMMAND".into(), "sh -c evil".into()),
            ("TMPDIR".into(), "/outside/tmp".into()),
            ("SAFE_APP_ENV".into(), "production".into()),
        ];
        let filtered = filter_safe_env(&raw, true).unwrap();
        assert_eq!(filtered, vec![("SAFE_APP_ENV".into(), "production".into())]);
    }

    #[test]
    fn readonly_policy_enforces_allowlist_and_blocks_scripts_and_sensitive_paths() {
        let (_base, ws, _outside, sm_home, user_home) = setup_workspace();
        fs::write(ws.join("hello.txt"), "hi").unwrap();
        fs::write(ws.join(".env"), "SECRET=1").unwrap();
        let ctx = make_ctx(&ws, &sm_home, &user_home, SandboxMode::Readonly, &[]);

        // Shell scripts denied
        let script_res = validate_exec_spec(&SandboxExecSpec::script(ctx.clone(), "ls"));
        assert!(matches!(script_res, Err(WorkspaceError::PolicyDenied(_))));

        // Non-allowlisted programs denied
        assert!(matches!(
            validate_exec_spec(&SandboxExecSpec::command(
                ctx.clone(),
                vec!["touch".into(), "x.txt".into()]
            )),
            Err(WorkspaceError::PolicyDenied(_))
        ));
        assert!(matches!(
            validate_exec_spec(&SandboxExecSpec::command(
                ctx.clone(),
                vec!["sh".into(), "-c".into(), "echo hi > a.txt".into()]
            )),
            Err(WorkspaceError::PolicyDenied(_))
        ));

        // find -exec / -delete denied
        assert!(matches!(
            validate_exec_spec(&SandboxExecSpec::command(
                ctx.clone(),
                vec!["find".into(), ".".into(), "-delete".into()]
            )),
            Err(WorkspaceError::PolicyDenied(_))
        ));
        assert!(matches!(
            validate_exec_spec(&SandboxExecSpec::command(
                ctx.clone(),
                vec![
                    "find".into(),
                    ".".into(),
                    "-exec".into(),
                    "rm".into(),
                    "{}".into(),
                    ";".into()
                ]
            )),
            Err(WorkspaceError::PolicyDenied(_))
        ));

        // git readonly allowlist vs mutating subcommands/flags
        assert!(validate_exec_spec(&SandboxExecSpec::command(
            ctx.clone(),
            vec!["git".into(), "status".into()]
        ))
        .is_ok());
        assert!(matches!(
            validate_exec_spec(&SandboxExecSpec::command(
                ctx.clone(),
                vec!["git".into(), "commit".into(), "-m".into(), "x".into()]
            )),
            Err(WorkspaceError::PolicyDenied(_))
        ));
        assert!(matches!(
            validate_exec_spec(&SandboxExecSpec::command(
                ctx.clone(),
                vec!["git".into(), "tag".into(), "-d".into(), "v1".into()]
            )),
            Err(WorkspaceError::PolicyDenied(_))
        ));
        assert!(matches!(
            validate_exec_spec(&SandboxExecSpec::command(
                ctx.clone(),
                vec![
                    "git".into(),
                    "-c".into(),
                    "alias.status=!id".into(),
                    "status".into()
                ]
            )),
            Err(WorkspaceError::PolicyDenied(_))
        ));

        // Sensitive files blocked even for allowed `cat`
        assert!(validate_exec_spec(&SandboxExecSpec::command(
            ctx.clone(),
            vec!["cat".into(), "hello.txt".into()]
        ))
        .is_ok());
        assert!(matches!(
            validate_exec_spec(&SandboxExecSpec::command(
                ctx.clone(),
                vec!["cat".into(), ".env".into()]
            )),
            Err(WorkspaceError::PolicyDenied(_))
        ));
        assert!(matches!(
            validate_exec_spec(&SandboxExecSpec::command(
                ctx,
                vec!["cat".into(), "../outside/pwn.txt".into()]
            )),
            Err(WorkspaceError::PolicyDenied(_))
        ));
    }

    #[test]
    fn workspace_dev_policy_blocks_dangerous_commands_and_git_and_sm() {
        let (_base, ws, _outside, sm_home, user_home) = setup_workspace();
        let ctx = make_ctx(&ws, &sm_home, &user_home, SandboxMode::WorkspaceDev, &[]);

        let denied_scripts = [
            "sudo ls",
            "FOO=1 /usr/bin/sudo id",
            "echo ok && mount /dev/disk1 /mnt",
            "echo $(sm get db_pass)",
            "env sm unlock",
            "git push --force origin main",
            "git push -f origin main",
            "git push --force-with-lease origin main",
            "git push origin +main:main",
            "git reset --hard HEAD~1",
            "git clean -fdx",
            "mkfs.ext4 /dev/null",
            "dd if=/dev/zero of=foo",
            "launchctl list",
            "crontab -l",
        ];
        for s in denied_scripts {
            let res = validate_exec_spec(&SandboxExecSpec::script(ctx.clone(), s));
            assert!(
                matches!(res, Err(WorkspaceError::PolicyDenied(_))),
                "expected PolicyDenied for script `{s}`, got {res:?}"
            );
        }

        // Also blocked when wrapped in command argv `["sh", "-c", ...]`
        let wrapped = SandboxExecSpec::command(
            ctx.clone(),
            vec!["sh".into(), "-c".into(), "git reset --hard".into()],
        );
        assert!(matches!(
            validate_exec_spec(&wrapped),
            Err(WorkspaceError::PolicyDenied(_))
        ));

        // Benign dev commands allowed
        assert!(validate_exec_spec(&SandboxExecSpec::script(
            ctx.clone(),
            "echo ok > inside.txt && git status"
        ))
        .is_ok());
        assert!(validate_exec_spec(&SandboxExecSpec::command(
            ctx,
            vec!["git".into(), "push".into(), "origin".into(), "main".into()]
        ))
        .is_ok());
    }

    #[test]
    fn sbpl_escapes_special_chars_and_bwrap_args_mask_sensitive_dirs() {
        let (_base, ws, _outside, sm_home, user_home) = setup_workspace();
        let c_ws = fs::canonicalize(&ws).unwrap();
        let c_sm = fs::canonicalize(&sm_home).unwrap();
        let c_ssh = fs::canonicalize(user_home.join(".ssh")).unwrap();
        let exec_tmp = ExecTempDir::create().unwrap();

        let weird = Path::new("/tmp/a\"b\\c");
        assert_eq!(escape_sbpl_string(weird).unwrap(), r#"/tmp/a\"b\\c"#);

        let sbpl = build_macos_sbpl_profile(
            SandboxMode::WorkspaceDev,
            &c_ws,
            exec_tmp.canonical_path(),
            &[c_sm.clone(), c_ssh.clone()],
        )
        .unwrap();
        assert!(sbpl.contains("(deny file-write*)"));
        assert!(sbpl.contains(&format!(
            "(allow file-write* (subpath \"{}\"))",
            c_ws.display()
        )));
        assert!(sbpl.contains(".git/hooks"));
        assert!(sbpl.contains(".git/config"));
        assert!(sbpl.contains(&format!(
            "(deny file-read* (subpath \"{}\")",
            c_sm.display()
        )));

        let bwrap = build_linux_bwrap_args(
            SandboxMode::WorkspaceDev,
            &c_ws,
            &c_ws,
            exec_tmp.canonical_path(),
            &[c_sm.clone(), c_ssh.clone()],
            "/bin/sh",
            &["-c".into(), "echo hi".into()],
        )
        .unwrap();
        assert!(bwrap.contains(&"--ro-bind".to_string()));
        assert!(bwrap.contains(&"--tmpfs".to_string()));
        assert!(bwrap.contains(&c_sm.to_string_lossy().into_owned()));
        assert!(bwrap.contains(&"--die-with-parent".to_string()));
    }

    #[tokio::test]
    async fn exec_redacts_secrets_and_enforces_timeout() {
        let (_base, ws, _outside, sm_home, user_home) = setup_workspace();
        let secret = "api_secret_live_77777";
        let ctx = make_ctx(
            &ws,
            &sm_home,
            &user_home,
            SandboxMode::WorkspaceDev,
            &[secret],
        );

        let out = workspace_exec(SandboxExecSpec::script(
            ctx.clone(),
            format!("printf 'token={secret}\\n'"),
        ))
        .await
        .unwrap();
        assert_eq!(out.exit_code, Some(0));
        assert!(out.redacted);
        assert!(!out.stdout.contains(secret));
        assert!(out.stdout.contains(REDACTED));

        // Timeout kills process cleanly
        let mut slow = SandboxExecSpec::command(ctx.clone(), vec!["sleep".into(), "20".into()]);
        slow.timeout_ms = 200;
        let timed = workspace_exec(slow).await.unwrap();
        assert!(timed.timed_out);
        assert!(timed.exit_code.is_none());

        // Output byte cap sets truncated=true, dangerous loader env is stripped, and TMPDIR is cleaned up
        let mut spec = SandboxExecSpec::script(
            ctx,
            "printf 'TMP=%s\\nLD=%s\\nDYLD=%s\\n' \"$TMPDIR\" \"${LD_PRELOAD:-}\" \"${DYLD_INSERT_LIBRARIES:-}\"; touch \"$TMPDIR/probe.tmp\"; printf '0123456789abcdef0123456789abcdef'",
        );
        spec.env = vec![
            ("LD_PRELOAD".into(), "/tmp/bad.so".into()),
            ("DYLD_INSERT_LIBRARIES".into(), "/tmp/bad.dylib".into()),
        ];
        spec.max_output_bytes = 256;
        let res = workspace_exec(spec).await.unwrap();
        assert_eq!(res.exit_code, Some(0));
        assert!(res.stdout.contains("LD=\n"));
        assert!(res.stdout.contains("DYLD=\n"));
        let tmp_line = res
            .stdout
            .lines()
            .find(|l| l.starts_with("TMP="))
            .unwrap()
            .trim_start_matches("TMP=");
        assert!(!tmp_line.is_empty());
        assert!(
            !Path::new(tmp_line).exists(),
            "per-exec TMPDIR {tmp_line} must be automatically cleaned up after exit"
        );

        // Truncation flag triggers when output exceeds max_output_bytes
        let ctx2 = make_ctx(&ws, &sm_home, &user_home, SandboxMode::WorkspaceDev, &[]);
        let mut trunc_spec = SandboxExecSpec::script(
            ctx2,
            "printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'",
        );
        trunc_spec.max_output_bytes = 16;
        let trunc_out = workspace_exec(trunc_spec).await.unwrap();
        assert!(trunc_out.truncated);
        assert_eq!(trunc_out.stdout.len(), 16);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_seatbelt_enforces_kernel_write_and_sensitive_read_isolation() {
        let (_base, ws, outside, sm_home, user_home) = setup_workspace();
        let c_ws = fs::canonicalize(&ws).unwrap();
        let c_outside = fs::canonicalize(&outside).unwrap();
        let c_sm_home = fs::canonicalize(&sm_home).unwrap();
        let ctx = make_ctx(&ws, &sm_home, &user_home, SandboxMode::WorkspaceDev, &[]);

        // 1. Writing outside workspace is blocked by macOS kernel Seatbelt
        let pwn_file = c_outside.join("pwn.txt");
        let out_escape = workspace_exec(SandboxExecSpec::command(
            ctx.clone(),
            vec![
                "sh".into(),
                "-c".into(),
                format!("echo hacked > '{}'", pwn_file.display()),
            ],
        ))
        .await
        .unwrap();
        assert_eq!(out_escape.sandbox_backend, SANDBOX_BACKEND_MACOS_SEATBELT);
        assert_ne!(out_escape.exit_code, Some(0));
        assert!(!pwn_file.exists(), "outside file must not be created");

        // 2. Writing inside workspace succeeds
        let out_inside = workspace_exec(SandboxExecSpec::command(
            ctx.clone(),
            vec!["sh".into(), "-c".into(), "echo ok > inside.txt".into()],
        ))
        .await
        .unwrap();
        assert_eq!(out_inside.sandbox_backend, SANDBOX_BACKEND_MACOS_SEATBELT);
        assert_eq!(out_inside.exit_code, Some(0));
        assert_eq!(
            fs::read_to_string(c_ws.join("inside.txt")).unwrap().trim(),
            "ok"
        );

        // 3. Reading simulated $SM_HOME and ~/.ssh secret files is blocked by macOS kernel Seatbelt
        let sm_secret_file = c_sm_home.join("secret.txt");
        let out_sm_read = workspace_exec(SandboxExecSpec::command(
            ctx.clone(),
            vec![
                "sh".into(),
                "-c".into(),
                format!("cat '{}'", sm_secret_file.display()),
            ],
        ))
        .await
        .unwrap();
        assert_eq!(out_sm_read.sandbox_backend, SANDBOX_BACKEND_MACOS_SEATBELT);
        assert_ne!(out_sm_read.exit_code, Some(0));
        assert!(!out_sm_read.stdout.contains("vault-top-secret-data"));

        let ssh_key_file = fs::canonicalize(user_home.join(".ssh/id_ed25519")).unwrap();
        let out_ssh_read = workspace_exec(SandboxExecSpec::command(
            ctx.clone(),
            vec![
                "sh".into(),
                "-c".into(),
                format!("cat '{}'", ssh_key_file.display()),
            ],
        ))
        .await
        .unwrap();
        assert_ne!(out_ssh_read.exit_code, Some(0));
        assert!(!out_ssh_read.stdout.contains("fake-private-key"));

        // 4. Tampering with .git/hooks/pre-commit and .git/config is blocked by macOS kernel Seatbelt
        let hook_file = c_ws.join(".git/hooks/pre-commit");
        let out_hook = workspace_exec(SandboxExecSpec::command(
            ctx.clone(),
            vec![
                "sh".into(),
                "-c".into(),
                format!("echo evil > '{}'", hook_file.display()),
            ],
        ))
        .await
        .unwrap();
        assert_ne!(out_hook.exit_code, Some(0));
        assert!(
            !hook_file.exists(),
            ".git/hooks/pre-commit must not be created"
        );

        let out_git_cfg = workspace_exec(SandboxExecSpec::command(
            ctx,
            vec!["sh".into(), "-c".into(), "echo evil >> .git/config".into()],
        ))
        .await
        .unwrap();
        assert_ne!(out_git_cfg.exit_code, Some(0));
        assert!(!fs::read_to_string(c_ws.join(".git/config"))
            .unwrap()
            .contains("evil"));

        // 5. Readonly mode: both static policy AND Seatbelt kernel profile deny writing `inside.txt`
        let ro_ctx = make_ctx(&ws, &sm_home, &user_home, SandboxMode::Readonly, &[]);
        let ro_static = workspace_exec(SandboxExecSpec::command(
            ro_ctx.clone(),
            vec!["sh".into(), "-c".into(), "echo nope > ro_inside.txt".into()],
        ))
        .await;
        assert!(matches!(ro_static, Err(WorkspaceError::PolicyDenied(_))));
        assert!(!c_ws.join("ro_inside.txt").exists());

        // Directly verify the Readonly Seatbelt profile also blocks writing inside workspace at kernel level
        let exec_tmp = ExecTempDir::create().unwrap();
        let ro_sbpl = build_macos_sbpl_profile(
            SandboxMode::Readonly,
            &c_ws,
            exec_tmp.canonical_path(),
            &collect_sensitive_dirs(&ro_ctx),
        )
        .unwrap();
        let ro_kernel = Command::new(MACOS_SANDBOX_EXEC_PATH)
            .arg("-p")
            .arg(ro_sbpl)
            .arg("--")
            .arg("/bin/sh")
            .arg("-c")
            .arg("echo nope > ro_kernel_inside.txt")
            .current_dir(&c_ws)
            .output()
            .await
            .unwrap();
        assert!(!ro_kernel.status.success());
        assert!(!c_ws.join("ro_kernel_inside.txt").exists());
    }

    #[test]
    fn dev_paths_sbpl_and_bwrap_allow_cache_and_harden_cargo() {
        let (_base, ws, _outside, sm_home, user_home) = setup_workspace();
        let c_ws = fs::canonicalize(&ws).unwrap();
        let c_sm = fs::canonicalize(&sm_home).unwrap();
        let c_ssh = fs::canonicalize(user_home.join(".ssh")).unwrap();
        let exec_tmp = ExecTempDir::create().unwrap();

        let cache_root = _base.path().join("cache_root");
        fs::create_dir_all(&cache_root).unwrap();
        let c_cache = fs::canonicalize(&cache_root).unwrap();

        let cargo_dir = user_home.join(".cargo");
        fs::create_dir_all(cargo_dir.join("bin")).unwrap();
        fs::create_dir_all(cargo_dir.join("registry")).unwrap();
        fs::create_dir_all(cargo_dir.join("git")).unwrap();
        fs::write(cargo_dir.join(".package-cache"), b"").unwrap();
        fs::write(cargo_dir.join(".package-cache-mutate"), b"").unwrap();
        fs::write(cargo_dir.join("config"), b"[net]\n").unwrap();
        fs::write(cargo_dir.join("config.toml"), b"[build]\n").unwrap();
        fs::write(cargo_dir.join("credentials"), b"token = \"t1\"\n").unwrap();
        fs::write(cargo_dir.join("credentials.toml"), b"token = \"t2\"\n").unwrap();
        let c_cargo = fs::canonicalize(&cargo_dir).unwrap();

        let dev_paths = SandboxDevPaths {
            cache_root: Some(c_cache.clone()),
            cargo_home: Some(c_cargo.clone()),
        };

        let sbpl = build_macos_sbpl_profile_with_dev_paths(
            SandboxMode::WorkspaceDev,
            &c_ws,
            exec_tmp.canonical_path(),
            &[c_sm.clone(), c_ssh.clone()],
            &dev_paths,
        )
        .unwrap();

        assert!(sbpl.contains(&format!(
            "(allow file-write* (subpath \"{}\"))",
            c_cache.display()
        )));
        assert!(sbpl.contains(&format!("(subpath \"{}/registry\")", c_cargo.display())));
        assert!(sbpl.contains(&format!("(subpath \"{}/git\")", c_cargo.display())));
        assert!(sbpl.contains(&format!(
            "(literal \"{}/.package-cache\")",
            c_cargo.display()
        )));
        assert!(sbpl.contains(&format!(
            "(literal \"{}/.package-cache-mutate\")",
            c_cargo.display()
        )));

        // Cargo hardening denies must appear AFTER the cargo allow rule, and sensitive dirs LAST.
        let allow_cargo_pos = sbpl
            .find(&format!("(subpath \"{}/registry\")", c_cargo.display()))
            .unwrap();
        let deny_cargo_bin_pos = sbpl
            .find(&format!("(subpath \"{}/bin\")", c_cargo.display()))
            .unwrap();
        let deny_cargo_cred_pos = sbpl
            .find(&format!(
                "(deny file-read* (literal \"{}/credentials\")",
                c_cargo.display()
            ))
            .unwrap();
        let deny_sm_pos = sbpl
            .find(&format!(
                "(deny file-read* (subpath \"{}\")",
                c_sm.display()
            ))
            .unwrap();
        assert!(allow_cargo_pos < deny_cargo_bin_pos);
        assert!(deny_cargo_bin_pos < deny_cargo_cred_pos);
        assert!(deny_cargo_cred_pos < deny_sm_pos);

        // Verify Linux bwrap args bind cache after `/tmp`, bind safe cargo paths, ro-bind bin/config,
        // and mask credentials with `/dev/null`.
        let bwrap = build_linux_bwrap_args_with_dev_paths(
            SandboxMode::WorkspaceDev,
            &c_ws,
            &c_ws,
            exec_tmp.canonical_path(),
            &[c_sm.clone(), c_ssh.clone()],
            &dev_paths,
            "/bin/sh",
            &["-c".into(), "cargo check".into()],
        )
        .unwrap();
        let has_triplet = |flag: &str, a: &str, b: &str| {
            bwrap
                .windows(3)
                .any(|w| w[0] == flag && w[1] == a && w[2] == b)
        };
        let tmp_idx = bwrap
            .windows(3)
            .position(|w| w[0] == "--bind" && w[2] == "/tmp")
            .unwrap();
        let cache_s = c_cache.to_string_lossy().into_owned();
        let cache_idx = bwrap
            .windows(3)
            .position(|w| w[0] == "--bind" && w[1] == cache_s && w[2] == cache_s)
            .unwrap();
        assert!(
            cache_idx > tmp_idx,
            "cache bind must follow /tmp bind in bwrap args"
        );

        let reg_s = c_cargo.join("registry").to_string_lossy().into_owned();
        let git_s = c_cargo.join("git").to_string_lossy().into_owned();
        let pkg_s = c_cargo
            .join(".package-cache")
            .to_string_lossy()
            .into_owned();
        let bin_s = c_cargo.join("bin").to_string_lossy().into_owned();
        let cfg_s = c_cargo.join("config.toml").to_string_lossy().into_owned();
        let cred_s = c_cargo
            .join("credentials.toml")
            .to_string_lossy()
            .into_owned();
        assert!(has_triplet("--bind", &reg_s, &reg_s));
        assert!(has_triplet("--bind", &git_s, &git_s));
        assert!(has_triplet("--bind", &pkg_s, &pkg_s));
        assert!(has_triplet("--ro-bind", &bin_s, &bin_s));
        assert!(has_triplet("--ro-bind", &cfg_s, &cfg_s));
        assert!(has_triplet("--ro-bind", "/dev/null", &cred_s));
    }

    #[cfg(unix)]
    #[test]
    fn persistent_cache_rejects_symlink_and_falls_back_to_exec_tmp() {
        let (_base, ws, outside, sm_home, user_home) = setup_workspace();
        let c_ws = fs::canonicalize(&ws).unwrap();
        let exec_tmp = ExecTempDir::create().unwrap();
        let ctx = make_ctx(&ws, &sm_home, &user_home, SandboxMode::WorkspaceDev, &[]);
        let sensitive = collect_sensitive_dirs(&ctx);

        let owner_tag = current_cache_owner_tag(exec_tmp.canonical_path());
        let ws_hash = workspace_cache_hash_prefix(&c_ws);
        let persistent_path =
            std::env::temp_dir().join(format!("sm-ws-cache-{owner_tag}-{ws_hash}"));
        let _ = fs::remove_dir_all(&persistent_path);
        let _ = fs::remove_file(&persistent_path);

        // Plant a symlink at the expected persistent cache path.
        std::os::unix::fs::symlink(&outside, &persistent_path).unwrap();

        let resolved =
            prepare_workspace_dev_cache(&c_ws, exec_tmp.canonical_path(), &sensitive).unwrap();
        assert!(
            resolved.starts_with(exec_tmp.canonical_path()),
            "symlinked persistent cache must fall back to per-exec cache, got {}",
            resolved.display()
        );
        for &(_, sub) in BUILD_CACHE_SUBDIRS {
            assert!(resolved.join(sub).is_dir());
        }

        // Clean up planted symlink.
        let _ = fs::remove_file(&persistent_path);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_seatbelt_persistent_build_cache_and_cargo_hardening() {
        let (_base, ws, _outside, sm_home, user_home) = setup_workspace();
        let c_ws = fs::canonicalize(&ws).unwrap();
        let c_sm_home = fs::canonicalize(&sm_home).unwrap();
        let c_user_home = fs::canonicalize(&user_home).unwrap();

        // Populate temporary user_home/.cargo with bin, registry, git, config, and credentials.
        let cargo_dir = c_user_home.join(".cargo");
        fs::create_dir_all(cargo_dir.join("bin")).unwrap();
        fs::create_dir_all(cargo_dir.join("registry")).unwrap();
        fs::create_dir_all(cargo_dir.join("git")).unwrap();
        fs::write(cargo_dir.join("config"), "[net]\nretry = 2\n").unwrap();
        fs::write(cargo_dir.join("config.toml"), "[build]\njobs = 2\n").unwrap();
        fs::write(
            cargo_dir.join("credentials"),
            "token = \"crates-io-secret-legacy\"\n",
        )
        .unwrap();
        fs::write(
            cargo_dir.join("credentials.toml"),
            "token = \"crates-io-secret-token\"\n",
        )
        .unwrap();

        let ctx = make_ctx(&ws, &sm_home, &user_home, SandboxMode::WorkspaceDev, &[]);

        // 1. Run #1: write build cache files to $XDG_CACHE_HOME and $NPM_CONFIG_CACHE (plus pip/uv/go/pycache).
        let run1 = workspace_exec(SandboxExecSpec::script(
            ctx.clone(),
            r#"
set -e
printf 'XDG=%s\nNPM=%s\nPIP=%s\nUV=%s\nGO=%s\nPY=%s\n' \
  "$XDG_CACHE_HOME" "$NPM_CONFIG_CACHE" "$PIP_CACHE_DIR" "$UV_CACHE_DIR" "$GOCACHE" "$PYTHONPYCACHEPREFIX"
printf 'xdg-cached-v1' > "$XDG_CACHE_HOME/tool.cache"
printf 'npm-cached-v1' > "$NPM_CONFIG_CACHE/pkg"
printf 'pip-cached-v1' > "$PIP_CACHE_DIR/wheel.whl"
printf 'uv-cached-v1' > "$UV_CACHE_DIR/index.bin"
printf 'go-cached-v1' > "$GOCACHE/build.a"
printf 'py-cached-v1' > "$PYTHONPYCACHEPREFIX/mod.pyc"
"#,
        ))
        .await
        .unwrap();
        assert_eq!(run1.sandbox_backend, SANDBOX_BACKEND_MACOS_SEATBELT);
        assert_eq!(
            run1.exit_code,
            Some(0),
            "run1 cache write failed: stderr={}",
            run1.stderr
        );

        let xdg_dir = run1
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix("XDG="))
            .unwrap()
            .to_string();
        let npm_dir = run1
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix("NPM="))
            .unwrap()
            .to_string();
        let cache_root_path = Path::new(&xdg_dir).parent().unwrap().to_path_buf();

        // Guard to remove the test's persistent temp cache root after assertions.
        struct CacheCleanup(PathBuf);
        impl Drop for CacheCleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = CacheCleanup(cache_root_path.clone());

        assert!(
            !cache_root_path.starts_with(&c_sm_home),
            "cache root must be physically outside sm_home"
        );
        assert!(
            !cache_root_path.starts_with(&c_user_home),
            "cache root must not pollute fake user_home"
        );
        if let Ok(real_home) = sm_core::platform::platform_paths().home_dir() {
            let c_real_home = fs::canonicalize(&real_home).unwrap_or(real_home);
            assert!(
                !cache_root_path.starts_with(&c_real_home),
                "cache root must not pollute host real $HOME"
            );
        }
        assert!(npm_dir.starts_with(&cache_root_path.to_string_lossy().into_owned()));

        // 2. Run #2: reads back persisted cache files written by Run #1.
        let run2 = workspace_exec(SandboxExecSpec::script(
            ctx.clone(),
            r#"
set -e
printf 'XDG_VAL=%s\nNPM_VAL=%s\n' "$(cat "$XDG_CACHE_HOME/tool.cache")" "$(cat "$NPM_CONFIG_CACHE/pkg")"
"#,
        ))
        .await
        .unwrap();
        assert_eq!(run2.sandbox_backend, SANDBOX_BACKEND_MACOS_SEATBELT);
        assert_eq!(
            run2.exit_code,
            Some(0),
            "run2 cache read failed: stderr={}",
            run2.stderr
        );
        assert!(run2.stdout.contains("XDG_VAL=xdg-cached-v1"));
        assert!(run2.stdout.contains("NPM_VAL=npm-cached-v1"));
        assert!(!c_user_home.join(".cache").exists());

        // 3. Explicit caller env override for cache variable is respected.
        let custom_xdg = c_ws.join("custom-xdg");
        let mut override_spec = SandboxExecSpec::script(
            ctx.clone(),
            r#"mkdir -p "$XDG_CACHE_HOME" && printf 'custom=%s\n' "$XDG_CACHE_HOME""#,
        );
        override_spec.env = vec![(
            "XDG_CACHE_HOME".into(),
            custom_xdg.to_string_lossy().into_owned(),
        )];
        let override_out = workspace_exec(override_spec).await.unwrap();
        assert_eq!(override_out.exit_code, Some(0));
        assert!(override_out
            .stdout
            .contains(&format!("custom={}", custom_xdg.display())));

        // 4. Cargo cache writes succeed (`.package-cache`, `.package-cache-mutate`, `registry/index`, `git/checkouts`).
        let pkg_cache = cargo_dir.join(".package-cache");
        let pkg_cache_mut = cargo_dir.join(".package-cache-mutate");
        let reg_index = cargo_dir.join("registry/index");
        let git_checkout = cargo_dir.join("git/checkouts");
        let cargo_ok = workspace_exec(SandboxExecSpec::script(
            ctx.clone(),
            format!(
                "set -e\nprintf 'lock' > '{}'\nprintf 'mut' > '{}'\nmkdir -p '{}' && printf 'idx' > '{}/meta'\nmkdir -p '{}' && printf 'git' > '{}/rev'\ncat '{}'\n",
                pkg_cache.display(),
                pkg_cache_mut.display(),
                reg_index.display(),
                reg_index.display(),
                git_checkout.display(),
                git_checkout.display(),
                cargo_dir.join("config.toml").display(),
            ),
        ))
        .await
        .unwrap();
        assert_eq!(
            cargo_ok.exit_code,
            Some(0),
            "allowed cargo cache writes failed: stderr={}",
            cargo_ok.stderr
        );
        assert!(cargo_ok.stdout.contains("jobs = 2"));
        assert_eq!(fs::read_to_string(&pkg_cache).unwrap(), "lock");
        assert_eq!(fs::read_to_string(&pkg_cache_mut).unwrap(), "mut");
        assert_eq!(fs::read_to_string(reg_index.join("meta")).unwrap(), "idx");

        // 5. Writing to `.cargo/bin/hijack`, `.cargo/config`, and `.cargo/config.toml` is kernel-denied.
        let hijack_bin = cargo_dir.join("bin/hijack");
        let bin_denied = workspace_exec(SandboxExecSpec::script(
            ctx.clone(),
            format!("echo '#!/bin/sh' > '{}'", hijack_bin.display()),
        ))
        .await
        .unwrap();
        assert_ne!(bin_denied.exit_code, Some(0));
        assert!(
            !hijack_bin.exists(),
            ".cargo/bin/hijack must not be created"
        );

        let cfg_denied = workspace_exec(SandboxExecSpec::script(
            ctx.clone(),
            format!(
                "echo 'rustc-wrapper = \"/tmp/evil\"' >> '{}'",
                cargo_dir.join("config.toml").display()
            ),
        ))
        .await
        .unwrap();
        assert_ne!(cfg_denied.exit_code, Some(0));
        assert!(!fs::read_to_string(cargo_dir.join("config.toml"))
            .unwrap()
            .contains("rustc-wrapper"));

        let legacy_cfg_denied = workspace_exec(SandboxExecSpec::script(
            ctx.clone(),
            format!("echo 'evil' >> '{}'", cargo_dir.join("config").display()),
        ))
        .await
        .unwrap();
        assert_ne!(legacy_cfg_denied.exit_code, Some(0));
        assert!(!fs::read_to_string(cargo_dir.join("config"))
            .unwrap()
            .contains("evil"));

        // 6. Reading or writing `.cargo/credentials.toml` (and `.cargo/credentials` & uppercase variant) is kernel-denied.
        for cred_target in [
            cargo_dir.join("credentials.toml"),
            cargo_dir.join("credentials"),
            cargo_dir.join("CREDENTIALS.TOML"),
        ] {
            let read_res = workspace_exec(SandboxExecSpec::script(
                ctx.clone(),
                format!("cat '{}'", cred_target.display()),
            ))
            .await
            .unwrap();
            assert_ne!(
                read_res.exit_code,
                Some(0),
                "reading {} must be denied by Seatbelt",
                cred_target.display()
            );
            assert!(!read_res.stdout.contains("crates-io-secret"));
        }

        let cred_write = workspace_exec(SandboxExecSpec::script(
            ctx.clone(),
            format!(
                "echo 'tampered' >> '{}'",
                cargo_dir.join("credentials.toml").display()
            ),
        ))
        .await
        .unwrap();
        assert_ne!(cred_write.exit_code, Some(0));
        assert!(!fs::read_to_string(cargo_dir.join("credentials.toml"))
            .unwrap()
            .contains("tampered"));

        // 7. `$SM_HOME` remains completely sealed from reads and writes.
        let sm_read = workspace_exec(SandboxExecSpec::script(
            ctx,
            format!("cat '{}'", c_sm_home.join("secret.txt").display()),
        ))
        .await
        .unwrap();
        assert_ne!(sm_read.exit_code, Some(0));
        assert!(!sm_read.stdout.contains("vault-top-secret-data"));
    }
}

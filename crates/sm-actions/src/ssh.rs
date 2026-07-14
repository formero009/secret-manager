//! SSH remote-command executor via system OpenSSH client.
//!
//! Password: never in argv — `SSH_ASKPASS` + `SSH_ASKPASS_REQUIRE=force`.
//! Private key: temp 0600 file + `ssh -i`, deleted after use.
//! Host keys: user `~/.ssh/known_hosts`.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time::timeout;

use crate::run::{DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_MS};
use crate::RunOutput;

/// Auth material resolved by daemon (plaintext kept only in this process).
#[derive(Debug, Clone)]
pub enum SshAuthMaterial {
    Password(String),
    PrivateKey {
        /// PEM / OpenSSH private key body.
        pem: String,
    },
}

/// One hop (target or jump) for argv assembly.
#[derive(Debug, Clone)]
pub struct SshHop {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth: SshAuthMaterial,
}

#[derive(Debug, Clone)]
pub struct SshSpec {
    /// Final target.
    pub target: SshHop,
    /// Jump chain (empty for direct). P3 may reject non-empty before call.
    pub jumps: Vec<SshHop>,
    /// Remote command argv (required; non-interactive).
    pub command: Vec<String>,
    pub timeout_ms: u64,
    pub max_output_bytes: usize,
    /// Path to `ssh` binary (default "ssh").
    pub ssh_bin: String,
    /// User known_hosts path.
    pub known_hosts: PathBuf,
    /// Directory for temporary key / askpass files (0600).
    pub tmp_dir: PathBuf,
    /// Path to askpass helper executable (e.g. sm binary with `__askpass`).
    pub askpass_helper: PathBuf,
    /// StrictHostKeyChecking value (e.g. accept-new, yes, no).
    pub strict_host_key_checking: String,
}

/// Built ssh invocation for inspection/tests (no password values).
#[derive(Debug, Clone)]
pub struct SshArgvPlan {
    pub program: String,
    pub args: Vec<String>,
    /// Env keys we will set (values may be secret — not included here except names).
    pub env_keys: Vec<String>,
    /// Whether a temp identity file will be created.
    pub uses_identity_file: bool,
    /// Whether askpass will be used.
    pub uses_askpass: bool,
}

/// Error when jumps are present but not implemented.
pub const JUMPS_NOT_IMPLEMENTED: &str = "jump not implemented until P4";

/// Plan argv/options without spawning. Rejects non-empty jumps (P3).
pub fn plan_ssh_argv(spec: &SshSpec) -> anyhow::Result<SshArgvPlan> {
    if !spec.jumps.is_empty() {
        anyhow::bail!(JUMPS_NOT_IMPLEMENTED);
    }
    if spec.command.is_empty() {
        anyhow::bail!("remote command must not be empty");
    }
    if spec.target.host.is_empty() || spec.target.user.is_empty() {
        anyhow::bail!("host and user are required");
    }

    let mut args = Vec::new();
    // Reuse user known_hosts; disable global to avoid system-wide surprises but still set both to user path per SPEC.
    let kh = spec.known_hosts.display().to_string();
    args.push("-o".into());
    args.push(format!("UserKnownHostsFile={kh}"));
    args.push("-o".into());
    args.push(format!("GlobalKnownHostsFile={kh}"));
    args.push("-o".into());
    args.push(format!(
        "StrictHostKeyChecking={}",
        spec.strict_host_key_checking
    ));
    // Prefer no host-key prompts hanging forever in agent mode; accept-new still works.
    args.push("-o".into());
    args.push("ConnectTimeout=30".into());
    args.push("-o".into());
    args.push("NumberOfPasswordPrompts=1".into());
    // Do not read ~/.ssh/config identity that could confuse tests (optional).
    // Keep config for ProxyJump etc. later; for P3 direct is fine.
    args.push("-p".into());
    args.push(spec.target.port.to_string());
    args.push("-l".into());
    args.push(spec.target.user.clone());

    let mut uses_identity = false;
    let mut uses_askpass = false;
    match &spec.target.auth {
        SshAuthMaterial::PrivateKey { .. } => {
            uses_identity = true;
            // placeholder; real path substituted at exec
            args.push("-i".into());
            args.push("__IDENTITY__".into());
            args.push("-o".into());
            args.push("IdentitiesOnly=yes".into());
            args.push("-o".into());
            args.push("BatchMode=yes".into());
            args.push("-o".into());
            args.push("PreferredAuthentications=publickey".into());
        }
        SshAuthMaterial::Password(_) => {
            uses_askpass = true;
            args.push("-o".into());
            args.push("PreferredAuthentications=password,keyboard-interactive".into());
            args.push("-o".into());
            args.push("PubkeyAuthentication=no".into());
            // BatchMode would disable password; do not set.
        }
    }

    args.push(spec.target.host.clone());
    // Separate remote command: OpenSSH treats remaining as remote command when no shell.
    // Use `--` is not universally supported by all ssh; pass command as single remote string via joining is safer?
    // SPEC: `ssh [opts] user@host -- command...` — OpenSSH accepts remote command as trailing args.
    for c in &spec.command {
        args.push(c.clone());
    }

    let mut env_keys = vec![];
    if uses_askpass {
        env_keys.extend(
            [
                "SSH_ASKPASS",
                "SSH_ASKPASS_REQUIRE",
                "SM_ASKPASS_FILE",
                "DISPLAY",
            ]
            .map(String::from),
        );
    }

    Ok(SshArgvPlan {
        program: spec.ssh_bin.clone(),
        args,
        env_keys,
        uses_identity_file: uses_identity,
        uses_askpass,
    })
}

/// Assert planned args never contain the given secret substrings.
pub fn assert_argv_has_no_secrets(plan: &SshArgvPlan, secrets: &[&str]) -> bool {
    let joined = plan.args.join(" ");
    !secrets.iter().any(|s| !s.is_empty() && joined.contains(s))
}

struct TempPaths {
    paths: Vec<PathBuf>,
}

impl TempPaths {
    fn new() -> Self {
        Self { paths: Vec::new() }
    }
    fn push(&mut self, p: PathBuf) {
        self.paths.push(p);
    }
}

impl Drop for TempPaths {
    fn drop(&mut self) {
        for p in self.paths.drain(..) {
            secure_remove(&p);
        }
    }
}

fn secure_remove(path: &Path) {
    if path.is_file() {
        // best-effort overwrite
        if let Ok(meta) = std::fs::metadata(path) {
            let len = meta.len() as usize;
            let _ = std::fs::write(path, vec![0u8; len.min(4096)]);
        }
        let _ = std::fs::remove_file(path);
    }
}

fn write_private_file(dir: &Path, prefix: &str, data: &[u8]) -> anyhow::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(dir)?.permissions();
        perms.set_mode(0o700);
        let _ = std::fs::set_permissions(dir, perms);
    }
    let name = format!(
        "{prefix}-{}-{}",
        std::process::id(),
        &uuid_simple()
    );
    let path = dir.join(name);
    {
        use std::io::Write;
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            f.write_all(data)?;
            f.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&path, data)?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&path)?.permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(&path, perms)?;
    }
    Ok(path)
}

fn uuid_simple() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{t:x}")
}

/// Default known_hosts path: `~/.ssh/known_hosts`.
pub fn default_known_hosts() -> PathBuf {
    if let Ok(h) = std::env::var("HOME") {
        if !h.is_empty() {
            return PathBuf::from(h).join(".ssh/known_hosts");
        }
    }
    PathBuf::from(".ssh/known_hosts")
}

/// Execute SSH remote command with credential injection; returns captured output.
pub async fn run_ssh(spec: SshSpec) -> anyhow::Result<RunOutput> {
    let plan = plan_ssh_argv(&spec)?;
    let mut temps = TempPaths::new();

    let mut args = plan.args;
    // Replace identity placeholder
    if plan.uses_identity_file {
        let pem = match &spec.target.auth {
            SshAuthMaterial::PrivateKey { pem } => pem.as_bytes(),
            _ => anyhow::bail!("internal: identity planned without key"),
        };
        let key_path = write_private_file(&spec.tmp_dir, "id", pem)?;
        temps.push(key_path.clone());
        for a in args.iter_mut() {
            if a == "__IDENTITY__" {
                *a = key_path.display().to_string();
            }
        }
    }

    let mut cmd = Command::new(&plan.program);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    // Clear potentially confusing inherited SSH auth env
    cmd.env_remove("SSH_AUTH_SOCK");

    if plan.uses_askpass {
        let password = match &spec.target.auth {
            SshAuthMaterial::Password(p) => p.as_bytes(),
            _ => anyhow::bail!("internal: askpass planned without password"),
        };
        let pass_file = write_private_file(&spec.tmp_dir, "pw", password)?;
        temps.push(pass_file.clone());

        // sm-controlled askpass: shell helper that only cats SM_ASKPASS_FILE (no secret on argv).
        let script = "#!/bin/sh\n# sm askpass helper\nif [ -n \"$SM_ASKPASS_FILE\" ] && [ -f \"$SM_ASKPASS_FILE\" ]; then\n  cat \"$SM_ASKPASS_FILE\"\n  exit 0\nfi\nexit 1\n";
        let helper = write_private_file(&spec.tmp_dir, "askpass", script.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&helper)?.permissions();
            perms.set_mode(0o700);
            std::fs::set_permissions(&helper, perms)?;
        }
        temps.push(helper.clone());

        cmd.env("SSH_ASKPASS", &helper);
        cmd.env("SSH_ASKPASS_REQUIRE", "force");
        cmd.env("SM_ASKPASS_FILE", &pass_file);
        // OpenSSH may require DISPLAY to enable askpass path.
        if std::env::var_os("DISPLAY").is_none() {
            cmd.env("DISPLAY", ":0");
        }
        let _ = &spec.askpass_helper;
    }

    let mut child = cmd.spawn()?;
    let mut stdout = child.stdout.take().expect("stdout");
    let mut stderr = child.stderr.take().expect("stderr");
    let max = if spec.max_output_bytes == 0 {
        DEFAULT_MAX_OUTPUT_BYTES
    } else {
        spec.max_output_bytes
    };
    let timeout_ms = if spec.timeout_ms == 0 {
        DEFAULT_TIMEOUT_MS
    } else {
        spec.timeout_ms
    };

    let out_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = stdout.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            let remain = max.saturating_sub(buf.len());
            if remain == 0 {
                continue;
            }
            buf.extend_from_slice(&chunk[..n.min(remain)]);
        }
        Ok::<Vec<u8>, std::io::Error>(buf)
    });
    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = stderr.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            let remain = max.saturating_sub(buf.len());
            if remain == 0 {
                continue;
            }
            buf.extend_from_slice(&chunk[..n.min(remain)]);
        }
        Ok::<Vec<u8>, std::io::Error>(buf)
    });

    let wait_fut = child.wait();
    let timed = timeout(Duration::from_millis(timeout_ms.max(1)), wait_fut).await;

    let result = match timed {
        Ok(Ok(status)) => {
            let stdout = out_task.await??;
            let stderr = err_task.await??;
            Ok(RunOutput {
                exit_code: status.code(),
                stdout,
                stderr,
                timed_out: false,
            })
        }
        Ok(Err(e)) => {
            let _ = out_task.await;
            let _ = err_task.await;
            Err(e.into())
        }
        Err(_elapsed) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let stdout = out_task.await.ok().and_then(|r| r.ok()).unwrap_or_default();
            let stderr = err_task.await.ok().and_then(|r| r.ok()).unwrap_or_default();
            Ok(RunOutput {
                exit_code: None,
                stdout,
                stderr,
                timed_out: true,
            })
        }
    };

    // Explicit cleanup before drop (temps Drop also runs).
    drop(temps);
    result
}

/// Write a private key temp file (for unit tests of lifecycle).
pub fn write_temp_key(dir: &Path, pem: &str) -> anyhow::Result<PathBuf> {
    write_private_file(dir, "id", pem.as_bytes())
}

/// Remove a temp path securely (for tests).
pub fn cleanup_temp(path: &Path) {
    secure_remove(path);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn base_spec(auth: SshAuthMaterial) -> SshSpec {
        SshSpec {
            target: SshHop {
                host: "10.0.0.5".into(),
                port: 22,
                user: "deploy".into(),
                auth,
            },
            jumps: vec![],
            command: vec!["uname".into(), "-a".into()],
            timeout_ms: 5_000,
            max_output_bytes: 4096,
            ssh_bin: "ssh".into(),
            known_hosts: PathBuf::from("/tmp/known_hosts_test"),
            tmp_dir: PathBuf::from("/tmp"),
            askpass_helper: PathBuf::from("/bin/false"),
            strict_host_key_checking: "accept-new".into(),
        }
    }

    #[test]
    fn password_not_in_argv() {
        let secret = "s3cret-pass-word!!";
        let spec = base_spec(SshAuthMaterial::Password(secret.into()));
        let plan = plan_ssh_argv(&spec).unwrap();
        assert!(plan.uses_askpass);
        assert!(!plan.uses_identity_file);
        assert!(assert_argv_has_no_secrets(&plan, &[secret]));
        assert!(!plan.args.iter().any(|a| a.contains(secret)));
        assert!(plan.args.iter().any(|a| a.contains("UserKnownHostsFile=")));
        assert!(plan.args.iter().any(|a| a == "10.0.0.5"));
        assert!(plan.args.iter().any(|a| a == "uname"));
    }

    #[test]
    fn private_key_uses_identity_placeholder_not_pem() {
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEKEY\n-----END OPENSSH PRIVATE KEY-----";
        let spec = base_spec(SshAuthMaterial::PrivateKey {
            pem: pem.into(),
        });
        let plan = plan_ssh_argv(&spec).unwrap();
        assert!(plan.uses_identity_file);
        assert!(assert_argv_has_no_secrets(&plan, &[pem, "FAKEKEY"]));
        assert!(plan.args.iter().any(|a| a == "-i"));
    }

    #[test]
    fn jumps_rejected() {
        let mut spec = base_spec(SshAuthMaterial::Password("x".into()));
        spec.jumps.push(SshHop {
            host: "j".into(),
            port: 22,
            user: "u".into(),
            auth: SshAuthMaterial::Password("y".into()),
        });
        let err = plan_ssh_argv(&spec).unwrap_err().to_string();
        assert!(err.contains("jump not implemented"), "{err}");
    }

    #[test]
    fn temp_key_0600_and_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_temp_key(dir.path(), "KEYDATA").unwrap();
        assert!(path.is_file());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "mode was {mode:o}");
        cleanup_temp(&path);
        assert!(!path.exists());
    }

    #[test]
    fn empty_command_rejected() {
        let mut spec = base_spec(SshAuthMaterial::Password("x".into()));
        spec.command.clear();
        assert!(plan_ssh_argv(&spec).is_err());
    }
}

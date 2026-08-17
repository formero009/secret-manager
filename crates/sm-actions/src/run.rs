//! Execute a command with injected environment variables.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time::timeout;

use crate::SecretText;

/// Default max captured bytes per stream (stdout / stderr).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 256 * 1024;

/// Default command timeout.
pub const DEFAULT_TIMEOUT_MS: u64 = 60_000;

#[derive(Debug, Clone)]
pub struct RunSpec {
    pub argv: Vec<String>,
    /// Extra env bindings (secret values already resolved).
    pub env: HashMap<String, SecretText>,
    pub cwd: Option<PathBuf>,
    pub timeout_ms: u64,
    pub max_output_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct RunOutput {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

/// Spawn argv with env injection; capture stdout/stderr with size cap and timeout.
pub async fn run_command(spec: RunSpec) -> anyhow::Result<RunOutput> {
    if spec.argv.is_empty() {
        anyhow::bail!("argv must not be empty");
    }
    let program = &spec.argv[0];
    let args = &spec.argv[1..];

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    // Inherit process env, then overlay injected secrets.
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }
    if let Some(cwd) = &spec.cwd {
        cmd.current_dir(cwd);
    }

    let mut child = cmd.spawn()?;
    let mut stdout = child.stdout.take().expect("stdout piped");
    let mut stderr = child.stderr.take().expect("stderr piped");

    let max = spec.max_output_bytes;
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
                // Drain without storing further.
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
    let timed = timeout(Duration::from_millis(spec.timeout_ms.max(1)), wait_fut).await;

    match timed {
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
            // Kill process group / child.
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[tokio::test]
    async fn injects_env() {
        let mut env = HashMap::new();
        env.insert("SM_TEST_SECRET".into(), "value-xyz-42".into());
        let out = run_command(RunSpec {
            argv: vec!["printenv".into(), "SM_TEST_SECRET".into()],
            env,
            cwd: None,
            timeout_ms: 5_000,
            max_output_bytes: 4096,
        })
        .await
        .unwrap();
        assert_eq!(out.exit_code, Some(0));
        assert!(String::from_utf8_lossy(&out.stdout).contains("value-xyz-42"));
    }

    #[tokio::test]
    async fn timeout_kills() {
        let out = run_command(RunSpec {
            argv: vec!["sleep".into(), "30".into()],
            env: HashMap::new(),
            cwd: None,
            timeout_ms: 200,
            max_output_bytes: 1024,
        })
        .await
        .unwrap();
        assert!(out.timed_out);
        assert!(out.exit_code.is_none());
    }
}

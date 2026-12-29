//! Execute a command with injected environment variables and optional stdin.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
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
    pub stdin: Option<SecretText>,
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

// Drain each pipe even after reaching the capture limit so writers can exit.
async fn capture(
    mut stream: impl AsyncRead + Unpin,
    buf: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<()> {
    let mut chunk = [0u8; 8192];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n.min(max.saturating_sub(buf.len()))]);
    }
}

/// Bound the child's lifetime and all pipe I/O by the same deadline.
pub async fn run_command(spec: RunSpec) -> anyhow::Result<RunOutput> {
    if spec.argv.is_empty() {
        anyhow::bail!("argv must not be empty");
    }
    let program = &spec.argv[0];
    let args = &spec.argv[1..];

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if spec.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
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
    let input = child.stdin.take();
    let out = child.stdout.take().expect("stdout piped");
    let err = child.stderr.take().expect("stderr piped");
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let write_input = async move {
        if let (Some(mut writer), Some(value)) = (input, spec.stdin) {
            writer.write_all(value.as_bytes()).await?;
        }
        Ok::<_, std::io::Error>(())
    };
    let io = async {
        tokio::try_join!(
            child.wait(),
            write_input,
            capture(out, &mut stdout, spec.max_output_bytes),
            capture(err, &mut stderr, spec.max_output_bytes)
        )
    };
    let status = match timeout(Duration::from_millis(spec.timeout_ms.max(1)), io).await {
        Ok(Ok((status, ..))) => Some(status),
        Ok(Err(e)) => {
            let _ = child.kill().await;
            return Err(e.into());
        }
        Err(_) => {
            let _ = child.kill().await;
            None
        }
    };
    Ok(RunOutput {
        exit_code: status.and_then(|s| s.code()),
        stdout,
        stderr,
        timed_out: status.is_none(),
    })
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
            stdin: None,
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
            // A full pipe must not prevent timeout when the child never reads.
            stdin: Some(SecretText::from("x".repeat(1024 * 1024))),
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

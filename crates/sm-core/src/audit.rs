//! Append-only audit log (`$SM_HOME/vault/audit.log`). Never log secret plaintext.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::Path;

use crate::error::{Error, Result};
use crate::paths::SmPaths;
use crate::platform::private_fs;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub ts: String,
    pub principal: String,
    pub method: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv0: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Jump hop labels (`user@host:port`), never secrets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jumps: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// transfer direction: put | get
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
}

impl AuditEvent {
    pub fn new(principal: &str, method: &str) -> Self {
        Self {
            ts: Utc::now().to_rfc3339(),
            principal: principal.to_string(),
            method: method.to_string(),
            secret_refs: Vec::new(),
            argv0: None,
            profile: None,
            host: None,
            jumps: Vec::new(),
            exit_code: None,
            result: None,
            error_code: None,
            direction: None,
            local_path: None,
            remote_path: None,
            bytes: None,
        }
    }

    pub fn with_secret_refs(mut self, refs: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.secret_refs = refs.into_iter().map(|s| s.into()).collect();
        self
    }

    pub fn with_argv0(mut self, argv0: impl Into<String>) -> Self {
        self.argv0 = Some(argv0.into());
        self
    }

    pub fn with_profile(mut self, profile: impl Into<String>) -> Self {
        self.profile = Some(profile.into());
        self
    }

    pub fn with_host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(host.into());
        self
    }

    pub fn with_jumps(mut self, jumps: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.jumps = jumps.into_iter().map(|s| s.into()).collect();
        self
    }

    pub fn with_exit_code(mut self, code: Option<i32>) -> Self {
        self.exit_code = code;
        self
    }

    pub fn with_result(mut self, result: impl Into<String>) -> Self {
        self.result = Some(result.into());
        self
    }

    pub fn with_error_code(mut self, code: impl Into<String>) -> Self {
        self.error_code = Some(code.into());
        self
    }

    pub fn with_direction(mut self, direction: impl Into<String>) -> Self {
        self.direction = Some(direction.into());
        self
    }

    pub fn with_local_path(mut self, path: impl Into<String>) -> Self {
        self.local_path = Some(path.into());
        self
    }

    pub fn with_remote_path(mut self, path: impl Into<String>) -> Self {
        self.remote_path = Some(path.into());
        self
    }

    pub fn with_bytes(mut self, bytes: u64) -> Self {
        self.bytes = Some(bytes);
        self
    }
}

pub fn append(paths: &SmPaths, event: &AuditEvent) -> Result<()> {
    append_to_path(&paths.audit_log(), event)
}

pub fn append_to_path(path: &Path, event: &AuditEvent) -> Result<()> {
    if let Some(parent) = path.parent() {
        private_fs().ensure_private_dir(parent)?;
    }
    let line =
        serde_json::to_string(event).map_err(|e| Error::Internal(format!("audit encode: {e}")))?;
    let mut f = fs_err::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    private_fs().ensure_private_file(path)?;
    writeln!(f, "{line}")?;
    f.flush()?;
    Ok(())
}

/// Return the last `limit` JSONL audit lines (raw strings, newest last).
///
/// Does not parse secret values; lines are metadata-only by construction.
pub fn tail(paths: &SmPaths, limit: usize) -> Result<Vec<String>> {
    tail_path(&paths.audit_log(), limit)
}

pub fn tail_path(path: &Path, limit: usize) -> Result<Vec<String>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let data = fs_err::read_to_string(path)?;
    let lines: Vec<&str> = data
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let start = lines.len().saturating_sub(limit);
    Ok(lines[start..].iter().map(|s| (*s).to_string()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn append_json_line_no_value_field() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let ev = AuditEvent::new("agent", "use.run")
            .with_secret_refs(["api/github"])
            .with_argv0("printenv")
            .with_exit_code(Some(0))
            .with_result("ok");
        append_to_path(&path, &ev).unwrap();
        let s = fs_err::read_to_string(&path).unwrap();
        assert!(s.contains("\"method\":\"use.run\""));
        assert!(s.contains("api/github"));
        assert!(!s.contains("password"));
        assert!(!s.contains("\"value\""));
    }

    #[test]
    fn tail_returns_last_n() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("audit.log");
        for i in 0..5 {
            let ev = AuditEvent::new("human", "secret.list").with_result(format!("n{i}"));
            append_to_path(&path, &ev).unwrap();
        }
        let lines = tail_path(&path, 2).unwrap();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("n3"));
        assert!(lines[1].contains("n4"));
        assert!(tail_path(&path, 0).unwrap().is_empty());
        assert!(tail_path(&dir.path().join("missing"), 10)
            .unwrap()
            .is_empty());
    }
}

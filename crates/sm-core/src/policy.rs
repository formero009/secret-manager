//! Policy loaded from `$SM_HOME/vault/policy.json`.

use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::error::Result;
use crate::paths::SmPaths;

/// Default `vault/policy.json` written at `sm init`.
///
/// Field notes:
/// - `run.human_allow_all`: human may run any binary via `sm run` when true.
/// - `run.human_allowed_binaries`: used only when `human_allow_all` is false.
/// - `run.agent_allowed_binaries`: agent `use.run` allowlist (basename of argv[0]).
/// - `http.human_allow_all` / `http.human_allowed_hosts`: human HTTP host policy.
/// - `http.agent_allow_localhost`: agent may call loopback without explicit hosts.
/// - `http.agent_allowed_hosts`: extra hosts for agent (`*.example.com` ok).
/// - `http.max_redirects` / `http.default_timeout_ms`: client limits for `use.http`.
/// - `transfer.*`: path-level scp put/get size and local path constraints.
pub const DEFAULT_POLICY_JSON: &str = r#"{
  "version": 1,
  "run": {
    "human_allow_all": true,
    "human_allowed_binaries": [],
    "agent_allowed_binaries": ["gh", "curl"]
  },
  "http": {
    "human_allow_all": true,
    "human_allowed_hosts": [],
    "agent_allow_localhost": true,
    "agent_allowed_hosts": [],
    "max_redirects": 3,
    "default_timeout_ms": 30000
  },
  "transfer": {
    "max_bytes_human": 1073741824,
    "max_bytes_agent": 104857600,
    "allow_path_parent": false,
    "local_path_prefixes": []
  }
}
"#;

/// Top-level policy document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub run: RunPolicy,
    #[serde(default)]
    pub http: HttpPolicy,
    #[serde(default)]
    pub transfer: TransferPolicy,
    /// Allow falling back to policy-only execution on Linux when `bwrap` is unavailable.
    /// Defaults to `false` (fail-closed: Linux requires OS kernel sandbox by default).
    #[serde(default)]
    pub workspace_allow_unsandboxed_linux: bool,
}

fn default_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunPolicy {
    /// If true, human may run any binary (default).
    #[serde(default = "default_true")]
    pub human_allow_all: bool,
    /// Optional extra / restrictive allowlist for human when `human_allow_all` is false.
    #[serde(default)]
    pub human_allowed_binaries: Vec<String>,
    /// Agent must match this allowlist (empty = deny all agent runs).
    #[serde(default)]
    pub agent_allowed_binaries: Vec<String>,
}

/// Host allowlist for `use.http`.
///
/// Defaults: human is open; agent may only hit localhost unless hosts are listed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpPolicy {
    /// If true, human may call any host (default).
    #[serde(default = "default_true")]
    pub human_allow_all: bool,
    /// Restrictive human allowlist when `human_allow_all` is false.
    #[serde(default)]
    pub human_allowed_hosts: Vec<String>,
    /// Agent may call loopback hosts without an explicit allowlist entry.
    #[serde(default = "default_true")]
    pub agent_allow_localhost: bool,
    /// Explicit host allowlist for agent (and for human when not allow-all).
    #[serde(default)]
    pub agent_allowed_hosts: Vec<String>,
    /// Max HTTP redirects followed by the client (0 = no redirects).
    #[serde(default = "default_max_redirects")]
    pub max_redirects: u32,
    /// Default request timeout when caller omits `timeout_ms`.
    #[serde(default = "default_http_timeout_ms")]
    pub default_timeout_ms: u64,
}

fn default_true() -> bool {
    true
}

fn default_max_redirects() -> u32 {
    3
}

fn default_http_timeout_ms() -> u64 {
    30_000
}

/// Path-level transfer (`use.transfer`) limits.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferPolicy {
    /// Max bytes for human principal (single transfer; put source or get dest).
    #[serde(default = "default_max_bytes_human")]
    pub max_bytes_human: u64,
    /// Max bytes for agent (typically smaller).
    #[serde(default = "default_max_bytes_agent")]
    pub max_bytes_agent: u64,
    /// If false (default), reject local paths containing `..` components.
    #[serde(default)]
    pub allow_path_parent: bool,
    /// Optional absolute path prefixes; empty = any absolute path (still subject to `..` rule).
    #[serde(default)]
    pub local_path_prefixes: Vec<String>,
}

fn default_max_bytes_human() -> u64 {
    1_073_741_824 // 1 GiB
}

fn default_max_bytes_agent() -> u64 {
    104_857_600 // 100 MiB
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: 1,
            run: RunPolicy::default(),
            http: HttpPolicy::default(),
            transfer: TransferPolicy::default(),
            workspace_allow_unsandboxed_linux: false,
        }
    }
}

impl Default for TransferPolicy {
    fn default() -> Self {
        Self {
            max_bytes_human: default_max_bytes_human(),
            max_bytes_agent: default_max_bytes_agent(),
            allow_path_parent: false,
            local_path_prefixes: Vec::new(),
        }
    }
}

impl Default for RunPolicy {
    fn default() -> Self {
        Self {
            human_allow_all: true,
            human_allowed_binaries: Vec::new(),
            agent_allowed_binaries: vec!["gh".into(), "curl".into()],
        }
    }
}

impl Default for HttpPolicy {
    fn default() -> Self {
        Self {
            human_allow_all: true,
            human_allowed_hosts: Vec::new(),
            agent_allow_localhost: true,
            agent_allowed_hosts: Vec::new(),
            max_redirects: default_max_redirects(),
            default_timeout_ms: default_http_timeout_ms(),
        }
    }
}

impl Policy {
    pub fn load(paths: &SmPaths) -> Result<Self> {
        load_from_path(&paths.policy_json())
    }

    pub fn default_json() -> &'static str {
        DEFAULT_POLICY_JSON
    }

    /// Check whether principal may execute `argv[0]` under run policy.
    ///
    /// Returns `Ok(binary_name)` or `Err` with a policy denial message.
    pub fn check_run_binary(
        &self,
        principal: PolicyPrincipal,
        argv0: &str,
    ) -> std::result::Result<String, String> {
        let binary = binary_name(argv0);
        match principal {
            PolicyPrincipal::Human => {
                if self.run.human_allow_all {
                    return Ok(binary);
                }
                if allowlist_contains(&self.run.human_allowed_binaries, &binary) {
                    Ok(binary)
                } else {
                    Err(format!("binary '{binary}' is not in human run allowlist"))
                }
            }
            PolicyPrincipal::Agent => {
                if allowlist_contains(&self.run.agent_allowed_binaries, &binary) {
                    Ok(binary)
                } else {
                    Err(format!("binary '{binary}' is not in agent run allowlist"))
                }
            }
        }
    }

    /// Check whether principal may HTTP to `host` under global + optional profile allowlists.
    ///
    /// `profile_hosts` is an optional per-profile allowlist (empty = no extra restriction).
    /// When non-empty, host must match both global policy and the profile list.
    /// Max transfer size for principal.
    pub fn transfer_max_bytes(&self, principal: PolicyPrincipal) -> u64 {
        match principal {
            PolicyPrincipal::Human => self.transfer.max_bytes_human,
            PolicyPrincipal::Agent => self.transfer.max_bytes_agent,
        }
    }

    /// Validate a local path string for transfer (no body access).
    ///
    /// - Reject empty
    /// - Unless `allow_path_parent`, reject any `..` component
    /// - If `local_path_prefixes` non-empty, resolved absolute path must start with one
    pub fn check_transfer_local_path(
        &self,
        local_path: &str,
    ) -> std::result::Result<std::path::PathBuf, String> {
        let raw = local_path.trim();
        if raw.is_empty() {
            return Err("local_path must not be empty".into());
        }
        let path = std::path::PathBuf::from(raw);
        if !self.transfer.allow_path_parent {
            for c in path.components() {
                if matches!(c, std::path::Component::ParentDir) {
                    return Err("local_path must not contain '..'".into());
                }
            }
        }
        // Prefer absolute for prefix checks; relative is allowed when prefixes empty.
        let abs = if path.is_absolute() {
            path.clone()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(&path))
                .unwrap_or_else(|_| path.clone())
        };
        if !self.transfer.local_path_prefixes.is_empty() {
            let abs_canon = canonicalize_best_effort(&abs);
            let ok = self.transfer.local_path_prefixes.iter().any(|p| {
                let pref = p.trim();
                if pref.is_empty() {
                    return false;
                }
                let pref_path = Path::new(pref);
                if abs.starts_with(pref_path) {
                    return true;
                }
                let pref_canon = canonicalize_best_effort(pref_path);
                match (&abs_canon, &pref_canon) {
                    (Some(a), Some(pr)) => a.starts_with(pr),
                    (Some(a), None) => a.starts_with(pref_path),
                    (None, Some(pr)) => abs.starts_with(pr),
                    (None, None) => false,
                }
            });
            if !ok {
                return Err(
                    "local_path is not under any configured transfer.local_path_prefixes"
                        .to_string(),
                );
            }
        }
        Ok(path)
    }

    pub fn check_http_host(
        &self,
        principal: PolicyPrincipal,
        host: &str,
        profile_hosts: Option<&[String]>,
    ) -> std::result::Result<(), String> {
        let host = host.trim();
        if host.is_empty() {
            return Err("http host must not be empty".into());
        }
        let host_l = host.to_ascii_lowercase();

        if let Some(list) = profile_hosts {
            if !list.is_empty() && !host_matches_any(&host_l, list) {
                return Err(format!("host '{host}' is not in http profile allowlist"));
            }
        }

        match principal {
            PolicyPrincipal::Human => {
                if self.http.human_allow_all {
                    return Ok(());
                }
                if host_matches_any(&host_l, &self.http.human_allowed_hosts) {
                    Ok(())
                } else {
                    Err(format!("host '{host}' is not in human http allowlist"))
                }
            }
            PolicyPrincipal::Agent => {
                if self.http.agent_allow_localhost && is_localhost_host(&host_l) {
                    return Ok(());
                }
                if host_matches_any(&host_l, &self.http.agent_allowed_hosts) {
                    Ok(())
                } else {
                    Err(format!(
                        "host '{host}' is not in agent http allowlist (localhost only by default)"
                    ))
                }
            }
        }
    }
}

fn canonicalize_best_effort(path: &Path) -> Option<std::path::PathBuf> {
    if let Ok(c) = std::fs::canonicalize(path) {
        return Some(c);
    }
    let mut cur = path;
    let mut tail = Vec::new();
    loop {
        let name = cur.file_name()?.to_os_string();
        tail.push(name);
        cur = cur.parent()?;
        if let Ok(canon_parent) = std::fs::canonicalize(cur) {
            let mut result = canon_parent;
            for part in tail.into_iter().rev() {
                result.push(part);
            }
            return Some(result);
        }
    }
}

/// Local principal mirror so sm-core does not depend on sm-rpc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyPrincipal {
    Human,
    Agent,
}

pub fn load_from_path(path: &Path) -> Result<Policy> {
    if !path.is_file() {
        return Ok(Policy::default());
    }
    let data = fs_err::read(path)?;
    // Tolerate legacy P0 placeholder and partial JSON.
    match serde_json::from_slice::<Policy>(&data) {
        Ok(p) => Ok(p),
        Err(_) => Ok(Policy::default()),
    }
}

/// Basename of argv[0] for allowlist matching.
pub fn binary_name(argv0: &str) -> String {
    let p = Path::new(argv0);
    p.file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(argv0)
        .to_string()
}

fn allowlist_contains(list: &[String], binary: &str) -> bool {
    list.iter().any(|b| b == binary)
}

fn is_localhost_host(host_l: &str) -> bool {
    host_l == "localhost" || host_l == "127.0.0.1" || host_l == "::1" || host_l == "[::1]"
}

/// Match host against allowlist entries.
/// Entry forms: exact host, `*.example.com` suffix, or `host:port` (port ignored for match).
fn host_matches_any(host_l: &str, list: &[String]) -> bool {
    list.iter().any(|entry| host_matches(host_l, entry))
}

fn host_matches(host_l: &str, entry: &str) -> bool {
    let entry = entry.trim().to_ascii_lowercase();
    if entry.is_empty() {
        return false;
    }
    // Strip optional port from entry for host comparison.
    let entry_host = strip_port(&entry);
    let host_only = strip_port(host_l);
    if entry_host.starts_with("*.") {
        let suffix = &entry_host[1..]; // ".example.com"
        host_only.ends_with(suffix) || host_only == &entry_host[2..]
    } else {
        host_only == entry_host
    }
}

fn strip_port(host: &str) -> &str {
    if host.starts_with('[') {
        // IPv6 literal [addr] or [addr]:port
        if let Some(end) = host.find(']') {
            return &host[..=end];
        }
        return host;
    }
    // hostname:port — only split on last colon if it looks like port
    if let Some((h, port)) = host.rsplit_once(':') {
        if port.chars().all(|c| c.is_ascii_digit()) && !h.is_empty() {
            return h;
        }
    }
    host
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_human_allows_any() {
        let p = Policy::default();
        assert!(p
            .check_run_binary(PolicyPrincipal::Human, "/usr/bin/printenv")
            .is_ok());
    }

    #[test]
    fn agent_allowlist() {
        let p = Policy::default();
        assert!(p.check_run_binary(PolicyPrincipal::Agent, "gh").is_ok());
        assert!(p
            .check_run_binary(PolicyPrincipal::Agent, "printenv")
            .is_err());
    }

    #[test]
    fn binary_name_strips_path() {
        assert_eq!(binary_name("/usr/bin/curl"), "curl");
        assert_eq!(binary_name("printenv"), "printenv");
    }

    #[test]
    fn http_agent_localhost_ok_remote_denied() {
        let p = Policy::default();
        assert!(p
            .check_http_host(PolicyPrincipal::Agent, "127.0.0.1", None)
            .is_ok());
        assert!(p
            .check_http_host(PolicyPrincipal::Agent, "localhost", None)
            .is_ok());
        assert!(p
            .check_http_host(PolicyPrincipal::Agent, "api.github.com", None)
            .is_err());
    }

    #[test]
    fn http_agent_allowlist_host() {
        let mut p = Policy::default();
        p.http.agent_allowed_hosts = vec!["api.github.com".into(), "*.example.com".into()];
        assert!(p
            .check_http_host(PolicyPrincipal::Agent, "api.github.com", None)
            .is_ok());
        assert!(p
            .check_http_host(PolicyPrincipal::Agent, "foo.example.com", None)
            .is_ok());
        assert!(p
            .check_http_host(PolicyPrincipal::Agent, "evil.com", None)
            .is_err());
    }

    #[test]
    fn http_human_allow_all_default() {
        let p = Policy::default();
        assert!(p
            .check_http_host(PolicyPrincipal::Human, "anywhere.example", None)
            .is_ok());
    }

    #[test]
    fn http_profile_allowlist_restricts() {
        let p = Policy::default();
        let profile = vec!["allowed.example".to_string()];
        assert!(p
            .check_http_host(PolicyPrincipal::Human, "allowed.example", Some(&profile))
            .is_ok());
        assert!(p
            .check_http_host(PolicyPrincipal::Human, "other.example", Some(&profile))
            .is_err());
    }

    #[test]
    fn default_json_parses() {
        let p: Policy = serde_json::from_str(DEFAULT_POLICY_JSON).unwrap();
        assert!(p.http.human_allow_all);
        assert!(p.http.agent_allow_localhost);
        assert_eq!(p.http.max_redirects, 3);
        assert_eq!(p.transfer.max_bytes_agent, 104_857_600);
        assert!(!p.transfer.allow_path_parent);
    }

    #[test]
    fn transfer_rejects_parent_dir() {
        let p = Policy::default();
        assert!(p.check_transfer_local_path("/tmp/../etc/passwd").is_err());
        assert!(p.check_transfer_local_path("/tmp/ok.bin").is_ok());
    }

    #[test]
    fn transfer_prefix_allowlist() {
        let mut p = Policy::default();
        p.transfer.local_path_prefixes = vec!["/work".into()];
        assert!(p.check_transfer_local_path("/work/a.tgz").is_ok());
        assert!(p.check_transfer_local_path("/other/a.tgz").is_err());
        // Component boundary check: `/work` must NEVER allow `/work-secret/...`.
        assert!(p.check_transfer_local_path("/work-secret/a.tgz").is_err());
    }
}

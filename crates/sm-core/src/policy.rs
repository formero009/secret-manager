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

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: 1,
            run: RunPolicy::default(),
            http: HttpPolicy::default(),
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
                    Err(format!(
                        "binary '{binary}' is not in human run allowlist"
                    ))
                }
            }
            PolicyPrincipal::Agent => {
                if allowlist_contains(&self.run.agent_allowed_binaries, &binary) {
                    Ok(binary)
                } else {
                    Err(format!(
                        "binary '{binary}' is not in agent run allowlist"
                    ))
                }
            }
        }
    }

    /// Check whether principal may HTTP to `host` under global + optional profile allowlists.
    ///
    /// `profile_hosts` is an optional per-profile allowlist (empty = no extra restriction).
    /// When non-empty, host must match both global policy and the profile list.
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
                return Err(format!(
                    "host '{host}' is not in http profile allowlist"
                ));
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
    host_l == "localhost"
        || host_l == "127.0.0.1"
        || host_l == "::1"
        || host_l == "[::1]"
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
        assert!(p
            .check_run_binary(PolicyPrincipal::Agent, "gh")
            .is_ok());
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
    }
}

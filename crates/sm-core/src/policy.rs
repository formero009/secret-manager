//! Policy loaded from `$SM_HOME/vault/policy.json` and integrity-protected by
//! `$SM_HOME/vault/policy.sig` (`HMAC-SHA256(master_key, "sm/policy-v1:" || policy_bytes)`).

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::crypto::MasterKey;
use crate::error::{Error, Result};
use crate::hub_e2ee::{ct_eq, hmac_sha256};
use crate::paths::SmPaths;
use crate::platform::private_fs;

const POLICY_SIG_PREFIX: &[u8] = b"sm/policy-v1:";

/// Unbypassable high-risk interpreters / env-dump binaries rejected whenever
/// `use.run` injects any secret (`!with_secrets.is_empty()`), regardless of
/// principal or allowlist configuration.
const FORBIDDEN_SECRET_RUN_EXACT: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "ksh",
    "csh",
    "tcsh",
    "cmd",
    "powershell",
    "pwsh",
    "python",
    "python3",
    "node",
    "deno",
    "bun",
    "perl",
    "ruby",
    "php",
    "lua",
    "env",
    "printenv",
    "awk",
    "sed",
    "base64",
    "xxd",
    "hexdump",
    "od",
    "cat",
    "tee",
    "dd",
];

const FORBIDDEN_SECRET_RUN_VERSIONED_PREFIXES: &[&str] =
    &["python", "perl", "ruby", "php", "lua", "node"];

/// Default `vault/policy.json` written at `sm init`.
///
/// Field notes:
/// - `run.human_allow_all`: false by default (least privilege).
/// - `run.human_allowed_binaries`: empty by default; grant via `sm policy allow-run`.
/// - `run.agent_allowed_binaries`: agent `use.run` allowlist (basename of argv[0]).
/// - `http.human_allow_all` / `http.human_allowed_hosts`: human HTTP host policy.
/// - `http.agent_allow_localhost`: agent may call loopback without explicit hosts.
/// - `http.agent_allowed_hosts`: extra hosts for agent (`*.example.com` ok).
/// - `http.max_redirects` / `http.default_timeout_ms`: client limits for `use.http`.
/// - `transfer.*`: path-level scp put/get size and local path constraints.
pub const DEFAULT_POLICY_JSON: &str = r#"{
  "version": 1,
  "run": {
    "human_allow_all": false,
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
    /// If true, human may run allow-unrestricted non-forbidden binaries (defaults to false).
    #[serde(default)]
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
            human_allow_all: false,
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
    /// Read `policy.json` without signature verification (display-only, e.g. `sm policy list`).
    /// Security-sensitive execution paths MUST call [`Self::load_verified`].
    pub fn load(paths: &SmPaths) -> Result<Self> {
        load_from_path(&paths.policy_json())
    }

    /// Compute `HMAC-SHA256(master_key, "sm/policy-v1:" || policy_bytes)`.
    pub fn sign_bytes(master: &MasterKey, policy_bytes: &[u8]) -> [u8; 32] {
        let mut msg = Vec::with_capacity(POLICY_SIG_PREFIX.len() + policy_bytes.len());
        msg.extend_from_slice(POLICY_SIG_PREFIX);
        msg.extend_from_slice(policy_bytes);
        hmac_sha256(master.as_bytes(), &msg)
    }

    /// Atomically write raw `policy.json` bytes and its `policy.sig` HMAC signature (`0600`).
    pub fn write_raw_signed(
        paths: &SmPaths,
        master: &MasterKey,
        policy_bytes: &[u8],
    ) -> Result<()> {
        let sig = Self::sign_bytes(master, policy_bytes);
        let mut sig_hex = HEXLOWER.encode(&sig);
        sig_hex.push('\n');
        private_fs().atomic_write_private(&paths.policy_json(), policy_bytes)?;
        private_fs().atomic_write_private(&paths.policy_sig(), sig_hex.as_bytes())?;
        Ok(())
    }

    /// Serialize `policy` to pretty JSON, atomically persist `policy.json`, and write `policy.sig`.
    pub fn write_signed(paths: &SmPaths, master: &MasterKey, policy: &Policy) -> Result<()> {
        let mut bytes = serde_json::to_vec_pretty(policy)
            .map_err(|e| Error::Internal(format!("policy encode: {e}")))?;
        bytes.push(b'\n');
        Self::write_raw_signed(paths, master, &bytes)
    }

    /// Load `vault/policy.json` only after constant-time HMAC verification against
    /// `vault/policy.sig` using `master`. Fails closed on missing, insecure, corrupt,
    /// or tampered files.
    pub fn load_verified(paths: &SmPaths, master: &MasterKey) -> Result<Self> {
        let policy_path = paths.policy_json();
        let sig_path = paths.policy_sig();
        if fs_err::symlink_metadata(&policy_path).is_err()
            || fs_err::symlink_metadata(&sig_path).is_err()
        {
            return Err(Error::PolicyDenied(
                "policy signature verification failed (missing policy.json or policy.sig)".into(),
            ));
        }
        private_fs()
            .validate_private_regular_file(&policy_path)
            .map_err(|_| Error::PolicyDenied("policy signature verification failed".into()))?;
        private_fs()
            .validate_private_regular_file(&sig_path)
            .map_err(|_| Error::PolicyDenied("policy signature verification failed".into()))?;
        let policy_bytes = fs_err::read(&policy_path)?;
        let sig_text = fs_err::read_to_string(&sig_path)?;
        let provided = HEXLOWER
            .decode(sig_text.trim().to_ascii_lowercase().as_bytes())
            .map_err(|_| Error::PolicyDenied("policy signature verification failed".into()))?;
        let expected = Self::sign_bytes(master, &policy_bytes);
        if !ct_eq(&provided, &expected) {
            return Err(Error::PolicyDenied(
                "policy signature verification failed (policy.json may have been tampered)".into(),
            ));
        }
        serde_json::from_slice::<Policy>(&policy_bytes)
            .map_err(|e| Error::PolicyDenied(format!("policy.json is invalid: {e}")))
    }

    pub fn default_json() -> &'static str {
        DEFAULT_POLICY_JSON
    }

    /// Check whether principal may execute `argv[0]` under run policy when injecting secrets.
    ///
    /// High-risk interpreters and environment-dump utilities are unconditionally blocked
    /// whenever `has_secrets` is true, regardless of principal or allowlist configuration.
    pub fn check_run_binary_with_secrets(
        &self,
        principal: PolicyPrincipal,
        argv0: &str,
        has_secrets: bool,
    ) -> std::result::Result<String, String> {
        let binary = binary_name(argv0);
        if has_secrets && is_forbidden_secret_run_binary(&binary) {
            return Err(format!(
                "binary '{binary}' is forbidden when injecting secrets; use 'sm ssh', 'sm transfer', or 'sm http' instead"
            ));
        }
        match principal {
            PolicyPrincipal::Human => {
                if self.run.human_allow_all {
                    return Ok(binary);
                }
                if allowlist_contains(&self.run.human_allowed_binaries, &binary) {
                    Ok(binary)
                } else {
                    Err(format!(
                        "binary '{binary}' is not in human run allowlist (authorize with 'sm policy allow-run {binary}')"
                    ))
                }
            }
            PolicyPrincipal::Agent => {
                if allowlist_contains(&self.run.agent_allowed_binaries, &binary) {
                    Ok(binary)
                } else {
                    Err(format!(
                        "binary '{binary}' is not in agent run allowlist (authorize with 'sm policy allow-run {binary} --agent')"
                    ))
                }
            }
        }
    }

    /// Check whether principal may execute `argv[0]` under run policy (conservatively assumes secrets).
    pub fn check_run_binary(
        &self,
        principal: PolicyPrincipal,
        argv0: &str,
    ) -> std::result::Result<String, String> {
        self.check_run_binary_with_secrets(principal, argv0, true)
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

/// Basename of argv[0] for allowlist matching (handles both `/` and `\`).
pub fn binary_name(argv0: &str) -> String {
    let normalized = argv0.rsplit(['/', '\\']).next().unwrap_or(argv0);
    if normalized.is_empty() {
        argv0.to_string()
    } else {
        normalized.to_string()
    }
}

/// Returns true if `binary` is a high-risk interpreter or environment-dump utility
/// that must never receive injected secret environment variables via `sm run`.
pub fn is_forbidden_secret_run_binary(argv0: &str) -> bool {
    let base = binary_name(argv0).to_ascii_lowercase();
    let base = base.strip_suffix(".exe").unwrap_or(&base);
    if FORBIDDEN_SECRET_RUN_EXACT.contains(&base) {
        return true;
    }
    FORBIDDEN_SECRET_RUN_VERSIONED_PREFIXES
        .iter()
        .any(|prefix| {
            base.strip_prefix(prefix).is_some_and(|rest| {
                !rest.is_empty()
                    && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                    && rest.bytes().any(|b| b.is_ascii_digit())
            })
        })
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
    fn default_human_denies_by_default_and_blocks_interpreters() {
        let p = Policy::default();
        assert!(p
            .check_run_binary(PolicyPrincipal::Human, "/usr/bin/printenv")
            .is_err());
        assert!(p
            .check_run_binary(PolicyPrincipal::Human, "my-safe-tool")
            .is_err());

        // Even with human_allow_all = true, forbidden interpreters are blocked when injecting secrets.
        let mut permissive = Policy::default();
        permissive.run.human_allow_all = true;
        for bad in [
            "sh",
            "/bin/bash",
            "zsh",
            "python3",
            "/usr/bin/python3.11",
            "node",
            "env",
            "printenv",
            "base64",
            "cat",
            "dd",
            "awk",
            "sed",
            "pwsh.exe",
        ] {
            assert!(
                permissive
                    .check_run_binary_with_secrets(PolicyPrincipal::Human, bad, true)
                    .is_err(),
                "expected {bad} to be blocked"
            );
            assert!(
                permissive
                    .check_run_binary_with_secrets(PolicyPrincipal::Agent, bad, true)
                    .is_err(),
                "expected agent {bad} to be blocked"
            );
        }
        // Without secret injection, non-allowlisted check uses normal allowlist rules.
        assert!(permissive
            .check_run_binary_with_secrets(PolicyPrincipal::Human, "env", false)
            .is_ok());
    }

    #[test]
    fn policy_hmac_signature_detects_tampering() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(tmp.path());
        private_fs().ensure_private_dir(&paths.vault_dir()).unwrap();
        let master = MasterKey::generate();
        let mut policy = Policy::default();
        policy.run.human_allowed_binaries.push("mytool".into());
        Policy::write_signed(&paths, &master, &policy).unwrap();

        let loaded = Policy::load_verified(&paths, &master).unwrap();
        assert!(loaded
            .check_run_binary(PolicyPrincipal::Human, "mytool")
            .is_ok());

        // Wrong master key rejected.
        let other = MasterKey::generate();
        assert!(matches!(
            Policy::load_verified(&paths, &other),
            Err(Error::PolicyDenied(_))
        ));

        // Tampering policy.json rejected.
        let raw = fs_err::read_to_string(paths.policy_json()).unwrap();
        let tampered = raw.replace("\"human_allow_all\": false", "\"human_allow_all\": true");
        fs_err::write(paths.policy_json(), tampered).unwrap();
        assert!(matches!(
            Policy::load_verified(&paths, &master),
            Err(Error::PolicyDenied(_))
        ));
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

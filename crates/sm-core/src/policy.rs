//! Policy loaded from `$SM_HOME/vault/policy.json`.

use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::error::Result;
use crate::paths::SmPaths;

pub const DEFAULT_POLICY_JSON: &str = r#"{
  "version": 1,
  "run": {
    "human_allow_all": true,
    "human_allowed_binaries": [],
    "agent_allowed_binaries": ["gh", "curl"]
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

fn default_true() -> bool {
    true
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: 1,
            run: RunPolicy::default(),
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
}

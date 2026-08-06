use std::path::{Path, PathBuf};

/// Resolved `$SM_HOME` or default `~/.sm` layout.
#[derive(Debug, Clone)]
pub struct SmPaths {
    pub root: PathBuf,
}

impl SmPaths {
    /// Resolve home: `SM_HOME` env if set, else `~/.sm`.
    pub fn resolve() -> crate::Result<Self> {
        if let Ok(home) = std::env::var("SM_HOME") {
            if !home.is_empty() {
                return Ok(Self {
                    root: PathBuf::from(home),
                });
            }
        }
        let home = dirs_home()?;
        Ok(Self {
            root: home.join(".sm"),
        })
    }

    pub fn from_root(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn config_toml(&self) -> PathBuf {
        self.root.join("config.toml")
    }

    pub fn vault_dir(&self) -> PathBuf {
        self.root.join("vault")
    }

    pub fn manifest(&self) -> PathBuf {
        self.vault_dir().join("manifest.json")
    }

    pub fn master_wrap(&self) -> PathBuf {
        self.vault_dir().join("master.wrap")
    }

    pub fn entries_dir(&self) -> PathBuf {
        self.vault_dir().join("entries")
    }

    pub fn entry_path(&self, id: &str) -> PathBuf {
        self.entries_dir().join(format!("{id}.bin"))
    }

    pub fn profiles_dir(&self) -> PathBuf {
        self.vault_dir().join("profiles")
    }

    pub fn policy_json(&self) -> PathBuf {
        self.vault_dir().join("policy.json")
    }

    pub fn audit_log(&self) -> PathBuf {
        self.vault_dir().join("audit.log")
    }

    pub fn runtime_dir(&self) -> PathBuf {
        self.root.join("runtime")
    }

    pub fn session_file(&self) -> PathBuf {
        self.runtime_dir().join("session")
    }

    pub fn socket_path(&self) -> PathBuf {
        self.runtime_dir().join("smd.sock")
    }

    pub fn pid_file(&self) -> PathBuf {
        self.runtime_dir().join("smd.pid")
    }

    pub fn daemon_lock_file(&self) -> PathBuf {
        self.runtime_dir().join("smd.lock")
    }

    /// Token authenticating the human CLI (0600).
    pub fn human_token_file(&self) -> PathBuf {
        self.runtime_dir().join("human.token")
    }

    /// Token authenticating agent clients (0600).
    pub fn agent_token_file(&self) -> PathBuf {
        self.runtime_dir().join("agent.token")
    }

    pub fn is_initialized(&self) -> bool {
        self.manifest().is_file() && self.master_wrap().is_file()
    }
}

fn dirs_home() -> crate::Result<PathBuf> {
    if let Ok(h) = std::env::var("HOME") {
        if !h.is_empty() {
            return Ok(PathBuf::from(h));
        }
    }
    // Fallback for non-Unix (future)
    if let Ok(h) = std::env::var("USERPROFILE") {
        if !h.is_empty() {
            return Ok(PathBuf::from(h));
        }
    }
    Err(crate::Error::Internal(
        "cannot determine home directory".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // Serialize env-mutating tests.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn sm_home_override() {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        // SAFETY: single-threaded test under mutex
        std::env::set_var("SM_HOME", dir.path());
        let p = SmPaths::resolve().unwrap();
        assert_eq!(p.root(), dir.path());
        std::env::remove_var("SM_HOME");
    }

    #[test]
    fn layout_paths() {
        let p = SmPaths::from_root("/tmp/sm-test");
        assert_eq!(p.manifest(), PathBuf::from("/tmp/sm-test/vault/manifest.json"));
        assert_eq!(
            p.entry_path("abc"),
            PathBuf::from("/tmp/sm-test/vault/entries/abc.bin")
        );
        assert_eq!(
            p.session_file(),
            PathBuf::from("/tmp/sm-test/runtime/session")
        );
    }
}

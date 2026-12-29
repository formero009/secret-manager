use std::path::{Path, PathBuf};

use fs_err as fs;
use sha2::{Digest, Sha256};

use crate::platform::{platform_paths, private_fs};
use crate::tombstone::SyncItemKind;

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
        let home = platform_paths().default_sm_home()?;
        Ok(Self { root: home })
    }

    pub fn from_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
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

    /// Cluster-shared managed machine roster (`$SM_HOME/vault/machines/`).
    pub fn machines_dir(&self) -> PathBuf {
        self.vault_dir().join("machines")
    }

    pub fn machine_record_path(&self, machine_id: &str) -> PathBuf {
        self.machines_dir().join(format!("{machine_id}.json"))
    }

    /// Only the name digest survives local expiry. Keep this outside the
    /// vault so neither sync bundles nor machine exports carry the marker.
    pub(crate) fn local_expiry(&self, kind: SyncItemKind, name: &str) -> PathBuf {
        self.root.join("expired-local").join(format!(
            "{}-{:x}",
            kind.as_str(),
            Sha256::digest(name.as_bytes())
        ))
    }

    /// Cluster-shared soft-delete tombstones (`$SM_HOME/vault/tombstones.json`).
    pub fn tombstones_file(&self) -> PathBuf {
        self.vault_dir().join("tombstones.json")
    }

    /// Local-only dual-slot key capsule (`$SM_HOME/device_capsule.json`).
    /// Never synced or exported in backups / cluster join packages.
    pub fn device_capsule_file(&self) -> PathBuf {
        self.root.join("device_capsule.json")
    }

    /// Local-only managed machine identity (`$SM_HOME/machine.json`).
    /// Lives outside `vault/` so sync and migration never overwrite peer identity.
    pub fn machine_file(&self) -> PathBuf {
        self.root.join("machine.json")
    }

    /// Local-only authorized workspace registry (`$SM_HOME/workspaces.json`).
    /// Lives outside `vault/` and is never synced across machines.
    pub fn workspaces_file(&self) -> PathBuf {
        self.root.join("workspaces.json")
    }

    /// Local-only sync backend configuration (`$SM_HOME/sync.json`).
    /// Lives outside `vault/` and is never synced across machines.
    pub fn sync_config_file(&self) -> PathBuf {
        self.root.join("sync.json")
    }

    pub fn policy_json(&self) -> PathBuf {
        self.vault_dir().join("policy.json")
    }

    pub fn policy_sig(&self) -> PathBuf {
        self.vault_dir().join("policy.sig")
    }

    pub fn get_backoff_file(&self) -> PathBuf {
        self.runtime_dir().join("get_backoff.json")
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
        platform_paths().rpc_endpoint_path(&self.runtime_dir())
    }

    pub fn known_hosts_path(&self) -> PathBuf {
        platform_paths().default_known_hosts()
    }

    pub fn pid_file(&self) -> PathBuf {
        self.runtime_dir().join("smd.pid")
    }

    pub fn daemon_lock_file(&self) -> PathBuf {
        self.runtime_dir().join("smd.lock")
    }

    /// Cross-process lock shared by migration snapshots and all vault/profile
    /// mutation paths. It lives under runtime and is never part of a package.
    pub fn migration_lock_file(&self) -> PathBuf {
        self.runtime_dir().join("migration.lock")
    }

    /// Sibling lock serializing publication of a new vault root.
    pub fn publication_lock_file(&self) -> PathBuf {
        let parent = self
            .root
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = self
            .root
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty())
            .unwrap_or("sm");
        parent.join(format!(".{name}.publication.lock"))
    }

    /// Backward-compatible name for the vault publication lock.
    pub fn init_lock_file(&self) -> PathBuf {
        self.publication_lock_file()
    }

    /// Token authenticating the human CLI (0600).
    pub fn human_token_file(&self) -> PathBuf {
        self.runtime_dir().join("human.token")
    }

    /// Token authenticating agent clients (0600).
    pub fn agent_token_file(&self) -> PathBuf {
        self.runtime_dir().join("agent.token")
    }

    /// Internal token authenticating forwarded peer RPC calls (0600).
    pub fn peer_forward_token_file(&self) -> PathBuf {
        self.runtime_dir().join("peer_forward.token")
    }

    pub fn is_initialized(&self) -> bool {
        private_fs()
            .validate_private_regular_file(&self.manifest())
            .is_ok()
            && private_fs()
                .validate_private_regular_file(&self.master_wrap())
                .is_ok()
    }

    /// Check core-file existence independently from security validation.
    ///
    /// Initialization must refuse to overwrite an incomplete or insecure
    /// vault instead of treating it as absent.
    pub fn has_core_files(&self) -> bool {
        fs::symlink_metadata(self.manifest()).is_ok()
            || fs::symlink_metadata(self.master_wrap()).is_ok()
    }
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
        assert_eq!(
            p.manifest(),
            PathBuf::from("/tmp/sm-test/vault/manifest.json")
        );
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

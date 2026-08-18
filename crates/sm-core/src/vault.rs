//! Vault lifecycle: init, unlock, CRUD for secrets.

use chrono::Utc;
use fs_err as fs;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{decrypt_entry, encrypt_entry, MasterKey, MasterWrap, RecoveryKey};
use crate::error::{Error, Result};
use crate::migrate::acquire_mutation_lock;
use crate::paths::SmPaths;
use crate::platform::private_fs;
use crate::session::Session;
use crate::types::{EntryMeta, SecretKind, SecretPayload};

pub const FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub format_version: u32,
    pub created_at: chrono::DateTime<Utc>,
    pub entries: Vec<EntryMeta>,
}

impl Manifest {
    fn new() -> Self {
        Self {
            format_version: FORMAT_VERSION,
            created_at: Utc::now(),
            entries: Vec::new(),
        }
    }

    fn find_by_name(&self, name: &str) -> Option<&EntryMeta> {
        self.entries.iter().find(|e| e.name == name)
    }

    fn find_by_name_mut(&mut self, name: &str) -> Option<&mut EntryMeta> {
        self.entries.iter_mut().find(|e| e.name == name)
    }
}

/// High-level vault operations bound to an `SmPaths` root.
pub struct Vault {
    paths: SmPaths,
}

impl Vault {
    pub fn new(paths: SmPaths) -> Self {
        Self { paths }
    }

    pub fn paths(&self) -> &SmPaths {
        &self.paths
    }

    pub fn is_initialized(&self) -> bool {
        self.paths.is_initialized()
    }

    pub fn is_unlocked(&self) -> bool {
        Session::is_unlocked(&self.paths)
    }

    /// Initialize vault. Returns recovery key base32 (show once).
    pub fn init(&self, password: &str) -> Result<String> {
        if password.is_empty() {
            return Err(Error::InvalidInput("password must not be empty".into()));
        }

        // The root may not exist yet, so the publication lock lives beside it.
        // Re-check core files only after acquiring the cross-process lock so
        // concurrent publishers cannot both pass the precondition.
        let _publication_lock = private_fs().acquire_lock(&self.paths.publication_lock_file())?;
        if self.paths.has_core_files() {
            return Err(Error::AlreadyInitialized);
        }

        // Restrictive permissions on the complete private layout.
        set_dir_private(self.paths.root())?;
        set_dir_private(&self.paths.vault_dir())?;
        set_dir_private(&self.paths.entries_dir())?;
        set_dir_private(&self.paths.runtime_dir())?;

        let master = MasterKey::generate();
        let recovery = RecoveryKey::generate();
        let wrap = MasterWrap::create(&master, password, &recovery)?;
        write_json_private(&self.paths.master_wrap(), &wrap)?;

        let manifest = Manifest::new();
        write_json_private(&self.paths.manifest(), &manifest)?;

        // Minimal config.toml
        let config = "format_version = 1\n# sm config (P0)\n";
        write_bytes_private(&self.paths.config_toml(), config.as_bytes())?;

        // Default policy (agent run allowlist, human allow-all)
        write_bytes_private(
            &self.paths.policy_json(),
            crate::policy::DEFAULT_POLICY_JSON.as_bytes(),
        )?;

        // Auto-unlock after init for convenience
        Session::save(&self.paths, &master)?;

        Ok(recovery.to_base32())
    }

    pub fn unlock(&self, secret: &str) -> Result<()> {
        if !self.is_initialized() {
            return Err(Error::NotInitialized);
        }
        let wrap: MasterWrap = read_json(&self.paths.master_wrap())?;
        let master = wrap.unlock_auto(secret)?;
        Session::save(&self.paths, &master)?;
        Ok(())
    }

    pub fn lock(&self) -> Result<()> {
        Session::clear(&self.paths)?;
        Ok(())
    }

    /// Change the vault password while keeping the recovery-key slot.
    ///
    /// Requires an unlocked session (or will unlock with `current_password` if locked).
    /// Recovery key continues to unlock the same master key.
    pub fn change_password(&self, current_password: &str, new_password: &str) -> Result<()> {
        if !self.is_initialized() {
            return Err(Error::NotInitialized);
        }
        if new_password.is_empty() {
            return Err(Error::InvalidInput("password must not be empty".into()));
        }
        let _mutation_lock = acquire_mutation_lock(&self.paths)?;
        let wrap: MasterWrap = read_json(&self.paths.master_wrap())?;
        // Prefer verifying with the provided current password (works even if unlocked via recovery).
        let master = wrap
            .unlock_with_password(current_password)
            .map_err(|_| Error::UnlockFailed)?;
        // If session is unlocked, also ensure it matches (defense in depth).
        if let Ok(session_mk) = Session::load(&self.paths) {
            if session_mk.as_bytes() != master.as_bytes() {
                return Err(Error::UnlockFailed);
            }
        }
        let new_wrap = wrap.change_password(&master, new_password)?;
        write_json_private(&self.paths.master_wrap(), &new_wrap)?;
        // Keep session unlocked with same master.
        Session::save(&self.paths, &master)?;
        Ok(())
    }

    pub fn require_master(&self) -> Result<MasterKey> {
        if !self.is_initialized() {
            return Err(Error::NotInitialized);
        }
        Session::load(&self.paths)
    }

    pub fn status(&self) -> VaultStatus {
        VaultStatus {
            home: self.paths.root().display().to_string(),
            initialized: self.is_initialized(),
            unlocked: self.is_unlocked(),
            entry_count: self.load_manifest().map(|m| m.entries.len()).unwrap_or(0),
        }
    }

    fn load_manifest(&self) -> Result<Manifest> {
        if !self.paths.manifest().is_file() {
            return Err(Error::NotInitialized);
        }
        read_json(&self.paths.manifest())
    }

    fn save_manifest(&self, m: &Manifest) -> Result<()> {
        write_json_private(&self.paths.manifest(), m)
    }

    pub fn set(&self, name: &str, kind: SecretKind, value: String) -> Result<EntryMeta> {
        validate_name(name)?;
        if value.is_empty() {
            return Err(Error::InvalidInput("secret value must not be empty".into()));
        }
        let _mutation_lock = acquire_mutation_lock(&self.paths)?;
        let master = self.require_master()?;
        let mut manifest = self.load_manifest()?;

        let now = Utc::now();
        let payload = SecretPayload::from_kind_and_value(kind, value);
        let payload_bytes = Zeroizing::new(
            serde_json::to_vec(&payload)
                .map_err(|e| Error::Internal(format!("serialize payload: {e}")))?,
        );

        let meta = if let Some(existing) = manifest.find_by_name_mut(name) {
            // Update in place
            existing.kind = kind;
            existing.updated_at = now;
            let id = existing.id.clone();
            let blob = encrypt_entry(&master, &id, &payload_bytes)?;
            write_bytes_private(&self.paths.entry_path(&id), &blob)?;
            existing.clone()
        } else {
            let id = Uuid::new_v4().to_string();
            let meta = EntryMeta {
                id: id.clone(),
                name: name.to_string(),
                kind,
                labels: labels_from_name(name),
                created_at: now,
                updated_at: now,
            };
            let blob = encrypt_entry(&master, &id, &payload_bytes)?;
            write_bytes_private(&self.paths.entry_path(&id), &blob)?;
            manifest.entries.push(meta.clone());
            meta
        };

        self.save_manifest(&manifest)?;
        Ok(meta)
    }

    pub fn get(&self, name: &str) -> Result<SecretPayload> {
        let master = self.require_master()?;
        let manifest = self.load_manifest()?;
        let meta = manifest
            .find_by_name(name)
            .ok_or_else(|| Error::NotFound(name.to_string()))?;
        let entry_path = self.paths.entry_path(&meta.id);
        private_fs().validate_private_regular_file(&entry_path)?;
        let blob = fs::read(entry_path)?;
        let pt = Zeroizing::new(decrypt_entry(&master, &meta.id, &blob)?);
        let payload: SecretPayload = serde_json::from_slice(&pt)
            .map_err(|e| Error::Crypto(format!("corrupt entry payload: {e}")))?;
        Ok(payload)
    }

    pub fn list(&self) -> Result<Vec<EntryMeta>> {
        // List metadata does not require unlock per SPEC agent list; P0 human path: allow locked list of names from manifest
        let manifest = self.load_manifest()?;
        let mut entries = manifest.entries;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    pub fn rm(&self, name: &str) -> Result<()> {
        let _mutation_lock = acquire_mutation_lock(&self.paths)?;
        let _master = self.require_master()?; // require unlock for destructive ops
        let mut manifest = self.load_manifest()?;
        let idx = manifest
            .entries
            .iter()
            .position(|e| e.name == name)
            .ok_or_else(|| Error::NotFound(name.to_string()))?;
        let meta = manifest.entries.remove(idx);
        let path = self.paths.entry_path(&meta.id);
        if path.is_file() {
            private_fs().remove_private(&path)?;
        }
        self.save_manifest(&manifest)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultStatus {
    pub home: String,
    pub initialized: bool,
    pub unlocked: bool,
    pub entry_count: usize,
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(Error::InvalidInput("name must not be empty".into()));
    }
    if name.len() > 256 {
        return Err(Error::InvalidInput("name too long".into()));
    }
    if name.starts_with('/') || name.ends_with('/') || name.contains("//") {
        return Err(Error::InvalidInput(
            "name must not start/end with '/' or contain '//'".into(),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '/' || c == '_' || c == '-' || c == '.')
    {
        return Err(Error::InvalidInput(
            "name may only contain alphanumerics, '/', '_', '-', '.'".into(),
        ));
    }
    Ok(())
}

fn labels_from_name(name: &str) -> Vec<String> {
    name.split('/')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect()
}

fn set_dir_private(path: &std::path::Path) -> Result<()> {
    private_fs().ensure_private_dir(path)
}

fn write_bytes_private(path: &std::path::Path, data: &[u8]) -> Result<()> {
    private_fs().atomic_write_private(path, data)
}

fn write_json_private<T: Serialize>(path: &std::path::Path, value: &T) -> Result<()> {
    let data = serde_json::to_vec_pretty(value)
        .map_err(|e| Error::Internal(format!("json encode: {e}")))?;
    write_bytes_private(path, &data)
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &std::path::Path) -> Result<T> {
    private_fs().validate_private_regular_file(path)?;
    let data = fs::read(path)?;
    serde_json::from_slice(&data).map_err(|e| Error::Internal(format!("json decode: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::thread;
    use std::time::Duration;

    fn temp_vault() -> (tempfile::TempDir, Vault) {
        let dir = tempfile::tempdir().unwrap();
        let v = Vault::new(SmPaths::from_root(dir.path()));
        (dir, v)
    }

    #[test]
    fn init_set_get_list_rm_lock_unlock() {
        let (_dir, v) = temp_vault();
        assert!(!v.is_initialized());
        let recovery = v.init("test-password-123").unwrap();
        assert!(v.is_initialized());
        assert!(v.is_unlocked());

        let meta = v
            .set("ssh/prod", SecretKind::Password, "hunter2".into())
            .unwrap();
        assert_eq!(meta.name, "ssh/prod");
        assert_eq!(meta.kind, SecretKind::Password);

        let payload = v.get("ssh/prod").unwrap();
        assert_eq!(payload.value(), "hunter2");

        v.set("api/github", SecretKind::Token, "ghp_abc".into())
            .unwrap();
        let list = v.list().unwrap();
        assert_eq!(list.len(), 2);

        // disk has no plaintext
        let entries_dir = v.paths().entries_dir();
        for ent in fs::read_dir(&entries_dir).unwrap() {
            let data = fs::read(ent.unwrap().path()).unwrap();
            let s = String::from_utf8_lossy(&data);
            assert!(!s.contains("hunter2"));
            assert!(!s.contains("ghp_abc"));
        }
        let manifest_raw = fs::read_to_string(v.paths().manifest()).unwrap();
        assert!(!manifest_raw.contains("hunter2"));

        v.lock().unwrap();
        assert!(!v.is_unlocked());
        assert!(matches!(v.get("ssh/prod"), Err(Error::Locked)));

        // wrong password
        assert!(matches!(v.unlock("wrong"), Err(Error::UnlockFailed)));

        // recovery unlock
        v.unlock(&recovery).unwrap();
        assert_eq!(v.get("ssh/prod").unwrap().value(), "hunter2");

        // password unlock
        v.lock().unwrap();
        v.unlock("test-password-123").unwrap();

        // update
        v.set("ssh/prod", SecretKind::Password, "newpass".into())
            .unwrap();
        assert_eq!(v.get("ssh/prod").unwrap().value(), "newpass");

        v.rm("ssh/prod").unwrap();
        assert!(matches!(v.get("ssh/prod"), Err(Error::NotFound(_))));
        assert_eq!(v.list().unwrap().len(), 1);

        // double init fails without rewriting either core file
        let manifest_before = fs::read(v.paths().manifest()).unwrap();
        let wrap_before = fs::read(v.paths().master_wrap()).unwrap();
        assert!(matches!(v.init("x"), Err(Error::AlreadyInitialized)));
        assert_eq!(fs::read(v.paths().manifest()).unwrap(), manifest_before);
        assert_eq!(fs::read(v.paths().master_wrap()).unwrap(), wrap_before);
    }

    #[test]
    fn init_rejects_incomplete_core_without_rewriting_existing_file() {
        let (_dir, v) = temp_vault();
        private_fs()
            .ensure_private_dir(&v.paths().vault_dir())
            .unwrap();
        let original = br#"{"existing":"manifest"}"#;
        fs::write(v.paths().manifest(), original).unwrap();

        assert!(matches!(
            v.init("new-password"),
            Err(Error::AlreadyInitialized)
        ));
        assert_eq!(fs::read(v.paths().manifest()).unwrap(), original);
        assert!(!v.paths().master_wrap().exists());
    }

    #[test]
    fn init_rejects_master_wrap_without_manifest() {
        let (_dir, v) = temp_vault();
        private_fs()
            .ensure_private_dir(&v.paths().vault_dir())
            .unwrap();
        let original = b"existing master wrap";
        fs::write(v.paths().master_wrap(), original).unwrap();

        assert!(matches!(
            v.init("new-password"),
            Err(Error::AlreadyInitialized)
        ));
        assert_eq!(fs::read(v.paths().master_wrap()).unwrap(), original);
        assert!(!v.paths().manifest().exists());
    }

    #[cfg(unix)]
    #[test]
    fn init_rejects_insecure_core_without_rewriting_existing_file() {
        use std::os::unix::fs::PermissionsExt;

        let (_dir, v) = temp_vault();
        private_fs()
            .ensure_private_dir(&v.paths().vault_dir())
            .unwrap();
        let original = br#"{"existing":"insecure"}"#;
        fs::write(v.paths().manifest(), original).unwrap();
        fs::set_permissions(v.paths().manifest(), std::fs::Permissions::from_mode(0o644)).unwrap();

        assert!(matches!(
            v.init("new-password"),
            Err(Error::AlreadyInitialized)
        ));
        assert_eq!(fs::read(v.paths().manifest()).unwrap(), original);
        assert_eq!(
            fs::metadata(v.paths().manifest())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert!(!v.paths().master_wrap().exists());
    }

    #[test]
    fn concurrent_init_has_one_winner_across_processes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("home");
        let gate = dir.path().join("start");
        let result_a = dir.path().join("result-a");
        let result_b = dir.path().join("result-b");
        let exe = std::env::current_exe().unwrap();

        let spawn_worker = |result: &std::path::Path| {
            Command::new(&exe)
                .args(["--exact", "vault::tests::init_worker", "--nocapture"])
                .env("SM_TEST_INIT_ROOT", &root)
                .env("SM_TEST_INIT_GATE", &gate)
                .env("SM_TEST_INIT_RESULT", result)
                .spawn()
                .unwrap()
        };

        let mut worker_a = spawn_worker(&result_a);
        let mut worker_b = spawn_worker(&result_b);
        thread::sleep(Duration::from_millis(50));
        fs::write(&gate, b"start").unwrap();

        assert!(worker_a.wait().unwrap().success());
        assert!(worker_b.wait().unwrap().success());
        let outcomes = [
            fs::read_to_string(&result_a).unwrap(),
            fs::read_to_string(&result_b).unwrap(),
        ];
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| outcome.trim() == "ok")
                .count(),
            1
        );
        assert!(outcomes
            .iter()
            .all(|outcome| matches!(outcome.trim(), "ok" | "already" | "locked")));
        assert!(SmPaths::from_root(&root).is_initialized());
    }

    #[test]
    fn init_worker() {
        let (Ok(root), Ok(gate), Ok(result)) = (
            std::env::var("SM_TEST_INIT_ROOT"),
            std::env::var("SM_TEST_INIT_GATE"),
            std::env::var("SM_TEST_INIT_RESULT"),
        ) else {
            return;
        };

        while !std::path::Path::new(&gate).exists() {
            thread::sleep(Duration::from_millis(1));
        }
        let outcome = match Vault::new(SmPaths::from_root(root)).init("parallel-init") {
            Ok(_) => "ok",
            Err(Error::AlreadyInitialized) => "already",
            Err(Error::Io(_)) => "locked",
            Err(_) => "other",
        };
        fs::write(result, outcome).unwrap();
    }

    #[test]
    fn change_password_keeps_recovery() {
        let (_dir, v) = temp_vault();
        let recovery = v.init("old-pass").unwrap();
        v.set("x", SecretKind::Password, "val".into()).unwrap();
        v.change_password("old-pass", "new-pass").unwrap();
        v.lock().unwrap();
        assert!(matches!(v.unlock("old-pass"), Err(Error::UnlockFailed)));
        v.unlock("new-pass").unwrap();
        assert_eq!(v.get("x").unwrap().value(), "val");
        v.lock().unwrap();
        v.unlock(&recovery).unwrap();
        assert_eq!(v.get("x").unwrap().value(), "val");
    }

    #[test]
    fn name_validation() {
        let (_dir, v) = temp_vault();
        v.init("pw").unwrap();
        assert!(v.set("", SecretKind::Blob, "x".into()).is_err());
        assert!(v.set("/bad", SecretKind::Blob, "x".into()).is_err());
        assert!(v.set("has space", SecretKind::Blob, "x".into()).is_err());
        assert!(v.set("ok/name_1.2-3", SecretKind::Blob, "x".into()).is_ok());
    }
}

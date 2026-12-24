//! Vault lifecycle: init, unlock, CRUD for secrets.

use chrono::{DateTime, Utc};
use fs_err as fs;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{decrypt_entry, encrypt_entry, MasterKey, MasterWrap, RecoveryKey};
use crate::error::{Error, Result};
use crate::machine::current_machine_id;
use crate::migrate::acquire_mutation_lock;
use crate::paths::SmPaths;
use crate::platform::private_fs;
use crate::session::Session;
use crate::tombstone::{SyncItemKind, TombstoneRecord, TombstoneStore};
use crate::types::{
    default_revision, normalize_description, EntryMeta, SecretKind, SecretPayload, SweepSummary,
    SyncScope,
};

pub const FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub format_version: u32,
    pub created_at: chrono::DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage_id: Option<String>,
    pub entries: Vec<EntryMeta>,
}

impl Manifest {
    fn new(lineage_id: Option<String>) -> Self {
        Self {
            format_version: FORMAT_VERSION,
            created_at: Utc::now(),
            lineage_id,
            entries: Vec::new(),
        }
    }

    pub(crate) fn load_from(paths: &SmPaths) -> Result<Self> {
        if !paths.manifest().is_file() {
            return Err(Error::NotInitialized);
        }
        read_json(&paths.manifest())
    }

    pub(crate) fn save_to(&self, paths: &SmPaths) -> Result<()> {
        write_json_private(&paths.manifest(), self)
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

        let manifest = Manifest::new(Some(master.lineage_id()));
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
        if self.load_manifest()?.lineage_id.is_none() {
            let _mutation_lock = acquire_mutation_lock(&self.paths)?;
            self.backfill_lineage_locked(&master)?;
        }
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
        self.backfill_lineage_locked(&master)?;
        // Keep session unlocked with same master.
        Session::save(&self.paths, &master)?;
        Ok(())
    }

    fn backfill_lineage_locked(&self, master: &MasterKey) -> Result<()> {
        let mut manifest = self.load_manifest()?;
        if manifest.lineage_id.is_none() {
            manifest.lineage_id = Some(master.lineage_id());
            self.save_manifest(&manifest)?;
        }
        Ok(())
    }

    pub fn require_master(&self) -> Result<MasterKey> {
        if !self.is_initialized() {
            return Err(Error::NotInitialized);
        }
        Session::load(&self.paths)
    }

    pub fn status(&self) -> VaultStatus {
        let now = Utc::now();
        VaultStatus {
            home: self.paths.root().display().to_string(),
            initialized: self.is_initialized(),
            unlocked: self.is_unlocked(),
            entry_count: self
                .load_manifest()
                .map(|m| m.entries.iter().filter(|e| !e.is_expired_at(now)).count())
                .unwrap_or(0),
        }
    }

    /// Return the stored sync scope for `name` without decrypting or filtering expiry.
    pub fn entry_scope(&self, name: &str) -> Option<SyncScope> {
        self.load_manifest()
            .ok()
            .and_then(|m| m.find_by_name(name).map(|e| e.scope))
    }

    fn load_manifest(&self) -> Result<Manifest> {
        Manifest::load_from(&self.paths)
    }

    fn save_manifest(&self, m: &Manifest) -> Result<()> {
        m.save_to(&self.paths)
    }

    /// Create or update a secret value.
    ///
    /// Updating an existing entry preserves its `description` so callers that
    /// only rotate secret values do not accidentally clear human notes.
    pub fn set(&self, name: &str, kind: SecretKind, value: String) -> Result<EntryMeta> {
        self.set_entry(name, kind, value, None)
    }

    /// Create or update a secret value along with an optional description.
    ///
    /// Passing `description = None` preserves an existing entry's description
    /// (and leaves a new entry without one). Passing `Some("")` clears the
    /// description; passing `Some(text)` replaces it.
    pub fn set_with_description(
        &self,
        name: &str,
        kind: SecretKind,
        value: String,
        description: Option<String>,
    ) -> Result<EntryMeta> {
        let patch = match description {
            Some(raw) => Some(normalize_description(Some(raw))?),
            None => None,
        };
        self.set_entry(name, kind, value, patch)
    }

    /// Create or update a secret entry with explicit tri-state description control:
    /// - `None`: preserve existing description (or `None` on create)
    /// - `Some(None)`: explicitly clear description
    /// - `Some(Some(text))`: set normalized description
    pub fn set_entry(
        &self,
        name: &str,
        kind: SecretKind,
        value: String,
        description: Option<Option<String>>,
    ) -> Result<EntryMeta> {
        self.set_entry_with_options(name, kind, value, description, None, None)
    }

    /// Create or update a secret entry with explicit tri-state metadata controls:
    /// - `description`: `None` preserve, `Some(None)` clear, `Some(Some(text))` set
    /// - `scope`: `None` preserve (default `Cluster` on create), `Some(s)` set
    /// - `expires_at`: `None` preserve (`None` on create), `Some(None)` clear to permanent,
    ///   `Some(Some(ts))` set expiry timestamp
    ///
    /// Transitioning `Cluster -> Local` records a `Cluster` tombstone so peers delete
    /// the old replicated copy while the local `Local` entry remains intact.
    /// Transitioning `Local -> Cluster` allocates a revision strictly greater than
    /// any historical tombstone for the same name.
    pub fn set_entry_with_options(
        &self,
        name: &str,
        kind: SecretKind,
        value: String,
        description: Option<Option<String>>,
        scope: Option<SyncScope>,
        expires_at: Option<Option<DateTime<Utc>>>,
    ) -> Result<EntryMeta> {
        validate_name(name)?;
        if value.is_empty() {
            return Err(Error::InvalidInput("secret value must not be empty".into()));
        }
        let normalized_desc_patch = match description {
            Some(opt) => Some(normalize_description(opt)?),
            None => None,
        };
        let _mutation_lock = acquire_mutation_lock(&self.paths)?;
        let master = self.require_master()?;
        let mut manifest = self.load_manifest()?;
        let max_tomb_rev =
            TombstoneStore::max_revision_for_paths(&self.paths, SyncItemKind::Secret, name)?
                .unwrap_or(0);
        let actor = current_machine_id(&self.paths);

        let now = Utc::now();
        let payload = SecretPayload::from_kind_and_value(kind, value);
        let payload_bytes = Zeroizing::new(
            serde_json::to_vec(&payload)
                .map_err(|e| Error::Internal(format!("serialize payload: {e}")))?,
        );

        let mut scope_downgrade_tombstone: Option<TombstoneRecord> = None;
        let meta = if let Some(existing) = manifest.find_by_name_mut(name) {
            let prev_scope = existing.scope;
            let next_scope = scope.unwrap_or(prev_scope);
            let next_expires = match expires_at {
                Some(opt) => opt,
                None => existing.expires_at,
            };
            existing.kind = kind;
            if let Some(new_desc) = normalized_desc_patch {
                existing.description = new_desc;
            }
            existing.scope = next_scope;
            existing.expires_at = next_expires;
            if prev_scope == SyncScope::Cluster && next_scope == SyncScope::Local {
                let tomb_rev = existing.revision.max(max_tomb_rev).saturating_add(1);
                scope_downgrade_tombstone = Some(TombstoneRecord {
                    kind: SyncItemKind::Secret,
                    id: existing.id.clone(),
                    name: existing.name.clone(),
                    revision: tomb_rev,
                    deleted_at: now,
                    deleted_by: actor.clone(),
                });
                // Keep the local entry strictly newer than the emitted cluster tombstone.
                existing.revision = tomb_rev.saturating_add(1);
            } else {
                existing.revision = existing.revision.max(max_tomb_rev).saturating_add(1);
            }
            existing.updated_by = actor;
            existing.updated_at = now;
            let id = existing.id.clone();
            let blob = encrypt_entry(&master, &id, &payload_bytes)?;
            write_bytes_private(&self.paths.entry_path(&id), &blob)?;
            existing.clone()
        } else {
            let id = Uuid::new_v4().to_string();
            let revision = if max_tomb_rev > 0 {
                max_tomb_rev.saturating_add(1)
            } else {
                default_revision()
            };
            let meta = EntryMeta {
                id: id.clone(),
                name: name.to_string(),
                kind,
                labels: labels_from_name(name),
                description: normalized_desc_patch.flatten(),
                revision,
                updated_by: actor,
                scope: scope.unwrap_or(SyncScope::Cluster),
                expires_at: expires_at.flatten(),
                created_at: now,
                updated_at: now,
            };
            let blob = encrypt_entry(&master, &id, &payload_bytes)?;
            write_bytes_private(&self.paths.entry_path(&id), &blob)?;
            manifest.entries.push(meta.clone());
            meta
        };

        self.save_manifest(&manifest)?;
        if let Some(tombstone) = scope_downgrade_tombstone {
            TombstoneStore::record_locked(&self.paths, tombstone)?;
        }
        Ok(meta)
    }

    /// Update or clear only the non-secret description of an existing entry
    /// without modifying its ciphertext blob.
    pub fn update_description(&self, name: &str, description: Option<String>) -> Result<EntryMeta> {
        validate_name(name)?;
        let normalized = normalize_description(description)?;
        let _mutation_lock = acquire_mutation_lock(&self.paths)?;
        let _master = self.require_master()?;
        let mut manifest = self.load_manifest()?;
        let max_tomb_rev =
            TombstoneStore::max_revision_for_paths(&self.paths, SyncItemKind::Secret, name)?
                .unwrap_or(0);
        let actor = current_machine_id(&self.paths);
        let existing = manifest
            .find_by_name_mut(name)
            .ok_or_else(|| Error::NotFound(name.to_string()))?;
        let now = Utc::now();
        if existing.is_expired_at(now) {
            return Err(Error::Expired(name.to_string()));
        }
        existing.description = normalized;
        existing.revision = existing.revision.max(max_tomb_rev).saturating_add(1);
        existing.updated_at = now;
        existing.updated_by = actor;
        let updated = existing.clone();
        self.save_manifest(&manifest)?;
        Ok(updated)
    }

    /// Return metadata for a single secret entry (never returns plaintext).
    pub fn describe(&self, name: &str) -> Result<EntryMeta> {
        let manifest = self.load_manifest()?;
        let meta = manifest
            .find_by_name(name)
            .ok_or_else(|| Error::NotFound(name.to_string()))?;
        if meta.is_expired() {
            return Err(Error::Expired(name.to_string()));
        }
        Ok(meta.clone())
    }

    pub fn get(&self, name: &str) -> Result<SecretPayload> {
        let master = self.require_master()?;
        let manifest = self.load_manifest()?;
        let meta = manifest
            .find_by_name(name)
            .ok_or_else(|| Error::NotFound(name.to_string()))?;
        if meta.is_expired() {
            return Err(Error::Expired(name.to_string()));
        }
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
        let now = Utc::now();
        let mut entries: Vec<EntryMeta> = manifest
            .entries
            .into_iter()
            .filter(|e| !e.is_expired_at(now))
            .collect();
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
        let max_tomb_rev = if meta.scope == SyncScope::Cluster {
            TombstoneStore::max_revision_for_paths(&self.paths, SyncItemKind::Secret, &meta.name)?
                .unwrap_or(0)
        } else {
            0
        };
        let path = self.paths.entry_path(&meta.id);
        if path.is_file() {
            private_fs().remove_private(&path)?;
        }
        self.save_manifest(&manifest)?;
        if meta.scope == SyncScope::Cluster {
            let tombstone = TombstoneRecord {
                kind: SyncItemKind::Secret,
                id: meta.id,
                name: meta.name,
                revision: meta.revision.max(max_tomb_rev).saturating_add(1),
                deleted_at: Utc::now(),
                deleted_by: current_machine_id(&self.paths),
            };
            TombstoneStore::record_locked(&self.paths, tombstone)?;
        }
        Ok(())
    }

    /// Physically remove expired secrets (works locked or unlocked).
    ///
    /// Local-scoped secrets are deleted without writing a tombstone; cluster-scoped
    /// secrets emit a monotonically increasing tombstone so peers clean up too.
    pub fn sweep_expired(&self) -> Result<SweepSummary> {
        let _mutation_lock = acquire_mutation_lock(&self.paths)?;
        Self::sweep_expired_locked(&self.paths, Utc::now())
    }

    pub(crate) fn sweep_expired_locked(
        paths: &SmPaths,
        now: DateTime<Utc>,
    ) -> Result<SweepSummary> {
        if !paths.manifest().is_file() {
            return Ok(SweepSummary::default());
        }
        let mut manifest = Manifest::load_from(paths)?;
        if !manifest.entries.iter().any(|e| e.is_expired_at(now)) {
            return Ok(SweepSummary::default());
        }

        let mut kept = Vec::with_capacity(manifest.entries.len());
        let mut expired = Vec::new();
        for entry in manifest.entries.drain(..) {
            if entry.is_expired_at(now) {
                expired.push(entry);
            } else {
                kept.push(entry);
            }
        }
        manifest.entries = kept;

        let mut summary = SweepSummary::default();
        let needs_tombstones = expired.iter().any(|e| e.scope == SyncScope::Cluster);
        let mut tombstones = if needs_tombstones {
            TombstoneStore::load_all(paths)?
        } else {
            Vec::new()
        };
        let mut max_tomb_by_name: std::collections::HashMap<String, u64> =
            std::collections::HashMap::new();
        if needs_tombstones {
            for t in &tombstones {
                if t.kind == SyncItemKind::Secret {
                    max_tomb_by_name
                        .entry(t.name.clone())
                        .and_modify(|r| *r = (*r).max(t.revision))
                        .or_insert(t.revision);
                }
            }
        }
        let actor = if needs_tombstones {
            current_machine_id(paths)
        } else {
            None
        };
        let mut new_tombstones = Vec::new();

        for meta in &expired {
            match meta.scope {
                SyncScope::Local => {
                    summary.removed_local += 1;
                }
                SyncScope::Cluster => {
                    summary.removed_cluster += 1;
                    let prev_max = max_tomb_by_name.get(&meta.name).copied().unwrap_or(0);
                    let rev = meta.revision.max(prev_max).saturating_add(1);
                    max_tomb_by_name.insert(meta.name.clone(), rev);
                    new_tombstones.push(TombstoneRecord {
                        kind: SyncItemKind::Secret,
                        id: meta.id.clone(),
                        name: meta.name.clone(),
                        revision: rev,
                        deleted_at: now,
                        deleted_by: actor.clone(),
                    });
                    summary.tombstones_written += 1;
                }
            }
        }

        manifest.save_to(paths)?;
        for meta in &expired {
            let path = paths.entry_path(&meta.id);
            if path.is_file() {
                private_fs().remove_private(&path)?;
            }
        }
        if !new_tombstones.is_empty() {
            tombstones = crate::tombstone::merge_tombstone_lists(&tombstones, &new_tombstones);
            TombstoneStore::save_all_locked(paths, &tombstones)?;
        }
        Ok(summary)
    }

    /// Alias for [`Self::rm`].
    pub fn remove(&self, name: &str) -> Result<()> {
        self.rm(name)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultStatus {
    pub home: String,
    pub initialized: bool,
    pub unlocked: bool,
    pub entry_count: usize,
}

pub(crate) fn validate_name(name: &str) -> Result<()> {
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

    #[test]
    fn description_preserved_on_set_and_revision_tracks_updates_and_tombstones() {
        let (_dir, v) = temp_vault();
        v.init("pw").unwrap();
        let local =
            crate::machine::LocalMachineIdentity::init_cluster(v.paths(), "dev-mac").unwrap();

        let created = v
            .set_with_description(
                "db/prod",
                SecretKind::Password,
                "v1".into(),
                Some("  Primary production DB  ".into()),
            )
            .unwrap();
        assert_eq!(
            created.description.as_deref(),
            Some("Primary production DB")
        );
        assert_eq!(created.revision, 1);
        assert_eq!(
            created.updated_by.as_deref(),
            Some(local.machine_id.as_str())
        );

        // Plain `Vault::set` preserves existing description and increments revision.
        let rotated = v.set("db/prod", SecretKind::Password, "v2".into()).unwrap();
        assert_eq!(rotated.id, created.id);
        assert_eq!(
            rotated.description.as_deref(),
            Some("Primary production DB")
        );
        assert_eq!(rotated.revision, 2);
        assert_eq!(v.get("db/prod").unwrap().value(), "v2");

        // `set_with_description(..., None)` also preserves description.
        let rotated2 = v
            .set_with_description("db/prod", SecretKind::Password, "v3".into(), None)
            .unwrap();
        assert_eq!(
            rotated2.description.as_deref(),
            Some("Primary production DB")
        );
        assert_eq!(rotated2.revision, 3);

        // `update_description` changes metadata without altering ciphertext value.
        let updated_desc = v
            .update_description("db/prod", Some("Updated DB note".into()))
            .unwrap();
        assert_eq!(updated_desc.description.as_deref(), Some("Updated DB note"));
        assert_eq!(updated_desc.revision, 4);
        assert_eq!(v.get("db/prod").unwrap().value(), "v3");
        assert_eq!(
            v.describe("db/prod").unwrap().description.as_deref(),
            Some("Updated DB note")
        );

        // Explicitly clear description via `update_description(..., None)`.
        let cleared = v.update_description("db/prod", None).unwrap();
        assert_eq!(cleared.description, None);
        assert_eq!(cleared.revision, 5);

        // Remove writes tombstone with revision = 6.
        v.rm("db/prod").unwrap();
        let tombs = TombstoneStore::new(v.paths().clone()).list().unwrap();
        assert_eq!(tombs.len(), 1);
        assert_eq!(tombs[0].kind, SyncItemKind::Secret);
        assert_eq!(tombs[0].id, created.id);
        assert_eq!(tombs[0].name, "db/prod");
        assert_eq!(tombs[0].revision, 6);
        assert_eq!(
            tombs[0].deleted_by.as_deref(),
            Some(local.machine_id.as_str())
        );

        // Recreating same-name secret gets revision > tombstone revision (7).
        let recreated = v
            .set_with_description(
                "db/prod",
                SecretKind::Password,
                "v4".into(),
                Some("Fresh secret".into()),
            )
            .unwrap();
        assert_ne!(recreated.id, created.id);
        assert_eq!(recreated.revision, 7);
        assert_eq!(recreated.description.as_deref(), Some("Fresh secret"));
    }

    #[test]
    fn legacy_entry_meta_json_deserializes_with_defaults() {
        let legacy_json = r#"{
            "id": "11111111-1111-4111-8111-111111111111",
            "name": "legacy/key",
            "kind": "token",
            "labels": ["legacy", "key"],
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z"
        }"#;
        let meta: EntryMeta = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(meta.description, None);
        assert_eq!(meta.revision, 1);
        assert_eq!(meta.updated_by, None);
        assert_eq!(meta.scope, SyncScope::Cluster);
        assert_eq!(meta.expires_at, None);
    }

    #[test]
    fn ttl_expiry_intercepts_before_decrypt_and_sweep_respects_scope() {
        let (_dir, v) = temp_vault();
        v.init("pw").unwrap();
        let past = Utc::now() - chrono::Duration::seconds(5);
        let future = Utc::now() + chrono::Duration::hours(2);

        let exp_cluster = v
            .set_entry_with_options(
                "exp/cluster",
                SecretKind::Token,
                "cluster-val".into(),
                None,
                Some(SyncScope::Cluster),
                Some(Some(past)),
            )
            .unwrap();
        let exp_local = v
            .set_entry_with_options(
                "exp/local",
                SecretKind::Token,
                "local-val".into(),
                None,
                Some(SyncScope::Local),
                Some(Some(past)),
            )
            .unwrap();
        v.set_entry_with_options(
            "live/temp",
            SecretKind::Token,
            "live-val".into(),
            None,
            None,
            Some(Some(future)),
        )
        .unwrap();

        // Corrupt the ciphertext file of the expired entry to prove `get` never decrypts it.
        fs::write(v.paths().entry_path(&exp_cluster.id), b"corrupt").unwrap();
        assert!(matches!(v.get("exp/cluster"), Err(Error::Expired(_))));
        assert!(matches!(v.describe("exp/cluster"), Err(Error::Expired(_))));
        assert!(matches!(v.get("exp/local"), Err(Error::Expired(_))));
        assert!(matches!(
            v.update_description("exp/cluster", Some("note".into())),
            Err(Error::Expired(_))
        ));

        // `list` and `status` hide expired entries.
        let listed = v.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "live/temp");
        assert_eq!(v.status().entry_count, 1);

        // Preserve expires_at when omitted, clear to permanent with Some(None).
        let updated = v
            .set_entry_with_options(
                "live/temp",
                SecretKind::Token,
                "live-val-2".into(),
                None,
                None,
                None,
            )
            .unwrap();
        assert_eq!(updated.expires_at, Some(future));
        let persisted = v
            .set_entry_with_options(
                "live/temp",
                SecretKind::Token,
                "live-val-3".into(),
                None,
                None,
                Some(None),
            )
            .unwrap();
        assert_eq!(persisted.expires_at, None);

        // Sweep deletes both files; only the cluster item writes a tombstone.
        let sweep = v.sweep_expired().unwrap();
        assert_eq!(sweep.removed_local, 1);
        assert_eq!(sweep.removed_cluster, 1);
        assert_eq!(sweep.tombstones_written, 1);
        assert!(!v.paths().entry_path(&exp_cluster.id).exists());
        assert!(!v.paths().entry_path(&exp_local.id).exists());

        let tombs = TombstoneStore::new(v.paths().clone()).list().unwrap();
        assert_eq!(tombs.len(), 1);
        assert_eq!(tombs[0].name, "exp/cluster");
        assert_eq!(tombs[0].id, exp_cluster.id);
    }

    #[test]
    fn scope_transitions_and_local_delete_tombstone_rules() {
        let (_dir, v) = temp_vault();
        v.init("pw").unwrap();

        let created = v
            .set_entry_with_options(
                "svc/key",
                SecretKind::Token,
                "v1".into(),
                None,
                Some(SyncScope::Cluster),
                None,
            )
            .unwrap();
        assert_eq!(created.scope, SyncScope::Cluster);
        assert_eq!(created.revision, 1);

        // Cluster -> Local writes a cluster tombstone while keeping the local entry newer.
        let downgraded = v
            .set_entry_with_options(
                "svc/key",
                SecretKind::Token,
                "v2-local".into(),
                None,
                Some(SyncScope::Local),
                None,
            )
            .unwrap();
        assert_eq!(downgraded.scope, SyncScope::Local);
        assert_eq!(downgraded.id, created.id);
        assert_eq!(v.get("svc/key").unwrap().value(), "v2-local");
        let tombs = TombstoneStore::new(v.paths().clone()).list().unwrap();
        assert_eq!(tombs.len(), 1);
        assert_eq!(tombs[0].name, "svc/key");
        assert_eq!(tombs[0].revision, 2);
        assert!(downgraded.revision > tombs[0].revision);

        // Local -> Cluster allocates a revision strictly higher than the historical tombstone.
        let upgraded = v
            .set_entry_with_options(
                "svc/key",
                SecretKind::Token,
                "v3-cluster".into(),
                None,
                Some(SyncScope::Cluster),
                None,
            )
            .unwrap();
        assert_eq!(upgraded.scope, SyncScope::Cluster);
        assert!(upgraded.revision > tombs[0].revision);

        // Deleting a Local secret must never emit a tombstone.
        v.set_entry_with_options(
            "only/local",
            SecretKind::Token,
            "local-secret".into(),
            None,
            Some(SyncScope::Local),
            None,
        )
        .unwrap();
        v.rm("only/local").unwrap();
        let tombs_after = TombstoneStore::new(v.paths().clone()).list().unwrap();
        assert_eq!(tombs_after.len(), 1);
        assert_eq!(tombs_after[0].name, "svc/key");
    }

    #[test]
    fn manifest_lineage_populated_on_init_and_backfilled_on_unlock_and_change_password() {
        let (_dir, v) = temp_vault();
        v.init("pw-1").unwrap();
        let master = v.require_master().unwrap();
        let expected_lineage = master.lineage_id();

        let manifest = Manifest::load_from(v.paths()).unwrap();
        assert_eq!(
            manifest.lineage_id.as_deref(),
            Some(expected_lineage.as_str())
        );

        // Simulate a legacy manifest.json without the `lineage_id` field.
        let mut legacy = manifest.clone();
        legacy.lineage_id = None;
        legacy.save_to(v.paths()).unwrap();
        let raw_legacy = fs::read_to_string(v.paths().manifest()).unwrap();
        assert!(!raw_legacy.contains("lineage_id"));

        // Unlock backfills `manifest.lineage_id`.
        v.lock().unwrap();
        v.unlock("pw-1").unwrap();
        assert_eq!(
            Manifest::load_from(v.paths())
                .unwrap()
                .lineage_id
                .as_deref(),
            Some(expected_lineage.as_str())
        );

        // Remove `lineage_id` again and verify `change_password` also backfills it.
        let mut legacy2 = Manifest::load_from(v.paths()).unwrap();
        legacy2.lineage_id = None;
        legacy2.save_to(v.paths()).unwrap();
        v.change_password("pw-1", "pw-2").unwrap();
        assert_eq!(
            Manifest::load_from(v.paths())
                .unwrap()
                .lineage_id
                .as_deref(),
            Some(expected_lineage.as_str())
        );
    }
}

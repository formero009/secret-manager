//! Vault lifecycle: init, unlock, CRUD for secrets.

use chrono::{DateTime, Utc};
use fs_err as fs;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::capsule::{CapsuleCreateParams, DeviceCapsule};
use crate::crypto::{
    decrypt_entry, encrypt_entry, split_master_key, MasterKey, MasterWrap, RecoveryKey,
    MASTER_KEY_LEN,
};
use crate::error::{Error, Result};
use crate::keystore::DeviceKeystore;
use crate::machine::{current_machine_id, LocalMachineIdentity, MachineStore};
use crate::migrate::acquire_mutation_lock;
use crate::paths::SmPaths;
use crate::platform::private_fs;
use crate::policy::Policy;
use crate::profile::ProfileStore;
use crate::session::Session;
use crate::sync::SyncConfig;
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

    pub(crate) fn local_names(&self) -> std::collections::HashSet<String> {
        self.entries
            .iter()
            .filter(|e| e.scope == SyncScope::Local)
            .map(|e| e.name.clone())
            .collect()
    }

    fn find_by_name(&self, name: &str) -> Option<&EntryMeta> {
        self.entries.iter().find(|e| e.name == name)
    }

    fn find_by_name_mut(&mut self, name: &str) -> Option<&mut EntryMeta> {
        self.entries.iter_mut().find(|e| e.name == name)
    }
}

/// Output of initializing a sharded v2 vault (`ZeroizeOnDrop` clears sensitive material).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct InitShardedOutcome {
    pub recovery_key: String,
    pub master_key: MasterKey,
    pub s_hub: [u8; MASTER_KEY_LEN],
    pub cluster_key: String,
    pub machine_id: String,
    pub machine_name: String,
}

/// High-level vault operations bound to an `SmPaths` root.
///
/// Plaintext `MasterKey` is NEVER persisted to disk; callers hold `MasterKey` in
/// memory (e.g., inside the daemon process) and pass `&MasterKey` to decrypting
/// or mutating operations.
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

    /// Initialize a new sharded v2 vault:
    /// - Generates `M`, `S_hub`, `S_device_vault = M ^ S_hub`, `cluster_key`,
    ///   `RecoveryKey`, and `K_keychain` (persisted via [`DeviceKeystore`]).
    /// - Writes `vault/master.wrap` (v2, dual-factor `disaster_slot` only),
    ///   `vault/manifest.json`, `config.toml`, `vault/policy.json`,
    ///   `vault/policy.sig` (HMAC signed with `M`), `device_capsule.json`,
    ///   `machine.json`, `sync.json`, and `vault/machines/<id>.json`.
    /// - Never writes plaintext `MasterKey` to `runtime/session`.
    pub fn init_sharded(
        &self,
        root_password: &str,
        machine_name: &str,
        hub_url: Option<&str>,
        hub_token: Option<&str>,
    ) -> Result<InitShardedOutcome> {
        let master = MasterKey::generate();
        let (s_hub, _s_device_vault) = split_master_key(&master);
        let recovery = RecoveryKey::generate();
        let identity = LocalMachineIdentity::new_cluster(machine_name)?;
        self.init_sharded_with_precomputed(
            master,
            *s_hub,
            recovery,
            identity,
            root_password,
            hub_url,
            hub_token,
        )
    }

    /// Persist a pre-generated sharded v2 vault (used when `sm init --hub` registers
    /// `S_hub` with the Hub before atomically publishing the local vault files).
    #[allow(clippy::too_many_arguments)]
    pub fn init_sharded_with_precomputed(
        &self,
        master: MasterKey,
        s_hub: [u8; MASTER_KEY_LEN],
        recovery: RecoveryKey,
        identity: LocalMachineIdentity,
        root_password: &str,
        hub_url: Option<&str>,
        hub_token: Option<&str>,
    ) -> Result<InitShardedOutcome> {
        if root_password.is_empty() {
            return Err(Error::InvalidInput("password must not be empty".into()));
        }

        let _publication_lock = private_fs().acquire_lock(&self.paths.publication_lock_file())?;
        if self.paths.has_core_files() {
            return Err(Error::AlreadyInitialized);
        }

        let s_hub = Zeroizing::new(s_hub);
        let mut s_device_vault = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        for i in 0..MASTER_KEY_LEN {
            s_device_vault[i] = master.as_bytes()[i] ^ s_hub[i];
        }

        let k_keychain = DeviceKeystore::generate_and_store(&identity.machine_id)?;

        // Ensure complete private layout.
        let write_result = (|| -> Result<()> {
            set_dir_private(self.paths.root())?;
            set_dir_private(&self.paths.vault_dir())?;
            set_dir_private(&self.paths.entries_dir())?;
            set_dir_private(&self.paths.runtime_dir())?;
            let _ = Session::purge_legacy_file(&self.paths);

            let wrap = MasterWrap::create_v2(
                &master,
                &s_hub,
                Some(&identity.cluster_key),
                root_password,
                &recovery,
            )?;
            write_json_private(&self.paths.master_wrap(), &wrap)?;

            let manifest = Manifest::new(Some(master.lineage_id()));
            write_json_private(&self.paths.manifest(), &manifest)?;

            let config = "format_version = 2\n# sm config\n";
            write_bytes_private(&self.paths.config_toml(), config.as_bytes())?;

            // Signed least-privilege default policy (`human_allow_all = false`).
            Policy::write_raw_signed(
                &self.paths,
                &master,
                crate::policy::DEFAULT_POLICY_JSON.as_bytes(),
            )?;

            let capsule = DeviceCapsule::create(CapsuleCreateParams {
                machine_id: &identity.machine_id,
                master: &master,
                s_hub: &s_hub,
                s_device_vault: &s_device_vault,
                cluster_key: &identity.cluster_key,
                root_password,
                k_keychain: &k_keychain,
                hub_token,
                hub_url,
            })?;
            capsule.save(&self.paths)?;

            identity.save(&self.paths)?;
            let hub_enabled = hub_url.map(str::trim).is_some_and(|u| !u.is_empty());
            let rec = identity.to_machine_record(None, hub_enabled)?;
            MachineStore::write_record_locked(&self.paths, &rec)?;

            let mut sync_cfg = SyncConfig::default();
            if hub_enabled {
                sync_cfg.hub.enabled = true;
                sync_cfg.hub.url = hub_url.map(|u| u.trim().to_string());
                // hub_token lives inside device_capsule.json -> online_slot (no bootstrap deadlock).
                sync_cfg.hub.auth_token_secret = None;
            }
            let sync_bytes = serde_json::to_vec_pretty(&sync_cfg)
                .map_err(|e| Error::Internal(format!("sync config encode: {e}")))?;
            write_bytes_private(&self.paths.sync_config_file(), &sync_bytes)?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = DeviceKeystore::delete(&identity.machine_id);
            return Err(err);
        }

        Ok(InitShardedOutcome {
            recovery_key: recovery.to_base32(),
            master_key: master,
            s_hub: *s_hub,
            cluster_key: identity.cluster_key.clone(),
            machine_id: identity.machine_id.clone(),
            machine_name: identity.name.clone(),
        })
    }

    /// Re-wrap both `master.wrap` (`disaster_slot`) and `device_capsule.json` (`emergency_slot`)
    /// with a new root password while preserving `master_key`, `s_hub`, `cluster_key`, and `recovery_key`.
    pub fn change_password_v2(
        &self,
        current_password: &str,
        recovery: &RecoveryKey,
        new_password: &str,
    ) -> Result<()> {
        if !self.is_initialized() {
            return Err(Error::NotInitialized);
        }
        if new_password.is_empty() {
            return Err(Error::InvalidInput("password must not be empty".into()));
        }
        let _mutation_lock = acquire_mutation_lock(&self.paths)?;
        let wrap: MasterWrap = read_json(&self.paths.master_wrap())?;
        let new_wrap = wrap.change_password_v2(current_password, recovery, new_password)?;

        if let Some(capsule) = DeviceCapsule::load_optional(&self.paths)? {
            let k_keychain = DeviceKeystore::get(&capsule.machine_id)?;
            let new_capsule =
                capsule.with_changed_root_password(current_password, new_password, &k_keychain)?;
            write_json_private(&self.paths.master_wrap(), &new_wrap)?;
            new_capsule.save(&self.paths)?;
        } else {
            write_json_private(&self.paths.master_wrap(), &new_wrap)?;
        }
        let payload = new_wrap.unlock_disaster(new_password, recovery)?;
        let master = payload.master_key()?;
        self.backfill_lineage_locked(&master)?;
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

    pub fn status(&self, unlocked: bool) -> VaultStatus {
        let now = Utc::now();
        VaultStatus {
            home: self.paths.root().display().to_string(),
            initialized: self.is_initialized(),
            unlocked,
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

    /// Create or update a secret value using an in-memory `MasterKey`.
    pub fn set_with_master(
        &self,
        master: &MasterKey,
        name: &str,
        kind: SecretKind,
        value: String,
    ) -> Result<EntryMeta> {
        self.set_entry_with_options_and_master(master, name, kind, value, None, None, None)
    }

    /// Create or update a secret value along with an optional description.
    pub fn set_with_description_and_master(
        &self,
        master: &MasterKey,
        name: &str,
        kind: SecretKind,
        value: String,
        description: Option<String>,
    ) -> Result<EntryMeta> {
        let patch = match description {
            Some(raw) => Some(normalize_description(Some(raw))?),
            None => None,
        };
        self.set_entry_with_options_and_master(master, name, kind, value, patch, None, None)
    }

    /// Create or update a secret entry with explicit tri-state metadata controls:
    /// - `description`: `None` preserve, `Some(None)` clear, `Some(Some(text))` set
    /// - `scope`: `None` preserve (default `Cluster` on create), `Some(s)` set
    /// - `expires_at`: `None` preserve (`None` on create), `Some(None)` clear to permanent,
    ///   `Some(Some(ts))` set expiry timestamp
    #[allow(clippy::too_many_arguments)]
    pub fn set_entry_with_options_and_master(
        &self,
        master: &MasterKey,
        name: &str,
        kind: SecretKind,
        value: String,
        description: Option<Option<String>>,
        mut scope: Option<SyncScope>,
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
        let mut manifest = self.load_manifest()?;
        let now = Utc::now();
        let marker = self.paths.local_expiry(SyncItemKind::Secret, name);
        if let Some(expired) = manifest.find_by_name(name).filter(|e| e.is_expired_at(now)) {
            if expired.scope == SyncScope::Local {
                private_fs().atomic_write_private(&marker, &[])?;
            }
            self.remove_entry_locked(&mut manifest, name)?;
        }
        let was_local = marker.try_exists()?;
        if was_local {
            scope.get_or_insert(SyncScope::Local);
        }
        if scope == Some(SyncScope::Local)
            && !manifest
                .find_by_name(name)
                .is_some_and(|e| e.scope == SyncScope::Local)
        {
            for profile in ProfileStore::list_all_unfiltered(&self.paths)? {
                if profile.scope() == SyncScope::Cluster
                    && !profile.is_expired_at(now)
                    && profile.all_secret_refs().iter().any(|r| r == name)
                {
                    return Err(Error::InvalidInput(format!(
                        "shared profile '{}' uses secret '{name}'; make the profile --local or change its reference first",
                        profile.name()
                    )));
                }
            }
        }
        let max_tomb_rev =
            TombstoneStore::max_revision_for_paths(&self.paths, SyncItemKind::Secret, name)?
                .unwrap_or(0);
        let actor = current_machine_id(&self.paths);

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
                existing.revision = tomb_rev.saturating_add(1);
            } else {
                existing.revision = existing.revision.max(max_tomb_rev).saturating_add(1);
            }
            existing.updated_by = actor;
            existing.updated_at = now;
            let id = existing.id.clone();
            let blob = encrypt_entry(master, &id, &payload_bytes)?;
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
            let blob = encrypt_entry(master, &id, &payload_bytes)?;
            write_bytes_private(&self.paths.entry_path(&id), &blob)?;
            manifest.entries.push(meta.clone());
            meta
        };

        self.save_manifest(&manifest)?;
        if was_local {
            private_fs().remove_private(&marker)?;
        }
        if let Some(tombstone) = scope_downgrade_tombstone {
            TombstoneStore::record_locked(&self.paths, tombstone)?;
        }
        Ok(meta)
    }

    /// Update or clear only the non-secret description of an existing entry
    /// without modifying its ciphertext blob.
    pub fn update_description_with_master(
        &self,
        _master: &MasterKey,
        name: &str,
        description: Option<String>,
    ) -> Result<EntryMeta> {
        validate_name(name)?;
        let normalized = normalize_description(description)?;
        let _mutation_lock = acquire_mutation_lock(&self.paths)?;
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

    pub fn get_with_master(&self, master: &MasterKey, name: &str) -> Result<SecretPayload> {
        let manifest = self.load_manifest()?;
        let meta = manifest
            .find_by_name(name)
            .ok_or_else(|| Error::NotFound(name.to_string()))?;
        self.read_payload(master, meta)
    }

    /// Visit readable values for output redaction using one manifest snapshot.
    /// Keep processing the remaining entries if one file disappeared during sync.
    pub fn visit_redaction_values(
        &self,
        master: &MasterKey,
        mut visit: impl FnMut(&str),
    ) -> Result<()> {
        let manifest = self.load_manifest()?;
        for meta in &manifest.entries {
            if let Ok(payload) = self.read_payload(master, meta) {
                if !payload.value().is_empty() {
                    visit(payload.value());
                }
            }
        }
        Ok(())
    }

    fn read_payload(&self, master: &MasterKey, meta: &EntryMeta) -> Result<SecretPayload> {
        if meta.is_expired() {
            return Err(Error::Expired(meta.name.clone()));
        }
        let entry_path = self.paths.entry_path(&meta.id);
        private_fs().validate_private_regular_file(&entry_path)?;
        let blob = fs::read(entry_path)?;
        let pt = Zeroizing::new(decrypt_entry(master, &meta.id, &blob)?);
        let payload: SecretPayload = serde_json::from_slice(&pt)
            .map_err(|e| Error::Crypto(format!("corrupt entry payload: {e}")))?;
        Ok(payload)
    }

    pub fn list(&self) -> Result<Vec<EntryMeta>> {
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

    pub fn rm_with_master(&self, _master: &MasterKey, name: &str) -> Result<()> {
        let _mutation_lock = acquire_mutation_lock(&self.paths)?;
        let mut manifest = self.load_manifest()?;
        self.remove_entry_locked(&mut manifest, name)
    }

    fn remove_entry_locked(&self, manifest: &mut Manifest, name: &str) -> Result<()> {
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
        self.save_manifest(manifest)?;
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
                    let marker = paths.local_expiry(SyncItemKind::Secret, &meta.name);
                    private_fs().atomic_write_private(&marker, &[])?;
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

    /// Alias for [`Self::rm_with_master`].
    pub fn remove_with_master(&self, master: &MasterKey, name: &str) -> Result<()> {
        self.rm_with_master(master, name)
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

    fn temp_vault() -> (tempfile::TempDir, Vault, std::sync::MutexGuard<'static, ()>) {
        let dir = tempfile::tempdir().unwrap();
        let ks_dir = dir.path().join("keystore");
        let guard = crate::keystore::test_keystore_guard(&ks_dir);
        let v = Vault::new(SmPaths::from_root(dir.path().join("sm_home")));
        (dir, v, guard)
    }

    #[test]
    fn init_set_get_list_rm_sharded_and_no_disk_session() {
        let (_dir, v, _g) = temp_vault();
        assert!(!v.is_initialized());
        let outcome = v
            .init_sharded("test-password-123", "mac-dev", None, None)
            .unwrap();
        assert!(v.is_initialized());
        assert!(!v.paths().session_file().exists());
        assert!(v.paths().device_capsule_file().is_file());
        assert!(v.paths().policy_sig().is_file());

        let mk = outcome.master_key.clone();
        let recovery = RecoveryKey::from_base32(&outcome.recovery_key).unwrap();

        // Single-factor unwrap MUST fail on v2 master.wrap.
        let wrap: MasterWrap = read_json(&v.paths().master_wrap()).unwrap();
        assert_eq!(wrap.format_version, 2);
        assert!(wrap.slots.is_empty());
        assert!(wrap.unlock_with_password("test-password-123").is_err());
        assert!(wrap.unlock_with_recovery(&recovery).is_err());
        let disaster = wrap
            .unlock_disaster("test-password-123", &recovery)
            .unwrap();
        assert_eq!(disaster.master_key().unwrap().as_bytes(), mk.as_bytes());

        // Capsule requires BOTH root_password and K_keychain for emergency_slot.
        let capsule = DeviceCapsule::load(v.paths()).unwrap();
        let k_keychain = DeviceKeystore::get(&outcome.machine_id).unwrap();
        let online = capsule.unlock_online(&k_keychain).unwrap();
        let recombined = crate::crypto::combine_master_shares(
            &outcome.s_hub,
            &online.s_device_vault_bytes().unwrap(),
        );
        assert_eq!(recombined.as_bytes(), mk.as_bytes());
        assert!(capsule.unlock_emergency("wrong", &k_keychain).is_err());

        let meta = v
            .set_with_master(&mk, "ssh/prod", SecretKind::Password, "hunter2".into())
            .unwrap();
        assert_eq!(meta.name, "ssh/prod");
        assert_eq!(meta.kind, SecretKind::Password);

        let payload = v.get_with_master(&mk, "ssh/prod").unwrap();
        assert_eq!(payload.value(), "hunter2");

        v.set_with_master(&mk, "api/github", SecretKind::Token, "ghp_abc".into())
            .unwrap();
        let list = v.list().unwrap();
        assert_eq!(list.len(), 2);

        // disk has no plaintext and no session file
        assert!(!v.paths().session_file().exists());
        let entries_dir = v.paths().entries_dir();
        for ent in fs::read_dir(&entries_dir).unwrap() {
            let data = fs::read(ent.unwrap().path()).unwrap();
            let s = String::from_utf8_lossy(&data);
            assert!(!s.contains("hunter2"));
            assert!(!s.contains("ghp_abc"));
        }
        let manifest_raw = fs::read_to_string(v.paths().manifest()).unwrap();
        assert!(!manifest_raw.contains("hunter2"));

        // update
        v.set_with_master(&mk, "ssh/prod", SecretKind::Password, "newpass".into())
            .unwrap();
        assert_eq!(
            v.get_with_master(&mk, "ssh/prod").unwrap().value(),
            "newpass"
        );

        v.rm_with_master(&mk, "ssh/prod").unwrap();
        assert!(matches!(
            v.get_with_master(&mk, "ssh/prod"),
            Err(Error::NotFound(_))
        ));
        assert_eq!(v.list().unwrap().len(), 1);

        // double init fails without rewriting either core file
        let manifest_before = fs::read(v.paths().manifest()).unwrap();
        let wrap_before = fs::read(v.paths().master_wrap()).unwrap();
        assert!(matches!(
            v.init_sharded("x", "other", None, None),
            Err(Error::AlreadyInitialized)
        ));
        assert_eq!(fs::read(v.paths().manifest()).unwrap(), manifest_before);
        assert_eq!(fs::read(v.paths().master_wrap()).unwrap(), wrap_before);
    }

    #[test]
    fn init_rejects_incomplete_core_without_rewriting_existing_file() {
        let (_dir, v, _g) = temp_vault();
        private_fs()
            .ensure_private_dir(&v.paths().vault_dir())
            .unwrap();
        let original = br#"{"existing":"manifest"}"#;
        fs::write(v.paths().manifest(), original).unwrap();

        assert!(matches!(
            v.init_sharded("new-password", "mac-dev", None, None),
            Err(Error::AlreadyInitialized)
        ));
        assert_eq!(fs::read(v.paths().manifest()).unwrap(), original);
        assert!(!v.paths().master_wrap().exists());
    }

    #[test]
    fn init_rejects_master_wrap_without_manifest() {
        let (_dir, v, _g) = temp_vault();
        private_fs()
            .ensure_private_dir(&v.paths().vault_dir())
            .unwrap();
        let original = b"existing master wrap";
        fs::write(v.paths().master_wrap(), original).unwrap();

        assert!(matches!(
            v.init_sharded("new-password", "mac-dev", None, None),
            Err(Error::AlreadyInitialized)
        ));
        assert_eq!(fs::read(v.paths().master_wrap()).unwrap(), original);
        assert!(!v.paths().manifest().exists());
    }

    #[cfg(unix)]
    #[test]
    fn init_rejects_insecure_core_without_rewriting_existing_file() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, v, _g) = temp_vault();
        private_fs()
            .ensure_private_dir(&v.paths().vault_dir())
            .unwrap();
        let original = br#"{"existing":"insecure"}"#;
        fs::write(v.paths().manifest(), original).unwrap();
        fs::set_permissions(v.paths().manifest(), std::fs::Permissions::from_mode(0o644)).unwrap();

        assert!(matches!(
            v.init_sharded("new-password", "mac-dev", None, None),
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
        let ks_dir = dir.path().join("keystore");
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
                .env(crate::keystore::DEVICE_KEYSTORE_ENV, &ks_dir)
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
        let outcome = match Vault::new(SmPaths::from_root(root)).init_sharded(
            "parallel-init",
            "worker-node",
            None,
            None,
        ) {
            Ok(_) => "ok",
            Err(Error::AlreadyInitialized) => "already",
            Err(Error::Io(_)) => "locked",
            Err(_) => "other",
        };
        fs::write(result, outcome).unwrap();
    }

    #[test]
    fn change_password_v2_keeps_recovery_and_rewraps_capsule() {
        let (_dir, v, _g) = temp_vault();
        let outcome = v.init_sharded("old-pass", "mac-dev", None, None).unwrap();
        let mk = outcome.master_key.clone();
        let recovery = RecoveryKey::from_base32(&outcome.recovery_key).unwrap();
        v.set_with_master(&mk, "x", SecretKind::Password, "val".into())
            .unwrap();
        v.change_password_v2("old-pass", &recovery, "new-pass")
            .unwrap();

        let wrap: MasterWrap = read_json(&v.paths().master_wrap()).unwrap();
        assert!(wrap.unlock_disaster("old-pass", &recovery).is_err());
        let dis = wrap.unlock_disaster("new-pass", &recovery).unwrap();
        assert_eq!(dis.master_key().unwrap().as_bytes(), mk.as_bytes());

        let capsule = DeviceCapsule::load(v.paths()).unwrap();
        let k_keychain = DeviceKeystore::get(&outcome.machine_id).unwrap();
        assert!(capsule.unlock_emergency("old-pass", &k_keychain).is_err());
        let em = capsule.unlock_emergency("new-pass", &k_keychain).unwrap();
        assert_eq!(em.master_key().unwrap().as_bytes(), mk.as_bytes());
        assert_eq!(v.get_with_master(&mk, "x").unwrap().value(), "val");
    }

    #[test]
    fn name_validation() {
        let (_dir, v, _g) = temp_vault();
        let outcome = v.init_sharded("pw", "mac-dev", None, None).unwrap();
        let mk = outcome.master_key.clone();
        assert!(v
            .set_with_master(&mk, "", SecretKind::Blob, "x".into())
            .is_err());
        assert!(v
            .set_with_master(&mk, "/bad", SecretKind::Blob, "x".into())
            .is_err());
        assert!(v
            .set_with_master(&mk, "has space", SecretKind::Blob, "x".into())
            .is_err());
        assert!(v
            .set_with_master(&mk, "ok/name_1.2-3", SecretKind::Blob, "x".into())
            .is_ok());
    }

    #[test]
    fn description_preserved_on_set_and_revision_tracks_updates_and_tombstones() {
        let (_dir, v, _g) = temp_vault();
        let outcome = v.init_sharded("pw", "dev-mac", None, None).unwrap();
        let mk = outcome.master_key.clone();
        let local_id = outcome.machine_id.clone();

        let created = v
            .set_with_description_and_master(
                &mk,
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
        assert_eq!(created.updated_by.as_deref(), Some(local_id.as_str()));

        let rotated = v
            .set_with_master(&mk, "db/prod", SecretKind::Password, "v2".into())
            .unwrap();
        assert_eq!(rotated.id, created.id);
        assert_eq!(
            rotated.description.as_deref(),
            Some("Primary production DB")
        );
        assert_eq!(rotated.revision, 2);
        assert_eq!(v.get_with_master(&mk, "db/prod").unwrap().value(), "v2");

        let rotated2 = v
            .set_with_description_and_master(
                &mk,
                "db/prod",
                SecretKind::Password,
                "v3".into(),
                None,
            )
            .unwrap();
        assert_eq!(
            rotated2.description.as_deref(),
            Some("Primary production DB")
        );
        assert_eq!(rotated2.revision, 3);

        let updated_desc = v
            .update_description_with_master(&mk, "db/prod", Some("Updated DB note".into()))
            .unwrap();
        assert_eq!(updated_desc.description.as_deref(), Some("Updated DB note"));
        assert_eq!(updated_desc.revision, 4);
        assert_eq!(v.get_with_master(&mk, "db/prod").unwrap().value(), "v3");
        assert_eq!(
            v.describe("db/prod").unwrap().description.as_deref(),
            Some("Updated DB note")
        );

        let cleared = v
            .update_description_with_master(&mk, "db/prod", None)
            .unwrap();
        assert_eq!(cleared.description, None);
        assert_eq!(cleared.revision, 5);

        v.rm_with_master(&mk, "db/prod").unwrap();
        let tombs = TombstoneStore::new(v.paths().clone()).list().unwrap();
        assert_eq!(tombs.len(), 1);
        assert_eq!(tombs[0].kind, SyncItemKind::Secret);
        assert_eq!(tombs[0].id, created.id);
        assert_eq!(tombs[0].name, "db/prod");
        assert_eq!(tombs[0].revision, 6);
        assert_eq!(tombs[0].deleted_by.as_deref(), Some(local_id.as_str()));

        let recreated = v
            .set_with_description_and_master(
                &mk,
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
    fn expired_secret_is_recreated_before_the_next_sweep() {
        let (_dir, vault, _guard) = temp_vault();
        let init = vault.init_sharded("fixture", "desk", None, None).unwrap();
        let master = &init.master_key;
        let past = Utc::now() - chrono::Duration::seconds(1);
        for scope in [SyncScope::Cluster, SyncScope::Local] {
            let name = scope.as_str();
            let old = vault
                .set_entry_with_options_and_master(
                    master,
                    name,
                    SecretKind::Blob,
                    "old".into(),
                    None,
                    Some(scope),
                    Some(Some(past)),
                )
                .unwrap();
            let new = vault
                .set_with_master(master, name, SecretKind::Blob, "new".into())
                .unwrap();
            assert_ne!(old.id, new.id);
            assert!(!vault.paths().entry_path(&old.id).exists());
            assert_eq!(vault.describe(name).unwrap().scope, scope);
            assert_eq!(new.expires_at, None);
            if scope == SyncScope::Cluster {
                assert_eq!(new.revision, old.revision + 2);
            }
        }
        assert_eq!(TombstoneStore::load_all(vault.paths()).unwrap().len(), 1);
    }

    #[test]
    fn ttl_expiry_intercepts_before_decrypt_and_sweep_respects_scope() {
        let (_dir, v, _g) = temp_vault();
        let outcome = v.init_sharded("pw", "mac-dev", None, None).unwrap();
        let mk = outcome.master_key.clone();
        let past = Utc::now() - chrono::Duration::seconds(5);
        let future = Utc::now() + chrono::Duration::hours(2);

        let exp_cluster = v
            .set_entry_with_options_and_master(
                &mk,
                "exp/cluster",
                SecretKind::Token,
                "cluster-val".into(),
                None,
                Some(SyncScope::Cluster),
                Some(Some(past)),
            )
            .unwrap();
        let exp_local = v
            .set_entry_with_options_and_master(
                &mk,
                "exp/local",
                SecretKind::Token,
                "local-val".into(),
                None,
                Some(SyncScope::Local),
                Some(Some(past)),
            )
            .unwrap();
        v.set_entry_with_options_and_master(
            &mk,
            "live/temp",
            SecretKind::Token,
            "live-val".into(),
            None,
            None,
            Some(Some(future)),
        )
        .unwrap();

        fs::write(v.paths().entry_path(&exp_cluster.id), b"corrupt").unwrap();
        assert!(matches!(
            v.get_with_master(&mk, "exp/cluster"),
            Err(Error::Expired(_))
        ));
        assert!(matches!(v.describe("exp/cluster"), Err(Error::Expired(_))));
        assert!(matches!(
            v.get_with_master(&mk, "exp/local"),
            Err(Error::Expired(_))
        ));
        assert!(matches!(
            v.update_description_with_master(&mk, "exp/cluster", Some("note".into())),
            Err(Error::Expired(_))
        ));

        let listed = v.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "live/temp");
        assert_eq!(v.status(true).entry_count, 1);

        let updated = v
            .set_entry_with_options_and_master(
                &mk,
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
            .set_entry_with_options_and_master(
                &mk,
                "live/temp",
                SecretKind::Token,
                "live-val-3".into(),
                None,
                None,
                Some(None),
            )
            .unwrap();
        assert_eq!(persisted.expires_at, None);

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

        let reopened = Vault::new(v.paths().clone());
        let recreated = reopened
            .set_with_master(&mk, "exp/local", SecretKind::Token, "renewed".into())
            .unwrap();
        assert_eq!(recreated.scope, SyncScope::Local);
        assert_eq!(recreated.expires_at, None);
        assert_ne!(recreated.id, exp_local.id);
    }

    #[test]
    fn scope_transitions_and_local_delete_tombstone_rules() {
        let (_dir, v, _g) = temp_vault();
        let outcome = v.init_sharded("pw", "mac-dev", None, None).unwrap();
        let mk = outcome.master_key.clone();

        let created = v
            .set_entry_with_options_and_master(
                &mk,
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

        let downgraded = v
            .set_entry_with_options_and_master(
                &mk,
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
        assert_eq!(
            v.get_with_master(&mk, "svc/key").unwrap().value(),
            "v2-local"
        );
        let tombs = TombstoneStore::new(v.paths().clone()).list().unwrap();
        assert_eq!(tombs.len(), 1);
        assert_eq!(tombs[0].name, "svc/key");
        assert_eq!(tombs[0].revision, 2);
        assert!(downgraded.revision > tombs[0].revision);

        let upgraded = v
            .set_entry_with_options_and_master(
                &mk,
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

        v.set_entry_with_options_and_master(
            &mk,
            "only/local",
            SecretKind::Token,
            "local-secret".into(),
            None,
            Some(SyncScope::Local),
            None,
        )
        .unwrap();
        v.rm_with_master(&mk, "only/local").unwrap();
        let tombs_after = TombstoneStore::new(v.paths().clone()).list().unwrap();
        assert_eq!(tombs_after.len(), 1);
        assert_eq!(tombs_after[0].name, "svc/key");
    }

    #[test]
    fn manifest_lineage_populated_on_init_and_backfilled_on_change_password() {
        let (_dir, v, _g) = temp_vault();
        let outcome = v.init_sharded("pw-1", "mac-dev", None, None).unwrap();
        let mk = outcome.master_key.clone();
        let recovery = RecoveryKey::from_base32(&outcome.recovery_key).unwrap();
        let expected_lineage = mk.lineage_id();

        let manifest = Manifest::load_from(v.paths()).unwrap();
        assert_eq!(
            manifest.lineage_id.as_deref(),
            Some(expected_lineage.as_str())
        );

        let mut legacy = manifest.clone();
        legacy.lineage_id = None;
        legacy.save_to(v.paths()).unwrap();
        v.change_password_v2("pw-1", &recovery, "pw-2").unwrap();
        assert_eq!(
            Manifest::load_from(v.paths())
                .unwrap()
                .lineage_id
                .as_deref(),
            Some(expected_lineage.as_str())
        );
    }
}

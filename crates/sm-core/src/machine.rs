//! Managed machine identity (`$SM_HOME/machine.json`, local-only) and
//! cluster-shared machine roster (`$SM_HOME/vault/machines/<machine_id>.json`).
//!
//! `LocalMachineIdentity` never lives under `vault/`, so sync and migration
//! packages never overwrite a peer's identity or cluster key. `MachineRecord`
//! never contains secret plaintext—SSH endpoints store secret references only.

use chrono::{DateTime, Utc};
use data_encoding::{BASE32_NOPAD, BASE64, BASE64URL_NOPAD};
use fs_err as fs;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::migrate::acquire_mutation_lock;
use crate::paths::SmPaths;
use crate::platform::private_fs;
use crate::profile::{
    validate_secret_ref_name, validate_ssh_host, validate_ssh_user, JumpHop, ProfileAuth,
};
use crate::tombstone::{SyncItemKind, TombstoneRecord, TombstoneStore};
use crate::types::{default_revision, normalize_description, validate_description};

/// Length in bytes of a cluster symmetric key (256-bit).
pub const CLUSTER_KEY_LEN: usize = 32;

fn default_ssh_port() -> u16 {
    22
}

/// Detect the current normalized OS platform string.
pub fn current_platform() -> String {
    match std::env::consts::OS {
        "macos" => "macos",
        "linux" => "linux",
        "windows" => "windows",
        other => other,
    }
    .to_string()
}

/// Generate a fresh random 256-bit cluster key encoded as Base32 (no padding).
pub fn generate_cluster_key() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; CLUSTER_KEY_LEN]);
    rand::thread_rng().fill_bytes(&mut *raw);
    Zeroizing::new(BASE32_NOPAD.encode(&*raw))
}

/// Encode raw 32-byte cluster key bytes as Base32 (no padding).
pub fn encode_cluster_key(bytes: &[u8; CLUSTER_KEY_LEN]) -> Zeroizing<String> {
    Zeroizing::new(BASE32_NOPAD.encode(bytes))
}

/// Decode a cluster key string (supports Base32 without padding, standard Base64,
/// and URL-safe Base64) into a zeroizing 32-byte array.
pub fn decode_cluster_key(encoded: &str) -> Result<Zeroizing<[u8; CLUSTER_KEY_LEN]>> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidInput("cluster key must not be empty".into()));
    }

    // Try Base32 first (tolerates whitespace, hyphens, and lowercase like RecoveryKey).
    let b32_clean: String = trimmed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_uppercase();
    if let Ok(decoded) = BASE32_NOPAD.decode(b32_clean.as_bytes()) {
        if decoded.len() == CLUSTER_KEY_LEN {
            let mut key = Zeroizing::new([0u8; CLUSTER_KEY_LEN]);
            key.copy_from_slice(&decoded);
            return Ok(key);
        }
    }

    // Fallback: standard Base64 or Base64URL (no pad).
    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    for encoding in [BASE64, BASE64URL_NOPAD] {
        if let Ok(decoded) = encoding.decode(compact.as_bytes()) {
            if decoded.len() == CLUSTER_KEY_LEN {
                let mut key = Zeroizing::new([0u8; CLUSTER_KEY_LEN]);
                key.copy_from_slice(&decoded);
                return Ok(key);
            }
        }
    }

    Err(Error::InvalidInput(format!(
        "cluster key must be a valid base32 or base64 encoding of {CLUSTER_KEY_LEN} bytes"
    )))
}

/// Local-only identity of this managed machine (`$SM_HOME/machine.json`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalMachineIdentity {
    pub machine_id: String,
    pub name: String,
    pub platform: String,
    /// Base32 or Base64 encoded 32-byte cluster key; zeroized on drop.
    pub cluster_key: String,
    pub created_at: DateTime<Utc>,
}

impl Drop for LocalMachineIdentity {
    fn drop(&mut self) {
        self.cluster_key.zeroize();
    }
}

impl std::fmt::Debug for LocalMachineIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalMachineIdentity")
            .field("machine_id", &self.machine_id)
            .field("name", &self.name)
            .field("platform", &self.platform)
            .field("cluster_key", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .finish()
    }
}

impl LocalMachineIdentity {
    /// Create a brand-new local machine identity with a newly generated 256-bit
    /// cluster key (in memory; call [`Self::save`] or [`Self::init_cluster`]).
    pub fn new_cluster(name: impl Into<String>) -> Result<Self> {
        let name = name.into();
        validate_machine_name(&name)?;
        let key = generate_cluster_key();
        Ok(Self {
            machine_id: Uuid::new_v4().to_string(),
            name,
            platform: current_platform(),
            cluster_key: key.to_string(),
            created_at: Utc::now(),
        })
    }

    /// Create a local machine identity joining an existing cluster using its
    /// shared `cluster_key` (validated and normalized).
    pub fn for_cluster(name: impl Into<String>, cluster_key: &str) -> Result<Self> {
        let name = name.into();
        validate_machine_name(&name)?;
        let decoded = decode_cluster_key(cluster_key)?;
        let normalized = encode_cluster_key(&decoded);
        Ok(Self {
            machine_id: Uuid::new_v4().to_string(),
            name,
            platform: current_platform(),
            cluster_key: normalized.to_string(),
            created_at: Utc::now(),
        })
    }

    /// Initialize `$SM_HOME/machine.json` with a newly generated cluster key.
    /// Fails with [`Error::AlreadyExists`] if this machine is already initialized.
    pub fn init_cluster(paths: &SmPaths, name: &str) -> Result<Self> {
        let _mutation_lock = acquire_mutation_lock(paths)?;
        if paths.machine_file().exists() {
            return Err(Error::AlreadyExists(
                "local machine identity already exists".into(),
            ));
        }
        let identity = Self::new_cluster(name)?;
        identity.save_locked(paths)?;
        Ok(identity)
    }

    /// Initialize `$SM_HOME/machine.json` by joining an existing cluster key.
    /// Fails with [`Error::AlreadyExists`] if this machine is already initialized.
    pub fn join_cluster(paths: &SmPaths, name: &str, cluster_key: &str) -> Result<Self> {
        let _mutation_lock = acquire_mutation_lock(paths)?;
        if paths.machine_file().exists() {
            return Err(Error::AlreadyExists(
                "local machine identity already exists".into(),
            ));
        }
        let identity = Self::for_cluster(name, cluster_key)?;
        identity.save_locked(paths)?;
        Ok(identity)
    }

    /// Load `$SM_HOME/machine.json`. Returns [`Error::NotFound`] if absent.
    pub fn load(paths: &SmPaths) -> Result<Self> {
        Self::load_optional(paths)?
            .ok_or_else(|| Error::NotFound("local machine identity not initialized".into()))
    }

    /// Load `$SM_HOME/machine.json` if it exists.
    pub fn load_optional(paths: &SmPaths) -> Result<Option<Self>> {
        let path = paths.machine_file();
        if !path.exists() {
            return Ok(None);
        }
        private_fs().validate_private_regular_file(&path)?;
        let bytes = Zeroizing::new(fs::read(&path)?);
        let identity: Self = serde_json::from_slice(&bytes)
            .map_err(|e| Error::Internal(format!("machine identity decode: {e}")))?;
        identity.validate()?;
        Ok(Some(identity))
    }

    /// Persist `$SM_HOME/machine.json` with 0600 permissions under lock.
    pub fn save(&self, paths: &SmPaths) -> Result<()> {
        let _mutation_lock = acquire_mutation_lock(paths)?;
        self.save_locked(paths)
    }

    fn save_locked(&self, paths: &SmPaths) -> Result<()> {
        self.validate()?;
        let bytes = Zeroizing::new(
            serde_json::to_vec_pretty(self)
                .map_err(|e| Error::Internal(format!("machine identity encode: {e}")))?,
        );
        private_fs().atomic_write_private(&paths.machine_file(), &bytes)
    }

    pub fn validate(&self) -> Result<()> {
        validate_machine_id(&self.machine_id)?;
        validate_machine_name(&self.name)?;
        if self.platform.trim().is_empty() {
            return Err(Error::InvalidInput("platform must not be empty".into()));
        }
        let _ = decode_cluster_key(&self.cluster_key)?;
        Ok(())
    }

    /// Decode the 32-byte cluster key material.
    pub fn cluster_key_bytes(&self) -> Result<Zeroizing<[u8; CLUSTER_KEY_LEN]>> {
        decode_cluster_key(&self.cluster_key)
    }

    /// Build a corresponding shared [`MachineRecord`] for registration in
    /// [`MachineStore`].
    pub fn to_machine_record(
        &self,
        description: Option<String>,
        ssh: Option<MachineSshEndpoint>,
        hub_enabled: bool,
    ) -> Result<MachineRecord> {
        let record = MachineRecord {
            machine_id: self.machine_id.clone(),
            name: self.name.clone(),
            platform: self.platform.clone(),
            description: normalize_description(description)?,
            ssh,
            hub_enabled,
            revision: default_revision(),
            updated_at: Utc::now(),
            updated_by: Some(self.machine_id.clone()),
        };
        record.validate()?;
        Ok(record)
    }
}

/// Read the local `machine_id` from `$SM_HOME/machine.json` if present.
pub(crate) fn current_machine_id(paths: &SmPaths) -> Option<String> {
    LocalMachineIdentity::load_optional(paths)
        .ok()
        .flatten()
        .map(|id| id.machine_id.clone())
}

/// Reachable SSH endpoint metadata for a managed peer (secret refs only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineSshEndpoint {
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    pub user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<ProfileAuth>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jumps: Vec<JumpHop>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_sm_bin: Option<String>,
}

impl MachineSshEndpoint {
    pub fn validate(&self) -> Result<()> {
        validate_ssh_host(&self.host)
            .map_err(|e| Error::InvalidInput(format!("machine ssh host: {e}")))?;
        validate_ssh_user(&self.user)
            .map_err(|e| Error::InvalidInput(format!("machine ssh user: {e}")))?;
        if self.port == 0 {
            return Err(Error::InvalidInput(
                "machine ssh port must be non-zero".into(),
            ));
        }
        if let Some(auth) = &self.auth {
            validate_secret_ref_name(auth.secret_ref())?;
        }
        for (i, hop) in self.jumps.iter().enumerate() {
            validate_ssh_host(&hop.host)
                .map_err(|e| Error::InvalidInput(format!("machine ssh jumps[{i}].host: {e}")))?;
            validate_ssh_user(&hop.user)
                .map_err(|e| Error::InvalidInput(format!("machine ssh jumps[{i}].user: {e}")))?;
            if hop.port == 0 {
                return Err(Error::InvalidInput(format!(
                    "machine ssh jumps[{i}].port must be non-zero"
                )));
            }
            validate_secret_ref_name(hop.auth.secret_ref())?;
        }
        if let Some(bin) = &self.remote_sm_bin {
            if bin.trim().is_empty() || bin.chars().any(|c| c.is_control()) {
                return Err(Error::InvalidInput(
                    "remote_sm_bin must be a non-empty single-line path without control characters"
                        .into(),
                ));
            }
        }
        Ok(())
    }
}

/// Cluster-shared record for a managed machine (`$SM_HOME/vault/machines/<id>.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineRecord {
    pub machine_id: String,
    pub name: String,
    pub platform: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<MachineSshEndpoint>,
    #[serde(default)]
    pub hub_enabled: bool,
    #[serde(default = "default_revision")]
    pub revision: u64,
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
}

impl MachineRecord {
    pub fn validate(&self) -> Result<()> {
        validate_machine_id(&self.machine_id)?;
        validate_machine_name(&self.name)?;
        if self.platform.trim().is_empty() {
            return Err(Error::InvalidInput(
                "machine platform must not be empty".into(),
            ));
        }
        validate_description(self.description.as_deref())?;
        if let Some(ssh) = &self.ssh {
            ssh.validate()?;
        }
        if self.revision == 0 {
            return Err(Error::InvalidInput(
                "machine revision must be at least 1".into(),
            ));
        }
        Ok(())
    }
}

/// Validate a machine ID (safe filename component; UUIDs and slug IDs allowed).
pub fn validate_machine_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 128 {
        return Err(Error::InvalidInput(
            "machine_id must be 1..=128 characters".into(),
        ));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(Error::InvalidInput(
            "machine_id may only contain ASCII alphanumerics, '-' and '_'".into(),
        ));
    }
    Ok(())
}

/// Validate a human-friendly machine name.
pub fn validate_machine_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 128 {
        return Err(Error::InvalidInput(
            "machine name must be 1..=128 characters".into(),
        ));
    }
    if name == "." || name == ".." {
        return Err(Error::InvalidInput(
            "machine name must not be '.' or '..'".into(),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(Error::InvalidInput(
            "machine name may only contain ASCII alphanumerics, '-', '_' and '.'".into(),
        ));
    }
    Ok(())
}

/// Validate a `via_machine` selector (may be either a machine name or machine ID).
pub fn validate_machine_selector(selector: &str) -> Result<()> {
    validate_machine_name(selector)
}

/// Cluster-shared managed machine roster store bound to [`SmPaths`].
pub struct MachineStore {
    paths: SmPaths,
}

impl MachineStore {
    pub fn new(paths: SmPaths) -> Self {
        Self { paths }
    }

    pub fn paths(&self) -> &SmPaths {
        &self.paths
    }

    fn ensure_dir(&self) -> Result<()> {
        private_fs().ensure_private_dir(&self.paths.machines_dir())
    }

    /// List all registered machines sorted by `(name, machine_id)`.
    pub fn list(&self) -> Result<Vec<MachineRecord>> {
        let dir = self.paths.machines_dir();
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for ent in fs::read_dir(&dir)? {
            let ent = ent?;
            let path = ent.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            private_fs().validate_private_regular_file(&path)?;
            let bytes = fs::read(&path)?;
            let record: MachineRecord = serde_json::from_slice(&bytes)
                .map_err(|e| Error::Internal(format!("machine record decode: {e}")))?;
            out.push(record);
        }
        out.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.machine_id.cmp(&b.machine_id))
        });
        Ok(out)
    }

    /// Look up a machine strictly by its `machine_id`.
    pub fn get_by_id(&self, machine_id: &str) -> Result<MachineRecord> {
        validate_machine_id(machine_id)?;
        let path = self.paths.machine_record_path(machine_id);
        if !path.is_file() {
            return Err(Error::NotFound(format!("machine not found: {machine_id}")));
        }
        private_fs().validate_private_regular_file(&path)?;
        let bytes = fs::read(&path)?;
        let record: MachineRecord = serde_json::from_slice(&bytes)
            .map_err(|e| Error::Internal(format!("machine record decode: {e}")))?;
        Ok(record)
    }

    /// Look up a machine by its human-friendly `name`.
    pub fn get_by_name(&self, name: &str) -> Result<MachineRecord> {
        validate_machine_name(name)?;
        self.list()?
            .into_iter()
            .find(|m| m.name == name)
            .ok_or_else(|| Error::NotFound(format!("machine not found: {name}")))
    }

    /// Look up a machine by either `machine_id` (checked first) or `name`.
    pub fn get(&self, selector: &str) -> Result<MachineRecord> {
        if validate_machine_id(selector).is_ok() {
            if let Ok(record) = self.get_by_id(selector) {
                return Ok(record);
            }
        }
        self.get_by_name(selector)
    }

    /// Insert or update a machine record.
    ///
    /// Automatically increments `revision` (taking historical tombstones into
    /// account so recreating a machine cannot be suppressed by older
    /// tombstones), refreshes `updated_at`, and records `updated_by`.
    pub fn upsert(&self, mut record: MachineRecord) -> Result<MachineRecord> {
        record.description = normalize_description(record.description)?;
        record.validate()?;
        let _mutation_lock = acquire_mutation_lock(&self.paths)?;
        self.ensure_dir()?;

        let existing_all = self.list()?;
        if let Some(conflict) = existing_all
            .iter()
            .find(|m| m.name == record.name && m.machine_id != record.machine_id)
        {
            return Err(Error::AlreadyExists(format!(
                "machine name '{}' already belongs to {}",
                record.name, conflict.machine_id
            )));
        }

        let existing = existing_all
            .into_iter()
            .find(|m| m.machine_id == record.machine_id);
        let tomb_id_rev = TombstoneStore::max_revision_for_id_paths(
            &self.paths,
            SyncItemKind::Machine,
            &record.machine_id,
        )?
        .unwrap_or(0);
        let tomb_name_rev = TombstoneStore::max_revision_for_paths(
            &self.paths,
            SyncItemKind::Machine,
            &record.name,
        )?
        .unwrap_or(0);
        let max_tomb_rev = tomb_id_rev.max(tomb_name_rev);

        let now = Utc::now();
        record.revision = match existing {
            Some(prev) => prev.revision.max(max_tomb_rev).saturating_add(1),
            None => {
                if max_tomb_rev > 0 {
                    max_tomb_rev.saturating_add(1)
                } else {
                    default_revision()
                }
            }
        };
        record.updated_at = now;
        record.updated_by = current_machine_id(&self.paths).or(record.updated_by);

        Self::write_record_locked(&self.paths, &record)?;
        Ok(record)
    }

    /// Remove a machine by `machine_id` or `name`, recording a soft-delete
    /// tombstone so the deletion propagates during sync.
    pub fn remove(&self, selector: &str) -> Result<MachineRecord> {
        let _mutation_lock = acquire_mutation_lock(&self.paths)?;
        let record = self.get(selector)?;
        let path = self.paths.machine_record_path(&record.machine_id);
        if path.is_file() {
            private_fs().remove_private(&path)?;
        }
        let tombstone = TombstoneRecord {
            kind: SyncItemKind::Machine,
            id: record.machine_id.clone(),
            name: record.name.clone(),
            revision: record.revision.saturating_add(1),
            deleted_at: Utc::now(),
            deleted_by: current_machine_id(&self.paths),
        };
        TombstoneStore::record_locked(&self.paths, tombstone)?;
        Ok(record)
    }

    /// Alias for [`Self::remove`] returning `()`.
    pub fn delete(&self, selector: &str) -> Result<()> {
        let _ = self.remove(selector)?;
        Ok(())
    }

    pub(crate) fn write_record_locked(paths: &SmPaths, record: &MachineRecord) -> Result<()> {
        record.validate()?;
        private_fs().ensure_private_dir(&paths.machines_dir())?;
        let bytes = serde_json::to_vec_pretty(record)
            .map_err(|e| Error::Internal(format!("machine record encode: {e}")))?;
        private_fs().atomic_write_private(&paths.machine_record_path(&record.machine_id), &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn local_identity_init_join_and_debug_redacts_cluster_key() {
        let dir_a = tempdir().unwrap();
        let paths_a = SmPaths::from_root(dir_a.path());
        private_fs().ensure_private_dir(paths_a.root()).unwrap();

        let id_a = LocalMachineIdentity::init_cluster(&paths_a, "mac-office").unwrap();
        assert_eq!(id_a.name, "mac-office");
        assert!(paths_a.machine_file().is_file());
        let debug_str = format!("{id_a:?}");
        assert!(!debug_str.contains(&id_a.cluster_key));
        assert!(debug_str.contains("[REDACTED]"));

        // Double init fails.
        assert!(matches!(
            LocalMachineIdentity::init_cluster(&paths_a, "mac-office-2"),
            Err(Error::AlreadyExists(_))
        ));

        // Join on machine B with A's cluster key produces identical key bytes.
        let dir_b = tempdir().unwrap();
        let paths_b = SmPaths::from_root(dir_b.path());
        private_fs().ensure_private_dir(paths_b.root()).unwrap();
        let id_b =
            LocalMachineIdentity::join_cluster(&paths_b, "linux-dev", &id_a.cluster_key).unwrap();
        assert_ne!(id_a.machine_id, id_b.machine_id);
        assert_eq!(
            *id_a.cluster_key_bytes().unwrap(),
            *id_b.cluster_key_bytes().unwrap()
        );

        // Also accepts standard Base64 encoding of the same 32 bytes.
        let b64_key = BASE64.encode(&*id_a.cluster_key_bytes().unwrap());
        assert_eq!(
            *decode_cluster_key(&b64_key).unwrap(),
            *id_a.cluster_key_bytes().unwrap()
        );
    }

    #[test]
    fn machine_store_crud_and_tombstone() {
        let dir = tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path());
        private_fs().ensure_private_dir(&paths.vault_dir()).unwrap();
        let local = LocalMachineIdentity::init_cluster(&paths, "office-mac").unwrap();

        let store = MachineStore::new(paths.clone());
        let rec = local
            .to_machine_record(
                Some("Primary macOS workstation".into()),
                Some(MachineSshEndpoint {
                    host: "100.64.0.10".into(),
                    port: 22,
                    user: "alice".into(),
                    auth: Some(ProfileAuth::PrivateKey {
                        secret: "ssh/office-mac".into(),
                    }),
                    jumps: vec![],
                    remote_sm_bin: Some("/usr/local/bin/sm".into()),
                }),
                true,
            )
            .unwrap();

        let saved = store.upsert(rec).unwrap();
        assert_eq!(saved.revision, 1);
        assert_eq!(saved.updated_by.as_deref(), Some(local.machine_id.as_str()));

        // Lookup by both name and ID.
        assert_eq!(
            store.get("office-mac").unwrap().machine_id,
            saved.machine_id
        );
        assert_eq!(store.get(&saved.machine_id).unwrap().name, "office-mac");

        // Update increments revision.
        let mut updated = saved.clone();
        updated.description = Some("Updated desc".into());
        let saved2 = store.upsert(updated).unwrap();
        assert_eq!(saved2.revision, 2);

        // Remove creates a tombstone with revision = 3.
        store.remove("office-mac").unwrap();
        assert!(matches!(store.get("office-mac"), Err(Error::NotFound(_))));
        let tombs = TombstoneStore::new(paths.clone()).list().unwrap();
        assert_eq!(tombs.len(), 1);
        assert_eq!(tombs[0].kind, SyncItemKind::Machine);
        assert_eq!(tombs[0].revision, 3);

        // Re-registering gets revision > 3.
        let readded = store.upsert(saved2).unwrap();
        assert_eq!(readded.revision, 4);
    }
}

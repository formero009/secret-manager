//! Local sync backend configuration (`$SM_HOME/sync.json`), deterministic
//! entry-level ciphertext incremental sync (`SyncBundle`, `export_sync_bundle`,
//! `merge_sync_bundle`), and zero-trust AEAD envelope framing
//! (`seal_sync_bundle`, `open_sync_bundle`).
//!
//! Neither export nor merge ever decrypts secret entry blobs: raw `entries/<id>.bin`
//! ciphertext moves untouched across managed machines sharing the same vault master
//! key, allowing background sync even while the local vault is locked.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use chrono::{DateTime, Utc};
use data_encoding::BASE64;
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use fs_err as fs;
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Write};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{MasterWrap, NONCE_LEN};
use crate::error::{Error, Result};
use crate::machine::{current_machine_id, MachineRecord, MachineStore};
use crate::migrate::acquire_mutation_lock;
use crate::paths::SmPaths;
use crate::platform::private_fs;
use crate::profile::{
    local_secret_ref, profile_file_path, validate_secret_ref_name, Profile, ProfileStore,
};
use crate::tombstone::{
    merge_tombstone_lists, tombstone_version_key, SyncItemKind, TombstoneRecord, TombstoneStore,
};
use crate::types::{validate_description, EntryMeta, SyncScope};
use crate::vault::{validate_name, Manifest, Vault};

pub const SYNC_CONFIG_FORMAT_VERSION: u32 = 1;
pub const SYNC_BUNDLE_FORMAT_VERSION: u32 = 1;
pub const SYNC_ENVELOPE_MAGIC: &[u8; 8] = b"SMSYNC1\0";
pub const SYNC_ENVELOPE_VERSION: u8 = 1;

const SYNC_ENVELOPE_SALT_LEN: usize = 32;
const SYNC_ENVELOPE_HEADER_LEN: usize =
    SYNC_ENVELOPE_MAGIC.len() + 1 + SYNC_ENVELOPE_SALT_LEN + NONCE_LEN;
const SYNC_ENVELOPE_TAG_LEN: usize = 16;
const SYNC_ENVELOPE_HKDF_INFO: &[u8] = b"sm/sync/bundle-v1";

/// Maximum sealed or expanded sync bundle payload size (64 MiB).
pub const MAX_SYNC_BUNDLE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum individual ciphertext entry blob accepted during merge (16 MiB).
const MAX_SYNC_ENTRY_BYTES: usize = 16 * 1024 * 1024;

fn default_sync_config_version() -> u32 {
    SYNC_CONFIG_FORMAT_VERSION
}

fn default_sync_bundle_version() -> u32 {
    SYNC_BUNDLE_FORMAT_VERSION
}

fn default_auto_sync() -> bool {
    true
}

fn default_lan_enabled() -> bool {
    true
}

/// Zero-trust Hub relay & blind storage backend configuration (secret ref only).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubSyncConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Vault secret reference name for the Hub auth token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token_secret: Option<String>,
}

/// Local-only sync backend configuration (`$SM_HOME/sync.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncConfig {
    #[serde(default = "default_sync_config_version")]
    pub format_version: u32,
    #[serde(default = "default_auto_sync")]
    pub auto_sync_on_change: bool,
    #[serde(default = "default_lan_enabled")]
    pub lan_enabled: bool,
    #[serde(default)]
    pub hub: HubSyncConfig,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            format_version: SYNC_CONFIG_FORMAT_VERSION,
            auto_sync_on_change: default_auto_sync(),
            lan_enabled: default_lan_enabled(),
            hub: HubSyncConfig::default(),
        }
    }
}

impl SyncConfig {
    pub fn validate(&self) -> Result<()> {
        if self.format_version != SYNC_CONFIG_FORMAT_VERSION {
            return Err(Error::InvalidInput(format!(
                "unsupported sync config format version: {}",
                self.format_version
            )));
        }
        if self.hub.enabled
            && self
                .hub
                .url
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            return Err(Error::InvalidInput(
                "hub sync requires non-empty url when enabled".into(),
            ));
        }
        if let Some(ref token) = self.hub.auth_token_secret {
            validate_secret_ref_name(token)?;
        }
        Ok(())
    }

    /// Load `$SM_HOME/sync.json`, returning [`SyncConfig::default`] when absent.
    pub fn load(paths: &SmPaths) -> Result<Self> {
        let path = paths.sync_config_file();
        if !path.exists() {
            return Ok(Self::default());
        }
        private_fs().validate_private_regular_file(&path)?;
        let bytes = fs::read(&path)?;
        let config: Self = serde_json::from_slice(&bytes)
            .map_err(|e| Error::Internal(format!("sync config decode: {e}")))?;
        config.validate()?;
        Ok(config)
    }

    /// Validate and atomically save `$SM_HOME/sync.json` with 0600 permissions.
    pub fn save(&self, paths: &SmPaths) -> Result<()> {
        self.validate()?;
        let _mutation_lock = acquire_mutation_lock(paths)?;
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| Error::Internal(format!("sync config encode: {e}")))?;
        private_fs().atomic_write_private(&paths.sync_config_file(), &bytes)
    }
}

/// Encrypted secret entry carried inside a [`SyncBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncSecretEntry {
    pub meta: EntryMeta,
    /// Base64-encoded raw bytes of `vault/entries/<id>.bin` (opaque ciphertext).
    pub ciphertext_b64: String,
}

/// Entry-level encrypted snapshot exchanged across managed machines.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncBundle {
    #[serde(default = "default_sync_bundle_version")]
    pub format_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_machine_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_lineage_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_lineage_id: Option<String>,
    pub exported_at: DateTime<Utc>,
    #[serde(default)]
    pub secrets: Vec<SyncSecretEntry>,
    #[serde(default)]
    pub profiles: Vec<Profile>,
    #[serde(default)]
    pub machines: Vec<MachineRecord>,
    #[serde(default)]
    pub tombstones: Vec<TombstoneRecord>,
}

/// Summary of mutations applied by [`merge_sync_bundle`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncMergeSummary {
    pub secrets_added: usize,
    pub secrets_updated: usize,
    pub secrets_deleted: usize,
    pub profiles_added: usize,
    pub profiles_updated: usize,
    pub profiles_deleted: usize,
    pub machines_added: usize,
    pub machines_updated: usize,
    pub machines_deleted: usize,
    pub tombstones_added: usize,
    #[serde(default)]
    pub skipped: usize,
    #[serde(default)]
    pub ignored_retired_source: bool,
}

impl SyncMergeSummary {
    pub fn total_changes(&self) -> usize {
        self.secrets_added
            + self.secrets_updated
            + self.secrets_deleted
            + self.profiles_added
            + self.profiles_updated
            + self.profiles_deleted
            + self.machines_added
            + self.machines_updated
            + self.machines_deleted
            + self.tombstones_added
    }
}

const VAULT_LINEAGE_MISMATCH_MSG: &str = "vault lineage mismatch: remote sync bundle belongs to a different vault master key (re-initialize peer via `sm machine join`)";

fn read_local_lineage(
    paths: &SmPaths,
    manifest: &Manifest,
) -> Result<(Option<String>, Option<String>)> {
    let vault_lineage = manifest.lineage_id.clone();
    let wrap_path = paths.master_wrap();
    private_fs().validate_private_regular_file(&wrap_path)?;
    let wrap_bytes = fs::read(&wrap_path)?;
    let wrap: MasterWrap = serde_json::from_slice(&wrap_bytes)
        .map_err(|e| Error::Internal(format!("master wrap decode: {e}")))?;
    let recovery_lineage = wrap.recovery_slot_lineage_id();
    Ok((vault_lineage, recovery_lineage))
}

fn verify_bundle_lineage(paths: &SmPaths, bundle: &SyncBundle) -> Result<Option<String>> {
    let manifest = Manifest::load_from(paths)?;
    let (local_lineage, local_recovery_lineage) = read_local_lineage(paths, &manifest)?;

    let mut matched_by_vault_lineage = false;
    if let (Some(local_id), Some(remote_id)) = (&local_lineage, &bundle.vault_lineage_id) {
        if local_id != remote_id {
            return Err(Error::InvalidInput(VAULT_LINEAGE_MISMATCH_MSG.into()));
        }
        matched_by_vault_lineage = true;
    }

    if !matched_by_vault_lineage {
        if let (Some(local_rec), Some(remote_rec)) =
            (&local_recovery_lineage, &bundle.recovery_lineage_id)
        {
            if local_rec != remote_rec {
                return Err(Error::InvalidInput(VAULT_LINEAGE_MISMATCH_MSG.into()));
            }
        }
    }

    if manifest.lineage_id.is_none() {
        if let Some(local_from_session) = local_lineage {
            return Ok(Some(local_from_session));
        }
        if local_recovery_lineage.is_some() && local_recovery_lineage == bundle.recovery_lineage_id
        {
            if let Some(ref remote_lineage) = bundle.vault_lineage_id {
                return Ok(Some(remote_lineage.clone()));
            }
        }
    }

    Ok(None)
}

/// Return the sorted, deduplicated list of retired (tombstoned) `machine_id`s
/// that are no longer live in [`MachineStore`] (i.e. not resurrected with a
/// `revision` strictly greater than the highest `SyncItemKind::Machine`
/// tombstone revision).
pub fn list_retired_machine_ids(paths: &SmPaths) -> Result<Vec<String>> {
    let tombstones = TombstoneStore::load_all(paths)?;
    let mut retired_rev_by_id: BTreeMap<String, u64> = BTreeMap::new();
    for tomb in tombstones {
        if tomb.kind != SyncItemKind::Machine {
            continue;
        }
        retired_rev_by_id
            .entry(tomb.id)
            .and_modify(|rev| *rev = (*rev).max(tomb.revision))
            .or_insert(tomb.revision);
    }
    if retired_rev_by_id.is_empty() {
        return Ok(Vec::new());
    }
    let live_rev_by_id: HashMap<String, u64> = MachineStore::new(paths.clone())
        .list()?
        .into_iter()
        .map(|m| (m.machine_id, m.revision))
        .collect();

    Ok(retired_rev_by_id
        .into_iter()
        .filter(|(id, tomb_rev)| {
            !live_rev_by_id
                .get(id)
                .is_some_and(|&live_rev| live_rev > *tomb_rev)
        })
        .map(|(id, _)| id)
        .collect())
}

/// Export all shared vault state (`entries/*.bin` ciphertext, `manifest.json`,
/// `profiles/*.json`, `machines/*.json`, `tombstones.json`) into a [`SyncBundle`].
///
/// Works whether the vault is **locked or unlocked** because entry ciphertext
/// blobs are copied verbatim without ever touching the master key or plaintext.
pub fn export_sync_bundle(paths: &SmPaths) -> Result<SyncBundle> {
    if !paths.is_initialized() {
        return Err(Error::NotInitialized);
    }
    let _mutation_lock = acquire_mutation_lock(paths)?;

    let now = Utc::now();
    Vault::sweep_expired_locked(paths, now)?;
    ProfileStore::sweep_expired_locked(paths, now)?;

    let manifest = Manifest::load_from(paths)?;
    let (vault_lineage_id, recovery_lineage_id) = read_local_lineage(paths, &manifest)?;
    let local_names = manifest.local_names();
    let mut secrets = Vec::with_capacity(manifest.entries.len());
    for meta in manifest.entries {
        if meta.scope != SyncScope::Cluster || meta.is_expired_at(now) {
            continue;
        }
        let entry_path = paths.entry_path(&meta.id);
        private_fs().validate_private_regular_file(&entry_path)?;
        let blob = fs::read(&entry_path)?;
        secrets.push(SyncSecretEntry {
            meta,
            ciphertext_b64: BASE64.encode(&blob),
        });
    }
    secrets.sort_by(|a, b| a.meta.name.cmp(&b.meta.name));

    let mut profiles = Vec::new();
    for profile in ProfileStore::list_all_unfiltered(paths)? {
        if profile.scope() == SyncScope::Cluster
            && !profile.is_expired_at(now)
            && local_secret_ref(paths, &local_names, profile.all_secret_refs())?.is_none()
        {
            profiles.push(profile);
        }
    }

    let mut machines = MachineStore::new(paths.clone()).list()?;
    machines.sort_by(|a, b| a.machine_id.cmp(&b.machine_id));

    let tombstones = TombstoneStore::load_all(paths)?;
    let source_machine_id = current_machine_id(paths);

    Ok(SyncBundle {
        format_version: SYNC_BUNDLE_FORMAT_VERSION,
        source_machine_id,
        vault_lineage_id,
        recovery_lineage_id,
        exported_at: Utc::now(),
        secrets,
        profiles,
        machines,
        tombstones,
    })
}

/// Deterministic total-order version key for LWW + Tombstone resolution.
///
/// Order: `(revision, timestamp, is_tombstone, actor, id)`.
/// Because every field depends solely on the item itself and not on whether it
/// came from the local or remote side, bidirectional merges converge to the
/// exact same state regardless of sync direction or order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct VersionKey {
    revision: u64,
    timestamp: DateTime<Utc>,
    is_tombstone: bool,
    actor: String,
    id: String,
}

impl VersionKey {
    fn live(revision: u64, updated_at: DateTime<Utc>, updated_by: Option<&str>, id: &str) -> Self {
        Self {
            revision,
            timestamp: updated_at,
            is_tombstone: false,
            actor: updated_by.unwrap_or("").to_string(),
            id: id.to_string(),
        }
    }

    fn tombstone(t: &TombstoneRecord) -> Self {
        Self {
            revision: t.revision,
            timestamp: t.deleted_at,
            is_tombstone: true,
            actor: t.deleted_by.as_deref().unwrap_or("").to_string(),
            id: t.id.clone(),
        }
    }
}

struct DecodedRemoteSecret {
    meta: EntryMeta,
    blob: Vec<u8>,
}

fn validate_and_decode_bundle(bundle: &SyncBundle) -> Result<Vec<DecodedRemoteSecret>> {
    if bundle.format_version != SYNC_BUNDLE_FORMAT_VERSION {
        return Err(Error::InvalidInput(format!(
            "unsupported sync bundle format version: {}",
            bundle.format_version
        )));
    }
    let mut decoded_secrets = Vec::with_capacity(bundle.secrets.len());
    for entry in &bundle.secrets {
        validate_name(&entry.meta.name)?;
        if Uuid::parse_str(&entry.meta.id).is_err() {
            return Err(Error::InvalidInput(format!(
                "invalid secret entry id in sync bundle: {}",
                entry.meta.id
            )));
        }
        if entry.meta.revision == 0 {
            return Err(Error::InvalidInput(format!(
                "invalid secret revision 0 for '{}'",
                entry.meta.name
            )));
        }
        validate_description(entry.meta.description.as_deref())?;
        let blob = BASE64
            .decode(entry.ciphertext_b64.as_bytes())
            .map_err(|_| {
                Error::InvalidInput("invalid base64 secret ciphertext in sync bundle".into())
            })?;
        if blob.len() < 1 + NONCE_LEN + 16 || blob.len() > MAX_SYNC_ENTRY_BYTES || blob[0] != 1 {
            return Err(Error::InvalidInput(format!(
                "invalid secret ciphertext blob for '{}'",
                entry.meta.name
            )));
        }
        decoded_secrets.push(DecodedRemoteSecret {
            meta: entry.meta.clone(),
            blob,
        });
    }
    for profile in &bundle.profiles {
        profile.validate()?;
        if profile.id().trim().is_empty() {
            return Err(Error::InvalidInput(
                "profile id must not be empty in sync bundle".into(),
            ));
        }
    }
    for machine in &bundle.machines {
        machine.validate()?;
    }
    for tomb in &bundle.tombstones {
        tomb.validate()?;
    }
    Ok(decoded_secrets)
}

/// Deterministically merge a remote [`SyncBundle`] into the local vault under
/// `acquire_mutation_lock`.
///
/// Works whether the vault is locked or unlocked. Preserves the uniqueness
/// invariants (`manifest.entries` unique by both `name` and `id`, with 1:1
/// correspondence to `vault/entries/<id>.bin` files) so subsequent vault reads
/// and `migrate::export_package` snapshots remain strictly valid.
pub fn merge_sync_bundle(paths: &SmPaths, bundle: &SyncBundle) -> Result<SyncMergeSummary> {
    if !paths.is_initialized() {
        return Err(Error::NotInitialized);
    }
    let remote_secrets = validate_and_decode_bundle(bundle)?;

    let _mutation_lock = acquire_mutation_lock(paths)?;
    let lineage_backfill = verify_bundle_lineage(paths, bundle)?;
    let mut summary = SyncMergeSummary::default();

    // The sweep itself records deletions. Include them in both the conflict
    // indexes and the final union saved below, while still holding the lock.
    let now = Utc::now();
    Vault::sweep_expired_locked(paths, now)?;
    ProfileStore::sweep_expired_locked(paths, now)?;

    // 1. Merge tombstones (union by `(kind, id)`, keeping highest version).
    let local_tombstones = TombstoneStore::load_all(paths)?;
    let merged_tombstones = merge_tombstone_lists(&local_tombstones, &bundle.tombstones);
    let local_tomb_map: HashMap<(SyncItemKind, String), &TombstoneRecord> = local_tombstones
        .iter()
        .map(|t| ((t.kind, t.id.clone()), t))
        .collect();
    for tomb in &merged_tombstones {
        match local_tomb_map.get(&(tomb.kind, tomb.id.clone())) {
            None => summary.tombstones_added += 1,
            Some(prev) if tombstone_version_key(tomb) > tombstone_version_key(prev) => {
                summary.tombstones_added += 1;
            }
            _ => {}
        }
    }

    // Index merged tombstones for O(1) lookup by `(kind, id)` and `(kind, name)`.
    let mut tomb_by_id: HashMap<(SyncItemKind, String), VersionKey> = HashMap::new();
    let mut tomb_by_name: HashMap<(SyncItemKind, String), VersionKey> = HashMap::new();
    for tomb in &merged_tombstones {
        let vk = VersionKey::tombstone(tomb);
        tomb_by_id
            .entry((tomb.kind, tomb.id.clone()))
            .and_modify(|cur| {
                if vk > *cur {
                    *cur = vk.clone();
                }
            })
            .or_insert_with(|| vk.clone());
        tomb_by_name
            .entry((tomb.kind, tomb.name.clone()))
            .and_modify(|cur| {
                if vk > *cur {
                    *cur = vk.clone();
                }
            })
            .or_insert(vk);
    }

    // Hard immunity against zombie bundles originating from retired (tombstoned) machines.
    if let Some(ref src_id) = bundle.source_machine_id {
        if let Some(tomb_vk) = tomb_by_id.get(&(SyncItemKind::Machine, src_id.clone())) {
            let resurrected = bundle.machines.iter().any(|m| {
                m.machine_id == *src_id
                    && VersionKey::live(
                        m.revision,
                        m.updated_at,
                        m.updated_by.as_deref(),
                        &m.machine_id,
                    ) > *tomb_vk
            });
            if !resurrected {
                if merged_tombstones != local_tombstones {
                    TombstoneStore::save_all_locked(paths, &merged_tombstones)?;
                }
                summary.ignored_retired_source = true;
                return Ok(summary);
            }
        }
    }

    if let Some(lineage_id) = lineage_backfill {
        let mut manifest = Manifest::load_from(paths)?;
        if manifest.lineage_id.is_none() {
            manifest.lineage_id = Some(lineage_id);
            manifest.save_to(paths)?;
        }
    }

    // 2. Merge secrets (LWW + Tombstone, preserving name & id uniqueness and local isolation).
    let local_secrets = merge_secrets_locked(
        paths,
        remote_secrets,
        &tomb_by_id,
        &tomb_by_name,
        now,
        &mut summary,
    )?;

    // 3. Merge profiles (LWW + Tombstone, preserving name & id uniqueness and local isolation).
    merge_profiles_locked(
        paths,
        &local_secrets,
        &bundle.profiles,
        &tomb_by_id,
        &tomb_by_name,
        now,
        &mut summary,
    )?;

    // 4. Merge managed machines (LWW + Tombstone preserving both `machine_id` and `name` uniqueness).
    merge_machines_locked(
        paths,
        &bundle.machines,
        &tomb_by_id,
        &tomb_by_name,
        &mut summary,
    )?;

    // 5. Persist merged tombstones only if changed.
    if merged_tombstones != local_tombstones {
        TombstoneStore::save_all_locked(paths, &merged_tombstones)?;
    }

    Ok(summary)
}

struct SecretCandidate {
    meta: EntryMeta,
    /// `Some(blob)` if this candidate comes from the incoming bundle; `None` if already on disk.
    remote_blob: Option<Vec<u8>>,
}

impl SecretCandidate {
    fn version_key(&self) -> VersionKey {
        VersionKey::live(
            self.meta.revision,
            self.meta.updated_at,
            self.meta.updated_by.as_deref(),
            &self.meta.id,
        )
    }
}

fn merge_secrets_locked(
    paths: &SmPaths,
    remote_secrets: Vec<DecodedRemoteSecret>,
    tomb_by_id: &HashMap<(SyncItemKind, String), VersionKey>,
    tomb_by_name: &HashMap<(SyncItemKind, String), VersionKey>,
    now: DateTime<Utc>,
    summary: &mut SyncMergeSummary,
) -> Result<HashSet<String>> {
    let mut manifest = Manifest::load_from(paths)?;
    let local_entries = manifest.entries.clone();
    let mut local_preserved: Vec<EntryMeta> = Vec::new();
    let mut local_only_names: HashSet<String> = HashSet::new();
    let mut local_only_ids: HashSet<String> = HashSet::new();
    let mut local_cluster_entries: Vec<EntryMeta> = Vec::new();
    for meta in &local_entries {
        if meta.scope == SyncScope::Local {
            local_only_names.insert(meta.name.clone());
            local_only_ids.insert(meta.id.clone());
            local_preserved.push(meta.clone());
        } else {
            local_cluster_entries.push(meta.clone());
        }
    }
    let local_cluster_by_name: HashMap<String, EntryMeta> = local_cluster_entries
        .iter()
        .map(|e| (e.name.clone(), e.clone()))
        .collect();

    // Phase A: deduplicate by `id`, keeping highest VersionKey (local wins ties).
    // Local-scoped entries are completely isolated from remote items and tombstones.
    let mut by_id: BTreeMap<String, SecretCandidate> = BTreeMap::new();
    for meta in &local_cluster_entries {
        by_id.insert(
            meta.id.clone(),
            SecretCandidate {
                meta: meta.clone(),
                remote_blob: None,
            },
        );
    }
    for remote in remote_secrets {
        if remote.meta.scope == SyncScope::Local
            || remote.meta.is_expired_at(now)
            || local_only_names.contains(&remote.meta.name)
            || local_only_ids.contains(&remote.meta.id)
            || paths
                .local_expiry(SyncItemKind::Secret, &remote.meta.name)
                .try_exists()?
        {
            summary.skipped += 1;
            continue;
        }
        let candidate = SecretCandidate {
            meta: remote.meta,
            remote_blob: Some(remote.blob),
        };
        let replace = match by_id.get(&candidate.meta.id) {
            None => true,
            Some(existing) => candidate.version_key() > existing.version_key(),
        };
        if replace {
            by_id.insert(candidate.meta.id.clone(), candidate);
        }
    }

    // Eliminate ids killed by a matching `(Secret, id)` tombstone.
    by_id.retain(
        |id, cand| match tomb_by_id.get(&(SyncItemKind::Secret, id.clone())) {
            Some(tomb_vk) => cand.version_key() > *tomb_vk,
            None => true,
        },
    );

    // Phase B: resolve same-name conflicts across distinct ids, keeping highest VersionKey.
    let mut by_name: BTreeMap<String, SecretCandidate> = BTreeMap::new();
    for cand in by_id.into_values() {
        let name = cand.meta.name.clone();
        let replace = match by_name.get(&name) {
            None => true,
            Some(existing) => {
                let ck = cand.version_key();
                let ek = existing.version_key();
                ck > ek
                    || (ck == ek && existing.remote_blob.is_some() && cand.remote_blob.is_none())
            }
        };
        if replace {
            by_name.insert(name, cand);
        }
    }

    // Eliminate names suppressed by a higher-version `(Secret, name)` tombstone.
    by_name.retain(
        |name, cand| match tomb_by_name.get(&(SyncItemKind::Secret, name.clone())) {
            Some(tomb_vk) => cand.version_key() > *tomb_vk,
            None => true,
        },
    );

    // Phase C: apply changes (write new/updated `.bin` first, then `manifest.json`, then remove obsolete `.bin`).
    let mut winning_ids: HashSet<String> =
        HashSet::with_capacity(by_name.len() + local_preserved.len());
    let mut next_entries: Vec<EntryMeta> =
        Vec::with_capacity(by_name.len() + local_preserved.len());
    let mut changed = false;

    for (name, cand) in by_name {
        winning_ids.insert(cand.meta.id.clone());
        match local_cluster_by_name.get(&name) {
            None => {
                if let Some(blob) = &cand.remote_blob {
                    private_fs().atomic_write_private(&paths.entry_path(&cand.meta.id), blob)?;
                }
                summary.secrets_added += 1;
                changed = true;
            }
            Some(prev) => {
                if cand.remote_blob.is_some() {
                    if let Some(blob) = &cand.remote_blob {
                        private_fs()
                            .atomic_write_private(&paths.entry_path(&cand.meta.id), blob)?;
                    }
                    summary.secrets_updated += 1;
                    changed = true;
                } else if prev != &cand.meta {
                    summary.secrets_updated += 1;
                    changed = true;
                }
            }
        }
        next_entries.push(cand.meta);
    }

    for local_name in local_cluster_by_name.keys() {
        if !next_entries.iter().any(|e| &e.name == local_name) {
            summary.secrets_deleted += 1;
            changed = true;
        }
    }

    // Always retain local-scoped entries untouched (immune to remote overwrites & tombstones).
    for meta in local_preserved {
        winning_ids.insert(meta.id.clone());
        next_entries.push(meta);
    }

    if changed {
        next_entries.sort_by(|a, b| a.name.cmp(&b.name));
        manifest.entries = next_entries;
        manifest.save_to(paths)?;

        // Clean up `.bin` files belonging to deleted or defeated local cluster entries.
        for prev in &local_entries {
            if !winning_ids.contains(&prev.id) {
                let old_path = paths.entry_path(&prev.id);
                if old_path.is_file() {
                    private_fs().remove_private(&old_path)?;
                }
            }
        }
    }

    Ok(local_only_names)
}

struct ProfileCandidate {
    profile: Profile,
    from_remote: bool,
}

impl ProfileCandidate {
    fn version_key(&self) -> VersionKey {
        VersionKey::live(
            self.profile.revision(),
            self.profile.updated_at(),
            self.profile.updated_by(),
            self.profile.id(),
        )
    }
}

fn merge_profiles_locked(
    paths: &SmPaths,
    local_secrets: &HashSet<String>,
    remote_profiles: &[Profile],
    tomb_by_id: &HashMap<(SyncItemKind, String), VersionKey>,
    tomb_by_name: &HashMap<(SyncItemKind, String), VersionKey>,
    now: DateTime<Utc>,
    summary: &mut SyncMergeSummary,
) -> Result<()> {
    let local_profiles = ProfileStore::list_all_unfiltered(paths)?;
    let mut local_only_names: HashSet<String> = HashSet::new();
    let mut local_only_ids: HashSet<String> = HashSet::new();
    let mut local_cluster_profiles: Vec<Profile> = Vec::new();
    for p in local_profiles {
        if p.scope() == SyncScope::Local {
            local_only_names.insert(p.name().to_string());
            local_only_ids.insert(p.id().to_string());
        } else {
            local_cluster_profiles.push(p);
        }
    }
    let local_cluster_by_name: HashMap<String, Profile> = local_cluster_profiles
        .iter()
        .map(|p| (p.name().to_string(), p.clone()))
        .collect();

    // Phase A: deduplicate by `id` (local-scoped profiles stay strictly isolated).
    let mut by_id: BTreeMap<String, ProfileCandidate> = BTreeMap::new();
    for p in &local_cluster_profiles {
        by_id.insert(
            p.id().to_string(),
            ProfileCandidate {
                profile: p.clone(),
                from_remote: false,
            },
        );
    }
    for p in remote_profiles {
        if p.scope() == SyncScope::Local
            || p.is_expired_at(now)
            || local_only_names.contains(p.name())
            || local_only_ids.contains(p.id())
            || local_secret_ref(paths, local_secrets, p.all_secret_refs())?.is_some()
            || paths
                .local_expiry(SyncItemKind::Profile, p.name())
                .try_exists()?
        {
            summary.skipped += 1;
            continue;
        }
        let cand = ProfileCandidate {
            profile: p.clone(),
            from_remote: true,
        };
        let replace = match by_id.get(p.id()) {
            None => true,
            Some(existing) => cand.version_key() > existing.version_key(),
        };
        if replace {
            by_id.insert(p.id().to_string(), cand);
        }
    }
    by_id.retain(
        |id, cand| match tomb_by_id.get(&(SyncItemKind::Profile, id.clone())) {
            Some(tomb_vk) => cand.version_key() > *tomb_vk,
            None => true,
        },
    );

    // Phase B: resolve same-name conflicts and name-scoped tombstones.
    let mut by_name: BTreeMap<String, ProfileCandidate> = BTreeMap::new();
    for cand in by_id.into_values() {
        let name = cand.profile.name().to_string();
        let replace = match by_name.get(&name) {
            None => true,
            Some(existing) => {
                let ck = cand.version_key();
                let ek = existing.version_key();
                ck > ek || (ck == ek && existing.from_remote && !cand.from_remote)
            }
        };
        if replace {
            by_name.insert(name, cand);
        }
    }
    by_name.retain(
        |name, cand| match tomb_by_name.get(&(SyncItemKind::Profile, name.clone())) {
            Some(tomb_vk) => cand.version_key() > *tomb_vk,
            None => true,
        },
    );

    // Phase C: apply writes and deletions (never touching local-scoped profiles).
    for (name, cand) in &by_name {
        match local_cluster_by_name.get(name) {
            None => {
                ProfileStore::write_profile_locked(paths, &cand.profile)?;
                summary.profiles_added += 1;
            }
            Some(prev) => {
                if cand.from_remote && prev != &cand.profile {
                    ProfileStore::write_profile_locked(paths, &cand.profile)?;
                    summary.profiles_updated += 1;
                }
            }
        }
    }

    for local_name in local_cluster_by_name.keys() {
        if !by_name.contains_key(local_name) {
            let path = profile_file_path(paths, local_name)?;
            if path.is_file() {
                private_fs().remove_private(&path)?;
            }
            summary.profiles_deleted += 1;
        }
    }

    Ok(())
}

struct MachineCandidate {
    record: MachineRecord,
    from_remote: bool,
}

impl MachineCandidate {
    fn version_key(&self) -> VersionKey {
        VersionKey::live(
            self.record.revision,
            self.record.updated_at,
            self.record.updated_by.as_deref(),
            &self.record.machine_id,
        )
    }
}

fn merge_machines_locked(
    paths: &SmPaths,
    remote_machines: &[MachineRecord],
    tomb_by_id: &HashMap<(SyncItemKind, String), VersionKey>,
    tomb_by_name: &HashMap<(SyncItemKind, String), VersionKey>,
    summary: &mut SyncMergeSummary,
) -> Result<()> {
    let store = MachineStore::new(paths.clone());
    let local_machines = store.list()?;
    let local_by_id: HashMap<String, MachineRecord> = local_machines
        .iter()
        .map(|m| (m.machine_id.clone(), m.clone()))
        .collect();

    // Phase A: deduplicate by `machine_id` and apply id-scoped tombstones.
    let mut by_id: BTreeMap<String, MachineCandidate> = BTreeMap::new();
    for m in &local_machines {
        by_id.insert(
            m.machine_id.clone(),
            MachineCandidate {
                record: m.clone(),
                from_remote: false,
            },
        );
    }
    for m in remote_machines {
        let cand = MachineCandidate {
            record: m.clone(),
            from_remote: true,
        };
        let replace = match by_id.get(&m.machine_id) {
            None => true,
            Some(existing) => cand.version_key() > existing.version_key(),
        };
        if replace {
            by_id.insert(m.machine_id.clone(), cand);
        }
    }

    by_id.retain(
        |id, cand| match tomb_by_id.get(&(SyncItemKind::Machine, id.clone())) {
            Some(tomb_vk) => cand.version_key() > *tomb_vk,
            None => true,
        },
    );

    // Phase B: resolve same-name conflicts across distinct `machine_id`s deterministically
    // and enforce name-scoped tombstones (matching `merge_profiles_locked`).
    let mut by_name: BTreeMap<String, MachineCandidate> = BTreeMap::new();
    for cand in by_id.into_values() {
        let name = cand.record.name.clone();
        let replace = match by_name.get(&name) {
            None => true,
            Some(existing) => {
                let ck = cand.version_key();
                let ek = existing.version_key();
                ck > ek || (ck == ek && existing.from_remote && !cand.from_remote)
            }
        };
        if replace {
            by_name.insert(name, cand);
        }
    }
    by_name.retain(
        |name, cand| match tomb_by_name.get(&(SyncItemKind::Machine, name.clone())) {
            Some(tomb_vk) => cand.version_key() > *tomb_vk,
            None => true,
        },
    );

    // Phase C: persist winning records and clean up deleted or name-conflict losers.
    let mut winning_ids: HashSet<String> = HashSet::with_capacity(by_name.len());
    for cand in by_name.values() {
        let id = &cand.record.machine_id;
        winning_ids.insert(id.clone());
        match local_by_id.get(id) {
            None => {
                MachineStore::write_record_locked(paths, &cand.record)?;
                summary.machines_added += 1;
            }
            Some(prev) => {
                if cand.from_remote && prev != &cand.record {
                    MachineStore::write_record_locked(paths, &cand.record)?;
                    summary.machines_updated += 1;
                }
            }
        }
    }

    for local_id in local_by_id.keys() {
        if !winning_ids.contains(local_id) {
            let path = paths.machine_record_path(local_id);
            if path.is_file() {
                private_fs().remove_private(&path)?;
            }
            summary.machines_deleted += 1;
        }
    }

    Ok(())
}

/// Compress and encrypt a [`SyncBundle`] using the shared 256-bit `cluster_key`.
///
/// Binary envelope layout:
/// `MAGIC ("SMSYNC1\0", 8B) || VERSION (1u8) || SALT (32B) || NONCE (24B) || AEAD_CT`
/// where the encryption key is derived via `HKDF-SHA256(salt, cluster_key, "sm/sync/bundle-v1")`,
/// the entire 65-byte header is bound as AAD, and the payload is gzip-compressed JSON.
pub fn seal_sync_bundle(bundle: &SyncBundle, cluster_key: &[u8; 32]) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(bundle)
        .map_err(|e| Error::Internal(format!("sync bundle encode: {e}")))?;
    if json.len() > MAX_SYNC_BUNDLE_BYTES {
        return Err(Error::InvalidInput(
            "sync bundle exceeds maximum allowed size".into(),
        ));
    }

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&json)
        .map_err(|e| Error::Internal(format!("sync bundle gzip write: {e}")))?;
    let compressed = encoder
        .finish()
        .map_err(|e| Error::Internal(format!("sync bundle gzip finish: {e}")))?;

    let mut salt = [0u8; SYNC_ENVELOPE_SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let mut header = Vec::with_capacity(SYNC_ENVELOPE_HEADER_LEN);
    header.extend_from_slice(SYNC_ENVELOPE_MAGIC);
    header.push(SYNC_ENVELOPE_VERSION);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce_bytes);
    debug_assert_eq!(header.len(), SYNC_ENVELOPE_HEADER_LEN);

    let derived = derive_sync_key(cluster_key, &salt)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&*derived));
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &compressed,
                aad: &header,
            },
        )
        .map_err(|_| Error::Crypto("sync bundle encrypt failed".into()))?;

    let mut out = Vec::with_capacity(header.len() + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    if out.len() > MAX_SYNC_BUNDLE_BYTES {
        return Err(Error::InvalidInput(
            "sealed sync bundle exceeds maximum allowed size".into(),
        ));
    }
    Ok(out)
}

/// Authenticate, decrypt, decompress, and deserialize a sealed [`SyncBundle`].
pub fn open_sync_bundle(bytes: &[u8], cluster_key: &[u8; 32]) -> Result<SyncBundle> {
    if bytes.len() < SYNC_ENVELOPE_HEADER_LEN + SYNC_ENVELOPE_TAG_LEN {
        return Err(Error::Crypto("sync bundle envelope is too short".into()));
    }
    if bytes.len() > MAX_SYNC_BUNDLE_BYTES {
        return Err(Error::InvalidInput(
            "sealed sync bundle exceeds maximum allowed size".into(),
        ));
    }
    if &bytes[..SYNC_ENVELOPE_MAGIC.len()] != SYNC_ENVELOPE_MAGIC {
        return Err(Error::InvalidInput("invalid sync bundle magic".into()));
    }
    let version = bytes[SYNC_ENVELOPE_MAGIC.len()];
    if version != SYNC_ENVELOPE_VERSION {
        return Err(Error::InvalidInput(format!(
            "unsupported sync bundle envelope version: {version}"
        )));
    }

    let header = &bytes[..SYNC_ENVELOPE_HEADER_LEN];
    let salt_start = SYNC_ENVELOPE_MAGIC.len() + 1;
    let salt_end = salt_start + SYNC_ENVELOPE_SALT_LEN;
    let salt = &bytes[salt_start..salt_end];
    let nonce_bytes = &bytes[salt_end..SYNC_ENVELOPE_HEADER_LEN];
    let ciphertext = &bytes[SYNC_ENVELOPE_HEADER_LEN..];

    let derived = derive_sync_key(cluster_key, salt)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&*derived));
    let nonce = XNonce::from_slice(nonce_bytes);
    let compressed = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: header,
            },
        )
        .map_err(|_| Error::Crypto("sync bundle decrypt failed".into()))?;

    let decoder = GzDecoder::new(compressed.as_slice());
    let mut limited = decoder.take((MAX_SYNC_BUNDLE_BYTES as u64) + 1);
    let mut json = Vec::new();
    limited
        .read_to_end(&mut json)
        .map_err(|e| Error::Crypto(format!("sync bundle gzip decode: {e}")))?;
    if json.len() > MAX_SYNC_BUNDLE_BYTES {
        return Err(Error::InvalidInput(
            "expanded sync bundle exceeds maximum allowed size".into(),
        ));
    }

    let bundle: SyncBundle = serde_json::from_slice(&json)
        .map_err(|e| Error::InvalidInput(format!("sync bundle json decode: {e}")))?;
    if bundle.format_version != SYNC_BUNDLE_FORMAT_VERSION {
        return Err(Error::InvalidInput(format!(
            "unsupported sync bundle format version: {}",
            bundle.format_version
        )));
    }
    Ok(bundle)
}

fn derive_sync_key(cluster_key: &[u8; 32], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), cluster_key);
    let mut derived = Zeroizing::new([0u8; 32]);
    hkdf.expand(SYNC_ENVELOPE_HKDF_INFO, &mut *derived)
        .map_err(|_| Error::Crypto("sync key derivation failed".into()))?;
    Ok(derived)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::{LocalMachineIdentity, MachineStore};
    use crate::migrate::{export_package, import_package, ExportOptions, MigrationKey};
    use crate::profile::{
        ConfigProfileInput, ProfileAuth, ProfileStore, SshOptions, SshProfileInput,
    };
    use crate::types::SecretKind;
    use crate::vault::Vault;
    use crate::workspace::{WorkspaceMode, WorkspaceStore};
    use serde_json::json;
    use tempfile::tempdir;

    /// Helper: create two managed peers sharing the same vault master key via
    /// migration cloning, with distinct local `machine_id`s and shared `cluster_key`.
    fn setup_cluster_pair() -> (
        tempfile::TempDir,
        SmPaths,
        SmPaths,
        LocalMachineIdentity,
        LocalMachineIdentity,
        String,
        crate::crypto::MasterKey,
        std::sync::MutexGuard<'static, ()>,
    ) {
        let base = tempdir().unwrap();
        let ks_guard = crate::keystore::test_keystore_guard(&base.path().join("keystore"));
        let dir_a = base.path().join("node-a");
        let dir_b = base.path().join("node-b");
        let pkg = base.path().join("seed.smpkg");

        let paths_a = SmPaths::from_root(&dir_a);
        let paths_b = SmPaths::from_root(&dir_b);

        let vault_a = Vault::new(paths_a.clone());
        let password = "shared-vault-password".to_string();
        let outcome = vault_a
            .init_sharded(&password, "mac-a", None, None)
            .unwrap();
        let mk = outcome.master_key.clone();

        let mig_key = MigrationKey::generate();
        export_package(&paths_a, &pkg, &mig_key, ExportOptions::default()).unwrap();
        import_package(&pkg, &paths_b, &mig_key).unwrap();

        let id_a = LocalMachineIdentity::load(&paths_a).unwrap();
        let id_b =
            LocalMachineIdentity::join_cluster(&paths_b, "linux-b", &id_a.cluster_key).unwrap();

        (base, paths_a, paths_b, id_a, id_b, password, mk, ks_guard)
    }

    #[test]
    fn sync_config_save_load_and_validation() {
        let dir = tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path());
        private_fs().ensure_private_dir(paths.root()).unwrap();

        assert_eq!(SyncConfig::load(&paths).unwrap(), SyncConfig::default());

        let cfg = SyncConfig {
            format_version: SYNC_CONFIG_FORMAT_VERSION,
            auto_sync_on_change: false,
            lan_enabled: true,
            hub: HubSyncConfig {
                enabled: true,
                url: Some("https://hub.example.com".into()),
                auth_token_secret: Some("hub/auth_token".into()),
            },
        };
        cfg.save(&paths).unwrap();
        assert_eq!(SyncConfig::load(&paths).unwrap(), cfg);

        // Enabled Hub without URL fails validation.
        let mut bad = cfg.clone();
        bad.hub.url = None;
        assert!(matches!(bad.save(&paths), Err(Error::InvalidInput(_))));

        // Invalid secret ref name fails validation.
        let mut bad_ref = cfg;
        bad_ref.hub.auth_token_secret = Some("bad secret with spaces".into());
        assert!(matches!(bad_ref.save(&paths), Err(Error::InvalidInput(_))));
    }

    #[test]
    fn bidirectional_sync_converges_and_works_while_locked() {
        let (base, paths_a, paths_b, id_a, id_b, _password, mk, _ks_g) = setup_cluster_pair();
        let vault_a = Vault::new(paths_a.clone());
        let vault_b = Vault::new(paths_b.clone());
        let prof_a = ProfileStore::new(paths_a.clone());
        let prof_b = ProfileStore::new(paths_b.clone());
        let mach_a = MachineStore::new(paths_a.clone());
        let mach_b = MachineStore::new(paths_b.clone());

        // Local-only workspaces differ on A and B and must remain untouched by sync.
        let ws_a_dir = base.path().join("ws-a");
        let ws_b_dir = base.path().join("ws-b");
        fs::create_dir_all(&ws_a_dir).unwrap();
        fs::create_dir_all(&ws_b_dir).unwrap();
        WorkspaceStore::new(paths_a.clone())
            .add("only-a", &ws_a_dir, WorkspaceMode::WorkspaceDev, None)
            .unwrap();
        WorkspaceStore::new(paths_b.clone())
            .add("only-b", &ws_b_dir, WorkspaceMode::Readonly, None)
            .unwrap();

        // Populate distinct secrets, profiles, and machine records on both nodes.
        vault_a
            .set_with_description_and_master(
                &mk,
                "api/alpha",
                SecretKind::Token,
                "secret-alpha-plaintext".into(),
                Some("Alpha token from A".into()),
            )
            .unwrap();
        vault_b
            .set_with_description_and_master(
                &mk,
                "api/beta",
                SecretKind::Token,
                "secret-beta-plaintext".into(),
                Some("Beta token from B".into()),
            )
            .unwrap();

        // Concurrent same-name, different-ID secret conflict!
        let conflict_a = vault_a
            .set_with_description_and_master(
                &mk,
                "shared/conflict",
                SecretKind::Password,
                "val-from-a".into(),
                Some("Created on A".into()),
            )
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(15));
        let conflict_b = vault_b
            .set_with_description_and_master(
                &mk,
                "shared/conflict",
                SecretKind::Password,
                "val-from-b".into(),
                Some("Created later on B".into()),
            )
            .unwrap();
        assert_ne!(conflict_a.id, conflict_b.id);

        prof_a
            .set_ssh(SshProfileInput {
                name: "ext-prod".into(),
                host: "10.0.1.10".into(),
                port: 22,
                user: "deploy".into(),
                auth: ProfileAuth::Password {
                    secret: "api/alpha".into(),
                },
                jumps: vec![],
                options: SshOptions::default(),
                description: Some("External prod server".into()),
                via_machine: Some("mac-a".into()),
                scope: None,
                expires_at: None,
            })
            .unwrap();
        prof_b
            .set_config(ConfigProfileInput {
                name: "llm/default".into(),
                data: json!({"model": "v1", "api_key": {"$secret": "api/beta"}}),
                labels: vec!["llm".into()],
                description: Some("Default LLM config".into()),
                via_machine: None,
                scope: None,
                expires_at: None,
            })
            .unwrap();

        mach_a
            .upsert(
                id_a.to_machine_record(Some("Node A".into()), false)
                    .unwrap(),
            )
            .unwrap();
        mach_b
            .upsert(id_b.to_machine_record(Some("Node B".into()), true).unwrap())
            .unwrap();

        // Export + merge work purely on ciphertext without any disk session!
        assert!(!paths_b.session_file().exists());

        let bundle_a = export_sync_bundle(&paths_a).unwrap();
        let bundle_b = export_sync_bundle(&paths_b).unwrap();

        // SyncBundle JSON never leaks secret plaintext.
        let bundle_a_json = serde_json::to_string(&bundle_a).unwrap();
        assert!(!bundle_a_json.contains("secret-alpha-plaintext"));
        assert!(!bundle_a_json.contains("val-from-a"));

        // Merge in both directions.
        let sum_b = merge_sync_bundle(&paths_b, &bundle_a).unwrap();
        let sum_a = merge_sync_bundle(&paths_a, &bundle_b).unwrap();
        assert_eq!(sum_b.secrets_added, 1); // api/alpha
        assert_eq!(sum_b.secrets_updated, 0); // conflict_b won locally on B
        assert_eq!(sum_b.profiles_added, 1);
        assert_eq!(sum_b.machines_added, 0); // mac-a was already present from seed export

        assert_eq!(sum_a.secrets_added, 1); // api/beta
        assert_eq!(sum_a.secrets_updated, 1); // conflict_b replaced conflict_a on A
        assert_eq!(sum_a.profiles_added, 1);
        assert_eq!(sum_a.machines_added, 1);

        // Defeated entry's old `.bin` file was cleaned up on A (no orphan `.bin`).
        assert!(!paths_a.entry_path(&conflict_a.id).exists());
        assert!(paths_a.entry_path(&conflict_b.id).is_file());

        assert_eq!(vault_a.list().unwrap(), vault_b.list().unwrap());
        assert_eq!(
            vault_a.get_with_master(&mk, "api/alpha").unwrap().value(),
            "secret-alpha-plaintext"
        );
        assert_eq!(
            vault_b.get_with_master(&mk, "api/alpha").unwrap().value(),
            "secret-alpha-plaintext"
        );
        assert_eq!(
            vault_a.get_with_master(&mk, "api/beta").unwrap().value(),
            "secret-beta-plaintext"
        );
        assert_eq!(
            vault_b.get_with_master(&mk, "api/beta").unwrap().value(),
            "secret-beta-plaintext"
        );
        assert_eq!(
            vault_a
                .get_with_master(&mk, "shared/conflict")
                .unwrap()
                .value(),
            "val-from-b"
        );
        assert_eq!(
            vault_b
                .get_with_master(&mk, "shared/conflict")
                .unwrap()
                .value(),
            "val-from-b"
        );
        assert_eq!(
            vault_a
                .describe("shared/conflict")
                .unwrap()
                .description
                .as_deref(),
            Some("Created later on B")
        );
        assert_eq!(prof_a.list(None).unwrap(), prof_b.list(None).unwrap());
        assert_eq!(mach_a.list().unwrap(), mach_b.list().unwrap());

        // Local-only state was never overwritten.
        assert_eq!(
            LocalMachineIdentity::load(&paths_a).unwrap().machine_id,
            id_a.machine_id
        );
        assert_eq!(
            LocalMachineIdentity::load(&paths_b).unwrap().machine_id,
            id_b.machine_id
        );
        assert_eq!(
            WorkspaceStore::new(paths_a.clone()).list().unwrap()[0].name,
            "only-a"
        );
        assert_eq!(
            WorkspaceStore::new(paths_b.clone()).list().unwrap()[0].name,
            "only-b"
        );

        // Second round of sync is completely idempotent (zero changes).
        let bundle_a2 = export_sync_bundle(&paths_a).unwrap();
        let bundle_b2 = export_sync_bundle(&paths_b).unwrap();
        assert_eq!(
            merge_sync_bundle(&paths_b, &bundle_a2)
                .unwrap()
                .total_changes(),
            0
        );
        assert_eq!(
            merge_sync_bundle(&paths_a, &bundle_b2)
                .unwrap()
                .total_changes(),
            0
        );

        // Merged vault passes strict migration package v2 export/import checks!
        let mig_pkg = base.path().join("after-merge.smpkg");
        let mig_key = MigrationKey::generate();
        let migrated_target = SmPaths::from_root(base.path().join("migrated"));
        export_package(&paths_a, &mig_pkg, &mig_key, ExportOptions::default()).unwrap();
        import_package(&mig_pkg, &migrated_target, &mig_key).unwrap();
        let mig_vault = Vault::new(migrated_target);
        assert_eq!(
            mig_vault
                .get_with_master(&mk, "shared/conflict")
                .unwrap()
                .value(),
            "val-from-b"
        );
    }

    #[test]
    fn legacy_and_new_profile_names_coexist_through_sync_and_backup() {
        let (base, a, b, _, _, _, _, _guard) = setup_cluster_pair();
        let source = ProfileStore::new(a.clone());
        let target = ProfileStore::new(b.clone());
        let config = |name: &str| ConfigProfileInput {
            name: name.into(),
            data: json!({"owner":name}),
            labels: vec![],
            description: None,
            via_machine: None,
            scope: None,
            expires_at: None,
        };
        let original = source.set_config(config("team/db")).unwrap();
        std::fs::rename(
            profile_file_path(&a, "team/db").unwrap(),
            a.profiles_dir().join("team__db.json"),
        )
        .unwrap();
        assert!(matches!(source.get("team__db"), Err(Error::NotFound(_))));
        assert!(matches!(source.delete("team__db"), Err(Error::NotFound(_))));
        assert_eq!(
            source.set_config(config("team/db")).unwrap().id,
            original.id
        );

        target.set_config(config("team__db")).unwrap();
        merge_sync_bundle(&a, &export_sync_bundle(&b).unwrap()).unwrap();
        let key = MigrationKey::generate();
        let package = base.path().join("both.smpkg");
        let restored = SmPaths::from_root(base.path().join("restored"));
        export_package(&a, &package, &key, ExportOptions::default()).unwrap();
        import_package(&package, &restored, &key).unwrap();
        let backup = ProfileStore::new(restored);
        for name in ["team/db", "team__db"] {
            assert_eq!(
                backup.get(name).unwrap().as_config().unwrap().data["owner"],
                name
            );
        }
        target.delete("team__db").unwrap();
        merge_sync_bundle(&a, &export_sync_bundle(&b).unwrap()).unwrap();
        assert!(matches!(source.get("team__db"), Err(Error::NotFound(_))));
        assert_eq!(source.get("team/db").unwrap().id(), original.id);
        source.delete("team/db").unwrap();
        assert!(source.list(None).unwrap().is_empty());
    }

    #[test]
    fn expiry_during_merge_prevents_stale_secret_and_profile_revival() {
        for other_deletion in [false, true] {
            let (_base, a, b, _, _, _, master, _guard) = setup_cluster_pair();
            let vault = Vault::new(a.clone());
            let profiles = ProfileStore::new(a.clone());
            let config = |expires_at| ConfigProfileInput {
                name: "session/config".into(),
                data: json!({"region":"west"}),
                labels: vec![],
                description: None,
                via_machine: None,
                scope: None,
                expires_at,
            };
            vault
                .set_with_master(&master, "session", SecretKind::Blob, "old".into())
                .unwrap();
            profiles.set_config(config(None)).unwrap();
            merge_sync_bundle(&b, &export_sync_bundle(&a).unwrap()).unwrap();
            if other_deletion {
                let peer = Vault::new(b.clone());
                peer.set_with_master(&master, "other", SecretKind::Blob, "sample".into())
                    .unwrap();
                peer.rm_with_master(&master, "other").unwrap();
            }
            let stale = export_sync_bundle(&b).unwrap();
            let deadline = Some(Some(Utc::now() - chrono::Duration::seconds(1)));
            vault
                .set_entry_with_options_and_master(
                    &master,
                    "session",
                    SecretKind::Blob,
                    "new".into(),
                    None,
                    None,
                    deadline,
                )
                .unwrap();
            profiles.set_config(config(deadline)).unwrap();
            for _ in 0..2 {
                merge_sync_bundle(&a, &stale).unwrap();
                let result = export_sync_bundle(&a).unwrap();
                assert!(result.secrets.is_empty() && result.profiles.is_empty());
                for name in ["session", "session/config"] {
                    assert!(result
                        .tombstones
                        .iter()
                        .any(|t| t.name == name && t.revision == 3));
                }
                assert_eq!(
                    result.tombstones.iter().any(|t| t.name == "other"),
                    other_deletion
                );
                merge_sync_bundle(&b, &result).unwrap();
                let peer = export_sync_bundle(&b).unwrap();
                assert!(peer.secrets.is_empty() && peer.profiles.is_empty());
            }
        }
    }

    #[test]
    fn tombstone_prevents_resurrection_and_recreate_supersedes_tombstone() {
        let (_base, paths_a, paths_b, _id_a, _id_b, _password, mk, _ks_g) = setup_cluster_pair();
        let vault_a = Vault::new(paths_a.clone());
        let vault_b = Vault::new(paths_b.clone());

        vault_a
            .set_with_master(&mk, "ephemeral", SecretKind::Token, "v1".into())
            .unwrap();
        let stale_bundle_v1 = export_sync_bundle(&paths_a).unwrap();
        merge_sync_bundle(&paths_b, &stale_bundle_v1).unwrap();
        assert_eq!(
            vault_b.get_with_master(&mk, "ephemeral").unwrap().value(),
            "v1"
        );

        vault_a.rm_with_master(&mk, "ephemeral").unwrap();
        let delete_bundle = export_sync_bundle(&paths_a).unwrap();
        let del_summary = merge_sync_bundle(&paths_b, &delete_bundle).unwrap();
        assert_eq!(del_summary.secrets_deleted, 1);
        assert!(matches!(
            vault_b.get_with_master(&mk, "ephemeral"),
            Err(Error::NotFound(_))
        ));

        let replay_b = merge_sync_bundle(&paths_b, &stale_bundle_v1).unwrap();
        assert_eq!(replay_b.secrets_added, 0);
        assert!(matches!(
            vault_b.get_with_master(&mk, "ephemeral"),
            Err(Error::NotFound(_))
        ));

        let recreated = vault_a
            .set_with_description_and_master(
                &mk,
                "ephemeral",
                SecretKind::Token,
                "v2-reborn".into(),
                Some("Reborn after delete".into()),
            )
            .unwrap();
        assert_eq!(recreated.revision, 3);
        let reborn_bundle = export_sync_bundle(&paths_a).unwrap();
        let reborn_sum = merge_sync_bundle(&paths_b, &reborn_bundle).unwrap();
        assert_eq!(reborn_sum.secrets_added, 1);
        assert_eq!(
            vault_b.get_with_master(&mk, "ephemeral").unwrap().value(),
            "v2-reborn"
        );
        assert_eq!(
            vault_b
                .describe("ephemeral")
                .unwrap()
                .description
                .as_deref(),
            Some("Reborn after delete")
        );
    }

    #[test]
    fn seal_and_open_sync_bundle_roundtrip_and_rejects_tamper_or_wrong_key() {
        let (_base, paths_a, _paths_b, id_a, _id_b, _password, mk, _ks_g) = setup_cluster_pair();
        let vault_a = Vault::new(paths_a.clone());
        vault_a
            .set_with_description_and_master(
                &mk,
                "secret/sealed",
                SecretKind::Token,
                "top-secret-plaintext".into(),
                Some("Distinctive note string".into()),
            )
            .unwrap();

        let bundle = export_sync_bundle(&paths_a).unwrap();
        let key = id_a.cluster_key_bytes().unwrap();
        let sealed = seal_sync_bundle(&bundle, &key).unwrap();

        // Starts with SMSYNC1\0 magic and leaks neither plaintext nor metadata notes.
        assert_eq!(&sealed[..8], SYNC_ENVELOPE_MAGIC);
        let sealed_lossy = String::from_utf8_lossy(&sealed);
        assert!(!sealed_lossy.contains("top-secret-plaintext"));
        assert!(!sealed_lossy.contains("Distinctive note string"));
        assert!(!sealed_lossy.contains("secret/sealed"));

        // Valid open recovers exact bundle.
        let opened = open_sync_bundle(&sealed, &key).unwrap();
        assert_eq!(opened, bundle);

        // Wrong key is rejected.
        let mut wrong_key = *key;
        wrong_key[0] ^= 0xff;
        assert!(matches!(
            open_sync_bundle(&sealed, &wrong_key),
            Err(Error::Crypto(_))
        ));

        // Tampering with header (salt / nonce) is rejected by AAD authentication.
        let mut salt_tampered = sealed.clone();
        salt_tampered[10] ^= 0x01;
        assert!(matches!(
            open_sync_bundle(&salt_tampered, &key),
            Err(Error::Crypto(_))
        ));

        let mut nonce_tampered = sealed.clone();
        nonce_tampered[SYNC_ENVELOPE_HEADER_LEN - 1] ^= 0x80;
        assert!(matches!(
            open_sync_bundle(&nonce_tampered, &key),
            Err(Error::Crypto(_))
        ));

        // Tampering with ciphertext/tag is rejected.
        let mut ct_tampered = sealed.clone();
        let last = ct_tampered.len() - 1;
        ct_tampered[last] ^= 0x01;
        assert!(matches!(
            open_sync_bundle(&ct_tampered, &key),
            Err(Error::Crypto(_))
        ));

        // Truncated or bad magic is rejected.
        assert!(open_sync_bundle(&sealed[..sealed.len() - 1], &key).is_err());
        let mut bad_magic = sealed;
        bad_magic[0] = b'X';
        assert!(open_sync_bundle(&bad_magic, &key).is_err());
    }

    #[test]
    fn legacy_sync_config_json_defaults_auto_sync_and_lan_enabled_to_true() {
        let legacy_json = r#"{
            "format_version": 1,
            "hub": { "enabled": false }
        }"#;
        let cfg: SyncConfig = serde_json::from_str(legacy_json).unwrap();
        assert!(cfg.auto_sync_on_change);
        assert!(cfg.lan_enabled);
    }

    #[test]
    fn vault_lineage_guard_blocks_distinct_vaults_and_allows_migrated_after_password_change() {
        let base = tempdir().unwrap();
        let _ks_g = crate::keystore::test_keystore_guard(&base.path().join("keystore"));
        let paths_a = SmPaths::from_root(base.path().join("vault-a"));
        let paths_b = SmPaths::from_root(base.path().join("vault-b"));
        let paths_a_clone = SmPaths::from_root(base.path().join("vault-a-clone"));

        let vault_a = Vault::new(paths_a.clone());
        let vault_b = Vault::new(paths_b.clone());
        let out_a = vault_a.init_sharded("pw-a", "node-a", None, None).unwrap();
        let out_b = vault_b.init_sharded("pw-b", "node-b", None, None).unwrap();
        let mk_a = out_a.master_key.clone();
        let mk_b = out_b.master_key.clone();
        let rec_a = crate::crypto::RecoveryKey::from_base32(&out_a.recovery_key).unwrap();

        vault_a
            .set_with_master(&mk_a, "from/a", SecretKind::Token, "secret-a".into())
            .unwrap();
        vault_b
            .set_with_master(&mk_b, "from/b", SecretKind::Token, "secret-b".into())
            .unwrap();

        // 1. Distinct vaults must fail with `vault lineage mismatch`.
        let bundle_b = export_sync_bundle(&paths_b).unwrap();
        assert!(bundle_b.vault_lineage_id.is_some());
        assert!(bundle_b.recovery_lineage_id.is_some());
        let err = merge_sync_bundle(&paths_a, &bundle_b).unwrap_err();
        assert!(
            matches!(&err, Error::InvalidInput(msg) if msg.contains("vault lineage mismatch")),
            "expected lineage mismatch error, got: {err:?}"
        );
        assert!(matches!(
            vault_a.get_with_master(&mk_a, "from/b"),
            Err(Error::NotFound(_))
        ));

        // 2. Legacy manifests (without `manifest.lineage_id`) are still blocked via `disaster_slot_lineage_id`.
        for p in [&paths_a, &paths_b] {
            let mut m = Manifest::load_from(p).unwrap();
            m.lineage_id = None;
            m.save_to(p).unwrap();
        }
        let legacy_bundle_b = export_sync_bundle(&paths_b).unwrap();
        assert_eq!(legacy_bundle_b.vault_lineage_id, None);
        assert!(legacy_bundle_b.recovery_lineage_id.is_some());
        let err_locked = merge_sync_bundle(&paths_a, &legacy_bundle_b).unwrap_err();
        assert!(
            matches!(&err_locked, Error::InvalidInput(msg) if msg.contains("vault lineage mismatch")),
            "expected locked lineage mismatch error, got: {err_locked:?}"
        );

        // 3. Same-lineage migrated vault succeeds even after rotating password on one peer.
        let mut m_a_restore = Manifest::load_from(&paths_a).unwrap();
        m_a_restore.lineage_id = Some(mk_a.lineage_id());
        m_a_restore.save_to(&paths_a).unwrap();
        let pkg = base.path().join("a.smpkg");
        let mig_key = MigrationKey::generate();
        export_package(&paths_a, &pkg, &mig_key, ExportOptions::default()).unwrap();
        import_package(&pkg, &paths_a_clone, &mig_key).unwrap();
        let vault_clone = Vault::new(paths_a_clone.clone());
        vault_clone
            .change_password_v2("pw-a", &rec_a, "pw-a-rotated")
            .unwrap();
        vault_clone
            .set_with_master(
                &mk_a,
                "from/clone",
                SecretKind::Token,
                "secret-clone".into(),
            )
            .unwrap();

        let bundle_clone = export_sync_bundle(&paths_a_clone).unwrap();
        let summary = merge_sync_bundle(&paths_a, &bundle_clone).unwrap();
        assert_eq!(summary.secrets_added, 1);
        assert_eq!(
            vault_a
                .get_with_master(&mk_a, "from/clone")
                .unwrap()
                .value(),
            "secret-clone"
        );

        // 4. Peer with missing manifest.lineage_id inherits it after disaster_slot lineage match.
        let mut m_a = Manifest::load_from(&paths_a).unwrap();
        m_a.lineage_id = None;
        m_a.save_to(&paths_a).unwrap();
        merge_sync_bundle(&paths_a, &bundle_clone).unwrap();
        assert_eq!(
            Manifest::load_from(&paths_a).unwrap().lineage_id,
            bundle_clone.vault_lineage_id
        );
    }

    #[test]
    fn retired_machine_zombie_bundle_is_ignored_even_without_secret_tombstone() {
        let (_base, paths_a, paths_b, id_a, id_b, _password, mk, _ks_g) = setup_cluster_pair();
        let vault_a = Vault::new(paths_a.clone());
        let vault_b = Vault::new(paths_b.clone());
        let prof_b = ProfileStore::new(paths_b.clone());
        let mach_a = MachineStore::new(paths_a.clone());
        let mach_b = MachineStore::new(paths_b.clone());

        mach_a
            .upsert(id_a.to_machine_record(None, false).unwrap())
            .unwrap();
        let rec_b = mach_b
            .upsert(id_b.to_machine_record(None, false).unwrap())
            .unwrap();

        vault_b
            .set_with_master(&mk, "zombie/secret", SecretKind::Token, "old-secret".into())
            .unwrap();
        prof_b
            .set_config(ConfigProfileInput {
                name: "zombie/cfg".into(),
                data: json!({"stale": true}),
                labels: vec![],
                description: None,
                via_machine: None,
                scope: None,
                expires_at: None,
            })
            .unwrap();
        let stale_bundle_b = export_sync_bundle(&paths_b).unwrap();

        merge_sync_bundle(&paths_a, &stale_bundle_b).unwrap();
        assert_eq!(
            vault_a
                .get_with_master(&mk, "zombie/secret")
                .unwrap()
                .value(),
            "old-secret"
        );
        assert!(ProfileStore::new(paths_a.clone()).get("zombie/cfg").is_ok());
        assert!(mach_a.get_by_id(&id_b.machine_id).is_ok());

        vault_a.rm_with_master(&mk, "zombie/secret").unwrap();
        ProfileStore::new(paths_a.clone())
            .delete("zombie/cfg")
            .unwrap();
        mach_a.remove(&id_b.machine_id).unwrap();

        let only_machine_tombs: Vec<TombstoneRecord> = TombstoneStore::new(paths_a.clone())
            .list()
            .unwrap()
            .into_iter()
            .filter(|t| t.kind == SyncItemKind::Machine)
            .collect();
        assert_eq!(only_machine_tombs.len(), 1);
        {
            let _lock = acquire_mutation_lock(&paths_a).unwrap();
            TombstoneStore::save_all_locked(&paths_a, &only_machine_tombs).unwrap();
        }

        assert_eq!(
            list_retired_machine_ids(&paths_a).unwrap(),
            vec![id_b.machine_id.clone()]
        );

        let mut stale_with_extra_tomb = stale_bundle_b.clone();
        stale_with_extra_tomb.tombstones.push(TombstoneRecord {
            kind: SyncItemKind::Machine,
            id: "retired-other-machine".into(),
            name: "old-c".into(),
            revision: 2,
            deleted_at: Utc::now(),
            deleted_by: Some(id_b.machine_id.clone()),
        });
        let summary = merge_sync_bundle(&paths_a, &stale_with_extra_tomb).unwrap();
        assert!(summary.ignored_retired_source);
        assert_eq!(summary.secrets_added, 0);
        assert_eq!(summary.secrets_updated, 0);
        assert_eq!(summary.profiles_added, 0);
        assert_eq!(summary.machines_added, 0);
        assert_eq!(summary.tombstones_added, 1);

        assert!(matches!(
            vault_a.get_with_master(&mk, "zombie/secret"),
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            ProfileStore::new(paths_a.clone()).get("zombie/cfg"),
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            mach_a.get_by_id(&id_b.machine_id),
            Err(Error::NotFound(_))
        ));
        assert_eq!(
            list_retired_machine_ids(&paths_a).unwrap(),
            vec![id_b.machine_id.clone(), "retired-other-machine".to_string()]
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
        );

        let resurrected_b = mach_a.upsert(rec_b).unwrap();
        assert!(resurrected_b.revision > only_machine_tombs[0].revision);
        assert_eq!(
            list_retired_machine_ids(&paths_a).unwrap(),
            vec!["retired-other-machine".to_string()]
        );

        let bundle_a_resurrect = export_sync_bundle(&paths_a).unwrap();
        merge_sync_bundle(&paths_b, &bundle_a_resurrect).unwrap();
        vault_b
            .set_with_master(&mk, "reborn/secret", SecretKind::Token, "fresh-val".into())
            .unwrap();
        let fresh_bundle_b = export_sync_bundle(&paths_b).unwrap();
        let reborn_sum = merge_sync_bundle(&paths_a, &fresh_bundle_b).unwrap();
        assert!(!reborn_sum.ignored_retired_source);
        assert_eq!(reborn_sum.secrets_added, 2);
        assert_eq!(
            vault_a
                .get_with_master(&mk, "reborn/secret")
                .unwrap()
                .value(),
            "fresh-val"
        );
    }

    #[test]
    fn sync_isolates_local_scope_and_drops_expired_or_forged_local_items() {
        let (_base, paths_a, paths_b, _id_a, _id_b, _password, mk, _ks_g) = setup_cluster_pair();
        let vault_a = Vault::new(paths_a.clone());
        let vault_b = Vault::new(paths_b.clone());
        let prof_a = ProfileStore::new(paths_a.clone());
        let prof_b = ProfileStore::new(paths_b.clone());

        let past = Utc::now() - chrono::Duration::seconds(10);

        let local_sec_a = vault_a
            .set_entry_with_options_and_master(
                &mk,
                "shared/secret",
                SecretKind::Token,
                "a-local-secret".into(),
                None,
                Some(SyncScope::Local),
                None,
            )
            .unwrap();
        let local_prof_a = prof_a
            .set_config(ConfigProfileInput {
                name: "shared/cfg".into(),
                data: json!({"owner": "a-local"}),
                labels: vec![],
                description: None,
                via_machine: None,
                scope: Some(SyncScope::Local),
                expires_at: None,
            })
            .unwrap();
        vault_a
            .set_entry_with_options_and_master(
                &mk,
                "exp/on-a",
                SecretKind::Token,
                "gone".into(),
                None,
                Some(SyncScope::Cluster),
                Some(Some(past)),
            )
            .unwrap();
        vault_a
            .set_entry_with_options_and_master(
                &mk,
                "exp/local-on-a",
                SecretKind::Token,
                "gone-local".into(),
                None,
                Some(SyncScope::Local),
                Some(Some(past)),
            )
            .unwrap();
        vault_a
            .set_with_master(&mk, "cluster/item", SecretKind::Token, "from-a-sync".into())
            .unwrap();

        let bundle_a = export_sync_bundle(&paths_a).unwrap();
        assert_eq!(bundle_a.secrets.len(), 1);
        assert_eq!(bundle_a.secrets[0].meta.name, "cluster/item");
        assert!(bundle_a.profiles.is_empty());
        assert!(bundle_a.tombstones.iter().any(|t| t.name == "exp/on-a"));
        assert!(!bundle_a
            .tombstones
            .iter()
            .any(|t| t.name == "exp/local-on-a"));

        merge_sync_bundle(&paths_b, &bundle_a).unwrap();
        assert_eq!(
            vault_b
                .get_with_master(&mk, "cluster/item")
                .unwrap()
                .value(),
            "from-a-sync"
        );
        assert!(matches!(
            vault_b.get_with_master(&mk, "shared/secret"),
            Err(Error::NotFound(_))
        ));
        assert!(matches!(prof_b.get("shared/cfg"), Err(Error::NotFound(_))));

        for _ in 0..3 {
            vault_b
                .set_with_master(
                    &mk,
                    "shared/secret",
                    SecretKind::Token,
                    "b-cluster-secret".into(),
                )
                .unwrap();
            prof_b
                .set_config(ConfigProfileInput {
                    name: "shared/cfg".into(),
                    data: json!({"owner": "b-cluster"}),
                    labels: vec![],
                    description: None,
                    via_machine: None,
                    scope: Some(SyncScope::Cluster),
                    expires_at: None,
                })
                .unwrap();
        }
        vault_b
            .set_with_master(&mk, "exp/local-on-a", SecretKind::Token, "shared".into())
            .unwrap();
        let bundle_b_live = export_sync_bundle(&paths_b).unwrap();
        let sum_live = merge_sync_bundle(&paths_a, &bundle_b_live).unwrap();
        assert_eq!(sum_live.secrets_added, 0);
        assert_eq!(sum_live.secrets_updated, 0);
        assert_eq!(sum_live.profiles_added, 0);
        assert_eq!(sum_live.profiles_updated, 0);
        assert!(sum_live.skipped >= 2);
        assert_eq!(
            vault_a
                .get_with_master(&mk, "shared/secret")
                .unwrap()
                .value(),
            "a-local-secret"
        );
        assert_eq!(
            prof_a.get("shared/cfg").unwrap().as_config().unwrap().data["owner"],
            "a-local"
        );

        vault_b.rm_with_master(&mk, "shared/secret").unwrap();
        prof_b.delete("shared/cfg").unwrap();
        let mut bundle_b_tomb = export_sync_bundle(&paths_b).unwrap();
        bundle_b_tomb.tombstones.push(TombstoneRecord {
            kind: SyncItemKind::Secret,
            id: local_sec_a.id.clone(),
            name: "shared/secret".into(),
            revision: 99,
            deleted_at: Utc::now(),
            deleted_by: None,
        });
        bundle_b_tomb.tombstones.push(TombstoneRecord {
            kind: SyncItemKind::Profile,
            id: local_prof_a.id.clone(),
            name: "shared/cfg".into(),
            revision: 99,
            deleted_at: Utc::now(),
            deleted_by: None,
        });
        let sum_tomb = merge_sync_bundle(&paths_a, &bundle_b_tomb).unwrap();
        assert_eq!(sum_tomb.secrets_deleted, 0);
        assert_eq!(sum_tomb.profiles_deleted, 0);
        assert_eq!(
            vault_a
                .get_with_master(&mk, "shared/secret")
                .unwrap()
                .value(),
            "a-local-secret"
        );
        assert_eq!(
            prof_a.get("shared/cfg").unwrap().as_config().unwrap().data["owner"],
            "a-local"
        );

        let mut forged = bundle_a;
        let mut forged_sec = forged.secrets[0].clone();
        forged_sec.meta.id = Uuid::new_v4().to_string();
        forged_sec.meta.name = "forged/local".into();
        forged_sec.meta.scope = SyncScope::Local;
        forged.secrets.push(forged_sec);

        let mut expired_sec = forged.secrets[0].clone();
        expired_sec.meta.id = Uuid::new_v4().to_string();
        expired_sec.meta.name = "forged/expired".into();
        expired_sec.meta.expires_at = Some(past);
        forged.secrets.push(expired_sec);

        let sum_forged = merge_sync_bundle(&paths_b, &forged).unwrap();
        assert_eq!(sum_forged.secrets_added, 0);
        assert_eq!(sum_forged.skipped, 2);
        assert!(matches!(
            vault_b.get_with_master(&mk, "forged/local"),
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            vault_b.get_with_master(&mk, "forged/expired"),
            Err(Error::NotFound(_))
        ));

        vault_a
            .set_entry_with_options_and_master(
                &mk,
                "cluster/item",
                SecretKind::Token,
                "now-local-on-a".into(),
                None,
                Some(SyncScope::Local),
                None,
            )
            .unwrap();
        let downgrade_bundle = export_sync_bundle(&paths_a).unwrap();
        assert!(!downgrade_bundle
            .secrets
            .iter()
            .any(|s| s.meta.name == "cluster/item"));
        assert!(downgrade_bundle
            .tombstones
            .iter()
            .any(|t| t.name == "cluster/item"));
        let sum_down = merge_sync_bundle(&paths_b, &downgrade_bundle).unwrap();
        assert_eq!(sum_down.secrets_deleted, 1);
        assert!(matches!(
            vault_b.get_with_master(&mk, "cluster/item"),
            Err(Error::NotFound(_))
        ));
        assert_eq!(
            vault_a
                .get_with_master(&mk, "cluster/item")
                .unwrap()
                .value(),
            "now-local-on-a"
        );
    }
}

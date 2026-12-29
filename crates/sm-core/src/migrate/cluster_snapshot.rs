//! Cluster-only vault snapshot export/install helpers for one-time pairing-code onboarding.
//!
//! Strictly exports ONLY shared `Cluster`-scoped non-expired entries/profiles plus
//! shared vault metadata (`config.toml`, `vault/manifest.json`, `vault/master.wrap`,
//! `vault/policy.json`, optional `vault/policy.sig`, optional `vault/tombstones.json`,
//! `vault/machines/`). NEVER exports `device_capsule.json`, `machine.json`,
//! `workspaces.json`, `sync.json`, `Local`-scoped items, expired items, `audit.log`,
//! or `runtime/`.

use std::io::{Cursor, Read, Write};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use fs_err as fs;
use tar::{Archive, Builder, EntryType, Header};

use crate::capsule::DeviceCapsule;
use crate::crypto::MasterWrap;
use crate::error::{Error, Result};
use crate::machine::{LocalMachineIdentity, MachineRecord, MachineStore};
use crate::migrate::{acquire_mutation_lock, install};
use crate::paths::SmPaths;
use crate::platform::private_fs;
use crate::policy::Policy;
use crate::profile::{local_secret_ref, Profile, ProfileStore};
use crate::sync::SyncConfig;
use crate::tombstone::{SyncItemKind, TombstoneStore};
use crate::types::SyncScope;
use crate::vault::Manifest;

/// Hard upper bound for a single compressed cluster snapshot transferred during pairing (24 MiB).
pub const MAX_CLUSTER_SNAPSHOT_GZ_BYTES: usize = 24 * 1024 * 1024;
/// Hard upper bound for total expanded bytes during pairing snapshot extraction (128 MiB).
pub const MAX_CLUSTER_SNAPSHOT_EXPANDED_BYTES: u64 = 128 * 1024 * 1024;
/// Hard upper bound for a single file inside the pairing snapshot (16 MiB).
pub const MAX_CLUSTER_SNAPSHOT_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CLUSTER_SNAPSHOT_ENTRIES: usize = 20_000;

/// Pre-validate that `target` is empty / safe to receive a fresh vault install.
pub fn validate_cluster_import_target(target: &SmPaths) -> Result<()> {
    install::validate_import_target(target)
}

/// Export a locked-at-rest gzipped tar snapshot containing strictly cluster-shared
/// non-expired ciphertext entries, profiles, machine roster, policy, tombstones,
/// `master.wrap`, and `config.toml`.
pub fn export_cluster_vault_tar_gz(paths: &SmPaths) -> Result<Vec<u8>> {
    if !paths.is_initialized() {
        return Err(Error::NotInitialized);
    }
    let _mutation_lock = acquire_mutation_lock(paths)?;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut encoder);
        append_dir(&mut builder, "vault")?;
        append_dir(&mut builder, "vault/entries")?;
        append_dir(&mut builder, "vault/profiles")?;
        append_dir(&mut builder, "vault/machines")?;

        if paths.config_toml().is_file() {
            let bytes = fs::read(paths.config_toml())?;
            append_bytes(&mut builder, "config.toml", &bytes)?;
        }

        // Filter manifest strictly to Cluster-scoped, non-expired entries.
        let mut manifest = Manifest::load_from(paths)?;
        let local_names = manifest.local_names();
        manifest
            .entries
            .retain(|meta| meta.scope == SyncScope::Cluster && !meta.is_expired());
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| Error::Internal(format!("manifest encode: {e}")))?;
        append_bytes(&mut builder, "vault/manifest.json", &manifest_bytes)?;

        for meta in &manifest.entries {
            let entry_path = paths.entry_path(&meta.id);
            private_fs().validate_private_regular_file(&entry_path)?;
            let ct = fs::read(&entry_path)?;
            if ct.len() as u64 > MAX_CLUSTER_SNAPSHOT_ENTRY_BYTES {
                return Err(Error::UnsafeMigrationArchive);
            }
            append_bytes(&mut builder, &format!("vault/entries/{}.bin", meta.id), &ct)?;
        }

        let wrap_bytes = fs::read(paths.master_wrap())?;
        append_bytes(&mut builder, "vault/master.wrap", &wrap_bytes)?;

        let policy_bytes = fs::read(paths.policy_json())?;
        append_bytes(&mut builder, "vault/policy.json", &policy_bytes)?;

        if paths.policy_sig().is_file() {
            let sig_bytes = fs::read(paths.policy_sig())?;
            append_bytes(&mut builder, "vault/policy.sig", &sig_bytes)?;
        }

        if paths.tombstones_file().is_file() {
            let tomb_bytes = fs::read(paths.tombstones_file())?;
            append_bytes(&mut builder, "vault/tombstones.json", &tomb_bytes)?;
        }

        // Filter profiles strictly to Cluster-scoped, non-expired items.
        if paths.profiles_dir().is_dir() {
            let mut entries = fs::read_dir(paths.profiles_dir())?
                .map(|r| r.map(|e| e.path()))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            entries.sort();
            for p in entries {
                if !p.is_file() || p.extension().and_then(|s| s.to_str()) != Some("json") {
                    continue;
                }
                let raw = fs::read(&p)?;
                let Ok(profile) = serde_json::from_slice::<Profile>(&raw) else {
                    continue;
                };
                if profile.scope() != SyncScope::Cluster
                    || profile.is_expired()
                    || local_secret_ref(paths, &local_names, profile.all_secret_refs())?.is_some()
                {
                    continue;
                }
                if let Some(fname) = p.file_name().and_then(|s| s.to_str()) {
                    append_bytes(&mut builder, &format!("vault/profiles/{fname}"), &raw)?;
                }
            }
        }

        if paths.machines_dir().is_dir() {
            let mut entries = fs::read_dir(paths.machines_dir())?
                .map(|r| r.map(|e| e.path()))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            entries.sort();
            for p in entries {
                if !p.is_file() || p.extension().and_then(|s| s.to_str()) != Some("json") {
                    continue;
                }
                private_fs().validate_private_regular_file(&p)?;
                let raw = fs::read(&p)?;
                if let Some(fname) = p.file_name().and_then(|s| s.to_str()) {
                    append_bytes(&mut builder, &format!("vault/machines/{fname}"), &raw)?;
                }
            }
        }

        builder
            .finish()
            .map_err(|e| Error::Internal(format!("cluster snapshot tar finish: {e}")))?;
    }
    let out = encoder
        .finish()
        .map_err(|e| Error::Internal(format!("cluster snapshot gzip finish: {e}")))?;
    if out.len() > MAX_CLUSTER_SNAPSHOT_GZ_BYTES {
        return Err(Error::InvalidInput(format!(
            "cluster snapshot size {} exceeds limit {MAX_CLUSTER_SNAPSHOT_GZ_BYTES}",
            out.len()
        )));
    }
    Ok(out)
}

/// Strictly unpack and atomically install a pairing cluster snapshot into `target`,
/// writing the new machine's local `machine.json`, `sync.json`, `device_capsule.json`,
/// and `MachineRecord`.
pub fn install_cluster_vault_from_tar_gz(
    tar_gz: &[u8],
    target: &SmPaths,
    identity: &LocalMachineIdentity,
    sync_cfg: &SyncConfig,
    mut record: MachineRecord,
    capsule: &DeviceCapsule,
) -> Result<()> {
    if tar_gz.len() > MAX_CLUSTER_SNAPSHOT_GZ_BYTES {
        return Err(Error::UnsafeMigrationArchive);
    }
    sync_cfg.validate()?;
    install::validate_import_target(target)?;
    let _publication_lock = private_fs().acquire_lock(&target.publication_lock_file())?;
    install::validate_import_target(target)?;

    let stage = install::create_import_stage(target)?;
    let stage_root = stage.path();

    let gz = GzDecoder::new(Cursor::new(tar_gz));
    let mut archive = Archive::new(gz);
    archive.set_preserve_permissions(false);
    archive.set_preserve_mtime(false);

    let mut total_expanded: u64 = 0;
    let mut entry_count: usize = 0;

    let entries = archive
        .entries()
        .map_err(|_| Error::UnsafeMigrationArchive)?;
    for item in entries {
        let mut entry = item.map_err(|_| Error::UnsafeMigrationArchive)?;
        entry_count = entry_count.saturating_add(1);
        if entry_count > MAX_CLUSTER_SNAPSHOT_ENTRIES {
            return Err(Error::UnsafeMigrationArchive);
        }

        let entry_type = entry.header().entry_type();
        let raw_path = entry.path().map_err(|_| Error::UnsafeMigrationArchive)?;
        let rel = raw_path
            .to_str()
            .ok_or(Error::UnsafeMigrationArchive)?
            .trim_end_matches('/')
            .to_string();

        if !is_allowed_snapshot_path(&rel, entry_type) {
            return Err(Error::UnsafeMigrationArchive);
        }

        let dest = stage_root.join(&rel);
        match entry_type {
            EntryType::Directory => {
                private_fs().ensure_private_dir(&dest)?;
            }
            EntryType::Regular => {
                let declared_size = entry.size();
                if declared_size > MAX_CLUSTER_SNAPSHOT_ENTRY_BYTES {
                    return Err(Error::UnsafeMigrationArchive);
                }
                let mut buf = Vec::with_capacity(declared_size.min(64 * 1024) as usize);
                let mut limited = (&mut entry).take(MAX_CLUSTER_SNAPSHOT_ENTRY_BYTES + 1);
                limited
                    .read_to_end(&mut buf)
                    .map_err(|_| Error::UnsafeMigrationArchive)?;
                if buf.len() as u64 > MAX_CLUSTER_SNAPSHOT_ENTRY_BYTES {
                    return Err(Error::UnsafeMigrationArchive);
                }
                total_expanded = total_expanded
                    .checked_add(buf.len() as u64)
                    .ok_or(Error::UnsafeMigrationArchive)?;
                if total_expanded > MAX_CLUSTER_SNAPSHOT_EXPANDED_BYTES {
                    return Err(Error::UnsafeMigrationArchive);
                }
                if let Some(parent) = dest.parent() {
                    private_fs().ensure_private_dir(parent)?;
                }
                private_fs().atomic_write_private(&dest, &buf)?;
            }
            _ => return Err(Error::UnsafeMigrationArchive),
        }
    }

    let stage_paths = SmPaths::from_root(stage_root);
    // Validate required core files exist and parse cleanly before publishing.
    let manifest = Manifest::load_from(&stage_paths).map_err(|_| Error::UnsafeMigrationArchive)?;
    for meta in &manifest.entries {
        if meta.scope != SyncScope::Cluster {
            return Err(Error::UnsafeMigrationArchive);
        }
        if !stage_paths.entry_path(&meta.id).is_file() {
            return Err(Error::UnsafeMigrationArchive);
        }
    }
    let wrap_raw =
        fs::read(stage_paths.master_wrap()).map_err(|_| Error::UnsafeMigrationArchive)?;
    let _: MasterWrap =
        serde_json::from_slice(&wrap_raw).map_err(|_| Error::UnsafeMigrationArchive)?;
    let policy_raw =
        fs::read(stage_paths.policy_json()).map_err(|_| Error::UnsafeMigrationArchive)?;
    let _: Policy =
        serde_json::from_slice(&policy_raw).map_err(|_| Error::UnsafeMigrationArchive)?;

    private_fs().ensure_private_dir(&stage_paths.entries_dir())?;
    private_fs().ensure_private_dir(&stage_paths.profiles_dir())?;
    private_fs().ensure_private_dir(&stage_paths.machines_dir())?;
    // Ensure config.toml exists for SmPaths completeness.
    if !stage_paths.config_toml().is_file() {
        private_fs().atomic_write_private(&stage_paths.config_toml(), b"")?;
    }

    // Refuse duplicate machine names already present in the cluster roster.
    let existing_machines = MachineStore::new(stage_paths.clone()).list()?;
    if existing_machines.iter().any(|m| m.name == record.name) {
        return Err(Error::AlreadyExists(format!(
            "machine name '{}' already exists in cluster roster",
            record.name
        )));
    }
    let _ = ProfileStore::new(stage_paths.clone()).list(None)?;

    install::prepare_import_runtime(stage_root)?;

    let identity_bytes = zeroize::Zeroizing::new(
        serde_json::to_vec_pretty(identity)
            .map_err(|e| Error::Internal(format!("machine identity encode: {e}")))?,
    );
    private_fs().atomic_write_private(&stage_paths.machine_file(), &identity_bytes)?;

    let sync_bytes = serde_json::to_vec_pretty(sync_cfg)
        .map_err(|e| Error::Internal(format!("sync config encode: {e}")))?;
    private_fs().atomic_write_private(&stage_paths.sync_config_file(), &sync_bytes)?;

    let capsule_bytes = serde_json::to_vec_pretty(capsule)
        .map_err(|e| Error::Internal(format!("device capsule encode: {e}")))?;
    private_fs().atomic_write_private(&stage_paths.device_capsule_file(), &capsule_bytes)?;

    if let Some(max_tomb_rev) =
        TombstoneStore::max_revision_for_paths(&stage_paths, SyncItemKind::Machine, &record.name)?
    {
        record.revision = max_tomb_rev.saturating_add(1);
    }
    MachineStore::write_record_locked(&stage_paths, &record)?;

    install::publish_stage(stage_root, target)
}

fn is_allowed_snapshot_path(rel: &str, entry_type: EntryType) -> bool {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\0')
        || rel.contains('\\')
        || rel
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return false;
    }
    match entry_type {
        EntryType::Directory => matches!(
            rel,
            "vault" | "vault/entries" | "vault/profiles" | "vault/machines"
        ),
        EntryType::Regular => {
            if matches!(
                rel,
                "config.toml"
                    | "vault/manifest.json"
                    | "vault/master.wrap"
                    | "vault/policy.json"
                    | "vault/policy.sig"
                    | "vault/tombstones.json"
            ) {
                return true;
            }
            if let Some(rest) = rel.strip_prefix("vault/entries/") {
                return !rest.contains('/')
                    && rest.ends_with(".bin")
                    && rest.len() > 4
                    && rest.strip_suffix(".bin").is_some_and(|id| {
                        id.chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                    });
            }
            if let Some(rest) = rel.strip_prefix("vault/profiles/") {
                return !rest.contains('/') && rest.ends_with(".json") && rest.len() > 5;
            }
            if let Some(rest) = rel.strip_prefix("vault/machines/") {
                return !rest.contains('/')
                    && rest.ends_with(".json")
                    && rest.len() > 5
                    && rest.strip_suffix(".json").is_some_and(|id| {
                        id.chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                    });
            }
            false
        }
        _ => false,
    }
}

fn append_dir<W: Write>(builder: &mut Builder<W>, rel: &str) -> Result<()> {
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Directory);
    header.set_size(0);
    header.set_mode(0o700);
    header.set_cksum();
    builder
        .append_data(&mut header, rel, std::io::empty())
        .map_err(|e| Error::Internal(format!("tar append dir {rel}: {e}")))
}

fn append_bytes<W: Write>(builder: &mut Builder<W>, rel: &str, bytes: &[u8]) -> Result<()> {
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Regular);
    header.set_size(bytes.len() as u64);
    header.set_mode(0o600);
    header.set_cksum();
    builder
        .append_data(&mut header, rel, bytes)
        .map_err(|e| Error::Internal(format!("tar append file {rel}: {e}")))
}

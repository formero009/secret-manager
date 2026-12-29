//! Secure migration package v2.
//!
//! The public API deliberately hides archive, compression, envelope and
//! staging details. Callers provide paths, a migration key and high-level
//! options; this module owns all validation and publication ordering.

mod archive;
mod cluster_snapshot;
mod envelope;
mod install;
pub mod key;
mod legacy;

pub use cluster_snapshot::{
    export_cluster_vault_tar_gz, install_cluster_vault_from_tar_gz, validate_cluster_import_target,
    MAX_CLUSTER_SNAPSHOT_GZ_BYTES,
};
pub use key::MigrationKey;

use std::path::{Path, PathBuf};

use fs_err as fs;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::machine::{
    decode_cluster_key, validate_machine_name, LocalMachineIdentity, MachineRecord, MachineStore,
};
use crate::paths::SmPaths;
use crate::platform::private_fs::{private_fs, PrivateDir, PrivateLock};
use crate::sync::SyncConfig;
use crate::tombstone::{SyncItemKind, TombstoneStore};
use crate::types::normalize_description;

pub const PACKAGE_FORMAT_VERSION: u32 = 2;
pub const VAULT_FORMAT_VERSION: u32 = crate::vault::FORMAT_VERSION;
pub const CLUSTER_JOIN_FORMAT_VERSION: u32 = 1;

/// Bootstrap metadata bundled inside a single-file cluster join package
/// (`vault/.cluster_join.json` inside the encrypted `.smpkg`, wiped immediately
/// during staging on import and never persisted under `vault/`).
#[derive(Clone, Serialize, Deserialize)]
pub struct ClusterJoinBootstrap {
    pub format_version: u32,
    pub cluster_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_template: Option<SyncConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_token: Option<String>,
}

impl Drop for ClusterJoinBootstrap {
    fn drop(&mut self) {
        self.cluster_key.zeroize();
        self.hub_token.zeroize();
    }
}

impl std::fmt::Debug for ClusterJoinBootstrap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterJoinBootstrap")
            .field("format_version", &self.format_version)
            .field("cluster_key", &"[REDACTED]")
            .field("sync_template", &self.sync_template)
            .field("hub_token", &self.hub_token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl ClusterJoinBootstrap {
    /// Build a portable [`ClusterJoinBootstrap`] from a source cluster node's
    /// local identity (`machine.json`) and sync configuration (`sync.json`).
    ///
    /// Preserves portable sync settings (`lan_enabled`, `hub`, and
    /// `auto_sync_on_change`). Never includes `device_capsule.json` or `K_keychain`.
    pub fn from_source_paths(paths: &SmPaths, hub_token: Option<String>) -> Result<Self> {
        let identity = LocalMachineIdentity::load(paths).map_err(|err| match err {
            Error::NotFound(_) => Error::NotFound(
                "local machine identity not initialized; run `sm machine init` first".into(),
            ),
            other => other,
        })?;
        let sync_template = SyncConfig::load(paths)?;
        sync_template.validate()?;

        Ok(Self {
            format_version: CLUSTER_JOIN_FORMAT_VERSION,
            cluster_key: identity.cluster_key.clone(),
            sync_template: Some(sync_template),
            hub_token,
        })
    }

    pub fn validate(&self) -> Result<()> {
        if self.format_version != CLUSTER_JOIN_FORMAT_VERSION {
            return Err(Error::InvalidInput(format!(
                "unsupported cluster join format version: {}",
                self.format_version
            )));
        }
        let _ = decode_cluster_key(&self.cluster_key)?;
        if let Some(ref cfg) = self.sync_template {
            cfg.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ExportOptions {
    pub include_audit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationWarning {
    ReviewConfigPaths,
    ReviewPolicyPaths,
}

#[derive(Debug, Clone)]
pub struct ExportSummary {
    pub package_format_version: u32,
    pub vault_format_version: u32,
    pub bytes_written: u64,
    pub warnings: Vec<MigrationWarning>,
}

#[derive(Debug, Clone)]
pub struct ImportSummary {
    pub source_platform: String,
    pub warnings: Vec<MigrationWarning>,
}

/// Export a locked-at-rest vault snapshot as an authenticated package v2.
pub fn export_package(
    paths: &SmPaths,
    dest: &Path,
    key: &MigrationKey,
    options: ExportOptions,
) -> Result<ExportSummary> {
    if !paths.is_initialized() {
        return Err(Error::NotInitialized);
    }
    let parent = validate_export_destination(paths, dest)?;

    // The snapshot is formed while every mutation path holds this lock. The
    // expensive gzip/encryption phase runs after the lock is released.
    let _mutation_lock = acquire_mutation_lock(paths)?;
    let snapshot = private_fs().create_private_dir(&paths.runtime_dir(), "sm-export-snapshot")?;
    archive::snapshot_vault(paths, snapshot.path(), options)?;
    drop(_mutation_lock);

    let result = envelope::write_v2_from_snapshot(snapshot.path(), &parent, dest, key, options);
    // `snapshot` owns cleanup on every error and after successful publication.
    result
}

/// Export a single-file encrypted cluster join package (`.smpkg`) containing both
/// the vault snapshot and portable cluster bootstrap credentials
/// (`vault/.cluster_join.json`), so a new machine can join the cluster in one step
/// via [`import_join_package`].
pub fn export_join_package(
    paths: &SmPaths,
    dest: &Path,
    key: &MigrationKey,
    options: ExportOptions,
) -> Result<ExportSummary> {
    export_join_package_with_hub_token(paths, dest, key, options, None)
}

/// Export a single-file encrypted cluster join package (`.smpkg`) carrying an optional
/// Hub auth token (which is wiped immediately during staging on import and sealed into
/// the new machine's own `device_capsule.json`).
pub fn export_join_package_with_hub_token(
    paths: &SmPaths,
    dest: &Path,
    key: &MigrationKey,
    options: ExportOptions,
    hub_token: Option<String>,
) -> Result<ExportSummary> {
    if !paths.is_initialized() {
        return Err(Error::NotInitialized);
    }
    let parent = validate_export_destination(paths, dest)?;

    let _mutation_lock = acquire_mutation_lock(paths)?;
    let bootstrap = ClusterJoinBootstrap::from_source_paths(paths, hub_token)?;
    bootstrap.validate()?;
    let bootstrap_bytes = Zeroizing::new(
        serde_json::to_vec_pretty(&bootstrap)
            .map_err(|e| Error::Internal(format!("cluster join bootstrap encode: {e}")))?,
    );
    if bootstrap_bytes.len() as u64 > archive::MAX_CLUSTER_JOIN_BYTES {
        return Err(Error::UnsafeMigrationArchive);
    }

    let snapshot = private_fs().create_private_dir(&paths.runtime_dir(), "sm-export-snapshot")?;
    archive::snapshot_vault(paths, snapshot.path(), options)?;
    private_fs().atomic_write_private(
        &snapshot.path().join(archive::CLUSTER_JOIN_FILE),
        &bootstrap_bytes,
    )?;
    drop(_mutation_lock);

    archive::retain_cluster_items(snapshot.path())?;
    envelope::write_v2_from_snapshot(snapshot.path(), &parent, dest, key, options)
}

/// Import a single-file cluster join package created by [`export_join_package`]
/// into a new or empty target root, provisioning `machine.json`, `sync.json`,
/// and this machine's [`MachineRecord`] in staging before atomic publication.
pub fn import_join_package(
    src: &Path,
    target: &SmPaths,
    key: &MigrationKey,
    machine_name: &str,
    hub_enabled: bool,
    description: Option<String>,
) -> Result<(ImportSummary, MachineRecord)> {
    let (summary, record, _hub_token) = import_join_package_with_hub_token(
        src,
        target,
        key,
        machine_name,
        hub_enabled,
        description,
    )?;
    Ok((summary, record))
}

/// Variant of [`import_join_package`] that also returns the ephemeral `hub_token`
/// (if bundled in `.cluster_join.json`) so the caller can seal it into the new
/// machine's `device_capsule.json` without writing it to disk in plaintext.
pub fn import_join_package_with_hub_token(
    src: &Path,
    target: &SmPaths,
    key: &MigrationKey,
    machine_name: &str,
    hub_enabled: bool,
    description: Option<String>,
) -> Result<(ImportSummary, MachineRecord, Option<Zeroizing<String>>)> {
    let pending = VaultImport::new(target)?;
    let summary = pending.unpack_package(src, key)?;
    let (record, hub_token) = pending.prepare_join(machine_name, hub_enabled, description)?;
    pending.publish()?;
    Ok((summary, record, hub_token))
}

/// Import a package v2 into a new or empty target root. Legacy v1 packages are
/// recognized and rejected with an explicit conversion error.
pub fn import_package(src: &Path, target: &SmPaths, key: &MigrationKey) -> Result<ImportSummary> {
    let pending = VaultImport::new(target)?;
    let summary = pending.unpack_package(src, key)?;
    pending.publish()?;
    Ok(summary)
}

/// Keep the publication lock and private staging directory alive across
/// package validation, interactive recovery and machine-local provisioning.
/// Dropping the import before publication discards only the staged files.
pub struct VaultImport<'a> {
    target: &'a SmPaths,
    stage: PrivateDir,
    _publication_lock: PrivateLock,
}

impl<'a> VaultImport<'a> {
    pub fn new(target: &'a SmPaths) -> Result<Self> {
        install::validate_import_target(target)?;
        let publication_lock = private_fs().acquire_lock(&target.publication_lock_file())?;
        install::validate_import_target(target)?;
        Ok(Self {
            target,
            stage: install::create_import_stage(target)?,
            _publication_lock: publication_lock,
        })
    }

    pub fn paths(&self) -> SmPaths {
        SmPaths::from_root(self.stage.path())
    }

    pub fn unpack_package(&self, src: &Path, key: &MigrationKey) -> Result<ImportSummary> {
        if !is_regular_package_file(src)? {
            return Err(Error::UnsupportedPackage);
        }
        if looks_like_legacy_v1(src)? {
            return Err(Error::LegacyPackageRequiresConversion);
        }
        if !envelope::has_v2_magic(src)? {
            return Err(Error::UnsupportedPackage);
        }

        let stage = &self.stage;
        let (header, compressed) = envelope::decrypt_to_gzip(src, key, stage.path())?;
        let limits = archive::PayloadLimits {
            compressed_size: header.payload.compressed_size,
            expanded_size: header.payload.expanded_size,
            entry_count: header.payload.entry_count,
        };
        let contents = archive::extract_gzip_payload(&compressed, stage.path(), &limits)?;
        private_fs().remove_private(&compressed)?;
        archive::validate_v2_snapshot(stage.path(), &contents, &limits)?;

        install::prepare_import_runtime(stage.path())?;
        Ok(ImportSummary {
            source_platform: header.source_platform,
            warnings: archive::migration_warnings(stage.path()),
        })
    }

    pub fn retain_cluster_items(&self) -> Result<()> {
        if archive::retain_cluster_items(self.stage.path())? {
            // Expiration during transit or a local-only dependency can leave
            // a dangling reference. Never publish a partial profile graph.
            self.validate_snapshot()?;
        }
        Ok(())
    }

    pub fn validate_snapshot(&self) -> Result<()> {
        archive::validate_vault_snapshot(self.stage.path())
    }

    pub fn prepare_join(
        &self,
        machine_name: &str,
        hub_enabled: bool,
        description: Option<String>,
    ) -> Result<(MachineRecord, Option<Zeroizing<String>>)> {
        validate_machine_name(machine_name)?;
        let normalized_description = normalize_description(description)?;
        let join_path = self.stage.path().join(archive::CLUSTER_JOIN_FILE);
        if !join_path.is_file() {
            return Err(Error::InvalidInput(
                "migration package does not contain cluster join credentials; \
                 export with `sm machine export-join`"
                    .into(),
            ));
        }
        private_fs().validate_private_regular_file(&join_path)?;
        let join_meta = fs::symlink_metadata(&join_path)?;
        if join_meta.len() > archive::MAX_CLUSTER_JOIN_BYTES {
            return Err(Error::UnsafeMigrationArchive);
        }
        let join_bytes = Zeroizing::new(fs::read(&join_path)?);
        private_fs().remove_private(&join_path)?;

        let bootstrap: ClusterJoinBootstrap =
            serde_json::from_slice(&join_bytes).map_err(|_| Error::UnsafeMigrationArchive)?;
        bootstrap.validate()?;

        self.retain_cluster_items()?;
        let stage_paths = self.paths();
        let existing_machines = MachineStore::new(stage_paths.clone()).list()?;
        if existing_machines.iter().any(|m| m.name == machine_name) {
            return Err(Error::AlreadyExists(format!(
                "machine name '{machine_name}' already exists in cluster roster"
            )));
        }

        let identity = LocalMachineIdentity::for_cluster(machine_name, &bootstrap.cluster_key)?;
        let identity_bytes = Zeroizing::new(
            serde_json::to_vec_pretty(&identity)
                .map_err(|e| Error::Internal(format!("machine identity encode: {e}")))?,
        );
        private_fs().atomic_write_private(&stage_paths.machine_file(), &identity_bytes)?;

        let mut sync_cfg = bootstrap.sync_template.clone().unwrap_or_default();
        let has_hub_url = sync_cfg
            .hub
            .url
            .as_deref()
            .map(str::trim)
            .is_some_and(|url| !url.is_empty());
        if !hub_enabled || !has_hub_url {
            sync_cfg.hub.enabled = false;
        }
        sync_cfg.validate()?;
        let sync_bytes = serde_json::to_vec_pretty(&sync_cfg)
            .map_err(|e| Error::Internal(format!("sync config encode: {e}")))?;
        private_fs().atomic_write_private(&stage_paths.sync_config_file(), &sync_bytes)?;

        let mut record = identity.to_machine_record(normalized_description, hub_enabled)?;
        if let Some(max_tomb_rev) = TombstoneStore::max_revision_for_paths(
            &stage_paths,
            SyncItemKind::Machine,
            machine_name,
        )? {
            record.revision = max_tomb_rev.saturating_add(1);
        }
        MachineStore::write_record_locked(&stage_paths, &record)?;

        let hub_token = bootstrap
            .hub_token
            .as_deref()
            .map(|s| Zeroizing::new(s.to_string()));
        Ok((record, hub_token))
    }

    pub fn publish(self) -> Result<()> {
        if !self.paths().is_initialized() {
            return Err(Error::NotInitialized);
        }
        install::remove_payload_metadata(self.stage.path())?;
        install::publish_stage(self.stage.path(), self.target)
    }
}

/// Convert a trusted legacy v1 tar.gz package into a new authenticated v2
/// package without modifying the source package or installing a vault.
pub fn convert_legacy_v1(
    src: &Path,
    dest: &Path,
    credential: &str,
    key: &MigrationKey,
    options: ExportOptions,
) -> Result<ExportSummary> {
    if credential.is_empty() {
        return Err(Error::InvalidInput(
            "vault credential must not be empty".into(),
        ));
    }
    let parent = validate_new_destination(dest)?;
    legacy::convert_v1(src, dest, &parent, credential, key, options)
}

/// Acquire the lock shared by export snapshots and every vault/profile
/// mutation. Background sync briefly holds the same lock. Retry only lock
/// contention, before starting the operation, for at most 63 ms of backoff.
pub(crate) fn acquire_mutation_lock(paths: &SmPaths) -> Result<PrivateLock> {
    private_fs().ensure_private_dir(&paths.runtime_dir())?;
    let path = paths.migration_lock_file();
    let mut delays = [1, 2, 4, 8, 16, 32].into_iter();
    loop {
        match private_fs().acquire_lock(&path) {
            Err(Error::Io(io)) if lock_is_busy(&io) => {
                let delay = delays.next().ok_or(Error::MigrationInProgress)?;
                std::thread::sleep(std::time::Duration::from_millis(delay));
            }
            result => return result,
        }
    }
}

#[cfg(unix)]
fn lock_is_busy(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN
    )
}

#[cfg(windows)]
fn lock_is_busy(error: &std::io::Error) -> bool {
    matches!(error.raw_os_error(), Some(33 | 36 | 80))
}

#[cfg(not(any(unix, windows)))]
fn lock_is_busy(_: &std::io::Error) -> bool {
    false
}

fn validate_export_destination(paths: &SmPaths, dest: &Path) -> Result<PathBuf> {
    let root = fs::canonicalize(paths.root()).map_err(Error::Io)?;
    let parent = destination_parent(dest);
    let candidate = canonicalize_with_missing_tail(&parent)?.join(
        dest.file_name()
            .ok_or_else(|| Error::InvalidInput("export destination must be a file".into()))?,
    );
    if candidate.starts_with(&root) {
        return Err(Error::InvalidInput(
            "export destination must be outside SM_HOME".into(),
        ));
    }

    let parent = validate_new_destination(dest)?;
    let candidate = parent.join(
        dest.file_name()
            .ok_or_else(|| Error::InvalidInput("export destination must be a file".into()))?,
    );
    if candidate.starts_with(&root) {
        return Err(Error::InvalidInput(
            "export destination must be outside SM_HOME".into(),
        ));
    }
    Ok(parent)
}

fn destination_parent(dest: &Path) -> PathBuf {
    dest.parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

fn canonicalize_with_missing_tail(path: &Path) -> Result<PathBuf> {
    let mut missing = Vec::new();
    let mut existing = path.to_path_buf();
    while fs::symlink_metadata(&existing).is_err() {
        let name = existing
            .file_name()
            .ok_or_else(|| Error::InvalidInput("migration destination parent is invalid".into()))?
            .to_os_string();
        missing.push(name);
        existing = existing
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
    }
    let mut canonical = fs::canonicalize(existing)?;
    for component in missing.iter().rev() {
        canonical.push(component);
    }
    Ok(canonical)
}

fn validate_new_destination(dest: &Path) -> Result<PathBuf> {
    if dest.as_os_str().is_empty() || dest.file_name().is_none() {
        return Err(Error::InvalidInput(
            "migration destination must be a file".into(),
        ));
    }
    if fs::symlink_metadata(dest).is_ok() {
        return Err(Error::InvalidInput(
            "migration destination already exists".into(),
        ));
    }
    let parent = destination_parent(dest);
    if !parent.exists() {
        fs::create_dir_all(&parent)?;
    }
    Ok(fs::canonicalize(parent)?)
}

fn is_regular_package_file(path: &Path) -> Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    Ok(meta.file_type().is_file() && meta.len() <= archive::MAX_PACKAGE_BYTES)
}

fn looks_like_legacy_v1(path: &Path) -> Result<bool> {
    use std::io::Read;
    let mut file = fs::File::open(path)?;
    let mut magic = [0u8; 2];
    let read = file.read(&mut magic)?;
    Ok(read == magic.len() && magic == [0x1f, 0x8b])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{
        ConfigProfileInput, JumpHop, ProfileAuth, ProfileStore, SshOptions, SshProfileInput,
    };
    use crate::types::SecretKind;
    use crate::vault::Vault;
    use rand::RngCore;
    use serde_json::json;
    use tempfile::tempdir;

    fn fixture_package(
        include_audit: bool,
    ) -> (
        tempfile::TempDir,
        SmPaths,
        tempfile::TempDir,
        PathBuf,
        MigrationKey,
    ) {
        let source_dir = tempdir().unwrap();
        let output_dir = tempdir().unwrap();
        let _ks_guard = crate::keystore::test_keystore_guard(&source_dir.path().join("keystore"));
        private_fs().ensure_private_dir(source_dir.path()).unwrap();
        private_fs().ensure_private_dir(output_dir.path()).unwrap();
        let source = SmPaths::from_root(source_dir.path().join("source"));
        let vault = Vault::new(source.clone());
        let outcome = vault
            .init_sharded("migration-test-password", "src-node", None, None)
            .unwrap();
        let mk = outcome.master_key.clone();
        vault
            .set_with_master(
                &mk,
                "fixture/token",
                SecretKind::Token,
                "fixture-value".into(),
            )
            .unwrap();
        if include_audit {
            let mut audit = vec![0u8; 1_300_000];
            rand::thread_rng().fill_bytes(&mut audit);
            fs::write(source.audit_log(), audit).unwrap();
            private_fs()
                .ensure_private_file(&source.audit_log())
                .unwrap();
        }
        let key = MigrationKey::generate();
        let package = output_dir.path().join("fixture.smpkg");
        export_package(&source, &package, &key, ExportOptions { include_audit }).unwrap();
        (source_dir, source, output_dir, package, key)
    }

    #[test]
    fn export_rejects_missing_profile_references_before_publishing() {
        let (_source_dir, source, output_dir, _backup, key) = fixture_package(false);
        let profiles = ProfileStore::new(source.clone());
        profiles
            .set_config(ConfigProfileInput {
                name: "service".into(),
                data: json!({"auth": {"$secret": "missing/value"}}),
                labels: vec![],
                description: None,
                via_machine: None,
                scope: None,
                expires_at: None,
            })
            .unwrap();
        let package = output_dir.path().join("export.smpkg");
        for export in [export_package, export_join_package] {
            let error = export(&source, &package, &key, ExportOptions::default()).unwrap_err();
            assert!(matches!(error, Error::InvalidInput(message)
                if message.contains("service") && message.contains("missing/value")));
            assert!(!package.exists());
        }
        profiles.delete("service").unwrap();
        export_package(&source, &package, &key, ExportOptions::default()).unwrap();
        let target = SmPaths::from_root(output_dir.path().join("restored"));
        import_package(&package, &target, &key).unwrap();
    }

    #[test]
    fn join_package_excludes_local_and_expired_items_but_full_backup_preserves_local() {
        use crate::types::SyncScope;

        let dir = tempdir().unwrap();
        let _ks_guard = crate::keystore::test_keystore_guard(&dir.path().join("ks"));
        let source = SmPaths::from_root(dir.path().join("source"));
        let vault = Vault::new(source.clone());
        let keys = vault.init_sharded("test-only", "desk", None, None).unwrap();
        let profiles = ProfileStore::new(source.clone());
        let expired = chrono::Utc::now() - chrono::Duration::minutes(1);
        for (name, scope, expiry) in [
            ("shared", SyncScope::Cluster, None),
            ("private", SyncScope::Local, None),
            ("expired", SyncScope::Cluster, Some(expired)),
        ] {
            vault
                .set_entry_with_options_and_master(
                    &keys.master_key,
                    name,
                    SecretKind::Token,
                    name.to_owned(),
                    None,
                    Some(scope),
                    Some(expiry),
                )
                .unwrap();
            profiles
                .set_config(ConfigProfileInput {
                    name: name.into(),
                    data: json!({"auth": {"$secret": name}}),
                    labels: vec![],
                    description: None,
                    via_machine: None,
                    scope: Some(scope),
                    expires_at: Some(expiry),
                })
                .unwrap();
        }

        let key = MigrationKey::generate();
        let package = dir.path().join("join.smpkg");
        export_join_package(&source, &package, &key, ExportOptions::default()).unwrap();
        // Inspect through ordinary import so filtering on join cannot mask
        // an export that already sent private data to another machine.
        let restored = SmPaths::from_root(dir.path().join("restored"));
        import_package(&package, &restored, &key).unwrap();
        assert_eq!(fs::read_dir(restored.entries_dir()).unwrap().count(), 1);
        assert_eq!(fs::read_dir(restored.profiles_dir()).unwrap().count(), 1);
        assert!(Vault::new(restored.clone()).describe("shared").is_ok());
        assert!(ProfileStore::new(restored).get("shared").is_ok());

        let backup = dir.path().join("backup.smpkg");
        export_package(&source, &backup, &key, ExportOptions::default()).unwrap();
        let full = SmPaths::from_root(dir.path().join("full"));
        import_package(&backup, &full, &key).unwrap();
        assert!(Vault::new(full.clone()).describe("private").is_ok());
        assert!(ProfileStore::new(full).get("private").is_ok());

        let mut shared = profiles.get("shared").unwrap().as_config().unwrap().clone();
        shared.data = json!({"auth": [{"$secret": "private"}]});
        let err = profiles
            .set_config(ConfigProfileInput {
                name: shared.name.clone(),
                data: shared.data.clone(),
                labels: vec![],
                description: None,
                via_machine: None,
                scope: None,
                expires_at: None,
            })
            .unwrap_err();
        assert!(matches!(err, Error::InvalidInput(msg) if msg.contains("--local")));
        assert!(matches!(vault.set_entry_with_options_and_master(
            &keys.master_key, "shared", SecretKind::Token, "updated".into(),
            None, Some(SyncScope::Local), None,
        ), Err(Error::InvalidInput(msg)) if msg.contains("shared")));
        assert_eq!(vault.describe("shared").unwrap().scope, SyncScope::Cluster);
        export_join_package(
            &source,
            &dir.path().join("valid.smpkg"),
            &key,
            ExportOptions::default(),
        )
        .unwrap();

        // Simulate a vault written by an older version. Keep the export guard
        // and never publish an unusable profile in an incremental sync.
        ProfileStore::write_profile_locked(&source, &crate::profile::Profile::Config(shared))
            .unwrap();
        assert!(crate::sync::export_sync_bundle(&source)
            .unwrap()
            .profiles
            .is_empty());
        let invalid = dir.path().join("invalid.smpkg");
        assert!(matches!(
            export_join_package(&source, &invalid, &key, ExportOptions::default()),
            Err(Error::InvalidInput(message)) if message.contains("shared") && message.contains("private")
        ));
        assert!(!invalid.exists());
    }

    #[test]
    fn package_v2_roundtrip_internal_stages() {
        let source_dir = tempdir().unwrap();
        let output_dir = tempdir().unwrap();
        let target_dir = tempdir().unwrap();
        private_fs().ensure_private_dir(source_dir.path()).unwrap();
        private_fs().ensure_private_dir(output_dir.path()).unwrap();
        private_fs().ensure_private_dir(target_dir.path()).unwrap();
        let source = SmPaths::from_root(source_dir.path().join("source"));
        let target = SmPaths::from_root(target_dir.path().join("target"));
        let _ks_guard = crate::keystore::test_keystore_guard(&source_dir.path().join("keystore"));
        let vault = Vault::new(source.clone());
        let outcome = vault
            .init_sharded("migration-test-password", "src-node", None, None)
            .unwrap();
        let mk = outcome.master_key.clone();
        vault
            .set_with_master(
                &mk,
                "fixture/token",
                SecretKind::Token,
                "fixture-value".into(),
            )
            .unwrap();
        let key = MigrationKey::generate();
        let package = output_dir.path().join("fixture.smpkg");

        export_package(&source, &package, &key, ExportOptions::default()).unwrap();
        let stage = install::create_import_stage(&target).unwrap();
        let (header, compressed) = envelope::decrypt_to_gzip(&package, &key, stage.path()).unwrap();
        let limits = archive::PayloadLimits {
            compressed_size: header.payload.compressed_size,
            expanded_size: header.payload.expanded_size,
            entry_count: header.payload.entry_count,
        };
        let contents = archive::extract_gzip_payload(&compressed, stage.path(), &limits).unwrap();
        private_fs().remove_private(&compressed).unwrap();
        archive::validate_v2_snapshot(stage.path(), &contents, &limits).unwrap();
    }

    #[test]
    fn package_v2_roundtrip_preserves_private_key_profiles_and_policy() {
        let source_dir = tempdir().unwrap();
        let output_dir = tempdir().unwrap();
        let target_parent = tempdir().unwrap();
        private_fs().ensure_private_dir(source_dir.path()).unwrap();
        private_fs().ensure_private_dir(output_dir.path()).unwrap();
        private_fs()
            .ensure_private_dir(target_parent.path())
            .unwrap();
        let source = SmPaths::from_root(source_dir.path().join("source"));
        let target = SmPaths::from_root(target_parent.path().join("target"));
        let _ks_guard = crate::keystore::test_keystore_guard(&source_dir.path().join("keystore"));
        let vault = Vault::new(source.clone());
        let outcome = vault
            .init_sharded("profile-roundtrip-password", "src-node", None, None)
            .unwrap();
        let mk = outcome.master_key.clone();
        let recovery = crate::crypto::RecoveryKey::from_base32(&outcome.recovery_key).unwrap();
        vault
            .set_with_master(
                &mk,
                "ssh/private-key",
                SecretKind::PrivateKey,
                "-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-key\n-----END OPENSSH PRIVATE KEY-----\n"
                    .into(),
            )
            .unwrap();
        vault
            .set_with_master(
                &mk,
                "ssh/password",
                SecretKind::Password,
                "jump-password".into(),
            )
            .unwrap();
        vault
            .set_with_master(&mk, "api/token", SecretKind::Token, "profile-token".into())
            .unwrap();
        let profiles = ProfileStore::new(source.clone());
        profiles
            .set_ssh(SshProfileInput {
                name: "production".into(),
                host: "target.example".into(),
                port: 2222,
                user: "deploy".into(),
                auth: ProfileAuth::PrivateKey {
                    secret: "ssh/private-key".into(),
                },
                jumps: vec![JumpHop {
                    host: "jump.example".into(),
                    port: 22,
                    user: "jump".into(),
                    auth: ProfileAuth::Password {
                        secret: "ssh/password".into(),
                    },
                }],
                options: SshOptions::default(),
                description: None,
                via_machine: None,
                scope: None,
                expires_at: None,
            })
            .unwrap();
        profiles
            .set_config(ConfigProfileInput {
                name: "service".into(),
                data: json!({
                    "endpoint": "https://service.example",
                    "token": {"$secret": "api/token"}
                }),
                labels: vec!["fixture".into()],
                description: None,
                via_machine: None,
                scope: None,
                expires_at: None,
            })
            .unwrap();
        let source_policy = fs::read(source.policy_json()).unwrap();
        let source_config = fs::read(source.config_toml()).unwrap();
        let key = MigrationKey::generate();
        let package = output_dir.path().join("profiles.smpkg");
        export_package(&source, &package, &key, ExportOptions::default()).unwrap();
        let package_bytes = fs::read(&package).unwrap();
        for sentinel in ["fixture-key", "jump-password", "profile-token"] {
            assert!(!package_bytes
                .windows(sentinel.len())
                .any(|window| window == sentinel.as_bytes()));
        }

        import_package(&package, &target, &key).unwrap();
        let imported = Vault::new(target.clone());
        let imported_wrap: crate::crypto::MasterWrap =
            serde_json::from_slice(&fs::read(target.master_wrap()).unwrap()).unwrap();
        let imported_mk = imported_wrap
            .unlock_disaster("profile-roundtrip-password", &recovery)
            .unwrap()
            .master_key()
            .unwrap();
        assert_eq!(
            imported
                .get_with_master(&imported_mk, "ssh/private-key")
                .unwrap()
                .value(),
            "-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-key\n-----END OPENSSH PRIVATE KEY-----\n"
        );
        assert_eq!(
            imported
                .get_with_master(&imported_mk, "ssh/password")
                .unwrap()
                .value(),
            "jump-password"
        );
        assert_eq!(
            imported
                .get_with_master(&imported_mk, "api/token")
                .unwrap()
                .value(),
            "profile-token"
        );
        assert_eq!(fs::read(target.policy_json()).unwrap(), source_policy);
        assert_eq!(fs::read(target.config_toml()).unwrap(), source_config);

        let imported_profiles = ProfileStore::new(target);
        let ssh = imported_profiles.get_ssh("production").unwrap();
        assert_eq!(ssh.host, "target.example");
        assert_eq!(ssh.port, 2222);
        assert_eq!(ssh.auth.secret_ref(), "ssh/private-key");
        assert_eq!(ssh.jumps.len(), 1);
        assert_eq!(ssh.jumps[0].auth.secret_ref(), "ssh/password");
        let config = imported_profiles.get("service").unwrap();
        assert_eq!(config.all_secret_refs(), vec!["api/token"]);
    }

    #[test]
    fn package_v2_rejects_wrong_key_and_stream_mutations() {
        let (_source_dir, _source, output_dir, package, key) = fixture_package(false);
        let original = fs::read(&package).unwrap();
        let header_length = u32::from_be_bytes(original[8..12].try_into().unwrap()) as usize;
        let stream_offset = 12 + header_length;

        let mut header_tampered = original.clone();
        let header_end = stream_offset;
        let created_at = header_tampered[..header_end]
            .windows(b"created_at".len())
            .position(|window| window == b"created_at")
            .unwrap();
        let value_start = header_tampered[created_at..header_end]
            .iter()
            .position(|byte| *byte == b':')
            .map(|offset| created_at + offset + 2)
            .unwrap();
        header_tampered[value_start] = if header_tampered[value_start] == b'0' {
            b'1'
        } else {
            b'0'
        };

        let mut payload_tampered = original.clone();
        let last = payload_tampered.len() - 1;
        payload_tampered[last] ^= 0x01;

        let mut truncated = original.clone();
        truncated.pop();
        let mut appended = original.clone();
        appended.push(0);

        let cases = [
            ("header", header_tampered),
            ("payload", payload_tampered),
            ("truncated", truncated),
            ("appended", appended),
        ];
        for (name, bytes) in cases {
            let mutated = output_dir.path().join(format!("{name}.smpkg"));
            fs::write(&mutated, bytes).unwrap();
            let target_parent = tempdir().unwrap();
            let target = SmPaths::from_root(target_parent.path().join("target"));
            assert!(matches!(
                import_package(&mutated, &target, &key),
                Err(Error::MigrationKeyInvalid)
            ));
            assert!(!target.root().exists());
            assert!(!target_parent
                .path()
                .read_dir()
                .unwrap()
                .flatten()
                .any(|entry| entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("sm-import-stage-")));
        }

        let target_parent = tempdir().unwrap();
        let target = SmPaths::from_root(target_parent.path().join("wrong-key"));
        assert!(matches!(
            import_package(&package, &target, &MigrationKey::generate()),
            Err(Error::MigrationKeyInvalid)
        ));
        assert!(!target.root().exists());
    }

    #[test]
    fn package_v2_rejects_reordered_authenticated_chunks() {
        let (_source_dir, _source, output_dir, package, key) = fixture_package(true);
        let mut bytes = fs::read(&package).unwrap();
        let header_length = u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let header_start = 12;
        let header_end = header_start + header_length;
        let header: envelope::EnvelopeHeader =
            serde_json::from_slice(&bytes[header_start..header_end]).unwrap();
        assert!(header.payload.compressed_size > archive::CHUNK_SIZE);
        assert!(header.payload.compressed_size < archive::CHUNK_SIZE * 2);
        let first_start = header_end;
        let first_end = first_start + archive::CHUNK_SIZE as usize + 16;
        let second_end = first_end
            + (header.payload.compressed_size as usize - archive::CHUNK_SIZE as usize)
            + 16;
        assert!(second_end <= bytes.len());
        let first = bytes[first_start..first_end].to_vec();
        let second = bytes[first_end..second_end].to_vec();
        bytes[first_start..first_start + second.len()].copy_from_slice(&second);
        bytes[first_start + second.len()..second_end].copy_from_slice(&first);
        let reordered = output_dir.path().join("reordered.smpkg");
        fs::write(&reordered, bytes).unwrap();

        let target_parent = tempdir().unwrap();
        let target = SmPaths::from_root(target_parent.path().join("target"));
        assert!(matches!(
            import_package(&reordered, &target, &key),
            Err(Error::MigrationKeyInvalid)
        ));
        assert!(!target.root().exists());
    }

    #[test]
    fn package_v2_rejects_hard_limits_before_staging() {
        let package_dir = tempdir().unwrap();
        let target_parent = tempdir().unwrap();
        let huge = package_dir.path().join("huge.smpkg");
        let file = std::fs::File::create(&huge).unwrap();
        file.set_len(archive::MAX_PACKAGE_BYTES + 1).unwrap();
        let target = SmPaths::from_root(target_parent.path().join("huge-target"));
        assert!(matches!(
            import_package(&huge, &target, &MigrationKey::generate()),
            Err(Error::UnsupportedPackage)
        ));
        assert!(!target.root().exists());

        let header = serde_json::json!({
            "package": "sm-migrate",
            "package_format_version": PACKAGE_FORMAT_VERSION,
            "vault_format_version": VAULT_FORMAT_VERSION,
            "source_platform": "macos",
            "created_at": "2026-08-18T00:00:00Z",
            "kdf": {
                "name": "hkdf-sha256",
                "salt": data_encoding::BASE64.encode(&[0u8; 32]),
                "info": "sm/migrate/package-v2"
            },
            "cipher": {
                "name": "xchacha20poly1305-stream-be32",
                "nonce": data_encoding::BASE64.encode(&[0u8; 19]),
                "chunk_size": archive::CHUNK_SIZE
            },
            "compression": "gzip",
            "payload": {
                "compressed_size": 0,
                "expanded_size": archive::MAX_EXPANDED_PAYLOAD_BYTES + 1,
                "entry_count": 1
            }
        });
        let raw = serde_json::to_vec(&header).unwrap();
        let limited = package_dir.path().join("oversized-header-payload.smpkg");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(envelope::MAGIC);
        bytes.extend_from_slice(&(raw.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&raw);
        fs::write(&limited, bytes).unwrap();
        let limited_target = SmPaths::from_root(target_parent.path().join("limited-target"));
        assert!(matches!(
            import_package(&limited, &limited_target, &MigrationKey::generate()),
            Err(Error::UnsupportedPackage)
        ));
        assert!(!limited_target.root().exists());
    }

    #[test]
    fn export_and_import_target_safety_checks_preserve_state() {
        let (source_dir, source, output_dir, package, key) = fixture_package(false);

        let inside = source.root().join("nested").join("inside.smpkg");
        private_fs()
            .ensure_private_dir(inside.parent().unwrap())
            .unwrap();
        assert!(matches!(
            export_package(&source, &inside, &key, ExportOptions::default()),
            Err(Error::InvalidInput(message)) if message.contains("outside SM_HOME")
        ));
        assert!(!inside.exists());
        let inside_missing = source.root().join("not-created").join("inside.smpkg");
        assert!(matches!(
            export_package(
                &source,
                &inside_missing,
                &key,
                ExportOptions::default()
            ),
            Err(Error::InvalidInput(message)) if message.contains("outside SM_HOME")
        ));
        assert!(!source.root().join("not-created").exists());

        let existing = output_dir.path().join("existing.smpkg");
        fs::copy(&package, &existing).unwrap();
        let existing_before = fs::read(&existing).unwrap();
        assert!(matches!(
            export_package(&source, &existing, &key, ExportOptions::default()),
            Err(Error::InvalidInput(message)) if message.contains("already exists")
        ));
        assert_eq!(fs::read(&existing).unwrap(), existing_before);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let public_parent = tempdir().unwrap();
            fs::set_permissions(public_parent.path(), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            let public_package = public_parent.path().join("public-parent.smpkg");
            export_package(&source, &public_package, &key, ExportOptions::default()).unwrap();
            assert_eq!(
                fs::metadata(public_parent.path())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o755
            );
            assert_eq!(
                fs::metadata(&public_package).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let nonempty_parent = tempdir().unwrap();
        let nonempty = nonempty_parent.path().join("target");
        private_fs().ensure_private_dir(&nonempty).unwrap();
        let sentinel = nonempty.join("keep");
        fs::write(&sentinel, b"keep").unwrap();
        assert!(matches!(
            import_package(&package, &SmPaths::from_root(&nonempty), &key),
            Err(Error::ImportTargetNotEmpty)
        ));
        assert_eq!(fs::read(&sentinel).unwrap(), b"keep");

        let initialized_parent = tempdir().unwrap();
        let initialized = SmPaths::from_root(initialized_parent.path().join("target"));
        let _ks_guard =
            crate::keystore::test_keystore_guard(&initialized_parent.path().join("keystore"));
        Vault::new(initialized.clone())
            .init_sharded("already-there", "node", None, None)
            .unwrap();
        assert!(matches!(
            import_package(&package, &initialized, &key),
            Err(Error::AlreadyInitialized)
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let insecure_parent = tempdir().unwrap();
            let insecure = insecure_parent.path().join("target");
            fs::create_dir(&insecure).unwrap();
            fs::set_permissions(&insecure, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(matches!(
                import_package(&package, &SmPaths::from_root(&insecure), &key),
                Err(Error::InvalidInput(message)) if message.contains("permissions are too broad")
            ));
            assert!(!insecure.join("vault").exists());

            let symlink_parent = tempdir().unwrap();
            let symlink_target = symlink_parent.path().join("target");
            let real_target = symlink_parent.path().join("real");
            private_fs().ensure_private_dir(&real_target).unwrap();
            std::os::unix::fs::symlink(&real_target, &symlink_target).unwrap();
            assert!(import_package(&package, &SmPaths::from_root(&symlink_target), &key).is_err());
            assert!(real_target.read_dir().unwrap().next().is_none());
        }

        drop(source_dir);
    }

    #[test]
    fn mutation_waits_for_a_short_sync_snapshot() {
        let dir = tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path().join("home"));
        private_fs().ensure_private_dir(paths.root()).unwrap();
        let snapshot = acquire_mutation_lock(&paths).unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(5));
            drop(snapshot);
        });
        let write = acquire_mutation_lock(&paths);
        release.join().unwrap();
        assert!(write.is_ok(), "short sync must not reject a write");
    }

    #[test]
    fn migration_lock_serializes_mutations_and_snapshot() {
        let (_source_dir, source, _output_dir, _package, _key) = fixture_package(false);
        let first = acquire_mutation_lock(&source).unwrap();
        assert!(matches!(
            acquire_mutation_lock(&source),
            Err(Error::MigrationInProgress)
        ));
        let _ks_guard = crate::keystore::test_keystore_guard(&source.root().join("../ks-lock"));
        let vault = Vault::new(source.clone());
        let mk = crate::crypto::MasterKey::generate();
        let rec = crate::crypto::RecoveryKey::generate();
        assert!(matches!(
            vault.set_with_master(&mk, "blocked", SecretKind::Token, "value".into()),
            Err(Error::MigrationInProgress)
        ));
        assert!(matches!(
            vault.rm_with_master(&mk, "fixture/token"),
            Err(Error::MigrationInProgress)
        ));
        assert!(matches!(
            vault.change_password_v2("migration-test-password", &rec, "new-password"),
            Err(Error::MigrationInProgress)
        ));
        let profiles = ProfileStore::new(source.clone());
        assert!(matches!(
            profiles.set_config(ConfigProfileInput {
                name: "blocked".into(),
                data: json!({"enabled": true}),
                labels: vec![],
                description: None,
                via_machine: None,
                scope: None,
                expires_at: None,
            }),
            Err(Error::MigrationInProgress)
        ));
        drop(first);
        assert!(acquire_mutation_lock(&source).is_ok());
    }

    #[test]
    fn package_v2_roundtrip_after_removals_preserves_tombstones_and_machines_not_local_files() {
        use crate::machine::{LocalMachineIdentity, MachineStore};
        use crate::sync::SyncConfig;
        use crate::tombstone::{SyncItemKind, TombstoneStore};
        use crate::workspace::{WorkspaceMode, WorkspaceStore};

        let source_dir = tempdir().unwrap();
        let output_dir = tempdir().unwrap();
        let target_parent = tempdir().unwrap();
        let repo_dir = tempdir().unwrap();
        private_fs().ensure_private_dir(source_dir.path()).unwrap();
        private_fs().ensure_private_dir(output_dir.path()).unwrap();
        private_fs()
            .ensure_private_dir(target_parent.path())
            .unwrap();

        let source = SmPaths::from_root(source_dir.path().join("source"));
        let target = SmPaths::from_root(target_parent.path().join("target"));

        let _ks_guard = crate::keystore::test_keystore_guard(&source_dir.path().join("keystore"));
        let vault = Vault::new(source.clone());
        let outcome = vault
            .init_sharded("migrate-multi-machine-pw", "source-mac", None, None)
            .unwrap();
        let mk = outcome.master_key.clone();
        let recovery = crate::crypto::RecoveryKey::from_base32(&outcome.recovery_key).unwrap();

        // Populate local-only files (must NEVER be migrated).
        let local_id = LocalMachineIdentity::load(&source).unwrap();
        WorkspaceStore::new(source.clone())
            .add(
                "my-repo",
                repo_dir.path(),
                WorkspaceMode::WorkspaceDev,
                None,
            )
            .unwrap();
        let sync_cfg = SyncConfig {
            lan_enabled: true,
            ..SyncConfig::default()
        };
        sync_cfg.save(&source).unwrap();

        // Populate shared vault state: secrets, profiles, machines, and deletions (tombstones).
        vault
            .set_with_description_and_master(
                &mk,
                "keep/secret",
                SecretKind::Token,
                "keep-val".into(),
                Some("Surviving token".into()),
            )
            .unwrap();
        vault
            .set_with_master(
                &mk,
                "delete/secret",
                SecretKind::Password,
                "gone-val".into(),
            )
            .unwrap();
        vault.rm_with_master(&mk, "delete/secret").unwrap();

        let profiles = ProfileStore::new(source.clone());
        profiles
            .set_ssh(SshProfileInput {
                name: "keep-ssh".into(),
                host: "10.0.0.1".into(),
                port: 22,
                user: "ubuntu".into(),
                auth: ProfileAuth::Password {
                    secret: "keep/secret".into(),
                },
                jumps: vec![],
                options: SshOptions::default(),
                description: Some("Via office mac".into()),
                via_machine: Some("source-mac".into()),
                scope: None,
                expires_at: None,
            })
            .unwrap();
        profiles
            .set_config(ConfigProfileInput {
                name: "delete-cfg".into(),
                data: json!({"k": 1}),
                labels: vec![],
                description: None,
                via_machine: None,
                scope: None,
                expires_at: None,
            })
            .unwrap();
        profiles.delete("delete-cfg").unwrap();

        let machines = MachineStore::new(source.clone());
        let rec = local_id
            .to_machine_record(Some("Source laptop".into()), false)
            .unwrap();
        machines.upsert(rec).unwrap();

        let key = MigrationKey::generate();
        let package = output_dir.path().join("with-tombstones.smpkg");
        export_package(&source, &package, &key, ExportOptions::default()).unwrap();
        import_package(&package, &target, &key).unwrap();

        // Local-only files were NOT exported into target.
        assert!(!target.machine_file().exists());
        assert!(!target.workspaces_file().exists());
        assert!(!target.sync_config_file().exists());

        // Shared state (entries with description, profiles with via_machine, machines, tombstones) preserved.
        let imported_vault = Vault::new(target.clone());
        let imported_wrap: crate::crypto::MasterWrap =
            serde_json::from_slice(&fs::read(target.master_wrap()).unwrap()).unwrap();
        let imported_mk = imported_wrap
            .unlock_disaster("migrate-multi-machine-pw", &recovery)
            .unwrap()
            .master_key()
            .unwrap();
        assert_eq!(
            imported_vault
                .get_with_master(&imported_mk, "keep/secret")
                .unwrap()
                .value(),
            "keep-val"
        );
        let meta = imported_vault.describe("keep/secret").unwrap();
        assert_eq!(meta.description.as_deref(), Some("Surviving token"));
        assert!(matches!(
            imported_vault.get_with_master(&imported_mk, "delete/secret"),
            Err(Error::NotFound(_))
        ));

        let imported_profiles = ProfileStore::new(target.clone());
        let ssh = imported_profiles.get_ssh("keep-ssh").unwrap();
        assert_eq!(ssh.description.as_deref(), Some("Via office mac"));
        assert_eq!(ssh.via_machine.as_deref(), Some("source-mac"));

        let imported_machines = MachineStore::new(target.clone());
        assert_eq!(
            imported_machines.get("source-mac").unwrap().machine_id,
            local_id.machine_id
        );

        let imported_tombs = TombstoneStore::new(target).list().unwrap();
        assert_eq!(imported_tombs.len(), 2);
        assert!(imported_tombs
            .iter()
            .any(|t| t.kind == SyncItemKind::Secret && t.name == "delete/secret"));
        assert!(imported_tombs
            .iter()
            .any(|t| t.kind == SyncItemKind::Profile && t.name == "delete-cfg"));
    }

    #[test]
    fn single_file_cluster_join_roundtrip_syncs_bidirectionally_and_wipes_bootstrap() {
        use crate::sync::{
            export_sync_bundle, merge_sync_bundle, open_sync_bundle, seal_sync_bundle,
            HubSyncConfig, SyncConfig,
        };

        let source_dir = tempdir().unwrap();
        let output_dir = tempdir().unwrap();
        let target_parent = tempdir().unwrap();
        private_fs().ensure_private_dir(source_dir.path()).unwrap();
        private_fs().ensure_private_dir(output_dir.path()).unwrap();
        private_fs()
            .ensure_private_dir(target_parent.path())
            .unwrap();

        let source = SmPaths::from_root(source_dir.path().join("source"));
        let target = SmPaths::from_root(target_parent.path().join("target"));

        let _ks_guard = crate::keystore::test_keystore_guard(&source_dir.path().join("keystore"));
        let source_vault = Vault::new(source.clone());
        let password = "cluster-join-master-pw";
        let outcome = source_vault
            .init_sharded(password, "office-mac", None, None)
            .unwrap();
        let mk = outcome.master_key.clone();
        let recovery = crate::crypto::RecoveryKey::from_base32(&outcome.recovery_key).unwrap();
        source_vault
            .set_with_description_and_master(
                &mk,
                "prod/db",
                SecretKind::Password,
                "prod-db-secret-value".into(),
                Some("Shared DB password".into()),
            )
            .unwrap();

        let key = MigrationKey::generate();
        let join_pkg = output_dir.path().join("join.smpkg");

        // Remove machine.json temporarily to verify exporting before `machine init` fails cleanly.
        let machine_backup = fs::read(source.machine_file()).unwrap();
        fs::remove_file(source.machine_file()).unwrap();
        let err_no_machine =
            export_join_package(&source, &join_pkg, &key, ExportOptions::default()).unwrap_err();
        assert!(
            matches!(&err_no_machine, Error::NotFound(msg) if msg.contains("sm machine init")),
            "unexpected error: {err_no_machine:?}"
        );
        assert!(!join_pkg.exists());
        fs::write(source.machine_file(), machine_backup).unwrap();
        private_fs()
            .ensure_private_file(&source.machine_file())
            .unwrap();

        let source_id = LocalMachineIdentity::load(&source).unwrap();
        let source_machines = MachineStore::new(source.clone());
        source_machines
            .upsert(
                source_id
                    .to_machine_record(Some("Primary workstation".into()), true)
                    .unwrap(),
            )
            .unwrap();
        // Record a retired machine tombstone for `linux-worker` to verify join supersedes it.
        let old_worker = LocalMachineIdentity::for_cluster("linux-worker", &source_id.cluster_key)
            .unwrap()
            .to_machine_record(None, false)
            .unwrap();
        source_machines.upsert(old_worker).unwrap();
        source_machines.remove("linux-worker").unwrap();

        let source_sync_cfg = SyncConfig {
            auto_sync_on_change: false,
            lan_enabled: true,
            hub: HubSyncConfig {
                enabled: true,
                url: Some("hub.example.com:8443".into()),
                auth_token_secret: Some("hub/token".into()),
            },
            ..SyncConfig::default()
        };
        source_sync_cfg.save(&source).unwrap();

        // Debug representation of ClusterJoinBootstrap redacts cluster_key.
        let preview_bootstrap = ClusterJoinBootstrap::from_source_paths(&source, None).unwrap();
        let debug_str = format!("{preview_bootstrap:?}");
        assert!(!debug_str.contains(&source_id.cluster_key));
        assert!(debug_str.contains("[REDACTED]"));

        // Export join package and assert neither cluster_key nor secret plaintext appear on disk.
        export_join_package(&source, &join_pkg, &key, ExportOptions::default()).unwrap();
        let pkg_bytes = fs::read(&join_pkg).unwrap();
        for sentinel in [source_id.cluster_key.as_str(), "prod-db-secret-value"] {
            assert!(!pkg_bytes
                .windows(sentinel.len())
                .any(|w| w == sentinel.as_bytes()));
        }

        // Duplicate active machine name is rejected with zero target leftovers.
        let dup_target = SmPaths::from_root(target_parent.path().join("dup-target"));
        assert!(matches!(
            import_join_package(&join_pkg, &dup_target, &key, "office-mac", true, None),
            Err(Error::AlreadyExists(_))
        ));
        assert!(!dup_target.root().exists());

        // Single-step join succeeds (reusing formerly retired name `linux-worker`).
        let (_import_summary, new_record) = import_join_package(
            &join_pkg,
            &target,
            &key,
            "linux-worker",
            true,
            Some("Joined Linux worker".into()),
        )
        .unwrap();
        assert_eq!(new_record.name, "linux-worker");
        assert!(new_record.hub_enabled);
        assert_eq!(
            new_record.description.as_deref(),
            Some("Joined Linux worker")
        );
        assert!(new_record.revision > 2); // supersedes historical tombstone for "linux-worker"

        // `.cluster_join.json` MUST be wiped from target `vault/`.
        assert!(!target.root().join(archive::CLUSTER_JOIN_FILE).exists());
        assert!(!source.root().join(archive::CLUSTER_JOIN_FILE).exists());

        // Verify machine.json has identical cluster_key bytes and a fresh machine_id.
        let target_id = LocalMachineIdentity::load(&target).unwrap();
        assert_eq!(target_id.machine_id, new_record.machine_id);
        assert_ne!(target_id.machine_id, source_id.machine_id);
        assert_eq!(target_id.name, "linux-worker");
        assert_eq!(
            *target_id.cluster_key_bytes().unwrap(),
            *source_id.cluster_key_bytes().unwrap()
        );

        // Verify portable sync.json template was written cleanly.
        let target_sync_cfg = SyncConfig::load(&target).unwrap();
        assert!(!target_sync_cfg.auto_sync_on_change);
        assert!(target_sync_cfg.lan_enabled);
        assert!(target_sync_cfg.hub.enabled);
        assert_eq!(
            target_sync_cfg.hub.url.as_deref(),
            Some("hub.example.com:8443")
        );

        // Target vault reads all secrets via disaster_slot master key (device_capsule never exported).
        assert!(!target.device_capsule_file().exists());
        let target_vault = Vault::new(target.clone());
        let target_wrap: crate::crypto::MasterWrap =
            serde_json::from_slice(&fs::read(target.master_wrap()).unwrap()).unwrap();
        let target_mk = target_wrap
            .unlock_disaster(password, &recovery)
            .unwrap()
            .master_key()
            .unwrap();
        assert_eq!(
            target_vault
                .get_with_master(&target_mk, "prod/db")
                .unwrap()
                .value(),
            "prod-db-secret-value"
        );

        // Bidirectional sealed sync between source and newly joined target works out of the box!
        source_vault
            .set_with_master(&mk, "from/source", SecretKind::Token, "src-token".into())
            .unwrap();
        target_vault
            .set_with_master(
                &target_mk,
                "from/target",
                SecretKind::Token,
                "dst-token".into(),
            )
            .unwrap();

        let cluster_key = source_id.cluster_key_bytes().unwrap();
        let sealed_from_source =
            seal_sync_bundle(&export_sync_bundle(&source).unwrap(), &cluster_key).unwrap();
        let sealed_from_target =
            seal_sync_bundle(&export_sync_bundle(&target).unwrap(), &cluster_key).unwrap();

        merge_sync_bundle(
            &target,
            &open_sync_bundle(&sealed_from_source, &cluster_key).unwrap(),
        )
        .unwrap();
        merge_sync_bundle(
            &source,
            &open_sync_bundle(&sealed_from_target, &cluster_key).unwrap(),
        )
        .unwrap();

        assert_eq!(
            target_vault
                .get_with_master(&target_mk, "from/source")
                .unwrap()
                .value(),
            "src-token"
        );
        assert_eq!(
            source_vault
                .get_with_master(&mk, "from/target")
                .unwrap()
                .value(),
            "dst-token"
        );
        assert_eq!(
            source_machines.get("linux-worker").unwrap().machine_id,
            new_record.machine_id
        );

        // Verify `hub_enabled = false` disables hub sync in target's sync.json.
        let no_hub_target = SmPaths::from_root(target_parent.path().join("no-hub-target"));
        let (_sum, no_hub_rec) =
            import_join_package(&join_pkg, &no_hub_target, &key, "edge-box", false, None).unwrap();
        assert!(!no_hub_rec.hub_enabled);
        assert!(!SyncConfig::load(&no_hub_target).unwrap().hub.enabled);
        assert!(!no_hub_target
            .root()
            .join(archive::CLUSTER_JOIN_FILE)
            .exists());

        // Plain `import_package` on a join package MUST still wipe `vault/.cluster_join.json`.
        let plain_target = SmPaths::from_root(target_parent.path().join("plain-target"));
        import_package(&join_pkg, &plain_target, &key).unwrap();
        assert!(!plain_target
            .root()
            .join(archive::CLUSTER_JOIN_FILE)
            .exists());
        assert!(!plain_target.machine_file().exists());
        assert!(!plain_target.sync_config_file().exists());

        // Regular `export_package` (without join bootstrap) is rejected by `import_join_package`.
        let regular_pkg = output_dir.path().join("regular.smpkg");
        export_package(&source, &regular_pkg, &key, ExportOptions::default()).unwrap();
        let bad_target = SmPaths::from_root(target_parent.path().join("bad-target"));
        let err_missing_join =
            import_join_package(&regular_pkg, &bad_target, &key, "node-x", false, None)
                .unwrap_err();
        assert!(
            matches!(&err_missing_join, Error::InvalidInput(msg) if msg.contains("sm machine export-join")),
            "unexpected error: {err_missing_join:?}"
        );
        assert!(!bad_target.root().exists());
    }
}

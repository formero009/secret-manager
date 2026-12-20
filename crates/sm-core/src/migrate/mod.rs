//! Secure migration package v2.
//!
//! The public API deliberately hides archive, compression, envelope and
//! staging details. Callers provide paths, a migration key and high-level
//! options; this module owns all validation and publication ordering.

mod archive;
mod envelope;
mod install;
pub mod key;
mod legacy;

pub use key::MigrationKey;

use std::path::{Path, PathBuf};

use fs_err as fs;

use crate::error::{Error, Result};
use crate::paths::SmPaths;
use crate::platform::private_fs::{private_fs, PrivateLock};
use crate::session::Session;

pub const PACKAGE_FORMAT_VERSION: u32 = 2;
pub const VAULT_FORMAT_VERSION: u32 = crate::vault::FORMAT_VERSION;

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
    if !Session::is_unlocked(paths) {
        return Err(Error::Locked);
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

/// Import a package v2 into a new or empty target root. Legacy v1 packages are
/// recognized and rejected with an explicit conversion error.
pub fn import_package(src: &Path, target: &SmPaths, key: &MigrationKey) -> Result<ImportSummary> {
    install::validate_import_target(target)?;
    let _publication_lock = private_fs().acquire_lock(&target.publication_lock_file())?;
    // Re-check after taking the sibling lock so init/import cannot race.
    install::validate_import_target(target)?;

    if !is_regular_package_file(src)? {
        return Err(Error::UnsupportedPackage);
    }
    if looks_like_legacy_v1(src)? {
        return Err(Error::LegacyPackageRequiresConversion);
    }
    if !envelope::has_v2_magic(src)? {
        return Err(Error::UnsupportedPackage);
    }

    let stage = install::create_import_stage(target)?;
    let result = (|| -> Result<ImportSummary> {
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
        let warnings = archive::migration_warnings(stage.path());
        install::remove_payload_metadata(stage.path())?;
        install::publish_stage(stage.path(), target)?;
        Ok(ImportSummary {
            source_platform: header.source_platform,
            warnings,
        })
    })();

    result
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
/// mutation. A non-blocking lock failure is exposed as a stable migration
/// conflict rather than a platform-specific errno.
pub(crate) fn acquire_mutation_lock(paths: &SmPaths) -> Result<PrivateLock> {
    private_fs().ensure_private_dir(&paths.runtime_dir())?;
    private_fs()
        .acquire_lock(&paths.migration_lock_file())
        .map_err(|error| match error {
            Error::Io(io) if lock_is_busy(&io) => Error::MigrationInProgress,
            other => other,
        })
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
        private_fs().ensure_private_dir(source_dir.path()).unwrap();
        private_fs().ensure_private_dir(output_dir.path()).unwrap();
        let source = SmPaths::from_root(source_dir.path().join("source"));
        let vault = Vault::new(source.clone());
        vault.init("migration-test-password").unwrap();
        vault
            .set("fixture/token", SecretKind::Token, "fixture-value".into())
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
    fn package_v2_roundtrip_internal_stages() {
        let source_dir = tempdir().unwrap();
        let output_dir = tempdir().unwrap();
        let target_dir = tempdir().unwrap();
        private_fs().ensure_private_dir(source_dir.path()).unwrap();
        private_fs().ensure_private_dir(output_dir.path()).unwrap();
        private_fs().ensure_private_dir(target_dir.path()).unwrap();
        let source = SmPaths::from_root(source_dir.path().join("source"));
        let target = SmPaths::from_root(target_dir.path().join("target"));
        let vault = Vault::new(source.clone());
        vault.init("migration-test-password").unwrap();
        vault
            .set("fixture/token", SecretKind::Token, "fixture-value".into())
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
        let vault = Vault::new(source.clone());
        let recovery = vault.init("profile-roundtrip-password").unwrap();
        vault
            .set(
                "ssh/private-key",
                SecretKind::PrivateKey,
                "-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-key\n-----END OPENSSH PRIVATE KEY-----\n"
                    .into(),
            )
            .unwrap();
        vault
            .set("ssh/password", SecretKind::Password, "jump-password".into())
            .unwrap();
        vault
            .set("api/token", SecretKind::Token, "profile-token".into())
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
        assert!(!imported.is_unlocked());
        imported.unlock(&recovery).unwrap();
        assert_eq!(
            imported.get("ssh/private-key").unwrap().value(),
            "-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-key\n-----END OPENSSH PRIVATE KEY-----\n"
        );
        assert_eq!(
            imported.get("ssh/password").unwrap().value(),
            "jump-password"
        );
        assert_eq!(imported.get("api/token").unwrap().value(), "profile-token");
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
        Vault::new(initialized.clone())
            .init("already-there")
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
    fn migration_lock_serializes_mutations_and_snapshot() {
        let (_source_dir, source, _output_dir, _package, _key) = fixture_package(false);
        let first = acquire_mutation_lock(&source).unwrap();
        assert!(matches!(
            acquire_mutation_lock(&source),
            Err(Error::MigrationInProgress)
        ));
        let vault = Vault::new(source.clone());
        assert!(matches!(
            vault.set("blocked", SecretKind::Token, "value".into()),
            Err(Error::MigrationInProgress)
        ));
        assert!(matches!(
            vault.rm("fixture/token"),
            Err(Error::MigrationInProgress)
        ));
        assert!(matches!(
            vault.change_password("migration-test-password", "new-password"),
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
            }),
            Err(Error::MigrationInProgress)
        ));
        drop(first);
        assert!(acquire_mutation_lock(&source).is_ok());
    }

    #[test]
    fn package_v2_roundtrip_after_removals_preserves_tombstones_and_machines_not_local_files() {
        use crate::machine::{LocalMachineIdentity, MachineSshEndpoint, MachineStore};
        use crate::sync::{DirectSyncConfig, SyncConfig};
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

        let vault = Vault::new(source.clone());
        let recovery = vault.init("migrate-multi-machine-pw").unwrap();

        // Populate local-only files (must NEVER be migrated).
        let local_id = LocalMachineIdentity::init_cluster(&source, "source-mac").unwrap();
        WorkspaceStore::new(source.clone())
            .add(
                "my-repo",
                repo_dir.path(),
                WorkspaceMode::WorkspaceDev,
                None,
            )
            .unwrap();
        let sync_cfg = SyncConfig {
            direct: DirectSyncConfig {
                enabled: true,
                peers: vec!["peer-a".into()],
            },
            ..SyncConfig::default()
        };
        sync_cfg.save(&source).unwrap();

        // Populate shared vault state: secrets, profiles, machines, and deletions (tombstones).
        vault
            .set_with_description(
                "keep/secret",
                SecretKind::Token,
                "keep-val".into(),
                Some("Surviving token".into()),
            )
            .unwrap();
        vault
            .set("delete/secret", SecretKind::Password, "gone-val".into())
            .unwrap();
        vault.rm("delete/secret").unwrap();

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
            })
            .unwrap();
        profiles
            .set_config(ConfigProfileInput {
                name: "delete-cfg".into(),
                data: json!({"k": 1}),
                labels: vec![],
                description: None,
                via_machine: None,
            })
            .unwrap();
        profiles.delete("delete-cfg").unwrap();

        let machines = MachineStore::new(source.clone());
        let rec = local_id
            .to_machine_record(
                Some("Source laptop".into()),
                Some(MachineSshEndpoint {
                    host: "100.64.0.1".into(),
                    port: 22,
                    user: "dev".into(),
                    auth: Some(ProfileAuth::Password {
                        secret: "keep/secret".into(),
                    }),
                    jumps: vec![],
                    remote_sm_bin: None,
                }),
                false,
            )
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
        imported_vault.unlock(&recovery).unwrap();
        assert_eq!(
            imported_vault.get("keep/secret").unwrap().value(),
            "keep-val"
        );
        let meta = imported_vault.describe("keep/secret").unwrap();
        assert_eq!(meta.description.as_deref(), Some("Surviving token"));
        assert!(matches!(
            imported_vault.get("delete/secret"),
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
}

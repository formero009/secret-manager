//! Explicit legacy v1 conversion.

use fs_err as fs;
use serde::Deserialize;
use std::path::Path;

use crate::error::{Error, Result};
use crate::migrate::archive::{self, MAX_PACKAGE_BYTES};
use crate::migrate::envelope;
use crate::migrate::{ExportOptions, ExportSummary, MigrationKey};
use crate::paths::SmPaths;
use crate::platform::private_fs::private_fs;
use crate::vault::Vault;

#[derive(Debug, Deserialize)]
struct LegacyMarker {
    package: String,
    format_version: u32,
    #[allow(dead_code)]
    exported_at: String,
}

pub(crate) fn convert_v1(
    source: &Path,
    destination: &Path,
    destination_parent: &Path,
    credential: &str,
    key: &MigrationKey,
    options: ExportOptions,
) -> Result<ExportSummary> {
    let metadata = fs::symlink_metadata(source).map_err(|_| Error::UnsupportedPackage)?;
    if !metadata.file_type().is_file() || metadata.len() > MAX_PACKAGE_BYTES {
        return Err(Error::UnsupportedPackage);
    }

    let parent = source
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stage = private_fs().create_private_dir(parent, "sm-legacy-stage")?;
    let result = (|| -> Result<ExportSummary> {
        let _contents = archive::extract_legacy_gzip(source, stage.path())?;
        let marker: LegacyMarker = read_json(&stage.path().join("sm-migrate.json"))?;
        if marker.package != "sm-migrate" || marker.format_version != 1 {
            return Err(Error::UnsupportedPackage);
        }
        archive::validate_vault_snapshot(stage.path())?;

        // Verify every encrypted entry with the supplied original credential
        // in memory only (never writing runtime/session to disk).
        let wrap_bytes = fs::read(stage.path().join("vault/master.wrap"))?;
        let wrap: crate::crypto::MasterWrap =
            serde_json::from_slice(&wrap_bytes).map_err(|_| Error::UnsafeMigrationArchive)?;
        let master = wrap.unlock_auto(credential)?;
        let temporary = Vault::new(SmPaths::from_root(stage.path()));
        for entry in temporary.list()? {
            temporary.get_with_master(&master, &entry.name)?;
        }
        let runtime_dir = stage.path().join("runtime");
        if runtime_dir.exists() {
            private_fs().remove_private(&runtime_dir)?;
        }

        let snapshot = private_fs().create_private_dir(parent, "sm-convert-snapshot")?;
        archive::snapshot_vault(&SmPaths::from_root(stage.path()), snapshot.path(), options)?;
        let summary = envelope::write_v2_from_snapshot(
            snapshot.path(),
            destination_parent,
            destination,
            key,
            options,
        )?;
        drop(snapshot);
        Ok(summary)
    })();
    result
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    private_fs().validate_private_regular_file(path)?;
    let bytes = fs::read(path)?;
    serde_json::from_slice(&bytes).map_err(|_| Error::UnsafeMigrationArchive)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{
        ConfigProfileInput, ProfileAuth, ProfileStore, SshOptions, SshProfileInput,
    };
    use crate::types::SecretKind;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use serde_json::json;
    use std::io::{self, Write};
    use tar::{Builder, EntryType, Header};
    use tempfile::tempdir;

    fn append_file<W: Write>(
        builder: &mut Builder<W>,
        source: &Path,
        relative: &str,
    ) -> io::Result<()> {
        let bytes = fs::read(source)?;
        let mut header = Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o600);
        header.set_cksum();
        builder.append_data(&mut header, relative, bytes.as_slice())
    }

    fn append_tree<W: Write>(
        builder: &mut Builder<W>,
        source: &Path,
        relative: &str,
    ) -> io::Result<()> {
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Directory);
        header.set_size(0);
        header.set_mode(0o700);
        header.set_cksum();
        builder.append_data(&mut header, format!("{relative}/"), io::empty())?;

        let mut children = fs::read_dir(source)?.collect::<io::Result<Vec<_>>>()?;
        children.sort_by_key(|entry| entry.file_name());
        for child in children {
            let child_path = child.path();
            let name = child.file_name().to_string_lossy().into_owned();
            let child_relative = format!("{relative}/{name}");
            if child_path.is_dir() {
                append_tree(builder, &child_path, &child_relative)?;
            } else {
                append_file(builder, &child_path, &child_relative)?;
            }
        }
        Ok(())
    }

    fn write_legacy_fixture(source: &SmPaths, destination: &Path) {
        let file = fs::File::create(destination).unwrap();
        let encoder = GzEncoder::new(file, Compression::default());
        let mut builder = Builder::new(encoder);
        let marker = serde_json::json!({
            "package": "sm-migrate",
            "format_version": 1,
            "exported_at": "2026-08-18T00:00:00Z"
        });
        let marker_bytes = serde_json::to_vec(&marker).unwrap();
        let mut marker_header = Header::new_gnu();
        marker_header.set_size(marker_bytes.len() as u64);
        marker_header.set_mode(0o600);
        marker_header.set_cksum();
        builder
            .append_data(
                &mut marker_header,
                "sm-migrate.json",
                marker_bytes.as_slice(),
            )
            .unwrap();

        for relative in [
            "config.toml",
            "vault/manifest.json",
            "vault/master.wrap",
            "vault/policy.json",
        ] {
            append_file(&mut builder, &source.root().join(relative), relative).unwrap();
        }
        append_tree(&mut builder, &source.entries_dir(), "vault/entries").unwrap();
        if source.profiles_dir().is_dir() {
            append_tree(&mut builder, &source.profiles_dir(), "vault/profiles").unwrap();
        }
        let encoder = builder.into_inner().unwrap();
        encoder.finish().unwrap();
    }

    #[test]
    fn convert_v1_roundtrip_preserves_vault_and_does_not_modify_source() {
        let source_parent = tempdir().unwrap();
        let output_parent = tempdir().unwrap();
        let target_parent = tempdir().unwrap();
        private_fs()
            .ensure_private_dir(source_parent.path())
            .unwrap();
        private_fs()
            .ensure_private_dir(output_parent.path())
            .unwrap();
        private_fs()
            .ensure_private_dir(target_parent.path())
            .unwrap();

        let source = SmPaths::from_root(source_parent.path().join("source"));
        let ks_dir = source_parent.path().join("keystore");
        let _ks_guard = crate::keystore::test_keystore_guard(&ks_dir);
        let source_vault = Vault::new(source.clone());
        let outcome = source_vault
            .init_sharded("legacy-password", "legacy-node", None, None)
            .unwrap();
        let mk = outcome.master_key.clone();
        let recovery = crate::crypto::RecoveryKey::from_base32(&outcome.recovery_key).unwrap();
        // Rewrite master.wrap as legacy v1 format so convert_v1 exercises genuine v1 migration.
        let legacy_wrap =
            crate::crypto::MasterWrap::create(&mk, "legacy-password", &recovery).unwrap();
        fs::write(
            source.master_wrap(),
            serde_json::to_vec_pretty(&legacy_wrap).unwrap(),
        )
        .unwrap();
        private_fs()
            .ensure_private_file(&source.master_wrap())
            .unwrap();
        source_vault
            .set_with_master(
                &mk,
                "ssh/prod",
                SecretKind::Password,
                "legacy-password-secret".into(),
            )
            .unwrap();
        source_vault
            .set_with_master(
                &mk,
                "ssh/key",
                SecretKind::PrivateKey,
                "-----BEGIN OPENSSH PRIVATE KEY-----\nlegacy\n-----END OPENSSH PRIVATE KEY-----\n"
                    .into(),
            )
            .unwrap();
        source_vault
            .set_with_master(&mk, "api/token", SecretKind::Token, "legacy-token".into())
            .unwrap();
        let profiles = ProfileStore::new(source.clone());
        profiles
            .set_ssh(SshProfileInput {
                name: "prod".into(),
                host: "target.example".into(),
                port: 2222,
                user: "deploy".into(),
                auth: ProfileAuth::PrivateKey {
                    secret: "ssh/key".into(),
                },
                jumps: vec![crate::profile::JumpHop {
                    host: "jump.example".into(),
                    port: 22,
                    user: "jump".into(),
                    auth: ProfileAuth::Password {
                        secret: "ssh/prod".into(),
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
                labels: vec!["migration".into()],
                description: None,
                via_machine: None,
                scope: None,
                expires_at: None,
            })
            .unwrap();

        let legacy = source_parent.path().join("legacy.tgz");
        write_legacy_fixture(&source, &legacy);
        let source_before = fs::read(&legacy).unwrap();
        let target = SmPaths::from_root(target_parent.path().join("target"));
        assert!(matches!(
            crate::migrate::import_package(&legacy, &target, &MigrationKey::generate()),
            Err(Error::LegacyPackageRequiresConversion)
        ));
        assert!(!target.root().exists());

        let wrong_destination = output_parent.path().join("wrong.smpkg");
        assert!(matches!(
            convert_v1(
                &legacy,
                &wrong_destination,
                output_parent.path(),
                "wrong-password",
                &MigrationKey::generate(),
                ExportOptions::default(),
            ),
            Err(Error::UnlockFailed)
        ));
        assert!(!wrong_destination.exists());

        let destination = output_parent.path().join("converted.smpkg");
        let migration_key = MigrationKey::generate();
        convert_v1(
            &legacy,
            &destination,
            output_parent.path(),
            "legacy-password",
            &migration_key,
            ExportOptions::default(),
        )
        .unwrap();
        assert_eq!(fs::read(&legacy).unwrap(), source_before);
        assert_eq!(&fs::read(&destination).unwrap()[..8], b"SMMIGR2\0");
        assert!(!source_parent
            .path()
            .read_dir()
            .unwrap()
            .flatten()
            .any(|entry| entry
                .file_name()
                .to_string_lossy()
                .starts_with("sm-legacy-stage-")
                || entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("sm-convert-snapshot-")));

        crate::migrate::import_package(&destination, &target, &migration_key).unwrap();
        let imported = Vault::new(target.clone());
        let imported_wrap: crate::crypto::MasterWrap =
            serde_json::from_slice(&fs::read(target.master_wrap()).unwrap()).unwrap();
        let imported_mk = imported_wrap.unlock_with_recovery(&recovery).unwrap();
        assert_eq!(
            imported
                .get_with_master(&imported_mk, "ssh/prod")
                .unwrap()
                .value(),
            "legacy-password-secret"
        );
        assert_eq!(
            imported
                .get_with_master(&imported_mk, "ssh/key")
                .unwrap()
                .value(),
            "-----BEGIN OPENSSH PRIVATE KEY-----\nlegacy\n-----END OPENSSH PRIVATE KEY-----\n"
        );
        assert_eq!(
            imported
                .get_with_master(&imported_mk, "api/token")
                .unwrap()
                .value(),
            "legacy-token"
        );

        let imported_profiles = ProfileStore::new(target);
        let ssh = imported_profiles.get_ssh("prod").unwrap();
        assert_eq!(ssh.port, 2222);
        assert_eq!(ssh.jumps.len(), 1);
        assert_eq!(ssh.jumps[0].auth.secret_ref(), "ssh/prod");
        let config = imported_profiles.get("service").unwrap();
        assert!(config.all_secret_refs().contains(&"api/token".to_string()));
    }
}

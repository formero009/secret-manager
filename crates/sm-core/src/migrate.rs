//! Vault export / import (tar.gz). Excludes `runtime/` (socket, session, tokens, pid).

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use fs_err as fs;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use tar::{Builder, EntryType, Header};

use crate::error::{Error, Result};
use crate::paths::SmPaths;
use crate::platform::private_fs;
use crate::vault::{Manifest, FORMAT_VERSION};

/// Marker written into the archive root for package identification.
pub const MIGRATE_MARKER: &str = "sm-migrate.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrateManifest {
    pub package: String,
    pub format_version: u32,
    pub exported_at: String,
}

impl MigrateManifest {
    pub fn new(format_version: u32) -> Self {
        Self {
            package: "sm-migrate".into(),
            format_version,
            exported_at: chrono::Utc::now().to_rfc3339(),
        }
    }
}

/// Paths packed into the archive (relative to SM_HOME). Runtime is never included.
const EXPORT_PATHS: &[&str] = &[
    "config.toml",
    "vault/manifest.json",
    "vault/master.wrap",
    "vault/policy.json",
    "vault/audit.log",
    "vault/entries",
    "vault/profiles",
];

/// Export vault data to a `.tgz` archive at `dest`.
///
/// Includes: `config.toml`, `vault/` (manifest, master.wrap, entries, profiles, policy, audit).
/// Excludes: `runtime/` (session, socket, tokens, pid).
pub fn export_vault(paths: &SmPaths, dest: &Path) -> Result<()> {
    if !paths.is_initialized() {
        return Err(Error::NotInitialized);
    }
    if dest.exists() {
        return Err(Error::InvalidInput(format!(
            "export destination already exists: {}",
            dest.display()
        )));
    }
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let format_version = read_format_version(paths)?;
    let file = fs::File::create(dest)?;
    let enc = GzEncoder::new(file, Compression::default());
    let mut archive = Builder::new(enc);

    let marker = MigrateManifest::new(format_version);
    let marker_bytes = serde_json::to_vec_pretty(&marker)
        .map_err(|e| Error::Internal(format!("migrate marker encode: {e}")))?;
    append_bytes(&mut archive, MIGRATE_MARKER, &marker_bytes)?;

    for rel in EXPORT_PATHS {
        let src = paths.root().join(rel);
        if !src.exists() {
            continue;
        }
        if src.is_dir() {
            append_dir(&mut archive, &src, rel)?;
        } else if src.is_file() {
            append_file(&mut archive, &src, rel)?;
        }
    }

    // Finish archive and gzip.
    let enc = archive
        .into_inner()
        .map_err(|e| Error::Io(std::io::Error::other(format!("tar finish: {e}"))))?;
    enc.finish()
        .map_err(|e| Error::Io(std::io::Error::other(format!("gzip finish: {e}"))))?;
    Ok(())
}

/// Import a migrate package into `paths`. Destination must not already be initialized.
///
/// After import the vault is locked (no session). Caller should `unlock`.
pub fn import_vault(paths: &SmPaths, src: &Path) -> Result<()> {
    if !src.is_file() {
        return Err(Error::InvalidInput(format!(
            "import path is not a file: {}",
            src.display()
        )));
    }

    // Init and import publish the same root.  Hold the sibling publication
    // lock from the initial target check through the final re-check and
    // atomic install so a concurrent init cannot win between those steps.
    let _publication_lock = private_fs().acquire_lock(&paths.publication_lock_file())?;
    validate_import_target(paths)?;

    let file = fs::File::open(src)?;
    let dec = GzDecoder::new(file);
    let mut archive = tar::Archive::new(dec);

    // Stage into a random private sibling directory. The RAII handle owns
    // cleanup, so an unrelated pre-existing directory is never removed.
    let parent = paths
        .root()
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stage_handle = private_fs().create_private_dir(parent, "sm-import-stage")?;
    let stage = stage_handle.path().to_path_buf();

    let result = (|| -> Result<()> {
        let mut found_marker = false;
        let mut package_format: Option<u32> = None;

        for entry in archive
            .entries()
            .map_err(|e| Error::InvalidInput(format!("invalid migrate archive: {e}")))?
        {
            let mut entry =
                entry.map_err(|e| Error::InvalidInput(format!("invalid migrate entry: {e}")))?;
            let path = entry
                .path()
                .map_err(|e| Error::InvalidInput(format!("bad entry path: {e}")))?
                .into_owned();

            let rel = normalize_archive_path(&path)?;
            if rel.as_os_str().is_empty() {
                continue;
            }

            // Reject absolute / parent escapes.
            if rel
                .components()
                .any(|c| matches!(c, Component::RootDir | Component::ParentDir))
            {
                return Err(Error::InvalidInput(format!(
                    "unsafe path in archive: {}",
                    path.display()
                )));
            }

            // Never restore runtime from a malicious package.
            if rel.starts_with("runtime") {
                continue;
            }

            let dest = stage.join(&rel);
            let header = entry.header().clone();
            match header.entry_type() {
                EntryType::Directory => {
                    fs::create_dir_all(&dest)?;
                }
                EntryType::Regular | EntryType::Continuous => {
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let mut out = fs::File::create(&dest)?;
                    std::io::copy(&mut entry, &mut out)?;
                    private_fs().ensure_private_file(&dest)?;
                    if rel.as_os_str() == MIGRATE_MARKER {
                        found_marker = true;
                        let data = fs::read(&dest)?;
                        let m: MigrateManifest = serde_json::from_slice(&data).map_err(|e| {
                            Error::InvalidInput(format!("invalid sm-migrate.json: {e}"))
                        })?;
                        if m.package != "sm-migrate" {
                            return Err(Error::InvalidInput(format!(
                                "unknown package marker: {}",
                                m.package
                            )));
                        }
                        package_format = Some(m.format_version);
                    }
                }
                other => {
                    // Skip links / specials for safety.
                    let _ = other;
                }
            }
        }

        if !found_marker {
            return Err(Error::InvalidInput(
                "not a valid sm migrate package (missing sm-migrate.json)".into(),
            ));
        }
        let fmt = package_format.unwrap_or(0);
        if fmt != FORMAT_VERSION {
            return Err(Error::InvalidInput(format!(
                "unsupported migrate format_version {fmt} (supported: {FORMAT_VERSION})"
            )));
        }

        // Require core vault files in the staged tree.
        let staged_manifest = stage.join("vault/manifest.json");
        let staged_wrap = stage.join("vault/master.wrap");
        if !staged_manifest.is_file() || !staged_wrap.is_file() {
            return Err(Error::InvalidInput(
                "migrate package missing vault/manifest.json or vault/master.wrap".into(),
            ));
        }

        // Cross-check vault manifest format_version.
        let vault_manifest: Manifest = {
            let data = fs::read(&staged_manifest)?;
            serde_json::from_slice(&data).map_err(|e| {
                Error::InvalidInput(format!("corrupt vault/manifest.json in package: {e}"))
            })?
        };
        if vault_manifest.format_version != FORMAT_VERSION {
            return Err(Error::InvalidInput(format!(
                "unsupported vault format_version {} (supported: {FORMAT_VERSION})",
                vault_manifest.format_version
            )));
        }

        // Tighten the complete staged tree before the atomic directory install.
        let cfg = stage.join("config.toml");
        if cfg.is_file() {
            set_file_private(&cfg)?;
        }
        let vault_src = stage.join("vault");
        if !vault_src.is_dir() {
            return Err(Error::InvalidInput(
                "migrate package missing vault directory".into(),
            ));
        }
        set_dir_private(&vault_src)?;
        for dir in [stage.join("vault/entries"), stage.join("vault/profiles")] {
            if dir.is_dir() {
                set_dir_private(&dir)?;
            }
        }
        for f in [
            stage.join("vault/manifest.json"),
            stage.join("vault/master.wrap"),
            stage.join("vault/policy.json"),
            stage.join("vault/audit.log"),
        ] {
            if f.is_file() {
                set_file_private(&f)?;
            }
        }
        // Tighten entry blobs.
        let entries = stage.join("vault/entries");
        if entries.is_dir() {
            for ent in fs::read_dir(&entries)? {
                let ent = ent?;
                if ent.path().is_file() {
                    set_file_private(&ent.path())?;
                }
            }
        }
        let profiles = stage.join("vault/profiles");
        if profiles.is_dir() {
            for ent in fs::read_dir(&profiles)? {
                let ent = ent?;
                if ent.path().is_file() {
                    set_file_private(&ent.path())?;
                }
            }
        }

        // Ensure runtime exists empty (no imported session/socket).
        set_dir_private(&stage.join("runtime"))?;

        // The marker identifies the package, not the live vault.
        let marker_staged = stage.join(MIGRATE_MARKER);
        if marker_staged.exists() {
            private_fs().remove_private(&marker_staged)?;
        }

        // Re-check core/non-empty state at the point of publication.  The
        // atomic install also rejects a target that changed since the first
        // check, so no import can overwrite a newly populated directory.
        if paths.has_core_files() {
            return Err(Error::AlreadyInitialized);
        }
        private_fs().atomic_install_dir(&stage, paths.root())?;

        Ok(())
    })();

    result?;

    if !paths.is_initialized() {
        return Err(Error::Internal(
            "import completed but vault does not look initialized".into(),
        ));
    }
    Ok(())
}

fn read_format_version(paths: &SmPaths) -> Result<u32> {
    let data = fs::read(paths.manifest())?;
    let m: Manifest = serde_json::from_slice(&data)
        .map_err(|e| Error::Internal(format!("manifest decode: {e}")))?;
    Ok(m.format_version)
}

fn validate_import_target(paths: &SmPaths) -> Result<()> {
    // Existence is intentionally independent from the security check: an
    // incomplete or insecure vault is still a target that must not be
    // replaced.
    if paths.has_core_files() {
        return Err(Error::AlreadyInitialized);
    }
    match fs::symlink_metadata(paths.root()) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(Error::InvalidInput(
                    "import target is not a directory".into(),
                ));
            }
            private_fs().validate_private_dir(paths.root())?;
            if fs::read_dir(paths.root())?.next().is_some() {
                return Err(Error::InvalidInput("import target is not empty".into()));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn normalize_archive_path(path: &Path) -> Result<PathBuf> {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::Normal(s) => out.push(s),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(Error::InvalidInput("archive path contains '..'".into()));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(Error::InvalidInput("archive path must be relative".into()));
            }
        }
    }
    Ok(out)
}

fn append_bytes<W: Write>(archive: &mut Builder<W>, name: &str, data: &[u8]) -> Result<()> {
    let mut header = Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o600);
    header.set_cksum();
    archive
        .append_data(&mut header, name, data)
        .map_err(|e| Error::Io(std::io::Error::other(format!("tar append: {e}"))))?;
    Ok(())
}

fn append_file<W: Write>(archive: &mut Builder<W>, src: &Path, rel: &str) -> Result<()> {
    let mut f = fs::File::open(src)?;
    let mut data = Vec::new();
    f.read_to_end(&mut data)?;
    let mode = 0o600;
    let mut header = Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(mode);
    header.set_cksum();
    archive
        .append_data(&mut header, rel, data.as_slice())
        .map_err(|e| Error::Io(std::io::Error::other(format!("tar append file: {e}"))))?;
    Ok(())
}

fn append_dir<W: Write>(archive: &mut Builder<W>, dir: &Path, rel: &str) -> Result<()> {
    // Directory entry
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Directory);
    header.set_size(0);
    header.set_mode(0o700);
    header.set_cksum();
    let dir_name = format!("{rel}/");
    archive
        .append_data(&mut header, dir_name.as_str(), std::io::empty())
        .map_err(|e| Error::Io(std::io::Error::other(format!("tar append dir: {e}"))))?;

    for ent in fs::read_dir(dir)? {
        let ent = ent?;
        let path = ent.path();
        let name = ent.file_name();
        let child_rel = format!("{rel}/{}", name.to_string_lossy());
        if path.is_dir() {
            append_dir(archive, &path, &child_rel)?;
        } else if path.is_file() {
            append_file(archive, &path, &child_rel)?;
        }
    }
    Ok(())
}

fn set_dir_private(path: &Path) -> Result<()> {
    private_fs().ensure_private_dir(path)
}

fn set_file_private(path: &Path) -> Result<()> {
    private_fs().ensure_private_file(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SecretKind;
    use crate::vault::Vault;
    use std::process::Command;
    use std::thread;
    use std::time::Duration;
    use tempfile::tempdir;

    #[test]
    fn export_import_roundtrip_excludes_runtime() {
        let a = tempdir().unwrap();
        let b = tempdir().unwrap();
        private_fs().ensure_private_dir(b.path()).unwrap();
        let va = Vault::new(SmPaths::from_root(a.path()));
        va.init("migrate-pass").unwrap();
        va.set("ssh/prod", SecretKind::Password, "hunter2".into())
            .unwrap();
        va.set("api/tok", SecretKind::Token, "tok_xyz".into())
            .unwrap();

        // Touch runtime files that must not appear in export.
        fs::write(va.paths().socket_path(), b"fake-sock").unwrap();
        fs::write(va.paths().human_token_file(), b"token").unwrap();
        assert!(va.paths().session_file().is_file());

        let pack = a.path().join("backup.tgz");
        export_vault(va.paths(), &pack).unwrap();

        // Inspect archive: no runtime paths.
        {
            let f = fs::File::open(&pack).unwrap();
            let dec = GzDecoder::new(f);
            let mut ar = tar::Archive::new(dec);
            for e in ar.entries().unwrap() {
                let e = e.unwrap();
                let p = e.path().unwrap().to_string_lossy().to_string();
                assert!(!p.contains("runtime"), "archive has runtime path: {p}");
                assert!(!p.contains("session"), "archive has session: {p}");
                assert!(!p.contains("smd.sock"), "archive has socket: {p}");
            }
        }

        let vb = Vault::new(SmPaths::from_root(b.path()));
        import_vault(vb.paths(), &pack).unwrap();
        assert!(vb.is_initialized());
        assert!(!vb.is_unlocked());
        // No runtime secrets imported.
        assert!(!vb.paths().session_file().is_file());
        assert!(!vb.paths().socket_path().is_file());

        vb.unlock("migrate-pass").unwrap();
        assert_eq!(vb.get("ssh/prod").unwrap().value(), "hunter2");
        assert_eq!(vb.get("api/tok").unwrap().value(), "tok_xyz");
        let list = vb.list().unwrap();
        assert_eq!(list.len(), 2);
    }

    #[test]
    fn import_rejects_bad_package() {
        let dir = tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path().join("home"));
        let bad = dir.path().join("bad.tgz");
        // Empty gzip is invalid.
        fs::write(&bad, b"not-a-tarball").unwrap();
        assert!(import_vault(&paths, &bad).is_err());

        // Valid gzip tar without marker.
        {
            let f = fs::File::create(&bad).unwrap();
            let enc = GzEncoder::new(f, Compression::default());
            let mut ar = Builder::new(enc);
            let mut header = Header::new_gnu();
            header.set_size(3);
            header.set_mode(0o600);
            header.set_cksum();
            ar.append_data(&mut header, "readme.txt", b"hi\n".as_slice())
                .unwrap();
            let enc = ar.into_inner().unwrap();
            enc.finish().unwrap();
        }
        assert!(import_vault(&paths, &bad).is_err());
    }

    #[test]
    fn import_fails_if_already_initialized() {
        let a = tempdir().unwrap();
        let va = Vault::new(SmPaths::from_root(a.path()));
        va.init("pw").unwrap();
        let pack = a.path().join("b.tgz");
        export_vault(va.paths(), &pack).unwrap();
        assert!(matches!(
            import_vault(va.paths(), &pack),
            Err(Error::AlreadyInitialized)
        ));
    }

    #[test]
    fn import_rejects_permission_abnormal_core_without_rewriting_it() {
        let source = tempdir().unwrap();
        let destination = tempdir().unwrap();
        private_fs().ensure_private_dir(destination.path()).unwrap();
        let source_vault = Vault::new(SmPaths::from_root(source.path()));
        source_vault.init("migrate-pass").unwrap();
        let package = source.path().join("backup.tgz");
        export_vault(source_vault.paths(), &package).unwrap();

        let target = SmPaths::from_root(destination.path());
        private_fs()
            .ensure_private_dir(&target.vault_dir())
            .unwrap();
        let original = b"pre-existing insecure manifest";
        fs::write(target.manifest(), original).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(target.manifest(), std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        assert!(matches!(
            import_vault(&target, &package),
            Err(Error::AlreadyInitialized)
        ));
        assert_eq!(fs::read(target.manifest()).unwrap(), original);
        assert!(!target.master_wrap().exists());
    }

    #[cfg(unix)]
    #[test]
    fn import_rejects_permission_abnormal_vault_without_rewriting_it() {
        use std::os::unix::fs::PermissionsExt;

        let source = tempdir().unwrap();
        let destination = tempdir().unwrap();
        private_fs().ensure_private_dir(destination.path()).unwrap();
        let source_vault = Vault::new(SmPaths::from_root(source.path()));
        source_vault.init("migrate-pass").unwrap();
        let package = source.path().join("backup.tgz");
        export_vault(source_vault.paths(), &package).unwrap();

        let target = SmPaths::from_root(destination.path());
        fs::set_permissions(target.root(), std::fs::Permissions::from_mode(0o755)).unwrap();

        assert!(matches!(
            import_vault(&target, &package),
            Err(Error::InvalidInput(message))
                if message.contains("private directory permissions are too broad")
        ));
        assert_eq!(
            fs::metadata(target.root()).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(!target.manifest().exists());
    }

    #[test]
    fn import_rejects_incomplete_core_without_rewriting_it() {
        let source = tempdir().unwrap();
        let destination = tempdir().unwrap();
        private_fs().ensure_private_dir(destination.path()).unwrap();
        let source_vault = Vault::new(SmPaths::from_root(source.path()));
        source_vault.init("migrate-pass").unwrap();
        let package = source.path().join("backup.tgz");
        export_vault(source_vault.paths(), &package).unwrap();

        let target = SmPaths::from_root(destination.path());
        private_fs()
            .ensure_private_dir(&target.vault_dir())
            .unwrap();
        let original = b"pre-existing incomplete master wrap";
        fs::write(target.master_wrap(), original).unwrap();

        assert!(matches!(
            import_vault(&target, &package),
            Err(Error::AlreadyInitialized)
        ));
        assert_eq!(fs::read(target.master_wrap()).unwrap(), original);
        assert!(!target.manifest().exists());
    }

    #[test]
    fn import_rejects_non_empty_target_without_rewriting_it() {
        let source = tempdir().unwrap();
        let destination = tempdir().unwrap();
        private_fs().ensure_private_dir(destination.path()).unwrap();
        let source_vault = Vault::new(SmPaths::from_root(source.path()));
        source_vault.init("migrate-pass").unwrap();
        let package = source.path().join("backup.tgz");
        export_vault(source_vault.paths(), &package).unwrap();

        let target = SmPaths::from_root(destination.path());
        let sentinel = target.root().join("keep.me");
        fs::write(&sentinel, b"unrelated target data").unwrap();

        assert!(matches!(
            import_vault(&target, &package),
            Err(Error::InvalidInput(message)) if message == "import target is not empty"
        ));
        assert_eq!(fs::read(&sentinel).unwrap(), b"unrelated target data");
        assert!(!target.manifest().exists());
    }

    #[test]
    fn import_does_not_delete_unowned_fixed_stage_directory() {
        let source = tempdir().unwrap();
        let destination = tempdir().unwrap();
        private_fs().ensure_private_dir(destination.path()).unwrap();
        let source_vault = Vault::new(SmPaths::from_root(source.path()));
        source_vault.init("migrate-pass").unwrap();
        let package = source.path().join("backup.tgz");
        export_vault(source_vault.paths(), &package).unwrap();

        let fixed_stage = destination.path().with_extension("sm-import-stage");
        fs::create_dir_all(&fixed_stage).unwrap();
        let sentinel = fixed_stage.join("do-not-delete");
        fs::write(&sentinel, b"unowned").unwrap();

        import_vault(&SmPaths::from_root(destination.path()), &package).unwrap();
        assert_eq!(fs::read(&sentinel).unwrap(), b"unowned");
    }

    #[test]
    fn concurrent_init_and_import_have_one_publication_winner() {
        let source = tempdir().unwrap();
        let source_vault = Vault::new(SmPaths::from_root(source.path().join("source")));
        source_vault.init("import-pass").unwrap();
        source_vault
            .set("imported", SecretKind::Token, "imported-value".into())
            .unwrap();
        let package = source.path().join("backup.tgz");
        export_vault(source_vault.paths(), &package).unwrap();

        let target_parent = tempdir().unwrap();
        let target = target_parent.path().join("target");
        let gate = target_parent.path().join("start");
        let init_result = target_parent.path().join("init-result");
        let import_result = target_parent.path().join("import-result");
        let exe = std::env::current_exe().unwrap();

        let mut init_worker = Command::new(&exe)
            .args(["--exact", "vault::tests::init_worker", "--nocapture"])
            .env("SM_TEST_INIT_ROOT", &target)
            .env("SM_TEST_INIT_GATE", &gate)
            .env("SM_TEST_INIT_RESULT", &init_result)
            .spawn()
            .unwrap();
        let mut import_worker = Command::new(&exe)
            .args(["--exact", "migrate::tests::import_worker", "--nocapture"])
            .env("SM_TEST_IMPORT_ROOT", &target)
            .env("SM_TEST_IMPORT_PACKAGE", &package)
            .env("SM_TEST_IMPORT_GATE", &gate)
            .env("SM_TEST_IMPORT_RESULT", &import_result)
            .spawn()
            .unwrap();

        thread::sleep(Duration::from_millis(50));
        fs::write(&gate, b"start").unwrap();

        assert!(init_worker.wait().unwrap().success());
        assert!(import_worker.wait().unwrap().success());

        let init_outcome = fs::read_to_string(&init_result).unwrap();
        let import_outcome = fs::read_to_string(&import_result).unwrap();
        assert_eq!(
            [init_outcome.trim(), import_outcome.trim()]
                .iter()
                .filter(|outcome| **outcome == "ok")
                .count(),
            1,
            "init={init_outcome:?}, import={import_outcome:?}"
        );
        assert!(
            matches!(init_outcome.trim(), "ok" | "already" | "locked")
                && matches!(import_outcome.trim(), "ok" | "already" | "locked"),
            "init={init_outcome:?}, import={import_outcome:?}"
        );

        let target_paths = SmPaths::from_root(&target);
        assert!(target_paths.is_initialized());
        if import_outcome.trim() == "ok" {
            assert_eq!(
                fs::read(target_paths.manifest()).unwrap(),
                fs::read(source_vault.paths().manifest()).unwrap()
            );
            let imported = Vault::new(target_paths.clone());
            imported.unlock("import-pass").unwrap();
            assert_eq!(imported.get("imported").unwrap().value(), "imported-value");
        } else {
            let initialized = Vault::new(target_paths);
            initialized.unlock("parallel-init").unwrap();
            assert!(initialized.list().unwrap().is_empty());
        }
    }

    #[test]
    fn import_worker() {
        let (Ok(root), Ok(package), Ok(gate), Ok(result)) = (
            std::env::var("SM_TEST_IMPORT_ROOT"),
            std::env::var("SM_TEST_IMPORT_PACKAGE"),
            std::env::var("SM_TEST_IMPORT_GATE"),
            std::env::var("SM_TEST_IMPORT_RESULT"),
        ) else {
            return;
        };

        while !std::path::Path::new(&gate).exists() {
            thread::sleep(Duration::from_millis(1));
        }
        let outcome = match import_vault(&SmPaths::from_root(root), Path::new(&package)) {
            Ok(()) => "ok",
            Err(Error::AlreadyInitialized) => "already",
            Err(Error::Io(_)) => "locked",
            Err(_) => "other",
        };
        fs::write(result, outcome).unwrap();
    }
}

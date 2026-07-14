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
            append_dir(&mut archive, paths.root(), &src, rel)?;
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
    if paths.is_initialized() {
        return Err(Error::AlreadyInitialized);
    }
    if !src.is_file() {
        return Err(Error::InvalidInput(format!(
            "import path is not a file: {}",
            src.display()
        )));
    }

    let file = fs::File::open(src)?;
    let dec = GzDecoder::new(file);
    let mut archive = tar::Archive::new(dec);

    // Stage into a temp dir under the destination parent, then move into place.
    let stage = paths.root().with_extension("sm-import-stage");
    if stage.exists() {
        fs::remove_dir_all(&stage)?;
    }
    fs::create_dir_all(&stage)?;

    let result = (|| -> Result<()> {
        let mut found_marker = false;
        let mut package_format: Option<u32> = None;

        for entry in archive
            .entries()
            .map_err(|e| Error::InvalidInput(format!("invalid migrate archive: {e}")))?
        {
            let mut entry = entry
                .map_err(|e| Error::InvalidInput(format!("invalid migrate entry: {e}")))?;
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
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let mode = header.mode().unwrap_or(0o600) & 0o777;
                        let mode = if mode == 0 { 0o600 } else { mode };
                        let mut perms = out.metadata()?.permissions();
                        perms.set_mode(mode);
                        fs::set_permissions(&dest, perms)?;
                    }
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

        // Move staged content into SM_HOME.
        fs::create_dir_all(paths.root())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(paths.root())?.permissions();
            perms.set_mode(0o700);
            fs::set_permissions(paths.root(), perms)?;
        }

        // config.toml
        let cfg = stage.join("config.toml");
        if cfg.is_file() {
            fs::copy(&cfg, paths.config_toml())?;
            set_file_private(&paths.config_toml())?;
        }

        // vault tree
        let vault_src = stage.join("vault");
        let vault_dst = paths.vault_dir();
        if vault_dst.exists() {
            fs::remove_dir_all(&vault_dst)?;
        }
        copy_dir_all(&vault_src, &vault_dst)?;
        set_dir_private(&vault_dst)?;
        if paths.entries_dir().is_dir() {
            set_dir_private(&paths.entries_dir())?;
        }
        if paths.profiles_dir().is_dir() {
            set_dir_private(&paths.profiles_dir())?;
        }
        for f in [
            paths.manifest(),
            paths.master_wrap(),
            paths.policy_json(),
            paths.audit_log(),
        ] {
            if f.is_file() {
                set_file_private(&f)?;
            }
        }
        // Tighten entry blobs.
        if paths.entries_dir().is_dir() {
            for ent in fs::read_dir(paths.entries_dir())? {
                let ent = ent?;
                if ent.path().is_file() {
                    set_file_private(&ent.path())?;
                }
            }
        }
        if paths.profiles_dir().is_dir() {
            for ent in fs::read_dir(paths.profiles_dir())? {
                let ent = ent?;
                if ent.path().is_file() {
                    set_file_private(&ent.path())?;
                }
            }
        }

        // Ensure runtime exists empty (no imported session/socket).
        fs::create_dir_all(paths.runtime_dir())?;
        set_dir_private(&paths.runtime_dir())?;

        // Drop migrate marker from live home if it was placed under root.
        let marker_live = paths.root().join(MIGRATE_MARKER);
        if marker_live.is_file() {
            let _ = fs::remove_file(&marker_live);
        }

        Ok(())
    })();

    // Always clean stage.
    let _ = fs::remove_dir_all(&stage);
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

fn normalize_archive_path(path: &Path) -> Result<PathBuf> {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::Normal(s) => out.push(s),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(Error::InvalidInput(
                    "archive path contains '..'".into(),
                ));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(Error::InvalidInput(
                    "archive path must be relative".into(),
                ));
            }
        }
    }
    Ok(out)
}

fn append_bytes<W: Write>(
    archive: &mut Builder<W>,
    name: &str,
    data: &[u8],
) -> Result<()> {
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
    let mode = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::metadata(src)?.permissions().mode() & 0o777
        }
        #[cfg(not(unix))]
        {
            0o600
        }
    };
    let mut header = Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(mode);
    header.set_cksum();
    archive
        .append_data(&mut header, rel, data.as_slice())
        .map_err(|e| Error::Io(std::io::Error::other(format!("tar append file: {e}"))))?;
    Ok(())
}

fn append_dir<W: Write>(
    archive: &mut Builder<W>,
    root: &Path,
    dir: &Path,
    rel: &str,
) -> Result<()> {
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
            append_dir(archive, root, &path, &child_rel)?;
        } else if path.is_file() {
            append_file(archive, &path, &child_rel)?;
        }
    }
    Ok(())
}

fn copy_dir_all(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for ent in fs::read_dir(src)? {
        let ent = ent?;
        let from = ent.path();
        let to = dst.join(ent.file_name());
        if from.is_dir() {
            copy_dir_all(&from, &to)?;
        } else if from.is_file() {
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

fn set_dir_private(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.is_dir() {
            let mut perms = fs::metadata(path)?.permissions();
            perms.set_mode(0o700);
            fs::set_permissions(path, perms)?;
        }
    }
    let _ = path;
    Ok(())
}

fn set_file_private(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.is_file() {
            let mut perms = fs::metadata(path)?.permissions();
            perms.set_mode(0o600);
            fs::set_permissions(path, perms)?;
        }
    }
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SecretKind;
    use crate::vault::Vault;
    use tempfile::tempdir;

    #[test]
    fn export_import_roundtrip_excludes_runtime() {
        let a = tempdir().unwrap();
        let b = tempdir().unwrap();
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
}

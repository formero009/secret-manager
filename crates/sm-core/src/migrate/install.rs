//! Target validation and atomic installation for migration imports.

use fs_err as fs;
use rand::RngCore;
use std::path::Path;

use crate::error::{Error, Result};
use crate::paths::SmPaths;
use crate::platform::private_fs::{private_fs, PrivateDir};

pub(crate) fn validate_import_target(paths: &SmPaths) -> Result<()> {
    if paths.has_core_files() {
        return Err(Error::AlreadyInitialized);
    }
    match fs::symlink_metadata(paths.root()) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(Error::UnsafeMigrationArchive);
            }
            private_fs().validate_private_dir(paths.root())?;
            if fs::read_dir(paths.root())?.next().is_some() {
                return Err(Error::ImportTargetNotEmpty);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

pub(crate) fn create_import_stage(paths: &SmPaths) -> Result<PrivateDir> {
    let parent = paths
        .root()
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    private_fs().create_private_dir(parent, "sm-import-stage")
}

pub(crate) fn prepare_import_runtime(stage: &Path) -> Result<()> {
    let runtime = stage.join("runtime");
    private_fs().ensure_private_dir(&runtime)?;
    write_fresh_token(&runtime.join("human.token"))?;
    write_fresh_token(&runtime.join("agent.token"))?;
    Ok(())
}

fn write_fresh_token(path: &Path) -> Result<()> {
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let mut text = String::with_capacity(65);
    for byte in raw {
        use std::fmt::Write as _;
        let _ = write!(text, "{byte:02x}");
    }
    text.push('\n');
    private_fs().atomic_write_private(path, text.as_bytes())
}

pub(crate) fn remove_payload_metadata(stage: &Path) -> Result<()> {
    let payload = stage.join("payload");
    if payload.exists() {
        private_fs().remove_private(&payload)?;
    }
    let cluster_join = stage.join(crate::migrate::archive::CLUSTER_JOIN_FILE);
    if cluster_join.exists() {
        private_fs().remove_private(&cluster_join)?;
    }
    Ok(())
}

pub(crate) fn publish_stage(stage: &Path, target: &SmPaths) -> Result<()> {
    if target.has_core_files() {
        return Err(Error::AlreadyInitialized);
    }
    private_fs().atomic_install_dir(stage, target.root())
}

/// Publish a newly-created package without replacing an existing destination.
/// A same-directory hard link gives us create-without-replace semantics on
/// Unix and Windows filesystems; the temporary name is removed only after the
/// final name exists.
pub(crate) fn publish_new_file(temp: &Path, dest: &Path) -> Result<u64> {
    if fs::symlink_metadata(dest).is_ok() {
        return Err(Error::InvalidInput(
            "migration destination already exists".into(),
        ));
    }
    fs::hard_link(temp, dest).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            Error::InvalidInput("migration destination already exists".into())
        } else {
            error.into()
        }
    })?;
    let size = fs::metadata(dest)?.len();
    fs::remove_file(temp)?;
    private_fs().ensure_private_file(dest)?;
    #[cfg(unix)]
    if let Some(parent) = dest.parent() {
        if let Ok(file) = fs::File::open(parent) {
            let _ = file.sync_all();
        }
    }
    Ok(size)
}

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::{Error, Result};

/// RAII handle for a private temporary file.
///
/// The file is removed, with a best-effort overwrite, when the handle is
/// dropped.  Callers that need to hand ownership to another cleanup path can
/// use `into_path` explicitly.
pub struct PrivateTemp {
    path: PathBuf,
    cleanup: bool,
}

impl PrivateTemp {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn into_path(mut self) -> PathBuf {
        self.cleanup = false;
        std::mem::take(&mut self.path)
    }

    fn disarm(&mut self) {
        self.cleanup = false;
    }
}

impl Drop for PrivateTemp {
    fn drop(&mut self) {
        if self.cleanup {
            let _ = private_fs().remove_private(&self.path);
        }
    }
}

/// RAII handle for a cross-process private lock.
pub struct PrivateLock {
    _file: File,
}

impl PrivateLock {
    fn new(file: File) -> Self {
        Self { _file: file }
    }
}

/// Filesystem operations whose security and atomicity differ by platform.
pub trait PrivateFs: Send + Sync {
    fn ensure_private_dir(&self, path: &Path) -> Result<()>;
    fn ensure_private_file(&self, path: &Path) -> Result<()>;
    fn validate_private_regular_file(&self, path: &Path) -> Result<()>;
    fn atomic_write_private(&self, path: &Path, bytes: &[u8]) -> Result<()>;
    fn create_private_temp(&self, parent: &Path, prefix: &str) -> Result<PrivateTemp>;
    fn acquire_lock(&self, path: &Path) -> Result<PrivateLock>;
    fn atomic_install_dir(&self, staging: &Path, target: &Path) -> Result<()>;
    fn set_private_executable(&self, path: &Path) -> Result<()>;
    fn set_private_endpoint(&self, path: &Path) -> Result<()>;
    fn remove_private(&self, path: &Path) -> Result<()>;
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;

    const MODE_PRIVATE_DIR: u32 = 0o700;
    const MODE_PRIVATE_FILE: u32 = 0o600;
    const MODE_PRIVATE_EXECUTABLE: u32 = 0o700;
    const LOCK_EXCLUSIVE: i32 = 2;
    const LOCK_NONBLOCKING: i32 = 4;

    #[derive(Debug, Clone, Copy, Default)]
    pub(super) struct UnixPrivateFs;

    impl PrivateFs for UnixPrivateFs {
        fn ensure_private_dir(&self, path: &Path) -> Result<()> {
            if let Ok(meta) = fs::symlink_metadata(path) {
                if !meta.file_type().is_dir() {
                    return Err(Error::InvalidInput(format!(
                        "private directory is not a directory: {}",
                        path.display()
                    )));
                }
                self.ensure_owner(meta.uid(), path)?;
            } else {
                fs::create_dir_all(path)?;
            }
            let mut permissions = fs::metadata(path)?.permissions();
            permissions.set_mode(MODE_PRIVATE_DIR);
            fs::set_permissions(path, permissions)?;
            Ok(())
        }

        fn ensure_private_file(&self, path: &Path) -> Result<()> {
            let meta = fs::symlink_metadata(path)?;
            if !meta.file_type().is_file() {
                return Err(Error::InvalidInput(format!(
                    "private path is not a regular file: {}",
                    path.display()
                )));
            }
            self.ensure_owner(meta.uid(), path)?;
            let mut permissions = meta.permissions();
            permissions.set_mode(MODE_PRIVATE_FILE);
            fs::set_permissions(path, permissions)?;
            Ok(())
        }

        fn validate_private_regular_file(&self, path: &Path) -> Result<()> {
            let meta = fs::symlink_metadata(path)?;
            if !meta.file_type().is_file() {
                return Err(Error::InvalidInput(format!(
                    "private path is not a regular file: {}",
                    path.display()
                )));
            }
            self.ensure_owner(meta.uid(), path)?;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(Error::InvalidInput(format!(
                    "private file permissions are too broad: {}",
                    path.display()
                )));
            }
            Ok(())
        }

        fn atomic_write_private(&self, path: &Path, bytes: &[u8]) -> Result<()> {
            if let Some(parent) = path.parent() {
                self.ensure_private_dir(parent)?;
            }
            let mut temp =
                self.create_private_temp(path.parent().unwrap_or_else(|| Path::new(".")), "write")?;
            {
                let mut file = OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(temp.path())?;
                file.write_all(bytes)?;
                file.sync_all()?;
            }
            fs::rename(temp.path(), path)?;
            temp.disarm();
            self.ensure_private_file(path)
        }

        fn create_private_temp(&self, parent: &Path, prefix: &str) -> Result<PrivateTemp> {
            self.ensure_private_dir(parent)?;
            for _ in 0..16 {
                let name = format!("{prefix}-{}", Uuid::new_v4());
                let path = parent.join(name);
                match OpenOptions::new()
                    .write(true)
                    .read(true)
                    .create_new(true)
                    .mode(MODE_PRIVATE_FILE)
                    .open(&path)
                {
                    Ok(file) => {
                        drop(file);
                        return Ok(PrivateTemp {
                            path,
                            cleanup: true,
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(error) => return Err(error.into()),
                }
            }
            Err(Error::Internal(
                "could not allocate a private temporary file".into(),
            ))
        }

        fn acquire_lock(&self, path: &Path) -> Result<PrivateLock> {
            if let Some(parent) = path.parent() {
                self.ensure_private_dir(parent)?;
            }
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(MODE_PRIVATE_FILE)
                .open(path)?;
            let mut permissions = file.metadata()?.permissions();
            permissions.set_mode(MODE_PRIVATE_FILE);
            file.set_permissions(permissions)?;
            let result = unsafe { flock_fn(file.as_raw_fd(), LOCK_EXCLUSIVE | LOCK_NONBLOCKING) };
            if result != 0 {
                return Err(Error::Io(std::io::Error::last_os_error()));
            }
            Ok(PrivateLock::new(file))
        }

        fn atomic_install_dir(&self, staging: &Path, target: &Path) -> Result<()> {
            let staging_meta = fs::symlink_metadata(staging)?;
            if !staging_meta.file_type().is_dir() {
                return Err(Error::InvalidInput(format!(
                    "staging path is not a directory: {}",
                    staging.display()
                )));
            }
            if let Some(parent) = target.parent() {
                self.ensure_private_dir(parent)?;
            }
            if let Ok(target_meta) = fs::symlink_metadata(target) {
                if !target_meta.file_type().is_dir() {
                    return Err(Error::InvalidInput(format!(
                        "install target is not a directory: {}",
                        target.display()
                    )));
                }
                if fs::read_dir(target)?.next().is_some() {
                    return Err(Error::InvalidInput(format!(
                        "install target is not empty: {}",
                        target.display()
                    )));
                }
                fs::remove_dir(target)?;
            }
            fs::rename(staging, target)?;
            self.ensure_private_dir(target)
        }

        fn set_private_executable(&self, path: &Path) -> Result<()> {
            let meta = fs::symlink_metadata(path)?;
            if !meta.file_type().is_file() {
                return Err(Error::InvalidInput(format!(
                    "private executable is not a regular file: {}",
                    path.display()
                )));
            }
            self.ensure_owner(meta.uid(), path)?;
            let mut permissions = meta.permissions();
            permissions.set_mode(MODE_PRIVATE_EXECUTABLE);
            fs::set_permissions(path, permissions)?;
            Ok(())
        }

        fn set_private_endpoint(&self, path: &Path) -> Result<()> {
            let meta = fs::symlink_metadata(path)?;
            self.ensure_owner(meta.uid(), path)?;
            let mut permissions = meta.permissions();
            permissions.set_mode(MODE_PRIVATE_FILE);
            fs::set_permissions(path, permissions)?;
            Ok(())
        }

        fn remove_private(&self, path: &Path) -> Result<()> {
            let Ok(meta) = fs::symlink_metadata(path) else {
                return Ok(());
            };
            if meta.file_type().is_symlink() {
                fs::remove_file(path)?;
                return Ok(());
            }
            if meta.file_type().is_dir() {
                fs::remove_dir_all(path)?;
                return Ok(());
            }
            if meta.file_type().is_file() {
                let length = meta.len().min(4096) as usize;
                if length > 0 {
                    let mut file = OpenOptions::new().write(true).open(path)?;
                    file.write_all(&vec![0u8; length])?;
                    file.sync_all()?;
                }
                fs::remove_file(path)?;
            }
            Ok(())
        }
    }

    impl UnixPrivateFs {
        fn ensure_owner(&self, owner: u32, path: &Path) -> Result<()> {
            let current = unsafe { geteuid() };
            if owner != current {
                return Err(Error::InvalidInput(format!(
                    "private path is not owned by the current user: {}",
                    path.display()
                )));
            }
            Ok(())
        }
    }

    #[link(name = "c")]
    unsafe extern "C" {
        #[link_name = "flock"]
        fn flock_fn(fd: i32, operation: i32) -> i32;
        #[link_name = "geteuid"]
        fn geteuid() -> u32;
    }
}

#[cfg(not(unix))]
mod unsupported {
    use super::*;

    #[derive(Debug, Clone, Copy, Default)]
    pub(super) struct UnsupportedPrivateFs;

    fn unsupported() -> Error {
        Error::Internal("private filesystem adapter is not implemented on this platform".into())
    }

    impl PrivateFs for UnsupportedPrivateFs {
        fn ensure_private_dir(&self, _: &Path) -> Result<()> {
            Err(unsupported())
        }
        fn ensure_private_file(&self, _: &Path) -> Result<()> {
            Err(unsupported())
        }
        fn validate_private_regular_file(&self, _: &Path) -> Result<()> {
            Err(unsupported())
        }
        fn atomic_write_private(&self, _: &Path, _: &[u8]) -> Result<()> {
            Err(unsupported())
        }
        fn create_private_temp(&self, _: &Path, _: &str) -> Result<PrivateTemp> {
            Err(unsupported())
        }
        fn acquire_lock(&self, _: &Path) -> Result<PrivateLock> {
            Err(unsupported())
        }
        fn atomic_install_dir(&self, _: &Path, _: &Path) -> Result<()> {
            Err(unsupported())
        }
        fn set_private_executable(&self, _: &Path) -> Result<()> {
            Err(unsupported())
        }
        fn set_private_endpoint(&self, _: &Path) -> Result<()> {
            Err(unsupported())
        }
        fn remove_private(&self, _: &Path) -> Result<()> {
            Err(unsupported())
        }
    }
}

#[cfg(unix)]
static PRIVATE_FS: unix::UnixPrivateFs = unix::UnixPrivateFs;

#[cfg(not(unix))]
static PRIVATE_FS: unsupported::UnsupportedPrivateFs = unsupported::UnsupportedPrivateFs;

pub fn private_fs() -> &'static dyn PrivateFs {
    &PRIVATE_FS
}

pub fn write_private_temp(parent: &Path, prefix: &str, bytes: &[u8]) -> Result<PrivateTemp> {
    let mut temp = private_fs().create_private_temp(parent, prefix)?;
    {
        let mut file = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(temp.path())?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    // Keep the handle armed so callers can choose its lifetime explicitly.
    // The mutable binding documents that the file has completed its write.
    let _ = &mut temp;
    Ok(temp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_is_private_and_leaves_no_fixed_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");

        private_fs()
            .atomic_write_private(&path, b"fixture")
            .unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"fixture");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("state.json")]);
    }

    #[test]
    fn temporary_file_is_removed_by_raii() {
        let dir = tempfile::tempdir().unwrap();
        let path = {
            let temp = write_private_temp(dir.path(), "fixture", b"data").unwrap();
            let path = temp.path().to_path_buf();
            assert!(path.is_file());
            path
        };
        assert!(!path.exists());
    }

    #[test]
    fn private_lock_is_singleton() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("state.lock");
        let first = private_fs().acquire_lock(&lock_path).unwrap();
        assert!(private_fs().acquire_lock(&lock_path).is_err());
        drop(first);
        assert!(private_fs().acquire_lock(&lock_path).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn private_validation_rejects_symlinked_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        private_fs()
            .atomic_write_private(&target, b"fixture")
            .unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(private_fs().validate_private_regular_file(&link).is_err());
    }
}

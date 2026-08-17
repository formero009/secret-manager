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

/// RAII handle for a private directory created by the current operation.
pub struct PrivateDir {
    path: PathBuf,
    identity: PrivateDirIdentity,
    cleanup: bool,
}

#[derive(Clone, Copy)]
pub struct PrivateDirIdentity {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
}

impl PrivateDir {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        if self.cleanup {
            let _ = private_fs().remove_private_dir(&self.path, &self.identity);
        }
    }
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
    fn validate_private_dir(&self, path: &Path) -> Result<()>;
    fn ensure_private_file(&self, path: &Path) -> Result<()>;
    fn validate_private_regular_file(&self, path: &Path) -> Result<()>;
    fn atomic_write_private(&self, path: &Path, bytes: &[u8]) -> Result<()>;
    fn create_private_temp(&self, parent: &Path, prefix: &str) -> Result<PrivateTemp>;
    fn create_private_dir(&self, parent: &Path, prefix: &str) -> Result<PrivateDir>;
    fn remove_private_dir(&self, path: &Path, identity: &PrivateDirIdentity) -> Result<()>;
    fn acquire_lock(&self, path: &Path) -> Result<PrivateLock>;
    fn atomic_install_dir(&self, staging: &Path, target: &Path) -> Result<()>;
    fn set_private_executable(&self, path: &Path) -> Result<()>;
    fn set_private_endpoint(&self, path: &Path) -> Result<()>;
    fn remove_private(&self, path: &Path) -> Result<()>;
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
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

        fn validate_private_dir(&self, path: &Path) -> Result<()> {
            let meta = fs::symlink_metadata(path)?;
            if !meta.file_type().is_dir() {
                return Err(Error::InvalidInput(format!(
                    "private path is not a regular directory: {}",
                    path.display()
                )));
            }
            self.ensure_owner(meta.uid(), path)?;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(Error::InvalidInput(format!(
                    "private directory permissions are too broad: {}",
                    path.display()
                )));
            }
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

        fn create_private_dir(&self, parent: &Path, prefix: &str) -> Result<PrivateDir> {
            let parent = self.validate_private_child_parent(parent)?;
            for _ in 0..16 {
                let name = format!("{prefix}-{}", Uuid::new_v4());
                let path = parent.join(name);
                let mut builder = fs::DirBuilder::new();
                builder.mode(MODE_PRIVATE_DIR);
                match builder.create(&path) {
                    Ok(()) => {
                        if let Err(error) = self.validate_private_dir(&path) {
                            let _ = fs::remove_dir(&path);
                            return Err(error);
                        }
                        let meta = fs::symlink_metadata(&path)?;
                        return Ok(PrivateDir {
                            path,
                            identity: PrivateDirIdentity {
                                device: meta.dev(),
                                inode: meta.ino(),
                            },
                            cleanup: true,
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(error) => return Err(error.into()),
                }
            }
            Err(Error::Internal(
                "could not allocate a private temporary directory".into(),
            ))
        }

        fn remove_private_dir(&self, path: &Path, identity: &PrivateDirIdentity) -> Result<()> {
            let meta = match fs::symlink_metadata(path) {
                Ok(meta) => meta,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error.into()),
            };
            if !meta.file_type().is_dir()
                || meta.dev() != identity.device
                || meta.ino() != identity.inode
            {
                return Err(Error::InvalidInput(format!(
                    "private temporary directory identity changed: {}",
                    path.display()
                )));
            }
            self.ensure_owner(meta.uid(), path)?;
            fs::remove_dir_all(path)?;
            Ok(())
        }

        fn acquire_lock(&self, path: &Path) -> Result<PrivateLock> {
            if let Some(parent) = path.parent() {
                let _ = self.validate_private_child_parent(parent)?;
            }
            let mut options = OpenOptions::new();
            options
                .read(true)
                .write(true)
                .truncate(false)
                .mode(MODE_PRIVATE_FILE)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);

            let file = match fs::symlink_metadata(path) {
                Ok(meta) => {
                    validate_lock_metadata(self, &meta, path)?;
                    options.open(path)?
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    match options.create_new(true).open(path) {
                        Ok(file) => file,
                        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                            options.create(false).open(path)?
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                Err(error) => return Err(error.into()),
            };
            validate_lock_metadata(self, &file.metadata()?, path)?;
            let result = unsafe { flock_fn(file.as_raw_fd(), LOCK_EXCLUSIVE | LOCK_NONBLOCKING) };
            if result != 0 {
                return Err(Error::Io(std::io::Error::last_os_error()));
            }
            Ok(PrivateLock::new(file))
        }

        fn atomic_install_dir(&self, staging: &Path, target: &Path) -> Result<()> {
            self.validate_private_dir(staging)?;
            if let Some(parent) = target.parent() {
                let _ = self.validate_private_child_parent(parent)?;
            }
            if let Ok(target_meta) = fs::symlink_metadata(target) {
                if !target_meta.file_type().is_dir() {
                    return Err(Error::InvalidInput(format!(
                        "install target is not a directory: {}",
                        target.display()
                    )));
                }
                self.validate_private_dir(target)?;
                if fs::read_dir(target)?.next().is_some() {
                    return Err(Error::InvalidInput(format!(
                        "install target is not empty: {}",
                        target.display()
                    )));
                }
                fs::remove_dir(target)?;
            }
            fs::rename(staging, target)?;
            self.validate_private_dir(target)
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

        /// Return a canonical parent that is safe for a private child.
        ///
        /// A current-user private directory is accepted directly.  A
        /// non-user-owned parent is accepted only when it is a sticky,
        /// world-writable temporary directory (for example `/tmp`).  The
        /// canonicalization also supports macOS `/tmp` → `/private/tmp`.
        fn validate_private_child_parent(&self, path: &Path) -> Result<PathBuf> {
            let canonical = fs::canonicalize(path)?;
            let meta = fs::symlink_metadata(&canonical)?;
            if !meta.file_type().is_dir() {
                return Err(Error::InvalidInput(format!(
                    "private child parent is not a directory: {}",
                    path.display()
                )));
            }
            let mode = meta.permissions().mode();
            let sticky_temp = mode & 0o1000 != 0 && mode & 0o003 == 0o003;
            let current_user_private = meta.uid() == unsafe { geteuid() } && mode & 0o022 == 0;
            if !sticky_temp && !current_user_private {
                return Err(Error::InvalidInput(format!(
                    "private child parent is not secure: {}",
                    path.display()
                )));
            }
            Ok(canonical)
        }
    }

    fn validate_lock_metadata(
        fs: &UnixPrivateFs,
        meta: &std::fs::Metadata,
        path: &Path,
    ) -> Result<()> {
        if !meta.file_type().is_file() {
            return Err(Error::InvalidInput(format!(
                "lock path is not a regular file: {}",
                path.display()
            )));
        }
        fs.ensure_owner(meta.uid(), path)?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(Error::InvalidInput(format!(
                "lock file permissions are too broad: {}",
                path.display()
            )));
        }
        Ok(())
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
        fn validate_private_dir(&self, _: &Path) -> Result<()> {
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
        fn create_private_dir(&self, _: &Path, _: &str) -> Result<PrivateDir> {
            Err(unsupported())
        }
        fn remove_private_dir(&self, _: &Path, _: &PrivateDirIdentity) -> Result<()> {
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
        private_fs().ensure_private_dir(dir.path()).unwrap();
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

    #[cfg(unix)]
    #[test]
    fn private_lock_rejects_symlink_without_touching_target() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.lock");
        let link = dir.path().join("link.lock");
        private_fs()
            .atomic_write_private(&target, b"untouched")
            .unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(private_fs().acquire_lock(&link).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
    }

    #[cfg(unix)]
    #[test]
    fn private_lock_rejects_broad_permissions_and_non_regular_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let broad = dir.path().join("broad.lock");
        std::fs::write(&broad, b"untouched").unwrap();
        std::fs::set_permissions(&broad, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(private_fs().acquire_lock(&broad).is_err());
        assert_eq!(std::fs::read(&broad).unwrap(), b"untouched");

        let directory = dir.path().join("directory.lock");
        std::fs::create_dir(&directory).unwrap();
        assert!(private_fs().acquire_lock(&directory).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn private_directory_cleanup_does_not_delete_replaced_directory() {
        let dir = tempfile::tempdir().unwrap();
        private_fs().ensure_private_dir(dir.path()).unwrap();
        let handle = private_fs()
            .create_private_dir(dir.path(), "staging")
            .unwrap();
        let path = handle.path().to_path_buf();
        std::fs::remove_dir(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let sentinel = path.join("sentinel");
        std::fs::write(&sentinel, b"unrelated").unwrap();

        drop(handle);

        assert_eq!(std::fs::read(&sentinel).unwrap(), b"unrelated");
    }

    #[cfg(unix)]
    #[test]
    fn private_directory_creation_uses_random_0700_child_under_tmp() {
        let parent = Path::new("/tmp");
        let canonical_parent = std::fs::canonicalize(parent).unwrap();
        let handle = private_fs().create_private_dir(parent, "sm-pm1").unwrap();
        assert!(handle.path().starts_with(canonical_parent));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(handle.path())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
    }
}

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
    // Keep the inode live even when a different directory replaces this path.
    #[cfg(unix)]
    _directory: File,
    cleanup: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrivateDirIdentity {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    #[cfg(windows)]
    volume_serial: u32,
    #[cfg(windows)]
    file_index_high: u32,
    #[cfg(windows)]
    file_index_low: u32,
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
    fn create_private_temp_with_suffix(
        &self,
        parent: &Path,
        prefix: &str,
        suffix: &str,
    ) -> Result<PrivateTemp>;
    fn create_private_dir(&self, parent: &Path, prefix: &str) -> Result<PrivateDir>;
    fn remove_private_dir(&self, path: &Path, identity: &PrivateDirIdentity) -> Result<()>;
    fn acquire_lock(&self, path: &Path) -> Result<PrivateLock>;
    fn atomic_install_dir(&self, staging: &Path, target: &Path) -> Result<()>;
    fn set_private_executable(&self, path: &Path) -> Result<()>;
    fn set_private_endpoint(&self, path: &Path) -> Result<()>;
    fn remove_private(&self, path: &Path) -> Result<()>;

    /// Apply/verify the same private security policy to a kernel object owned
    /// by a platform adapter (for example, a Windows named pipe). Unix
    /// adapters do not need a separate handle policy because their endpoint
    /// permissions are path based.
    fn set_private_handle_security(&self, _handle: usize) -> Result<()> {
        Ok(())
    }

    fn validate_private_handle_security(&self, _handle: usize) -> Result<()> {
        Ok(())
    }

    /// Create protected kernel-object security attributes for a platform
    /// adapter that must apply its DACL at object creation time.
    fn private_security_attributes(&self) -> Result<PrivateSecurityAttributes> {
        Err(Error::Internal(
            "private kernel-object security attributes are not implemented".into(),
        ))
    }
}

#[cfg(windows)]
pub use windows::PrivateSecurityAttributes;

#[cfg(not(windows))]
#[derive(Debug, Default)]
pub struct PrivateSecurityAttributes;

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
                if fs::symlink_metadata(parent).is_err() {
                    self.ensure_private_dir(parent)?;
                } else {
                    self.validate_private_child_parent(parent)?;
                }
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
            self.create_private_temp_with_suffix(parent, prefix, "")
        }

        fn create_private_temp_with_suffix(
            &self,
            parent: &Path,
            prefix: &str,
            suffix: &str,
        ) -> Result<PrivateTemp> {
            if fs::symlink_metadata(parent).is_err() {
                self.ensure_private_dir(parent)?;
            } else {
                self.validate_private_child_parent(parent)?;
            }
            for _ in 0..16 {
                let name = format!("{prefix}-{}{suffix}", Uuid::new_v4());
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
                        let directory = OpenOptions::new()
                            .read(true)
                            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                            .open(&path)?;
                        let meta = directory.metadata()?;
                        return Ok(PrivateDir {
                            path,
                            _directory: directory,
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

#[cfg(windows)]
mod windows {
    use super::*;
    use std::ffi::OsStr;
    use std::io::ErrorKind;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{
        CloseHandle, FALSE, GENERIC_ALL, HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetNamedSecurityInfoW, GetSecurityInfo, SetNamedSecurityInfoW, SetSecurityInfo,
        SE_FILE_OBJECT, SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        EqualSid, GetAce, GetAclInformation, GetLengthSid, GetSecurityDescriptorControl,
        GetSecurityDescriptorDacl, GetTokenInformation, TokenUser, ACCESS_ALLOWED_ACE, ACE_HEADER,
        ACL, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
        SECURITY_DESCRIPTOR_CONTROL, SE_DACL_PRESENT, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateDirectoryW, CreateFileW, GetFileAttributesW, GetFileInformationByHandle, LockFileEx,
        MoveFileExW, BY_HANDLE_FILE_INFORMATION, CREATE_NEW, DELETE, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        INVALID_FILE_ATTRIBUTES, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows_sys::Win32::System::IO::OVERLAPPED;

    const ACE_ACCESS_ALLOWED: u8 = 0;
    const INHERITED_ACE: u8 = 0x10;

    #[derive(Debug, Clone, Copy, Default)]
    pub(super) struct WindowsPrivateFs;

    pub struct PrivateSecurityAttributes {
        _descriptor: SecurityDescriptor,
        attributes: SECURITY_ATTRIBUTES,
    }

    struct SecurityDescriptor {
        ptr: PSECURITY_DESCRIPTOR,
    }

    impl Drop for SecurityDescriptor {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe {
                    let _ = windows_sys::Win32::Foundation::LocalFree(self.ptr as HLOCAL);
                }
            }
        }
    }

    impl SecurityDescriptor {
        fn new() -> std::io::Result<Self> {
            let sid = current_user_sid_string()?;
            let sddl = format!("D:P(A;;GA;;;{sid})(A;;GA;;;SY)");
            let wide = wide_null(&sddl);
            let mut ptr = null_mut();
            let mut size = 0u32;
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    1,
                    &mut ptr,
                    &mut size,
                )
            };
            if ok == FALSE || ptr.is_null() {
                return Err(last_error());
            }
            Ok(Self { ptr })
        }

        fn attributes(&self) -> SECURITY_ATTRIBUTES {
            SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: self.ptr,
                bInheritHandle: FALSE,
            }
        }

        fn dacl(&self) -> std::io::Result<*mut ACL> {
            let mut present = FALSE;
            let mut dacl = null_mut();
            let mut defaulted = FALSE;
            let ok = unsafe {
                GetSecurityDescriptorDacl(self.ptr, &mut present, &mut dacl, &mut defaulted)
            };
            if ok == FALSE || present == FALSE || dacl.is_null() {
                return Err(std::io::Error::new(
                    ErrorKind::PermissionDenied,
                    "private Windows DACL is unavailable",
                ));
            }
            Ok(dacl)
        }
    }

    impl PrivateSecurityAttributes {
        pub fn new() -> std::io::Result<Self> {
            let descriptor = SecurityDescriptor::new()?;
            let attributes = descriptor.attributes();
            Ok(Self {
                _descriptor: descriptor,
                attributes,
            })
        }

        pub fn as_raw(&self) -> *mut std::ffi::c_void {
            &self.attributes as *const SECURITY_ATTRIBUTES as *mut std::ffi::c_void
        }
    }

    impl PrivateFs for WindowsPrivateFs {
        fn ensure_private_dir(&self, path: &Path) -> Result<()> {
            if path.as_os_str().is_empty() {
                return Err(Error::InvalidInput(
                    "private directory path is empty".into(),
                ));
            }
            if fs::symlink_metadata(path).is_ok() {
                self.validate_directory_shape(path)?;
                set_private_security(path)?;
                return self.validate_private_dir(path);
            }

            let parent = path.parent().ok_or_else(|| {
                Error::InvalidInput(format!(
                    "private directory has no parent: {}",
                    path.display()
                ))
            })?;
            if !parent.as_os_str().is_empty() && fs::symlink_metadata(parent).is_err() {
                self.ensure_private_dir(parent)?;
            } else {
                let _ = self.validate_private_child_parent(parent)?;
            }

            let descriptor = SecurityDescriptor::new()?;
            let wide = wide_path(path);
            let attrs = descriptor.attributes();
            let ok = unsafe { CreateDirectoryW(wide.as_ptr(), &attrs) };
            if ok == FALSE {
                let error = last_error();
                if error.kind() != ErrorKind::AlreadyExists {
                    return Err(error.into());
                }
            }
            self.validate_private_dir(path)
        }

        fn validate_private_dir(&self, path: &Path) -> Result<()> {
            self.validate_directory_shape(path)?;
            validate_private_security(path)
        }

        fn ensure_private_file(&self, path: &Path) -> Result<()> {
            self.validate_regular_shape(path)?;
            set_private_security(path)?;
            self.validate_private_regular_file(path)
        }

        fn validate_private_regular_file(&self, path: &Path) -> Result<()> {
            self.validate_regular_shape(path)?;
            validate_private_security(path)
        }

        fn atomic_write_private(&self, path: &Path, bytes: &[u8]) -> Result<()> {
            if let Some(parent) = path.parent() {
                if fs::symlink_metadata(parent).is_err() {
                    self.ensure_private_dir(parent)?;
                } else {
                    let _ = self.validate_private_child_parent(parent)?;
                }
            }
            if fs::symlink_metadata(path).is_ok() {
                self.validate_regular_shape(path)?;
                validate_private_security(path)?;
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
            let source = wide_path(temp.path());
            let destination = wide_path(path);
            let ok = unsafe {
                MoveFileExW(
                    source.as_ptr(),
                    destination.as_ptr(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )
            };
            if ok == FALSE {
                return Err(last_error().into());
            }
            temp.disarm();
            self.ensure_private_file(path)
        }

        fn create_private_temp(&self, parent: &Path, prefix: &str) -> Result<PrivateTemp> {
            self.create_private_temp_with_suffix(parent, prefix, "")
        }

        fn create_private_temp_with_suffix(
            &self,
            parent: &Path,
            prefix: &str,
            suffix: &str,
        ) -> Result<PrivateTemp> {
            if fs::symlink_metadata(parent).is_err() {
                self.ensure_private_dir(parent)?;
            }
            let parent = self.validate_private_child_parent(parent)?;
            for _ in 0..32 {
                let path = parent.join(format!("{prefix}-{}{suffix}", Uuid::new_v4()));
                let descriptor = SecurityDescriptor::new()?;
                let file = open_file(
                    &path,
                    windows_sys::Win32::Foundation::GENERIC_READ
                        | windows_sys::Win32::Foundation::GENERIC_WRITE
                        | DELETE,
                    CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL,
                    Some(&descriptor),
                );
                match file {
                    Ok(file) => {
                        drop(file);
                        self.validate_private_regular_file(&path)?;
                        return Ok(PrivateTemp {
                            path,
                            cleanup: true,
                        });
                    }
                    Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                    Err(error) => return Err(error.into()),
                }
            }
            Err(Error::Internal(
                "could not allocate a private Windows temporary file".into(),
            ))
        }

        fn create_private_dir(&self, parent: &Path, prefix: &str) -> Result<PrivateDir> {
            let parent = self.validate_private_child_parent(parent)?;
            for _ in 0..32 {
                let path = parent.join(format!("{prefix}-{}", Uuid::new_v4()));
                let descriptor = SecurityDescriptor::new()?;
                let wide = wide_path(&path);
                let attrs = descriptor.attributes();
                let created = unsafe { CreateDirectoryW(wide.as_ptr(), &attrs) };
                if created == FALSE {
                    let error = last_error();
                    if error.kind() == ErrorKind::AlreadyExists {
                        continue;
                    }
                    return Err(error.into());
                }
                if let Err(error) = self.validate_private_dir(&path) {
                    let _ = fs::remove_dir(&path);
                    return Err(error);
                }
                let identity = directory_identity(&path)?;
                return Ok(PrivateDir {
                    path,
                    identity,
                    cleanup: true,
                });
            }
            Err(Error::Internal(
                "could not allocate a private Windows temporary directory".into(),
            ))
        }

        fn remove_private_dir(&self, path: &Path, identity: &PrivateDirIdentity) -> Result<()> {
            let current = match fs::symlink_metadata(path) {
                Ok(_) => directory_identity(path)?,
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error.into()),
            };
            if &current != identity {
                return Err(Error::InvalidInput(format!(
                    "private temporary directory identity changed: {}",
                    path.display()
                )));
            }
            self.validate_private_dir(path)?;
            fs::remove_dir_all(path)?;
            Ok(())
        }

        fn acquire_lock(&self, path: &Path) -> Result<PrivateLock> {
            if let Some(parent) = path.parent() {
                let _ = self.validate_private_child_parent(parent)?;
            }
            let descriptor = SecurityDescriptor::new()?;
            let file = match fs::symlink_metadata(path) {
                Ok(_) => {
                    self.validate_regular_shape(path)?;
                    validate_private_security(path)?;
                    open_file(
                        path,
                        windows_sys::Win32::Foundation::GENERIC_READ
                            | windows_sys::Win32::Foundation::GENERIC_WRITE,
                        OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                        None,
                    )?
                }
                Err(error) if error.kind() == ErrorKind::NotFound => match open_file(
                    path,
                    windows_sys::Win32::Foundation::GENERIC_READ
                        | windows_sys::Win32::Foundation::GENERIC_WRITE
                        | DELETE,
                    CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL,
                    Some(&descriptor),
                ) {
                    Ok(file) => file,
                    Err(error) if error.kind() == ErrorKind::AlreadyExists => open_file(
                        path,
                        windows_sys::Win32::Foundation::GENERIC_READ
                            | windows_sys::Win32::Foundation::GENERIC_WRITE,
                        OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                        None,
                    )?,
                    Err(error) => return Err(error.into()),
                },
                Err(error) => return Err(error.into()),
            };
            self.validate_regular_shape(path)?;
            validate_private_security(path)?;
            let mut overlapped = OVERLAPPED::default();
            let ok = unsafe {
                LockFileEx(
                    file.as_raw_handle() as HANDLE,
                    LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                    0,
                    1,
                    0,
                    &mut overlapped,
                )
            };
            if ok == FALSE {
                return Err(Error::Io(last_error()));
            }
            Ok(PrivateLock::new(file))
        }

        fn atomic_install_dir(&self, staging: &Path, target: &Path) -> Result<()> {
            self.validate_private_dir(staging)?;
            if let Some(parent) = target.parent() {
                let _ = self.validate_private_child_parent(parent)?;
            }
            if fs::symlink_metadata(target).is_ok() {
                self.validate_private_dir(target)?;
                if fs::read_dir(target)?.next().is_some() {
                    return Err(Error::InvalidInput(format!(
                        "install target is not empty: {}",
                        target.display()
                    )));
                }
                fs::remove_dir(target)?;
            }
            let source = wide_path(staging);
            let destination = wide_path(target);
            let ok = unsafe {
                MoveFileExW(
                    source.as_ptr(),
                    destination.as_ptr(),
                    MOVEFILE_WRITE_THROUGH,
                )
            };
            if ok == FALSE {
                return Err(last_error().into());
            }
            self.validate_private_dir(target)
        }

        fn set_private_executable(&self, path: &Path) -> Result<()> {
            self.validate_regular_shape(path)?;
            set_private_security(path)?;
            self.validate_private_regular_file(path)
        }

        fn set_private_endpoint(&self, path: &Path) -> Result<()> {
            self.validate_regular_shape(path)?;
            set_private_security(path)?;
            self.validate_private_regular_file(path)
        }

        fn set_private_handle_security(&self, handle: usize) -> Result<()> {
            let descriptor = SecurityDescriptor::new()?;
            let dacl = descriptor.dacl()?;
            let result = unsafe {
                SetSecurityInfo(
                    handle as HANDLE,
                    SE_KERNEL_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    dacl,
                    null_mut(),
                )
            };
            if result != 0 {
                return Err(Error::Io(std::io::Error::from_raw_os_error(result as i32)));
            }
            self.validate_private_handle_security(handle)
        }

        fn validate_private_handle_security(&self, handle: usize) -> Result<()> {
            let mut owner = null_mut();
            let mut dacl = null_mut();
            let mut descriptor = null_mut();
            let result = unsafe {
                GetSecurityInfo(
                    handle as HANDLE,
                    SE_KERNEL_OBJECT,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    &mut owner,
                    null_mut(),
                    &mut dacl,
                    null_mut(),
                    &mut descriptor,
                )
            };
            if result != 0 {
                return Err(Error::Io(std::io::Error::from_raw_os_error(result as i32)));
            }
            let validation = validate_descriptor(owner, dacl, descriptor);
            unsafe {
                let _ = windows_sys::Win32::Foundation::LocalFree(descriptor as HLOCAL);
            }
            validation
        }

        fn private_security_attributes(&self) -> Result<PrivateSecurityAttributes> {
            PrivateSecurityAttributes::new().map_err(Error::Io)
        }

        fn remove_private(&self, path: &Path) -> Result<()> {
            let meta = match fs::symlink_metadata(path) {
                Ok(meta) => meta,
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error.into()),
            };
            if is_reparse(path)? {
                return Err(Error::InvalidInput(format!(
                    "refusing to remove a Windows reparse point: {}",
                    path.display()
                )));
            }
            if meta.file_type().is_dir() {
                self.validate_private_dir(path)?;
                fs::remove_dir_all(path)?;
                return Ok(());
            }
            self.validate_private_regular_file(path)?;
            let length = meta.len().min(4096) as usize;
            if length > 0 {
                let mut file = OpenOptions::new().write(true).open(path)?;
                file.write_all(&vec![0u8; length])?;
                file.sync_all()?;
            }
            fs::remove_file(path)?;
            Ok(())
        }
    }

    impl WindowsPrivateFs {
        fn validate_directory_shape(&self, path: &Path) -> Result<()> {
            if is_reparse(path)? {
                return Err(Error::InvalidInput(format!(
                    "private path is a Windows reparse point: {}",
                    path.display()
                )));
            }
            let meta = fs::symlink_metadata(path)?;
            if !meta.file_type().is_dir() {
                return Err(Error::InvalidInput(format!(
                    "private path is not a directory: {}",
                    path.display()
                )));
            }
            Ok(())
        }

        fn validate_regular_shape(&self, path: &Path) -> Result<()> {
            if is_reparse(path)? {
                return Err(Error::InvalidInput(format!(
                    "private path is a Windows reparse point: {}",
                    path.display()
                )));
            }
            let meta = fs::symlink_metadata(path)?;
            if !meta.file_type().is_file() {
                return Err(Error::InvalidInput(format!(
                    "private path is not a regular file: {}",
                    path.display()
                )));
            }
            Ok(())
        }

        fn validate_private_child_parent(&self, path: &Path) -> Result<PathBuf> {
            if path.as_os_str().is_empty() {
                return Ok(PathBuf::from("."));
            }
            if has_reparse_component(path)? {
                return Err(Error::InvalidInput(format!(
                    "private child parent contains a Windows reparse point: {}",
                    path.display()
                )));
            }
            let canonical = fs::canonicalize(path)?;
            let meta = fs::symlink_metadata(&canonical)?;
            if !meta.file_type().is_dir() {
                return Err(Error::InvalidInput(format!(
                    "private child parent is not a directory: {}",
                    path.display()
                )));
            }
            if validate_private_security(&canonical).is_ok()
                || owner_is_current_user(&canonical)?
                || is_system_temp(&canonical)
            {
                return Ok(canonical);
            }
            Err(Error::InvalidInput(format!(
                "private child parent is not a protected user directory or system temp directory: {}",
                path.display()
            )))
        }
    }

    fn last_error() -> std::io::Error {
        std::io::Error::last_os_error()
    }

    fn wide_null(value: &str) -> Vec<u16> {
        OsStr::new(value)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn wide_path(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn is_reparse(path: &Path) -> std::io::Result<bool> {
        let wide = wide_path(path);
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            return Err(last_error());
        }
        Ok(attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }

    fn has_reparse_component(path: &Path) -> std::io::Result<bool> {
        for ancestor in path.ancestors() {
            if ancestor.as_os_str().is_empty() {
                continue;
            }
            match is_reparse(ancestor) {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(false)
    }

    fn is_system_temp(path: &Path) -> bool {
        ["TEMP", "TMP"]
            .into_iter()
            .filter_map(std::env::var_os)
            .any(|value| {
                fs::canonicalize(PathBuf::from(value))
                    .map(|candidate| candidate == path)
                    .unwrap_or(false)
            })
    }

    fn open_file(
        path: &Path,
        access: u32,
        disposition: u32,
        flags: u32,
        security: Option<&SecurityDescriptor>,
    ) -> std::io::Result<File> {
        let wide = wide_path(path);
        let attrs = security.map(|descriptor| descriptor.attributes());
        let security_ptr = attrs
            .as_ref()
            .map(|attrs| attrs as *const SECURITY_ATTRIBUTES)
            .unwrap_or(null());
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                security_ptr,
                disposition,
                flags,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(last_error());
        }
        Ok(unsafe { File::from_raw_handle(handle as RawHandle) })
    }

    fn directory_identity(path: &Path) -> Result<PrivateDirIdentity> {
        let handle = open_file(
            path,
            FILE_READ_ATTRIBUTES,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        let ok = unsafe { GetFileInformationByHandle(handle.as_raw_handle() as HANDLE, &mut info) };
        if ok == FALSE {
            return Err(Error::Io(last_error()));
        }
        Ok(PrivateDirIdentity {
            volume_serial: info.dwVolumeSerialNumber,
            file_index_high: info.nFileIndexHigh,
            file_index_low: info.nFileIndexLow,
        })
    }

    fn current_user_sid_bytes() -> std::io::Result<Vec<u8>> {
        let mut token = null_mut();
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == FALSE {
            return Err(last_error());
        }
        let result = current_user_sid_bytes_from_token(token);
        unsafe {
            let _ = CloseHandle(token);
        }
        result
    }

    fn current_user_sid_bytes_from_token(token: HANDLE) -> std::io::Result<Vec<u8>> {
        let mut length = 0u32;
        unsafe {
            let _ = GetTokenInformation(token, TokenUser, null_mut(), 0, &mut length);
        }
        if length == 0 {
            return Err(last_error());
        }
        let mut buffer = vec![0u8; length as usize];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                length,
                &mut length,
            )
        };
        if ok == FALSE {
            return Err(last_error());
        }
        let user = unsafe { &*(buffer.as_ptr().cast::<TOKEN_USER>()) };
        let sid_length = unsafe { GetLengthSid(user.User.Sid) } as usize;
        if sid_length == 0 {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "current Windows token has no user SID",
            ));
        }
        let mut sid = vec![0u8; sid_length];
        unsafe {
            std::ptr::copy_nonoverlapping(user.User.Sid.cast::<u8>(), sid.as_mut_ptr(), sid_length);
        }
        Ok(sid)
    }

    fn current_user_sid_string() -> std::io::Result<String> {
        let sid = current_user_sid_bytes()?;
        let mut string_sid = null_mut();
        let ok = unsafe { ConvertSidToStringSidW(sid.as_ptr().cast_mut().cast(), &mut string_sid) };
        if ok == FALSE || string_sid.is_null() {
            return Err(last_error());
        }
        let value = unsafe {
            let mut length = 0usize;
            while *string_sid.add(length) != 0 {
                length += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(string_sid, length))
        };
        unsafe {
            let _ = windows_sys::Win32::Foundation::LocalFree(string_sid as HLOCAL);
        }
        Ok(value)
    }

    fn set_private_security(path: &Path) -> Result<()> {
        if is_reparse(path)? {
            return Err(Error::InvalidInput(format!(
                "refusing to change security on a Windows reparse point: {}",
                path.display()
            )));
        }
        if !owner_is_current_user(path)? {
            return Err(Error::InvalidInput(format!(
                "Windows private object is not owned by the current user: {}",
                path.display()
            )));
        }
        let descriptor = SecurityDescriptor::new()?;
        let dacl = descriptor.dacl()?;
        let wide = wide_path(path);
        let result = unsafe {
            SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        if result != 0 {
            return Err(Error::Io(std::io::Error::from_raw_os_error(result as i32)));
        }
        Ok(())
    }

    fn validate_private_security(path: &Path) -> Result<()> {
        let wide = wide_path(path);
        let mut owner = null_mut();
        let mut dacl = null_mut();
        let mut descriptor = null_mut();
        let result = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        };
        if result != 0 {
            return Err(Error::Io(std::io::Error::from_raw_os_error(result as i32)));
        }
        let validation = validate_descriptor(owner, dacl, descriptor);
        unsafe {
            let _ = windows_sys::Win32::Foundation::LocalFree(descriptor as HLOCAL);
        }
        validation
    }

    fn validate_descriptor(
        owner: PSID,
        dacl: *mut ACL,
        descriptor: PSECURITY_DESCRIPTOR,
    ) -> Result<()> {
        if owner.is_null() || dacl.is_null() || descriptor.is_null() {
            return Err(Error::InvalidInput(
                "Windows private object has incomplete security descriptor".into(),
            ));
        }
        let current_sid = current_user_sid_bytes()?;
        let current_sid = current_sid.as_ptr().cast_mut().cast();
        if unsafe { EqualSid(owner, current_sid) } == FALSE {
            return Err(Error::InvalidInput(
                "Windows private object owner is not the current user".into(),
            ));
        }
        let mut control = SECURITY_DESCRIPTOR_CONTROL::default();
        let mut revision = 0u32;
        if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == FALSE
        {
            return Err(Error::Io(last_error()));
        }
        if control & (SE_DACL_PRESENT | SE_DACL_PROTECTED) != (SE_DACL_PRESENT | SE_DACL_PROTECTED)
        {
            return Err(Error::InvalidInput(
                "Windows private object DACL is not protected".into(),
            ));
        }
        let mut info = ACL_SIZE_INFORMATION::default();
        if unsafe {
            GetAclInformation(
                dacl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                windows_sys::Win32::Security::AclSizeInformation,
            )
        } == FALSE
        {
            return Err(Error::Io(last_error()));
        }
        if info.AceCount != 2 {
            return Err(Error::InvalidInput(
                "Windows private object DACL contains unexpected trustees".into(),
            ));
        }
        let mut saw_user = false;
        let mut saw_system = false;
        for index in 0..info.AceCount {
            let mut ace = null_mut();
            if unsafe { GetAce(dacl, index, &mut ace) } == FALSE || ace.is_null() {
                return Err(Error::Io(last_error()));
            }
            let header = unsafe { &*(ace.cast::<ACE_HEADER>()) };
            if header.AceType != ACE_ACCESS_ALLOWED || header.AceFlags & INHERITED_ACE != 0 {
                return Err(Error::InvalidInput(
                    "Windows private object DACL contains an unsafe ACE".into(),
                ));
            }
            let allowed = unsafe { &*(ace.cast::<ACCESS_ALLOWED_ACE>()) };
            if allowed.Mask != GENERIC_ALL {
                return Err(Error::InvalidInput(
                    "Windows private object DACL grants unexpected rights".into(),
                ));
            }
            let ace_sid = (&allowed.SidStart as *const u32).cast_mut().cast();
            if unsafe { EqualSid(ace_sid, current_sid) } != FALSE {
                saw_user = true;
            } else if is_local_system_sid(ace_sid)? {
                saw_system = true;
            } else {
                return Err(Error::InvalidInput(
                    "Windows private object DACL grants access to another SID".into(),
                ));
            }
        }
        if !saw_user || !saw_system {
            return Err(Error::InvalidInput(
                "Windows private object DACL must contain current user and SYSTEM".into(),
            ));
        }
        Ok(())
    }

    fn is_local_system_sid(sid: PSID) -> std::io::Result<bool> {
        let system = [1u8, 1, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 18, 0, 0, 0];
        Ok(unsafe { EqualSid(sid, system.as_ptr().cast_mut().cast()) } != FALSE)
    }

    fn owner_is_current_user(path: &Path) -> std::io::Result<bool> {
        let wide = wide_path(path);
        let mut owner = null_mut();
        let mut descriptor = null_mut();
        let result = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            )
        };
        if result != 0 {
            return Err(std::io::Error::from_raw_os_error(result as i32));
        }
        let current = current_user_sid_bytes()?;
        let same = !owner.is_null()
            && unsafe { EqualSid(owner, current.as_ptr().cast_mut().cast()) } != FALSE;
        unsafe {
            let _ = windows_sys::Win32::Foundation::LocalFree(descriptor as HLOCAL);
        }
        Ok(same)
    }
}

#[cfg(not(any(unix, windows)))]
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
        fn create_private_temp_with_suffix(
            &self,
            _: &Path,
            _: &str,
            _: &str,
        ) -> Result<PrivateTemp> {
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

#[cfg(not(any(unix, windows)))]
static PRIVATE_FS: unsupported::UnsupportedPrivateFs = unsupported::UnsupportedPrivateFs;

#[cfg(windows)]
static PRIVATE_FS: windows::WindowsPrivateFs = windows::WindowsPrivateFs;

pub fn private_fs() -> &'static dyn PrivateFs {
    &PRIVATE_FS
}

pub fn write_private_temp(parent: &Path, prefix: &str, bytes: &[u8]) -> Result<PrivateTemp> {
    write_private_temp_with_suffix(parent, prefix, "", bytes)
}

pub fn write_private_temp_with_suffix(
    parent: &Path,
    prefix: &str,
    suffix: &str,
    bytes: &[u8],
) -> Result<PrivateTemp> {
    let mut temp = private_fs().create_private_temp_with_suffix(parent, prefix, suffix)?;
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

    #[cfg(windows)]
    #[test]
    fn windows_validation_rejects_reparse_point_and_broad_dacl() {
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::null_mut;
        use windows_sys::Win32::Security::Authorization::{SetNamedSecurityInfoW, SE_FILE_OBJECT};
        use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        private_fs()
            .atomic_write_private(&target, b"fixture")
            .unwrap();

        let link = dir.path().join("link");
        match std::os::windows::fs::symlink_file(&target, &link) {
            Ok(()) => assert!(private_fs().validate_private_regular_file(&link).is_err()),
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {}
            Err(error) => panic!("could not create Windows reparse-point fixture: {error}"),
        }

        let wide = target
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let result = unsafe {
            SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        assert_eq!(result, 0);
        assert!(private_fs().validate_private_regular_file(&target).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_private_temp_creates_missing_private_parent() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("runtime").join("tmp");
        let temp = write_private_temp(&parent, "fixture", b"data").unwrap();

        assert!(parent.is_dir());
        assert!(private_fs().validate_private_dir(&parent).is_ok());
        assert!(private_fs()
            .validate_private_regular_file(temp.path())
            .is_ok());
        let path = temp.path().to_path_buf();
        drop(temp);
        assert!(!path.exists());
    }

    #[cfg(windows)]
    #[test]
    fn windows_private_lock_rejects_reparse_point_without_touching_target() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.lock");
        let link = dir.path().join("link.lock");
        private_fs()
            .atomic_write_private(&target, b"untouched")
            .unwrap();

        match std::os::windows::fs::symlink_file(&target, &link) {
            Ok(()) => {
                assert!(private_fs().acquire_lock(&link).is_err());
                assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
            }
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => (),
            Err(error) => panic!("could not create Windows reparse-point fixture: {error}"),
        }
    }
}

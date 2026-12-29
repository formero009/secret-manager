use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sm_core::platform::{private_fs, PrivateLock};

/// Immutable identity of the executable that owns a daemon process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutableIdentity {
    pub path: PathBuf,
    pub fingerprint: String,
    /// Windows process identity is tied to the current user SID. Unix uses
    /// the UID carried by the local socket peer credentials instead.
    pub sid: Option<String>,
}

/// Process and singleton lifecycle seam for the local daemon.
pub trait ProcessControl: Send + Sync {
    fn acquire_singleton(&self, path: &Path) -> anyhow::Result<PrivateLock>;
    fn current_executable_identity(&self) -> anyhow::Result<ExecutableIdentity>;
    fn spawn_detached(
        &self,
        executable: &ExecutableIdentity,
        home: &Path,
        log: &Path,
    ) -> anyhow::Result<()>;
    fn executable_identity(&self, pid: i32) -> anyhow::Result<Option<ExecutableIdentity>>;
    #[allow(dead_code)]
    fn is_alive(&self, pid: i32, expected: &ExecutableIdentity) -> anyhow::Result<bool>;
    fn terminate(
        &self,
        pid: i32,
        expected: &ExecutableIdentity,
        graceful_timeout: Duration,
    ) -> anyhow::Result<()>;
}

#[cfg(all(test, any(unix, windows)))]
pub(crate) static PROCESS_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(unix)]
mod unix {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::Instant;

    #[derive(Debug, Clone, Copy, Default)]
    pub(super) struct UnixProcessControl;

    impl ProcessControl for UnixProcessControl {
        fn acquire_singleton(&self, path: &Path) -> anyhow::Result<PrivateLock> {
            private_fs().acquire_lock(path).map_err(|error| {
                anyhow::anyhow!(
                    "another sm daemon already holds {}: {error}",
                    path.display()
                )
            })
        }

        fn current_executable_identity(&self) -> anyhow::Result<ExecutableIdentity> {
            let path = std::env::current_exe()?;
            identity_for_path(&path)
        }

        fn spawn_detached(
            &self,
            executable: &ExecutableIdentity,
            home: &Path,
            log: &Path,
        ) -> anyhow::Result<()> {
            private_fs().atomic_write_private(log, &[])?;
            let log_file = OpenOptions::new().append(true).open(log)?;
            // A joining CLI can be the session leader of a short-lived TTY.
            // Leave its foreground process group before the terminal closes.
            Command::new(&executable.path)
                .process_group(0)
                .args(["daemon", "run"])
                .env("SM_HOME", home)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::from(log_file))
                .spawn()?;
            Ok(())
        }

        fn executable_identity(&self, pid: i32) -> anyhow::Result<Option<ExecutableIdentity>> {
            executable_identity_for_pid(pid)
        }

        fn is_alive(&self, pid: i32, expected: &ExecutableIdentity) -> anyhow::Result<bool> {
            let Some(actual) = self.executable_identity(pid)? else {
                return Ok(false);
            };
            if &actual != expected {
                return Ok(false);
            }
            raw_is_alive(pid)
        }

        fn terminate(
            &self,
            pid: i32,
            expected: &ExecutableIdentity,
            graceful_timeout: Duration,
        ) -> anyhow::Result<()> {
            let Some(actual) = self.executable_identity(pid)? else {
                return Ok(());
            };
            if &actual != expected {
                anyhow::bail!("refusing to signal pid {pid}: executable identity mismatch");
            }
            if !raw_is_alive(pid)? {
                return Ok(());
            }
            signal(pid, libc::SIGTERM)?;
            let started = Instant::now();
            while started.elapsed() < graceful_timeout {
                let Some(actual) = self.executable_identity(pid)? else {
                    return Ok(());
                };
                if &actual != expected {
                    anyhow::bail!("refusing to force-stop pid {pid}: executable identity changed");
                }
                if !raw_is_alive(pid)? {
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(50));
            }
            let Some(actual) = self.executable_identity(pid)? else {
                return Ok(());
            };
            if &actual != expected {
                anyhow::bail!("refusing to force-stop pid {pid}: executable identity changed");
            }
            if raw_is_alive(pid)? {
                signal(pid, libc::SIGKILL)?;
            }
            Ok(())
        }
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::ffi::OsString;
    use std::fs::OpenOptions;
    use std::io::ErrorKind;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{
        CloseHandle, FALSE, HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{
        GetLengthSid, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
        TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW, DETACHED_PROCESS,
        PROCESS_NAME_WIN32, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };

    const PROCESS_ACCESS: u32 =
        PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;

    #[derive(Debug, Clone, Copy, Default)]
    pub(super) struct WindowsProcessControl;

    impl ProcessControl for WindowsProcessControl {
        fn acquire_singleton(&self, path: &Path) -> anyhow::Result<PrivateLock> {
            private_fs().acquire_lock(path).map_err(|error| {
                anyhow::anyhow!(
                    "another sm daemon already holds {}: {error}",
                    path.display()
                )
            })
        }

        fn current_executable_identity(&self) -> anyhow::Result<ExecutableIdentity> {
            identity_for_path(&std::env::current_exe()?)
        }

        fn spawn_detached(
            &self,
            executable: &ExecutableIdentity,
            home: &Path,
            log: &Path,
        ) -> anyhow::Result<()> {
            private_fs().atomic_write_private(log, &[])?;
            let log_file = OpenOptions::new().append(true).open(log)?;
            Command::new(&executable.path)
                .args(["daemon", "run"])
                .env("SM_HOME", home)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::from(log_file))
                .creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW)
                .spawn()?;
            Ok(())
        }

        fn executable_identity(&self, pid: i32) -> anyhow::Result<Option<ExecutableIdentity>> {
            executable_identity_for_pid(pid)
        }

        fn is_alive(&self, pid: i32, expected: &ExecutableIdentity) -> anyhow::Result<bool> {
            let Some(actual) = self.executable_identity(pid)? else {
                return Ok(false);
            };
            if &actual != expected {
                return Ok(false);
            }
            let handle = match open_process(pid, PROCESS_ACCESS) {
                Ok(handle) => handle,
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
                Err(error) => return Err(error.into()),
            };
            let state = unsafe { WaitForSingleObject(handle, 0) };
            unsafe {
                let _ = CloseHandle(handle);
            }
            match state {
                WAIT_TIMEOUT => Ok(true),
                WAIT_OBJECT_0 => Ok(false),
                WAIT_FAILED => Err(std::io::Error::last_os_error().into()),
                _ => Ok(false),
            }
        }

        fn terminate(
            &self,
            pid: i32,
            expected: &ExecutableIdentity,
            graceful_timeout: Duration,
        ) -> anyhow::Result<()> {
            let Some(actual) = self.executable_identity(pid)? else {
                return Ok(());
            };
            if &actual != expected {
                anyhow::bail!("refusing to terminate pid {pid}: executable identity mismatch");
            }
            let handle = open_process(
                pid,
                PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            )?;
            let state = unsafe { WaitForSingleObject(handle, 0) };
            if state == WAIT_OBJECT_0 {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                return Ok(());
            }
            if state == WAIT_FAILED {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                return Err(std::io::Error::last_os_error().into());
            }
            if !same_process_identity(pid, expected)? {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                anyhow::bail!("refusing to terminate pid {pid}: executable identity changed");
            }
            if unsafe { TerminateProcess(handle, 1) } == FALSE {
                let error = std::io::Error::last_os_error();
                unsafe {
                    let _ = CloseHandle(handle);
                }
                return Err(error.into());
            }
            let timeout_ms = graceful_timeout.as_millis().min(u32::MAX as u128) as u32;
            let state = unsafe { WaitForSingleObject(handle, timeout_ms) };
            unsafe {
                let _ = CloseHandle(handle);
            }
            if state == WAIT_TIMEOUT {
                anyhow::bail!("Windows daemon pid {pid} did not terminate after the deadline");
            }
            if state == WAIT_FAILED {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(())
        }
    }

    fn open_process(pid: i32, access: u32) -> std::io::Result<HANDLE> {
        if pid <= 0 {
            return Err(std::io::Error::new(
                ErrorKind::NotFound,
                "invalid Windows process ID",
            ));
        }
        let handle = unsafe { OpenProcess(access, FALSE, pid as u32) };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        Ok(handle)
    }

    pub(crate) fn executable_identity_for_pid(
        pid: i32,
    ) -> anyhow::Result<Option<ExecutableIdentity>> {
        let handle = match open_process(pid, PROCESS_ACCESS) {
            Ok(handle) => handle,
            Err(error) if matches!(error.raw_os_error(), Some(2 | 6 | 87)) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let result: anyhow::Result<ExecutableIdentity> = (|| {
            let path = process_image_path(handle)?;
            let sid = process_sid(handle)?;
            identity_for_path_and_sid(&path, Some(sid))
        })();
        unsafe {
            let _ = CloseHandle(handle);
        }
        Ok(Some(result?))
    }

    fn same_process_identity(pid: i32, expected: &ExecutableIdentity) -> anyhow::Result<bool> {
        Ok(executable_identity_for_pid(pid)?.as_ref() == Some(expected))
    }

    fn process_image_path(handle: HANDLE) -> std::io::Result<PathBuf> {
        let mut buffer = vec![0u16; 32 * 1024];
        let mut length = buffer.len() as u32;
        let ok = unsafe {
            QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buffer.as_mut_ptr(), &mut length)
        };
        if ok == FALSE {
            return Err(std::io::Error::last_os_error());
        }
        buffer.truncate(length as usize);
        Ok(PathBuf::from(OsString::from_wide(&buffer)))
    }

    fn process_sid(handle: HANDLE) -> std::io::Result<String> {
        let mut token = null_mut();
        let ok = unsafe { OpenProcessToken(handle, TOKEN_QUERY, &mut token) };
        if ok == FALSE {
            return Err(std::io::Error::last_os_error());
        }
        let result = token_sid(token);
        unsafe {
            let _ = CloseHandle(token);
        }
        result
    }

    fn token_sid(token: HANDLE) -> std::io::Result<String> {
        let mut length = 0u32;
        unsafe {
            let _ = GetTokenInformation(token, TokenUser, null_mut(), 0, &mut length);
        }
        if length == 0 {
            return Err(std::io::Error::last_os_error());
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
            return Err(std::io::Error::last_os_error());
        }
        let user = unsafe { &*(buffer.as_ptr().cast::<TOKEN_USER>()) };
        let sid_length = unsafe { GetLengthSid(user.User.Sid) } as usize;
        let mut string_sid = null_mut();
        let ok = unsafe { ConvertSidToStringSidW(user.User.Sid, &mut string_sid) };
        if ok == FALSE || string_sid.is_null() || sid_length == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut length = 0usize;
        unsafe {
            while *string_sid.add(length) != 0 {
                length += 1;
            }
        }
        let value =
            unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(string_sid, length)) };
        unsafe {
            let _ = windows_sys::Win32::Foundation::LocalFree(
                string_sid as windows_sys::Win32::Foundation::HLOCAL,
            );
        }
        Ok(value)
    }

    pub(crate) fn current_user_sid() -> anyhow::Result<String> {
        process_sid(unsafe { GetCurrentProcess() }).map_err(Into::into)
    }

    pub(crate) fn identity_for_path_and_sid(
        path: &Path,
        sid: Option<String>,
    ) -> anyhow::Result<ExecutableIdentity> {
        let path = std::fs::canonicalize(path)?;
        Ok(ExecutableIdentity {
            fingerprint: fingerprint_file(&path)?,
            path,
            sid,
        })
    }
}

#[cfg(not(any(unix, windows)))]
mod unsupported {
    use super::*;

    #[derive(Debug, Clone, Copy, Default)]
    pub(super) struct UnsupportedProcessControl;

    fn unsupported() -> anyhow::Error {
        anyhow::anyhow!("process control adapter is not implemented on this platform")
    }

    impl ProcessControl for UnsupportedProcessControl {
        fn acquire_singleton(&self, _: &Path) -> anyhow::Result<PrivateLock> {
            Err(unsupported())
        }
        fn current_executable_identity(&self) -> anyhow::Result<ExecutableIdentity> {
            Err(unsupported())
        }
        fn spawn_detached(&self, _: &ExecutableIdentity, _: &Path, _: &Path) -> anyhow::Result<()> {
            Err(unsupported())
        }
        fn executable_identity(&self, _: i32) -> anyhow::Result<Option<ExecutableIdentity>> {
            Err(unsupported())
        }
        fn is_alive(&self, _: i32, _: &ExecutableIdentity) -> anyhow::Result<bool> {
            Err(unsupported())
        }
        fn terminate(&self, _: i32, _: &ExecutableIdentity, _: Duration) -> anyhow::Result<()> {
            Err(unsupported())
        }
    }
}

#[cfg(unix)]
static PROCESS_CONTROL: unix::UnixProcessControl = unix::UnixProcessControl;
#[cfg(not(any(unix, windows)))]
static PROCESS_CONTROL: unsupported::UnsupportedProcessControl =
    unsupported::UnsupportedProcessControl;

#[cfg(windows)]
static PROCESS_CONTROL: windows::WindowsProcessControl = windows::WindowsProcessControl;

pub fn process_control() -> &'static dyn ProcessControl {
    &PROCESS_CONTROL
}

#[cfg(not(windows))]
pub(crate) fn identity_for_path(path: &Path) -> anyhow::Result<ExecutableIdentity> {
    let path = std::fs::canonicalize(path)?;
    Ok(ExecutableIdentity {
        fingerprint: fingerprint_file(&path)?,
        path,
        sid: None,
    })
}

#[cfg(windows)]
pub(crate) fn identity_for_path(path: &Path) -> anyhow::Result<ExecutableIdentity> {
    windows::identity_for_path_and_sid(path, Some(windows::current_user_sid()?))
}

#[cfg(unix)]
pub(crate) fn executable_identity_for_pid(pid: i32) -> anyhow::Result<Option<ExecutableIdentity>> {
    if pid <= 0 {
        return Ok(None);
    }
    let path = match executable_path_for_pid(pid) {
        Ok(path) => path,
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                || error.raw_os_error() == Some(libc::ESRCH) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    };
    Ok(Some(identity_for_path(&path)?))
}

#[cfg(windows)]
#[allow(dead_code)]
pub(crate) fn executable_identity_for_pid(pid: i32) -> anyhow::Result<Option<ExecutableIdentity>> {
    windows::executable_identity_for_pid(pid)
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn executable_identity_for_pid(_: i32) -> anyhow::Result<Option<ExecutableIdentity>> {
    Err(unsupported_identity())
}

#[cfg(target_os = "linux")]
fn executable_path_for_pid(pid: i32) -> std::io::Result<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe"))
}

#[cfg(target_os = "macos")]
fn executable_path_for_pid(pid: i32) -> std::io::Result<PathBuf> {
    let mut buffer = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let length =
        unsafe { libc::proc_pidpath(pid, buffer.as_mut_ptr().cast(), buffer.len() as u32) };
    if length <= 0 {
        return Err(std::io::Error::last_os_error());
    }
    buffer.truncate(length as usize);
    Ok(PathBuf::from(String::from_utf8_lossy(&buffer).into_owned()))
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn executable_path_for_pid(_: i32) -> std::io::Result<PathBuf> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "process executable lookup is not implemented on this Unix platform",
    ))
}

#[cfg(unix)]
fn raw_is_alive(pid: i32) -> anyhow::Result<bool> {
    if pid <= 0 {
        return Ok(false);
    }
    let result = unsafe { libc::kill(pid, 0) };
    if result == 0 {
        return Ok(true);
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::ESRCH) => Ok(false),
        Some(libc::EPERM) => Ok(true),
        _ => Err(std::io::Error::last_os_error().into()),
    }
}

#[cfg(unix)]
fn signal(pid: i32, signal: i32) -> anyhow::Result<()> {
    if unsafe { libc::kill(pid, signal) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().into())
    }
}

fn fingerprint_file(path: &Path) -> std::io::Result<String> {
    const FNV_OFFSET: u64 = 0xcbf29ce484222325;
    const FNV_PRIME: u64 = 0x100000001b3;

    let mut file = File::open(path)?;
    let mut buffer = [0u8; 64 * 1024];
    let mut hash = FNV_OFFSET;
    let mut size = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        size += read as u64;
        for byte in &buffer[..read] {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    }
    Ok(format!("fnv1a64:{size}:{hash:016x}"))
}

#[cfg(not(any(unix, windows)))]
fn unsupported_identity() -> anyhow::Error {
    anyhow::anyhow!("process identity adapter is not implemented on this platform")
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn daemon_lock_is_exclusive() {
        let _test_guard = PROCESS_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("daemon.lock");
        let first = process_control().acquire_singleton(&lock_path).unwrap();
        let second = process_control().acquire_singleton(&lock_path);
        assert!(second.is_err());
        drop(second);
        drop(first);
        assert!(process_control().acquire_singleton(&lock_path).is_ok());
    }

    #[test]
    fn terminate_refuses_unrelated_process_identity() {
        let _test_guard = PROCESS_TEST_LOCK.lock().unwrap();
        let mut child = std::process::Command::new("sleep")
            .arg("10")
            .spawn()
            .unwrap();
        let expected = process_control().current_executable_identity().unwrap();
        let result =
            process_control().terminate(child.id() as i32, &expected, Duration::from_millis(100));
        assert!(result.is_err());
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        let _ = child.wait();
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn windows_identity_includes_current_user_sid() {
        let _test_guard = PROCESS_TEST_LOCK.lock().unwrap();
        let identity = process_control().current_executable_identity().unwrap();
        assert!(identity.sid.as_deref().is_some_and(|sid| !sid.is_empty()));
    }

    #[test]
    fn windows_stop_refuses_pid_reuse_by_another_image() {
        let _test_guard = PROCESS_TEST_LOCK.lock().unwrap();
        let mut child = Command::new("cmd.exe")
            .args(["/C", "ping", "127.0.0.1", "-n", "11", "-w", "1000"])
            .spawn()
            .unwrap();
        let expected = process_control().current_executable_identity().unwrap();
        let result =
            process_control().terminate(child.id() as i32, &expected, Duration::from_millis(100));
        assert!(result.is_err());
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        let _ = child.wait();
    }

    #[test]
    fn windows_stale_pid_is_reported_dead_without_signalling() {
        let _test_guard = PROCESS_TEST_LOCK.lock().unwrap();
        let expected = process_control().current_executable_identity().unwrap();
        assert!(!process_control().is_alive(i32::MAX, &expected).unwrap());
    }
}

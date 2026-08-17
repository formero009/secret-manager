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

#[cfg(all(test, unix))]
pub(crate) static PROCESS_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(unix)]
mod unix {
    use super::*;
    use std::fs::OpenOptions;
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
            Command::new(&executable.path)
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

#[cfg(not(unix))]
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
#[cfg(not(unix))]
static PROCESS_CONTROL: unsupported::UnsupportedProcessControl =
    unsupported::UnsupportedProcessControl;

pub fn process_control() -> &'static dyn ProcessControl {
    &PROCESS_CONTROL
}

pub(crate) fn identity_for_path(path: &Path) -> anyhow::Result<ExecutableIdentity> {
    let path = std::fs::canonicalize(path)?;
    Ok(ExecutableIdentity {
        fingerprint: fingerprint_file(&path)?,
        path,
    })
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

#[cfg(not(unix))]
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

#[cfg(not(unix))]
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

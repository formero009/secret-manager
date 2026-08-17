use std::path::Path;
use std::time::Duration;

use sm_core::platform::{private_fs, PrivateLock};

/// Process and singleton lifecycle seam for the local daemon.
pub trait ProcessControl: Send + Sync {
    fn acquire_singleton(&self, path: &Path) -> anyhow::Result<PrivateLock>;
    fn spawn_detached(&self, executable: &Path, home: &Path, log: &Path) -> anyhow::Result<()>;
    fn is_alive(&self, pid: i32) -> bool;
    fn terminate(&self, pid: i32, graceful_timeout: Duration) -> anyhow::Result<()>;
}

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

        fn spawn_detached(&self, executable: &Path, home: &Path, log: &Path) -> anyhow::Result<()> {
            private_fs().atomic_write_private(log, &[])?;
            let log_file = OpenOptions::new().append(true).open(log)?;
            Command::new(executable)
                .args(["daemon", "run"])
                .env("SM_HOME", home)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::from(log_file))
                .spawn()?;
            Ok(())
        }

        fn is_alive(&self, pid: i32) -> bool {
            if pid <= 0 {
                return false;
            }
            unsafe {
                kill_fn(pid, 0) == 0 || std::io::Error::last_os_error().raw_os_error() == Some(1)
            }
        }

        fn terminate(&self, pid: i32, graceful_timeout: Duration) -> anyhow::Result<()> {
            if !self.is_alive(pid) {
                return Ok(());
            }
            unsafe { kill_fn(pid, 15) };
            let started = Instant::now();
            while started.elapsed() < graceful_timeout {
                if !self.is_alive(pid) {
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(50));
            }
            if self.is_alive(pid) {
                unsafe { kill_fn(pid, 9) };
            }
            Ok(())
        }
    }

    #[link(name = "c")]
    unsafe extern "C" {
        #[link_name = "kill"]
        fn kill_fn(pid: i32, signal: i32) -> i32;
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
        fn spawn_detached(&self, _: &Path, _: &Path, _: &Path) -> anyhow::Result<()> {
            Err(unsupported())
        }
        fn is_alive(&self, _: i32) -> bool {
            false
        }
        fn terminate(&self, _: i32, _: Duration) -> anyhow::Result<()> {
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn daemon_lock_is_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("daemon.lock");
        let first = process_control().acquire_singleton(&lock_path).unwrap();
        assert!(process_control().acquire_singleton(&lock_path).is_err());
        drop(first);
        assert!(process_control().acquire_singleton(&lock_path).is_ok());
    }
}

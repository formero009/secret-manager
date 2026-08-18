use std::path::{Path, PathBuf};

use crate::{Error, Result};

/// Platform-owned path policy used by the rest of the application.
///
/// This is intentionally small: callers only need the resolved home directory,
/// the user SSH trust file, and the local RPC endpoint path.  OS-specific
/// environment variables and endpoint naming stay inside the adapter.
pub trait PlatformPaths: Send + Sync {
    fn home_dir(&self) -> Result<PathBuf>;

    fn default_sm_home(&self) -> Result<PathBuf> {
        Ok(self.home_dir()?.join(".sm"))
    }

    fn default_known_hosts(&self) -> PathBuf {
        if let Some(path) = std::env::var_os("SM_KNOWN_HOSTS") {
            if !path.is_empty() {
                return PathBuf::from(path);
            }
        }
        self.home_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(".ssh/known_hosts")
    }

    fn rpc_endpoint_path(&self, runtime_dir: &Path) -> PathBuf;
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, Default)]
struct UnixPlatformPaths;

#[cfg(unix)]
impl PlatformPaths for UnixPlatformPaths {
    fn home_dir(&self) -> Result<PathBuf> {
        std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| Error::Internal("cannot determine home directory".into()))
    }

    fn rpc_endpoint_path(&self, runtime_dir: &Path) -> PathBuf {
        runtime_dir.join("smd.sock")
    }
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy, Default)]
struct WindowsPlatformPaths;

#[cfg(windows)]
impl PlatformPaths for WindowsPlatformPaths {
    fn home_dir(&self) -> Result<PathBuf> {
        if let Some(path) = std::env::var_os("USERPROFILE").filter(|value| !value.is_empty()) {
            return Ok(PathBuf::from(path));
        }
        let drive = std::env::var_os("HOMEDRIVE").unwrap_or_default();
        let path = std::env::var_os("HOMEPATH").unwrap_or_default();
        if !drive.is_empty() && !path.is_empty() {
            return Ok(PathBuf::from(drive).join(path));
        }
        Err(Error::Internal(
            "cannot determine Windows user home directory".into(),
        ))
    }

    fn rpc_endpoint_path(&self, runtime_dir: &Path) -> PathBuf {
        runtime_dir.join("rpc-endpoint.json")
    }
}

#[cfg(not(any(unix, windows)))]
#[derive(Debug, Clone, Copy, Default)]
struct UnsupportedPlatformPaths;

#[cfg(not(any(unix, windows)))]
impl PlatformPaths for UnsupportedPlatformPaths {
    fn home_dir(&self) -> Result<PathBuf> {
        Err(Error::Internal("platform paths are not implemented".into()))
    }

    fn rpc_endpoint_path(&self, runtime_dir: &Path) -> PathBuf {
        runtime_dir.join("rpc-endpoint.json")
    }
}

#[cfg(unix)]
static PLATFORM_PATHS: UnixPlatformPaths = UnixPlatformPaths;

#[cfg(windows)]
static PLATFORM_PATHS: WindowsPlatformPaths = WindowsPlatformPaths;

#[cfg(not(any(unix, windows)))]
static PLATFORM_PATHS: UnsupportedPlatformPaths = UnsupportedPlatformPaths;

pub fn platform_paths() -> &'static dyn PlatformPaths {
    &PLATFORM_PATHS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn unix_layout_uses_runtime_socket_and_user_ssh_trust_file() {
        let runtime = Path::new("/tmp/sm-platform-runtime");
        assert_eq!(
            platform_paths().rpc_endpoint_path(runtime),
            runtime.join("smd.sock")
        );
        assert!(platform_paths()
            .default_known_hosts()
            .ends_with(".ssh/known_hosts"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_layout_uses_endpoint_descriptor_and_user_ssh_trust_file() {
        let runtime = Path::new(r"C:\Temp\sm-platform-runtime");
        assert_eq!(
            platform_paths().rpc_endpoint_path(runtime),
            runtime.join("rpc-endpoint.json")
        );
        assert!(platform_paths()
            .default_known_hosts()
            .ends_with(r".ssh\known_hosts"));
    }
}

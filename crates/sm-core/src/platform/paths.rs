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

#[derive(Debug, Clone, Copy, Default)]
struct UnixPlatformPaths;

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

/// Temporary path adapter for targets that do not yet have a PM implementation.
///
/// Keeping this adapter explicit makes unsupported platforms fail at the
/// platform seam instead of leaking conditional code into vault callers.
#[cfg(not(unix))]
#[derive(Debug, Clone, Copy, Default)]
struct UnsupportedPlatformPaths;

#[cfg(not(unix))]
impl PlatformPaths for UnsupportedPlatformPaths {
    fn home_dir(&self) -> Result<PathBuf> {
        std::env::var_os("USERPROFILE")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| Error::Internal("cannot determine home directory".into()))
    }

    fn rpc_endpoint_path(&self, runtime_dir: &Path) -> PathBuf {
        runtime_dir.join("rpc-endpoint.json")
    }
}

#[cfg(unix)]
static PLATFORM_PATHS: UnixPlatformPaths = UnixPlatformPaths;

#[cfg(not(unix))]
static PLATFORM_PATHS: UnsupportedPlatformPaths = UnsupportedPlatformPaths;

pub fn platform_paths() -> &'static dyn PlatformPaths {
    &PLATFORM_PATHS
}

#[cfg(test)]
mod tests {
    use super::*;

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
}

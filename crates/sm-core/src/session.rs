//! Session hygiene helper.
//!
//! Plaintext `MasterKey` material is NEVER persisted to `$SM_HOME/runtime/session`.
//! The daemon holds `MasterKey` strictly in process memory (`ZeroizeOnDrop`) via
//! online Hub share reconstruction or bounded TTY `sm offline-unlock`.

use crate::error::Result;
use crate::paths::SmPaths;
use crate::platform::private_fs;

pub struct Session;

impl Session {
    /// Remove any legacy plaintext `$SM_HOME/runtime/session` file if present on disk.
    pub fn purge_legacy_file(paths: &SmPaths) -> Result<()> {
        let path = paths.session_file();
        if fs_err::symlink_metadata(&path).is_ok() {
            private_fs().remove_private(&path)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purge_legacy_session_file_removes_plaintext_artifact() {
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path());
        private_fs()
            .ensure_private_dir(&paths.runtime_dir())
            .unwrap();
        private_fs()
            .atomic_write_private(&paths.session_file(), b"SMSESS01legacy-test")
            .unwrap();
        assert!(paths.session_file().exists());
        Session::purge_legacy_file(&paths).unwrap();
        assert!(!paths.session_file().exists());
    }
}

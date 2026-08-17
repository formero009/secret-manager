//! P0 session: store master key on disk under runtime/session (mode 0600).

use fs_err as fs;
use zeroize::Zeroize;

use crate::crypto::{MasterKey, MASTER_KEY_LEN};
use crate::error::{Error, Result};
use crate::paths::SmPaths;
use crate::platform::{private_fs, write_private_temp};

const SESSION_MAGIC: &[u8] = b"SMSESS01";

pub struct Session;

impl Session {
    pub fn is_unlocked(paths: &SmPaths) -> bool {
        paths.session_file().is_file()
            && private_fs()
                .validate_private_regular_file(&paths.session_file())
                .is_ok()
    }

    pub fn save(paths: &SmPaths, master: &MasterKey) -> Result<()> {
        private_fs().ensure_private_dir(&paths.runtime_dir())?;
        let mut bytes = Vec::with_capacity(SESSION_MAGIC.len() + MASTER_KEY_LEN);
        bytes.extend_from_slice(SESSION_MAGIC);
        bytes.extend_from_slice(master.as_bytes());
        let temp = write_private_temp(&paths.runtime_dir(), "session", &bytes)?;
        fs::rename(temp.path(), paths.session_file())?;
        let _ = temp.into_path();
        Ok(())
    }

    pub fn load(paths: &SmPaths) -> Result<MasterKey> {
        let path = paths.session_file();
        if !path.is_file() {
            return Err(Error::Locked);
        }
        private_fs().validate_private_regular_file(&path)?;
        let mut data = fs::read(&path)?;
        if data.len() != SESSION_MAGIC.len() + MASTER_KEY_LEN {
            data.zeroize();
            return Err(Error::Internal("corrupt session file".into()));
        }
        if &data[..SESSION_MAGIC.len()] != SESSION_MAGIC {
            data.zeroize();
            return Err(Error::Internal("invalid session magic".into()));
        }
        let mut key = [0u8; MASTER_KEY_LEN];
        key.copy_from_slice(&data[SESSION_MAGIC.len()..]);
        data.zeroize();
        Ok(MasterKey::from_bytes(key))
    }

    pub fn clear(paths: &SmPaths) -> Result<()> {
        let path = paths.session_file();
        private_fs().remove_private(&path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MasterKey;

    #[test]
    fn session_roundtrip_and_clear() {
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path());
        assert!(!Session::is_unlocked(&paths));
        assert!(matches!(Session::load(&paths), Err(Error::Locked)));

        let mk = MasterKey::generate();
        Session::save(&paths, &mk).unwrap();
        assert!(Session::is_unlocked(&paths));
        let loaded = Session::load(&paths).unwrap();
        assert_eq!(loaded.as_bytes(), mk.as_bytes());

        // mode 0600
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(paths.session_file()).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }

        Session::clear(&paths).unwrap();
        assert!(!Session::is_unlocked(&paths));
    }
}

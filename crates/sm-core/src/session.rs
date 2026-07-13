//! P0 session: store master key on disk under runtime/session (mode 0600).

use std::io::Write;
use std::os::unix::fs::PermissionsExt;

use fs_err as fs;
use fs_err::os::unix::fs::OpenOptionsExt;
use zeroize::Zeroize;

use crate::crypto::{MasterKey, MASTER_KEY_LEN};
use crate::error::{Error, Result};
use crate::paths::SmPaths;

const SESSION_MAGIC: &[u8] = b"SMSESS01";

pub struct Session;

impl Session {
    pub fn is_unlocked(paths: &SmPaths) -> bool {
        paths.session_file().is_file()
    }

    pub fn save(paths: &SmPaths, master: &MasterKey) -> Result<()> {
        fs::create_dir_all(paths.runtime_dir())?;
        let path = paths.session_file();
        // Write via temp then rename for atomicity.
        let tmp = path.with_extension("tmp");
        {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true).mode(0o600);
            let mut f = opts.open(&tmp)?;
            f.write_all(SESSION_MAGIC)?;
            f.write_all(master.as_bytes())?;
            f.sync_all()?;
        }
        // Ensure permissions even if umask interfered on some platforms
        let mut perms = fs::metadata(&tmp)?.permissions();
        perms.set_mode(0o600);
        fs::set_permissions(&tmp, perms)?;
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    pub fn load(paths: &SmPaths) -> Result<MasterKey> {
        let path = paths.session_file();
        if !path.is_file() {
            return Err(Error::Locked);
        }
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
        if path.is_file() {
            // Best-effort overwrite then remove
            if let Ok(mut f) = fs::OpenOptions::new().write(true).open(&path) {
                let zeros = [0u8; 40];
                let _ = f.write_all(&zeros);
                let _ = f.sync_all();
            }
            fs::remove_file(&path)?;
        }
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
        let meta = fs::metadata(paths.session_file()).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        Session::clear(&paths).unwrap();
        assert!(!Session::is_unlocked(&paths));
    }
}

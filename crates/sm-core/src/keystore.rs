//! Local OS device keystore abstraction holding the 32-byte random device key `K_keychain`.
//!
//! Backend selection order:
//! 1. If `SM_DEVICE_KEYSTORE_DIR` is set and non-empty: private file backend
//!    (`$SM_DEVICE_KEYSTORE_DIR/<machine_id>.key`, dir `0700`, file `0600`).
//!    This MUST be used by all unit/integration tests to avoid touching the
//!    host macOS login keychain or Linux desktop keyring.
//! 2. macOS (without `SM_DEVICE_KEYSTORE_DIR`): `/usr/bin/security` generic
//!    password under service `sm.device.keystore.v1` and account `<machine_id>`.
//!    Secret hex material is sent over stdin (`security -i`) so it never appears
//!    in process argv.
//! 3. Linux / other Unix (without `SM_DEVICE_KEYSTORE_DIR`): `secret-tool`
//!    (`store`/`lookup`/`clear`) when available and responsive, otherwise a
//!    user-private directory outside `$SM_HOME`
//!    (`$XDG_CONFIG_HOME/sm-device-keystore` or `$HOME/.config/sm-device-keystore`).

use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use fs_err as fs;
use rand::RngCore;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::machine::validate_machine_id;
use crate::platform::private_fs;

pub const DEVICE_KEY_LEN: usize = 32;
pub const DEVICE_KEYSTORE_ENV: &str = "SM_DEVICE_KEYSTORE_DIR";
pub const MACOS_KEYCHAIN_SERVICE: &str = "sm.device.keystore.v1";

pub struct DeviceKeystore;

impl DeviceKeystore {
    /// Generate a fresh 32-byte CSPRNG device key.
    pub fn generate_key() -> Zeroizing<[u8; DEVICE_KEY_LEN]> {
        let mut key = Zeroizing::new([0u8; DEVICE_KEY_LEN]);
        rand::thread_rng().fill_bytes(&mut *key);
        key
    }

    /// Generate a fresh random device key, persist it for `machine_id`, and return it.
    pub fn generate_and_store(machine_id: &str) -> Result<Zeroizing<[u8; DEVICE_KEY_LEN]>> {
        let key = Self::generate_key();
        Self::set(machine_id, &key)?;
        Ok(key)
    }

    /// Persist a 32-byte device key for `machine_id` using the selected backend.
    pub fn set(machine_id: &str, key: &[u8; DEVICE_KEY_LEN]) -> Result<()> {
        validate_keystore_machine_id(machine_id)?;
        if let Some(dir) = env_keystore_dir() {
            return set_in_dir(&dir, machine_id, key);
        }
        Self::set_platform(machine_id, key)
    }

    /// Retrieve the 32-byte device key for `machine_id`.
    /// Returns `Error::NotFound` if the key does not exist in this machine's keystore.
    pub fn get(machine_id: &str) -> Result<Zeroizing<[u8; DEVICE_KEY_LEN]>> {
        validate_keystore_machine_id(machine_id)?;
        if let Some(dir) = env_keystore_dir() {
            return get_in_dir(&dir, machine_id);
        }
        Self::get_platform(machine_id)
    }

    /// Retrieve the device key if present, returning `Ok(None)` when absent.
    pub fn get_optional(machine_id: &str) -> Result<Option<Zeroizing<[u8; DEVICE_KEY_LEN]>>> {
        match Self::get(machine_id) {
            Ok(key) => Ok(Some(key)),
            Err(Error::NotFound(_)) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Delete the device key for `machine_id` (idempotent when already absent).
    pub fn delete(machine_id: &str) -> Result<()> {
        validate_keystore_machine_id(machine_id)?;
        if let Some(dir) = env_keystore_dir() {
            return delete_in_dir(&dir, machine_id);
        }
        Self::delete_platform(machine_id)
    }

    /// Store a key directly in an explicit directory backend (used by isolated tests).
    pub fn set_in_dir(dir: &Path, machine_id: &str, key: &[u8; DEVICE_KEY_LEN]) -> Result<()> {
        validate_keystore_machine_id(machine_id)?;
        set_in_dir(dir, machine_id, key)
    }

    /// Retrieve a key directly from an explicit directory backend (used by isolated tests).
    pub fn get_in_dir(dir: &Path, machine_id: &str) -> Result<Zeroizing<[u8; DEVICE_KEY_LEN]>> {
        validate_keystore_machine_id(machine_id)?;
        get_in_dir(dir, machine_id)
    }

    /// Delete a key directly from an explicit directory backend (used by isolated tests).
    pub fn delete_in_dir(dir: &Path, machine_id: &str) -> Result<()> {
        validate_keystore_machine_id(machine_id)?;
        delete_in_dir(dir, machine_id)
    }

    #[cfg(target_os = "macos")]
    fn set_platform(machine_id: &str, key: &[u8; DEVICE_KEY_LEN]) -> Result<()> {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let hex_key = Zeroizing::new(HEXLOWER.encode(key));
        // Feed command via stdin (`security -i`) so the key hex never enters argv.
        let line = Zeroizing::new(format!(
            "add-generic-password -U -s {MACOS_KEYCHAIN_SERVICE} -a {machine_id} -w {}\n",
            hex_key.as_str()
        ));
        let mut child = Command::new("/usr/bin/security")
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| Error::Internal(format!("spawn /usr/bin/security: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(line.as_bytes())
                .map_err(|e| Error::Internal(format!("write /usr/bin/security stdin: {e}")))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|e| Error::Internal(format!("wait /usr/bin/security: {e}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(Error::Internal(format!(
                "macOS keychain store failed (status={}): {}",
                output.status,
                stderr.trim()
            )));
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn get_platform(machine_id: &str) -> Result<Zeroizing<[u8; DEVICE_KEY_LEN]>> {
        use std::process::Command;

        let output = Command::new("/usr/bin/security")
            .args([
                "find-generic-password",
                "-s",
                MACOS_KEYCHAIN_SERVICE,
                "-a",
                machine_id,
                "-w",
            ])
            .output()
            .map_err(|e| Error::Internal(format!("run /usr/bin/security: {e}")))?;
        if !output.status.success() {
            // macOS security exits 44 (errSecItemNotFound) when the item is missing.
            if output.status.code() == Some(44) {
                return Err(Error::NotFound(format!(
                    "device key for machine '{machine_id}' not found in macOS keychain"
                )));
            }
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("could not be found") {
                return Err(Error::NotFound(format!(
                    "device key for machine '{machine_id}' not found in macOS keychain"
                )));
            }
            return Err(Error::Internal(format!(
                "macOS keychain lookup failed (status={}): {}",
                output.status,
                stderr.trim()
            )));
        }
        let raw_stdout = Zeroizing::new(output.stdout);
        let text = std::str::from_utf8(&raw_stdout)
            .map_err(|_| Error::Crypto("invalid UTF-8 in macOS keychain device key".into()))?;
        decode_key_hex(text.trim())
    }

    #[cfg(target_os = "macos")]
    fn delete_platform(machine_id: &str) -> Result<()> {
        use std::process::Command;

        let output = Command::new("/usr/bin/security")
            .args([
                "delete-generic-password",
                "-s",
                MACOS_KEYCHAIN_SERVICE,
                "-a",
                machine_id,
            ])
            .output()
            .map_err(|e| Error::Internal(format!("run /usr/bin/security: {e}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if output.status.code() == Some(44) || stderr.contains("could not be found") {
                return Ok(());
            }
            return Err(Error::Internal(format!(
                "macOS keychain delete failed (status={}): {}",
                output.status,
                stderr.trim()
            )));
        }
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    fn set_platform(machine_id: &str, key: &[u8; DEVICE_KEY_LEN]) -> Result<()> {
        if try_secret_tool_store(machine_id, key)? {
            return Ok(());
        }
        let dir = default_fallback_keystore_dir()?;
        set_in_dir(&dir, machine_id, key)
    }

    #[cfg(not(target_os = "macos"))]
    fn get_platform(machine_id: &str) -> Result<Zeroizing<[u8; DEVICE_KEY_LEN]>> {
        if let Some(res) = try_secret_tool_lookup(machine_id) {
            match res {
                Ok(key) => return Ok(key),
                Err(Error::NotFound(_)) => {
                    // Check fallback dir in case key was originally stored without keyring.
                    let dir = default_fallback_keystore_dir()?;
                    return get_in_dir(&dir, machine_id);
                }
                Err(err) => return Err(err),
            }
        }
        let dir = default_fallback_keystore_dir()?;
        get_in_dir(&dir, machine_id)
    }

    #[cfg(not(target_os = "macos"))]
    fn delete_platform(machine_id: &str) -> Result<()> {
        let _ = try_secret_tool_clear(machine_id);
        let dir = default_fallback_keystore_dir()?;
        delete_in_dir(&dir, machine_id)
    }
}

fn validate_keystore_machine_id(machine_id: &str) -> Result<()> {
    validate_machine_id(machine_id)?;
    if machine_id.contains('/')
        || machine_id.contains('\\')
        || machine_id.contains("..")
        || machine_id.contains('\0')
    {
        return Err(Error::InvalidInput(
            "machine_id contains unsafe path characters".into(),
        ));
    }
    Ok(())
}

fn env_keystore_dir() -> Option<PathBuf> {
    std::env::var_os(DEVICE_KEYSTORE_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn key_file_path(dir: &Path, machine_id: &str) -> PathBuf {
    dir.join(format!("{machine_id}.key"))
}

fn decode_key_hex(hex_str: &str) -> Result<Zeroizing<[u8; DEVICE_KEY_LEN]>> {
    let lower = Zeroizing::new(hex_str.to_ascii_lowercase());
    let decoded = Zeroizing::new(
        HEXLOWER
            .decode(lower.as_bytes())
            .map_err(|_| Error::Crypto("invalid device key hex encoding".into()))?,
    );
    if decoded.len() != DEVICE_KEY_LEN {
        return Err(Error::Crypto(format!(
            "device key must be {DEVICE_KEY_LEN} bytes, got {}",
            decoded.len()
        )));
    }
    let mut key = Zeroizing::new([0u8; DEVICE_KEY_LEN]);
    key.copy_from_slice(&decoded);
    Ok(key)
}

fn set_in_dir(dir: &Path, machine_id: &str, key: &[u8; DEVICE_KEY_LEN]) -> Result<()> {
    private_fs().ensure_private_dir(dir)?;
    let path = key_file_path(dir, machine_id);
    let mut encoded = Zeroizing::new(HEXLOWER.encode(key));
    encoded.push('\n');
    private_fs().atomic_write_private(&path, encoded.as_bytes())?;
    private_fs().validate_private_regular_file(&path)?;
    Ok(())
}

fn get_in_dir(dir: &Path, machine_id: &str) -> Result<Zeroizing<[u8; DEVICE_KEY_LEN]>> {
    let path = key_file_path(dir, machine_id);
    if fs::symlink_metadata(&path).is_err() {
        return Err(Error::NotFound(format!(
            "device key for machine '{machine_id}' not found in keystore"
        )));
    }
    private_fs().validate_private_regular_file(&path)?;
    let content = Zeroizing::new(fs::read_to_string(&path)?);
    decode_key_hex(content.trim())
}

fn delete_in_dir(dir: &Path, machine_id: &str) -> Result<()> {
    let path = key_file_path(dir, machine_id);
    if fs::symlink_metadata(&path).is_ok() {
        private_fs().remove_private(&path)?;
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn default_fallback_keystore_dir() -> Result<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(xdg).join("sm-device-keystore"));
    }
    if let Some(home) = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
    {
        return Ok(PathBuf::from(home)
            .join(".config")
            .join("sm-device-keystore"));
    }
    Err(Error::Internal(
        "cannot determine fallback device keystore directory (HOME/XDG_CONFIG_HOME unset)".into(),
    ))
}

#[cfg(not(target_os = "macos"))]
fn try_secret_tool_store(machine_id: &str, key: &[u8; DEVICE_KEY_LEN]) -> Result<bool> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = match Command::new("secret-tool")
        .args([
            "store",
            "--label=sm device key",
            "service",
            MACOS_KEYCHAIN_SERVICE,
            "account",
            machine_id,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return Ok(false),
    };
    let encoded = Zeroizing::new(HEXLOWER.encode(key));
    if let Some(mut stdin) = child.stdin.take() {
        if stdin.write_all(encoded.as_bytes()).is_err() {
            return Ok(false);
        }
    }
    match child.wait() {
        Ok(status) if status.success() => Ok(true),
        _ => Ok(false),
    }
}

#[cfg(not(target_os = "macos"))]
fn try_secret_tool_lookup(machine_id: &str) -> Option<Result<Zeroizing<[u8; DEVICE_KEY_LEN]>>> {
    use std::process::Command;

    let output = Command::new("secret-tool")
        .args([
            "lookup",
            "service",
            MACOS_KEYCHAIN_SERVICE,
            "account",
            machine_id,
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        if output.stdout.is_empty() && output.stderr.is_empty() {
            return Some(Err(Error::NotFound(format!(
                "device key for machine '{machine_id}' not found in secret-tool"
            ))));
        }
        return None;
    }
    let raw = Zeroizing::new(output.stdout);
    let text = match std::str::from_utf8(&raw) {
        Ok(s) => s.trim(),
        Err(_) => return Some(Err(Error::Crypto("invalid UTF-8 from secret-tool".into()))),
    };
    if text.is_empty() {
        return Some(Err(Error::NotFound(format!(
            "device key for machine '{machine_id}' not found in secret-tool"
        ))));
    }
    Some(decode_key_hex(text))
}

#[cfg(not(target_os = "macos"))]
fn try_secret_tool_clear(machine_id: &str) -> bool {
    use std::process::Command;

    Command::new("secret-tool")
        .args([
            "clear",
            "service",
            MACOS_KEYCHAIN_SERVICE,
            "account",
            machine_id,
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(test)]
pub(crate) fn test_keystore_guard(dir: &Path) -> std::sync::MutexGuard<'static, ()> {
    use std::sync::{Mutex, OnceLock};
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    let guard = LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    std::env::set_var(DEVICE_KEYSTORE_ENV, dir);
    guard
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dir_keystore_roundtrip_permissions_and_path_traversal_block() {
        let tmp = tempfile::tempdir().unwrap();
        let ks_dir = tmp.path().join("keystore");
        let mid = "11111111-2222-4333-8444-555555555555";

        let key = DeviceKeystore::generate_key();
        DeviceKeystore::set_in_dir(&ks_dir, mid, &key).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&ks_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            let file_mode = fs::metadata(ks_dir.join(format!("{mid}.key")))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600);
        }

        let loaded = DeviceKeystore::get_in_dir(&ks_dir, mid).unwrap();
        assert_eq!(*loaded, *key);

        DeviceKeystore::delete_in_dir(&ks_dir, mid).unwrap();
        assert!(matches!(
            DeviceKeystore::get_in_dir(&ks_dir, mid),
            Err(Error::NotFound(_))
        ));
        // Idempotent delete.
        DeviceKeystore::delete_in_dir(&ks_dir, mid).unwrap();

        // Path traversal rejected.
        assert!(DeviceKeystore::set_in_dir(&ks_dir, "../escape", &key).is_err());
        assert!(DeviceKeystore::get_in_dir(&ks_dir, "a/b").is_err());
    }
}

//! Human-only migration CLI input and one-time key presentation.

use std::io::{self, IsTerminal};
use std::path::Path;

use fs_err as fs;
use sm_core::platform::private_fs::private_fs;
use sm_core::{Error, MigrationKey, Result};
use zeroize::Zeroizing;

pub fn keygen(path: &Path) -> Result<()> {
    if fs::symlink_metadata(path).is_ok() {
        return Err(Error::InvalidInput(
            "migration key file already exists".into(),
        ));
    }
    let key = MigrationKey::generate();
    let mut contents = key.to_base32();
    contents.push('\n');
    private_fs().atomic_write_private(path, contents.as_bytes())?;
    private_fs()
        .validate_private_regular_file(path)
        .map_err(|_| Error::MigrationKeyFileInsecure)?;
    Ok(())
}

pub fn load_key_file(path: &Path) -> Result<MigrationKey> {
    private_fs()
        .validate_private_regular_file(path)
        .map_err(|_| Error::MigrationKeyFileInsecure)?;
    let contents = fs::read_to_string(path).map_err(|_| Error::MigrationKeyFileInsecure)?;
    MigrationKey::from_base32(&contents)
}

pub fn key_for_export(path: Option<&Path>) -> Result<(MigrationKey, bool)> {
    if let Some(path) = path {
        return Ok((load_key_file(path)?, false));
    }
    if !interactive_terminal() {
        return Err(Error::MigrationKeyRequired);
    }
    Ok((MigrationKey::generate(), true))
}

pub fn key_for_import(path: Option<&Path>) -> Result<MigrationKey> {
    if let Some(path) = path {
        return load_key_file(path);
    }
    if !interactive_terminal() {
        return Err(Error::MigrationKeyRequired);
    }
    let value = rpassword::prompt_password("Migration key: ").map_err(Error::Io)?;
    MigrationKey::from_base32(&value)
}

pub fn vault_credential() -> anyhow::Result<Zeroizing<String>> {
    if let Ok(env_pw) = std::env::var("SM_PASSWORD") {
        if !env_pw.is_empty() {
            return Ok(Zeroizing::new(env_pw));
        }
    }
    if !interactive_terminal() {
        anyhow::bail!(Error::InvalidInput(
            "convert-v1 requires SM_PASSWORD or a TTY for the original vault password or recovery key".into()
        ));
    }
    Ok(Zeroizing::new(rpassword::prompt_password(
        "Original vault password or recovery key: ",
    )?))
}

pub fn display_generated_key(key: &MigrationKey) {
    println!();
    println!("=== MIGRATION KEY (save offline; shown only once) ===");
    println!("{}", key.to_base32());
    println!("=====================================================");
}

fn interactive_terminal() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

//! Human / agent token files under `$SM_HOME/runtime/`.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;

use fs_err as fs;
use fs_err::os::unix::fs::OpenOptionsExt;
use rand::RngCore;
use sm_core::SmPaths;

pub fn ensure_tokens(paths: &SmPaths) -> anyhow::Result<()> {
    fs::create_dir_all(paths.runtime_dir())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(paths.runtime_dir())?.permissions();
        perms.set_mode(0o700);
        fs::set_permissions(paths.runtime_dir(), perms)?;
    }
    if !paths.human_token_file().is_file() {
        write_token(&paths.human_token_file())?;
    }
    if !paths.agent_token_file().is_file() {
        write_token(&paths.agent_token_file())?;
    }
    Ok(())
}

fn write_token(path: &std::path::Path) -> anyhow::Result<()> {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = path.with_extension("tmp");
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true).mode(0o600);
        let mut f = opts.open(&tmp)?;
        f.write_all(hex.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
    }
    let mut perms = fs::metadata(&tmp)?.permissions();
    perms.set_mode(0o600);
    fs::set_permissions(&tmp, perms)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn read_token(path: &std::path::Path) -> anyhow::Result<String> {
    let s = fs::read_to_string(path)?;
    Ok(s.trim().to_string())
}

pub fn read_human_token(paths: &SmPaths) -> anyhow::Result<String> {
    ensure_tokens(paths)?;
    read_token(&paths.human_token_file())
}

pub fn read_agent_token(paths: &SmPaths) -> anyhow::Result<String> {
    ensure_tokens(paths)?;
    read_token(&paths.agent_token_file())
}

pub fn verify_token(paths: &SmPaths, principal: sm_rpc::Principal, token: &str) -> bool {
    let path = match principal {
        sm_rpc::Principal::Human => paths.human_token_file(),
        sm_rpc::Principal::Agent => paths.agent_token_file(),
    };
    match read_token(&path) {
        Ok(expected) => !expected.is_empty() && expected == token,
        Err(_) => false,
    }
}

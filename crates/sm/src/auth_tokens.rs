//! Human / agent token files under `$SM_HOME/runtime/`.

use fs_err as fs;
use rand::RngCore;
use sm_core::platform::{private_fs, write_private_temp};
use sm_core::SmPaths;

pub fn ensure_tokens(paths: &SmPaths) -> anyhow::Result<()> {
    private_fs().ensure_private_dir(&paths.runtime_dir())?;
    if !paths.human_token_file().is_file() {
        write_token(&paths.human_token_file())?;
    }
    if !paths.agent_token_file().is_file() {
        write_token(&paths.agent_token_file())?;
    }
    private_fs().validate_private_regular_file(&paths.human_token_file())?;
    private_fs().validate_private_regular_file(&paths.agent_token_file())?;
    Ok(())
}

fn write_token(path: &std::path::Path) -> anyhow::Result<()> {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let mut data = hex.into_bytes();
    data.push(b'\n');
    let temp = write_private_temp(
        path.parent().unwrap_or_else(|| std::path::Path::new(".")),
        "token",
        &data,
    )?;
    fs::rename(temp.path(), path)?;
    let _ = temp.into_path();
    Ok(())
}

pub fn read_token(path: &std::path::Path) -> anyhow::Result<String> {
    private_fs().validate_private_regular_file(path)?;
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

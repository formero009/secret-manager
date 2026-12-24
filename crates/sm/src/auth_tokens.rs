//! Human / agent token files under `$SM_HOME/runtime/`.

use rand::RngCore;
use sm_actions::SecretText;
use sm_core::platform::private_fs;
use sm_core::SmPaths;
use zeroize::Zeroizing;

pub fn ensure_tokens(paths: &SmPaths) -> anyhow::Result<()> {
    private_fs().ensure_private_dir(&paths.runtime_dir())?;
    if !paths.human_token_file().is_file() {
        write_token(&paths.human_token_file())?;
    }
    if !paths.agent_token_file().is_file() {
        write_token(&paths.agent_token_file())?;
    }
    if !paths.peer_forward_token_file().is_file() {
        write_token(&paths.peer_forward_token_file())?;
    }
    private_fs().validate_private_regular_file(&paths.human_token_file())?;
    private_fs().validate_private_regular_file(&paths.agent_token_file())?;
    private_fs().validate_private_regular_file(&paths.peer_forward_token_file())?;
    Ok(())
}

fn write_token(path: &std::path::Path) -> anyhow::Result<()> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    rand::thread_rng().fill_bytes(&mut *bytes);
    let mut data = Zeroizing::new(
        bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
            .into_bytes(),
    );
    data.push(b'\n');
    private_fs().atomic_write_private(path, &data)?;
    Ok(())
}

pub fn read_token(path: &std::path::Path) -> anyhow::Result<SecretText> {
    private_fs().validate_private_regular_file(path)?;
    let s = Zeroizing::new(std::fs::read_to_string(path)?);
    Ok(SecretText::from(s.trim()))
}

pub fn read_human_token(paths: &SmPaths) -> anyhow::Result<SecretText> {
    ensure_tokens(paths)?;
    read_token(&paths.human_token_file())
}

pub fn read_agent_token(paths: &SmPaths) -> anyhow::Result<SecretText> {
    ensure_tokens(paths)?;
    read_token(&paths.agent_token_file())
}

#[allow(dead_code)]
pub fn read_peer_forward_token(paths: &SmPaths) -> anyhow::Result<SecretText> {
    ensure_tokens(paths)?;
    read_token(&paths.peer_forward_token_file())
}

pub fn verify_token(paths: &SmPaths, principal: sm_rpc::Principal, token: &str) -> bool {
    let path = match principal {
        sm_rpc::Principal::Human => paths.human_token_file(),
        sm_rpc::Principal::Agent => paths.agent_token_file(),
    };
    match read_token(&path) {
        Ok(expected) => {
            !expected.as_str().is_empty()
                && sm_core::ct_eq(expected.as_str().as_bytes(), token.as_bytes())
        }
        Err(_) => false,
    }
}

pub fn verify_peer_forward_token(paths: &SmPaths, token: &str) -> bool {
    match read_token(&paths.peer_forward_token_file()) {
        Ok(expected) => {
            !expected.as_str().is_empty()
                && sm_core::ct_eq(expected.as_str().as_bytes(), token.as_bytes())
        }
        Err(_) => false,
    }
}

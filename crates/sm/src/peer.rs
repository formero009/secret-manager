//! Direct SSH peer transport, `sm peer-rpc` bridge, bidirectional ciphertext sync
//! (`sync_exchange`), and private transfer staging for `via_machine` relays.

use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use fs_err as fs;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sm_actions::{
    open_ssh_environment, open_ssh_environment_with_tools, redact_bytes, render_remote_command,
    run_scp, run_ssh, sha256_hex, OpenSshEnvironment, PlatformOpenSshEnvironment, ScpDirection,
    ScpOutput, ScpSpec, SecretText, SshAuthMaterial, SshHop, SshSpec,
};
use sm_core::platform::private_fs;
use sm_core::{
    audit_append, export_sync_bundle, merge_sync_bundle, open_sync_bundle, seal_sync_bundle,
    AuditEvent, HubAuthToken, LocalMachineIdentity, MachineRecord, MachineSshEndpoint, ProfileAuth,
    SmPaths, SyncConfig, SyncMergeSummary, Vault, MAX_SYNC_BUNDLE_BYTES,
};
use sm_rpc::{Principal, RpcError, RpcErrorCode, SyncPeerReport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::time::timeout;
use zeroize::Zeroizing;

use crate::auth_tokens;
use crate::rpc_client::RpcClient;

/// Hard frame size limit for a single `sm peer-rpc` JSON frame (covers base64-encoded sync bundles).
pub const MAX_PEER_FRAME_BYTES: usize = MAX_SYNC_BUNDLE_BYTES * 2;

/// Default timeout for peer RPC calls over SSH or Hub (ms).
pub const DEFAULT_PEER_TIMEOUT_MS: u64 = 120_000;

/// Maximum single-file payload size permitted when relaying `use.transfer` over the
/// Hub E2EE tunnel without a direct SSH link (16 MiB). Larger transfers require a
/// direct SSH endpoint on the relay machine.
pub const HUB_TRANSFER_STAGE_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Chunk size (raw bytes) per E2EE Hub staging RPC frame (4 MiB raw ~= 5.3 MiB base64,
/// well below `MAX_HUB_E2EE_FRAME_BYTES`).
pub const HUB_TRANSFER_CHUNK_BYTES: usize = 4 * 1024 * 1024;

/// Strict allowlist of non-privileged RPC methods permitted across `sm peer-rpc`.
///
/// Privileged operations (`secret.get`, `secret.set`, `secret.delete`, `profile.set`,
/// `workspace.add`, `workspace.remove`, `machine.init`, `machine.set`, `machine.delete`,
/// `session.unlock`, `session.lock`, `sync.run`, `use.run`) are unconditionally forbidden.
pub const PEER_RPC_ALLOWLIST: &[&str] = &[
    "machine.list",
    "workspace.list",
    "workspace.ls",
    "workspace.search",
    "workspace.read",
    "workspace.edit",
    "workspace.write",
    "workspace.exec",
    "use.ssh",
    "use.http",
    "use.transfer",
];

/// Returns true if `method` is permitted to be invoked through `sm peer-rpc`.
pub fn is_peer_rpc_allowed(method: &str) -> bool {
    PEER_RPC_ALLOWLIST.contains(&method)
}

/// Wire request read from stdin by `sm peer-rpc`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PeerWireRequest {
    /// Invoke an allowlisted non-privileged RPC method on the peer's local daemon as `Principal::Agent`.
    PeerRpc {
        method: String,
        #[serde(default)]
        params: serde_json::Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_machine: Option<String>,
    },
    /// Bidirectional zero-plaintext ciphertext sync exchange (`SMSYNC1\0` envelope).
    SyncExchange {
        sealed_bundle_b64: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_machine: Option<String>,
    },
    /// Allocate a private `0700` staging directory under `$SM_HOME/runtime/transfer-stage/`.
    TransferStagePrepare {
        #[serde(default)]
        recursive: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file_name: Option<String>,
    },
    /// Write a raw file chunk into a private `0600` staging file (internal E2EE node-to-node only).
    TransferStagePutChunk {
        stage_id: String,
        file_name: String,
        chunk_b64: String,
        #[serde(default)]
        append: bool,
    },
    /// Read a raw file chunk from a private staging file (internal E2EE node-to-node only).
    TransferStageGetChunk {
        stage_id: String,
        file_name: String,
        offset: u64,
        max_bytes: usize,
    },
    /// Remove a previously allocated staging directory under `$SM_HOME/runtime/transfer-stage/`.
    TransferStageCleanup { stage_id: String },
}

/// Wire response written to stdout by `sm peer-rpc`.
#[derive(Debug, Serialize, Deserialize)]
pub struct PeerWireResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl PeerWireResponse {
    pub fn success(result: serde_json::Value) -> Self {
        Self {
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    pub fn failure(err: RpcError) -> Self {
        Self {
            ok: false,
            result: None,
            error: Some(err),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SyncExchangeResult {
    pub sealed_bundle_b64: String,
    pub remote_merged: SyncMergeSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferStageInfo {
    pub stage_id: String,
    pub stage_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferStageGetChunkResult {
    pub chunk_b64: String,
    pub total_bytes: u64,
    pub eof: bool,
}

/// Transport actually used when reaching a managed peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerTransportUsed {
    DirectSsh,
    HubTunnel,
}

/// Resolved Hub client configuration and authenticated credentials from local vault.
pub struct HubClientContext {
    pub hub_url: String,
    pub hub_token: HubAuthToken,
    pub local_identity: LocalMachineIdentity,
}

/// Check if `selector` refers to the local machine (`""`, `"local"`, or matches local `machine_id`/`name`).
pub fn is_local_machine(local: Option<&LocalMachineIdentity>, selector: &str) -> bool {
    let trimmed = selector.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("local") {
        return true;
    }
    if let Some(id) = local {
        if id.machine_id == trimmed || id.name == trimmed {
            return true;
        }
    }
    false
}

/// Resolve the OpenSSH tool environment, honoring optional `SM_SSH_BIN` / `SM_SCP_BIN` overrides.
pub fn resolve_ssh_environment(paths: &SmPaths) -> Result<PlatformOpenSshEnvironment, RpcError> {
    let tmp_dir = paths.runtime_dir().join("tmp");
    private_fs()
        .ensure_private_dir(&tmp_dir)
        .map_err(|e| RpcError::exec_failed(e.to_string()))?;
    let known_hosts = paths.known_hosts_path();

    let ssh_override = std::env::var_os("SM_SSH_BIN").filter(|v| !v.is_empty());
    let scp_override = std::env::var_os("SM_SCP_BIN").filter(|v| !v.is_empty());
    if ssh_override.is_some() || scp_override.is_some() {
        #[cfg(windows)]
        let (default_ssh, default_scp) = (PathBuf::from("ssh.exe"), PathBuf::from("scp.exe"));
        #[cfg(not(windows))]
        let (default_ssh, default_scp) = (PathBuf::from("ssh"), PathBuf::from("scp"));

        let ssh_bin = ssh_override.map(PathBuf::from).unwrap_or(default_ssh);
        let scp_bin = scp_override.map(PathBuf::from).unwrap_or(default_scp);
        Ok(open_ssh_environment_with_tools(
            tmp_dir,
            known_hosts,
            ssh_bin,
            scp_bin,
        ))
    } else {
        Ok(open_ssh_environment(tmp_dir, known_hosts))
    }
}

/// Root directory for private transfer staging on a relay machine.
pub fn transfer_stage_root(paths: &SmPaths) -> PathBuf {
    paths.runtime_dir().join("transfer-stage")
}

/// Returns true if `candidate` is strictly inside `$SM_HOME/runtime/transfer-stage/`
/// with no `..` components.
pub fn is_inside_transfer_stage(paths: &SmPaths, candidate: &Path) -> bool {
    if candidate
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    let stage_root = transfer_stage_root(paths);
    let canon_root = fs::canonicalize(&stage_root).unwrap_or(stage_root);
    if candidate.starts_with(&canon_root) {
        return true;
    }
    // Check parent canonicalization for not-yet-created destination files (e.g. Get).
    if let Some(parent) = candidate.parent() {
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            return canon_parent.starts_with(&canon_root);
        }
    }
    false
}

/// Validate that a `stage_id` is strictly 32 lowercase hexadecimal characters.
fn validate_stage_id(stage_id: &str) -> Result<(), RpcError> {
    if stage_id.len() != 32
        || !stage_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(RpcError::invalid_params("invalid transfer stage_id"));
    }
    Ok(())
}

fn sanitize_stage_filename(raw: Option<&str>) -> String {
    let fallback = "payload.bin".to_string();
    let Some(raw) = raw else {
        return fallback;
    };
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let cleaned: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .take(96)
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        fallback
    } else {
        cleaned
    }
}

fn generate_stage_id() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn handle_stage_prepare(
    paths: &SmPaths,
    recursive: bool,
    file_name: Option<&str>,
) -> Result<serde_json::Value, RpcError> {
    let root = transfer_stage_root(paths);
    private_fs()
        .ensure_private_dir(&root)
        .map_err(|e| RpcError::exec_failed(format!("create transfer-stage root: {e}")))?;
    let stage_id = generate_stage_id();
    let stage_dir = root.join(&stage_id);
    private_fs()
        .ensure_private_dir(&stage_dir)
        .map_err(|e| RpcError::exec_failed(format!("create transfer stage dir: {e}")))?;
    let canon_dir = fs::canonicalize(&stage_dir).unwrap_or(stage_dir);
    let (stage_path, resolved_file_name) = if recursive {
        (canon_dir.join("tree"), None)
    } else {
        let clean = sanitize_stage_filename(file_name);
        (canon_dir.join(&clean), Some(clean))
    };
    let info = TransferStageInfo {
        stage_id,
        stage_path: stage_path.to_string_lossy().into_owned(),
        file_name: resolved_file_name,
    };
    Ok(serde_json::to_value(info).unwrap())
}

fn resolve_stage_file_path(
    paths: &SmPaths,
    stage_id: &str,
    file_name: &str,
) -> Result<PathBuf, RpcError> {
    validate_stage_id(stage_id)?;
    let clean = sanitize_stage_filename(Some(file_name));
    if clean != file_name {
        return Err(RpcError::invalid_params("invalid transfer stage file_name"));
    }
    let stage_dir = transfer_stage_root(paths).join(stage_id);
    let dir_meta = fs::symlink_metadata(&stage_dir)
        .map_err(|_| RpcError::not_found("transfer stage directory does not exist"))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(RpcError::policy_denied(
            "transfer stage directory is not a private regular directory",
        ));
    }
    let target_path = stage_dir.join(&clean);
    if !is_inside_transfer_stage(paths, &target_path) {
        return Err(RpcError::policy_denied(
            "transfer stage path escaped transfer-stage root",
        ));
    }
    Ok(target_path)
}

pub(crate) fn handle_stage_put_chunk(
    paths: &SmPaths,
    stage_id: &str,
    file_name: &str,
    chunk_b64: &str,
    append: bool,
) -> Result<serde_json::Value, RpcError> {
    let target_path = resolve_stage_file_path(paths, stage_id, file_name)?;
    let max_b64_len = HUB_TRANSFER_CHUNK_BYTES.div_ceil(3) * 4 + 8;
    if chunk_b64.len() > max_b64_len {
        return Err(RpcError::policy_denied(
            "transfer stage chunk exceeds maximum chunk size",
        ));
    }
    let chunk = base64_decode(chunk_b64)
        .map_err(|msg| RpcError::invalid_params(format!("invalid stage chunk base64: {msg}")))?;
    if chunk.len() > HUB_TRANSFER_CHUNK_BYTES {
        return Err(RpcError::policy_denied(
            "transfer stage chunk exceeds maximum chunk size",
        ));
    }

    let current_len = if let Ok(meta) = fs::symlink_metadata(&target_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(RpcError::policy_denied(
                "transfer stage target must be a regular file",
            ));
        }
        if append {
            meta.len()
        } else {
            0
        }
    } else {
        0
    };

    let new_len = current_len.saturating_add(chunk.len() as u64);
    if new_len > HUB_TRANSFER_STAGE_MAX_BYTES {
        return Err(RpcError::policy_denied(format!(
            "hub transfer staging size {new_len} exceeds safety limit {HUB_TRANSFER_STAGE_MAX_BYTES}"
        )));
    }

    if !append {
        private_fs()
            .atomic_write_private(&target_path, &chunk)
            .map_err(|e| RpcError::exec_failed(format!("write transfer stage file: {e}")))?;
    } else {
        private_fs()
            .validate_private_regular_file(&target_path)
            .map_err(|e| RpcError::policy_denied(format!("validate transfer stage file: {e}")))?;
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(&target_path)
            .map_err(|e| RpcError::exec_failed(format!("append transfer stage file: {e}")))?;
        f.write_all(&chunk)
            .map_err(|e| RpcError::exec_failed(format!("write transfer stage chunk: {e}")))?;
        f.flush()
            .map_err(|e| RpcError::exec_failed(format!("flush transfer stage chunk: {e}")))?;
    }

    Ok(serde_json::json!({ "ok": true, "written_bytes": new_len }))
}

pub(crate) fn handle_stage_get_chunk(
    paths: &SmPaths,
    stage_id: &str,
    file_name: &str,
    offset: u64,
    max_bytes: usize,
) -> Result<serde_json::Value, RpcError> {
    let target_path = resolve_stage_file_path(paths, stage_id, file_name)?;
    let meta = fs::symlink_metadata(&target_path)
        .map_err(|_| RpcError::not_found("transfer stage file not found"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(RpcError::policy_denied(
            "transfer stage source must be a regular file",
        ));
    }
    let total_bytes = meta.len();
    if total_bytes > HUB_TRANSFER_STAGE_MAX_BYTES {
        return Err(RpcError::policy_denied(format!(
            "hub transfer staging file size {total_bytes} exceeds safety limit {HUB_TRANSFER_STAGE_MAX_BYTES}"
        )));
    }

    let read_cap = max_bytes.clamp(1, HUB_TRANSFER_CHUNK_BYTES);
    let mut f = fs::File::open(&target_path)
        .map_err(|e| RpcError::exec_failed(format!("open transfer stage file: {e}")))?;
    f.seek(SeekFrom::Start(offset))
        .map_err(|e| RpcError::exec_failed(format!("seek transfer stage file: {e}")))?;
    let mut buf = vec![0u8; read_cap];
    let mut total_read = 0usize;
    while total_read < read_cap {
        let n = f
            .read(&mut buf[total_read..])
            .map_err(|e| RpcError::exec_failed(format!("read transfer stage file: {e}")))?;
        if n == 0 {
            break;
        }
        total_read += n;
    }
    buf.truncate(total_read);
    let next_offset = offset.saturating_add(total_read as u64);
    let eof = next_offset >= total_bytes || total_read == 0;

    let res = TransferStageGetChunkResult {
        chunk_b64: base64_encode(&buf),
        total_bytes,
        eof,
    };
    Ok(serde_json::to_value(res).unwrap())
}

pub(crate) fn handle_stage_cleanup(
    paths: &SmPaths,
    stage_id: &str,
) -> Result<serde_json::Value, RpcError> {
    validate_stage_id(stage_id)?;
    let stage_dir = transfer_stage_root(paths).join(stage_id);
    if stage_dir.exists() {
        fs::remove_dir_all(&stage_dir)
            .map_err(|e| RpcError::exec_failed(format!("cleanup transfer stage dir: {e}")))?;
    }
    Ok(serde_json::json!({ "ok": true }))
}

/// Sanitize forwarded peer RPC parameters to guarantee `max_hops = 1` (anti-loop)
/// and ensure execution stays strictly on this local peer.
pub fn sanitize_forwarded_params(
    method: &str,
    params: serde_json::Value,
    local_identity: Option<&LocalMachineIdentity>,
) -> Result<serde_json::Value, RpcError> {
    let mut obj = match params {
        serde_json::Value::Null => serde_json::Map::new(),
        serde_json::Value::Object(m) => m,
        _ => {
            return Err(RpcError::invalid_params(
                "peer-rpc params must be a JSON object",
            ))
        }
    };

    if method.starts_with("workspace.") {
        if let Some(target_machine) = obj.get("machine").and_then(|v| v.as_str()) {
            if !is_local_machine(local_identity, target_machine) {
                return Err(RpcError::policy_denied(
                    "multi-hop workspace forwarding is forbidden (max_hops = 1)",
                ));
            }
        }
        obj.remove("machine");
    } else if matches!(method, "use.ssh" | "use.http" | "use.transfer") {
        if let Some(via) = obj.get("via").and_then(|v| v.as_str()) {
            if !is_local_machine(local_identity, via) {
                return Err(RpcError::policy_denied(
                    "multi-hop via_machine forwarding is forbidden (max_hops = 1)",
                ));
            }
        }
        obj.remove("via");
        obj.insert("forwarded_via".to_string(), serde_json::Value::Bool(true));
    }

    Ok(serde_json::Value::Object(obj))
}

/// Local handler for `sync_exchange`: authenticate with local `cluster_key`, merge incoming
/// bundle into local vault (works even when vault is locked), re-export and seal the merged state.
pub fn handle_sync_exchange_local(
    paths: &SmPaths,
    sealed_bundle_b64: &str,
    from_machine: Option<&str>,
) -> Result<SyncExchangeResult, RpcError> {
    let local_identity = LocalMachineIdentity::load(paths).map_err(|e| match e {
        sm_core::Error::NotFound(_) => RpcError::new(
            RpcErrorCode::NotInitialized,
            "peer local machine identity is not initialized",
        ),
        other => RpcError::from_core(&other),
    })?;
    let cluster_key = local_identity
        .cluster_key_bytes()
        .map_err(|e| RpcError::from_core(&e))?;

    let raw = base64_decode(sealed_bundle_b64).map_err(|msg| {
        RpcError::sync_auth_failed(format!("invalid sync bundle base64 payload: {msg}"))
    })?;

    let incoming = open_sync_bundle(&raw, &cluster_key).map_err(|e| match e {
        sm_core::Error::Crypto(msg) => {
            RpcError::sync_auth_failed(format!("sync bundle authentication failed: {msg}"))
        }
        sm_core::Error::InvalidInput(msg) => {
            RpcError::sync_auth_failed(format!("invalid sync bundle envelope: {msg}"))
        }
        other => RpcError::from_core(&other),
    })?;

    let remote_merged = merge_sync_bundle(paths, &incoming).map_err(|e| RpcError::from_core(&e))?;
    let outgoing = export_sync_bundle(paths).map_err(|e| RpcError::from_core(&e))?;
    let sealed_out =
        seal_sync_bundle(&outgoing, &cluster_key).map_err(|e| RpcError::from_core(&e))?;
    let reply_b64 = base64_encode(&sealed_out);

    let mut ev = AuditEvent::new("peer", "peer.sync_exchange").with_result("ok");
    if let Some(from) = from_machine {
        ev = ev.with_host(from);
    }
    let _ = audit_append(paths, &ev);

    Ok(SyncExchangeResult {
        sealed_bundle_b64: reply_b64,
        remote_merged,
        machine_id: Some(local_identity.machine_id.clone()),
    })
}

/// Entrypoint for hidden `sm peer-rpc` subcommand.
///
/// Reads one JSON [`PeerWireRequest`] frame from stdin and writes one single-line
/// JSON [`PeerWireResponse`] to stdout.
pub async fn run_peer_rpc_stdio(paths: SmPaths) -> anyhow::Result<()> {
    let mut buf = Zeroizing::new(Vec::new());
    {
        let stdin = io::stdin();
        let mut handle = stdin.lock().take((MAX_PEER_FRAME_BYTES as u64) + 1);
        handle.read_to_end(&mut buf)?;
    }

    let response = if buf.len() > MAX_PEER_FRAME_BYTES {
        PeerWireResponse::failure(RpcError::invalid_params(
            "peer-rpc request exceeds maximum frame size",
        ))
    } else {
        match serde_json::from_slice::<PeerWireRequest>(&buf) {
            Ok(req) => handle_peer_wire_request(&paths, req).await,
            Err(e) => PeerWireResponse::failure(RpcError::invalid_params(format!(
                "invalid peer-rpc request: {e}"
            ))),
        }
    };

    let mut out = io::stdout().lock();
    let encoded = serde_json::to_vec(&response)?;
    out.write_all(&encoded)?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

async fn handle_peer_wire_request(paths: &SmPaths, req: PeerWireRequest) -> PeerWireResponse {
    match req {
        PeerWireRequest::PeerRpc {
            method,
            params,
            from_machine,
        } => {
            if !is_peer_rpc_allowed(&method) {
                let denied_method = format!("peer-rpc:{method}");
                let mut ev = AuditEvent::new("agent", &denied_method)
                    .with_result("permission_denied")
                    .with_error_code("permission_denied");
                if let Some(from) = from_machine {
                    ev = ev.with_host(from);
                }
                let _ = audit_append(paths, &ev);
                return PeerWireResponse::failure(RpcError::permission_denied(format!(
                    "method '{method}' is not allowed over peer-rpc"
                )));
            }

            let local_identity = LocalMachineIdentity::load_optional(paths).ok().flatten();
            let sanitized_params =
                match sanitize_forwarded_params(&method, params, local_identity.as_ref()) {
                    Ok(p) => p,
                    Err(e) => return PeerWireResponse::failure(e),
                };

            if let Err(e) = crate::daemon::ensure_daemon_running(paths) {
                return PeerWireResponse::failure(RpcError::exec_failed(format!(
                    "peer daemon unavailable: {e}"
                )));
            }

            let token = match auth_tokens::read_agent_token(paths) {
                Ok(t) => t,
                Err(e) => {
                    return PeerWireResponse::failure(RpcError::exec_failed(format!(
                        "read peer agent token: {e}"
                    )));
                }
            };

            let mut client =
                match RpcClient::connect(&paths.socket_path(), Principal::Agent, token.as_str())
                    .await
                {
                    Ok(c) => c,
                    Err(e) => {
                        return PeerWireResponse::failure(RpcError::exec_failed(format!(
                            "connect peer daemon: {e}"
                        )));
                    }
                };

            match client.call_raw(&method, sanitized_params).await {
                Ok(result) => PeerWireResponse::success(result),
                Err(e) => {
                    if let Some(rpc_err) = e.downcast_ref::<RpcError>() {
                        PeerWireResponse::failure(rpc_err.clone())
                    } else {
                        PeerWireResponse::failure(RpcError::exec_failed(e.to_string()))
                    }
                }
            }
        }
        PeerWireRequest::SyncExchange {
            sealed_bundle_b64,
            from_machine,
        } => match handle_sync_exchange_local(paths, &sealed_bundle_b64, from_machine.as_deref()) {
            Ok(res) => PeerWireResponse::success(serde_json::to_value(res).unwrap()),
            Err(e) => PeerWireResponse::failure(e),
        },
        PeerWireRequest::TransferStagePrepare {
            recursive,
            file_name,
        } => match handle_stage_prepare(paths, recursive, file_name.as_deref()) {
            Ok(res) => PeerWireResponse::success(res),
            Err(e) => PeerWireResponse::failure(e),
        },
        PeerWireRequest::TransferStagePutChunk {
            stage_id,
            file_name,
            chunk_b64,
            append,
        } => match handle_stage_put_chunk(paths, &stage_id, &file_name, &chunk_b64, append) {
            Ok(res) => PeerWireResponse::success(res),
            Err(e) => PeerWireResponse::failure(e),
        },
        PeerWireRequest::TransferStageGetChunk {
            stage_id,
            file_name,
            offset,
            max_bytes,
        } => match handle_stage_get_chunk(paths, &stage_id, &file_name, offset, max_bytes) {
            Ok(res) => PeerWireResponse::success(res),
            Err(e) => PeerWireResponse::failure(e),
        },
        PeerWireRequest::TransferStageCleanup { stage_id } => {
            match handle_stage_cleanup(paths, &stage_id) {
                Ok(res) => PeerWireResponse::success(res),
                Err(e) => PeerWireResponse::failure(e),
            }
        }
    }
}

// --- Initiator-side PeerClient ---

fn resolve_profile_auth(
    vault: &Vault,
    auth: &ProfileAuth,
) -> Result<(SshAuthMaterial, SecretText), RpcError> {
    if !vault.is_unlocked() {
        return Err(RpcError::locked());
    }
    let (secret_name, is_key) = match auth {
        ProfileAuth::Password { secret } => (secret.as_str(), false),
        ProfileAuth::PrivateKey { secret } => (secret.as_str(), true),
    };
    let payload = vault
        .get(secret_name)
        .map_err(|e| RpcError::from_core(&e))?;
    let val = SecretText::from(payload.value());
    let material = if is_key {
        SshAuthMaterial::PrivateKey { pem: val.clone() }
    } else {
        SshAuthMaterial::Password(val.clone())
    };
    Ok((material, val))
}

fn require_ssh_endpoint(machine: &MachineRecord) -> Result<&MachineSshEndpoint, RpcError> {
    machine.ssh.as_ref().ok_or_else(|| {
        RpcError::peer_unreachable(format!(
            "managed machine '{}' has no SSH endpoint configured",
            machine.name
        ))
    })
}

/// Send a single [`PeerWireRequest`] to a managed peer over SSH (`<remote_sm_bin> peer-rpc`)
/// and parse its [`PeerWireResponse`].
pub async fn send_peer_wire_request(
    paths: &SmPaths,
    vault: &Vault,
    machine: &MachineRecord,
    request: &PeerWireRequest,
    timeout_ms: u64,
) -> Result<serde_json::Value, RpcError> {
    let endpoint = require_ssh_endpoint(machine)?;
    let environment = resolve_ssh_environment(paths)?;
    let remote_bin = endpoint
        .remote_sm_bin
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("sm")
        .to_string();
    let command = vec![remote_bin, "peer-rpc".to_string()];
    let stdin_bytes = serde_json::to_vec(request)
        .map_err(|e| RpcError::new(RpcErrorCode::Internal, format!("encode peer request: {e}")))?;

    let (stdout_bytes, stderr_bytes, exit_code, timed_out, secret_values) = if let Some(auth) =
        &endpoint.auth
    {
        let mut secret_values = Vec::new();
        let mut jump_hops = Vec::with_capacity(endpoint.jumps.len());
        for j in &endpoint.jumps {
            let (mat, sec) = resolve_profile_auth(vault, &j.auth)?;
            secret_values.push(sec);
            jump_hops.push(SshHop {
                host: j.host.clone(),
                port: j.port,
                user: j.user.clone(),
                auth: mat,
            });
        }
        let (target_mat, target_sec) = resolve_profile_auth(vault, auth)?;
        secret_values.push(target_sec);
        let target_hop = SshHop {
            host: endpoint.host.clone(),
            port: endpoint.port,
            user: endpoint.user.clone(),
            auth: target_mat,
        };
        let output = run_ssh(SshSpec {
            target: target_hop,
            jumps: jump_hops,
            command,
            stdin: Some(stdin_bytes),
            timeout_ms,
            max_output_bytes: MAX_PEER_FRAME_BYTES,
            environment,
            strict_host_key_checking: "accept-new".to_string(),
        })
        .await
        .map_err(|e| {
            RpcError::peer_unreachable(format!(
                "failed to reach peer '{}' over SSH: {e}",
                machine.name
            ))
        })?;
        (
            output.stdout,
            output.stderr,
            output.exit_code,
            output.timed_out,
            secret_values,
        )
    } else {
        if !endpoint.jumps.is_empty() {
            return Err(RpcError::invalid_params(format!(
                "peer '{}' configures SSH jumps without target auth; set ssh.auth on the machine record",
                machine.name
            )));
        }
        let output = run_ssh_default_auth(
            &environment,
            endpoint,
            &command,
            &stdin_bytes,
            timeout_ms,
            MAX_PEER_FRAME_BYTES,
        )
        .await
        .map_err(|e| {
            RpcError::peer_unreachable(format!(
                "failed to reach peer '{}' over SSH: {e}",
                machine.name
            ))
        })?;
        (
            output.stdout,
            output.stderr,
            output.exit_code,
            output.timed_out,
            Vec::new(),
        )
    };

    let (stderr_redacted, _) = redact_bytes(&stderr_bytes, &secret_values);
    drop(secret_values);

    if timed_out {
        return Err(RpcError::peer_unreachable(format!(
            "peer '{}' timed out after {timeout_ms}ms",
            machine.name
        )));
    }

    // Even if ssh exited non-zero, check whether peer-rpc wrote a structured PeerWireResponse first.
    let stdout_str = String::from_utf8_lossy(&stdout_bytes);
    let trimmed = stdout_str.trim();
    if let Ok(wire_resp) = serde_json::from_str::<PeerWireResponse>(trimmed) {
        if wire_resp.ok {
            return wire_resp.result.ok_or_else(|| {
                RpcError::new(
                    RpcErrorCode::Internal,
                    format!("peer '{}' returned empty result", machine.name),
                )
            });
        }
        return Err(wire_resp.error.unwrap_or_else(|| {
            RpcError::exec_failed(format!(
                "peer '{}' returned error without details",
                machine.name
            ))
        }));
    }

    let detail = if !stderr_redacted.trim().is_empty() {
        stderr_redacted.trim().to_string()
    } else if !trimmed.is_empty() {
        trimmed.chars().take(512).collect()
    } else {
        format!("exit_code={exit_code:?}")
    };
    Err(RpcError::peer_unreachable(format!(
        "peer '{}' SSH bridge failed: {detail}",
        machine.name
    )))
}

/// Resolve Hub client URL, authenticated token from unlocked vault, and local cluster identity.
///
/// Returns `Ok(None)` when `sync.json` has `hub.enabled == false`.
/// Returns `Err(RpcError::locked())` when `hub.enabled == true` but vault is locked.
pub fn resolve_hub_client_context(
    paths: &SmPaths,
    vault: &Vault,
) -> Result<Option<HubClientContext>, RpcError> {
    let sync_cfg = SyncConfig::load(paths).map_err(|e| RpcError::from_core(&e))?;
    if !sync_cfg.hub.enabled {
        return Ok(None);
    }
    let hub_url = sync_cfg
        .hub
        .url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            RpcError::invalid_params("hub backend enabled but sync.json hub.url is empty")
        })?
        .to_string();
    let token_secret = sync_cfg
        .hub
        .auth_token_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            RpcError::invalid_params(
                "hub backend enabled but sync.json hub.auth_token_secret is not configured",
            )
        })?;
    let local_identity = LocalMachineIdentity::load(paths).map_err(|e| match e {
        sm_core::Error::NotFound(_) => RpcError::new(
            RpcErrorCode::NotInitialized,
            "local machine identity not initialized; run `sm machine init` or `sm machine join-init` first",
        ),
        other => RpcError::from_core(&other),
    })?;
    if !vault.is_unlocked() {
        return Err(RpcError::locked());
    }
    let payload = vault
        .get(token_secret)
        .map_err(|e| RpcError::from_core(&e))?;
    let hub_token = HubAuthToken::parse(payload.value()).map_err(|e| {
        RpcError::invalid_params(format!(
            "secret '{token_secret}' is not a valid smhub1_ hub auth token: {e}"
        ))
    })?;
    Ok(Some(HubClientContext {
        hub_url,
        hub_token,
        local_identity,
    }))
}

/// Convert a Hub client transport error into a structured [`RpcError`].
pub fn map_hub_error(err: anyhow::Error) -> RpcError {
    if let Some(hub_err) = err.downcast_ref::<crate::hub::HubClientError>() {
        return match hub_err {
            crate::hub::HubClientError::AuthFailed(m) => RpcError::sync_auth_failed(m.clone()),
            crate::hub::HubClientError::TargetOffline(m)
            | crate::hub::HubClientError::RelayTimeout(m) => RpcError::peer_unreachable(m.clone()),
            crate::hub::HubClientError::PayloadTooLarge(m) => RpcError::policy_denied(m.clone()),
            crate::hub::HubClientError::InvalidRequest(m) => RpcError::invalid_params(m.clone()),
            crate::hub::HubClientError::Protocol(m) => RpcError::exec_failed(m.clone()),
        };
    }
    RpcError::peer_unreachable(format!("hub transport error: {err:#}"))
}

/// Send a single [`PeerWireRequest`] to a managed peer through the zero-trust E2EE Hub tunnel.
pub async fn send_peer_wire_request_via_hub(
    paths: &SmPaths,
    vault: &Vault,
    machine: &MachineRecord,
    request: &PeerWireRequest,
    timeout_ms: u64,
) -> Result<serde_json::Value, RpcError> {
    let Some(ctx) = resolve_hub_client_context(paths, vault)? else {
        return Err(RpcError::peer_unreachable(format!(
            "cannot reach peer '{}' via Hub because local hub backend is disabled",
            machine.name
        )));
    };
    let req_json = serde_json::to_value(request)
        .map_err(|e| RpcError::new(RpcErrorCode::Internal, format!("encode peer request: {e}")))?;

    // Always pass canonical `machine.machine_id` from local MachineStore so AAD binds
    // strictly to the expected peer and an untrusted Hub cannot redirect routing by name.
    let resp_val = crate::hub::call_peer_via_hub(
        &ctx.hub_url,
        &ctx.hub_token,
        &ctx.local_identity,
        &machine.machine_id,
        &req_json,
        timeout_ms,
    )
    .await
    .map_err(map_hub_error)?;

    let wire_resp: PeerWireResponse = serde_json::from_value(resp_val).map_err(|e| {
        RpcError::new(
            RpcErrorCode::Internal,
            format!(
                "invalid peer response over hub from '{}': {e}",
                machine.name
            ),
        )
    })?;
    if wire_resp.ok {
        wire_resp.result.ok_or_else(|| {
            RpcError::new(
                RpcErrorCode::Internal,
                format!("peer '{}' returned empty result over hub", machine.name),
            )
        })
    } else {
        Err(wire_resp.error.unwrap_or_else(|| {
            RpcError::exec_failed(format!(
                "peer '{}' returned error without details over hub",
                machine.name
            ))
        }))
    }
}

/// Smart dual-channel peer wire transport:
/// 1. If `machine` has an SSH endpoint, try direct SSH first. If direct SSH fails with
///    `peer_unreachable` and both local `sync.json` (`hub.enabled`) and `machine.hub_enabled`
///    are true, automatically fall back to the E2EE Hub tunnel.
/// 2. If `machine` has no SSH endpoint (private NAT machine), route directly over the
///    E2EE Hub tunnel when `machine.hub_enabled` and local `hub.enabled` are true.
pub async fn send_peer_wire_request_auto(
    paths: &SmPaths,
    vault: &Vault,
    machine: &MachineRecord,
    request: &PeerWireRequest,
    timeout_ms: u64,
) -> Result<(serde_json::Value, PeerTransportUsed), RpcError> {
    if machine.ssh.is_some() {
        match send_peer_wire_request(paths, vault, machine, request, timeout_ms).await {
            Ok(v) => return Ok((v, PeerTransportUsed::DirectSsh)),
            Err(ssh_err) => {
                let can_fallback_hub = ssh_err.code == RpcErrorCode::PeerUnreachable
                    && machine.hub_enabled
                    && SyncConfig::load(paths)
                        .map(|cfg| cfg.hub.enabled)
                        .unwrap_or(false);
                if !can_fallback_hub {
                    return Err(ssh_err);
                }
                tracing::debug!(
                    peer = %machine.name,
                    "direct SSH unreachable, falling back to Hub E2EE tunnel: {}",
                    ssh_err.message
                );
                match send_peer_wire_request_via_hub(paths, vault, machine, request, timeout_ms)
                    .await
                {
                    Ok(v) => return Ok((v, PeerTransportUsed::HubTunnel)),
                    Err(hub_err) => {
                        if hub_err.code != RpcErrorCode::PeerUnreachable {
                            return Err(hub_err);
                        }
                        return Err(RpcError::peer_unreachable(format!(
                            "peer '{}' unreachable via direct SSH ({}) and Hub tunnel ({})",
                            machine.name, ssh_err.message, hub_err.message
                        )));
                    }
                }
            }
        }
    }

    if !machine.hub_enabled {
        return Err(RpcError::peer_unreachable(format!(
            "managed machine '{}' has no SSH endpoint configured and hub_enabled is false",
            machine.name
        )));
    }
    let val = send_peer_wire_request_via_hub(paths, vault, machine, request, timeout_ms).await?;
    Ok((val, PeerTransportUsed::HubTunnel))
}

/// Forward an allowlisted RPC call to a managed peer using automatic Direct SSH / Hub E2EE routing.
pub async fn call_remote_rpc_auto(
    paths: &SmPaths,
    vault: &Vault,
    machine: &MachineRecord,
    method: &str,
    params: serde_json::Value,
    timeout_ms: u64,
) -> Result<serde_json::Value, RpcError> {
    let from_machine = LocalMachineIdentity::load_optional(paths)
        .ok()
        .flatten()
        .map(|id| id.machine_id.clone());
    let req = PeerWireRequest::PeerRpc {
        method: method.to_string(),
        params,
        from_machine,
    };
    let (val, _) = send_peer_wire_request_auto(paths, vault, machine, &req, timeout_ms).await?;
    Ok(val)
}

/// Forward an allowlisted RPC call using a specific transport (e.g. pinned to the stage's channel).
pub async fn call_remote_rpc_with_transport(
    paths: &SmPaths,
    vault: &Vault,
    machine: &MachineRecord,
    transport: PeerTransportUsed,
    method: &str,
    params: serde_json::Value,
    timeout_ms: u64,
) -> Result<serde_json::Value, RpcError> {
    let from_machine = LocalMachineIdentity::load_optional(paths)
        .ok()
        .flatten()
        .map(|id| id.machine_id.clone());
    let req = PeerWireRequest::PeerRpc {
        method: method.to_string(),
        params,
        from_machine,
    };
    match transport {
        PeerTransportUsed::DirectSsh => {
            send_peer_wire_request(paths, vault, machine, &req, timeout_ms).await
        }
        PeerTransportUsed::HubTunnel => {
            send_peer_wire_request_via_hub(paths, vault, machine, &req, timeout_ms).await
        }
    }
}

/// Allocate a private staging path on a managed peer via automatic Direct SSH / Hub routing.
pub async fn prepare_remote_stage_auto(
    paths: &SmPaths,
    vault: &Vault,
    machine: &MachineRecord,
    recursive: bool,
    file_name: Option<String>,
    timeout_ms: u64,
) -> Result<(TransferStageInfo, PeerTransportUsed), RpcError> {
    let req = PeerWireRequest::TransferStagePrepare {
        recursive,
        file_name,
    };
    let (val, transport) =
        send_peer_wire_request_auto(paths, vault, machine, &req, timeout_ms).await?;
    let info: TransferStageInfo = serde_json::from_value(val).map_err(|e| {
        RpcError::new(
            RpcErrorCode::Internal,
            format!(
                "invalid transfer stage response from '{}': {e}",
                machine.name
            ),
        )
    })?;
    Ok((info, transport))
}

/// Clean up a staging directory on a managed peer over the matching transport.
pub async fn cleanup_remote_stage_with_transport(
    paths: &SmPaths,
    vault: &Vault,
    machine: &MachineRecord,
    transport: PeerTransportUsed,
    stage_id: &str,
) -> Result<(), RpcError> {
    let req = PeerWireRequest::TransferStageCleanup {
        stage_id: stage_id.to_string(),
    };
    match transport {
        PeerTransportUsed::DirectSsh => {
            let _ = send_peer_wire_request(paths, vault, machine, &req, 15_000).await?;
        }
        PeerTransportUsed::HubTunnel => {
            let _ = send_peer_wire_request_via_hub(paths, vault, machine, &req, 15_000).await?;
        }
    }
    Ok(())
}

/// Upload a local regular file into a remote peer's `0600` staging file over the cluster-key
/// E2EE Hub tunnel. Never exposes file bytes in any Agent/MCP response; returns `(bytes, sha256)`.
pub async fn upload_stage_file_via_hub(
    paths: &SmPaths,
    vault: &Vault,
    machine: &MachineRecord,
    stage: &TransferStageInfo,
    local_path: &Path,
    max_bytes: u64,
    timeout_ms: u64,
) -> Result<(u64, String), RpcError> {
    let stage_file_name = stage
        .file_name
        .as_deref()
        .ok_or_else(|| RpcError::invalid_params("hub transfer staging requires a single file"))?;
    let effective_limit = max_bytes.min(HUB_TRANSFER_STAGE_MAX_BYTES);
    let data = fs::read(local_path)
        .map_err(|e| RpcError::invalid_params(format!("failed to read local_path: {e}")))?;
    let total_bytes = data.len() as u64;
    if total_bytes > effective_limit {
        return Err(RpcError::policy_denied(format!(
            "transfer size {total_bytes} exceeds Hub tunnel relay limit {effective_limit}; configure a direct SSH endpoint on relay machine '{}' for larger transfers",
            machine.name
        )));
    }
    let digest = sha256_hex(&data);

    if data.is_empty() {
        let req = PeerWireRequest::TransferStagePutChunk {
            stage_id: stage.stage_id.clone(),
            file_name: stage_file_name.to_string(),
            chunk_b64: String::new(),
            append: false,
        };
        let _ = send_peer_wire_request_via_hub(paths, vault, machine, &req, timeout_ms).await?;
    } else {
        for (idx, chunk) in data.chunks(HUB_TRANSFER_CHUNK_BYTES).enumerate() {
            let req = PeerWireRequest::TransferStagePutChunk {
                stage_id: stage.stage_id.clone(),
                file_name: stage_file_name.to_string(),
                chunk_b64: base64_encode(chunk),
                append: idx > 0,
            };
            let _ = send_peer_wire_request_via_hub(paths, vault, machine, &req, timeout_ms).await?;
        }
    }
    Ok((total_bytes, digest))
}

/// Download a remote peer's `0600` staging file to `local_path` over the cluster-key E2EE
/// Hub tunnel. Returns `(bytes, sha256)`.
pub async fn download_stage_file_via_hub(
    paths: &SmPaths,
    vault: &Vault,
    machine: &MachineRecord,
    stage: &TransferStageInfo,
    local_path: &Path,
    max_bytes: u64,
    timeout_ms: u64,
) -> Result<(u64, String), RpcError> {
    let stage_file_name = stage
        .file_name
        .as_deref()
        .ok_or_else(|| RpcError::invalid_params("hub transfer staging requires a single file"))?;
    let effective_limit = max_bytes.min(HUB_TRANSFER_STAGE_MAX_BYTES);

    let mut out = Vec::new();
    let mut offset = 0u64;
    loop {
        let req = PeerWireRequest::TransferStageGetChunk {
            stage_id: stage.stage_id.clone(),
            file_name: stage_file_name.to_string(),
            offset,
            max_bytes: HUB_TRANSFER_CHUNK_BYTES,
        };
        let val = send_peer_wire_request_via_hub(paths, vault, machine, &req, timeout_ms).await?;
        let chunk_res: TransferStageGetChunkResult = serde_json::from_value(val).map_err(|e| {
            RpcError::new(
                RpcErrorCode::Internal,
                format!("invalid stage chunk response from '{}': {e}", machine.name),
            )
        })?;
        if chunk_res.total_bytes > effective_limit {
            return Err(RpcError::policy_denied(format!(
                "received transfer size {} exceeds Hub tunnel relay limit {effective_limit}; configure a direct SSH endpoint on relay machine '{}' for larger transfers",
                chunk_res.total_bytes, machine.name
            )));
        }
        let chunk_bytes = base64_decode(&chunk_res.chunk_b64).map_err(|msg| {
            RpcError::new(
                RpcErrorCode::Internal,
                format!("invalid stage chunk base64 from '{}': {msg}", machine.name),
            )
        })?;
        if (out.len() as u64).saturating_add(chunk_bytes.len() as u64) > effective_limit {
            return Err(RpcError::policy_denied(format!(
                "received transfer size exceeds Hub tunnel relay limit {effective_limit}"
            )));
        }
        offset = offset.saturating_add(chunk_bytes.len() as u64);
        out.extend_from_slice(&chunk_bytes);
        if chunk_res.eof || offset >= chunk_res.total_bytes {
            break;
        }
    }

    if let Some(parent) = local_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| {
            RpcError::invalid_params(format!("cannot create local destination: {e}"))
        })?;
    }
    fs::write(local_path, &out)
        .map_err(|e| RpcError::exec_failed(format!("write local destination: {e}")))?;

    let digest = sha256_hex(&out);
    Ok((out.len() as u64, digest))
}

/// Forward an allowlisted RPC call to a managed peer over SSH (`sm peer-rpc`).
#[allow(dead_code)]
pub async fn call_remote_rpc(
    paths: &SmPaths,
    vault: &Vault,
    machine: &MachineRecord,
    method: &str,
    params: serde_json::Value,
    timeout_ms: u64,
) -> Result<serde_json::Value, RpcError> {
    let from_machine = LocalMachineIdentity::load_optional(paths)
        .ok()
        .flatten()
        .map(|id| id.machine_id.clone());
    let req = PeerWireRequest::PeerRpc {
        method: method.to_string(),
        params,
        from_machine,
    };
    send_peer_wire_request(paths, vault, machine, &req, timeout_ms).await
}

/// Allocate a private staging path on a managed peer for `via_machine` `use.transfer`.
#[allow(dead_code)]
pub async fn prepare_remote_stage(
    paths: &SmPaths,
    vault: &Vault,
    machine: &MachineRecord,
    recursive: bool,
    file_name: Option<String>,
    timeout_ms: u64,
) -> Result<TransferStageInfo, RpcError> {
    let req = PeerWireRequest::TransferStagePrepare {
        recursive,
        file_name,
    };
    let val = send_peer_wire_request(paths, vault, machine, &req, timeout_ms).await?;
    serde_json::from_value(val).map_err(|e| {
        RpcError::new(
            RpcErrorCode::Internal,
            format!(
                "invalid transfer stage response from '{}': {e}",
                machine.name
            ),
        )
    })
}

/// Clean up a staging directory on a managed peer (best-effort; errors are returned to caller).
#[allow(dead_code)]
pub async fn cleanup_remote_stage(
    paths: &SmPaths,
    vault: &Vault,
    machine: &MachineRecord,
    stage_id: &str,
) -> Result<(), RpcError> {
    let req = PeerWireRequest::TransferStageCleanup {
        stage_id: stage_id.to_string(),
    };
    let _ = send_peer_wire_request(paths, vault, machine, &req, 15_000).await?;
    Ok(())
}

/// Execute SCP directly between this local host and a managed peer's SSH endpoint.
#[allow(clippy::too_many_arguments)]
pub async fn scp_with_machine(
    paths: &SmPaths,
    vault: &Vault,
    machine: &MachineRecord,
    direction: ScpDirection,
    local_path: &Path,
    remote_path: &str,
    recursive: bool,
    timeout_ms: u64,
) -> Result<(ScpOutput, String, bool), RpcError> {
    let endpoint = require_ssh_endpoint(machine)?;
    let environment = resolve_ssh_environment(paths)?;
    let tmp_dir = environment.temp_dir().to_path_buf();

    let (output, secret_values) = if let Some(auth) = &endpoint.auth {
        let mut secret_values = Vec::new();
        let mut jump_hops = Vec::with_capacity(endpoint.jumps.len());
        for j in &endpoint.jumps {
            let (mat, sec) = resolve_profile_auth(vault, &j.auth)?;
            secret_values.push(sec);
            jump_hops.push(SshHop {
                host: j.host.clone(),
                port: j.port,
                user: j.user.clone(),
                auth: mat,
            });
        }
        let (target_mat, target_sec) = resolve_profile_auth(vault, auth)?;
        secret_values.push(target_sec);
        let target_hop = SshHop {
            host: endpoint.host.clone(),
            port: endpoint.port,
            user: endpoint.user.clone(),
            auth: target_mat,
        };
        let out = run_scp(ScpSpec {
            target: target_hop,
            jumps: jump_hops,
            direction,
            local_path: local_path.to_path_buf(),
            remote_path: remote_path.to_string(),
            recursive,
            timeout_ms,
            environment,
            strict_host_key_checking: "accept-new".to_string(),
        })
        .await
        .map_err(|e| {
            RpcError::peer_unreachable(format!(
                "scp relay with peer '{}' failed: {e}",
                machine.name
            ))
        })?;
        (out, secret_values)
    } else {
        if !endpoint.jumps.is_empty() {
            return Err(RpcError::invalid_params(format!(
                "peer '{}' configures SSH jumps without target auth; set ssh.auth on the machine record",
                machine.name
            )));
        }
        let out = run_scp_default_auth(
            &environment,
            endpoint,
            direction,
            local_path,
            remote_path,
            recursive,
            timeout_ms,
        )
        .await
        .map_err(|e| {
            RpcError::peer_unreachable(format!(
                "scp relay with peer '{}' failed: {e}",
                machine.name
            ))
        })?;
        (out, Vec::new())
    };

    let (stderr_s, r1) = redact_bytes(&output.stderr, &secret_values);
    let (stderr_clean, r2) = sm_actions::redact_str(&stderr_s, &[tmp_dir.display().to_string()]);
    drop(secret_values);
    Ok((output, stderr_clean, r1 || r2))
}

/// Perform a single-round bidirectional ciphertext sync with a managed peer over SSH.
pub async fn sync_with_peer_direct(
    paths: &SmPaths,
    vault: &Vault,
    local_identity: &LocalMachineIdentity,
    peer: &MachineRecord,
) -> SyncPeerReport {
    match sync_with_peer_direct_inner(paths, vault, local_identity, peer).await {
        Ok((local_merged, remote_merged)) => {
            let _ = audit_append(
                paths,
                &AuditEvent::new("human", "sync.run")
                    .with_host(&peer.name)
                    .with_result("ok"),
            );
            SyncPeerReport {
                backend: "direct".to_string(),
                target: peer.name.clone(),
                ok: true,
                error: None,
                local_merged: Some(local_merged),
                remote_merged: Some(remote_merged),
                pulled_peers: Some(1),
                pushed: Some(true),
                bytes_pushed: None,
            }
        }
        Err(err) => {
            let _ = audit_append(
                paths,
                &AuditEvent::new("human", "sync.run")
                    .with_host(&peer.name)
                    .with_result("error")
                    .with_error_code(err.code.as_str()),
            );
            SyncPeerReport {
                backend: "direct".to_string(),
                target: peer.name.clone(),
                ok: false,
                error: Some(err.to_string()),
                local_merged: None,
                remote_merged: None,
                pulled_peers: None,
                pushed: Some(false),
                bytes_pushed: None,
            }
        }
    }
}

async fn sync_with_peer_direct_inner(
    paths: &SmPaths,
    vault: &Vault,
    local_identity: &LocalMachineIdentity,
    peer: &MachineRecord,
) -> Result<(SyncMergeSummary, SyncMergeSummary), RpcError> {
    let cluster_key = local_identity
        .cluster_key_bytes()
        .map_err(|e| RpcError::from_core(&e))?;
    let local_bundle = export_sync_bundle(paths).map_err(|e| RpcError::from_core(&e))?;
    let sealed_local =
        seal_sync_bundle(&local_bundle, &cluster_key).map_err(|e| RpcError::from_core(&e))?;
    let req = PeerWireRequest::SyncExchange {
        sealed_bundle_b64: base64_encode(&sealed_local),
        from_machine: Some(local_identity.machine_id.clone()),
    };

    let val = send_peer_wire_request(paths, vault, peer, &req, DEFAULT_PEER_TIMEOUT_MS).await?;
    let resp: SyncExchangeResult = serde_json::from_value(val).map_err(|e| {
        RpcError::new(
            RpcErrorCode::Internal,
            format!("invalid sync_exchange response from '{}': {e}", peer.name),
        )
    })?;

    let remote_sealed = base64_decode(&resp.sealed_bundle_b64).map_err(|msg| {
        RpcError::sync_auth_failed(format!("invalid sync response base64: {msg}"))
    })?;
    let remote_bundle = open_sync_bundle(&remote_sealed, &cluster_key).map_err(|e| match e {
        sm_core::Error::Crypto(msg) => {
            RpcError::sync_auth_failed(format!("remote sync bundle auth failed: {msg}"))
        }
        sm_core::Error::InvalidInput(msg) => {
            RpcError::sync_auth_failed(format!("invalid remote sync bundle: {msg}"))
        }
        other => RpcError::from_core(&other),
    })?;

    let local_merged =
        merge_sync_bundle(paths, &remote_bundle).map_err(|e| RpcError::from_core(&e))?;
    Ok((local_merged, resp.remote_merged))
}

// --- System default SSH/SCP fallback (when MachineSshEndpoint.auth is None) ---

async fn run_ssh_default_auth(
    environment: &PlatformOpenSshEnvironment,
    endpoint: &MachineSshEndpoint,
    command: &[String],
    stdin_bytes: &[u8],
    timeout_ms: u64,
    max_output_bytes: usize,
) -> anyhow::Result<sm_actions::RunOutput> {
    let mut cmd = Command::new(environment.ssh_program());
    cmd.arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("StrictHostKeyChecking=accept-new")
        .arg("-o")
        .arg(format!(
            "UserKnownHostsFile={}",
            environment.known_hosts().display()
        ))
        .arg("-o")
        .arg("ConnectTimeout=15")
        .arg("-p")
        .arg(endpoint.port.to_string())
        .arg(format!("{}@{}", endpoint.user, endpoint.host))
        .arg(render_remote_command(command))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let bytes = stdin_bytes.to_vec();
        tokio::spawn(async move {
            let _ = stdin.write_all(&bytes).await;
            let _ = stdin.shutdown().await;
        });
    }

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_task = tokio::spawn(async move { read_capped(stdout_pipe, max_output_bytes).await });
    let err_task = tokio::spawn(async move { read_capped(stderr_pipe, 1024 * 1024).await });

    let (exit_code, timed_out) =
        match timeout(Duration::from_millis(timeout_ms), child.wait()).await {
            Ok(Ok(status)) => (status.code(), false),
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                (None, true)
            }
        };

    let stdout = out_task.await.unwrap_or_default();
    let stderr = err_task.await.unwrap_or_default();
    Ok(sm_actions::RunOutput {
        exit_code,
        stdout,
        stderr,
        timed_out,
    })
}

async fn run_scp_default_auth(
    environment: &PlatformOpenSshEnvironment,
    endpoint: &MachineSshEndpoint,
    direction: ScpDirection,
    local_path: &Path,
    remote_path: &str,
    recursive: bool,
    timeout_ms: u64,
) -> anyhow::Result<ScpOutput> {
    let mut cmd = Command::new(environment.scp_program());
    cmd.arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("StrictHostKeyChecking=accept-new")
        .arg("-o")
        .arg(format!(
            "UserKnownHostsFile={}",
            environment.known_hosts().display()
        ))
        .arg("-o")
        .arg("ConnectTimeout=15")
        .arg("-P")
        .arg(endpoint.port.to_string());
    if recursive {
        cmd.arg("-r");
    }
    let remote_spec = format!("{}@{}:{}", endpoint.user, endpoint.host, remote_path);
    match direction {
        ScpDirection::Put => {
            cmd.arg(local_path).arg(remote_spec);
        }
        ScpDirection::Get => {
            cmd.arg(remote_spec).arg(local_path);
        }
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn()?;
    let stderr_pipe = child.stderr.take();
    let err_task = tokio::spawn(async move { read_capped(stderr_pipe, 1024 * 1024).await });

    let (exit_code, timed_out) =
        match timeout(Duration::from_millis(timeout_ms), child.wait()).await {
            Ok(Ok(status)) => (status.code(), false),
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                (None, true)
            }
        };
    let stderr = err_task.await.unwrap_or_default();
    Ok(ScpOutput {
        exit_code,
        stderr,
        timed_out,
    })
}

async fn read_capped<R: tokio::io::AsyncRead + Unpin>(mut pipe: Option<R>, cap: usize) -> Vec<u8> {
    let Some(mut r) = pipe.take() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.len() < cap {
                    let take = n.min(cap - out.len());
                    out.extend_from_slice(&buf[..take]);
                }
            }
        }
    }
    out
}

// --- Zero-dependency RFC 4648 standard Base64 encode/decode ---

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !cleaned.len().is_multiple_of(4) {
        return Err("base64 length must be a multiple of 4".into());
    }
    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    for (idx, chunk) in cleaned.as_chunks::<4>().0.iter().enumerate() {
        let is_last = (idx + 1) * 4 == cleaned.len();
        let mut vals = [0u32; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                if !is_last || i < 2 {
                    return Err("invalid base64 padding position".into());
                }
                pad += 1;
                vals[i] = 0;
            } else {
                if pad > 0 {
                    return Err("non-padding byte after '='".into());
                }
                vals[i] = match b {
                    b'A'..=b'Z' => (b - b'A') as u32,
                    b'a'..=b'z' => (b - b'a' + 26) as u32,
                    b'0'..=b'9' => (b - b'0' + 52) as u32,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return Err(format!("invalid base64 byte: 0x{b:02x}")),
                };
            }
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad == 0 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sm_core::SecretKind;
    use tempfile::tempdir;

    #[test]
    fn base64_roundtrip_and_invalid() {
        for bytes in [
            &b""[..],
            &b"a"[..],
            &b"ab"[..],
            &b"abc"[..],
            &b"hello world!"[..],
            &(0u8..=255u8).collect::<Vec<_>>()[..],
        ] {
            let enc = base64_encode(bytes);
            let dec = base64_decode(&enc).unwrap();
            assert_eq!(dec, bytes);
        }
        assert!(base64_decode("abc").is_err());
        assert!(base64_decode("ab$d").is_err());
        assert!(base64_decode("=abc").is_err());
    }

    #[test]
    fn peer_rpc_allowlist_blocks_privileged_methods() {
        for ok_m in [
            "machine.list",
            "workspace.list",
            "workspace.ls",
            "workspace.search",
            "workspace.read",
            "workspace.edit",
            "workspace.write",
            "workspace.exec",
            "use.ssh",
            "use.http",
            "use.transfer",
        ] {
            assert!(is_peer_rpc_allowed(ok_m), "{ok_m}");
        }
        for bad_m in [
            "secret.get",
            "secret.set",
            "secret.delete",
            "profile.set",
            "profile.delete",
            "workspace.add",
            "workspace.remove",
            "machine.init",
            "machine.set",
            "machine.delete",
            "session.unlock",
            "session.lock",
            "sync.run",
            "sync.status",
            "use.run",
        ] {
            assert!(!is_peer_rpc_allowed(bad_m), "{bad_m}");
        }
    }

    #[test]
    fn sanitize_forwarded_params_injects_anti_loop_guard() {
        let local = LocalMachineIdentity::new_cluster("node-b").unwrap();

        let ssh = sanitize_forwarded_params(
            "use.ssh",
            serde_json::json!({ "profile": "ext-c", "via": "node-b", "command": ["id"] }),
            Some(&local),
        )
        .unwrap();
        assert_eq!(ssh["forwarded_via"], true);
        assert!(ssh.get("via").is_none());

        let err = sanitize_forwarded_params(
            "use.ssh",
            serde_json::json!({ "profile": "ext-c", "via": "node-c", "command": ["id"] }),
            Some(&local),
        )
        .unwrap_err();
        assert_eq!(err.code, RpcErrorCode::PolicyDenied);

        let ws = sanitize_forwarded_params(
            "workspace.read",
            serde_json::json!({ "machine": "node-b", "workspace": "repo", "path": "a.rs" }),
            Some(&local),
        )
        .unwrap();
        assert!(ws.get("machine").is_none());

        let ws_loop = sanitize_forwarded_params(
            "workspace.read",
            serde_json::json!({ "machine": "node-c", "workspace": "repo", "path": "a.rs" }),
            Some(&local),
        )
        .unwrap_err();
        assert_eq!(ws_loop.code, RpcErrorCode::PolicyDenied);
    }

    #[test]
    fn sync_exchange_works_while_locked_and_rejects_wrong_cluster_key() {
        let dir_a = tempdir().unwrap();
        let dir_b = tempdir().unwrap();
        let dir_c = tempdir().unwrap();
        let paths_a = SmPaths::from_root(dir_a.path());
        let paths_b = SmPaths::from_root(dir_b.path());
        let paths_c = SmPaths::from_root(dir_c.path());

        let vault_a = Vault::new(paths_a.clone());
        let vault_b = Vault::new(paths_b.clone());
        let vault_c = Vault::new(paths_c.clone());
        vault_a.init("pass-a").unwrap();
        vault_b.init("pass-b").unwrap();
        vault_c.init("pass-c").unwrap();

        vault_a
            .set_with_description(
                "api/from-a",
                SecretKind::Token,
                "secret-a".into(),
                Some("created on A".into()),
            )
            .unwrap();
        vault_b
            .set_with_description(
                "api/from-b",
                SecretKind::Token,
                "secret-b".into(),
                Some("created on B".into()),
            )
            .unwrap();

        // Lock both vaults to prove sync_exchange works with zero decryption.
        vault_a.lock().unwrap();
        vault_b.lock().unwrap();
        assert!(!vault_a.is_unlocked());
        assert!(!vault_b.is_unlocked());

        let id_a = LocalMachineIdentity::init_cluster(&paths_a, "node-a").unwrap();
        let _id_b =
            LocalMachineIdentity::join_cluster(&paths_b, "node-b", &id_a.cluster_key).unwrap();
        let id_c = LocalMachineIdentity::init_cluster(&paths_c, "rogue-c").unwrap();

        // Rogue node C with different cluster_key is rejected by B without mutating B.
        let bundle_c = export_sync_bundle(&paths_c).unwrap();
        let sealed_c = seal_sync_bundle(&bundle_c, &id_c.cluster_key_bytes().unwrap()).unwrap();
        let err = handle_sync_exchange_local(&paths_b, &base64_encode(&sealed_c), Some("rogue-c"))
            .unwrap_err();
        assert_eq!(err.code, RpcErrorCode::SyncAuthFailed);
        assert_eq!(vault_b.list().unwrap().len(), 1);

        // Legitimate A -> B exchange merges both sides in one roundtrip while both stay locked.
        let bundle_a = export_sync_bundle(&paths_a).unwrap();
        let sealed_a = seal_sync_bundle(&bundle_a, &id_a.cluster_key_bytes().unwrap()).unwrap();
        let reply =
            handle_sync_exchange_local(&paths_b, &base64_encode(&sealed_a), Some(&id_a.machine_id))
                .unwrap();
        assert_eq!(reply.remote_merged.secrets_added, 1);

        let reply_raw = base64_decode(&reply.sealed_bundle_b64).unwrap();
        let merged_from_b =
            open_sync_bundle(&reply_raw, &id_a.cluster_key_bytes().unwrap()).unwrap();
        let local_summary = merge_sync_bundle(&paths_a, &merged_from_b).unwrap();
        assert_eq!(local_summary.secrets_added, 1);

        let names_a: Vec<String> = vault_a
            .list()
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        let names_b: Vec<String> = vault_b
            .list()
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(names_a, vec!["api/from-a", "api/from-b"]);
        assert_eq!(names_b, vec!["api/from-a", "api/from-b"]);
    }

    #[test]
    fn stage_id_validation_rejects_traversal() {
        assert!(validate_stage_id("0123456789abcdef0123456789abcdef").is_ok());
        assert!(validate_stage_id("../etc/passwd").is_err());
        assert!(validate_stage_id("short").is_err());
        assert!(validate_stage_id("0123456789ABCDEF0123456789abcdef").is_err());
    }
}

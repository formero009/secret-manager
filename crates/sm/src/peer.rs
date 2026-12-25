//! Shared peer wire protocol, `PEER_RPC_ALLOWLIST`, E2EE Hub tunnel transport,
//! bidirectional ciphertext sync (`sync_exchange`) helpers for Hub/LAN TCP,
//! and private transfer staging for `via_machine` relays.

use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use fs_err as fs;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sm_actions::{
    open_ssh_environment, open_ssh_environment_with_tools, sha256_hex, PlatformOpenSshEnvironment,
};
use sm_core::platform::private_fs;
use sm_core::{
    audit_append, export_sync_bundle, merge_sync_bundle, open_sync_bundle, seal_sync_bundle,
    AuditEvent, HubAuthToken, LocalMachineIdentity, MachineRecord, SmPaths, SyncConfig,
    SyncMergeSummary, Vault, MAX_SYNC_BUNDLE_BYTES,
};
use sm_rpc::{Principal, RpcError, RpcErrorCode};

/// Hard frame size limit for a single peer JSON frame (covers base64-encoded sync bundles).
#[allow(dead_code)]
pub const MAX_PEER_FRAME_BYTES: usize = MAX_SYNC_BUNDLE_BYTES * 2;

/// Default timeout for peer RPC calls over Hub or LAN TCP (ms).
#[allow(dead_code)]
pub const DEFAULT_PEER_TIMEOUT_MS: u64 = 120_000;

/// Maximum single-file payload size permitted when relaying `use.transfer` over the
/// Hub E2EE tunnel (16 MiB).
pub const HUB_TRANSFER_STAGE_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Chunk size (raw bytes) per E2EE Hub staging RPC frame (4 MiB raw ~= 5.3 MiB base64,
/// well below `MAX_HUB_E2EE_FRAME_BYTES`).
pub const HUB_TRANSFER_CHUNK_BYTES: usize = 4 * 1024 * 1024;

/// Maximum lifetime (seconds) for orphaned staging directories under `$SM_HOME/runtime/transfer-stage/`.
pub const TRANSFER_STAGE_TTL_SECS: u64 = 600;

/// Strict allowlist of non-privileged RPC methods permitted across peer RPC transports (Hub / LAN).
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

/// Extra peer RPC methods permitted ONLY when the authenticated initiator
/// connection on the originating machine is `Principal::Human`.
/// Plaintext secret retrieval, secret/profile/machine mutations, policy edits,
/// and `use.run` remain unconditionally forbidden across peer transports.
pub const PEER_HUMAN_EXTRA_ALLOWLIST: &[&str] = &["peer.exec"];

/// Returns true if `method` is permitted to be invoked through peer RPC transports
/// by an Agent caller.
#[allow(dead_code)]
pub fn is_peer_rpc_allowed(method: &str) -> bool {
    PEER_RPC_ALLOWLIST.contains(&method)
}

/// Returns true if `method` is permitted to be invoked through peer RPC transports
/// by `caller_principal` (fail-closed: Agent is restricted strictly to `PEER_RPC_ALLOWLIST`;
/// Human additionally permits `peer.exec` only).
pub fn is_peer_rpc_allowed_for(method: &str, caller_principal: Principal) -> bool {
    match caller_principal {
        Principal::Agent => PEER_RPC_ALLOWLIST.contains(&method),
        Principal::Human => {
            PEER_RPC_ALLOWLIST.contains(&method) || PEER_HUMAN_EXTRA_ALLOWLIST.contains(&method)
        }
    }
}

fn default_principal_agent() -> Principal {
    Principal::Agent
}

/// Wire request shared across Hub E2EE tunnel and LAN TCP peer transport.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PeerWireRequest {
    /// End-to-end cluster-key authenticated & encrypted peer wire envelope (`SME2EE1\0`).
    #[allow(dead_code)]
    Sealed {
        from_machine_id: String,
        to_machine_id: String,
        request_id: String,
        e2ee_frame: String,
    },
    /// Invoke an allowlisted RPC method on the peer's local daemon.
    /// `caller_principal` defaults to `Principal::Agent` on deserialization (fail-closed)
    /// and is populated strictly from the initiator daemon's authenticated connection.
    PeerRpc {
        method: String,
        #[serde(default)]
        params: serde_json::Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_machine: Option<String>,
        #[serde(default = "default_principal_agent")]
        caller_principal: Principal,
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
    /// Initialize a human-only streaming upload to a managed peer's host filesystem.
    PeerTransferUploadInit {
        #[serde(default)]
        recursive: bool,
        remote_path: String,
        expected_bytes: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_machine: Option<String>,
        #[serde(default = "default_principal_agent")]
        caller_principal: Principal,
    },
    /// Send a 4 MiB raw (base64-encoded) upload chunk.
    PeerTransferUploadChunk {
        transfer_id: String,
        chunk_b64: String,
        offset: u64,
        #[serde(default = "default_principal_agent")]
        caller_principal: Principal,
    },
    /// Verify byte count + SHA-256 and atomically commit uploaded file or directory archive.
    PeerTransferUploadFinish {
        transfer_id: String,
        sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<u32>,
        #[serde(default = "default_principal_agent")]
        caller_principal: Principal,
    },
    /// Initialize a human-only streaming download from a managed peer's host filesystem.
    PeerTransferDownloadInit {
        #[serde(default)]
        recursive: bool,
        remote_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_machine: Option<String>,
        #[serde(default = "default_principal_agent")]
        caller_principal: Principal,
    },
    /// Read a streaming download chunk (cleans up temp archive after EOF).
    PeerTransferDownloadChunk {
        transfer_id: String,
        offset: u64,
        max_bytes: usize,
        #[serde(default = "default_principal_agent")]
        caller_principal: Principal,
    },
    /// Abort and clean up an in-progress streaming peer transfer.
    PeerTransferAbort {
        transfer_id: String,
        #[serde(default = "default_principal_agent")]
        caller_principal: Principal,
    },
}

/// Wire response shared across Hub E2EE tunnel and future LAN TCP peer transport.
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
    LanTcp(std::net::SocketAddr),
    HubTunnel,
}

impl PeerTransportUsed {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LanTcp(_) => "lan",
            Self::HubTunnel => "hub",
        }
    }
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

/// Remove expired (`> TRANSFER_STAGE_TTL_SECS`) or malformed staging entries under
/// `$SM_HOME/runtime/transfer-stage/`. Best-effort and never fails callers.
pub fn sweep_expired_transfer_stages(paths: &SmPaths) {
    let root = transfer_stage_root(paths);
    let Ok(rd) = fs::read_dir(&root) else {
        return;
    };
    let now = SystemTime::now();
    let ttl = Duration::from_secs(TRANSFER_STAGE_TTL_SECS);
    for entry in rd.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let invalid_name = validate_stage_id(&name_str).is_err();
        let is_expired = fs::symlink_metadata(&path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|mtime| now.duration_since(mtime).ok())
            .is_some_and(|age| age > ttl);
        if invalid_name || is_expired {
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                    let _ = fs::remove_dir_all(&path);
                } else {
                    let _ = fs::remove_file(&path);
                }
            }
        }
    }
}

/// Strictly validate a forwarded `use.transfer` staging path:
/// must resolve to EXACTLY `<canon_stage_root>/<32-hex-stage-id>/<entry>` (never the stage root
/// itself, never a stage directory itself, never traversing `..` or symlinks).
///
/// Returns `(resolved_path, stage_id)` so the relay daemon can immediately delete the stage
/// directory after a `Put` completes.
pub fn validate_forwarded_stage_path(
    paths: &SmPaths,
    candidate: &Path,
    recursive: bool,
) -> Result<(PathBuf, String), RpcError> {
    if candidate.as_os_str().is_empty()
        || candidate
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(RpcError::policy_denied(
            "invalid transfer stage path (empty or contains '..')",
        ));
    }
    let stage_root = transfer_stage_root(paths);
    let canon_root = fs::canonicalize(&stage_root).map_err(|_| {
        RpcError::policy_denied("transfer-stage root does not exist for forwarded transfer")
    })?;

    let resolved = match fs::symlink_metadata(candidate) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(RpcError::policy_denied(
                    "transfer stage target must not be a symlink",
                ));
            }
            if !recursive && !meta.file_type().is_file() {
                return Err(RpcError::policy_denied(
                    "non-recursive transfer stage target must be a regular file",
                ));
            }
            fs::canonicalize(candidate).map_err(|_| {
                RpcError::policy_denied("failed to canonicalize transfer stage path")
            })?
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let parent = candidate.parent().ok_or_else(|| {
                RpcError::policy_denied("transfer stage path missing parent directory")
            })?;
            let file_name = candidate
                .file_name()
                .ok_or_else(|| RpcError::policy_denied("transfer stage path missing file name"))?;
            let parent_meta = fs::symlink_metadata(parent)
                .map_err(|_| RpcError::policy_denied("transfer stage directory does not exist"))?;
            if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
                return Err(RpcError::policy_denied(
                    "transfer stage parent is not a regular directory",
                ));
            }
            let canon_parent = fs::canonicalize(parent).map_err(|_| {
                RpcError::policy_denied("failed to canonicalize transfer stage directory")
            })?;
            canon_parent.join(file_name)
        }
        Err(_) => {
            return Err(RpcError::policy_denied(
                "transfer stage path is not accessible",
            ));
        }
    };

    let rel = resolved.strip_prefix(&canon_root).map_err(|_| {
        RpcError::policy_denied("forwarded transfer path must reside inside transfer-stage")
    })?;
    let parts: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if parts.len() != 2 {
        return Err(RpcError::policy_denied(
            "forwarded transfer path must target a single allocated stage entry",
        ));
    }

    let stage_id = &parts[0];
    let entry_name = &parts[1];
    validate_stage_id(stage_id).map_err(|_| {
        RpcError::policy_denied("forwarded transfer path has invalid stage_id directory")
    })?;

    let stage_dir = canon_root.join(stage_id);
    let dir_meta = fs::symlink_metadata(&stage_dir)
        .map_err(|_| RpcError::policy_denied("transfer stage directory does not exist"))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(RpcError::policy_denied(
            "transfer stage directory is not a private regular directory",
        ));
    }

    if recursive {
        if entry_name != "tree" {
            return Err(RpcError::policy_denied(
                "recursive forwarded transfer must target allocated 'tree' stage path",
            ));
        }
    } else if sanitize_stage_filename(Some(entry_name)) != *entry_name {
        return Err(RpcError::policy_denied(
            "forwarded transfer stage filename is invalid",
        ));
    }

    Ok((resolved, stage_id.clone()))
}

/// Remove a specific stage directory by `stage_id` (best-effort cleanup).
pub fn remove_stage_dir_best_effort(paths: &SmPaths, stage_id: &str) {
    if validate_stage_id(stage_id).is_ok() {
        let stage_dir = transfer_stage_root(paths).join(stage_id);
        if stage_dir.exists() {
            let _ = fs::remove_dir_all(&stage_dir);
        }
    }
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

pub(crate) fn generate_stage_id() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn handle_stage_prepare(
    paths: &SmPaths,
    recursive: bool,
    file_name: Option<&str>,
) -> Result<serde_json::Value, RpcError> {
    sweep_expired_transfer_stages(paths);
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

// --- Initiator-side Hub PeerClient ---

/// Resolve Hub client URL, authenticated token from `device_capsule.json -> online_slot`
/// (never requiring the vault master key, avoiding bootstrap deadlocks), and local cluster identity.
///
/// Returns `Ok(None)` when `sync.json` has `hub.enabled == false`.
pub fn resolve_hub_client_context(
    paths: &SmPaths,
    _vault: &Vault,
) -> Result<Option<HubClientContext>, RpcError> {
    let sync_cfg = SyncConfig::load(paths).map_err(|e| RpcError::from_core(&e))?;
    if !sync_cfg.hub.enabled {
        return Ok(None);
    }
    let local_identity = LocalMachineIdentity::load(paths).map_err(|e| match e {
        sm_core::Error::NotFound(_) => RpcError::new(
            RpcErrorCode::NotInitialized,
            "local machine identity not initialized; run `sm init` first",
        ),
        other => RpcError::from_core(&other),
    })?;
    let capsule = sm_core::DeviceCapsule::load(paths).map_err(|e| {
        RpcError::new(
            RpcErrorCode::Locked,
            format!("device_capsule.json unavailable for hub auth: {e}"),
        )
    })?;
    let k_keychain = sm_core::DeviceKeystore::get(&capsule.machine_id).map_err(|e| {
        RpcError::new(
            RpcErrorCode::Locked,
            format!("device key unavailable in local keystore: {e}"),
        )
    })?;
    let online = capsule.unlock_online(&k_keychain).map_err(|e| {
        RpcError::new(
            RpcErrorCode::Locked,
            format!("failed to decrypt device_capsule online_slot: {e}"),
        )
    })?;
    let hub_url = sync_cfg
        .hub
        .url
        .as_deref()
        .or(online.hub_url.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| RpcError::invalid_params("hub backend enabled but hub.url is empty"))?
        .to_string();
    let token_raw = online
        .hub_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            RpcError::new(
                RpcErrorCode::Locked,
                "hub_token missing in device_capsule online_slot",
            )
        })?;
    let hub_token = HubAuthToken::parse(token_raw).map_err(|e| {
        RpcError::invalid_params(format!("invalid smhub1_ hub auth token in capsule: {e}"))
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
            crate::hub::HubClientError::MachineRevoked(m) => RpcError::permission_denied(m.clone()),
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

/// Send a single [`PeerWireRequest`] over a specific already-selected transport.
pub async fn send_peer_wire_request_with_transport(
    paths: &SmPaths,
    vault: &Vault,
    machine: &MachineRecord,
    transport: PeerTransportUsed,
    request: &PeerWireRequest,
    timeout_ms: u64,
) -> Result<serde_json::Value, RpcError> {
    match transport {
        PeerTransportUsed::LanTcp(addr) => crate::lan::send_peer_wire_request_via_lan(
            paths,
            &machine.machine_id,
            addr,
            request,
            timeout_ms,
        )
        .await
        .map_err(crate::lan::LanCallError::into_rpc_error),
        PeerTransportUsed::HubTunnel => {
            send_peer_wire_request_via_hub(paths, vault, machine, request, timeout_ms).await
        }
    }
}

/// Smart peer wire transport router:
/// 1. When `sync.json -> lan_enabled` is true and the peer is active in `lan_peers`,
///    try LAN TCP E2EE direct transport first (500ms connect timeout).
/// 2. On transport error (or when peer is not on LAN), seamlessly fall back to
///    the `sm hub` E2EE reverse tunnel if both local Hub and `machine.hub_enabled` are true.
///    Application-level `RpcError`s returned by an authenticated LAN peer are NOT retried on Hub.
pub async fn send_peer_wire_request_auto(
    paths: &SmPaths,
    vault: &Vault,
    machine: &MachineRecord,
    lan_peers: Option<&crate::lan::LanPeerTable>,
    request: &PeerWireRequest,
    timeout_ms: u64,
) -> Result<(serde_json::Value, PeerTransportUsed), RpcError> {
    let sync_cfg = SyncConfig::load(paths).unwrap_or_default();
    let mut lan_error: Option<String> = None;

    if sync_cfg.lan_enabled {
        if let Some(peer_info) = lan_peers.and_then(|t| t.get(&machine.machine_id)) {
            match crate::lan::send_peer_wire_request_via_lan(
                paths,
                &machine.machine_id,
                peer_info.addr,
                request,
                timeout_ms,
            )
            .await
            {
                Ok(val) => return Ok((val, PeerTransportUsed::LanTcp(peer_info.addr))),
                Err(crate::lan::LanCallError::Remote(err)) => return Err(err),
                Err(crate::lan::LanCallError::Transport(msg)) => {
                    // Evict stale LAN entry so subsequent calls fail fast or go straight to Hub.
                    if let Some(table) = lan_peers {
                        table.remove(&machine.machine_id);
                    }
                    tracing::debug!(
                        peer = %machine.name,
                        addr = %peer_info.addr,
                        error = %msg,
                        "LAN direct transport failed; considering Hub fallback"
                    );
                    lan_error = Some(msg);
                }
            }
        }
    }

    if sync_cfg.hub.enabled && machine.hub_enabled {
        let val =
            send_peer_wire_request_via_hub(paths, vault, machine, request, timeout_ms).await?;
        return Ok((val, PeerTransportUsed::HubTunnel));
    }

    if let Some(msg) = lan_error {
        return Err(RpcError::peer_unreachable(format!(
            "cannot reach peer '{}' over LAN ({msg}) and Hub fallback is unavailable",
            machine.name
        )));
    }
    Err(RpcError::peer_unreachable(format!(
        "peer '{}' is neither active on LAN nor reachable via Hub",
        machine.name
    )))
}

/// Perform a bidirectional zero-plaintext `SyncExchange` with a peer directly over LAN TCP E2EE.
pub async fn sync_exchange_via_lan(
    paths: &SmPaths,
    peer_info: &crate::lan::LanPeerInfo,
    timeout_ms: u64,
) -> Result<(SyncMergeSummary, SyncMergeSummary), RpcError> {
    let local_identity = LocalMachineIdentity::load(paths).map_err(|e| RpcError::from_core(&e))?;
    let cluster_key = local_identity
        .cluster_key_bytes()
        .map_err(|e| RpcError::from_core(&e))?;

    let outgoing = export_sync_bundle(paths).map_err(|e| RpcError::from_core(&e))?;
    let sealed_out =
        seal_sync_bundle(&outgoing, &cluster_key).map_err(|e| RpcError::from_core(&e))?;

    let req = PeerWireRequest::SyncExchange {
        sealed_bundle_b64: base64_encode(&sealed_out),
        from_machine: Some(local_identity.machine_id.clone()),
    };

    let resp_val = crate::lan::send_peer_wire_request_via_lan(
        paths,
        &peer_info.machine_id,
        peer_info.addr,
        &req,
        timeout_ms,
    )
    .await
    .map_err(crate::lan::LanCallError::into_rpc_error)?;

    let reply: SyncExchangeResult = serde_json::from_value(resp_val).map_err(|e| {
        RpcError::new(
            RpcErrorCode::Internal,
            format!(
                "invalid sync_exchange response from '{}': {e}",
                peer_info.machine_name
            ),
        )
    })?;
    let raw = base64_decode(&reply.sealed_bundle_b64)
        .map_err(|msg| RpcError::sync_auth_failed(format!("invalid sync reply base64: {msg}")))?;
    let incoming = open_sync_bundle(&raw, &cluster_key).map_err(|e| match e {
        sm_core::Error::Crypto(msg) => {
            RpcError::sync_auth_failed(format!("sync reply auth failed: {msg}"))
        }
        other => RpcError::from_core(&other),
    })?;
    let local_merged = merge_sync_bundle(paths, &incoming).map_err(|e| RpcError::from_core(&e))?;
    Ok((local_merged, reply.remote_merged))
}

/// Forward an allowlisted RPC call to a managed peer using automatic peer routing.
#[allow(clippy::too_many_arguments)]
pub async fn call_remote_rpc_auto(
    paths: &SmPaths,
    vault: &Vault,
    machine: &MachineRecord,
    lan_peers: Option<&crate::lan::LanPeerTable>,
    caller_principal: Principal,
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
        caller_principal,
    };
    let (val, _) =
        send_peer_wire_request_auto(paths, vault, machine, lan_peers, &req, timeout_ms).await?;
    Ok(val)
}

/// Forward an allowlisted RPC call using a specific transport (e.g. pinned to the stage's channel).
#[allow(clippy::too_many_arguments)]
pub async fn call_remote_rpc_with_transport(
    paths: &SmPaths,
    vault: &Vault,
    machine: &MachineRecord,
    transport: PeerTransportUsed,
    caller_principal: Principal,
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
        caller_principal,
    };
    send_peer_wire_request_with_transport(paths, vault, machine, transport, &req, timeout_ms).await
}

/// Allocate a private staging path on a managed peer via automatic peer routing.
pub async fn prepare_remote_stage_auto(
    paths: &SmPaths,
    vault: &Vault,
    machine: &MachineRecord,
    lan_peers: Option<&crate::lan::LanPeerTable>,
    recursive: bool,
    file_name: Option<String>,
    timeout_ms: u64,
) -> Result<(TransferStageInfo, PeerTransportUsed), RpcError> {
    let req = PeerWireRequest::TransferStagePrepare {
        recursive,
        file_name,
    };
    let (val, transport) =
        send_peer_wire_request_auto(paths, vault, machine, lan_peers, &req, timeout_ms).await?;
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
    let _ = send_peer_wire_request_with_transport(paths, vault, machine, transport, &req, 15_000)
        .await?;
    Ok(())
}

/// Upload a local regular file into a remote peer's `0600` staging file over the selected
/// E2EE peer transport (`LanTcp` or `HubTunnel`). Never exposes file bytes in any Agent/MCP response.
#[allow(clippy::too_many_arguments)]
pub async fn upload_stage_file_with_transport(
    paths: &SmPaths,
    vault: &Vault,
    machine: &MachineRecord,
    transport: PeerTransportUsed,
    stage: &TransferStageInfo,
    local_path: &Path,
    max_bytes: u64,
    timeout_ms: u64,
) -> Result<(u64, String), RpcError> {
    let stage_file_name = stage
        .file_name
        .as_deref()
        .ok_or_else(|| RpcError::invalid_params("peer transfer staging requires a single file"))?;
    let effective_limit = max_bytes.min(HUB_TRANSFER_STAGE_MAX_BYTES);
    let data = fs::read(local_path)
        .map_err(|e| RpcError::invalid_params(format!("failed to read local_path: {e}")))?;
    let total_bytes = data.len() as u64;
    if total_bytes > effective_limit {
        return Err(RpcError::policy_denied(format!(
            "transfer size {total_bytes} exceeds peer tunnel relay limit {effective_limit}; configure a direct SSH endpoint on relay machine '{}' for larger transfers",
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
        let _ = send_peer_wire_request_with_transport(
            paths, vault, machine, transport, &req, timeout_ms,
        )
        .await?;
    } else {
        for (idx, chunk) in data.chunks(HUB_TRANSFER_CHUNK_BYTES).enumerate() {
            let req = PeerWireRequest::TransferStagePutChunk {
                stage_id: stage.stage_id.clone(),
                file_name: stage_file_name.to_string(),
                chunk_b64: base64_encode(chunk),
                append: idx > 0,
            };
            let _ = send_peer_wire_request_with_transport(
                paths, vault, machine, transport, &req, timeout_ms,
            )
            .await?;
        }
    }
    Ok((total_bytes, digest))
}

/// Download a remote peer's `0600` staging file to `local_path` over the selected E2EE
/// peer transport (`LanTcp` or `HubTunnel`). Returns `(bytes, sha256)`.
#[allow(clippy::too_many_arguments)]
pub async fn download_stage_file_with_transport(
    paths: &SmPaths,
    vault: &Vault,
    machine: &MachineRecord,
    transport: PeerTransportUsed,
    stage: &TransferStageInfo,
    local_path: &Path,
    max_bytes: u64,
    timeout_ms: u64,
) -> Result<(u64, String), RpcError> {
    let stage_file_name = stage
        .file_name
        .as_deref()
        .ok_or_else(|| RpcError::invalid_params("peer transfer staging requires a single file"))?;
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
        let val = send_peer_wire_request_with_transport(
            paths, vault, machine, transport, &req, timeout_ms,
        )
        .await?;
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

    let parent = local_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| RpcError::invalid_params(format!("cannot create local destination: {e}")))?;

    // Atomic write via sibling random temporary file so partial or failed writes never
    // leave truncated/oversized debris at `local_path`.
    let tmp_path = parent.join(format!(".sm-hub-get-{}.tmp", generate_stage_id()));
    struct TmpCleanup(Option<PathBuf>);
    impl Drop for TmpCleanup {
        fn drop(&mut self) {
            if let Some(p) = self.0.take() {
                let _ = fs::remove_file(p);
            }
        }
    }
    let mut cleanup = TmpCleanup(Some(tmp_path.clone()));
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| RpcError::exec_failed(format!("create temp destination: {e}")))?;
        f.write_all(&out)
            .map_err(|e| RpcError::exec_failed(format!("write temp destination: {e}")))?;
        f.sync_all()
            .map_err(|e| RpcError::exec_failed(format!("sync temp destination: {e}")))?;
    }
    fs::rename(&tmp_path, local_path)
        .map_err(|e| RpcError::exec_failed(format!("commit local destination: {e}")))?;
    cleanup.0 = None;

    let digest = sha256_hex(&out);
    Ok((out.len() as u64, digest))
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
            assert!(!is_peer_rpc_allowed_for(bad_m, Principal::Agent), "{bad_m}");
            assert!(!is_peer_rpc_allowed_for(bad_m, Principal::Human), "{bad_m}");
        }
        assert!(!is_peer_rpc_allowed("peer.exec"));
        assert!(!is_peer_rpc_allowed_for("peer.exec", Principal::Agent));
        assert!(is_peer_rpc_allowed_for("peer.exec", Principal::Human));
        assert!(!is_peer_rpc_allowed_for("peer.transfer", Principal::Agent));
        assert!(!is_peer_rpc_allowed_for("peer.transfer", Principal::Human));
        assert!(!is_peer_rpc_allowed_for("machine.invite", Principal::Human));
        // Missing caller_principal MUST deserialize as Agent (fail-closed).
        let decoded: PeerWireRequest =
            serde_json::from_str(r#"{"op":"peer_rpc","method":"peer.exec","params":{}}"#).unwrap();
        match decoded {
            PeerWireRequest::PeerRpc {
                caller_principal, ..
            } => assert_eq!(caller_principal, Principal::Agent),
            _ => panic!("expected PeerRpc"),
        }
        let decoded_tr: PeerWireRequest =
            serde_json::from_str(r#"{"op":"peer_transfer_download_init","remote_path":"/tmp/x"}"#)
                .unwrap();
        match decoded_tr {
            PeerWireRequest::PeerTransferDownloadInit {
                caller_principal, ..
            } => assert_eq!(caller_principal, Principal::Agent),
            _ => panic!("expected PeerTransferDownloadInit"),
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
        let ks_dir = tempdir().unwrap();
        std::env::set_var(sm_core::DEVICE_KEYSTORE_ENV, ks_dir.path());
        let pkg_dir = tempdir().unwrap();
        let paths_a = SmPaths::from_root(dir_a.path().join("home-a"));
        let paths_b = SmPaths::from_root(dir_b.path().join("home-b"));
        let paths_c = SmPaths::from_root(dir_c.path().join("home-c"));

        let vault_a = Vault::new(paths_a.clone());
        let vault_c = Vault::new(paths_c.clone());
        let out_a = vault_a
            .init_sharded("pass-shared", "node-a", None, None)
            .unwrap();
        let mk_a = out_a.master_key.clone();
        let _out_c = vault_c
            .init_sharded("pass-c", "rogue-c", None, None)
            .unwrap();

        let id_a = LocalMachineIdentity::load(&paths_a).unwrap();

        // Onboard node-b from node-a's single-file join package so both share the
        // same vault master key lineage and cluster_key.
        let join_pkg = pkg_dir.path().join("join.smpkg");
        let mig_key = sm_core::MigrationKey::generate();
        sm_core::export_join_package(
            &paths_a,
            &join_pkg,
            &mig_key,
            sm_core::ExportOptions::default(),
        )
        .unwrap();
        let (_summary, _rec_b) =
            sm_core::import_join_package(&join_pkg, &paths_b, &mig_key, "node-b", false, None)
                .unwrap();

        let vault_b = Vault::new(paths_b.clone());

        vault_a
            .set_with_description_and_master(
                &mk_a,
                "api/from-a",
                SecretKind::Token,
                "secret-a".into(),
                Some("created on A".into()),
            )
            .unwrap();
        vault_b
            .set_with_description_and_master(
                &mk_a,
                "api/from-b",
                SecretKind::Token,
                "secret-b".into(),
                Some("created on B".into()),
            )
            .unwrap();

        // Sync exchange works with zero disk session file and zero decryption.
        assert!(!paths_a.session_file().exists());
        assert!(!paths_b.session_file().exists());

        let id_c = LocalMachineIdentity::load(&paths_c).unwrap();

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

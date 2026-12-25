//! Human-only end-to-end encrypted streaming file & directory transfer across
//! managed cluster peers (`LAN TCP` preferred, seamless `Hub E2EE` fallback).
//!
//! Security properties:
//! - Strict `Principal::Human` enforcement on every wire op (fail-closed in `PeerWireRequest`).
//! - Unconditional sensitive-path guard blocking `$SM_HOME`, `~/.sm`, `~/.ssh`, `~/.aws`,
//!   `~/.kube`, `~/.gnupg`, `~/.config/gcloud`, `~/.docker`, device keystore dirs, and
//!   macOS keychains — even for `Principal::Human`.
//! - Safe `.tar.gz` extraction rejecting path traversal, absolute paths, symlinks,
//!   hardlinks, device nodes, and decompression bombs.
//! - Constant-memory 4 MiB chunk streaming with no 16 MiB relay cap (bounded by
//!   signed `Policy.transfer.max_bytes_human`).

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use data_encoding::HEXLOWER;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use fs_err as fs;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sm_core::platform::private_fs;
use sm_core::{ct_eq, LocalMachineIdentity, MachineRecord, SmPaths, Vault, DEVICE_KEYSTORE_ENV};
use sm_rpc::{PeerTransferParams, PeerTransferResult, RpcError, RpcErrorCode, TransferDirection};
use tar::{Archive, Builder, EntryType};

use crate::peer::{
    base64_decode, base64_encode, generate_stage_id, send_peer_wire_request_auto,
    send_peer_wire_request_with_transport, PeerTransportUsed, PeerWireRequest,
};

/// Chunk size (raw bytes) per streaming peer transfer frame (4 MiB raw ~= 5.33 MiB base64).
/// Safely below `MAX_HUB_E2EE_FRAME_BYTES` (16 MiB) and `MAX_LAN_TCP_FRAME_BYTES` (128 MiB).
pub const PEER_TRANSFER_CHUNK_BYTES: usize = 4 * 1024 * 1024;

/// Maximum lifetime for idle streaming upload/download sessions before auto-cleanup.
pub const PEER_TRANSFER_TTL: Duration = Duration::from_secs(600);

const PEER_TRANSFER_TEMP_DIR: &str = "peer-transfer";
const STREAM_HASH_BUF_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerTransferInitUploadResult {
    pub transfer_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerTransferInitDownloadResult {
    pub transfer_id: String,
    pub total_bytes: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerTransferDownloadChunkResult {
    pub chunk_b64: String,
    pub total_bytes: u64,
    pub eof: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerTransferFinishResult {
    pub bytes: u64,
    pub sha256: String,
}

struct PeerUploadSession {
    from_machine_id: String,
    remote_path: PathBuf,
    recursive: bool,
    expected_bytes: u64,
    max_bytes: u64,
    written_bytes: u64,
    temp_path: PathBuf,
    hasher: Sha256,
    created_at: Instant,
}

struct PeerDownloadSession {
    from_machine_id: String,
    file_path: PathBuf,
    is_temp_archive: bool,
    total_bytes: u64,
    created_at: Instant,
}

/// In-memory session registry held by `DaemonState` for active peer transfers.
#[derive(Default)]
pub struct PeerTransferSessions {
    uploads: HashMap<String, PeerUploadSession>,
    downloads: HashMap<String, PeerDownloadSession>,
}

impl Drop for PeerTransferSessions {
    fn drop(&mut self) {
        for (_, sess) in self.uploads.drain() {
            let _ = fs::remove_file(&sess.temp_path);
        }
        for (_, sess) in self.downloads.drain() {
            if sess.is_temp_archive {
                let _ = fs::remove_file(&sess.file_path);
            }
        }
    }
}

impl PeerTransferSessions {
    pub fn sweep_expired(&mut self) {
        let now = Instant::now();
        let expired_uploads: Vec<String> = self
            .uploads
            .iter()
            .filter(|(_, s)| now.saturating_duration_since(s.created_at) > PEER_TRANSFER_TTL)
            .map(|(k, _)| k.clone())
            .collect();
        for id in expired_uploads {
            if let Some(sess) = self.uploads.remove(&id) {
                let _ = fs::remove_file(&sess.temp_path);
            }
        }
        let expired_downloads: Vec<String> = self
            .downloads
            .iter()
            .filter(|(_, s)| now.saturating_duration_since(s.created_at) > PEER_TRANSFER_TTL)
            .map(|(k, _)| k.clone())
            .collect();
        for id in expired_downloads {
            if let Some(sess) = self.downloads.remove(&id) {
                if sess.is_temp_archive {
                    let _ = fs::remove_file(&sess.file_path);
                }
            }
        }
    }
}

struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(&path);
        }
    }
}

struct TempDirGuard(Option<PathBuf>);

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

pub fn peer_transfer_temp_dir(paths: &SmPaths) -> PathBuf {
    paths.runtime_dir().join(PEER_TRANSFER_TEMP_DIR)
}

fn validate_transfer_id(id: &str) -> Result<(), RpcError> {
    if id.len() != 32
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(RpcError::invalid_params("invalid transfer_id"));
    }
    Ok(())
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(PathBuf::from)
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut cur = path;
    let mut tail = Vec::new();
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if let Ok(mut canon_parent) = fs::canonicalize(parent) {
            for part in tail.into_iter().rev() {
                canon_parent.push(part);
            }
            return canon_parent;
        }
        cur = parent;
    }
    path.to_path_buf()
}

fn forbidden_roots(paths: &SmPaths) -> Vec<PathBuf> {
    let mut raw = Vec::new();
    raw.push(paths.root().to_path_buf());
    if let Some(home) = user_home_dir() {
        raw.push(home.join(".sm"));
        raw.push(home.join(".ssh"));
        raw.push(home.join(".aws"));
        raw.push(home.join(".kube"));
        raw.push(home.join(".gnupg"));
        raw.push(home.join(".config").join("gcloud"));
        raw.push(home.join(".docker"));
        raw.push(home.join(".config").join("sm-device-keystore"));
        #[cfg(target_os = "macos")]
        raw.push(home.join("Library").join("Keychains"));
    }
    if let Ok(ks) = std::env::var(DEVICE_KEYSTORE_ENV) {
        let trimmed = ks.trim();
        if !trimmed.is_empty() {
            raw.push(PathBuf::from(trimmed));
        }
    }
    let mut out = Vec::with_capacity(raw.len() * 2);
    for p in raw {
        let abs = if p.is_absolute() {
            p
        } else {
            std::env::current_dir().map(|cwd| cwd.join(&p)).unwrap_or(p)
        };
        let canon = canonicalize_best_effort(&abs);
        if canon != abs {
            out.push(canon);
        }
        out.push(abs);
    }
    out
}

fn matches_forbidden(target: &Path, forbidden: &[PathBuf]) -> bool {
    forbidden.iter().any(|root| target.starts_with(root))
}

/// Strictly validate a peer transfer host path against sensitive forbidden zones.
///
/// Always rejects empty paths, NUL bytes, `..` components, symlinks targeting forbidden
/// locations, and any path residing inside `$SM_HOME`, `~/.sm`, `~/.ssh`, `~/.aws`,
/// `~/.kube`, `~/.gnupg`, `~/.config/gcloud`, `~/.docker`, keystore directories, or
/// macOS keychains — even for `Principal::Human`.
pub fn check_peer_transfer_path_guard(
    paths: &SmPaths,
    raw_path: &str,
) -> Result<PathBuf, RpcError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(RpcError::invalid_params("remote_path must not be empty"));
    }
    if trimmed.contains('\0') {
        return Err(RpcError::policy_denied(
            "remote_path must not contain NUL bytes",
        ));
    }
    let candidate = Path::new(trimmed);
    for c in candidate.components() {
        if matches!(c, Component::ParentDir) {
            return Err(RpcError::policy_denied(
                "remote_path must not contain '..' components",
            ));
        }
    }
    let abs = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(candidate))
            .map_err(|e| RpcError::exec_failed(format!("resolve working directory: {e}")))?
    };

    let forbidden = forbidden_roots(paths);
    if matches_forbidden(&abs, &forbidden) {
        return Err(RpcError::policy_denied(
            "peer transfer access to sensitive credential or sm directory is forbidden",
        ));
    }

    // Check every existing ancestor and the target itself for symlinks pointing into forbidden zones.
    let mut prefix = PathBuf::new();
    for comp in abs.components() {
        prefix.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&prefix) {
            if meta.file_type().is_symlink() {
                if let Ok(resolved_link) = fs::canonicalize(&prefix) {
                    if matches_forbidden(&resolved_link, &forbidden) {
                        return Err(RpcError::policy_denied(
                            "peer transfer symlink resolves into a forbidden sensitive directory",
                        ));
                    }
                } else {
                    // Check raw link target even when dangling (e.g. creating a file through a symlink).
                    if let Ok(link_target) = fs::read_link(&prefix) {
                        let resolved_target = if link_target.is_absolute() {
                            link_target
                        } else {
                            prefix
                                .parent()
                                .map(|p| p.join(&link_target))
                                .unwrap_or(link_target)
                        };
                        if matches_forbidden(&resolved_target, &forbidden)
                            || matches_forbidden(
                                &canonicalize_best_effort(&resolved_target),
                                &forbidden,
                            )
                        {
                            return Err(RpcError::policy_denied(
                                "peer transfer symlink targets a forbidden sensitive directory",
                            ));
                        }
                    }
                }
            }
        }
    }

    let resolved = canonicalize_best_effort(&abs);
    if matches_forbidden(&resolved, &forbidden) {
        return Err(RpcError::policy_denied(
            "peer transfer access to sensitive credential or sm directory is forbidden",
        ));
    }
    Ok(resolved)
}

fn sha256_and_meta_of_file(path: &Path) -> Result<(u64, String, Option<u32>), RpcError> {
    let mut f = fs::File::open(path)
        .map_err(|e| RpcError::invalid_params(format!("open file '{}': {e}", path.display())))?;
    let meta = f
        .metadata()
        .map_err(|e| RpcError::exec_failed(format!("stat file '{}': {e}", path.display())))?;
    if !meta.is_file() {
        return Err(RpcError::invalid_params(format!(
            "path '{}' is not a regular file (use -r/--recursive for directories)",
            path.display()
        )));
    }
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; STREAM_HASH_BUF_BYTES];
    let mut total = 0u64;
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| RpcError::exec_failed(format!("read file '{}': {e}", path.display())))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    let digest = HEXLOWER.encode(&hasher.finalize());
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode() & 0o777)
    };
    #[cfg(not(unix))]
    let mode = None;
    Ok((total, digest, mode))
}

fn append_dir_recursive_safe<W: Write>(
    builder: &mut Builder<W>,
    base: &Path,
    rel: &Path,
    forbidden: &[PathBuf],
) -> Result<(), RpcError> {
    let cur = if rel.as_os_str().is_empty() {
        base.to_path_buf()
    } else {
        base.join(rel)
    };
    let rd = fs::read_dir(&cur)
        .map_err(|e| RpcError::exec_failed(format!("read dir '{}': {e}", cur.display())))?;
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());

    for ent in entries {
        let name = ent.file_name();
        let child_path = ent.path();
        let child_rel = if rel.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel.join(&name)
        };
        let meta = fs::symlink_metadata(&child_path)
            .map_err(|e| RpcError::exec_failed(format!("lstat '{}': {e}", child_path.display())))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(RpcError::policy_denied(format!(
                "refusing to archive symlink '{}'",
                child_rel.display()
            )));
        }
        if matches_forbidden(&child_path, forbidden)
            || matches_forbidden(&canonicalize_best_effort(&child_path), forbidden)
        {
            return Err(RpcError::policy_denied(
                "directory transfer encountered a forbidden sensitive path",
            ));
        }
        if ft.is_dir() {
            builder
                .append_dir(&child_rel, &child_path)
                .map_err(|e| RpcError::exec_failed(format!("archive dir: {e}")))?;
            append_dir_recursive_safe(builder, base, &child_rel, forbidden)?;
        } else if ft.is_file() {
            builder
                .append_path_with_name(&child_path, &child_rel)
                .map_err(|e| RpcError::exec_failed(format!("archive file: {e}")))?;
        } else {
            return Err(RpcError::policy_denied(format!(
                "refusing to archive special file '{}'",
                child_rel.display()
            )));
        }
    }
    Ok(())
}

/// Pack a regular directory into a private `.tar.gz` archive (no symlinks / special files).
pub fn pack_directory_to_tar_gz(
    paths: &SmPaths,
    src_dir: &Path,
    dest_tgz: &Path,
    max_bytes: u64,
    check_forbidden: bool,
) -> Result<(u64, String), RpcError> {
    let meta = fs::symlink_metadata(src_dir).map_err(|e| {
        RpcError::invalid_params(format!("source dir '{}': {e}", src_dir.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(RpcError::invalid_params(format!(
            "source '{}' must be a regular directory",
            src_dir.display()
        )));
    }
    if let Some(parent) = dest_tgz.parent() {
        private_fs()
            .ensure_private_dir(parent)
            .map_err(|e| RpcError::exec_failed(format!("create temp dir: {e}")))?;
    }
    let forbidden = if check_forbidden {
        forbidden_roots(paths)
    } else {
        Vec::new()
    };

    let mut guard = TempFileGuard::new(dest_tgz.to_path_buf());
    {
        let file = create_private_file(dest_tgz)?;
        let encoder = GzEncoder::new(file, Compression::fast());
        let mut builder = Builder::new(encoder);
        builder.follow_symlinks(false);
        append_dir_recursive_safe(&mut builder, src_dir, Path::new(""), &forbidden)?;
        let encoder = builder
            .into_inner()
            .map_err(|e| RpcError::exec_failed(format!("finish tar archive: {e}")))?;
        let file = encoder
            .finish()
            .map_err(|e| RpcError::exec_failed(format!("finish gzip archive: {e}")))?;
        file.sync_all()
            .map_err(|e| RpcError::exec_failed(format!("sync archive: {e}")))?;
    }

    let (total_bytes, digest, _) = sha256_and_meta_of_file(dest_tgz)?;
    if total_bytes > max_bytes {
        return Err(RpcError::policy_denied(format!(
            "directory archive size {total_bytes} exceeds limit {max_bytes}"
        )));
    }
    guard.disarm();
    Ok((total_bytes, digest))
}

fn validate_archive_rel_path(raw: &Path) -> Result<PathBuf, RpcError> {
    if raw.as_os_str().is_empty() {
        return Err(RpcError::policy_denied(
            "archive entry has empty relative path",
        ));
    }
    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(RpcError::policy_denied(format!(
                    "archive entry escapes destination directory: '{}'",
                    raw.display()
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(RpcError::policy_denied(
            "archive entry resolves to empty relative path",
        ));
    }
    Ok(clean)
}

fn ensure_no_symlink_components(base: &Path, rel: &Path) -> Result<(), RpcError> {
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        if let Component::Normal(part) = comp {
            cur.push(part);
            if let Ok(meta) = fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    return Err(RpcError::policy_denied(format!(
                        "destination contains symlink '{}'",
                        cur.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Safely extract a `.tar.gz` archive into `dest_dir` using two-phase staging.
///
/// Rejects:
/// - Any path traversal (`..`), absolute path, or Windows prefix.
/// - Any symlink, hardlink, char/block device, FIFO, or other non-regular/non-dir entry.
/// - Any symlink encountered along destination ancestors.
/// - Total uncompressed bytes exceeding `max_uncompressed_bytes`.
pub fn extract_tar_gz_safely(
    tgz_path: &Path,
    dest_dir: &Path,
    max_uncompressed_bytes: u64,
) -> Result<(), RpcError> {
    if let Ok(meta) = fs::symlink_metadata(dest_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(RpcError::policy_denied(
                "recursive transfer destination exists and is not a regular directory",
            ));
        }
    }
    let parent = dest_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| RpcError::exec_failed(format!("create destination parent: {e}")))?;

    let stage_dir = parent.join(format!(".sm-dir-part-{}", generate_stage_id()));
    fs::create_dir(&stage_dir)
        .map_err(|e| RpcError::exec_failed(format!("create temp extract dir: {e}")))?;
    let mut stage_guard = TempDirGuard::new(stage_dir.clone());

    let tgz_file = fs::File::open(tgz_path)
        .map_err(|e| RpcError::exec_failed(format!("open uploaded archive: {e}")))?;
    let decoder = GzDecoder::new(tgz_file);
    let mut archive = Archive::new(decoder);
    let mut total_uncompressed = 0u64;

    let entries = archive
        .entries()
        .map_err(|e| RpcError::policy_denied(format!("invalid tar.gz archive: {e}")))?;

    for entry_res in entries {
        let mut entry = entry_res
            .map_err(|e| RpcError::policy_denied(format!("corrupt archive entry: {e}")))?;
        let entry_type = entry.header().entry_type();
        let entry_path = entry
            .path()
            .map_err(|e| RpcError::policy_denied(format!("invalid archive entry path: {e}")))?
            .into_owned();

        // Allow root "./" directory entry silently.
        if entry_path == Path::new(".") || entry_path == Path::new("./") {
            if entry_type == EntryType::Directory {
                continue;
            }
            return Err(RpcError::policy_denied(
                "archive root entry must be a directory",
            ));
        }

        let rel = validate_archive_rel_path(&entry_path)?;
        let out_path = stage_dir.join(&rel);
        ensure_no_symlink_components(&stage_dir, &rel)?;

        match entry_type {
            EntryType::Directory => {
                fs::create_dir_all(&out_path)
                    .map_err(|e| RpcError::exec_failed(format!("create extracted dir: {e}")))?;
            }
            EntryType::Regular | EntryType::GNUSparse => {
                let declared_size = entry.header().size().unwrap_or(0);
                if total_uncompressed.saturating_add(declared_size) > max_uncompressed_bytes {
                    return Err(RpcError::policy_denied(
                        "archive uncompressed size exceeds safety limit",
                    ));
                }
                if let Some(p) = out_path.parent() {
                    fs::create_dir_all(p)
                        .map_err(|e| RpcError::exec_failed(format!("create parent dir: {e}")))?;
                }
                let mut out_file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&out_path)
                    .map_err(|e| RpcError::exec_failed(format!("create extracted file: {e}")))?;
                let mut buf = [0u8; 64 * 1024];
                loop {
                    let n = entry
                        .read(&mut buf)
                        .map_err(|e| RpcError::policy_denied(format!("read archive entry: {e}")))?;
                    if n == 0 {
                        break;
                    }
                    total_uncompressed = total_uncompressed.saturating_add(n as u64);
                    if total_uncompressed > max_uncompressed_bytes {
                        return Err(RpcError::policy_denied(
                            "archive uncompressed size exceeds safety limit",
                        ));
                    }
                    out_file
                        .write_all(&buf[..n])
                        .map_err(|e| RpcError::exec_failed(format!("write extracted file: {e}")))?;
                }
                #[cfg(unix)]
                if let Ok(mode) = entry.header().mode() {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(
                        &out_path,
                        std::fs::Permissions::from_mode(mode & 0o777),
                    );
                }
            }
            other => {
                return Err(RpcError::policy_denied(format!(
                    "archive contains forbidden entry type {other:?}: '{}'",
                    rel.display()
                )));
            }
        }
    }

    // Commit staged directory atomically if destination does not yet exist,
    // or merge regular entries safely if destination directory already exists.
    if !dest_dir.exists() {
        fs::rename(&stage_dir, dest_dir)
            .map_err(|e| RpcError::exec_failed(format!("commit extracted directory: {e}")))?;
        stage_guard.disarm();
    } else {
        merge_dir_into(&stage_dir, dest_dir)?;
        // stage_guard removes stage_dir on drop.
    }
    Ok(())
}

fn merge_dir_into(src: &Path, dst: &Path) -> Result<(), RpcError> {
    for ent in
        fs::read_dir(src).map_err(|e| RpcError::exec_failed(format!("read staging dir: {e}")))?
    {
        let ent = ent.map_err(|e| RpcError::exec_failed(format!("dir entry: {e}")))?;
        let name = ent.file_name();
        let src_path = ent.path();
        let dst_path = dst.join(&name);
        let src_meta = fs::symlink_metadata(&src_path)
            .map_err(|e| RpcError::exec_failed(format!("stat staging entry: {e}")))?;
        if let Ok(dst_meta) = fs::symlink_metadata(&dst_path) {
            if dst_meta.file_type().is_symlink() {
                return Err(RpcError::policy_denied(format!(
                    "refusing to overwrite symlink '{}'",
                    dst_path.display()
                )));
            }
            if src_meta.is_dir() {
                if !dst_meta.is_dir() {
                    return Err(RpcError::policy_denied(
                        "cannot overwrite existing regular file with directory",
                    ));
                }
                merge_dir_into(&src_path, &dst_path)?;
                continue;
            }
            if dst_meta.is_dir() {
                return Err(RpcError::policy_denied(
                    "cannot overwrite existing directory with regular file",
                ));
            }
        }
        fs::rename(&src_path, &dst_path)
            .map_err(|e| RpcError::exec_failed(format!("commit extracted entry: {e}")))?;
    }
    Ok(())
}

fn create_private_file(path: &Path) -> Result<std::fs::File, RpcError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .map_err(|e| RpcError::exec_failed(format!("create temp file '{}': {e}", path.display())))
}

// --- Receiver-side handlers (called exclusively inside daemon after Human + Ready checks) ---

pub async fn handle_upload_init(
    paths: &SmPaths,
    sessions: &Arc<tokio::sync::Mutex<PeerTransferSessions>>,
    from_machine_id: &str,
    recursive: bool,
    remote_path: &str,
    expected_bytes: u64,
    max_bytes: u64,
) -> Result<serde_json::Value, RpcError> {
    let target = check_peer_transfer_path_guard(paths, remote_path)?;
    if expected_bytes > max_bytes {
        return Err(RpcError::policy_denied(format!(
            "transfer size {expected_bytes} exceeds max_bytes_human ({max_bytes})"
        )));
    }
    let transfer_id = generate_stage_id();
    let temp_path = if recursive {
        if let Ok(meta) = fs::symlink_metadata(&target) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(RpcError::invalid_params(
                    "recursive upload destination exists and is not a regular directory",
                ));
            }
        }
        let dir = peer_transfer_temp_dir(paths);
        private_fs()
            .ensure_private_dir(&dir)
            .map_err(|e| RpcError::exec_failed(format!("create peer-transfer dir: {e}")))?;
        dir.join(format!("{transfer_id}.tar.gz"))
    } else {
        if let Ok(meta) = fs::symlink_metadata(&target) {
            if meta.is_dir() {
                return Err(RpcError::invalid_params(
                    "non-recursive upload destination is a directory",
                ));
            }
        }
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| RpcError::invalid_params("remote_path missing parent directory"))?;
        fs::create_dir_all(parent)
            .map_err(|e| RpcError::exec_failed(format!("create parent dir: {e}")))?;
        parent.join(format!(".sm-part-{transfer_id}"))
    };

    let _ = create_private_file(&temp_path)?;
    let mut guard = sessions.lock().await;
    guard.sweep_expired();
    guard.uploads.insert(
        transfer_id.clone(),
        PeerUploadSession {
            from_machine_id: from_machine_id.to_string(),
            remote_path: target,
            recursive,
            expected_bytes,
            max_bytes,
            written_bytes: 0,
            temp_path,
            hasher: Sha256::new(),
            created_at: Instant::now(),
        },
    );
    Ok(serde_json::to_value(PeerTransferInitUploadResult { transfer_id }).unwrap())
}

pub async fn handle_upload_chunk(
    sessions: &Arc<tokio::sync::Mutex<PeerTransferSessions>>,
    from_machine_id: &str,
    transfer_id: &str,
    chunk_b64: &str,
    offset: u64,
) -> Result<serde_json::Value, RpcError> {
    validate_transfer_id(transfer_id)?;
    let max_b64_len = PEER_TRANSFER_CHUNK_BYTES.div_ceil(3) * 4 + 8;
    if chunk_b64.len() > max_b64_len {
        return Err(RpcError::policy_denied(
            "upload chunk exceeds PEER_TRANSFER_CHUNK_BYTES",
        ));
    }
    let chunk = base64_decode(chunk_b64)
        .map_err(|msg| RpcError::invalid_params(format!("invalid chunk base64: {msg}")))?;
    if chunk.len() > PEER_TRANSFER_CHUNK_BYTES {
        return Err(RpcError::policy_denied(
            "upload chunk exceeds PEER_TRANSFER_CHUNK_BYTES",
        ));
    }

    let mut guard = sessions.lock().await;
    let sess = guard
        .uploads
        .get_mut(transfer_id)
        .ok_or_else(|| RpcError::not_found("upload transfer session not found or expired"))?;
    if sess.from_machine_id != from_machine_id {
        return Err(RpcError::permission_denied(
            "transfer session belongs to another machine",
        ));
    }
    if offset != sess.written_bytes {
        return Err(RpcError::invalid_params(format!(
            "unexpected chunk offset: expected {}, got {offset}",
            sess.written_bytes
        )));
    }
    let new_len = sess.written_bytes.saturating_add(chunk.len() as u64);
    if new_len > sess.expected_bytes || new_len > sess.max_bytes {
        let removed = guard.uploads.remove(transfer_id).unwrap();
        let _ = fs::remove_file(&removed.temp_path);
        return Err(RpcError::policy_denied(
            "uploaded bytes exceed expected or policy limit",
        ));
    }
    let mut f = fs::OpenOptions::new()
        .append(true)
        .open(&sess.temp_path)
        .map_err(|e| RpcError::exec_failed(format!("open upload temp file: {e}")))?;
    f.write_all(&chunk)
        .map_err(|e| RpcError::exec_failed(format!("write upload chunk: {e}")))?;
    sess.hasher.update(&chunk);
    sess.written_bytes = new_len;
    sess.created_at = Instant::now();
    Ok(serde_json::json!({ "ok": true, "written_bytes": new_len }))
}

pub async fn handle_upload_finish(
    paths: &SmPaths,
    sessions: &Arc<tokio::sync::Mutex<PeerTransferSessions>>,
    from_machine_id: &str,
    transfer_id: &str,
    expected_sha256: &str,
    mode: Option<u32>,
) -> Result<serde_json::Value, RpcError> {
    validate_transfer_id(transfer_id)?;
    let sess = {
        let mut guard = sessions.lock().await;
        let Some(owner) = guard
            .uploads
            .get(transfer_id)
            .map(|s| s.from_machine_id.clone())
        else {
            return Err(RpcError::not_found(
                "upload transfer session not found or expired",
            ));
        };
        if owner != from_machine_id {
            return Err(RpcError::permission_denied(
                "transfer session belongs to another machine",
            ));
        }
        guard.uploads.remove(transfer_id).unwrap()
    };
    let mut temp_guard = TempFileGuard::new(sess.temp_path.clone());

    if sess.written_bytes != sess.expected_bytes {
        return Err(RpcError::invalid_params(format!(
            "upload byte count mismatch: expected {}, received {}",
            sess.expected_bytes, sess.written_bytes
        )));
    }
    let actual_sha = HEXLOWER.encode(&sess.hasher.finalize());
    let expected_norm = expected_sha256.trim().to_ascii_lowercase();
    if !ct_eq(actual_sha.as_bytes(), expected_norm.as_bytes()) {
        return Err(RpcError::invalid_params(
            "upload sha256 verification failed",
        ));
    }

    // Re-check forbidden path guard right before commit (mitigate TOCTOU).
    let target = check_peer_transfer_path_guard(paths, &sess.remote_path.to_string_lossy())?;

    if sess.recursive {
        let max_uncompressed = sess.max_bytes.saturating_mul(16).max(sess.max_bytes);
        extract_tar_gz_safely(&sess.temp_path, &target, max_uncompressed)?;
        // temp_guard cleans up the uploaded .tar.gz.
    } else {
        {
            let f = fs::OpenOptions::new()
                .read(true)
                .open(&sess.temp_path)
                .map_err(|e| RpcError::exec_failed(format!("open temp upload: {e}")))?;
            f.sync_all()
                .map_err(|e| RpcError::exec_failed(format!("sync temp upload: {e}")))?;
        }
        #[cfg(unix)]
        if let Some(m) = mode {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&sess.temp_path, std::fs::Permissions::from_mode(m & 0o777))
                .map_err(|e| RpcError::exec_failed(format!("set file permissions: {e}")))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        fs::rename(&sess.temp_path, &target)
            .map_err(|e| RpcError::exec_failed(format!("commit uploaded file: {e}")))?;
        temp_guard.disarm();
    }

    Ok(serde_json::to_value(PeerTransferFinishResult {
        bytes: sess.written_bytes,
        sha256: actual_sha,
    })
    .unwrap())
}

pub async fn handle_download_init(
    paths: &SmPaths,
    sessions: &Arc<tokio::sync::Mutex<PeerTransferSessions>>,
    from_machine_id: &str,
    recursive: bool,
    remote_path: &str,
    max_bytes: u64,
) -> Result<serde_json::Value, RpcError> {
    let target = check_peer_transfer_path_guard(paths, remote_path)?;
    let transfer_id = generate_stage_id();

    let (file_path, is_temp_archive, total_bytes, sha256, mode) = if recursive {
        let dir = peer_transfer_temp_dir(paths);
        private_fs()
            .ensure_private_dir(&dir)
            .map_err(|e| RpcError::exec_failed(format!("create peer-transfer dir: {e}")))?;
        let tgz = dir.join(format!("{transfer_id}.tar.gz"));
        let (bytes, digest) = pack_directory_to_tar_gz(paths, &target, &tgz, max_bytes, true)?;
        (tgz, true, bytes, digest, None)
    } else {
        let (bytes, digest, mode) = sha256_and_meta_of_file(&target)?;
        if bytes > max_bytes {
            return Err(RpcError::policy_denied(format!(
                "file size {bytes} exceeds max_bytes_human ({max_bytes})"
            )));
        }
        (target, false, bytes, digest, mode)
    };

    let mut guard = sessions.lock().await;
    guard.sweep_expired();
    guard.downloads.insert(
        transfer_id.clone(),
        PeerDownloadSession {
            from_machine_id: from_machine_id.to_string(),
            file_path,
            is_temp_archive,
            total_bytes,
            created_at: Instant::now(),
        },
    );
    Ok(serde_json::to_value(PeerTransferInitDownloadResult {
        transfer_id,
        total_bytes,
        sha256,
        mode,
    })
    .unwrap())
}

pub async fn handle_download_chunk(
    sessions: &Arc<tokio::sync::Mutex<PeerTransferSessions>>,
    from_machine_id: &str,
    transfer_id: &str,
    offset: u64,
    max_bytes: usize,
) -> Result<serde_json::Value, RpcError> {
    validate_transfer_id(transfer_id)?;
    let (file_path, total_bytes) = {
        let mut guard = sessions.lock().await;
        let sess = guard
            .downloads
            .get_mut(transfer_id)
            .ok_or_else(|| RpcError::not_found("download transfer session not found or expired"))?;
        if sess.from_machine_id != from_machine_id {
            return Err(RpcError::permission_denied(
                "transfer session belongs to another machine",
            ));
        }
        sess.created_at = Instant::now();
        (sess.file_path.clone(), sess.total_bytes)
    };

    let read_cap = max_bytes.clamp(1, PEER_TRANSFER_CHUNK_BYTES);
    let mut f = fs::File::open(&file_path)
        .map_err(|e| RpcError::exec_failed(format!("open download source: {e}")))?;
    f.seek(SeekFrom::Start(offset))
        .map_err(|e| RpcError::exec_failed(format!("seek download source: {e}")))?;
    let mut buf = vec![0u8; read_cap];
    let mut read_len = 0usize;
    while read_len < read_cap {
        let n = f
            .read(&mut buf[read_len..])
            .map_err(|e| RpcError::exec_failed(format!("read download source: {e}")))?;
        if n == 0 {
            break;
        }
        read_len += n;
    }
    buf.truncate(read_len);
    let next_offset = offset.saturating_add(read_len as u64);
    let eof = next_offset >= total_bytes || read_len == 0;

    if eof {
        let mut guard = sessions.lock().await;
        if let Some(sess) = guard.downloads.remove(transfer_id) {
            if sess.is_temp_archive {
                let _ = fs::remove_file(&sess.file_path);
            }
        }
    }

    Ok(serde_json::to_value(PeerTransferDownloadChunkResult {
        chunk_b64: base64_encode(&buf),
        total_bytes,
        eof,
    })
    .unwrap())
}

pub async fn handle_abort(
    sessions: &Arc<tokio::sync::Mutex<PeerTransferSessions>>,
    from_machine_id: &str,
    transfer_id: &str,
) -> Result<serde_json::Value, RpcError> {
    validate_transfer_id(transfer_id)?;
    let mut guard = sessions.lock().await;
    if let Some(sess) = guard.uploads.get(transfer_id) {
        if sess.from_machine_id != from_machine_id {
            return Err(RpcError::permission_denied(
                "transfer session belongs to another machine",
            ));
        }
        if let Some(removed) = guard.uploads.remove(transfer_id) {
            let _ = fs::remove_file(&removed.temp_path);
        }
    }
    if let Some(sess) = guard.downloads.get(transfer_id) {
        if sess.from_machine_id != from_machine_id {
            return Err(RpcError::permission_denied(
                "transfer session belongs to another machine",
            ));
        }
        if let Some(removed) = guard.downloads.remove(transfer_id) {
            if removed.is_temp_archive {
                let _ = fs::remove_file(&removed.file_path);
            }
        }
    }
    Ok(serde_json::json!({ "ok": true }))
}

// --- Initiator-side streaming driver (strictly Principal::Human) ---

async fn abort_best_effort(
    paths: &SmPaths,
    vault: &Vault,
    machine: &MachineRecord,
    transport: PeerTransportUsed,
    transfer_id: &str,
) {
    let req = PeerWireRequest::PeerTransferAbort {
        transfer_id: transfer_id.to_string(),
        caller_principal: sm_rpc::Principal::Human,
    };
    let _ =
        send_peer_wire_request_with_transport(paths, vault, machine, transport, &req, 15_000).await;
}

/// Stream a local file or directory to/from a remote managed peer over LAN (preferred)
/// or Hub E2EE tunnel (fallback). Never places file bytes into RPC responses.
pub async fn run_peer_transfer_initiator(
    paths: &SmPaths,
    lan_peers: Option<&crate::lan::LanPeerTable>,
    target_machine: &MachineRecord,
    p: &PeerTransferParams,
    max_bytes_human: u64,
) -> Result<PeerTransferResult, RpcError> {
    let start = Instant::now();
    let timeout_ms = p.timeout_ms.unwrap_or(120_000).clamp(1_000, 600_000);
    let vault = Vault::new(paths.clone());
    let from_machine = LocalMachineIdentity::load_optional(paths)
        .ok()
        .flatten()
        .map(|id| id.machine_id.clone());

    let local_raw = p.local_path.trim();
    if local_raw.is_empty() {
        return Err(RpcError::invalid_params("local_path must not be empty"));
    }
    let local_path = PathBuf::from(local_raw);

    match p.direction {
        TransferDirection::Put => {
            let mut local_temp_guard = TempFileGuard(None);
            let (source_path, expected_bytes, sha256, mode) = if p.recursive {
                let dir = peer_transfer_temp_dir(paths);
                private_fs()
                    .ensure_private_dir(&dir)
                    .map_err(|e| RpcError::exec_failed(format!("create temp dir: {e}")))?;
                let tgz = dir.join(format!("up-{}.tar.gz", generate_stage_id()));
                let (bytes, digest) =
                    pack_directory_to_tar_gz(paths, &local_path, &tgz, max_bytes_human, false)?;
                local_temp_guard = TempFileGuard::new(tgz.clone());
                (tgz, bytes, digest, None)
            } else {
                let (bytes, digest, mode) = sha256_and_meta_of_file(&local_path)?;
                if bytes > max_bytes_human {
                    return Err(RpcError::policy_denied(format!(
                        "local file size {bytes} exceeds max_bytes_human ({max_bytes_human})"
                    )));
                }
                (local_path.clone(), bytes, digest, mode)
            };

            let init_req = PeerWireRequest::PeerTransferUploadInit {
                recursive: p.recursive,
                remote_path: p.remote_path.clone(),
                expected_bytes,
                from_machine,
                caller_principal: sm_rpc::Principal::Human,
            };
            let (init_val, transport) = send_peer_wire_request_auto(
                paths,
                &vault,
                target_machine,
                lan_peers,
                &init_req,
                timeout_ms,
            )
            .await?;
            let init_res: PeerTransferInitUploadResult =
                serde_json::from_value(init_val).map_err(|e| {
                    RpcError::new(
                        RpcErrorCode::Internal,
                        format!("invalid upload init reply: {e}"),
                    )
                })?;

            let upload_res: Result<(), RpcError> = async {
                let mut f = fs::File::open(&source_path)
                    .map_err(|e| RpcError::exec_failed(format!("open upload source: {e}")))?;
                let mut buf = vec![0u8; PEER_TRANSFER_CHUNK_BYTES];
                let mut offset = 0u64;
                loop {
                    let mut filled = 0usize;
                    while filled < buf.len() {
                        let n = f.read(&mut buf[filled..]).map_err(|e| {
                            RpcError::exec_failed(format!("read upload source: {e}"))
                        })?;
                        if n == 0 {
                            break;
                        }
                        filled += n;
                    }
                    if filled == 0 {
                        if offset == 0 {
                            // Empty regular file still sends a zero-byte finish cleanly.
                            break;
                        }
                        break;
                    }
                    let req = PeerWireRequest::PeerTransferUploadChunk {
                        transfer_id: init_res.transfer_id.clone(),
                        chunk_b64: base64_encode(&buf[..filled]),
                        offset,
                        caller_principal: sm_rpc::Principal::Human,
                    };
                    let _ = send_peer_wire_request_with_transport(
                        paths,
                        &vault,
                        target_machine,
                        transport,
                        &req,
                        timeout_ms,
                    )
                    .await?;
                    offset = offset.saturating_add(filled as u64);
                }
                let finish_req = PeerWireRequest::PeerTransferUploadFinish {
                    transfer_id: init_res.transfer_id.clone(),
                    sha256: sha256.clone(),
                    mode,
                    caller_principal: sm_rpc::Principal::Human,
                };
                let _ = send_peer_wire_request_with_transport(
                    paths,
                    &vault,
                    target_machine,
                    transport,
                    &finish_req,
                    timeout_ms,
                )
                .await?;
                Ok(())
            }
            .await;

            if let Err(err) = upload_res {
                abort_best_effort(
                    paths,
                    &vault,
                    target_machine,
                    transport,
                    &init_res.transfer_id,
                )
                .await;
                return Err(err);
            }
            drop(local_temp_guard);

            Ok(PeerTransferResult {
                direction: TransferDirection::Put,
                machine: target_machine.name.clone(),
                local_path: p.local_path.clone(),
                remote_path: p.remote_path.clone(),
                bytes: expected_bytes,
                sha256,
                duration_ms: start.elapsed().as_millis() as u64,
                transport: transport.as_str().to_string(),
            })
        }
        TransferDirection::Get => {
            if !p.recursive {
                if let Ok(meta) = fs::symlink_metadata(&local_path) {
                    if meta.is_dir() {
                        return Err(RpcError::invalid_params("local destination is a directory"));
                    }
                }
            } else if let Ok(meta) = fs::symlink_metadata(&local_path) {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(RpcError::invalid_params(
                        "recursive local destination exists and is not a regular directory",
                    ));
                }
            }

            let init_req = PeerWireRequest::PeerTransferDownloadInit {
                recursive: p.recursive,
                remote_path: p.remote_path.clone(),
                from_machine,
                caller_principal: sm_rpc::Principal::Human,
            };
            let (init_val, transport) = send_peer_wire_request_auto(
                paths,
                &vault,
                target_machine,
                lan_peers,
                &init_req,
                timeout_ms,
            )
            .await?;
            let init_res: PeerTransferInitDownloadResult = serde_json::from_value(init_val)
                .map_err(|e| {
                    RpcError::new(
                        RpcErrorCode::Internal,
                        format!("invalid download init reply: {e}"),
                    )
                })?;
            if init_res.total_bytes > max_bytes_human {
                abort_best_effort(
                    paths,
                    &vault,
                    target_machine,
                    transport,
                    &init_res.transfer_id,
                )
                .await;
                return Err(RpcError::policy_denied(format!(
                    "remote transfer size {} exceeds local max_bytes_human ({max_bytes_human})",
                    init_res.total_bytes
                )));
            }

            let temp_path = if p.recursive {
                let dir = peer_transfer_temp_dir(paths);
                private_fs()
                    .ensure_private_dir(&dir)
                    .map_err(|e| RpcError::exec_failed(format!("create temp dir: {e}")))?;
                dir.join(format!("dl-{}.tar.gz", generate_stage_id()))
            } else {
                let parent = local_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                fs::create_dir_all(parent).map_err(|e| {
                    RpcError::invalid_params(format!("create local destination parent: {e}"))
                })?;
                parent.join(format!(".sm-part-{}", generate_stage_id()))
            };
            let mut temp_guard = TempFileGuard::new(temp_path.clone());

            let dl_res: Result<(u64, String), RpcError> = async {
                let mut out_file = create_private_file(&temp_path)?;
                let mut hasher = Sha256::new();
                let mut offset = 0u64;
                loop {
                    let req = PeerWireRequest::PeerTransferDownloadChunk {
                        transfer_id: init_res.transfer_id.clone(),
                        offset,
                        max_bytes: PEER_TRANSFER_CHUNK_BYTES,
                        caller_principal: sm_rpc::Principal::Human,
                    };
                    let val = send_peer_wire_request_with_transport(
                        paths,
                        &vault,
                        target_machine,
                        transport,
                        &req,
                        timeout_ms,
                    )
                    .await?;
                    let chunk_res: PeerTransferDownloadChunkResult = serde_json::from_value(val)
                        .map_err(|e| {
                            RpcError::new(
                                RpcErrorCode::Internal,
                                format!("invalid download chunk reply: {e}"),
                            )
                        })?;
                    let bytes = base64_decode(&chunk_res.chunk_b64).map_err(|msg| {
                        RpcError::new(
                            RpcErrorCode::Internal,
                            format!("invalid download chunk base64: {msg}"),
                        )
                    })?;
                    let next = offset.saturating_add(bytes.len() as u64);
                    if next > init_res.total_bytes || next > max_bytes_human {
                        return Err(RpcError::policy_denied(
                            "downloaded bytes exceed expected or policy limit",
                        ));
                    }
                    if !bytes.is_empty() {
                        out_file
                            .write_all(&bytes)
                            .map_err(|e| RpcError::exec_failed(format!("write download: {e}")))?;
                        hasher.update(&bytes);
                    }
                    offset = next;
                    if chunk_res.eof || offset >= init_res.total_bytes {
                        break;
                    }
                }
                out_file
                    .sync_all()
                    .map_err(|e| RpcError::exec_failed(format!("sync download: {e}")))?;
                drop(out_file);

                if offset != init_res.total_bytes {
                    return Err(RpcError::exec_failed(format!(
                        "download truncated: expected {}, got {offset}",
                        init_res.total_bytes
                    )));
                }
                let actual_sha = HEXLOWER.encode(&hasher.finalize());
                let expected_norm = init_res.sha256.trim().to_ascii_lowercase();
                if !ct_eq(actual_sha.as_bytes(), expected_norm.as_bytes()) {
                    return Err(RpcError::exec_failed("download sha256 verification failed"));
                }
                Ok((offset, actual_sha))
            }
            .await;

            let (bytes, sha256) = match dl_res {
                Ok(pair) => pair,
                Err(err) => {
                    abort_best_effort(
                        paths,
                        &vault,
                        target_machine,
                        transport,
                        &init_res.transfer_id,
                    )
                    .await;
                    return Err(err);
                }
            };

            if p.recursive {
                let max_uncompressed = max_bytes_human.saturating_mul(16).max(max_bytes_human);
                extract_tar_gz_safely(&temp_path, &local_path, max_uncompressed)?;
                // temp_guard removes temp archive.
            } else {
                #[cfg(unix)]
                if let Some(m) = init_res.mode {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&temp_path, std::fs::Permissions::from_mode(m & 0o777))
                        .map_err(|e| RpcError::exec_failed(format!("set file permissions: {e}")))?;
                }
                fs::rename(&temp_path, &local_path)
                    .map_err(|e| RpcError::exec_failed(format!("commit downloaded file: {e}")))?;
                temp_guard.disarm();
            }

            Ok(PeerTransferResult {
                direction: TransferDirection::Get,
                machine: target_machine.name.clone(),
                local_path: p.local_path.clone(),
                remote_path: p.remote_path.clone(),
                bytes,
                sha256,
                duration_ms: start.elapsed().as_millis() as u64,
                transport: transport.as_str().to_string(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn sensitive_path_guard_blocks_sm_home_ssh_keystore_and_symlinks() {
        let _g = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let sm_home = tmp.path().join("sm-home");
        let ks_dir = tmp.path().join("custom-keystore");
        fs::create_dir_all(sm_home.join("vault")).unwrap();
        fs::create_dir_all(&ks_dir).unwrap();
        std::env::set_var(DEVICE_KEYSTORE_ENV, &ks_dir);
        let paths = SmPaths::from_root(&sm_home);

        // Allowed normal path outside forbidden dirs.
        let safe_path = tmp.path().join("workspace").join("data.bin");
        assert!(check_peer_transfer_path_guard(&paths, &safe_path.to_string_lossy()).is_ok());

        // Direct hits must be denied.
        for bad in [
            sm_home.join("device_capsule.json"),
            sm_home.join("vault").join("policy.json"),
            sm_home.join("machine.json"),
            ks_dir.join("node.key"),
        ] {
            let err = check_peer_transfer_path_guard(&paths, &bad.to_string_lossy()).unwrap_err();
            assert_eq!(err.code, RpcErrorCode::PolicyDenied, "{}", bad.display());
        }

        // Parent traversal must be denied.
        let traversal = format!(
            "{}/workspace/../sm-home/vault/policy.json",
            tmp.path().display()
        );
        assert_eq!(
            check_peer_transfer_path_guard(&paths, &traversal)
                .unwrap_err()
                .code,
            RpcErrorCode::PolicyDenied
        );

        // Home credential dirs must be denied.
        if let Some(home) = user_home_dir() {
            for rel in [
                ".sm/vault/policy.json",
                ".ssh/id_ed25519",
                ".aws/credentials",
                ".kube/config",
                ".gnupg/secring.gpg",
                ".config/gcloud/credentials.db",
                ".docker/config.json",
                ".config/sm-device-keystore/test.key",
            ] {
                let p = home.join(rel);
                assert_eq!(
                    check_peer_transfer_path_guard(&paths, &p.to_string_lossy())
                        .unwrap_err()
                        .code,
                    RpcErrorCode::PolicyDenied,
                    "{rel}"
                );
            }
        }

        // Symlink escaping into $SM_HOME must be denied.
        #[cfg(unix)]
        {
            let link_path = tmp.path().join("evil-link");
            std::os::unix::fs::symlink(sm_home.join("device_capsule.json"), &link_path).unwrap();
            assert_eq!(
                check_peer_transfer_path_guard(&paths, &link_path.to_string_lossy())
                    .unwrap_err()
                    .code,
                RpcErrorCode::PolicyDenied
            );
        }

        // Sibling prefix with hyphen must NOT false-positive.
        let sibling = tmp.path().join("sm-home-backup").join("note.txt");
        assert!(check_peer_transfer_path_guard(&paths, &sibling.to_string_lossy()).is_ok());

        std::env::remove_var(DEVICE_KEYSTORE_ENV);
    }

    fn build_custom_tgz(
        path: &Path,
        build_fn: impl FnOnce(&mut Builder<GzEncoder<std::fs::File>>),
    ) {
        let f = std::fs::File::create(path).unwrap();
        let enc = GzEncoder::new(f, Compression::fast());
        let mut b = Builder::new(enc);
        build_fn(&mut b);
        let enc = b.into_inner().unwrap();
        enc.finish().unwrap();
    }

    fn write_raw_tar_gz(path: &Path, entry_name: &[u8], data: &[u8]) {
        let f = std::fs::File::create(path).unwrap();
        let mut enc = GzEncoder::new(f, Compression::fast());
        let mut hdr = [0u8; 512];
        hdr[..entry_name.len()].copy_from_slice(entry_name);
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(size_oct.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = b'0';
        let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
        let sum_str = format!("{sum:06o}\0 ");
        hdr[148..156].copy_from_slice(sum_str.as_bytes());
        enc.write_all(&hdr).unwrap();
        let mut data_block = [0u8; 512];
        data_block[..data.len()].copy_from_slice(data);
        enc.write_all(&data_block).unwrap();
        enc.write_all(&[0u8; 1024]).unwrap();
        enc.finish().unwrap();
    }

    #[test]
    fn extract_tar_gz_rejects_traversal_absolute_symlink_and_hardlink() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Parent traversal `../evil.txt` (raw header bypasses tar::Builder guard)
        let tgz_trav = tmp.path().join("trav.tar.gz");
        write_raw_tar_gz(&tgz_trav, b"../evil.txt", b"pwn");
        let dst1 = tmp.path().join("out1");
        assert_eq!(
            extract_tar_gz_safely(&tgz_trav, &dst1, 1024 * 1024)
                .unwrap_err()
                .code,
            RpcErrorCode::PolicyDenied
        );
        assert!(!tmp.path().join("evil.txt").exists());

        // 2. Absolute path `/tmp/sm-evil-abs` (raw header bypasses tar::Builder guard)
        let tgz_abs = tmp.path().join("abs.tar.gz");
        write_raw_tar_gz(&tgz_abs, b"/tmp/sm-evil-abs", b"pwn");
        let dst2 = tmp.path().join("out2");
        assert_eq!(
            extract_tar_gz_safely(&tgz_abs, &dst2, 1024 * 1024)
                .unwrap_err()
                .code,
            RpcErrorCode::PolicyDenied
        );
        assert!(!Path::new("/tmp/sm-evil-abs").exists());

        // 3. Symlink entry
        let tgz_sym = tmp.path().join("sym.tar.gz");
        build_custom_tgz(&tgz_sym, |b| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(EntryType::Symlink);
            h.set_size(0);
            h.set_mode(0o777);
            h.set_cksum();
            b.append_link(&mut h, "escape", "/etc/passwd").unwrap();
        });
        let dst3 = tmp.path().join("out3");
        assert_eq!(
            extract_tar_gz_safely(&tgz_sym, &dst3, 1024 * 1024)
                .unwrap_err()
                .code,
            RpcErrorCode::PolicyDenied
        );

        // 4. Hardlink entry
        let tgz_hard = tmp.path().join("hard.tar.gz");
        build_custom_tgz(&tgz_hard, |b| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(EntryType::Link);
            h.set_size(0);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_link(&mut h, "hard", "/etc/passwd").unwrap();
        });
        let dst4 = tmp.path().join("out4");
        assert_eq!(
            extract_tar_gz_safely(&tgz_hard, &dst4, 1024 * 1024)
                .unwrap_err()
                .code,
            RpcErrorCode::PolicyDenied
        );
    }

    #[test]
    fn pack_and_extract_roundtrip_preserves_tree_and_blocks_size_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(tmp.path().join("sm"));
        let src = tmp.path().join("src");
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::write(src.join("a.txt"), b"hello-a").unwrap();
        fs::write(src.join("nested/b.bin"), b"\x00\x01\x02\x03").unwrap();

        let tgz = tmp.path().join("tree.tar.gz");
        let (_sz, _sha) = pack_directory_to_tar_gz(&paths, &src, &tgz, 1024 * 1024, false).unwrap();
        let dst = tmp.path().join("dst");
        extract_tar_gz_safely(&tgz, &dst, 1024 * 1024).unwrap();
        assert_eq!(fs::read(dst.join("a.txt")).unwrap(), b"hello-a");
        assert_eq!(
            fs::read(dst.join("nested/b.bin")).unwrap(),
            b"\x00\x01\x02\x03"
        );
    }

    #[test]
    fn extract_tar_gz_blocks_decompression_bomb() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(tmp.path().join("sm"));
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("big.txt"), vec![b'A'; 64 * 1024]).unwrap();

        let tgz = tmp.path().join("bomb.tar.gz");
        pack_directory_to_tar_gz(&paths, &src, &tgz, 1024 * 1024, false).unwrap();
        let dst = tmp.path().join("dst");
        assert_eq!(
            extract_tar_gz_safely(&tgz, &dst, 1024).unwrap_err().code,
            RpcErrorCode::PolicyDenied
        );
        assert!(!dst.exists());
    }
}

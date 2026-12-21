//! Offline encrypted Git repository sync backend (`bundles/<machine_id>.smsync`).
//!
//! All data written to the Git repository is authenticated and encrypted with the
//! cluster key (`SMSYNC1\0` envelope via [`sm_core::seal_sync_bundle`]). No secret
//! names, descriptions, profile hosts, or plaintext values ever appear in the Git
//! working tree, commit messages, or object database.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::process::Command;
use tokio::time::timeout;

use sm_core::{
    export_sync_bundle, merge_sync_bundle, open_sync_bundle, private_fs, seal_sync_bundle,
    validate_machine_id, GitSyncConfig, LocalMachineIdentity, MachineStore, SmPaths, SyncBundle,
    SyncItemKind, SyncMergeSummary, TombstoneStore, MAX_SYNC_BUNDLE_BYTES,
};

use crate::workspace_fs::unique_random_token;

/// Relative directory inside the sync repository / bucket where sealed bundles live.
pub const SYNC_BUNDLES_DIR: &str = "bundles";

/// File extension of sealed sync bundle files.
pub const SYNC_BUNDLE_EXT: &str = "smsync";

/// Default branch used when [`GitSyncConfig::branch`] is omitted.
pub const DEFAULT_GIT_BRANCH: &str = "main";

/// Default timeout for a single `git` child process invocation.
pub const DEFAULT_GIT_TIMEOUT_MS: u64 = 120_000;

/// Maximum automatic fetch/reconcile/retry cycles on concurrent non-fast-forward push.
pub const MAX_GIT_PUSH_RETRIES: usize = 3;

/// Fixed non-sensitive commit message used for encrypted sync commits.
const SYNC_COMMIT_MESSAGE: &str = "sm encrypted sync";

/// Structured errors shared across offline cloud-store sync backends (Git & S3).
#[derive(Debug, Error)]
pub enum SyncStoreError {
    #[error("invalid sync store config: {0}")]
    InvalidConfig(String),
    #[error("sync authentication or integrity check failed: {0}")]
    AuthFailed(String),
    #[error("sync store conflict: {0}")]
    Conflict(String),
    #[error("sync bundle exceeds maximum size limit: {0}")]
    SizeLimitExceeded(String),
    #[error("git command failed: {0}")]
    CommandFailed(String),
    #[error("http transport failed: {0}")]
    Http(String),
    #[error("store protocol error: {0}")]
    Protocol(String),
    #[error("io error: {0}")]
    Io(String),
    #[error("core error: {0}")]
    Core(#[from] sm_core::Error),
}

pub type SyncStoreResult<T> = Result<T, SyncStoreError>;

impl From<std::io::Error> for SyncStoreError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

/// Result summary of a [`sync_via_git`] run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitSyncReport {
    pub local_machine_id: String,
    pub repo_path: String,
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<String>,
    /// Peer machine IDs whose encrypted bundles were verified and merged.
    pub pulled_peers: Vec<String>,
    /// Per-peer merge summaries keyed by peer `machine_id`.
    pub merge_summaries: BTreeMap<String, SyncMergeSummary>,
    /// Aggregated merge totals across all merged bundles.
    pub total_merge: SyncMergeSummary,
    /// Whether a new encrypted commit was created locally.
    pub committed: bool,
    /// Whether local commits were pushed to the configured remote.
    pub pushed: bool,
    /// Size in bytes of the newly written local `.smsync` bundle (`0` when unchanged).
    pub bytes_written: usize,
    /// Retired peer machine IDs whose stale remote `.smsync` bundles were pruned.
    #[serde(default)]
    pub pruned_bundles: Vec<String>,
}

/// Compute the set of retired (deleted) machine IDs from local tombstones minus live machines
/// and the local machine's own identity (which is never pruned).
pub(crate) fn compute_retired_machine_ids(paths: &SmPaths) -> SyncStoreResult<HashSet<String>> {
    let tombstones = TombstoneStore::new(paths.clone()).list()?;
    let live_ids: HashSet<String> = MachineStore::new(paths.clone())
        .list()?
        .into_iter()
        .map(|m| m.machine_id)
        .collect();
    let local_id = LocalMachineIdentity::load_optional(paths)?.map(|id| id.machine_id.clone());

    let mut retired = HashSet::new();
    for tomb in tombstones {
        if tomb.kind != SyncItemKind::Machine {
            continue;
        }
        if validate_machine_id(&tomb.id).is_err() {
            continue;
        }
        if live_ids.contains(&tomb.id) {
            continue;
        }
        if local_id.as_deref() == Some(tomb.id.as_str()) {
            continue;
        }
        retired.insert(tomb.id);
    }
    Ok(retired)
}

/// Accumulate `src` counts into `dst`.
pub(crate) fn accumulate_merge_summary(dst: &mut SyncMergeSummary, src: &SyncMergeSummary) {
    dst.secrets_added += src.secrets_added;
    dst.secrets_updated += src.secrets_updated;
    dst.secrets_deleted += src.secrets_deleted;
    dst.profiles_added += src.profiles_added;
    dst.profiles_updated += src.profiles_updated;
    dst.profiles_deleted += src.profiles_deleted;
    dst.machines_added += src.machines_added;
    dst.machines_updated += src.machines_updated;
    dst.machines_deleted += src.machines_deleted;
    dst.tombstones_added += src.tombstones_added;
}

/// Compare the semantic payload of two [`SyncBundle`] values (ignoring `exported_at`).
pub(crate) fn bundles_content_equal(a: &SyncBundle, b: &SyncBundle) -> bool {
    a.format_version == b.format_version
        && a.source_machine_id == b.source_machine_id
        && a.secrets == b.secrets
        && a.profiles == b.profiles
        && a.machines == b.machines
        && a.tombstones == b.tombstones
}

/// Synchronize the local vault with an offline encrypted Git repository.
///
/// Works whether the local vault is locked or unlocked because only opaque entry
/// ciphertexts and AEAD-sealed `SMSYNC1\0` envelopes are exchanged.
pub async fn sync_via_git(
    paths: &SmPaths,
    git_cfg: &GitSyncConfig,
) -> SyncStoreResult<GitSyncReport> {
    if !paths.is_initialized() {
        return Err(SyncStoreError::Core(sm_core::Error::NotInitialized));
    }

    let identity = LocalMachineIdentity::load(paths)?;
    let cluster_key = identity.cluster_key_bytes()?;
    let local_machine_id = identity.machine_id.clone();

    let repo_path_raw = git_cfg
        .repo_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            SyncStoreError::InvalidConfig("git sync requires non-empty repo_path".into())
        })?;
    if repo_path_raw.contains('\0') {
        return Err(SyncStoreError::InvalidConfig(
            "git repo_path must not contain NUL bytes".into(),
        ));
    }
    let repo_path = PathBuf::from(repo_path_raw);

    let branch = git_cfg
        .branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_GIT_BRANCH)
        .to_string();
    validate_git_branch(&branch)?;

    let configured_remote = git_cfg
        .remote
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref r) = configured_remote {
        validate_git_remote(r)?;
    }

    let effective_remote =
        prepare_git_repo(&repo_path, &branch, configured_remote.as_deref()).await?;

    let mut report = GitSyncReport {
        local_machine_id: local_machine_id.clone(),
        repo_path: repo_path.display().to_string(),
        branch: branch.clone(),
        remote: configured_remote.clone(),
        pulled_peers: Vec::new(),
        merge_summaries: BTreeMap::new(),
        total_merge: SyncMergeSummary::default(),
        committed: false,
        pushed: false,
        bytes_written: 0,
        pruned_bundles: Vec::new(),
    };
    let mut pruned_set: BTreeSet<String> = BTreeSet::new();

    let max_attempts = if effective_remote.is_some() {
        MAX_GIT_PUSH_RETRIES
    } else {
        1
    };

    for attempt in 1..=max_attempts {
        abort_in_progress_git_ops(&repo_path).await;

        let mut stashed_bundles: Vec<(String, Vec<u8>)> = Vec::new();
        if let Some(ref remote_name) = effective_remote {
            run_git_checked(&repo_path, &["fetch", "--", remote_name]).await?;
            stashed_bundles = reconcile_with_remote(&repo_path, remote_name, &branch).await?;
        } else {
            ensure_local_branch(&repo_path, &branch).await?;
        }

        // Snapshot already-known retired machines so their stale zombie bundles are not re-merged.
        let initial_retired_ids = compute_retired_machine_ids(paths)?;

        // Read all `bundles/*.smsync` files from the working tree plus any stashed snapshots
        // captured prior to resetting a conflicting branch history.
        let disk_bundles = read_bundles_from_dir(&repo_path.join(SYNC_BUNDLES_DIR))?;

        // Phase 1: Authenticate and open EVERY active bundle before mutating the local vault,
        // ensuring a tampered bundle or wrong cluster key never partially mutates local state.
        let mut opened_bundles: Vec<(String, SyncBundle, bool /* from_disk */)> =
            Vec::with_capacity(disk_bundles.len() + stashed_bundles.len());
        for (peer_id, raw) in disk_bundles {
            if peer_id != local_machine_id && initial_retired_ids.contains(&peer_id) {
                continue;
            }
            let bundle = open_sync_bundle(&raw, &cluster_key).map_err(|e| {
                SyncStoreError::AuthFailed(format!(
                    "failed to authenticate bundle for '{peer_id}': {e}"
                ))
            })?;
            opened_bundles.push((peer_id, bundle, true));
        }
        for (peer_id, raw) in stashed_bundles {
            if peer_id != local_machine_id && initial_retired_ids.contains(&peer_id) {
                continue;
            }
            let bundle = open_sync_bundle(&raw, &cluster_key).map_err(|e| {
                SyncStoreError::AuthFailed(format!(
                    "failed to authenticate stashed bundle for '{peer_id}': {e}"
                ))
            })?;
            opened_bundles.push((peer_id, bundle, false));
        }

        // Track the existing on-disk bundle for our own machine ID so we can avoid
        // churning git commits when nothing has changed semantically.
        let mut existing_local_on_disk: Option<SyncBundle> = None;

        // Phase 2: Deterministically merge peer bundles (and any newer remote bundle for our own ID).
        for (peer_id, bundle, from_disk) in opened_bundles {
            if peer_id == local_machine_id {
                let summary = merge_sync_bundle(paths, &bundle)?;
                accumulate_merge_summary(&mut report.total_merge, &summary);
                if from_disk {
                    existing_local_on_disk = Some(bundle);
                }
                continue;
            }

            let summary = merge_sync_bundle(paths, &bundle)?;
            accumulate_merge_summary(&mut report.total_merge, &summary);
            let entry = report.merge_summaries.entry(peer_id.clone()).or_default();
            accumulate_merge_summary(entry, &summary);
            if !report.pulled_peers.contains(&peer_id) {
                report.pulled_peers.push(peer_id);
            }
        }
        report.pulled_peers.sort();

        // Phase 3: Export the latest local state and atomically write our bundle if changed.
        let local_bundle = export_sync_bundle(paths)?;
        let bundles_dir = repo_path.join(SYNC_BUNDLES_DIR);
        let local_bundle_path = bundles_dir.join(format!("{local_machine_id}.{SYNC_BUNDLE_EXT}"));

        let needs_write = match &existing_local_on_disk {
            Some(prev) if local_bundle_path.is_file() => {
                !bundles_content_equal(prev, &local_bundle)
            }
            _ => true,
        };

        if needs_write {
            let sealed = seal_sync_bundle(&local_bundle, &cluster_key)?;
            ensure_bundles_dir(&bundles_dir)?;
            atomic_write_bundle_file(&local_bundle_path, &sealed)?;
            report.bytes_written = sealed.len();
        }

        // Phase 3.5: Recompute retired machine IDs after merging (capturing any newly pulled
        // machine tombstones) and physically remove stale zombie `.smsync` bundles from `bundles/`.
        let latest_retired_ids = compute_retired_machine_ids(paths)?;
        let pruned_now =
            prune_retired_bundles_in_dir(&bundles_dir, &latest_retired_ids, &local_machine_id)?;
        for id in pruned_now {
            pruned_set.insert(id);
        }

        // Phase 4: Commit only if `bundles/` has changes (including newly written or pruned files).
        let status_out = run_git_checked(
            &repo_path,
            &["status", "--porcelain", "--", SYNC_BUNDLES_DIR],
        )
        .await?;
        if !status_out.trim().is_empty() {
            run_git_checked(&repo_path, &["add", "-A", "--", SYNC_BUNDLES_DIR]).await?;
            let has_staged = !run_git_status_ok(
                &repo_path,
                &["diff", "--cached", "--quiet", "--", SYNC_BUNDLES_DIR],
            )
            .await?;
            if has_staged {
                run_git_checked(
                    &repo_path,
                    &[
                        "-c",
                        "user.name=sm-sync",
                        "-c",
                        "user.email=sm-sync@local",
                        "-c",
                        "commit.gpgsign=false",
                        "-c",
                        "tag.gpgsign=false",
                        "commit",
                        "-m",
                        SYNC_COMMIT_MESSAGE,
                    ],
                )
                .await?;
                report.committed = true;
            }
        }

        // Phase 5: Push to remote if configured and local branch is ahead (or remote branch absent).
        let Some(ref remote_name) = effective_remote else {
            break;
        };

        let needs_push =
            report.committed || local_branch_needs_push(&repo_path, remote_name, &branch).await?;
        if !needs_push {
            break;
        }

        let push_refspec = format!("HEAD:refs/heads/{branch}");
        let push_out = run_git(&repo_path, &["push", "--", remote_name, &push_refspec]).await?;
        if push_out.success {
            report.pushed = true;
            break;
        }

        if is_non_fast_forward_push_error(&push_out.stderr) {
            if attempt < max_attempts {
                tracing::debug!(
                    attempt,
                    max_attempts,
                    branch = %branch,
                    "git sync push rejected due to concurrent update; retrying"
                );
                continue;
            }
            return Err(SyncStoreError::Conflict(format!(
                "git push rejected after {max_attempts} attempts due to concurrent remote updates"
            )));
        }

        return Err(SyncStoreError::CommandFailed(format!(
            "git push failed: {}",
            compact_git_error(&push_out.stderr, &push_out.stdout)
        )));
    }

    report.pruned_bundles = pruned_set.into_iter().collect();
    Ok(report)
}

fn validate_git_branch(branch: &str) -> SyncStoreResult<()> {
    if branch.is_empty() || branch.len() > 255 {
        return Err(SyncStoreError::InvalidConfig(
            "git branch must be 1..=255 characters".into(),
        ));
    }
    if branch.starts_with('-')
        || branch.starts_with('/')
        || branch.starts_with('.')
        || branch.ends_with('/')
        || branch.ends_with('.')
        || branch.ends_with(".lock")
        || branch.contains("..")
        || branch.contains("//")
        || branch.contains("@{")
    {
        return Err(SyncStoreError::InvalidConfig(format!(
            "invalid git branch name: '{branch}'"
        )));
    }
    if branch.chars().any(|c| {
        c.is_control() || c.is_whitespace() || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
    }) {
        return Err(SyncStoreError::InvalidConfig(format!(
            "invalid character in git branch name: '{branch}'"
        )));
    }
    Ok(())
}

fn validate_git_remote(remote: &str) -> SyncStoreResult<()> {
    if remote.is_empty()
        || remote.starts_with('-')
        || remote.contains('\0')
        || remote.contains('\n')
    {
        return Err(SyncStoreError::InvalidConfig(
            "invalid git remote specification".into(),
        ));
    }
    Ok(())
}

async fn prepare_git_repo(
    repo_path: &Path,
    branch: &str,
    configured_remote: Option<&str>,
) -> SyncStoreResult<Option<String>> {
    let exists = fs::symlink_metadata(repo_path).is_ok();
    let is_empty_dir = if exists {
        let meta = fs::symlink_metadata(repo_path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(SyncStoreError::InvalidConfig(format!(
                "git repo_path must be a directory: {}",
                repo_path.display()
            )));
        }
        fs::read_dir(repo_path)?.next().is_none()
    } else {
        false
    };

    if !exists || is_empty_dir {
        if let Some(remote) = configured_remote {
            if is_empty_dir {
                // Remove empty placeholder so `git clone` can create it cleanly.
                let _ = fs::remove_dir(repo_path);
            } else if let Some(parent) = repo_path.parent() {
                if !parent.as_os_str().is_empty() && !parent.exists() {
                    fs::create_dir_all(parent)?;
                }
            }

            let target_str = repo_path.to_str().ok_or_else(|| {
                SyncStoreError::InvalidConfig("git repo_path must be valid UTF-8".into())
            })?;

            // First try cloning directly onto the requested branch.
            let direct =
                run_git_global(&["clone", "--branch", branch, "--", remote, target_str]).await?;
            if !direct.success {
                // Remote may be an empty repository or lack `branch` yet; fall back to plain clone.
                if repo_path.exists() && !repo_path.join(".git").exists() {
                    let _ = fs::remove_dir_all(repo_path);
                }
                let fallback = run_git_global(&["clone", "--", remote, target_str]).await?;
                if !fallback.success {
                    return Err(SyncStoreError::CommandFailed(format!(
                        "git clone failed: {}",
                        compact_git_error(&fallback.stderr, &fallback.stdout)
                    )));
                }
            }

            ensure_repo_branch_after_clone(repo_path, "origin", branch).await?;
            return Ok(Some("origin".to_string()));
        } else {
            private_fs().ensure_private_dir(repo_path)?;
            run_git_checked(repo_path, &["init"]).await?;
            let head_ref = format!("refs/heads/{branch}");
            run_git_checked(repo_path, &["symbolic-ref", "HEAD", &head_ref]).await?;
            return Ok(None);
        }
    }

    // Existing non-empty directory: must be a git work tree.
    let inside = run_git(repo_path, &["rev-parse", "--is-inside-work-tree"]).await?;
    if !inside.success || inside.stdout.trim() != "true" {
        return Err(SyncStoreError::InvalidConfig(format!(
            "repo_path exists and is not a git repository: {}",
            repo_path.display()
        )));
    }

    let Some(remote) = configured_remote else {
        return Ok(None);
    };

    let remotes_out = run_git_checked(repo_path, &["remote"]).await?;
    let existing_remotes: Vec<&str> = remotes_out
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    if existing_remotes.contains(&remote) {
        return Ok(Some(remote.to_string()));
    }

    // `remote` looks like a URL or filesystem path: bind it to `origin`.
    if existing_remotes.contains(&"origin") {
        let cur_url = run_git_checked(repo_path, &["remote", "get-url", "origin"]).await?;
        if cur_url.trim() != remote {
            run_git_checked(repo_path, &["remote", "set-url", "origin", "--", remote]).await?;
        }
    } else {
        run_git_checked(repo_path, &["remote", "add", "origin", "--", remote]).await?;
    }

    Ok(Some("origin".to_string()))
}

async fn ensure_repo_branch_after_clone(
    repo_path: &Path,
    remote_name: &str,
    branch: &str,
) -> SyncStoreResult<()> {
    let remote_ref = format!("refs/remotes/{remote_name}/{branch}");
    if git_ref_exists(repo_path, &remote_ref).await? {
        run_git_checked(repo_path, &["checkout", "-B", branch, &remote_ref]).await?;
        return Ok(());
    }
    ensure_local_branch(repo_path, branch).await
}

async fn ensure_local_branch(repo_path: &Path, branch: &str) -> SyncStoreResult<()> {
    if git_ref_exists(repo_path, "HEAD").await? {
        let cur = run_git(repo_path, &["symbolic-ref", "--short", "HEAD"]).await?;
        if !cur.success || cur.stdout.trim() != branch {
            run_git_checked(repo_path, &["checkout", "-B", branch]).await?;
        }
    } else {
        let head_ref = format!("refs/heads/{branch}");
        run_git_checked(repo_path, &["symbolic-ref", "HEAD", &head_ref]).await?;
    }
    Ok(())
}

async fn abort_in_progress_git_ops(repo_path: &Path) {
    let git_dir = repo_path.join(".git");
    if git_dir.join("rebase-merge").exists() || git_dir.join("rebase-apply").exists() {
        let _ = run_git(repo_path, &["rebase", "--abort"]).await;
    }
    if git_dir.join("MERGE_HEAD").exists() {
        let _ = run_git(repo_path, &["merge", "--abort"]).await;
    }
}

/// Align local branch with `refs/remotes/<remote>/<branch>`, never leaving the
/// repository stuck in a merge or rebase conflict state.
///
/// If rebase fails due to conflicting changes to the same `.smsync` snapshot file,
/// returns all local `bundles/*.smsync` bytes captured before resetting to the remote
/// head so their contents can be merged cleanly via idempotent [`merge_sync_bundle`].
async fn reconcile_with_remote(
    repo_path: &Path,
    remote_name: &str,
    branch: &str,
) -> SyncStoreResult<Vec<(String, Vec<u8>)>> {
    let remote_ref = format!("refs/remotes/{remote_name}/{branch}");
    if !git_ref_exists(repo_path, &remote_ref).await? {
        ensure_local_branch(repo_path, branch).await?;
        return Ok(Vec::new());
    }

    if !git_ref_exists(repo_path, "HEAD").await? {
        run_git_checked(repo_path, &["checkout", "-B", branch, &remote_ref]).await?;
        return Ok(Vec::new());
    }

    ensure_local_branch(repo_path, branch).await?;

    // Fast path: clean fast-forward merge.
    let ff = run_git(repo_path, &["merge", "--ff-only", &remote_ref]).await?;
    if ff.success {
        return Ok(Vec::new());
    }

    // Second path: rebase (zero-conflict when peers touch distinct `bundles/<id>.smsync` files).
    let rebase = run_git(
        repo_path,
        &[
            "-c",
            "user.name=sm-sync",
            "-c",
            "user.email=sm-sync@local",
            "-c",
            "commit.gpgsign=false",
            "rebase",
            &remote_ref,
        ],
    )
    .await?;
    if rebase.success {
        return Ok(Vec::new());
    }

    // Conflict recovery path: abort rebase, snapshot local bundles in memory,
    // reset cleanly to remote branch tip, and let `merge_sync_bundle` converge both sides.
    let _ = run_git(repo_path, &["rebase", "--abort"]).await;
    let stashed = read_bundles_from_dir(&repo_path.join(SYNC_BUNDLES_DIR))?;
    run_git_checked(repo_path, &["checkout", "-f", "-B", branch, &remote_ref]).await?;
    run_git_checked(repo_path, &["reset", "--hard", &remote_ref]).await?;
    Ok(stashed)
}

async fn local_branch_needs_push(
    repo_path: &Path,
    remote_name: &str,
    branch: &str,
) -> SyncStoreResult<bool> {
    if !git_ref_exists(repo_path, "HEAD").await? {
        return Ok(false);
    }
    let remote_ref = format!("refs/remotes/{remote_name}/{branch}");
    if !git_ref_exists(repo_path, &remote_ref).await? {
        return Ok(true);
    }
    let local_oid = run_git_checked(repo_path, &["rev-parse", "HEAD"]).await?;
    let remote_oid = run_git_checked(repo_path, &["rev-parse", &remote_ref]).await?;
    Ok(local_oid.trim() != remote_oid.trim())
}

async fn git_ref_exists(repo_path: &Path, reference: &str) -> SyncStoreResult<bool> {
    run_git_status_ok(repo_path, &["rev-parse", "--verify", "--quiet", reference]).await
}

fn is_non_fast_forward_push_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("non-fast-forward")
        || lower.contains("fetch first")
        || lower.contains("[rejected]")
        || lower.contains("failed to push some refs")
}

fn read_bundles_from_dir(bundles_dir: &Path) -> SyncStoreResult<Vec<(String, Vec<u8>)>> {
    match fs::symlink_metadata(bundles_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(SyncStoreError::InvalidConfig(format!(
                    "bundles path is not a regular directory: {}",
                    bundles_dir.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    }

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(bundles_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if ext != SYNC_BUNDLE_EXT {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if validate_machine_id(stem).is_err() {
            continue;
        }
        if meta.len() > MAX_SYNC_BUNDLE_BYTES as u64 {
            return Err(SyncStoreError::SizeLimitExceeded(format!(
                "bundle '{}' exceeds {} bytes",
                stem, MAX_SYNC_BUNDLE_BYTES
            )));
        }
        files.push((stem.to_string(), path));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = Vec::with_capacity(files.len());
    for (peer_id, path) in files {
        let bytes = fs::read(&path)?;
        if bytes.len() > MAX_SYNC_BUNDLE_BYTES {
            return Err(SyncStoreError::SizeLimitExceeded(format!(
                "bundle '{}' exceeds {} bytes",
                peer_id, MAX_SYNC_BUNDLE_BYTES
            )));
        }
        out.push((peer_id, bytes));
    }
    Ok(out)
}

fn prune_retired_bundles_in_dir(
    bundles_dir: &Path,
    retired_ids: &HashSet<String>,
    local_machine_id: &str,
) -> SyncStoreResult<Vec<String>> {
    if retired_ids.is_empty() {
        return Ok(Vec::new());
    }
    match fs::symlink_metadata(bundles_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(SyncStoreError::InvalidConfig(format!(
                    "bundles path is not a regular directory: {}",
                    bundles_dir.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    }

    let mut pruned = Vec::new();
    for entry in fs::read_dir(bundles_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if ext != SYNC_BUNDLE_EXT {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if stem == local_machine_id || validate_machine_id(stem).is_err() {
            continue;
        }
        if retired_ids.contains(stem) {
            fs::remove_file(&path)?;
            pruned.push(stem.to_string());
        }
    }
    pruned.sort();
    Ok(pruned)
}

fn ensure_bundles_dir(bundles_dir: &Path) -> SyncStoreResult<()> {
    match fs::symlink_metadata(bundles_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(SyncStoreError::InvalidConfig(format!(
                    "bundles path is not a regular directory: {}",
                    bundles_dir.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(bundles_dir)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

fn atomic_write_bundle_file(target: &Path, bytes: &[u8]) -> SyncStoreResult<()> {
    if let Ok(meta) = fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() || meta.file_type().is_dir() {
            return Err(SyncStoreError::InvalidConfig(format!(
                "refusing to overwrite non-regular sync bundle target: {}",
                target.display()
            )));
        }
    }

    let parent = target
        .parent()
        .ok_or_else(|| SyncStoreError::Io("bundle target path has no parent directory".into()))?;

    let mut tmp_path = None;
    let mut file = None;
    for _ in 0..32 {
        let candidate = parent.join(format!(".sm-sync-tmp-{}", unique_random_token()));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(f) => {
                tmp_path = Some(candidate);
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }

    let tmp_path = tmp_path.ok_or_else(|| {
        SyncStoreError::Io("failed to allocate temporary sync bundle file".into())
    })?;
    let mut file = file.expect("file opened alongside temp path");

    struct CleanupGuard(Option<PathBuf>);
    impl Drop for CleanupGuard {
        fn drop(&mut self) {
            if let Some(p) = self.0.take() {
                let _ = fs::remove_file(p);
            }
        }
    }
    let mut guard = CleanupGuard(Some(tmp_path.clone()));

    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    fs::rename(&tmp_path, target)?;
    guard.0 = None;
    Ok(())
}

struct GitOutput {
    success: bool,
    stdout: String,
    stderr: String,
}

fn build_git_command() -> Command {
    let mut cmd = Command::new("git");
    // Strip inherited Git repository overrides so operations stay strictly bound to `repo_path`,
    // and neutralize repository hooks and ext:: remote helpers.
    cmd.arg("-c")
        .arg("core.hooksPath=/dev/null")
        .arg("-c")
        .arg("protocol.ext.allow=never")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GCM_INTERACTIVE", "never")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    cmd
}

async fn run_git_global(args: &[&str]) -> SyncStoreResult<GitOutput> {
    let mut cmd = build_git_command();
    cmd.args(args);
    execute_git(cmd, args).await
}

async fn run_git(repo_path: &Path, args: &[&str]) -> SyncStoreResult<GitOutput> {
    let mut cmd = build_git_command();
    cmd.arg("-C").arg(repo_path).args(args);
    execute_git(cmd, args).await
}

async fn execute_git(mut cmd: Command, args: &[&str]) -> SyncStoreResult<GitOutput> {
    let output = timeout(Duration::from_millis(DEFAULT_GIT_TIMEOUT_MS), cmd.output())
        .await
        .map_err(|_| {
            SyncStoreError::CommandFailed(format!(
                "git command timed out after {}ms",
                DEFAULT_GIT_TIMEOUT_MS
            ))
        })?
        .map_err(|e| {
            SyncStoreError::CommandFailed(format!(
                "failed to spawn git ({}): {e}",
                args.first().copied().unwrap_or("")
            ))
        })?;
    Ok(GitOutput {
        success: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

async fn run_git_checked(repo_path: &Path, args: &[&str]) -> SyncStoreResult<String> {
    let out = run_git(repo_path, args).await?;
    if !out.success {
        return Err(SyncStoreError::CommandFailed(format!(
            "git {} failed: {}",
            args.first().copied().unwrap_or(""),
            compact_git_error(&out.stderr, &out.stdout)
        )));
    }
    Ok(out.stdout)
}

async fn run_git_status_ok(repo_path: &Path, args: &[&str]) -> SyncStoreResult<bool> {
    Ok(run_git(repo_path, args).await?.success)
}

fn compact_git_error(stderr: &str, stdout: &str) -> String {
    let raw = if !stderr.trim().is_empty() {
        stderr.trim()
    } else {
        stdout.trim()
    };
    let single: String = raw.lines().take(4).collect::<Vec<_>>().join(" | ");
    if single.len() > 400 {
        let mut end = 400;
        while end > 0 && !single.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &single[..end])
    } else if single.is_empty() {
        "unknown git error".into()
    } else {
        single
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sm_core::{
        export_package, import_package, ExportOptions, MigrationKey, ProfileAuth, ProfileStore,
        SecretKind, SshOptions, SshProfileInput, Vault, SYNC_ENVELOPE_MAGIC,
    };
    use tempfile::TempDir;

    fn setup_cluster_pair() -> (
        TempDir,
        SmPaths,
        SmPaths,
        LocalMachineIdentity,
        LocalMachineIdentity,
        String,
    ) {
        let base = TempDir::new().unwrap();
        let dir_a = base.path().join("sm-a");
        let dir_b = base.path().join("sm-b");
        let pkg = base.path().join("seed.smpkg");

        let paths_a = SmPaths::from_root(&dir_a);
        let paths_b = SmPaths::from_root(&dir_b);

        let password = "git-sync-shared-password".to_string();
        Vault::new(paths_a.clone()).init(&password).unwrap();

        let mig_key = MigrationKey::generate();
        export_package(&paths_a, &pkg, &mig_key, ExportOptions::default()).unwrap();
        import_package(&pkg, &paths_b, &mig_key).unwrap();
        Vault::new(paths_b.clone()).unlock(&password).unwrap();

        let id_a = LocalMachineIdentity::init_cluster(&paths_a, "node-a").unwrap();
        let id_b =
            LocalMachineIdentity::join_cluster(&paths_b, "node-b", &id_a.cluster_key).unwrap();

        (base, paths_a, paths_b, id_a, id_b, password)
    }

    async fn init_bare_repo(path: &Path) {
        fs::create_dir_all(path).unwrap();
        let out = run_git_checked(path, &["init", "--bare"]).await.unwrap();
        let _ = out;
    }

    async fn git_all_object_bytes(repo_path: &Path) -> Vec<u8> {
        let mut cmd = build_git_command();
        cmd.arg("-C")
            .arg(repo_path)
            .args(["cat-file", "--batch-all-objects", "--batch"]);
        let out = cmd.output().await.unwrap();
        assert!(out.status.success());
        out.stdout
    }

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() {
            return true;
        }
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[tokio::test]
    async fn bare_git_two_node_offline_sync_crud_tombstone_locked_and_zero_leak() {
        let (base, paths_a, paths_b, id_a, id_b, password) = setup_cluster_pair();
        let bare = base.path().join("remote.git");
        init_bare_repo(&bare).await;

        let repo_a = base.path().join("repo-a");
        let repo_b = base.path().join("repo-b");
        let cfg_a = GitSyncConfig {
            enabled: true,
            repo_path: Some(repo_a.display().to_string()),
            remote: Some(bare.display().to_string()),
            branch: Some("main".into()),
        };
        let cfg_b = GitSyncConfig {
            enabled: true,
            repo_path: Some(repo_b.display().to_string()),
            remote: Some(bare.display().to_string()),
            branch: Some("main".into()),
        };

        let vault_a = Vault::new(paths_a.clone());
        let vault_b = Vault::new(paths_b.clone());

        let secret_name_a = "prod/database_master";
        let secret_val_a = "super-secret-db-pass-A-9911";
        let secret_desc_a = "Confidential DB production note";
        vault_a
            .set_with_description(
                secret_name_a,
                SecretKind::Password,
                secret_val_a.into(),
                Some(secret_desc_a.into()),
            )
            .unwrap();
        vault_a
            .set(
                "temp/ephemeral_key",
                SecretKind::Token,
                "ephemeral-v1".into(),
            )
            .unwrap();
        ProfileStore::new(paths_a.clone())
            .set_ssh(SshProfileInput {
                name: "prod-web".into(),
                host: "10.99.88.77".into(),
                port: 2222,
                user: "ops".into(),
                auth: ProfileAuth::Password {
                    secret: secret_name_a.into(),
                },
                jumps: vec![],
                options: SshOptions::default(),
                description: Some("Prod web server".into()),
                via_machine: None,
            })
            .unwrap();

        // Node A pushes while locked!
        vault_a.lock().unwrap();
        let rep_a1 = sync_via_git(&paths_a, &cfg_a).await.unwrap();
        assert!(rep_a1.committed);
        assert!(rep_a1.pushed);
        assert!(rep_a1.pulled_peers.is_empty());
        assert!(repo_a
            .join(SYNC_BUNDLES_DIR)
            .join(format!("{}.smsync", id_a.machine_id))
            .is_file());

        // Second sync on Node A with no changes produces no new commit.
        let rep_a_noop = sync_via_git(&paths_a, &cfg_a).await.unwrap();
        assert!(!rep_a_noop.committed);
        assert!(!rep_a_noop.pushed);

        // Node B writes its own secret offline, then locks before syncing!
        let secret_name_b = "api/openai_prod";
        let secret_val_b = "sk-very-secret-token-B-7744";
        vault_b
            .set(secret_name_b, SecretKind::Token, secret_val_b.into())
            .unwrap();
        vault_b.lock().unwrap();

        let rep_b1 = sync_via_git(&paths_b, &cfg_b).await.unwrap();
        assert!(rep_b1.committed);
        assert!(rep_b1.pushed);
        assert_eq!(rep_b1.pulled_peers, vec![id_a.machine_id.clone()]);
        assert_eq!(rep_b1.total_merge.secrets_added, 2);
        assert_eq!(rep_b1.total_merge.profiles_added, 1);

        // Node A pulls Node B's bundle (still locked), then unlocks to verify.
        let rep_a2 = sync_via_git(&paths_a, &cfg_a).await.unwrap();
        assert_eq!(rep_a2.pulled_peers, vec![id_b.machine_id.clone()]);
        assert_eq!(rep_a2.total_merge.secrets_added, 1);

        vault_a.unlock(&password).unwrap();
        vault_b.unlock(&password).unwrap();
        assert_eq!(vault_a.get(secret_name_a).unwrap().value(), secret_val_a);
        assert_eq!(vault_b.get(secret_name_a).unwrap().value(), secret_val_a);
        assert_eq!(vault_a.get(secret_name_b).unwrap().value(), secret_val_b);
        assert_eq!(vault_b.get(secret_name_b).unwrap().value(), secret_val_b);
        assert_eq!(
            vault_b.get("temp/ephemeral_key").unwrap().value(),
            "ephemeral-v1"
        );

        // Update + delete (tombstone propagation) on A -> B.
        vault_a
            .set(
                secret_name_a,
                SecretKind::Password,
                "rotated-db-pass-A-v2".into(),
            )
            .unwrap();
        vault_a.rm("temp/ephemeral_key").unwrap();

        let rep_a3 = sync_via_git(&paths_a, &cfg_a).await.unwrap();
        assert!(rep_a3.committed);
        assert!(rep_a3.pushed);

        let rep_b2 = sync_via_git(&paths_b, &cfg_b).await.unwrap();
        assert_eq!(rep_b2.total_merge.secrets_updated, 1);
        assert_eq!(rep_b2.total_merge.secrets_deleted, 1);
        assert_eq!(
            vault_b.get(secret_name_a).unwrap().value(),
            "rotated-db-pass-A-v2"
        );
        assert!(matches!(
            vault_b.get("temp/ephemeral_key"),
            Err(sm_core::Error::NotFound(_))
        ));

        // Re-sync A after B pushed: deleted secret MUST NOT resurrect!
        let rep_a4 = sync_via_git(&paths_a, &cfg_a).await.unwrap();
        assert_eq!(rep_a4.total_merge.secrets_added, 0);
        assert!(matches!(
            vault_a.get("temp/ephemeral_key"),
            Err(sm_core::Error::NotFound(_))
        ));
        assert_eq!(vault_a.list().unwrap(), vault_b.list().unwrap());

        // Audit zero-leak guarantee across working tree AND entire bare Git object database!
        let mut raw_blobs = git_all_object_bytes(&bare).await;
        for entry in fs::read_dir(repo_a.join(SYNC_BUNDLES_DIR)).unwrap() {
            let bytes = fs::read(entry.unwrap().path()).unwrap();
            assert_eq!(&bytes[..8], SYNC_ENVELOPE_MAGIC);
            raw_blobs.extend_from_slice(&bytes);
        }
        for forbidden in [
            secret_name_a.as_bytes(),
            secret_val_a.as_bytes(),
            secret_desc_a.as_bytes(),
            secret_name_b.as_bytes(),
            secret_val_b.as_bytes(),
            b"rotated-db-pass-A-v2",
            b"ephemeral-v1",
            b"10.99.88.77",
            b"prod-web",
            id_a.cluster_key.as_bytes(),
        ] {
            assert!(
                !contains_subslice(&raw_blobs, forbidden),
                "git repo leaked forbidden bytes: {:?}",
                String::from_utf8_lossy(forbidden)
            );
        }
    }

    #[tokio::test]
    async fn concurrent_diverged_git_commits_rebase_and_conflict_recover_cleanly() {
        let (base, paths_a, paths_b, id_a, id_b, _password) = setup_cluster_pair();
        let bare = base.path().join("remote.git");
        init_bare_repo(&bare).await;

        let repo_a = base.path().join("repo-a");
        let repo_b = base.path().join("repo-b");
        let cfg_a = GitSyncConfig {
            enabled: true,
            repo_path: Some(repo_a.display().to_string()),
            remote: Some(bare.display().to_string()),
            branch: Some("main".into()),
        };
        let cfg_b = GitSyncConfig {
            enabled: true,
            repo_path: Some(repo_b.display().to_string()),
            remote: Some(bare.display().to_string()),
            branch: Some("main".into()),
        };

        let vault_a = Vault::new(paths_a.clone());
        let vault_b = Vault::new(paths_b.clone());

        // Establish common base commit on both repos.
        vault_a
            .set("base/item", SecretKind::Token, "v0".into())
            .unwrap();
        sync_via_git(&paths_a, &cfg_a).await.unwrap();
        sync_via_git(&paths_b, &cfg_b).await.unwrap();

        // Case 1: Divergent local commits on distinct bundle files (`bundles/<id_a>` vs `bundles/<id_b>`).
        vault_a
            .set("concurrent/from_a", SecretKind::Token, "alpha".into())
            .unwrap();
        sync_via_git(&paths_a, &cfg_a).await.unwrap();

        // Node B commits locally WITHOUT pushing (simulating offline local commit before pull).
        vault_b
            .set("concurrent/from_b", SecretKind::Token, "beta".into())
            .unwrap();
        let cfg_b_offline = GitSyncConfig {
            enabled: true,
            repo_path: Some(repo_b.display().to_string()),
            remote: None,
            branch: Some("main".into()),
        };
        let offline_rep = sync_via_git(&paths_b, &cfg_b_offline).await.unwrap();
        assert!(offline_rep.committed);
        assert!(!offline_rep.pushed);

        // Now Node B syncs with remote: must rebase cleanly with zero conflict and push!
        let rep_b = sync_via_git(&paths_b, &cfg_b).await.unwrap();
        assert!(rep_b.pushed);
        assert_eq!(vault_b.get("concurrent/from_a").unwrap().value(), "alpha");
        assert_eq!(vault_b.get("concurrent/from_b").unwrap().value(), "beta");

        // Case 2: Deliberately fabricate a same-file conflict on `bundles/<id_b>.smsync`
        // between remote and repo_b, verifying automatic conflict recovery without ever getting stuck.
        vault_a
            .set("conflict/from_a2", SecretKind::Token, "gamma".into())
            .unwrap();
        sync_via_git(&paths_a, &cfg_a).await.unwrap();

        // Mutate `bundles/<id_b>.smsync` in repo_a AND push to bare so remote modifies B's file,
        // while repo_b ALSO commits a different version of `bundles/<id_b>.smsync` locally.
        let bundle_b_via_a = seal_sync_bundle(
            &export_sync_bundle(&paths_a).unwrap(),
            &id_a.cluster_key_bytes().unwrap(),
        )
        .unwrap();
        let rel_b = format!("{SYNC_BUNDLES_DIR}/{}.smsync", id_b.machine_id);
        atomic_write_bundle_file(&repo_a.join(&rel_b), &bundle_b_via_a).unwrap();
        run_git_checked(&repo_a, &["add", "--", &rel_b])
            .await
            .unwrap();
        run_git_checked(
            &repo_a,
            &[
                "-c",
                "user.name=sm-sync",
                "-c",
                "user.email=sm-sync@local",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-m",
                "simulate remote edit of b bundle",
            ],
        )
        .await
        .unwrap();
        run_git_checked(&repo_a, &["push", "origin", "main"])
            .await
            .unwrap();

        // Meanwhile B commits a divergent change to its own `bundles/<id_b>.smsync`.
        vault_b
            .set("conflict/from_b2", SecretKind::Token, "delta".into())
            .unwrap();
        sync_via_git(&paths_b, &cfg_b_offline).await.unwrap();

        // Syncing B now hits a true same-file rebase conflict and MUST self-heal cleanly!
        let rep_b_healed = sync_via_git(&paths_b, &cfg_b).await.unwrap();
        assert!(rep_b_healed.pushed);
        assert!(!repo_b.join(".git/rebase-merge").exists());
        assert!(!repo_b.join(".git/MERGE_HEAD").exists());
        assert_eq!(vault_b.get("conflict/from_a2").unwrap().value(), "gamma");
        assert_eq!(vault_b.get("conflict/from_b2").unwrap().value(), "delta");

        // Final pull on A converges both nodes completely.
        sync_via_git(&paths_a, &cfg_a).await.unwrap();
        assert_eq!(vault_a.get("conflict/from_b2").unwrap().value(), "delta");
        assert_eq!(vault_a.list().unwrap(), vault_b.list().unwrap());
    }

    #[tokio::test]
    async fn git_sync_rejects_wrong_cluster_key_and_tampered_bundle_without_polluting_vault() {
        let (base, paths_a, paths_b, id_a, _id_b, _password) = setup_cluster_pair();
        let bare = base.path().join("remote.git");
        init_bare_repo(&bare).await;

        let repo_a = base.path().join("repo-a");
        let cfg_a = GitSyncConfig {
            enabled: true,
            repo_path: Some(repo_a.display().to_string()),
            remote: Some(bare.display().to_string()),
            branch: Some("main".into()),
        };

        let vault_a = Vault::new(paths_a.clone());
        let vault_b = Vault::new(paths_b.clone());
        vault_a
            .set("a/only", SecretKind::Token, "secret-a".into())
            .unwrap();
        vault_b
            .set("b/only", SecretKind::Token, "secret-b".into())
            .unwrap();
        sync_via_git(&paths_a, &cfg_a).await.unwrap();

        // Node C with a different cluster key tries to pull from the same bare repo.
        let dir_c = base.path().join("sm-c");
        let paths_c = SmPaths::from_root(&dir_c);
        Vault::new(paths_c.clone()).init("other-pass").unwrap();
        let _id_c = LocalMachineIdentity::init_cluster(&paths_c, "node-c").unwrap();
        let cfg_c = GitSyncConfig {
            enabled: true,
            repo_path: Some(base.path().join("repo-c").display().to_string()),
            remote: Some(bare.display().to_string()),
            branch: Some("main".into()),
        };
        let err = sync_via_git(&paths_c, &cfg_c).await.unwrap_err();
        assert!(matches!(err, SyncStoreError::AuthFailed(_)));
        assert!(Vault::new(paths_c.clone()).list().unwrap().is_empty());

        // Tamper with Node A's sealed bundle in the repo and verify Node B rejects it cleanly.
        let bundle_path = repo_a
            .join(SYNC_BUNDLES_DIR)
            .join(format!("{}.smsync", id_a.machine_id));
        let mut tampered = fs::read(&bundle_path).unwrap();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x55;
        fs::write(&bundle_path, &tampered).unwrap();
        run_git_checked(
            &repo_a,
            &[
                "add",
                "--",
                &format!("{SYNC_BUNDLES_DIR}/{}.smsync", id_a.machine_id),
            ],
        )
        .await
        .unwrap();
        run_git_checked(
            &repo_a,
            &[
                "-c",
                "user.name=sm-sync",
                "-c",
                "user.email=sm-sync@local",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-m",
                "tamper bundle",
            ],
        )
        .await
        .unwrap();
        run_git_checked(&repo_a, &["push", "origin", "main"])
            .await
            .unwrap();

        let cfg_b = GitSyncConfig {
            enabled: true,
            repo_path: Some(base.path().join("repo-b").display().to_string()),
            remote: Some(bare.display().to_string()),
            branch: Some("main".into()),
        };
        let err_b = sync_via_git(&paths_b, &cfg_b).await.unwrap_err();
        assert!(matches!(err_b, SyncStoreError::AuthFailed(_)));
        // Local vault on B remains untouched.
        assert_eq!(vault_b.list().unwrap().len(), 1);
        assert_eq!(vault_b.get("b/only").unwrap().value(), "secret-b");
    }

    #[tokio::test]
    async fn local_only_git_repo_init_and_branch_validation() {
        let base = TempDir::new().unwrap();
        let paths = SmPaths::from_root(base.path().join("sm-local"));
        Vault::new(paths.clone()).init("local-pass").unwrap();
        let id = LocalMachineIdentity::init_cluster(&paths, "solo").unwrap();
        Vault::new(paths.clone())
            .set("solo/key", SecretKind::Token, "solo-val".into())
            .unwrap();

        // Invalid branch flag injection is rejected before touching filesystem.
        let bad_cfg = GitSyncConfig {
            enabled: true,
            repo_path: Some(base.path().join("bad-repo").display().to_string()),
            remote: None,
            branch: Some("--upload-pack=evil".into()),
        };
        assert!(matches!(
            sync_via_git(&paths, &bad_cfg).await,
            Err(SyncStoreError::InvalidConfig(_))
        ));

        // Local-only repo (remote = None) initializes private dir, commits locally, never pushes.
        let local_repo = base.path().join("local-sync-repo");
        let cfg = GitSyncConfig {
            enabled: true,
            repo_path: Some(local_repo.display().to_string()),
            remote: None,
            branch: Some("sync-state".into()),
        };
        let rep = sync_via_git(&paths, &cfg).await.unwrap();
        assert!(rep.committed);
        assert!(!rep.pushed);
        assert_eq!(rep.branch, "sync-state");
        assert!(local_repo
            .join(SYNC_BUNDLES_DIR)
            .join(format!("{}.smsync", id.machine_id))
            .is_file());

        // Second run with no changes is a clean no-op.
        let rep2 = sync_via_git(&paths, &cfg).await.unwrap();
        assert!(!rep2.committed);
        assert!(!rep2.pushed);
    }

    #[tokio::test]
    async fn bare_git_sync_prunes_retired_machine_zombie_bundle_and_propagates_gc() {
        let (base, paths_a, paths_b, id_a, id_b, password) = setup_cluster_pair();
        let bare = base.path().join("remote.git");
        init_bare_repo(&bare).await;

        // Register both nodes in the shared MachineStore so removal records a Machine tombstone.
        MachineStore::new(paths_a.clone())
            .upsert(id_a.to_machine_record(None, None, false).unwrap())
            .unwrap();
        MachineStore::new(paths_b.clone())
            .upsert(id_b.to_machine_record(None, None, false).unwrap())
            .unwrap();
        Vault::new(paths_a.clone())
            .set("shared/from_a", SecretKind::Token, "val-a".into())
            .unwrap();
        Vault::new(paths_b.clone())
            .set("shared/from_b", SecretKind::Token, "val-b".into())
            .unwrap();

        let repo_a = base.path().join("repo-a");
        let repo_b = base.path().join("repo-b");
        let cfg_a = GitSyncConfig {
            enabled: true,
            repo_path: Some(repo_a.display().to_string()),
            remote: Some(bare.display().to_string()),
            branch: Some("main".into()),
        };
        let cfg_b = GitSyncConfig {
            enabled: true,
            repo_path: Some(repo_b.display().to_string()),
            remote: Some(bare.display().to_string()),
            branch: Some("main".into()),
        };

        // Bidirectional sync between A and B.
        sync_via_git(&paths_a, &cfg_a).await.unwrap();
        sync_via_git(&paths_b, &cfg_b).await.unwrap();
        let rep_a_sync = sync_via_git(&paths_a, &cfg_a).await.unwrap();
        assert_eq!(rep_a_sync.pulled_peers, vec![id_b.machine_id.clone()]);
        assert!(rep_a_sync.pruned_bundles.is_empty());

        let bundle_a_rel = format!("{SYNC_BUNDLES_DIR}/{}.{SYNC_BUNDLE_EXT}", id_a.machine_id);
        let bundle_b_rel = format!("{SYNC_BUNDLES_DIR}/{}.{SYNC_BUNDLE_EXT}", id_b.machine_id);
        assert!(repo_a.join(&bundle_a_rel).is_file());
        assert!(repo_a.join(&bundle_b_rel).is_file());

        // Node A retires Node B via MachineStore::remove("node-b") and syncs.
        MachineStore::new(paths_a.clone()).remove("node-b").unwrap();
        let rep_gc = sync_via_git(&paths_a, &cfg_a).await.unwrap();
        assert!(rep_gc.committed);
        assert!(rep_gc.pushed);
        assert_eq!(rep_gc.pruned_bundles, vec![id_b.machine_id.clone()]);
        assert!(
            !rep_gc.pulled_peers.contains(&id_b.machine_id),
            "retired peer bundle must not be re-merged"
        );
        assert!(!repo_a.join(&bundle_b_rel).exists());
        assert!(repo_a.join(&bundle_a_rel).is_file());

        // Verify the bare Git remote HEAD tree physically removed `bundles/<id_b>.smsync`.
        let tree_files =
            run_git_checked(&bare, &["ls-tree", "-r", "--name-only", "refs/heads/main"])
                .await
                .unwrap();
        let tracked: Vec<&str> = tree_files.lines().map(str::trim).collect();
        assert!(tracked.contains(&bundle_a_rel.as_str()));
        assert!(
            !tracked.contains(&bundle_b_rel.as_str()),
            "bare git repo must not retain retired bundle {bundle_b_rel}, got {tracked:?}"
        );

        // New Node C joins the cluster and syncs from the same bare repo: must never pull id_b.
        let dir_c = base.path().join("sm-c");
        let paths_c = SmPaths::from_root(&dir_c);
        let seed_pkg = base.path().join("seed-c.smpkg");
        let mig_key = MigrationKey::generate();
        export_package(&paths_a, &seed_pkg, &mig_key, ExportOptions::default()).unwrap();
        import_package(&seed_pkg, &paths_c, &mig_key).unwrap();
        Vault::new(paths_c.clone()).unlock(&password).unwrap();
        let id_c =
            LocalMachineIdentity::join_cluster(&paths_c, "node-c", &id_a.cluster_key).unwrap();
        MachineStore::new(paths_c.clone())
            .upsert(id_c.to_machine_record(None, None, false).unwrap())
            .unwrap();

        let repo_c = base.path().join("repo-c");
        let cfg_c = GitSyncConfig {
            enabled: true,
            repo_path: Some(repo_c.display().to_string()),
            remote: Some(bare.display().to_string()),
            branch: Some("main".into()),
        };
        let rep_c = sync_via_git(&paths_c, &cfg_c).await.unwrap();
        assert_eq!(rep_c.pulled_peers, vec![id_a.machine_id.clone()]);
        assert!(!rep_c.pulled_peers.contains(&id_b.machine_id));
        assert!(!repo_c.join(&bundle_b_rel).exists());
        let machines_c: Vec<String> = MachineStore::new(paths_c.clone())
            .list()
            .unwrap()
            .into_iter()
            .map(|m| m.machine_id)
            .collect();
        assert!(!machines_c.contains(&id_b.machine_id));
        assert!(machines_c.contains(&id_a.machine_id));
        assert!(machines_c.contains(&id_c.machine_id));

        // Indirect tombstone discovery: if a stale zombie bundle for `id_b` is reintroduced on
        // remote alongside `id_a`'s tombstone bundle, a fresh node D that doesn't yet have the
        // tombstone locally discovers it via merge and still prunes `id_b` in one pass.
        run_git_checked(&repo_a, &["pull", "--ff-only", "origin", "main"])
            .await
            .unwrap();
        let zombie_bytes = seal_sync_bundle(
            &export_sync_bundle(&paths_b).unwrap(),
            &id_a.cluster_key_bytes().unwrap(),
        )
        .unwrap();
        atomic_write_bundle_file(&repo_a.join(&bundle_b_rel), &zombie_bytes).unwrap();
        run_git_checked(&repo_a, &["add", "--", &bundle_b_rel])
            .await
            .unwrap();
        run_git_checked(
            &repo_a,
            &[
                "-c",
                "user.name=sm-sync",
                "-c",
                "user.email=sm-sync@local",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-m",
                "reintroduce zombie bundle for indirect gc test",
            ],
        )
        .await
        .unwrap();
        run_git_checked(&repo_a, &["push", "origin", "main"])
            .await
            .unwrap();

        let dir_d = base.path().join("sm-d");
        let paths_d = SmPaths::from_root(&dir_d);
        let seed_d_pkg = base.path().join("seed-d.smpkg");
        let mig_key_d = MigrationKey::generate();
        export_package(&paths_b, &seed_d_pkg, &mig_key_d, ExportOptions::default()).unwrap();
        import_package(&seed_d_pkg, &paths_d, &mig_key_d).unwrap();
        Vault::new(paths_d.clone()).unlock(&password).unwrap();
        let _id_d =
            LocalMachineIdentity::join_cluster(&paths_d, "node-d", &id_a.cluster_key).unwrap();
        let repo_d = base.path().join("repo-d");
        let cfg_d = GitSyncConfig {
            enabled: true,
            repo_path: Some(repo_d.display().to_string()),
            remote: Some(bare.display().to_string()),
            branch: Some("main".into()),
        };
        let rep_d = sync_via_git(&paths_d, &cfg_d).await.unwrap();
        assert_eq!(rep_d.pruned_bundles, vec![id_b.machine_id.clone()]);
        assert!(!repo_d.join(&bundle_b_rel).exists());
        let tree_after_d =
            run_git_checked(&bare, &["ls-tree", "-r", "--name-only", "refs/heads/main"])
                .await
                .unwrap();
        assert!(!tree_after_d.lines().any(|l| l.trim() == bundle_b_rel));
    }
}

//! Local daemon: Unix socket JSON-RPC, principal auth, vault session.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context};
use fs_err as fs;
use sm_actions::{
    classify_ssh_failure, collect_all_refs, expand_request, hop_label, host_from_url, redact_bytes,
    redact_str, run_command, run_http, run_scp, run_ssh, sha256_digest, validate_http_url_template,
    workspace_edit, workspace_exec, workspace_ls, workspace_read, workspace_search,
    workspace_write, HttpSpec, RunSpec, SandboxExecSpec, SandboxMode, ScpDirection, ScpSpec,
    SecretText, SshAuthMaterial, SshHop, SshSpec, WorkspaceContext, WorkspaceError,
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_MS,
};
use sm_core::platform::private_fs;
use sm_core::{
    audit_append, combine_master_shares, current_platform, derive_cluster_id,
    list_retired_machine_ids, resolve_expires_at_patch, validate_machine_id, validate_ssh_host,
    validate_ssh_user, validate_strict_host_key_checking, AuditEvent, ConfigProfileInput,
    DeviceCapsule, DeviceKeystore, HubAuthToken, LocalBackoff, LocalMachineIdentity, MachineRecord,
    MachineStore, MasterKey, Policy, Profile, ProfileAction, ProfileAuth, ProfileStore, SecretKind,
    SmPaths, SshProfileInput, SyncConfig, SyncScope, Vault, WorkspaceMode, WorkspaceStore,
};
use sm_rpc::{
    allowed, AuthParams, HelloResult, HubOnlinePeerItem, HubOnlineResult, JsonRpcRequest,
    JsonRpcResponse, MachineDeleteParams, MachineInitParams, MachineInitResult,
    MachineInviteParams, MachineInviteResult, MachineListItem, MachineListResult, MachineSetParams,
    MachineSetResult, Method, NameParams, OfflineUnlockParams, OkResult, PeerExecParams,
    PeerExecResult, PeerTransferParams, Principal, ProfileCloneParams, ProfileGetResult,
    ProfileListItem, ProfileListParams, ProfileListResult, ProfileSetParams, ProfileSetResult,
    RpcError, RpcErrorCode, SecretDescribeResult, SecretListEntry, SecretListResult,
    SecretSetParams, SecretSetResult, SessionStatusResult, SyncPeerReport, SyncRunParams,
    SyncRunResult, SyncStatusResult, TransferDirection, UseHttpParams, UseHttpResult, UseRunParams,
    UseRunResult, UseSshAuth, UseSshParams, UseSshResult, UseTransferParams, UseTransferResult,
    WorkspaceAddParams, WorkspaceAddResult, WorkspaceEditParams, WorkspaceExecParams,
    WorkspaceItem, WorkspaceListParams, WorkspaceListResult, WorkspaceLsParams,
    WorkspaceReadParams, WorkspaceRemoveParams, WorkspaceSearchParams, WorkspaceWriteParams,
    DAEMON_API_ID,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, Notify};
use zeroize::{Zeroize, Zeroizing};

use crate::auth_tokens::{ensure_tokens, verify_peer_forward_token, verify_token};
use crate::platform::rpc_transport::{RpcListener, RpcStream, ServerIdentity};
use crate::platform::{
    local_rpc_transport, process_control, validate_server_identity, LocalRpcTransport,
};

/// Server-trusted origin of an incoming RPC invocation.
///
/// External JSON payloads can NEVER forge `PeerForwarded`; it is granted strictly
/// to in-process Hub E2EE tunnel dispatches or local connections authenticated with
/// the internal `0600` `peer_forward.token`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallOrigin {
    LocalRpc,
    PeerForwarded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveHubTunnelKey {
    hub_url: String,
    token_fingerprint: [u8; 32],
    machine_id: String,
    machine_name: String,
    platform: String,
    cluster_key_fingerprint: [u8; 32],
}

struct ActiveHubTunnel {
    key: ActiveHubTunnelKey,
    handle: crate::hub::HubTunnelHandle,
}

const AUTO_SYNC_DEBOUNCE: Duration = Duration::from_millis(150);
const HUB_RETRY_MIN: Duration = Duration::from_secs(1);
const HUB_RETRY_MAX: Duration = Duration::from_secs(60);
const EXPIRED_SWEEP_INTERVAL: Duration = Duration::from_secs(60);
const OFFLINE_EXPIRY_CHECK_INTERVAL: Duration = Duration::from_millis(250);
const MAX_OFFLINE_UNLOCK_TTL_MS: u64 = 24 * 60 * 60 * 1000;

struct OfflineUnlockState {
    master: MasterKey,
    expires_at: Instant,
}

/// Strictly in-memory master key holder (never persisted to disk).
#[derive(Default)]
struct InMemoryKeyState {
    online_master: Option<MasterKey>,
    offline_unlock: Option<OfflineUnlockState>,
    revoked: bool,
    paused_online: bool,
}

impl InMemoryKeyState {
    fn prune_expired_offline(&mut self) {
        if let Some(ref st) = self.offline_unlock {
            if Instant::now() >= st.expires_at {
                // Dropping OfflineUnlockState zeroizes MasterKey via ZeroizeOnDrop.
                self.offline_unlock = None;
            }
        }
    }

    fn effective_master(&mut self) -> Option<MasterKey> {
        self.prune_expired_offline();
        if let Some(ref off) = self.offline_unlock {
            return Some(off.master.clone());
        }
        if self.revoked || self.paused_online {
            return None;
        }
        self.online_master.clone()
    }

    fn is_unlocked(&mut self) -> bool {
        self.prune_expired_offline();
        self.offline_unlock.is_some()
            || (!self.revoked && !self.paused_online && self.online_master.is_some())
    }

    fn offline_ttl_seconds(&mut self) -> Option<u64> {
        self.prune_expired_offline();
        self.offline_unlock.as_ref().map(|off| {
            off.expires_at
                .saturating_duration_since(Instant::now())
                .as_secs()
        })
    }

    fn mark_revoked(&mut self) {
        self.revoked = true;
        self.online_master = None;
    }

    fn lock_all(&mut self) {
        self.online_master = None;
        self.offline_unlock = None;
        self.paused_online = true;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SyncMode {
    Full,
    HubOnly,
    HubPull,
}

impl SyncMode {
    fn hub_retry(self) -> Self {
        match self {
            Self::Full | Self::HubOnly => Self::HubOnly,
            Self::HubPull => Self::HubPull,
        }
    }
}

#[derive(Clone, Default)]
struct AutoSyncController {
    notify: Arc<Notify>,
    pending: Arc<AtomicBool>,
    hub_changed: Arc<AtomicBool>,
}

impl AutoSyncController {
    fn pull_from_hub(&self) {
        self.hub_changed.store(true, Ordering::SeqCst);
        self.notify.notify_one();
    }

    fn trigger(&self) {
        self.pending.store(true, Ordering::SeqCst);
        self.notify.notify_one();
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub struct DaemonState {
    pub paths: SmPaths,
    pub vault: Vault,
    pub build_id: String,
    keys: InMemoryKeyState,
    hub_tunnel: Arc<Mutex<Option<ActiveHubTunnel>>>,
    lan_peers: Arc<crate::lan::LanPeerTable>,
    invites: Arc<crate::lan::InviteRegistry>,
    lan_service: Arc<Mutex<Option<crate::lan::LanServiceHandle>>>,
    peer_transfers: Arc<Mutex<crate::peer_transfer::PeerTransferSessions>>,
    auto_sync: AutoSyncController,
    auto_sync_paused: bool,
    sync_run_lock: Arc<Mutex<()>>,
}

impl DaemonState {
    pub fn new(paths: SmPaths, build_id: String) -> Self {
        let vault = Vault::new(paths.clone());
        let auto_sync_paused = SyncConfig::load(&paths).is_ok_and(|cfg| !cfg.auto_sync_on_change);
        Self {
            paths,
            vault,
            build_id,
            keys: InMemoryKeyState::default(),
            hub_tunnel: Arc::new(Mutex::new(None)),
            lan_peers: Arc::new(crate::lan::LanPeerTable::default()),
            invites: Arc::new(crate::lan::InviteRegistry::default()),
            lan_service: Arc::new(Mutex::new(None)),
            peer_transfers: Arc::new(Mutex::new(
                crate::peer_transfer::PeerTransferSessions::default(),
            )),
            auto_sync: AutoSyncController::default(),
            auto_sync_paused,
            sync_run_lock: Arc::new(Mutex::new(())),
        }
    }
}

fn has_any_enabled_sync_backend(cfg: &SyncConfig) -> bool {
    cfg.lan_enabled || cfg.hub.enabled
}

async fn trigger_auto_sync_if_enabled(state: &Arc<Mutex<DaemonState>>) {
    let controller = {
        let st = state.lock().await;
        let has_identity = LocalMachineIdentity::load_optional(&st.paths)
            .ok()
            .flatten()
            .is_some();
        if !has_identity {
            return;
        }
        let Ok(cfg) = SyncConfig::load(&st.paths) else {
            return;
        };
        if !cfg.auto_sync_on_change || !has_any_enabled_sync_backend(&cfg) {
            return;
        }
        st.auto_sync.clone()
    };
    controller.trigger();
}

fn spawn_expired_sweep_worker(state: Arc<Mutex<DaemonState>>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(EXPIRED_SWEEP_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let (removed_local, removed_cluster, tombstones_written) = {
                let st = state.lock().await;
                let s1 = st.vault.sweep_expired().unwrap_or_default();
                let s2 = ProfileStore::new(st.paths.clone())
                    .sweep_expired()
                    .unwrap_or_default();
                (
                    s1.removed_local + s2.removed_local,
                    s1.removed_cluster + s2.removed_cluster,
                    s1.tombstones_written + s2.tombstones_written,
                )
            };
            if removed_local > 0 || removed_cluster > 0 {
                tracing::info!(
                    removed_local,
                    removed_cluster,
                    tombstones_written,
                    "background expired item sweep completed"
                );
            }
            if tombstones_written > 0 {
                trigger_auto_sync_if_enabled(&state).await;
            }
        }
    })
}

fn spawn_auto_sync_worker(
    state: Arc<Mutex<DaemonState>>,
    controller: AutoSyncController,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut retry = None;
        let mut backoff = HUB_RETRY_MIN;
        loop {
            // New writes or a reconnect wake a waiting retry immediately.
            if retry.is_some() {
                let _ = tokio::time::timeout(backoff, controller.notify.notified()).await;
                backoff = (backoff * 2).min(HUB_RETRY_MAX);
            } else {
                controller.notify.notified().await;
                backoff = HUB_RETRY_MIN;
            }
            tokio::time::sleep(AUTO_SYNC_DEBOUNCE).await;
            // Full work already includes a pull. Never downgrade a pending
            // upload when the Hub notifies us about another machine's write.
            let hub_changed = controller.hub_changed.swap(false, Ordering::SeqCst);
            let mode = if controller.pending.swap(false, Ordering::SeqCst) {
                retry = None;
                SyncMode::Full
            } else if let Some(mode) = retry.take() {
                mode
            } else if hub_changed {
                SyncMode::HubPull
            } else {
                continue;
            };
            let cfg = {
                let st = state.lock().await;
                if st.keys.revoked || !st.paths.machine_file().is_file() {
                    continue;
                }
                let Ok(cfg) = SyncConfig::load(&st.paths) else {
                    continue;
                };
                cfg
            };
            if !cfg.auto_sync_on_change
                || !has_any_enabled_sync_backend(&cfg)
                || (mode != SyncMode::Full && !cfg.hub.enabled)
            {
                continue;
            }
            match execute_sync_run(&state, "daemon", SyncRunParams { peer: None }, mode).await {
                Ok(res) => {
                    // A missing LAN peer is handled by discovery. Retry the Hub alone
                    // so a disconnected Hub never replays successful LAN exchanges.
                    if res.reports.iter().any(|r| r.backend == "hub" && !r.ok) {
                        retry = Some(mode.hub_retry());
                    }
                    if !res.ok && !res.reports.is_empty() {
                        let failed: Vec<String> = res
                            .reports
                            .iter()
                            .filter(|r| !r.ok)
                            .map(|r| {
                                format!(
                                    "{}({}): {}",
                                    r.backend,
                                    r.target,
                                    r.error.as_deref().unwrap_or("unknown error")
                                )
                            })
                            .collect();
                        tracing::warn!(
                            errors = ?failed,
                            "background auto-sync completed with backend errors"
                        );
                    } else {
                        tracing::debug!(
                            reports = res.reports.len(),
                            "background auto-sync completed"
                        );
                    }
                }
                Err(err) => {
                    if cfg.hub.enabled {
                        retry = Some(mode.hub_retry());
                    }
                    tracing::warn!(
                        code = err.code.as_str(),
                        error = %err.message,
                        "background auto-sync failed"
                    );
                }
            }
        }
    })
}

fn spawn_offline_expiry_worker(state: Arc<Mutex<DaemonState>>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(OFFLINE_EXPIRY_CHECK_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let mut st = state.lock().await;
            st.keys.prune_expired_offline();
        }
    })
}

/// Read `(hub_url, hub_token, s_device_vault, local_identity)` from `device_capsule.json -> online_slot`
/// using the local OS keystore key `K_keychain` (never requires the vault master key!).
fn load_online_hub_bootstrap(
    paths: &SmPaths,
) -> Option<(
    String,
    HubAuthToken,
    Zeroizing<[u8; 32]>,
    LocalMachineIdentity,
)> {
    let sync_cfg = SyncConfig::load(paths).ok()?;
    if !sync_cfg.hub.enabled {
        return None;
    }
    let local_identity = LocalMachineIdentity::load_optional(paths).ok().flatten()?;
    let capsule = DeviceCapsule::load_optional(paths).ok().flatten()?;
    let k_keychain = DeviceKeystore::get(&capsule.machine_id).ok()?;
    let online = capsule.unlock_online(&k_keychain).ok()?;
    let s_device_vault = online.s_device_vault_bytes().ok()?;
    let hub_url = sync_cfg
        .hub
        .url
        .as_deref()
        .or(online.hub_url.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let token_raw = online
        .hub_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let hub_token = HubAuthToken::parse(token_raw).ok()?;
    Some((hub_url, hub_token, s_device_vault, local_identity))
}

/// Ensure `keys.online_master` is populated by fetching `S_hub` from `sm hub`
/// and XOR-combining with `S_device_vault` from `device_capsule.json -> online_slot`.
/// If the Hub reports `MachineRevoked`, immediately zeroizes `online_master`,
/// marks the daemon revoked, and shuts down the reverse tunnel.
async fn ensure_online_master(state: &Arc<Mutex<DaemonState>>) {
    let bootstrap = {
        let mut st = state.lock().await;
        st.keys.prune_expired_offline();
        if st.keys.revoked || st.keys.paused_online || st.keys.online_master.is_some() {
            return;
        }
        load_online_hub_bootstrap(&st.paths)
    };
    let Some((hub_url, hub_token, s_device_vault, local_identity)) = bootstrap else {
        return;
    };
    let Ok(cluster_key) = local_identity.cluster_key_bytes() else {
        return;
    };
    let cluster_id = derive_cluster_id(&cluster_key);
    match crate::hub::hub_fetch_online_share(
        &hub_url,
        &hub_token,
        &local_identity.machine_id,
        &cluster_id,
    )
    .await
    {
        Ok(s_hub) => {
            let master = combine_master_shares(&s_hub, &s_device_vault);
            let mut st = state.lock().await;
            if !st.keys.revoked && !st.keys.paused_online {
                st.keys.online_master = Some(master);
            }
        }
        Err(err) => {
            if matches!(
                err.downcast_ref::<crate::hub::HubClientError>(),
                Some(crate::hub::HubClientError::MachineRevoked(_))
            ) {
                tracing::warn!(
                    "hub rejected online share fetch: machine revoked; zeroizing master key"
                );
                {
                    let mut st = state.lock().await;
                    st.keys.mark_revoked();
                }
                stop_hub_tunnel(state).await;
            } else {
                tracing::debug!("online share fetch unavailable (vault remains locked unless offline-unlocked): {err:#}");
            }
        }
    }
}

async fn revoke_machines_on_hub_best_effort(paths: &SmPaths, machine_ids: Vec<String>) {
    if machine_ids.is_empty() {
        return;
    }
    let Some((hub_url, hub_token, _s_dv, local_identity)) = load_online_hub_bootstrap(paths) else {
        return;
    };
    let Ok(cluster_key) = local_identity.cluster_key_bytes() else {
        return;
    };
    let cluster_id = derive_cluster_id(&cluster_key);
    if let Err(err) = crate::hub::hub_revoke_machines(
        &hub_url,
        &hub_token,
        &local_identity.machine_id,
        &cluster_id,
        machine_ids,
    )
    .await
    {
        tracing::warn!("failed to push machine revocation list to hub: {err:#}");
    }
}

/// Idempotently synchronize the background Hub reverse-tunnel worker with
/// `$SM_HOME/sync.json`, `$SM_HOME/machine.json`, and `device_capsule.json -> online_slot`.
///
/// Never holds the main `DaemonState` lock across network/shutdown awaits.
fn refresh_hub_tunnel_if_configured<'a>(
    state: &'a Arc<Mutex<DaemonState>>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
    Box::pin(async move {
        let (hub_tunnel_slot, desired, auto_sync) = {
            let st = state.lock().await;
            let slot = Arc::clone(&st.hub_tunnel);
            let desired = if st.keys.revoked || st.keys.paused_online {
                None
            } else {
                compute_desired_hub_tunnel(&st.paths)
            };
            (slot, desired, st.auto_sync.clone())
        };

        let mut slot_guard = hub_tunnel_slot.lock().await;
        match desired {
            Some((key, hub_url, hub_token, local_identity)) => {
                if slot_guard.as_ref().is_some_and(|active| active.key == key) {
                    return;
                }
                if let Some(old) = slot_guard.take() {
                    let _ = old.handle.shutdown().await;
                }
                let state_for_handler = Arc::clone(state);
                let handler: crate::hub::HubTunnelHandler =
                    Arc::new(move |from_machine_id, req_val| {
                        let st = Arc::clone(&state_for_handler);
                        Box::pin(async move {
                            handle_hub_tunnel_request(st, from_machine_id, req_val).await
                        })
                    });
                let state_for_connected = Arc::clone(state);
                let on_connected: crate::hub::HubTunnelCallback = Arc::new(move || {
                    let st = Arc::clone(&state_for_connected);
                    tokio::spawn(async move {
                        ensure_online_master(&st).await;
                        // The vault itself is durable. Reconcile it on every first
                        // connection and reconnect, including after a daemon restart.
                        trigger_auto_sync_if_enabled(&st).await;
                    });
                });
                let state_for_revoked = Arc::clone(state);
                let on_revoked: crate::hub::HubTunnelCallback = Arc::new(move || {
                    let st = Arc::clone(&state_for_revoked);
                    tokio::spawn(async move {
                        tracing::warn!("hub revoked this machine; zeroizing in-memory master key");
                        st.lock().await.keys.mark_revoked();
                    });
                });
                let state_for_invite = Arc::clone(state);
                let invite_handler: crate::hub::HubInviteHandler =
                    Arc::new(move |_invite_id, payload_json| {
                        let st = Arc::clone(&state_for_invite);
                        Box::pin(async move {
                            let req: sm_core::InviteWireRequest =
                                match serde_json::from_value(payload_json) {
                                    Ok(r) => r,
                                    Err(_) => {
                                        return (
                                            serde_json::json!({
                                                "status": "error",
                                                "code": "invalid_request",
                                                "message": "invalid invite relay payload",
                                                "destroyed": false
                                            }),
                                            false,
                                        );
                                    }
                                };
                            let (paths, invites) = {
                                let guard = st.lock().await;
                                (guard.paths.clone(), Arc::clone(&guard.invites))
                            };
                            let outcome =
                                crate::lan::handle_invite_wire_request(&paths, &invites, req).await;
                            (
                                serde_json::to_value(&outcome.response).unwrap(),
                                outcome.destroyed_or_consumed,
                            )
                        })
                    });
                let handle = crate::hub::spawn_hub_tunnel_worker_full(
                    hub_url,
                    hub_token,
                    local_identity,
                    handler,
                    crate::hub::HubTunnelCallbacks {
                        on_invite: Some(invite_handler),
                        on_connected: Some(on_connected),
                        on_revoked: Some(on_revoked),
                        on_sync_changed: Some(Arc::new(move || auto_sync.pull_from_hub())),
                    },
                );
                *slot_guard = Some(ActiveHubTunnel { key, handle });
            }
            None => {
                if let Some(old) = slot_guard.take() {
                    let _ = old.handle.shutdown().await;
                }
            }
        }
    })
}

fn refresh_lan_service_if_configured<'a>(
    state: &'a Arc<Mutex<DaemonState>>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
    Box::pin(async move {
        let (lan_slot, paths, lan_peers, invites, desired) = {
            let st = state.lock().await;
            let slot = Arc::clone(&st.lan_service);
            let paths = st.paths.clone();
            let lan_peers = Arc::clone(&st.lan_peers);
            let invites = Arc::clone(&st.invites);
            let desired = compute_desired_lan_service(&st.paths, st.keys.revoked);
            (slot, paths, lan_peers, invites, desired)
        };

        let mut slot_guard = lan_slot.lock().await;
        match desired {
            Some((key, identity)) => {
                if slot_guard.as_ref().is_some_and(|active| active.key == key) {
                    return;
                }
                if let Some(old) = slot_guard.take() {
                    old.shutdown().await;
                }
                lan_peers.clear();
                let state_for_discover = Arc::clone(state);
                let on_peer_discovered: crate::lan::OnLanSyncCallback = Arc::new(move || {
                    let st = Arc::clone(&state_for_discover);
                    tokio::spawn(async move {
                        trigger_auto_sync_if_enabled(&st).await;
                    });
                });
                let state_for_merged = Arc::clone(state);
                let on_sync_merged: crate::lan::OnLanSyncCallback = Arc::new(move || {
                    let st = Arc::clone(&state_for_merged);
                    tokio::spawn(async move {
                        let paths = st.lock().await.paths.clone();
                        if let Ok(retired) = list_retired_machine_ids(&paths) {
                            if !retired.is_empty() {
                                revoke_machines_on_hub_best_effort(&paths, retired).await;
                            }
                        }
                        ensure_online_master(&st).await;
                        Box::pin(refresh_hub_tunnel_if_configured(&st)).await;
                    });
                });
                let state_for_peer_req = Arc::clone(state);
                let on_peer_request: crate::lan::OnLanPeerRequestCallback =
                    Arc::new(move |from_machine_id, req| {
                        let st = Arc::clone(&state_for_peer_req);
                        Box::pin(async move {
                            handle_peer_wire_request(st, from_machine_id, req, "lan").await
                        })
                    });
                match crate::lan::start_lan_service(
                    paths,
                    identity,
                    key,
                    lan_peers,
                    invites,
                    on_peer_request,
                    Some(on_peer_discovered),
                    Some(on_sync_merged),
                )
                .await
                {
                    Ok(handle) => {
                        *slot_guard = Some(handle);
                    }
                    Err(err) => {
                        tracing::warn!("failed to start LAN discovery/TCP service: {err:#}");
                    }
                }
            }
            None => {
                if let Some(old) = slot_guard.take() {
                    old.shutdown().await;
                }
                lan_peers.clear();
            }
        }
    })
}

fn compute_desired_lan_service(
    paths: &SmPaths,
    revoked: bool,
) -> Option<(crate::lan::LanServiceKey, LocalMachineIdentity)> {
    if revoked {
        return None;
    }
    let sync_cfg = SyncConfig::load(paths).ok()?;
    if !sync_cfg.lan_enabled {
        return None;
    }
    let identity = LocalMachineIdentity::load_optional(paths).ok().flatten()?;
    let cluster_key = identity.cluster_key_bytes().ok()?;
    let key = crate::lan::LanServiceKey {
        machine_id: identity.machine_id.clone(),
        machine_name: identity.name.clone(),
        platform: identity.platform.clone(),
        cluster_key_fingerprint: sha256_digest(&cluster_key[..]),
        bind_ip: crate::lan::configured_bind_ip(),
        discovery_port: crate::lan::configured_discovery_port(),
    };
    Some((key, identity))
}

async fn send_lan_probe_and_wait(state: &Arc<Mutex<DaemonState>>, wait: Duration) {
    let lan_slot = {
        let st = state.lock().await;
        Arc::clone(&st.lan_service)
    };
    let sent = {
        let guard = lan_slot.lock().await;
        if let Some(active) = guard.as_ref() {
            active.send_probe().await;
            true
        } else {
            false
        }
    };
    if sent && !wait.is_zero() {
        tokio::time::sleep(wait).await;
    }
}

async fn stop_hub_tunnel(state: &Arc<Mutex<DaemonState>>) {
    let hub_tunnel_slot = {
        let st = state.lock().await;
        Arc::clone(&st.hub_tunnel)
    };
    let mut slot_guard = hub_tunnel_slot.lock().await;
    if let Some(old) = slot_guard.take() {
        let _ = old.handle.shutdown().await;
    }
}

async fn is_hub_tunnel_connected(state: &Arc<Mutex<DaemonState>>) -> bool {
    let hub_tunnel_slot = {
        let st = state.lock().await;
        Arc::clone(&st.hub_tunnel)
    };
    let slot_guard = hub_tunnel_slot.lock().await;
    slot_guard
        .as_ref()
        .is_some_and(|active| active.handle.is_connected())
}

fn compute_desired_hub_tunnel(
    paths: &SmPaths,
) -> Option<(
    ActiveHubTunnelKey,
    String,
    HubAuthToken,
    LocalMachineIdentity,
)> {
    let (hub_url, hub_token, _s_device_vault, local_identity) = load_online_hub_bootstrap(paths)?;
    let cluster_key = local_identity.cluster_key_bytes().ok()?;

    let key = ActiveHubTunnelKey {
        hub_url: hub_url.clone(),
        token_fingerprint: sha256_digest(hub_token.as_bytes()),
        machine_id: local_identity.machine_id.clone(),
        machine_name: local_identity.name.clone(),
        platform: local_identity.platform.clone(),
        cluster_key_fingerprint: sha256_digest(&cluster_key[..]),
    };
    Some((key, hub_url, hub_token, local_identity))
}

/// Handle a decrypted & E2EE-authenticated request arriving over the Hub reverse tunnel.
async fn handle_hub_tunnel_request(
    state: Arc<Mutex<DaemonState>>,
    from_machine_id: String,
    req_val: serde_json::Value,
) -> serde_json::Value {
    let req: crate::peer::PeerWireRequest = match serde_json::from_value(req_val) {
        Ok(r) => r,
        Err(e) => {
            return serde_json::to_value(crate::peer::PeerWireResponse::failure(
                RpcError::invalid_params(format!("invalid hub peer request: {e}")),
            ))
            .unwrap();
        }
    };
    let resp = handle_peer_wire_request(state, from_machine_id, req, "hub").await;
    serde_json::to_value(resp).unwrap()
}

/// Shared inbound peer wire dispatcher for both LAN TCP (`SMTCP02\0`) and Hub E2EE (`SME2EE1\0`).
///
/// Enforces strict peer security boundaries:
/// - Source machine ID must be valid and not retired in `TombstoneStore` (fail-closed);
/// - `Principal::Agent` is strictly limited to `PEER_RPC_ALLOWLIST` and unconditionally
///   denied `peer.exec`, host-path `peer.transfer`, secret plaintext, and mutations;
/// - `Principal::Human` (bound by the initiating daemon's authenticated `human.token`
///   inside the E2EE frame) additionally allows `peer.exec` and host-path streaming
///   `peer.transfer` (requiring unlocked/offline-unlocked vault and sensitive path guards);
/// - Plaintext `secret.get`, secret/profile/machine mutations, policy edits, and `use.run`
///   remain unconditionally forbidden across peer transports for ALL principals;
/// - Strict `max_hops = 1` anti-loop enforcement.
async fn handle_peer_wire_request(
    state: Arc<Mutex<DaemonState>>,
    from_machine_id: String,
    req: crate::peer::PeerWireRequest,
    transport_name: &str,
) -> crate::peer::PeerWireResponse {
    let (paths, peer_transfers) = {
        let st = state.lock().await;
        (st.paths.clone(), Arc::clone(&st.peer_transfers))
    };

    if validate_machine_id(&from_machine_id).is_err() {
        return crate::peer::PeerWireResponse::failure(RpcError::permission_denied(
            "invalid source machine_id",
        ));
    }
    let is_retired = list_retired_machine_ids(&paths)
        .map(|ids| ids.iter().any(|id| id == &from_machine_id))
        .unwrap_or(false);
    if is_retired {
        let _ = audit_append(
            &paths,
            &AuditEvent::new("peer", &format!("{transport_name}-peer-retired"))
                .with_host(&from_machine_id)
                .with_result("permission_denied")
                .with_error_code("permission_denied"),
        );
        return crate::peer::PeerWireResponse::failure(RpcError::permission_denied(format!(
            "source machine '{from_machine_id}' has been retired"
        )));
    }

    match req {
        crate::peer::PeerWireRequest::PeerRpc {
            method,
            params,
            caller_principal,
            ..
        } => {
            if !crate::peer::is_peer_rpc_allowed_for(&method, caller_principal) {
                let denied_method = format!("{transport_name}-peer-rpc:{method}");
                let _ = audit_append(
                    &paths,
                    &AuditEvent::new(caller_principal.as_str(), &denied_method)
                        .with_host(&from_machine_id)
                        .with_result("permission_denied")
                        .with_error_code("permission_denied"),
                );
                return crate::peer::PeerWireResponse::failure(RpcError::permission_denied(
                    format!(
                        "method '{method}' is not allowed for principal '{}' over {transport_name} peer transport",
                        caller_principal.as_str()
                    ),
                ));
            }
            let Some(parsed_method) = Method::parse(&method) else {
                return crate::peer::PeerWireResponse::failure(RpcError::method_not_found(&method));
            };
            if !allowed(caller_principal, parsed_method) {
                let denied_method = format!("{transport_name}-peer-rpc:{method}");
                let _ = audit_append(
                    &paths,
                    &AuditEvent::new(caller_principal.as_str(), &denied_method)
                        .with_host(&from_machine_id)
                        .with_result("permission_denied")
                        .with_error_code("permission_denied"),
                );
                return crate::peer::PeerWireResponse::failure(RpcError::permission_denied(
                    format!(
                        "principal '{}' is not allowed to call '{method}'",
                        caller_principal.as_str()
                    ),
                ));
            }

            if parsed_method == Method::PeerExec {
                if caller_principal != Principal::Human {
                    return crate::peer::PeerWireResponse::failure(RpcError::permission_denied(
                        "peer.exec is strictly human-only",
                    ));
                }
                return match execute_peer_exec_local(
                    &state,
                    &from_machine_id,
                    transport_name,
                    params,
                )
                .await
                {
                    Ok(v) => crate::peer::PeerWireResponse::success(v),
                    Err(e) => crate::peer::PeerWireResponse::failure(e),
                };
            }

            let local_identity = LocalMachineIdentity::load_optional(&paths).ok().flatten();
            let sanitized = match crate::peer::sanitize_forwarded_params(
                &method,
                params,
                local_identity.as_ref(),
            ) {
                Ok(v) => v,
                Err(e) => return crate::peer::PeerWireResponse::failure(e),
            };
            let res = match parsed_method {
                Method::MachineList => handle_machine_list(&state).await,
                Method::WorkspaceList => {
                    handle_workspace_list(&state, caller_principal, sanitized).await
                }
                Method::WorkspaceLs => {
                    handle_workspace_ls(&state, caller_principal, sanitized).await
                }
                Method::WorkspaceSearch => {
                    handle_workspace_search(&state, caller_principal, sanitized).await
                }
                Method::WorkspaceRead => {
                    handle_workspace_read(&state, caller_principal, sanitized).await
                }
                Method::WorkspaceEdit => {
                    handle_workspace_edit(&state, caller_principal, sanitized).await
                }
                Method::WorkspaceWrite => {
                    handle_workspace_write(&state, caller_principal, sanitized).await
                }
                Method::WorkspaceExec => {
                    handle_workspace_exec(&state, caller_principal, sanitized).await
                }
                Method::UseSsh => {
                    handle_use_ssh(
                        &state,
                        caller_principal,
                        CallOrigin::PeerForwarded,
                        sanitized,
                    )
                    .await
                }
                Method::UseHttp => {
                    handle_use_http(
                        &state,
                        caller_principal,
                        CallOrigin::PeerForwarded,
                        sanitized,
                    )
                    .await
                }
                Method::UseTransfer => {
                    handle_use_transfer(
                        &state,
                        caller_principal,
                        CallOrigin::PeerForwarded,
                        sanitized,
                    )
                    .await
                }
                _ => Err(RpcError::permission_denied(format!(
                    "method '{method}' is not allowed over {transport_name} peer transport"
                ))),
            };
            match res {
                Ok(v) => crate::peer::PeerWireResponse::success(v),
                Err(e) => crate::peer::PeerWireResponse::failure(e),
            }
        }
        crate::peer::PeerWireRequest::PeerTransferUploadInit {
            recursive,
            remote_path,
            expected_bytes,
            caller_principal,
            ..
        } => {
            if caller_principal != Principal::Human {
                let _ = audit_append(
                    &paths,
                    &AuditEvent::new(
                        caller_principal.as_str(),
                        &format!("{transport_name}-peer-transfer:put"),
                    )
                    .with_host(&from_machine_id)
                    .with_result("permission_denied")
                    .with_error_code("permission_denied"),
                );
                return crate::peer::PeerWireResponse::failure(RpcError::permission_denied(
                    "peer.transfer is strictly human-only",
                ));
            }
            ensure_online_master(&state).await;
            let master = {
                let mut st = state.lock().await;
                st.keys.effective_master()
            };
            let Some(master) = master else {
                return crate::peer::PeerWireResponse::failure(RpcError::locked());
            };
            let policy = match Policy::load_verified(&paths, &master) {
                Ok(pol) => pol,
                Err(e) => return crate::peer::PeerWireResponse::failure(RpcError::from_core(&e)),
            };
            let res = crate::peer_transfer::handle_upload_init(
                &paths,
                &peer_transfers,
                &from_machine_id,
                recursive,
                &remote_path,
                expected_bytes,
                policy.transfer.max_bytes_human,
            )
            .await;
            let mut ev = AuditEvent::new("human", "peer.transfer.recv_init")
                .with_host(&from_machine_id)
                .with_remote_path(&remote_path);
            match &res {
                Ok(_) => ev = ev.with_result("ok"),
                Err(err) => ev = ev.with_result("error").with_error_code(err.code.as_str()),
            }
            let _ = audit_append(&paths, &ev);
            match res {
                Ok(v) => crate::peer::PeerWireResponse::success(v),
                Err(e) => crate::peer::PeerWireResponse::failure(e),
            }
        }
        crate::peer::PeerWireRequest::PeerTransferUploadChunk {
            transfer_id,
            chunk_b64,
            offset,
            caller_principal,
        } => {
            if caller_principal != Principal::Human {
                return crate::peer::PeerWireResponse::failure(RpcError::permission_denied(
                    "peer.transfer is strictly human-only",
                ));
            }
            ensure_online_master(&state).await;
            if !state.lock().await.keys.is_unlocked() {
                return crate::peer::PeerWireResponse::failure(RpcError::locked());
            }
            match crate::peer_transfer::handle_upload_chunk(
                &peer_transfers,
                &from_machine_id,
                &transfer_id,
                &chunk_b64,
                offset,
            )
            .await
            {
                Ok(v) => crate::peer::PeerWireResponse::success(v),
                Err(e) => crate::peer::PeerWireResponse::failure(e),
            }
        }
        crate::peer::PeerWireRequest::PeerTransferUploadFinish {
            transfer_id,
            sha256,
            mode,
            caller_principal,
        } => {
            if caller_principal != Principal::Human {
                return crate::peer::PeerWireResponse::failure(RpcError::permission_denied(
                    "peer.transfer is strictly human-only",
                ));
            }
            ensure_online_master(&state).await;
            if !state.lock().await.keys.is_unlocked() {
                return crate::peer::PeerWireResponse::failure(RpcError::locked());
            }
            let res = crate::peer_transfer::handle_upload_finish(
                &paths,
                &peer_transfers,
                &from_machine_id,
                &transfer_id,
                &sha256,
                mode,
            )
            .await;
            let mut ev =
                AuditEvent::new("human", "peer.transfer.recv_finish").with_host(&from_machine_id);
            match &res {
                Ok(_) => ev = ev.with_result("ok"),
                Err(err) => ev = ev.with_result("error").with_error_code(err.code.as_str()),
            }
            let _ = audit_append(&paths, &ev);
            match res {
                Ok(v) => crate::peer::PeerWireResponse::success(v),
                Err(e) => crate::peer::PeerWireResponse::failure(e),
            }
        }
        crate::peer::PeerWireRequest::PeerTransferDownloadInit {
            recursive,
            remote_path,
            caller_principal,
            ..
        } => {
            if caller_principal != Principal::Human {
                let _ = audit_append(
                    &paths,
                    &AuditEvent::new(
                        caller_principal.as_str(),
                        &format!("{transport_name}-peer-transfer:get"),
                    )
                    .with_host(&from_machine_id)
                    .with_result("permission_denied")
                    .with_error_code("permission_denied"),
                );
                return crate::peer::PeerWireResponse::failure(RpcError::permission_denied(
                    "peer.transfer is strictly human-only",
                ));
            }
            ensure_online_master(&state).await;
            let master = {
                let mut st = state.lock().await;
                st.keys.effective_master()
            };
            let Some(master) = master else {
                return crate::peer::PeerWireResponse::failure(RpcError::locked());
            };
            let policy = match Policy::load_verified(&paths, &master) {
                Ok(pol) => pol,
                Err(e) => return crate::peer::PeerWireResponse::failure(RpcError::from_core(&e)),
            };
            let res = crate::peer_transfer::handle_download_init(
                &paths,
                &peer_transfers,
                &from_machine_id,
                recursive,
                &remote_path,
                policy.transfer.max_bytes_human,
            )
            .await;
            let mut ev = AuditEvent::new("human", "peer.transfer.send_init")
                .with_host(&from_machine_id)
                .with_remote_path(&remote_path);
            match &res {
                Ok(_) => ev = ev.with_result("ok"),
                Err(err) => ev = ev.with_result("error").with_error_code(err.code.as_str()),
            }
            let _ = audit_append(&paths, &ev);
            match res {
                Ok(v) => crate::peer::PeerWireResponse::success(v),
                Err(e) => crate::peer::PeerWireResponse::failure(e),
            }
        }
        crate::peer::PeerWireRequest::PeerTransferDownloadChunk {
            transfer_id,
            offset,
            max_bytes,
            caller_principal,
        } => {
            if caller_principal != Principal::Human {
                return crate::peer::PeerWireResponse::failure(RpcError::permission_denied(
                    "peer.transfer is strictly human-only",
                ));
            }
            ensure_online_master(&state).await;
            if !state.lock().await.keys.is_unlocked() {
                return crate::peer::PeerWireResponse::failure(RpcError::locked());
            }
            match crate::peer_transfer::handle_download_chunk(
                &peer_transfers,
                &from_machine_id,
                &transfer_id,
                offset,
                max_bytes,
            )
            .await
            {
                Ok(v) => crate::peer::PeerWireResponse::success(v),
                Err(e) => crate::peer::PeerWireResponse::failure(e),
            }
        }
        crate::peer::PeerWireRequest::PeerTransferAbort {
            transfer_id,
            caller_principal,
        } => {
            if caller_principal != Principal::Human {
                return crate::peer::PeerWireResponse::failure(RpcError::permission_denied(
                    "peer.transfer is strictly human-only",
                ));
            }
            match crate::peer_transfer::handle_abort(
                &peer_transfers,
                &from_machine_id,
                &transfer_id,
            )
            .await
            {
                Ok(v) => crate::peer::PeerWireResponse::success(v),
                Err(e) => crate::peer::PeerWireResponse::failure(e),
            }
        }
        crate::peer::PeerWireRequest::SyncExchange {
            sealed_bundle_b64, ..
        } => {
            match crate::peer::handle_sync_exchange_local(
                &paths,
                &sealed_bundle_b64,
                Some(&from_machine_id),
            ) {
                Ok(res) => {
                    crate::peer::PeerWireResponse::success(serde_json::to_value(res).unwrap())
                }
                Err(e) => crate::peer::PeerWireResponse::failure(e),
            }
        }
        crate::peer::PeerWireRequest::TransferStagePrepare {
            recursive,
            file_name,
        } => match crate::peer::handle_stage_prepare(&paths, recursive, file_name.as_deref()) {
            Ok(res) => crate::peer::PeerWireResponse::success(res),
            Err(e) => crate::peer::PeerWireResponse::failure(e),
        },
        crate::peer::PeerWireRequest::TransferStagePutChunk {
            stage_id,
            file_name,
            chunk_b64,
            append,
        } => match crate::peer::handle_stage_put_chunk(
            &paths, &stage_id, &file_name, &chunk_b64, append,
        ) {
            Ok(res) => crate::peer::PeerWireResponse::success(res),
            Err(e) => crate::peer::PeerWireResponse::failure(e),
        },
        crate::peer::PeerWireRequest::TransferStageGetChunk {
            stage_id,
            file_name,
            offset,
            max_bytes,
        } => match crate::peer::handle_stage_get_chunk(
            &paths, &stage_id, &file_name, offset, max_bytes,
        ) {
            Ok(res) => crate::peer::PeerWireResponse::success(res),
            Err(e) => crate::peer::PeerWireResponse::failure(e),
        },
        crate::peer::PeerWireRequest::TransferStageCleanup { stage_id } => {
            match crate::peer::handle_stage_cleanup(&paths, &stage_id) {
                Ok(res) => crate::peer::PeerWireResponse::success(res),
                Err(e) => crate::peer::PeerWireResponse::failure(e),
            }
        }
        crate::peer::PeerWireRequest::Sealed { .. } => {
            crate::peer::PeerWireResponse::failure(RpcError::invalid_params(format!(
                "nested sealed peer request is not allowed inside {transport_name} E2EE session"
            )))
        }
    }
}

pub async fn run_foreground(paths: SmPaths) -> anyhow::Result<()> {
    let _ = sm_core::session::Session::purge_legacy_file(&paths);
    ensure_tokens(&paths)?;
    private_fs().ensure_private_dir(&paths.runtime_dir())?;
    crate::peer::sweep_expired_transfer_stages(&paths);
    let _daemon_lock = process_control().acquire_singleton(&paths.daemon_lock_file())?;
    let executable = process_control().current_executable_identity()?;
    let build_id = executable.fingerprint.clone();

    let transport = local_rpc_transport();
    let sock = paths.socket_path();
    if sock.exists() {
        // Only treat a socket as an existing sm daemon after validating the
        // peer identity.  A same-user socket owned by another executable is
        // stale for this daemon and must not be trusted.
        match transport.probe(&sock) {
            Ok(identity) if validate_server_identity(&identity, &executable).is_ok() => {
                anyhow::bail!("daemon already running (socket {})", sock.display());
            }
            Ok(_) | Err(_) => {
                let _ = transport.remove(&sock);
            }
        }
    }

    let mut listener: RpcListener = transport
        .bind(&sock)
        .with_context(|| format!("bind {}", sock.display()))?;

    // pid file
    private_fs().atomic_write_private(
        &paths.pid_file(),
        format!("{}\n", std::process::id()).as_bytes(),
    )?;

    tracing::info!(socket = %sock.display(), "sm daemon listening");

    let state = Arc::new(Mutex::new(DaemonState::new(paths.clone(), build_id)));
    let auto_sync_controller = {
        let st = state.lock().await;
        st.auto_sync.clone()
    };
    let _auto_sync_worker = AbortOnDrop(spawn_auto_sync_worker(
        Arc::clone(&state),
        auto_sync_controller,
    ));
    let _expired_sweep_worker = AbortOnDrop(spawn_expired_sweep_worker(Arc::clone(&state)));
    let _offline_expiry_worker = AbortOnDrop(spawn_offline_expiry_worker(Arc::clone(&state)));
    // Fetch online share from Hub (using hub_token sealed in device_capsule online_slot)
    // and start Hub reverse tunnel + LAN encrypted discovery/TCP server.
    ensure_online_master(&state).await;
    refresh_hub_tunnel_if_configured(&state).await;
    refresh_lan_service_if_configured(&state).await;

    loop {
        let stream = transport.accept(&mut listener).await?;
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, state).await {
                tracing::debug!("connection closed: {e:#}");
            }
        });
    }
}

async fn handle_connection(
    stream: RpcStream,
    state: Arc<Mutex<DaemonState>>,
) -> anyhow::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut principal: Option<Principal> = None;
    let mut origin = CallOrigin::LocalRpc;

    loop {
        let mut line = Zeroizing::new(String::new());
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let req: JsonRpcRequest = match serde_json::from_str(line.trim()) {
            Ok(r) => r,
            Err(e) => {
                let resp = JsonRpcResponse::failure(
                    serde_json::Value::Null,
                    &RpcError::invalid_params(format!("bad request: {e}")),
                );
                write_resp(reader.get_mut(), &resp).await?;
                continue;
            }
        };

        let resp = dispatch(&state, &mut principal, &mut origin, req).await;
        write_resp(reader.get_mut(), &resp).await?;
    }
    Ok(())
}

async fn write_resp(stream: &mut RpcStream, resp: &JsonRpcResponse) -> anyhow::Result<()> {
    let mut s = Zeroizing::new(serde_json::to_string(resp)?);
    s.push('\n');
    stream.write_all(s.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

async fn dispatch(
    state: &Arc<Mutex<DaemonState>>,
    principal: &mut Option<Principal>,
    origin: &mut CallOrigin,
    mut req: JsonRpcRequest,
) -> JsonRpcResponse {
    let id = req.id.clone();

    // hello establishes principal and trusted call origin
    if req.method == "rpc.hello" {
        let params = std::mem::take(&mut req.params);
        return match handle_hello(state, principal, origin, params).await {
            Ok(v) => JsonRpcResponse::success(id, v),
            Err(e) => JsonRpcResponse::failure(id, &e),
        };
    }

    let method_str = req.method.as_str();

    let Some(p) = *principal else {
        return JsonRpcResponse::failure(id, &RpcError::unauthorized("call rpc.hello first"));
    };

    let Some(method) = Method::parse(method_str) else {
        return JsonRpcResponse::failure(id, &RpcError::method_not_found(method_str));
    };

    if !allowed(p, method) {
        return JsonRpcResponse::failure(
            id,
            &RpcError::permission_denied(format!(
                "principal '{}' is not allowed to call '{method_str}'",
                p.as_str()
            )),
        );
    }

    let params = std::mem::take(&mut req.params);
    match handle_method(state, p, *origin, method, params).await {
        Ok(v) => JsonRpcResponse::success(id, v),
        Err(e) => JsonRpcResponse::failure(id, &e),
    }
}

async fn handle_hello(
    state: &Arc<Mutex<DaemonState>>,
    principal: &mut Option<Principal>,
    origin: &mut CallOrigin,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let mut auth: AuthParams = serde_json::from_value(params)
        .map_err(|e| RpcError::invalid_params(format!("auth params: {e}")))?;
    let st = state.lock().await;
    let valid = verify_token(&st.paths, auth.principal, &auth.token);
    auth.token.zeroize();
    if !valid {
        auth.peer_forward_token.zeroize();
        return Err(RpcError::unauthorized("invalid token for principal"));
    }
    let resolved_origin = if let Some(pft) = auth.peer_forward_token.take() {
        let mut pft = Zeroizing::new(pft);
        let ok = auth.principal == Principal::Agent && verify_peer_forward_token(&st.paths, &pft);
        pft.zeroize();
        if !ok {
            return Err(RpcError::unauthorized("invalid peer_forward_token"));
        }
        CallOrigin::PeerForwarded
    } else {
        CallOrigin::LocalRpc
    };
    *principal = Some(auth.principal);
    *origin = resolved_origin;
    let result = HelloResult {
        principal: auth.principal,
        ok: true,
        server: Some(DAEMON_API_ID.into()),
        build_id: Some(st.build_id.clone()),
    };
    Ok(serde_json::to_value(result).unwrap())
}

async fn handle_method(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    origin: CallOrigin,
    method: Method,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    match method {
        Method::RpcHello => unreachable!(),
        Method::SessionUnlock => {
            {
                let mut st = state.lock().await;
                if st.keys.revoked {
                    return Err(RpcError::permission_denied(
                        "this machine has been revoked by the cluster Hub",
                    ));
                }
                st.keys.paused_online = false;
            }
            ensure_online_master(state).await;
            refresh_hub_tunnel_if_configured(state).await;
            let unlocked = state.lock().await.keys.is_unlocked();
            if !unlocked {
                return Err(RpcError::new(
                    RpcErrorCode::Locked,
                    "online Hub share unavailable; for offline access run 'sm offline-unlock --ttl 2h'",
                ));
            }
            Ok(serde_json::to_value(OkResult { ok: true }).unwrap())
        }
        Method::SessionOfflineUnlock => {
            let mut p: OfflineUnlockParams = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            if p.ttl_ms == 0 || p.ttl_ms > MAX_OFFLINE_UNLOCK_TTL_MS {
                p.root_password.zeroize();
                return Err(RpcError::invalid_params(
                    "offline unlock ttl must be between 1ms and 24h",
                ));
            }
            let paths = state.lock().await.paths.clone();
            LocalBackoff::check_allowed(&paths).map_err(|e| RpcError::from_core(&e))?;

            let capsule = DeviceCapsule::load(&paths).map_err(|e| {
                RpcError::new(
                    RpcErrorCode::UnlockFailed,
                    format!("device_capsule.json unavailable: {e}"),
                )
            })?;
            let k_keychain = DeviceKeystore::get(&capsule.machine_id).map_err(|e| {
                RpcError::new(
                    RpcErrorCode::UnlockFailed,
                    format!("device key unavailable in local keystore: {e}"),
                )
            })?;
            let emergency = match capsule.unlock_emergency(&p.root_password, &k_keychain) {
                Ok(em) => {
                    let _ = LocalBackoff::record_success(&paths);
                    em
                }
                Err(_) => {
                    let _ = LocalBackoff::record_failure(&paths);
                    p.root_password.zeroize();
                    return Err(RpcError::new(
                        RpcErrorCode::UnlockFailed,
                        "unlock failed: wrong root password or missing device key",
                    ));
                }
            };
            p.root_password.zeroize();
            let master = emergency.master_key().map_err(|e| RpcError::from_core(&e))?;
            let expires_at = Instant::now() + Duration::from_millis(p.ttl_ms);
            {
                let mut st = state.lock().await;
                st.keys.offline_unlock = Some(OfflineUnlockState { master, expires_at });
            }
            refresh_hub_tunnel_if_configured(state).await;
            Ok(serde_json::to_value(OkResult { ok: true }).unwrap())
        }
        Method::SessionLock => {
            {
                let mut st = state.lock().await;
                st.keys.lock_all();
            }
            stop_hub_tunnel(state).await;
            Ok(serde_json::to_value(OkResult { ok: true }).unwrap())
        }
        Method::SessionStatus => {
            ensure_online_master(state).await;
            let mut st = state.lock().await;
            let unlocked = st.keys.is_unlocked();
            let ttl_seconds = st.keys.offline_ttl_seconds();
            let vs = st.vault.status(unlocked);
            let result = SessionStatusResult {
                unlocked: vs.unlocked,
                ttl_seconds,
                principal,
                initialized: vs.initialized,
                home: vs.home,
                entry_count: vs.entry_count,
            };
            Ok(serde_json::to_value(result).unwrap())
        }
        Method::SecretList => {
            ensure_online_master(state).await;
            let mut st = state.lock().await;
            let entries = st.vault.list().map_err(|e| RpcError::from_core(&e))?;
            let known_secrets = description_secrets(&mut st, entries.iter().any(|e| e.description.is_some()));
            drop(st);
            let list_entries = entries
                .iter()
                .map(|m| {
                    let mut item = SecretListEntry::from(m);
                    item.description = redact_optional_str(item.description, &known_secrets);
                    item
                })
                .collect();
            drop(known_secrets);
            let result = SecretListResult {
                entries: list_entries,
            };
            Ok(serde_json::to_value(result).unwrap())
        }
        Method::SecretDescribe => {
            ensure_online_master(state).await;
            let mut st = state.lock().await;
            let p: NameParams = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let meta = st
                .vault
                .describe(&p.name)
                .map_err(|e| RpcError::from_core(&e))?;
            let known_secrets = description_secrets(&mut st, meta.description.is_some());
            drop(st);
            let mut res = SecretDescribeResult::from(&meta);
            res.description = redact_optional_str(res.description, &known_secrets);
            drop(known_secrets);
            Ok(serde_json::to_value(res).unwrap())
        }
        Method::SecretGet => Err(RpcError::permission_denied(
            "plaintext secret retrieval via daemon RPC is disabled; run 'sm get <name>' interactively in a TTY",
        )),
        Method::SecretSet => {
            ensure_online_master(state).await;
            let (result, should_sync) = {
                let mut st = state.lock().await;
                let master = st.keys.effective_master().ok_or_else(RpcError::locked)?;
                let mut p: SecretSetParams = serde_json::from_value(params)
                    .map_err(|e| RpcError::invalid_params(e.to_string()))?;
                let expires_patch = resolve_expires_at_patch(p.ttl_ms, p.persist)
                    .map_err(|e| RpcError::from_core(&e))?;
                let desc_patch = p.description.clone().map(Some);
                let prev_scope = st.vault.entry_scope(&p.name);
                let value = std::mem::take(&mut p.value);
                let meta = st
                    .vault
                    .set_entry_with_options_and_master(
                        &master,
                        &p.name,
                        p.kind,
                        value,
                        desc_patch,
                        p.scope,
                        expires_patch,
                    )
                    .map_err(|e| RpcError::from_core(&e))?;
                let should_sync =
                    prev_scope == Some(SyncScope::Cluster) || meta.scope == SyncScope::Cluster;
                (
                    SecretSetResult {
                        name: meta.name,
                        kind: meta.kind,
                        id: meta.id,
                        scope: meta.scope,
                        expires_at: meta.expires_at.map(|t| t.to_rfc3339()),
                    },
                    should_sync,
                )
            };
            refresh_hub_tunnel_if_configured(state).await;
            if should_sync {
                trigger_auto_sync_if_enabled(state).await;
            }
            Ok(serde_json::to_value(result).unwrap())
        }
        Method::SecretDelete => {
            ensure_online_master(state).await;
            let should_sync = {
                let mut st = state.lock().await;
                let master = st.keys.effective_master().ok_or_else(RpcError::locked)?;
                let p: NameParams = serde_json::from_value(params)
                    .map_err(|e| RpcError::invalid_params(e.to_string()))?;
                let prev_scope = st.vault.entry_scope(&p.name);
                st.vault
                    .rm_with_master(&master, &p.name)
                    .map_err(|e| RpcError::from_core(&e))?;
                prev_scope == Some(SyncScope::Cluster)
            };
            refresh_hub_tunnel_if_configured(state).await;
            if should_sync {
                trigger_auto_sync_if_enabled(state).await;
            }
            Ok(serde_json::to_value(OkResult { ok: true }).unwrap())
        }
        Method::ProfileList => {
            ensure_online_master(state).await;
            let mut st = state.lock().await;
            let p: ProfileListParams =
                serde_json::from_value(params).unwrap_or(ProfileListParams { action: None });
            let filter = match p.action.as_deref() {
                None | Some("") => None,
                Some(a) => Some(
                    ProfileAction::parse(a)
                        .ok_or_else(|| RpcError::invalid_params(format!("unknown action: {a}")))?,
                ),
            };
            let store = ProfileStore::new(st.paths.clone());
            let profiles = store.list(filter).map_err(|e| RpcError::from_core(&e))?;
            let known_secrets = description_secrets(&mut st, profiles.iter().any(|p| p.description().is_some()));
            drop(st);
            let items = profiles
                .iter()
                .map(|prof| {
                    let mut item = ProfileListItem::from(prof);
                    item.description = redact_optional_str(item.description, &known_secrets);
                    item
                })
                .collect();
            drop(known_secrets);
            let result = ProfileListResult { profiles: items };
            Ok(serde_json::to_value(result).unwrap())
        }
        Method::ProfileGet => {
            ensure_online_master(state).await;
            let mut st = state.lock().await;
            let p: NameParams = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let store = ProfileStore::new(st.paths.clone());
            let mut profile = store.get(&p.name).map_err(|e| match e {
                sm_core::Error::NotFound(n) => RpcError::not_found(n),
                other => RpcError::from_core(&other),
            })?;
            let known_secrets = description_secrets(&mut st, profile.description().is_some());
            drop(st);
            redact_profile_description(&mut profile, &known_secrets);
            drop(known_secrets);
            // Never expands $secret refs — agent-safe package of non-sensitive config + refs.
            Ok(serde_json::to_value(ProfileGetResult { profile }).unwrap())
        }
        Method::ProfileSet => {
            let (result, should_sync) = {
                let st = state.lock().await;
                let p: ProfileSetParams = serde_json::from_value(params)
                    .map_err(|e| RpcError::invalid_params(e.to_string()))?;
                let expires_patch = resolve_expires_at_patch(p.ttl_ms, p.persist)
                    .map_err(|e| RpcError::from_core(&e))?;
                let store = ProfileStore::new(st.paths.clone());
                let prev_scope = store.profile_scope(&p.name);
                let action = p
                    .action
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("ssh");
                let res = match action {
                    "ssh" => {
                        let host = p.host.filter(|s| !s.is_empty()).ok_or_else(|| {
                            RpcError::invalid_params("host is required for ssh profile")
                        })?;
                        let user = p.user.filter(|s| !s.is_empty()).ok_or_else(|| {
                            RpcError::invalid_params("user is required for ssh profile")
                        })?;
                        let auth = p.auth.ok_or_else(|| {
                            RpcError::invalid_params("auth is required for ssh profile")
                        })?;
                        let port = p.port.unwrap_or(22);
                        let profile = store
                            .set_ssh(SshProfileInput {
                                name: p.name,
                                host,
                                port,
                                user,
                                auth,
                                jumps: p.jumps,
                                options: p.options,
                                description: p.description,
                                via_machine: p.via_machine,
                                scope: p.scope,
                                expires_at: expires_patch,
                            })
                            .map_err(|e| RpcError::from_core(&e))?;
                        ProfileSetResult {
                            name: profile.name,
                            id: profile.id,
                            action: profile.action.as_str().into(),
                            scope: profile.scope,
                            expires_at: profile.expires_at.map(|t| t.to_rfc3339()),
                        }
                    }
                    "config" => {
                        let data = p.data.ok_or_else(|| {
                            RpcError::invalid_params(
                                "data is required for config profile (JSON object with optional {\"$secret\":\"name\"} leaves)",
                            )
                        })?;
                        let profile = store
                            .set_config(ConfigProfileInput {
                                name: p.name,
                                data,
                                labels: p.labels,
                                description: p.description,
                                via_machine: p.via_machine,
                                scope: p.scope,
                                expires_at: expires_patch,
                            })
                            .map_err(|e| RpcError::from_core(&e))?;
                        ProfileSetResult {
                            name: profile.name,
                            id: profile.id,
                            action: profile.action.as_str().into(),
                            scope: profile.scope,
                            expires_at: profile.expires_at.map(|t| t.to_rfc3339()),
                        }
                    }
                    other => {
                        return Err(RpcError::invalid_params(format!(
                            "unknown profile action '{other}' (expected ssh|config)"
                        )));
                    }
                };
                let should_sync =
                    prev_scope == Some(SyncScope::Cluster) || res.scope == SyncScope::Cluster;
                (res, should_sync)
            };
            if should_sync {
                trigger_auto_sync_if_enabled(state).await;
            }
            Ok(serde_json::to_value(result).unwrap())
        }
        Method::ProfileClone => {
            let (result, should_sync) = {
                let st = state.lock().await;
                let p: ProfileCloneParams = serde_json::from_value(params)
                    .map_err(|e| RpcError::invalid_params(e.to_string()))?;
                let store = ProfileStore::new(st.paths.clone());
                let source = store.get_ssh(&p.source).map_err(|e| match e {
                    sm_core::Error::NotFound(n) => RpcError::not_found(n),
                    other => RpcError::from_core(&other),
                })?;
                let prev_scope = store.profile_scope(&p.name);
                let profile = store
                    .set_ssh(SshProfileInput {
                        name: p.name,
                        host: p.host.filter(|v| !v.is_empty()).unwrap_or(source.host),
                        port: p.port.unwrap_or(source.port),
                        user: p.user.filter(|v| !v.is_empty()).unwrap_or(source.user),
                        auth: source.auth,
                        jumps: source.jumps,
                        options: source.options,
                        description: source.description,
                        via_machine: source.via_machine,
                        scope: Some(source.scope),
                        expires_at: Some(source.expires_at),
                    })
                    .map_err(|e| RpcError::from_core(&e))?;
                let should_sync =
                    prev_scope == Some(SyncScope::Cluster) || profile.scope == SyncScope::Cluster;
                (
                    ProfileSetResult {
                        name: profile.name,
                        id: profile.id,
                        action: profile.action.as_str().into(),
                        scope: profile.scope,
                        expires_at: profile.expires_at.map(|t| t.to_rfc3339()),
                    },
                    should_sync,
                )
            };
            if should_sync {
                trigger_auto_sync_if_enabled(state).await;
            }
            Ok(serde_json::to_value(result).unwrap())
        }
        Method::ProfileDelete => {
            let should_sync = {
                let st = state.lock().await;
                let p: NameParams = serde_json::from_value(params)
                    .map_err(|e| RpcError::invalid_params(e.to_string()))?;
                let store = ProfileStore::new(st.paths.clone());
                let prev_scope = store.profile_scope(&p.name);
                store.delete(&p.name).map_err(|e| match e {
                    sm_core::Error::NotFound(n) => RpcError::not_found(n),
                    other => RpcError::from_core(&other),
                })?;
                prev_scope == Some(SyncScope::Cluster)
            };
            if should_sync {
                trigger_auto_sync_if_enabled(state).await;
            }
            Ok(serde_json::to_value(OkResult { ok: true }).unwrap())
        }
        Method::UseRun => handle_use_run(state, principal, params).await,
        Method::UseSsh => handle_use_ssh(state, principal, origin, params).await,
        Method::UseHttp => handle_use_http(state, principal, origin, params).await,
        Method::UseTransfer => handle_use_transfer(state, principal, origin, params).await,
        Method::PeerExec => handle_peer_exec(state, principal, params).await,
        Method::PeerTransfer => handle_peer_transfer(state, principal, params).await,
        Method::MachineList => handle_machine_list(state).await,
        Method::MachineInit => handle_machine_init(state, params).await,
        Method::MachineSet => handle_machine_set(state, params).await,
        Method::MachineDelete => handle_machine_delete(state, params).await,
        Method::MachineInvite => handle_machine_invite(state, params).await,
        Method::WorkspaceList => handle_workspace_list(state, principal, params).await,
        Method::WorkspaceAdd => handle_workspace_add(state, principal, params).await,
        Method::WorkspaceRemove => handle_workspace_remove(state, principal, params).await,
        Method::WorkspaceLs => handle_workspace_ls(state, principal, params).await,
        Method::WorkspaceSearch => handle_workspace_search(state, principal, params).await,
        Method::WorkspaceRead => handle_workspace_read(state, principal, params).await,
        Method::WorkspaceEdit => handle_workspace_edit(state, principal, params).await,
        Method::WorkspaceWrite => handle_workspace_write(state, principal, params).await,
        Method::WorkspaceExec => handle_workspace_exec(state, principal, params).await,
        Method::SyncRun => handle_sync_run(state, principal, params).await,
        Method::SyncStatus => handle_sync_status(state).await,
        Method::HubOnline => handle_hub_online(state).await,
    }
}

async fn handle_use_run(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p: UseRunParams =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;

    if p.argv.is_empty() {
        return Err(RpcError::invalid_params("argv must not be empty"));
    }
    let mut env_names = std::collections::HashSet::new();
    let mut secret_refs = Vec::new();
    for b in p.with_secrets.iter().chain(&p.with_files) {
        if b.as_env.is_empty() || b.as_env.contains(['=', '\0']) {
            return Err(RpcError::invalid_params("invalid as_env name"));
        }
        if !env_names.insert(&b.as_env) {
            return Err(RpcError::invalid_params("duplicate as_env name"));
        }
        secret_refs.push(b.secret.as_str());
    }
    if let Some(name) = p.stdin_secret.as_deref() {
        secret_refs.push(name);
    }
    if secret_refs.iter().any(|name| name.is_empty()) {
        return Err(RpcError::invalid_params("empty secret name"));
    }

    // Resolve secrets + verified policy under lock, then drop lock before exec.
    ensure_online_master(state).await;
    let argv0_name = sm_core::policy::binary_name(&p.argv[0]);
    let (values, paths) = {
        let mut st = state.lock().await;
        let master = st.keys.effective_master().ok_or_else(RpcError::locked)?;

        Policy::load_verified(&st.paths, &master).map_err(|e| {
            let _ = audit_append(
                &st.paths,
                &AuditEvent::new(principal.as_str(), "use.run")
                    .with_secret_refs(secret_refs.iter().copied())
                    .with_argv0(argv0_name.clone())
                    .with_result("policy_denied")
                    .with_error_code("policy_denied"),
            );
            RpcError::from_core(&e)
        })?;
        let mut values = HashMap::new();
        for &name in &secret_refs {
            if let std::collections::hash_map::Entry::Vacant(entry) = values.entry(name) {
                let payload = st
                    .vault
                    .get_with_master(&master, name)
                    .map_err(|e| RpcError::from_core(&e))?;
                entry.insert(SecretText::from(payload.value()));
            }
        }
        (values, st.paths.clone())
    };

    let mut env = HashMap::new();
    for b in &p.with_secrets {
        env.insert(b.as_env.clone(), values[b.secret.as_str()].clone());
    }
    let stdin = p.stdin_secret.as_deref().map(|name| values[name].clone());
    let mut files = Vec::new();
    let mut secret_values = Vec::new();
    for b in &p.with_files {
        let file = sm_core::platform::write_private_temp(
            &paths.runtime_dir(),
            "run",
            values[b.secret.as_str()].as_bytes(),
        )
        .map_err(|_| RpcError::exec_failed("cannot prepare private input file"))?;
        let path = file
            .path()
            .to_str()
            .ok_or_else(|| RpcError::exec_failed("invalid private input path"))?;
        let path = SecretText::from(path);
        env.insert(b.as_env.clone(), path.clone());
        secret_values.push(path);
        files.push(file);
    }
    secret_values.extend(values.into_values());

    let output = run_command(RunSpec {
        argv: p.argv,
        env,
        stdin,
        cwd: p.cwd.map(PathBuf::from),
        timeout_ms: p.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS),
        max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
    })
    .await
    .map_err(|e| {
        let (clean, _) = redact_str(&e.to_string(), &secret_values);
        RpcError::exec_failed(clean)
    })?;

    drop(files);
    let redact_stream = |bytes: &[u8]| {
        // Timeout or truncation can split a credential, defeating exact matching.
        if output.timed_out && !secret_values.is_empty() && !bytes.is_empty() {
            return (sm_actions::REDACTED.to_owned(), true);
        }
        if bytes.len() >= DEFAULT_MAX_OUTPUT_BYTES && !secret_values.is_empty() {
            return (
                format!("{} (output limit reached)", sm_actions::REDACTED),
                true,
            );
        }
        redact_bytes(bytes, &secret_values)
    };
    let (stdout, r1) = redact_stream(&output.stdout);
    let (stderr, r2) = redact_stream(&output.stderr);
    let redacted = r1 || r2;

    // Drop secret material from this scope ASAP (values only used for redaction above).
    drop(secret_values);

    let exit_code = output.exit_code;
    let result_tag = if output.timed_out {
        "timeout"
    } else if exit_code == Some(0) {
        "ok"
    } else {
        "error"
    };

    let _ = audit_append(
        &paths,
        &AuditEvent::new(principal.as_str(), "use.run")
            .with_secret_refs(secret_refs)
            .with_argv0(argv0_name)
            .with_exit_code(exit_code)
            .with_result(result_tag),
    );

    let result = UseRunResult {
        exit_code,
        stdout,
        stderr,
        redacted,
        timed_out: output.timed_out,
    };
    Ok(serde_json::to_value(result).unwrap())
}

fn profile_auth_to_use(auth: &ProfileAuth) -> UseSshAuth {
    match auth {
        ProfileAuth::Password { secret } => UseSshAuth::Password {
            secret: secret.clone(),
        },
        ProfileAuth::PrivateKey { secret } => UseSshAuth::PrivateKey {
            secret: secret.clone(),
        },
    }
}

fn resolve_auth_material(
    vault: &Vault,
    master: &MasterKey,
    auth: &UseSshAuth,
) -> Result<(SshAuthMaterial, String, SecretText), RpcError> {
    let (secret_name, want_key) = match auth {
        UseSshAuth::Password { secret } => (secret.as_str(), false),
        UseSshAuth::PrivateKey { secret } => (secret.as_str(), true),
    };
    let payload = vault
        .get_with_master(master, secret_name)
        .map_err(|e| RpcError::from_core(&e))?;
    let value = SecretText::from(payload.value());
    let material = if want_key {
        SshAuthMaterial::PrivateKey { pem: value.clone() }
    } else {
        SshAuthMaterial::Password(value.clone())
    };
    Ok((material, secret_name.to_string(), value))
}

async fn handle_use_ssh(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    origin: CallOrigin,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p = parse_use_ssh_params(params)?;
    if origin == CallOrigin::LocalRpc && p.forwarded_via {
        return Err(RpcError::policy_denied(
            "forwarded_via is reserved for authenticated peer forwarding",
        ));
    }
    let is_forwarded = origin == CallOrigin::PeerForwarded;

    if p.allocate_tty == Some(true) {
        return Err(RpcError::invalid_params(
            "allocate_tty is not supported (remote command only)",
        ));
    }

    let (command, stdin) = match (&p.script, p.command.is_empty()) {
        (Some(script), true) if !script.is_empty() => {
            if script.len() > 1024 * 1024 {
                return Err(RpcError::invalid_params(
                    "script exceeds the 1 MiB limit; transfer a script file with use.transfer instead",
                ));
            }
            (
                vec!["sh".into(), "-s".into()],
                Some(script.as_bytes().to_vec()),
            )
        }
        (Some(_), false) => {
            return Err(RpcError::invalid_params(
                "provide either command (a string array) or script (multi-line text), not both",
            ));
        }
        (Some(_), true) => {
            return Err(RpcError::invalid_params("script must not be empty"));
        }
        (None, false) => (p.command.clone(), None),
        (None, true) => {
            return Err(RpcError::invalid_params(
                "command must be a non-empty string array, e.g. [\"cat\", \"/path/to/file\"]. Use script for multi-line shell text",
            ));
        }
    };

    // Check via_machine relay before resolving local credentials.
    let via_relay = {
        let st = state.lock().await;
        let profile_via = match p.profile.as_deref().filter(|s| !s.is_empty()) {
            Some(name) => match ProfileStore::new(st.paths.clone()).get_ssh(name) {
                Ok(prof) => prof.via_machine,
                Err(e @ sm_core::Error::Expired(_)) => return Err(RpcError::from_core(&e)),
                Err(_) => None,
            },
            None => None,
        };
        let target_machine = resolve_via_target(
            &st.paths,
            p.via.as_deref(),
            profile_via.as_deref(),
            is_forwarded,
        )?;
        target_machine.map(|m| (m, st.paths.clone(), Arc::clone(&st.lan_peers)))
    };
    if let Some((target_machine, paths, lan_peers)) = via_relay {
        let mut forwarded = p.clone();
        forwarded.via = None;
        forwarded.forwarded_via = true;
        let timeout_ms = p.timeout_ms.unwrap_or(120_000).saturating_add(10_000);
        let vault_copy = Vault::new(paths.clone());
        let forward_res = crate::peer::call_remote_rpc_auto(
            &paths,
            &vault_copy,
            &target_machine,
            Some(&lan_peers),
            principal,
            "use.ssh",
            serde_json::to_value(&forwarded).unwrap(),
            timeout_ms,
        )
        .await;
        let mut ev = AuditEvent::new(principal.as_str(), "use.ssh")
            .with_jumps([format!("via:{}", target_machine.name)]);
        if let Some(pn) = p.profile.as_deref().filter(|s| !s.is_empty()) {
            ev = ev.with_profile(pn);
        }
        if let Some(h) = p.host.as_deref().filter(|s| !s.is_empty()) {
            ev = ev.with_host(h);
        }
        match &forward_res {
            Ok(_) => ev = ev.with_result("ok"),
            Err(err) => ev = ev.with_result("error").with_error_code(err.code.as_str()),
        }
        let _ = audit_append(&paths, &ev);
        return forward_res;
    }

    ensure_online_master(state).await;
    let (
        target_hop,
        jump_hops,
        profile_name,
        secret_values,
        secret_refs,
        timeout_ms,
        paths,
        strict,
        environment,
        host_for_audit,
        jump_hosts_meta,
    ) = {
        let mut st = state.lock().await;
        let master = st.keys.effective_master().ok_or_else(RpcError::locked)?;

        let (host, port, user, auth, jump_auths, profile_name, strict) =
            if let Some(name) = p.profile.as_ref().filter(|s| !s.is_empty()) {
                let store = ProfileStore::new(st.paths.clone());
                let profile = store.get_ssh(name).map_err(|e| match e {
                    sm_core::Error::NotFound(n) => RpcError::not_found(n),
                    other => RpcError::from_core(&other),
                })?;
                // Merge: ad-hoc jumps (outermost) + profile jumps (inner)
                let mut jump_auths: Vec<(String, u16, String, UseSshAuth)> = Vec::new();
                for j in &p.jumps {
                    jump_auths.push((j.host.clone(), j.port, j.user.clone(), j.auth.clone()));
                }
                for j in &profile.jumps {
                    jump_auths.push((
                        j.host.clone(),
                        j.port,
                        j.user.clone(),
                        profile_auth_to_use(&j.auth),
                    ));
                }
                (
                    profile.host.clone(),
                    profile.port,
                    profile.user.clone(),
                    profile_auth_to_use(&profile.auth),
                    jump_auths,
                    Some(name.clone()),
                    profile.options.strict_host_key_checking.clone(),
                )
            } else {
                let host = p
                    .host
                    .clone()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| RpcError::invalid_params("profile or host required"))?;
                let user = p
                    .user
                    .clone()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| RpcError::invalid_params("user required for ad-hoc ssh"))?;
                let auth = p
                    .auth
                    .clone()
                    .ok_or_else(|| RpcError::invalid_params("auth required for ad-hoc ssh"))?;
                let jump_auths: Vec<(String, u16, String, UseSshAuth)> = p
                    .jumps
                    .iter()
                    .map(|j| (j.host.clone(), j.port, j.user.clone(), j.auth.clone()))
                    .collect();
                (
                    host,
                    p.port.unwrap_or(22),
                    user,
                    auth,
                    jump_auths,
                    None,
                    "accept-new".to_string(),
                )
            };

        validate_ssh_host(&host).map_err(|e| RpcError::invalid_params(format!("host: {e}")))?;
        validate_ssh_user(&user).map_err(|e| RpcError::invalid_params(format!("user: {e}")))?;
        if port == 0 {
            return Err(RpcError::invalid_params("port must be non-zero"));
        }
        validate_strict_host_key_checking(&strict)
            .map_err(|e| RpcError::invalid_params(e.to_string()))?;

        let mut secret_values: Vec<SecretText> = Vec::new();
        let mut secret_refs = Vec::new();
        let mut jump_hops = Vec::with_capacity(jump_auths.len());
        let mut jump_hosts_meta = Vec::with_capacity(jump_auths.len());

        for (i, (jhost, jport, juser, jauth)) in jump_auths.into_iter().enumerate() {
            validate_ssh_host(&jhost)
                .map_err(|e| RpcError::invalid_params(format!("jumps[{i}].host: {e}")))?;
            validate_ssh_user(&juser)
                .map_err(|e| RpcError::invalid_params(format!("jumps[{i}].user: {e}")))?;
            if jport == 0 {
                return Err(RpcError::invalid_params(format!(
                    "jumps[{i}].port must be non-zero"
                )));
            }
            let (material, secret_ref, secret_value) =
                resolve_auth_material(&st.vault, &master, &jauth).map_err(|e| {
                    // Annotate hop without leaking secret.
                    let mut err = RpcError::new(
                        e.code,
                        format!(
                            "failed to resolve auth for jump[{i}] ({juser}@{jhost}): {}",
                            e.message
                        ),
                    );
                    if let Some(data) = e.data {
                        err = err.with_data(data);
                    }
                    err
                })?;
            secret_values.push(secret_value);
            secret_refs.push(secret_ref);
            jump_hosts_meta.push(format!("{juser}@{jhost}:{jport}"));
            jump_hops.push(SshHop {
                host: jhost,
                port: jport,
                user: juser,
                auth: material,
            });
        }

        let (material, secret_ref, secret_value) =
            resolve_auth_material(&st.vault, &master, &auth)?;
        secret_values.push(secret_value);
        secret_refs.push(secret_ref);

        let target_hop = SshHop {
            host: host.clone(),
            port,
            user,
            auth: material,
        };

        let timeout_ms = p.timeout_ms.unwrap_or(120_000);
        let environment = crate::peer::resolve_ssh_environment(&st.paths)?;

        (
            target_hop,
            jump_hops,
            profile_name,
            secret_values,
            secret_refs,
            timeout_ms,
            st.paths.clone(),
            strict,
            environment,
            host,
            jump_hosts_meta,
        )
    };

    let hop_labels: Vec<String> = jump_hops
        .iter()
        .map(hop_label)
        .chain(std::iter::once(hop_label(&target_hop)))
        .collect();

    let spec = SshSpec {
        target: target_hop,
        jumps: jump_hops,
        command,
        stdin,
        timeout_ms,
        max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        environment,
        strict_host_key_checking: strict,
    };

    let output = run_ssh(spec).await.map_err(|e| {
        // Never include secret material; classify if message looks like stage info.
        let (msg, _) = redact_str(&e.to_string(), &secret_values);
        let stage = classify_ssh_failure(&msg, &hop_labels);
        RpcError::exec_failed(if stage == "ssh failed" {
            msg
        } else {
            format!("{stage}: {msg}")
        })
    })?;

    let (stdout, r1) = redact_bytes(&output.stdout, &secret_values);
    let (mut stderr, r2) = redact_bytes(&output.stderr, &secret_values);
    let (host_for_audit, _) = redact_str(&host_for_audit, &secret_values);
    let jump_hosts_meta: Vec<String> = jump_hosts_meta
        .into_iter()
        .map(|j| redact_str(&j, &secret_values).0)
        .collect();
    let redacted = r1 || r2;
    drop(secret_values);

    // If failed, prefix stage hint (no secrets) for operator diagnosis.
    if output.exit_code != Some(0) && !output.timed_out {
        let stage = classify_ssh_failure(&stderr, &hop_labels);
        if !stderr.contains("ssh failed at") && stage != "ssh failed" {
            stderr = format!("{stage}\n{stderr}");
        }
    }

    let exit_code = output.exit_code;
    let result_tag = if output.timed_out {
        "timeout"
    } else if exit_code == Some(0) {
        "ok"
    } else {
        "error"
    };

    let mut ev = AuditEvent::new(principal.as_str(), "use.ssh")
        .with_secret_refs(secret_refs)
        .with_host(host_for_audit)
        .with_jumps(jump_hosts_meta)
        .with_exit_code(exit_code)
        .with_result(result_tag);
    if let Some(pn) = profile_name {
        ev = ev.with_profile(pn);
    }
    let _ = audit_append(&paths, &ev);

    let result = UseSshResult {
        exit_code,
        stdout,
        stderr,
        redacted,
        timed_out: output.timed_out,
    };
    Ok(serde_json::to_value(result).unwrap())
}

fn parse_use_ssh_params(params: serde_json::Value) -> Result<UseSshParams, RpcError> {
    if let Some(command) = params.get("command") {
        let Some(items) = command.as_array() else {
            return Err(RpcError::invalid_params(
                "command must be a string array, e.g. [\"cat\", \"/path/to/file\"]. sm opens the SSH connection itself, so do not pass an ssh command string",
            ));
        };
        if items.iter().any(|item| !item.is_string()) {
            return Err(RpcError::invalid_params(
                "command must contain only strings, e.g. [\"systemctl\", \"status\", \"nginx\"]",
            ));
        }
    }
    if params
        .get("script")
        .is_some_and(|script| !script.is_null() && !script.is_string())
    {
        return Err(RpcError::invalid_params(
            "script must be a string containing a POSIX shell script",
        ));
    }
    serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))
}

fn local_path_size(path: &Path) -> Result<u64, RpcError> {
    let meta = fs::metadata(path)
        .map_err(|e| RpcError::invalid_params(format!("local_path is not accessible: {e}")))?;
    if meta.is_file() {
        return Ok(meta.len());
    }
    if !meta.is_dir() {
        return Err(RpcError::invalid_params(
            "local_path must be a regular file or directory",
        ));
    }
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)
            .map_err(|e| RpcError::invalid_params(format!("cannot read local_path: {e}")))?
        {
            let entry = entry
                .map_err(|e| RpcError::invalid_params(format!("cannot read local_path: {e}")))?;
            let entry_meta = entry
                .metadata()
                .map_err(|e| RpcError::invalid_params(format!("cannot stat local_path: {e}")))?;
            if entry_meta.is_dir() {
                stack.push(entry.path());
            } else if entry_meta.is_file() {
                total = total.saturating_add(entry_meta.len());
            }
        }
    }
    Ok(total)
}

struct StageDirCleanupGuard(Option<(SmPaths, String)>);

impl Drop for StageDirCleanupGuard {
    fn drop(&mut self) {
        if let Some((paths, stage_id)) = self.0.take() {
            crate::peer::remove_stage_dir_best_effort(&paths, &stage_id);
        }
    }
}

/// RAII staging destination for `use.transfer(Get)` ensuring oversized or failed transfers
/// never leave partial or over-limit debris at `local_path`.
struct AtomicGetDest {
    temp_path: PathBuf,
    committed: bool,
}

impl AtomicGetDest {
    fn prepare(local_path: &Path) -> Result<Self, RpcError> {
        let parent = local_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|e| {
            RpcError::invalid_params(format!("cannot create local destination: {e}"))
        })?;
        let mut rand_bytes = [0u8; 12];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut rand_bytes);
        let hex: String = rand_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let temp_path = parent.join(format!(".sm-get-{hex}.tmp"));
        Ok(Self {
            temp_path,
            committed: false,
        })
    }

    fn path(&self) -> &Path {
        &self.temp_path
    }

    fn commit(&mut self, final_path: &Path, recursive: bool) -> Result<(), RpcError> {
        if !self.temp_path.exists() {
            self.committed = true;
            return Ok(());
        }
        if recursive && final_path.is_dir() {
            // Merge downloaded directory contents into existing destination directory.
            move_dir_contents(&self.temp_path, final_path)?;
            let _ = fs::remove_dir_all(&self.temp_path);
        } else {
            fs::rename(&self.temp_path, final_path).map_err(|e| {
                RpcError::exec_failed(format!("commit downloaded transfer destination: {e}"))
            })?;
        }
        self.committed = true;
        Ok(())
    }
}

impl Drop for AtomicGetDest {
    fn drop(&mut self) {
        if !self.committed {
            if let Ok(meta) = fs::symlink_metadata(&self.temp_path) {
                if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                    let _ = fs::remove_dir_all(&self.temp_path);
                } else {
                    let _ = fs::remove_file(&self.temp_path);
                }
            }
        }
    }
}

fn move_dir_contents(src_dir: &Path, dst_dir: &Path) -> Result<(), RpcError> {
    for entry in fs::read_dir(src_dir)
        .map_err(|e| RpcError::exec_failed(format!("read downloaded directory: {e}")))?
    {
        let entry =
            entry.map_err(|e| RpcError::exec_failed(format!("read downloaded entry: {e}")))?;
        let target = dst_dir.join(entry.file_name());
        if target.exists() {
            if target.is_dir() {
                fs::remove_dir_all(&target)
                    .map_err(|e| RpcError::exec_failed(format!("replace destination dir: {e}")))?;
            } else {
                fs::remove_file(&target)
                    .map_err(|e| RpcError::exec_failed(format!("replace destination file: {e}")))?;
            }
        }
        fs::rename(entry.path(), &target)
            .map_err(|e| RpcError::exec_failed(format!("move downloaded entry: {e}")))?;
    }
    Ok(())
}

async fn handle_use_transfer(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    origin: CallOrigin,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p: UseTransferParams =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if origin == CallOrigin::LocalRpc && p.forwarded_via {
        return Err(RpcError::policy_denied(
            "forwarded_via is reserved for authenticated peer forwarding",
        ));
    }
    let is_forwarded = origin == CallOrigin::PeerForwarded;
    if p.remote_path.trim().is_empty() || p.remote_path.chars().any(|c| c.is_control()) {
        return Err(RpcError::invalid_params(
            "remote_path must not be empty or contain control characters",
        ));
    }

    // Check via_machine relay for transfer (path-level secure staging, no file body in RPC).
    let via_relay = {
        let mut st = state.lock().await;
        let profile_via = match p.profile.as_deref().filter(|s| !s.is_empty()) {
            Some(name) => match ProfileStore::new(st.paths.clone()).get_ssh(name) {
                Ok(prof) => prof.via_machine,
                Err(e @ sm_core::Error::Expired(_)) => return Err(RpcError::from_core(&e)),
                Err(_) => None,
            },
            None => None,
        };
        let target_machine = resolve_via_target(
            &st.paths,
            p.via.as_deref(),
            profile_via.as_deref(),
            is_forwarded,
        )?;
        if let Some(machine) = target_machine {
            let master = st.keys.effective_master().ok_or_else(RpcError::locked)?;
            let policy =
                Policy::load_verified(&st.paths, &master).map_err(|e| RpcError::from_core(&e))?;
            let local_path = policy
                .check_transfer_local_path(&p.local_path)
                .map_err(RpcError::policy_denied)?;
            let max_bytes = policy.transfer_max_bytes(principal.to_policy());
            Some((
                machine,
                st.paths.clone(),
                Arc::clone(&st.lan_peers),
                local_path,
                max_bytes,
            ))
        } else {
            None
        }
    };
    if let Some((target_machine, paths, lan_peers, local_path, max_bytes)) = via_relay {
        return handle_use_transfer_via_machine(
            &paths,
            Some(&lan_peers),
            principal,
            &p,
            &target_machine,
            &local_path,
            max_bytes,
        )
        .await;
    }

    ensure_online_master(state).await;
    let (
        target_hop,
        jump_hops,
        profile_name,
        secret_values,
        secret_refs,
        timeout_ms,
        paths,
        strict,
        environment,
        tmp_dir,
        host_for_audit,
        jump_hosts_meta,
        local_path,
        max_bytes,
        forwarded_stage_id,
    ) = {
        let mut st = state.lock().await;
        let master = st.keys.effective_master().ok_or_else(RpcError::locked)?;
        let policy =
            Policy::load_verified(&st.paths, &master).map_err(|e| RpcError::from_core(&e))?;
        let (local_path, forwarded_stage_id) = if is_forwarded {
            let candidate = Path::new(p.local_path.trim());
            if crate::peer::is_inside_transfer_stage(&st.paths, candidate) {
                let (validated, stage_id) =
                    crate::peer::validate_forwarded_stage_path(&st.paths, candidate, p.recursive)?;
                (validated, Some(stage_id))
            } else {
                (
                    policy
                        .check_transfer_local_path(&p.local_path)
                        .map_err(RpcError::policy_denied)?,
                    None,
                )
            }
        } else {
            (
                policy
                    .check_transfer_local_path(&p.local_path)
                    .map_err(RpcError::policy_denied)?,
                None,
            )
        };
        let max_bytes = policy.transfer_max_bytes(principal.to_policy());

        let (host, port, user, auth, jump_auths, profile_name, strict) =
            if let Some(name) = p.profile.as_ref().filter(|s| !s.is_empty()) {
                let store = ProfileStore::new(st.paths.clone());
                let profile = store.get_ssh(name).map_err(|e| match e {
                    sm_core::Error::NotFound(n) => RpcError::not_found(n),
                    other => RpcError::from_core(&other),
                })?;
                let mut jump_auths = Vec::new();
                for jump in &p.jumps {
                    jump_auths.push((
                        jump.host.clone(),
                        jump.port,
                        jump.user.clone(),
                        jump.auth.clone(),
                    ));
                }
                for jump in &profile.jumps {
                    jump_auths.push((
                        jump.host.clone(),
                        jump.port,
                        jump.user.clone(),
                        profile_auth_to_use(&jump.auth),
                    ));
                }
                (
                    profile.host.clone(),
                    profile.port,
                    profile.user.clone(),
                    profile_auth_to_use(&profile.auth),
                    jump_auths,
                    Some(name.clone()),
                    profile.options.strict_host_key_checking.clone(),
                )
            } else {
                let host = p
                    .host
                    .clone()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| RpcError::invalid_params("profile or host required"))?;
                let user =
                    p.user.clone().filter(|s| !s.is_empty()).ok_or_else(|| {
                        RpcError::invalid_params("user required for ad-hoc transfer")
                    })?;
                let auth = p
                    .auth
                    .clone()
                    .ok_or_else(|| RpcError::invalid_params("auth required for ad-hoc transfer"))?;
                let jumps = p
                    .jumps
                    .iter()
                    .map(|jump| {
                        (
                            jump.host.clone(),
                            jump.port,
                            jump.user.clone(),
                            jump.auth.clone(),
                        )
                    })
                    .collect();
                (
                    host,
                    p.port.unwrap_or(22),
                    user,
                    auth,
                    jumps,
                    None,
                    "accept-new".into(),
                )
            };

        validate_ssh_host(&host).map_err(|e| RpcError::invalid_params(format!("host: {e}")))?;
        validate_ssh_user(&user).map_err(|e| RpcError::invalid_params(format!("user: {e}")))?;
        if port == 0 {
            return Err(RpcError::invalid_params("port must be non-zero"));
        }
        validate_strict_host_key_checking(&strict)
            .map_err(|e| RpcError::invalid_params(e.to_string()))?;

        let mut secret_values: Vec<SecretText> = Vec::new();
        let mut secret_refs = Vec::new();
        let mut jump_hops = Vec::with_capacity(jump_auths.len());
        let mut jump_hosts_meta = Vec::with_capacity(jump_auths.len());
        for (i, (host, port, user, auth)) in jump_auths.into_iter().enumerate() {
            validate_ssh_host(&host)
                .map_err(|e| RpcError::invalid_params(format!("jumps[{i}].host: {e}")))?;
            validate_ssh_user(&user)
                .map_err(|e| RpcError::invalid_params(format!("jumps[{i}].user: {e}")))?;
            if port == 0 {
                return Err(RpcError::invalid_params(format!(
                    "jumps[{i}].port must be non-zero"
                )));
            }
            let (material, secret_ref, secret_value) =
                resolve_auth_material(&st.vault, &master, &auth)?;
            secret_values.push(secret_value);
            secret_refs.push(secret_ref);
            jump_hosts_meta.push(format!("{user}@{host}:{port}"));
            jump_hops.push(SshHop {
                host,
                port,
                user,
                auth: material,
            });
        }
        let (material, secret_ref, secret_value) =
            resolve_auth_material(&st.vault, &master, &auth)?;
        secret_values.push(secret_value);
        secret_refs.push(secret_ref);
        let target_hop = SshHop {
            host: host.clone(),
            port,
            user,
            auth: material,
        };
        let tmp_dir = st.paths.runtime_dir().join("tmp");
        let environment = crate::peer::resolve_ssh_environment(&st.paths)?;
        (
            target_hop,
            jump_hops,
            profile_name,
            secret_values,
            secret_refs,
            p.timeout_ms.unwrap_or(120_000),
            st.paths.clone(),
            strict,
            environment,
            tmp_dir,
            host,
            jump_hosts_meta,
            local_path,
            max_bytes,
            forwarded_stage_id,
        )
    };

    let direction = match p.direction {
        TransferDirection::Put => ScpDirection::Put,
        TransferDirection::Get => ScpDirection::Get,
    };

    // On a relay peer, unconditionally delete the Put staging directory immediately after
    // finishing (success or failure) so no relayed payload ever lingers on disk.
    let _put_stage_cleanup = if matches!(direction, ScpDirection::Put) {
        forwarded_stage_id.map(|sid| StageDirCleanupGuard(Some((paths.clone(), sid))))
    } else {
        None
    };

    let mut atomic_get_dest: Option<AtomicGetDest> = None;
    let scp_local_path = if matches!(direction, ScpDirection::Put) {
        let source_meta = fs::metadata(&local_path)
            .map_err(|e| RpcError::invalid_params(format!("local_path is not accessible: {e}")))?;
        if source_meta.is_dir() && !p.recursive {
            return Err(RpcError::invalid_params(
                "recursive=true is required when local_path is a directory",
            ));
        }
        let bytes = local_path_size(&local_path)?;
        if bytes > max_bytes {
            return Err(RpcError::policy_denied(format!(
                "transfer size {bytes} exceeds allowed maximum {max_bytes}"
            )));
        }
        local_path.clone()
    } else {
        let dest = AtomicGetDest::prepare(&local_path)?;
        let temp_p = dest.path().to_path_buf();
        atomic_get_dest = Some(dest);
        temp_p
    };

    let started = Instant::now();
    let output = run_scp(ScpSpec {
        target: target_hop,
        jumps: jump_hops,
        direction,
        local_path: scp_local_path.clone(),
        remote_path: p.remote_path.clone(),
        recursive: p.recursive,
        timeout_ms,
        environment,
        strict_host_key_checking: strict,
    })
    .await
    .map_err(|e| {
        let (s1, _) = redact_str(&e.to_string(), &secret_values);
        let (s2, _) = redact_str(&s1, &[tmp_dir.display().to_string()]);
        RpcError::exec_failed(s2)
    })?;

    let (stderr, redacted_secrets) = redact_bytes(&output.stderr, &secret_values);
    let (stderr_redacted, redacted_paths) = redact_str(&stderr, &[tmp_dir.display().to_string()]);
    let (host_for_audit, _) = redact_str(&host_for_audit, &secret_values);
    let jump_hosts_meta: Vec<String> = jump_hosts_meta
        .into_iter()
        .map(|j| redact_str(&j, &secret_values).0)
        .collect();
    let (audit_local_path, _) = redact_str(&p.local_path, &secret_values);
    let (audit_remote_path, _) = redact_str(&p.remote_path, &secret_values);
    drop(secret_values);

    let bytes = if scp_local_path.exists() {
        local_path_size(&scp_local_path)?
    } else {
        0
    };
    if matches!(direction, ScpDirection::Get) && output.exit_code == Some(0) {
        if bytes > max_bytes {
            // `atomic_get_dest` drops here without commit, removing the oversized temp file!
            let ev = AuditEvent::new(principal.as_str(), "use.transfer")
                .with_secret_refs(secret_refs)
                .with_profile(profile_name.unwrap_or_default())
                .with_host(host_for_audit)
                .with_jumps(jump_hosts_meta)
                .with_direction(p.direction.as_str())
                .with_local_path(audit_local_path)
                .with_remote_path(audit_remote_path)
                .with_bytes(bytes)
                .with_result("policy_denied")
                .with_error_code("policy_denied");
            let _ = audit_append(&paths, &ev);
            return Err(RpcError::policy_denied(format!(
                "received transfer size {bytes} exceeds allowed maximum {max_bytes}"
            )));
        }
        if let Some(ref mut dest) = atomic_get_dest {
            dest.commit(&local_path, p.recursive)?;
        }
    }

    let result_tag = if output.timed_out {
        "timeout"
    } else if output.exit_code == Some(0) {
        "ok"
    } else {
        "error"
    };
    let mut ev = AuditEvent::new(principal.as_str(), "use.transfer")
        .with_secret_refs(secret_refs)
        .with_host(host_for_audit)
        .with_jumps(jump_hosts_meta)
        .with_direction(p.direction.as_str())
        .with_local_path(audit_local_path)
        .with_remote_path(audit_remote_path)
        .with_bytes(bytes)
        .with_exit_code(output.exit_code)
        .with_result(result_tag);
    if let Some(profile) = profile_name {
        ev = ev.with_profile(profile);
    }
    let _ = audit_append(&paths, &ev);

    Ok(serde_json::to_value(UseTransferResult {
        exit_code: output.exit_code,
        bytes,
        sha256: None,
        stderr_redacted,
        duration_ms: started.elapsed().as_millis() as u64,
        timed_out: output.timed_out,
        redacted: redacted_secrets || redacted_paths,
    })
    .unwrap())
}

async fn handle_use_http(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    origin: CallOrigin,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p: UseHttpParams =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if origin == CallOrigin::LocalRpc && p.forwarded_via {
        return Err(RpcError::policy_denied(
            "forwarded_via is reserved for authenticated peer forwarding",
        ));
    }
    let is_forwarded = origin == CallOrigin::PeerForwarded;

    // Validate the unexpanded URL BEFORE reading secrets or forwarding:
    // scheme and authority (userinfo/host/port) MUST NOT contain `{{secret:...}}`.
    let raw_host =
        validate_http_url_template(&p.url).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    let method = if p.method.trim().is_empty() {
        "GET".to_string()
    } else {
        p.method.trim().to_ascii_uppercase()
    };

    // Check via_machine relay BEFORE expanding any `{{secret:name}}` placeholders on this host.
    let via_relay = {
        let st = state.lock().await;
        let profile_via = match p.profile.as_deref().filter(|s| !s.is_empty()) {
            Some(name) => match ProfileStore::new(st.paths.clone()).get(name) {
                Ok(prof) => prof.via_machine().map(str::to_string),
                Err(e @ sm_core::Error::Expired(_)) => return Err(RpcError::from_core(&e)),
                Err(_) => None,
            },
            None => None,
        };
        let target_machine = resolve_via_target(
            &st.paths,
            p.via.as_deref(),
            profile_via.as_deref(),
            is_forwarded,
        )?;
        target_machine.map(|m| (m, st.paths.clone(), Arc::clone(&st.lan_peers)))
    };
    if let Some((target_machine, paths, lan_peers)) = via_relay {
        let mut forwarded = p.clone();
        forwarded.via = None;
        forwarded.forwarded_via = true;
        let timeout_ms = p.timeout_ms.unwrap_or(60_000).saturating_add(10_000);
        let vault_copy = Vault::new(paths.clone());
        let forward_res = crate::peer::call_remote_rpc_auto(
            &paths,
            &vault_copy,
            &target_machine,
            Some(&lan_peers),
            principal,
            "use.http",
            serde_json::to_value(&forwarded).unwrap(),
            timeout_ms,
        )
        .await;
        let mut ev = AuditEvent::new(principal.as_str(), "use.http")
            .with_host(&raw_host)
            .with_jumps([format!("via:{}", target_machine.name)]);
        if let Some(pn) = p.profile.as_deref().filter(|s| !s.is_empty()) {
            ev = ev.with_profile(pn);
        }
        match &forward_res {
            Ok(_) => ev = ev.with_result("ok"),
            Err(err) => ev = ev.with_result("error").with_error_code(err.code.as_str()),
        }
        let _ = audit_append(&paths, &ev);
        return forward_res;
    }

    ensure_online_master(state).await;
    let (
        expanded_url,
        expanded_headers,
        expanded_body,
        secret_values,
        secret_refs,
        timeout_ms,
        max_redirects,
        host_for_audit,
        paths,
    ) = {
        let mut st = state.lock().await;
        let master = st.keys.effective_master().ok_or_else(RpcError::locked)?;

        let policy =
            Policy::load_verified(&st.paths, &master).map_err(|e| RpcError::from_core(&e))?;

        let mut profile_hosts: Option<Vec<String>> = None;
        if let Some(name) = p.profile.as_ref().filter(|s| !s.is_empty()) {
            let store = ProfileStore::new(st.paths.clone());
            match store.get(name) {
                Ok(prof) => {
                    if let Some(ssh) = prof.as_ssh() {
                        profile_hosts = Some(vec![ssh.host.clone()]);
                    }
                }
                Err(sm_core::Error::NotFound(_)) => {
                    return Err(RpcError::not_found(format!("profile not found: {name}")));
                }
                Err(e) => return Err(RpcError::from_core(&e)),
            }
        }

        // Collect secret ref names only (no values yet) and check host allowlist using the
        // UNEXPANDED `raw_host` so policy denials and audit logs can NEVER leak secret values.
        let refs = collect_all_refs(&p.url, &p.headers, p.body.as_deref());
        let profile_slice = profile_hosts.as_deref();
        if let Err(msg) = policy.check_http_host(principal.to_policy(), &raw_host, profile_slice) {
            let _ = audit_append(
                &st.paths,
                &AuditEvent::new(principal.as_str(), "use.http")
                    .with_secret_refs(refs)
                    .with_host(&raw_host)
                    .with_result("policy_denied")
                    .with_error_code("policy_denied"),
            );
            return Err(RpcError::policy_denied(msg));
        }

        let mut secret_map: HashMap<String, SecretText> = HashMap::new();
        let mut secret_values: Vec<SecretText> = Vec::new();
        let mut secret_refs = Vec::new();
        for name in &refs {
            let payload = st
                .vault
                .get_with_master(&master, name)
                .map_err(|e| RpcError::from_core(&e))?;
            let val = SecretText::from(payload.value());
            secret_values.push(val.clone());
            secret_refs.push(name.clone());
            secret_map.insert(name.clone(), val);
        }

        let (expanded_url, expanded_headers, expanded_body) =
            expand_request(&p.url, &p.headers, p.body.as_deref(), &secret_map).map_err(|e| {
                let (msg, _) = redact_str(&e.to_string(), &secret_values);
                if msg.contains("not found") {
                    RpcError::not_found(msg)
                } else {
                    RpcError::invalid_params(msg)
                }
            })?;

        // Re-verify expanded URL host matches `raw_host` (prevents secret content shifting host).
        let expanded_host = host_from_url(&expanded_url).map_err(|e| {
            let (msg, _) = redact_str(&e.to_string(), &secret_values);
            RpcError::invalid_params(msg)
        })?;
        if !expanded_host.eq_ignore_ascii_case(&raw_host) {
            return Err(RpcError::invalid_params(
                "expanded URL host does not match original URL host",
            ));
        }

        let (safe_audit_host, _) = redact_str(&raw_host, &secret_values);

        let timeout_ms = p
            .timeout_ms
            .unwrap_or(policy.http.default_timeout_ms)
            .max(1);
        let max_redirects = policy.http.max_redirects;

        (
            expanded_url,
            expanded_headers,
            expanded_body,
            secret_values,
            secret_refs,
            timeout_ms,
            max_redirects,
            safe_audit_host,
            st.paths.clone(),
        )
    };

    let output = match run_http(HttpSpec {
        method,
        url: expanded_url,
        headers: expanded_headers,
        body: expanded_body,
        timeout_ms,
        max_redirects,
        max_body_bytes: DEFAULT_MAX_BODY_BYTES,
    })
    .await
    {
        Ok(out) => out,
        Err(e) => {
            let (clean_err, _) = redact_str(&e.to_string(), &secret_values);
            let (clean_host, _) = redact_str(&host_for_audit, &secret_values);
            drop(secret_values);
            let _ = audit_append(
                &paths,
                &AuditEvent::new(principal.as_str(), "use.http")
                    .with_secret_refs(secret_refs)
                    .with_host(clean_host)
                    .with_result("error")
                    .with_error_code("exec_failed"),
            );
            return Err(RpcError::exec_failed(clean_err));
        }
    };

    // Redact known secrets from body and header values.
    let (body, r_body) = redact_str(&output.body, &secret_values);
    let mut headers = HashMap::new();
    let mut r_hdr = false;
    for (k, v) in output.headers {
        let (rv, did) = redact_str(&v, &secret_values);
        r_hdr |= did;
        headers.insert(k, rv);
    }
    let redacted = r_body || r_hdr;
    drop(secret_values);

    let result_tag = if output.timed_out {
        "timeout"
    } else if (200..300).contains(&output.status) {
        "ok"
    } else {
        "error"
    };

    let _ = audit_append(
        &paths,
        &AuditEvent::new(principal.as_str(), "use.http")
            .with_secret_refs(secret_refs)
            .with_host(host_for_audit)
            .with_result(result_tag)
            .with_exit_code(if output.timed_out {
                None
            } else {
                Some(output.status as i32)
            }),
    );

    let result = UseHttpResult {
        status: output.status,
        headers,
        body,
        redacted,
        timed_out: output.timed_out,
    };
    Ok(serde_json::to_value(result).unwrap())
}

// --- Multi-machine helpers: redaction, via_machine routing, machine.*, workspace.*, sync.* ---

fn description_secrets(state: &mut DaemonState, has_description: bool) -> Vec<SecretText> {
    if !has_description {
        return Vec::new();
    }
    let master = state.keys.effective_master();
    collect_known_secrets(&state.vault, master.as_ref())
}

fn collect_known_secrets(vault: &Vault, master: Option<&MasterKey>) -> Vec<SecretText> {
    let mut secrets = Vec::new();
    if let Some(master) = master {
        let _ = vault.visit_redaction_values(master, |value| secrets.push(SecretText::from(value)));
    }
    secrets
}

fn redact_optional_str(opt: Option<String>, secrets: &[SecretText]) -> Option<String> {
    opt.map(|s| {
        if secrets.is_empty() {
            s
        } else {
            redact_str(&s, secrets).0
        }
    })
}

fn redact_profile_description(profile: &mut Profile, secrets: &[SecretText]) {
    if secrets.is_empty() {
        return;
    }
    match profile {
        Profile::Ssh(p) => {
            p.description = redact_optional_str(p.description.take(), secrets);
        }
        Profile::Config(p) => {
            p.description = redact_optional_str(p.description.take(), secrets);
        }
    }
}

fn current_user_home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(PathBuf::from)
}

fn workspace_mode_to_sandbox(mode: WorkspaceMode) -> SandboxMode {
    match mode {
        WorkspaceMode::Readonly => SandboxMode::Readonly,
        WorkspaceMode::WorkspaceDev => SandboxMode::WorkspaceDev,
        WorkspaceMode::Full => SandboxMode::Full,
    }
}

fn map_workspace_error(err: WorkspaceError) -> RpcError {
    match err {
        WorkspaceError::PolicyDenied(msg) => RpcError::policy_denied(msg),
        WorkspaceError::InvalidParams(msg) => RpcError::invalid_params(msg),
        WorkspaceError::NotFound(msg) => RpcError::not_found(msg),
        WorkspaceError::Conflict(msg) => RpcError::workspace_conflict(msg),
        WorkspaceError::Io(msg) => RpcError::exec_failed(msg),
    }
}

/// Resolve whether a `use.*` call must be forwarded to another managed machine.
///
/// Only the origin chooses a route. The receiving peer must execute locally:
/// ignore the profile default already resolved by the origin, but reject
/// an explicit request for another hop.
fn resolve_via_target(
    paths: &SmPaths,
    explicit_via: Option<&str>,
    profile_via: Option<&str>,
    forwarded_via: bool,
) -> Result<Option<MachineRecord>, RpcError> {
    let local_identity = LocalMachineIdentity::load_optional(paths).ok().flatten();
    let explicit = explicit_via.map(str::trim).filter(|s| !s.is_empty());
    let prof_via = profile_via.map(str::trim).filter(|s| !s.is_empty());

    if forwarded_via {
        if let Some(target) = explicit {
            if !crate::peer::is_local_machine(local_identity.as_ref(), target) {
                return Err(RpcError::policy_denied(
                    "multi-hop via forwarding is forbidden (max_hops = 1)",
                ));
            }
        }
        return Ok(None);
    }

    let effective = explicit.or(prof_via);
    let Some(target) = effective else {
        return Ok(None);
    };
    if crate::peer::is_local_machine(local_identity.as_ref(), target) {
        return Ok(None);
    }
    if local_identity.is_none() {
        return Err(RpcError::new(
            RpcErrorCode::NotInitialized,
            format!(
                "cannot route via_machine '{target}': local machine identity is not initialized (run `sm machine init` or `sm machine join-init`)"
            ),
        ));
    }

    let store = MachineStore::new(paths.clone());
    let machine = store.get(target).map_err(|e| match e {
        sm_core::Error::NotFound(_) => {
            RpcError::not_found(format!("managed machine not found: {target}"))
        }
        other => RpcError::from_core(&other),
    })?;
    Ok(Some(machine))
}

/// Resolve whether a `workspace.*` request runs locally (`Ok(None)`) or forwards to a peer (`Ok(Some)`).
fn resolve_workspace_target(
    paths: &SmPaths,
    machine: Option<&str>,
) -> Result<Option<MachineRecord>, RpcError> {
    let Some(selector) = machine.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let local_identity = LocalMachineIdentity::load_optional(paths).ok().flatten();
    if crate::peer::is_local_machine(local_identity.as_ref(), selector) {
        return Ok(None);
    }
    let store = MachineStore::new(paths.clone());
    let rec = store.get(selector).map_err(|e| match e {
        sm_core::Error::NotFound(_) => {
            RpcError::not_found(format!("managed machine not found: {selector}"))
        }
        other => RpcError::from_core(&other),
    })?;
    Ok(Some(rec))
}

async fn handle_use_transfer_via_machine(
    paths: &SmPaths,
    lan_peers: Option<&crate::lan::LanPeerTable>,
    principal: Principal,
    p: &UseTransferParams,
    target_machine: &MachineRecord,
    local_path: &Path,
    max_bytes: u64,
) -> Result<serde_json::Value, RpcError> {
    if matches!(p.direction, TransferDirection::Put) {
        let source_meta = fs::metadata(local_path)
            .map_err(|e| RpcError::invalid_params(format!("local_path is not accessible: {e}")))?;
        if source_meta.is_dir() && !p.recursive {
            return Err(RpcError::invalid_params(
                "recursive=true is required when local_path is a directory",
            ));
        }
        let bytes = local_path_size(local_path)?;
        if bytes > max_bytes {
            return Err(RpcError::policy_denied(format!(
                "transfer size {bytes} exceeds allowed maximum {max_bytes}"
            )));
        }
    } else if let Some(parent) = local_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| {
            RpcError::invalid_params(format!("cannot create local destination: {e}"))
        })?;
    }

    let started = Instant::now();
    let timeout_ms = p.timeout_ms.unwrap_or(120_000);
    let vault_copy = Vault::new(paths.clone());
    let file_name = local_path
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_string);

    let (stage, transport) = crate::peer::prepare_remote_stage_auto(
        paths,
        &vault_copy,
        target_machine,
        lan_peers,
        p.recursive,
        file_name,
        timeout_ms.min(30_000),
    )
    .await?;

    let relay_outcome: Result<UseTransferResult, RpcError> = async {
        let mut forwarded = p.clone();
        forwarded.local_path = stage.stage_path.clone();
        forwarded.via = None;
        forwarded.forwarded_via = true;

        if p.recursive {
            return Err(RpcError::policy_denied(format!(
                "recursive directory transfer via peer relay is not supported for relay machine '{}'",
                target_machine.name
            )));
        }
        match p.direction {
            TransferDirection::Put => {
                let (bytes, sha256) = crate::peer::upload_stage_file_with_transport(
                    paths,
                    &vault_copy,
                    target_machine,
                    transport,
                    &stage,
                    local_path,
                    max_bytes,
                    timeout_ms,
                )
                .await?;

                let remote_val = crate::peer::call_remote_rpc_with_transport(
                    paths,
                    &vault_copy,
                    target_machine,
                    transport,
                    principal,
                    "use.transfer",
                    serde_json::to_value(&forwarded).unwrap(),
                    timeout_ms.saturating_add(10_000),
                )
                .await?;
                let mut res: UseTransferResult = serde_json::from_value(remote_val)
                    .map_err(|e| RpcError::exec_failed(format!("invalid relay result: {e}")))?;
                res.bytes = bytes;
                res.sha256 = Some(sha256);
                res.duration_ms = started.elapsed().as_millis() as u64;
                Ok(res)
            }
            TransferDirection::Get => {
                let remote_val = crate::peer::call_remote_rpc_with_transport(
                    paths,
                    &vault_copy,
                    target_machine,
                    transport,
                    principal,
                    "use.transfer",
                    serde_json::to_value(&forwarded).unwrap(),
                    timeout_ms.saturating_add(10_000),
                )
                .await?;
                let remote_res: UseTransferResult = serde_json::from_value(remote_val)
                    .map_err(|e| RpcError::exec_failed(format!("invalid relay result: {e}")))?;
                if remote_res.timed_out || remote_res.exit_code != Some(0) {
                    return Ok(UseTransferResult {
                        duration_ms: started.elapsed().as_millis() as u64,
                        ..remote_res
                    });
                }
                let effective_limit = max_bytes.min(crate::peer::HUB_TRANSFER_STAGE_MAX_BYTES);
                if remote_res.bytes > effective_limit {
                    return Err(RpcError::policy_denied(format!(
                        "received transfer size {} exceeds peer relay limit {effective_limit} for relay machine '{}'",
                        remote_res.bytes, target_machine.name
                    )));
                }
                let (bytes, sha256) = crate::peer::download_stage_file_with_transport(
                    paths,
                    &vault_copy,
                    target_machine,
                    transport,
                    &stage,
                    local_path,
                    max_bytes,
                    timeout_ms,
                )
                .await?;
                Ok(UseTransferResult {
                    exit_code: remote_res.exit_code,
                    bytes,
                    sha256: Some(sha256),
                    stderr_redacted: remote_res.stderr_redacted,
                    duration_ms: started.elapsed().as_millis() as u64,
                    timed_out: false,
                    redacted: remote_res.redacted,
                })
            }
        }
    }
    .await;

    // Unconditionally clean up staging directory on the relay peer regardless of success or error.
    let _ = crate::peer::cleanup_remote_stage_with_transport(
        paths,
        &vault_copy,
        target_machine,
        transport,
        &stage.stage_id,
    )
    .await;

    let mut ev = AuditEvent::new(principal.as_str(), "use.transfer")
        .with_jumps([format!("via:{}", target_machine.name)])
        .with_direction(p.direction.as_str())
        .with_local_path(&p.local_path)
        .with_remote_path(&p.remote_path);
    if let Some(pn) = p.profile.as_deref().filter(|s| !s.is_empty()) {
        ev = ev.with_profile(pn);
    }
    if let Some(h) = p.host.as_deref().filter(|s| !s.is_empty()) {
        ev = ev.with_host(h);
    }
    match &relay_outcome {
        Ok(res) => {
            let tag = if res.timed_out {
                "timeout"
            } else if res.exit_code == Some(0) {
                "ok"
            } else {
                "error"
            };
            ev = ev
                .with_bytes(res.bytes)
                .with_exit_code(res.exit_code)
                .with_result(tag);
        }
        Err(err) => {
            ev = ev.with_result("error").with_error_code(err.code.as_str());
        }
    }
    let _ = audit_append(paths, &ev);

    let res = relay_outcome?;
    Ok(serde_json::to_value(res).unwrap())
}

// --- peer.exec & peer.transfer (human-only, direct cluster peers) ---

async fn run_peer_exec_argv(
    argv: &[String],
    cwd: Option<&Path>,
    timeout_ms: u64,
    max_output_bytes: usize,
) -> Result<(Option<i32>, Vec<u8>, Vec<u8>, bool, bool), RpcError> {
    use tokio::io::AsyncReadExt;

    let mut cmd = tokio::process::Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| RpcError::exec_failed(format!("spawn '{}': {e}", argv[0])))?;
    let mut stdout = child.stdout.take().expect("stdout piped");
    let mut stderr = child.stderr.take().expect("stderr piped");

    let out_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut truncated = false;
        loop {
            let n = stdout.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            let remain = max_output_bytes.saturating_sub(buf.len());
            if remain == 0 {
                truncated = true;
                continue;
            }
            if n > remain {
                truncated = true;
            }
            buf.extend_from_slice(&chunk[..n.min(remain)]);
        }
        Ok::<(Vec<u8>, bool), std::io::Error>((buf, truncated))
    });
    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut truncated = false;
        loop {
            let n = stderr.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            let remain = max_output_bytes.saturating_sub(buf.len());
            if remain == 0 {
                truncated = true;
                continue;
            }
            if n > remain {
                truncated = true;
            }
            buf.extend_from_slice(&chunk[..n.min(remain)]);
        }
        Ok::<(Vec<u8>, bool), std::io::Error>((buf, truncated))
    });

    let timed = tokio::time::timeout(Duration::from_millis(timeout_ms.max(1)), child.wait()).await;
    match timed {
        Ok(Ok(status)) => {
            let (out_bytes, out_trunc) = out_task
                .await
                .map_err(|e| RpcError::exec_failed(format!("stdout task failed: {e}")))?
                .map_err(|e| RpcError::exec_failed(format!("read stdout failed: {e}")))?;
            let (err_bytes, err_trunc) = err_task
                .await
                .map_err(|e| RpcError::exec_failed(format!("stderr task failed: {e}")))?
                .map_err(|e| RpcError::exec_failed(format!("read stderr failed: {e}")))?;
            Ok((
                status.code(),
                out_bytes,
                err_bytes,
                false,
                out_trunc || err_trunc,
            ))
        }
        Ok(Err(e)) => {
            let _ = out_task.await;
            let _ = err_task.await;
            Err(RpcError::exec_failed(format!("wait child failed: {e}")))
        }
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let (out_bytes, out_trunc) =
                out_task.await.ok().and_then(|r| r.ok()).unwrap_or_default();
            let (err_bytes, err_trunc) =
                err_task.await.ok().and_then(|r| r.ok()).unwrap_or_default();
            Ok((None, out_bytes, err_bytes, true, out_trunc || err_trunc))
        }
    }
}

async fn execute_peer_exec_local(
    state: &Arc<Mutex<DaemonState>>,
    from_machine: &str,
    transport_name: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p: PeerExecParams =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if p.command.is_empty() || p.command[0].trim().is_empty() {
        return Err(RpcError::invalid_params(
            "peer.exec command must be a non-empty argv array",
        ));
    }
    ensure_online_master(state).await;
    let (paths, local_name, known_secrets) = {
        let mut st = state.lock().await;
        let master = st.keys.effective_master().ok_or_else(RpcError::locked)?;
        let secrets = collect_known_secrets(&st.vault, Some(&master));
        let local_name = LocalMachineIdentity::load_optional(&st.paths)
            .ok()
            .flatten()
            .map(|id| id.name.clone())
            .unwrap_or_else(|| "local".to_string());
        (st.paths.clone(), local_name, secrets)
    };
    let timeout_ms = p.timeout_ms.unwrap_or(120_000).clamp(1_000, 600_000);
    let cwd_path = p.cwd.as_deref().filter(|s| !s.is_empty()).map(Path::new);
    let run_res =
        run_peer_exec_argv(&p.command, cwd_path, timeout_ms, DEFAULT_MAX_OUTPUT_BYTES).await;

    let argv0 = sm_core::policy::binary_name(&p.command[0]);
    let mut ev = AuditEvent::new("human", "peer.exec")
        .with_host(from_machine)
        .with_argv0(argv0);

    match run_res {
        Ok((exit_code, out_raw, err_raw, timed_out, truncated)) => {
            let (stdout, r1) = redact_bytes(&out_raw, &known_secrets);
            let (stderr, r2) = redact_bytes(&err_raw, &known_secrets);
            drop(known_secrets);
            let tag = if timed_out {
                "timeout"
            } else if exit_code == Some(0) {
                "ok"
            } else {
                "error"
            };
            ev = ev.with_exit_code(exit_code).with_result(tag);
            let _ = audit_append(&paths, &ev);
            let res = PeerExecResult {
                machine: local_name,
                exit_code,
                stdout,
                stderr,
                timed_out,
                truncated,
                redacted: r1 || r2,
                transport: transport_name.to_string(),
            };
            Ok(serde_json::to_value(res).unwrap())
        }
        Err(err) => {
            drop(known_secrets);
            ev = ev.with_result("error").with_error_code(err.code.as_str());
            let _ = audit_append(&paths, &ev);
            Err(err)
        }
    }
}

async fn handle_peer_exec(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    if principal != Principal::Human {
        return Err(RpcError::permission_denied(
            "peer.exec is strictly human-only",
        ));
    }
    let p: PeerExecParams = serde_json::from_value(params.clone())
        .map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if p.command.is_empty() || p.command[0].trim().is_empty() {
        return Err(RpcError::invalid_params(
            "peer.exec command must be a non-empty argv array",
        ));
    }
    let remote = {
        let st = state.lock().await;
        resolve_workspace_target(&st.paths, Some(&p.machine))?
            .map(|m| (m, st.paths.clone(), Arc::clone(&st.lan_peers)))
    };
    let Some((target_machine, paths, lan_peers)) = remote else {
        return execute_peer_exec_local(state, "local", "local", params).await;
    };

    let from_machine = LocalMachineIdentity::load_optional(&paths)
        .ok()
        .flatten()
        .map(|id| id.machine_id.clone());
    let timeout_ms = p
        .timeout_ms
        .unwrap_or(120_000)
        .clamp(1_000, 600_000)
        .saturating_add(15_000);
    let req = crate::peer::PeerWireRequest::PeerRpc {
        method: "peer.exec".to_string(),
        params,
        from_machine,
        caller_principal: Principal::Human,
    };
    let vault_copy = Vault::new(paths.clone());
    let send_res = crate::peer::send_peer_wire_request_auto(
        &paths,
        &vault_copy,
        &target_machine,
        Some(&lan_peers),
        &req,
        timeout_ms,
    )
    .await;

    let argv0 = sm_core::policy::binary_name(&p.command[0]);
    let mut ev = AuditEvent::new("human", "peer.exec.client")
        .with_host(&target_machine.name)
        .with_argv0(argv0);
    match send_res {
        Ok((val, transport)) => {
            let mut res: PeerExecResult = serde_json::from_value(val).map_err(|e| {
                RpcError::new(
                    RpcErrorCode::Internal,
                    format!("invalid peer.exec response: {e}"),
                )
            })?;
            res.machine = target_machine.name;
            res.transport = transport.as_str().to_string();
            ev = ev
                .with_exit_code(res.exit_code)
                .with_result(if res.timed_out {
                    "timeout"
                } else if res.exit_code == Some(0) {
                    "ok"
                } else {
                    "error"
                });
            let _ = audit_append(&paths, &ev);
            Ok(serde_json::to_value(res).unwrap())
        }
        Err(err) => {
            ev = ev.with_result("error").with_error_code(err.code.as_str());
            let _ = audit_append(&paths, &ev);
            Err(err)
        }
    }
}

async fn handle_peer_transfer(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    if principal != Principal::Human {
        return Err(RpcError::permission_denied(
            "peer.transfer is strictly human-only",
        ));
    }
    let p: PeerTransferParams =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    ensure_online_master(state).await;
    let (paths, lan_peers, max_bytes_human) = {
        let mut st = state.lock().await;
        let master = st.keys.effective_master().ok_or_else(RpcError::locked)?;
        let policy =
            Policy::load_verified(&st.paths, &master).map_err(|e| RpcError::from_core(&e))?;
        (
            st.paths.clone(),
            Arc::clone(&st.lan_peers),
            policy.transfer.max_bytes_human,
        )
    };
    let target_machine = resolve_workspace_target(&paths, Some(&p.machine))?.ok_or_else(|| {
        RpcError::invalid_params("peer.transfer target machine must be a remote managed machine")
    })?;

    let res = crate::peer_transfer::run_peer_transfer_initiator(
        &paths,
        Some(&lan_peers),
        &target_machine,
        &p,
        max_bytes_human,
    )
    .await;

    let action = match p.direction {
        TransferDirection::Put => "peer.transfer.put",
        TransferDirection::Get => "peer.transfer.get",
    };
    let mut ev = AuditEvent::new("human", action)
        .with_host(&target_machine.name)
        .with_local_path(&p.local_path)
        .with_remote_path(&p.remote_path);
    match &res {
        Ok(_) => ev = ev.with_result("ok"),
        Err(err) => ev = ev.with_result("error").with_error_code(err.code.as_str()),
    }
    let _ = audit_append(&paths, &ev);
    Ok(serde_json::to_value(res?).unwrap())
}

// --- machine.* handlers ---

async fn handle_machine_list(
    state: &Arc<Mutex<DaemonState>>,
) -> Result<serde_json::Value, RpcError> {
    refresh_lan_service_if_configured(state).await;

    let (paths, local, sync_cfg, lan_peers_arc) = {
        let st = state.lock().await;
        let local =
            LocalMachineIdentity::load_optional(&st.paths).map_err(|e| RpcError::from_core(&e))?;
        let sync_cfg = SyncConfig::load(&st.paths).unwrap_or_default();
        (st.paths.clone(), local, sync_cfg, Arc::clone(&st.lan_peers))
    };

    if sync_cfg.lan_enabled && local.is_some() {
        send_lan_probe_and_wait(state, crate::lan::LAN_PROBE_COLLECT_WAIT).await;
    }

    let retired_ids: std::collections::HashSet<String> = list_retired_machine_ids(&paths)
        .unwrap_or_default()
        .into_iter()
        .collect();

    let lan_map: HashMap<String, crate::lan::LanPeerInfo> = if sync_cfg.lan_enabled {
        lan_peers_arc
            .list_active()
            .into_iter()
            .filter(|p| !retired_ids.contains(&p.machine_id))
            .map(|p| (p.machine_id.clone(), p))
            .collect()
    } else {
        HashMap::new()
    };

    // Best-effort query to Hub online peers (degrades silently if Hub is unreachable/offline).
    let hub_online_ids: std::collections::HashSet<String> = if sync_cfg.hub.enabled
        && local.is_some()
    {
        if let Some((hub_url, hub_token, _s_dv, id)) = load_online_hub_bootstrap(&paths) {
            if let Ok(ck) = id.cluster_key_bytes() {
                let cid = derive_cluster_id(&ck);
                match tokio::time::timeout(
                    Duration::from_secs(2),
                    crate::hub::hub_list_online(&hub_url, &hub_token, &id.machine_id, Some(&cid)),
                )
                .await
                {
                    Ok(Ok(peers)) => peers.into_iter().map(|p| p.machine_id).collect(),
                    _ => std::collections::HashSet::new(),
                }
            } else {
                std::collections::HashSet::new()
            }
        } else {
            std::collections::HashSet::new()
        }
    } else {
        std::collections::HashSet::new()
    };

    let mut st = state.lock().await;
    let local_id = local.as_ref().map(|l| l.machine_id.clone());
    let local_name = local.as_ref().map(|l| l.name.clone());
    let records = MachineStore::new(st.paths.clone())
        .list()
        .map_err(|e| RpcError::from_core(&e))?;
    let known_secrets =
        description_secrets(&mut st, records.iter().any(|r| r.description.is_some()));
    drop(st);
    let machines = records
        .iter()
        .map(|r| {
            let is_local = local_id.as_deref() == Some(r.machine_id.as_str());
            let mut item = MachineListItem::from_record(r, is_local);
            item.description = redact_optional_str(item.description, &known_secrets);
            if is_local {
                item.status = "local".to_string();
            } else {
                let mut transports = Vec::new();
                if let Some(info) = lan_map.get(&r.machine_id) {
                    transports.push("lan".to_string());
                    item.lan_addr = Some(info.addr.to_string());
                }
                if hub_online_ids.contains(&r.machine_id) {
                    transports.push("hub".to_string());
                }
                if transports.is_empty() {
                    item.status = "offline".to_string();
                } else {
                    item.status = "online".to_string();
                    item.transports = transports;
                }
            }
            item
        })
        .collect();
    drop(known_secrets);
    let result = MachineListResult {
        local_machine_id: local_id,
        local_machine_name: local_name,
        machines,
    };
    Ok(serde_json::to_value(result).unwrap())
}

async fn handle_machine_init(
    state: &Arc<Mutex<DaemonState>>,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p: MachineInitParams =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    let res = {
        let st = state.lock().await;
        let (identity, joined) =
            if let Some(key) = p.cluster_key.as_deref().filter(|s| !s.is_empty()) {
                (
                    LocalMachineIdentity::join_cluster(&st.paths, &p.name, key)
                        .map_err(|e| RpcError::from_core(&e))?,
                    true,
                )
            } else {
                (
                    LocalMachineIdentity::init_cluster(&st.paths, &p.name)
                        .map_err(|e| RpcError::from_core(&e))?,
                    false,
                )
            };
        let rec = identity
            .to_machine_record(p.description.clone(), p.hub_enabled)
            .map_err(|e| RpcError::from_core(&e))?;
        let store = MachineStore::new(st.paths.clone());
        store.upsert(rec).map_err(|e| RpcError::from_core(&e))?;
        let _ = audit_append(
            &st.paths,
            &AuditEvent::new("human", "machine.init")
                .with_host(&identity.name)
                .with_result("ok"),
        );
        MachineInitResult {
            machine_id: identity.machine_id.clone(),
            name: identity.name.clone(),
            platform: identity.platform.clone(),
            joined,
        }
    };
    refresh_hub_tunnel_if_configured(state).await;
    refresh_lan_service_if_configured(state).await;
    trigger_auto_sync_if_enabled(state).await;
    Ok(serde_json::to_value(res).unwrap())
}

fn generate_machine_id() -> String {
    let mut bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("m_{hex}")
}

async fn handle_machine_set(
    state: &Arc<Mutex<DaemonState>>,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p: MachineSetParams =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    let saved = {
        let st = state.lock().await;
        let store = MachineStore::new(st.paths.clone());

        let existing = if let Some(id) = p.machine_id.as_deref().filter(|s| !s.is_empty()) {
            store.get_by_id(id).ok().or_else(|| store.get(&p.name).ok())
        } else {
            store.get(&p.name).ok()
        };

        let record = if let Some(mut rec) = existing {
            rec.name = p.name.clone();
            if let Some(platform) = p.platform.filter(|s| !s.trim().is_empty()) {
                rec.platform = platform;
            }
            if p.description.is_some() {
                rec.description = p.description;
            }
            if let Some(hub) = p.hub_enabled {
                rec.hub_enabled = hub;
            }
            rec
        } else {
            let machine_id = p
                .machine_id
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(generate_machine_id);
            let platform = p
                .platform
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(current_platform);
            // MachineStore::upsert refreshes updated_at to Utc::now().
            let epoch =
                serde_json::from_str("\"1970-01-01T00:00:00Z\"").expect("valid rfc3339 epoch");
            MachineRecord {
                machine_id,
                name: p.name,
                platform,
                description: p.description,
                hub_enabled: p.hub_enabled.unwrap_or(false),
                revision: sm_core::default_revision(),
                updated_at: epoch,
                updated_by: None,
            }
        };

        let saved = store.upsert(record).map_err(|e| RpcError::from_core(&e))?;
        let _ = audit_append(
            &st.paths,
            &AuditEvent::new("human", "machine.set")
                .with_host(&saved.name)
                .with_result("ok"),
        );
        saved
    };
    refresh_hub_tunnel_if_configured(state).await;
    refresh_lan_service_if_configured(state).await;
    trigger_auto_sync_if_enabled(state).await;
    Ok(serde_json::to_value(MachineSetResult { machine: saved }).unwrap())
}

async fn handle_machine_delete(
    state: &Arc<Mutex<DaemonState>>,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p: MachineDeleteParams =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    let (paths, removed_id) = {
        let st = state.lock().await;
        let store = MachineStore::new(st.paths.clone());
        let removed = store.remove(&p.selector).map_err(|e| match e {
            sm_core::Error::NotFound(m) => RpcError::not_found(m),
            other => RpcError::from_core(&other),
        })?;
        let _ = audit_append(
            &st.paths,
            &AuditEvent::new("human", "machine.delete")
                .with_host(&removed.name)
                .with_result("ok"),
        );
        (st.paths.clone(), removed.machine_id)
    };
    revoke_machines_on_hub_best_effort(&paths, vec![removed_id]).await;
    trigger_auto_sync_if_enabled(state).await;
    Ok(serde_json::to_value(OkResult { ok: true }).unwrap())
}

async fn handle_machine_invite(
    state: &Arc<Mutex<DaemonState>>,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let mut p: MachineInviteParams =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if p.ttl_ms == 0 || p.ttl_ms > sm_core::MAX_INVITE_TTL_MS {
        p.root_password.zeroize();
        return Err(RpcError::invalid_params(
            "invite ttl must be between 1ms and 1h",
        ));
    }

    let (paths, invites, lan_slot) = {
        let st = state.lock().await;
        (
            st.paths.clone(),
            Arc::clone(&st.invites),
            Arc::clone(&st.lan_service),
        )
    };

    let local_identity = LocalMachineIdentity::load(&paths).map_err(|e| match e {
        sm_core::Error::NotFound(_) => RpcError::new(
            RpcErrorCode::NotInitialized,
            "local machine identity not initialized; run `sm init` first",
        ),
        other => RpcError::from_core(&other),
    })?;
    let sync_cfg = SyncConfig::load(&paths).map_err(|e| RpcError::from_core(&e))?;
    LocalBackoff::check_allowed(&paths).map_err(|e| RpcError::from_core(&e))?;

    // If Hub is online, verify root_password there first to honor server-side lockout.
    let hub_bootstrap = load_online_hub_bootstrap(&paths);
    if let Some((ref hub_url, ref hub_token, _, ref id)) = hub_bootstrap {
        if let Ok(ck) = id.cluster_key_bytes() {
            let cid = derive_cluster_id(&ck);
            if let Ok(Err(err)) = tokio::time::timeout(
                Duration::from_secs(5),
                crate::hub::hub_verify_root_password(
                    hub_url,
                    hub_token,
                    &id.machine_id,
                    &cid,
                    &p.root_password,
                ),
            )
            .await
            {
                if matches!(
                    err.downcast_ref::<crate::hub::HubClientError>(),
                    Some(crate::hub::HubClientError::AuthFailed(_))
                ) {
                    let _ = LocalBackoff::record_failure(&paths);
                    p.root_password.zeroize();
                    return Err(RpcError::new(RpcErrorCode::UnlockFailed, err.to_string()));
                }
            }
        }
    }

    let capsule = DeviceCapsule::load(&paths).map_err(|e| {
        RpcError::new(
            RpcErrorCode::UnlockFailed,
            format!("device_capsule.json unavailable: {e}"),
        )
    })?;
    let k_keychain = DeviceKeystore::get(&capsule.machine_id).map_err(|e| {
        RpcError::new(
            RpcErrorCode::UnlockFailed,
            format!("device key unavailable in local keystore: {e}"),
        )
    })?;
    let em = match capsule.unlock_emergency(&p.root_password, &k_keychain) {
        Ok(em) => {
            let _ = LocalBackoff::record_success(&paths);
            em
        }
        Err(_) => {
            let _ = LocalBackoff::record_failure(&paths);
            p.root_password.zeroize();
            return Err(RpcError::new(
                RpcErrorCode::UnlockFailed,
                "unlock failed: wrong root password or missing device key",
            ));
        }
    };

    let master = em.master_key().map_err(|e| RpcError::from_core(&e))?;
    let s_hub = em.s_hub_bytes().map_err(|e| RpcError::from_core(&e))?;
    let mut s_device_vault = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        s_device_vault[i] = master.as_bytes()[i] ^ s_hub[i];
    }

    let resolved_hub_url = sync_cfg.hub.url.clone().or_else(|| em.hub_url.clone());
    let resolved_hub_token = em
        .hub_token
        .as_deref()
        .map(|s| Zeroizing::new(s.to_string()));
    let root_password_z = Zeroizing::new(std::mem::take(&mut p.root_password));
    let cluster_key_z = Zeroizing::new(em.cluster_key.clone());

    let info = invites
        .create(crate::lan::InviteCreateMaterial {
            root_password: root_password_z,
            s_hub,
            s_device_vault,
            cluster_key: cluster_key_z,
            hub_url: resolved_hub_url.clone(),
            hub_token: resolved_hub_token,
            ttl_ms: p.ttl_ms,
            lan_enabled: sync_cfg.lan_enabled,
        })
        .await;

    refresh_lan_service_if_configured(state).await;
    if sync_cfg.lan_enabled {
        let guard = lan_slot.lock().await;
        if let Some(active) = guard.as_ref() {
            active.send_invite_announce_now(&info.invite_id).await;
        }
    }

    let mut hub_registered = false;
    if let Some((hub_url, hub_token, _, id)) = hub_bootstrap {
        if let Ok(ck) = id.cluster_key_bytes() {
            let cid = derive_cluster_id(&ck);
            match crate::hub::hub_register_invite(
                &hub_url,
                &hub_token,
                &id.machine_id,
                &cid,
                &info.invite_id,
                p.ttl_ms,
            )
            .await
            {
                Ok(()) => hub_registered = true,
                Err(err) => {
                    tracing::warn!("failed to register invite route on hub: {err:#}");
                }
            }
        }
    }

    let _ = audit_append(
        &paths,
        &AuditEvent::new("human", "machine.invite")
            .with_host(&local_identity.name)
            .with_result("ok"),
    );

    let result = MachineInviteResult {
        code: info.code.as_str().to_string(),
        invite_id: info.invite_id,
        expires_at_unix_secs: info.expires_at_unix_secs,
        max_attempts: info.max_attempts,
        lan_enabled: sync_cfg.lan_enabled,
        hub_registered,
        hub_url: resolved_hub_url,
    };
    Ok(serde_json::to_value(result).unwrap())
}

// --- workspace.* handlers ---

async fn forward_workspace_if_remote(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    method: &str,
    machine: Option<&str>,
    raw_params: &serde_json::Value,
    timeout_ms: u64,
) -> Result<Option<serde_json::Value>, RpcError> {
    let remote = {
        let st = state.lock().await;
        resolve_workspace_target(&st.paths, machine)?
            .map(|m| (m, st.paths.clone(), Arc::clone(&st.lan_peers)))
    };
    let Some((target_machine, paths, lan_peers)) = remote else {
        return Ok(None);
    };
    let mut forwarded = raw_params.clone();
    if let Some(obj) = forwarded.as_object_mut() {
        obj.remove("machine");
    }
    let vault_copy = Vault::new(paths.clone());
    let res = crate::peer::call_remote_rpc_auto(
        &paths,
        &vault_copy,
        &target_machine,
        Some(&lan_peers),
        principal,
        method,
        forwarded,
        timeout_ms,
    )
    .await;
    let mut ev = AuditEvent::new(principal.as_str(), method).with_host(&target_machine.name);
    match &res {
        Ok(_) => ev = ev.with_result("ok"),
        Err(err) => ev = ev.with_result("error").with_error_code(err.code.as_str()),
    }
    let _ = audit_append(&paths, &ev);
    Ok(Some(res?))
}

async fn load_local_workspace_context(
    state: &Arc<Mutex<DaemonState>>,
    workspace_selector: &str,
) -> Result<(SmPaths, String, WorkspaceContext), RpcError> {
    let mut st = state.lock().await;
    let store = WorkspaceStore::new(st.paths.clone());
    let entry = store.resolve(workspace_selector).map_err(|e| match e {
        sm_core::Error::NotFound(m) => RpcError::not_found(m),
        other => RpcError::from_core(&other),
    })?;
    let master = st.keys.effective_master();
    let known_secrets = collect_known_secrets(&st.vault, master.as_ref());
    let ctx = WorkspaceContext {
        root: PathBuf::from(&entry.path),
        sm_home: Some(st.paths.root().to_path_buf()),
        user_home: current_user_home(),
        mode: workspace_mode_to_sandbox(entry.mode),
        secrets_to_redact: known_secrets,
    };
    Ok((st.paths.clone(), entry.name, ctx))
}

async fn handle_workspace_list(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p: WorkspaceListParams =
        serde_json::from_value(params.clone()).unwrap_or(WorkspaceListParams { machine: None });
    if let Some(remote) = forward_workspace_if_remote(
        state,
        principal,
        "workspace.list",
        p.machine.as_deref(),
        &params,
        crate::peer::DEFAULT_PEER_TIMEOUT_MS,
    )
    .await?
    {
        return Ok(remote);
    }

    let mut st = state.lock().await;
    let entries = WorkspaceStore::new(st.paths.clone())
        .list()
        .map_err(|e| RpcError::from_core(&e))?;
    let known_secrets =
        description_secrets(&mut st, entries.iter().any(|e| e.description.is_some()));
    let local_name = LocalMachineIdentity::load_optional(&st.paths)
        .ok()
        .flatten()
        .map(|id| id.name.clone());
    drop(st);
    let workspaces = entries
        .iter()
        .map(|w| {
            let mut item = WorkspaceItem::from(w);
            item.description = redact_optional_str(item.description, &known_secrets);
            item
        })
        .collect();
    drop(known_secrets);
    Ok(serde_json::to_value(WorkspaceListResult {
        machine: local_name,
        workspaces,
    })
    .unwrap())
}

async fn handle_workspace_add(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p: WorkspaceAddParams =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    let st = state.lock().await;
    let store = WorkspaceStore::new(st.paths.clone());
    let entry = if p.overwrite {
        store.upsert(&p.name, &p.path, p.mode, p.description)
    } else {
        store.add(&p.name, &p.path, p.mode, p.description)
    }
    .map_err(|e| RpcError::from_core(&e))?;
    let _ = audit_append(
        &st.paths,
        &AuditEvent::new(principal.as_str(), "workspace.add")
            .with_local_path(&entry.name)
            .with_result("ok"),
    );
    Ok(serde_json::to_value(WorkspaceAddResult {
        workspace: WorkspaceItem::from(&entry),
    })
    .unwrap())
}

async fn handle_workspace_remove(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p: WorkspaceRemoveParams =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    let st = state.lock().await;
    let store = WorkspaceStore::new(st.paths.clone());
    let removed = store.remove(&p.name).map_err(|e| match e {
        sm_core::Error::NotFound(m) => RpcError::not_found(m),
        other => RpcError::from_core(&other),
    })?;
    let _ = audit_append(
        &st.paths,
        &AuditEvent::new(principal.as_str(), "workspace.remove")
            .with_local_path(&removed.name)
            .with_result("ok"),
    );
    Ok(serde_json::to_value(OkResult { ok: true }).unwrap())
}

async fn handle_workspace_ls(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p: WorkspaceLsParams = serde_json::from_value(params.clone())
        .map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if let Some(remote) = forward_workspace_if_remote(
        state,
        principal,
        "workspace.ls",
        p.machine.as_deref(),
        &params,
        crate::peer::DEFAULT_PEER_TIMEOUT_MS,
    )
    .await?
    {
        return Ok(remote);
    }

    let (paths, ws_name, ctx) = load_local_workspace_context(state, &p.workspace).await?;
    let res = workspace_ls(&ctx, p.path.as_deref(), p.max_depth, p.max_entries)
        .map_err(map_workspace_error);
    drop(ctx);

    let audit_target = format!("{}:{}", ws_name, p.path.as_deref().unwrap_or("."));
    let mut ev = AuditEvent::new(principal.as_str(), "workspace.ls").with_local_path(audit_target);
    match &res {
        Ok(_) => ev = ev.with_result("ok"),
        Err(err) => ev = ev.with_result("error").with_error_code(err.code.as_str()),
    }
    let _ = audit_append(&paths, &ev);
    Ok(serde_json::to_value(res?).unwrap())
}

async fn handle_workspace_search(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p: WorkspaceSearchParams = serde_json::from_value(params.clone())
        .map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if let Some(remote) = forward_workspace_if_remote(
        state,
        principal,
        "workspace.search",
        p.machine.as_deref(),
        &params,
        crate::peer::DEFAULT_PEER_TIMEOUT_MS,
    )
    .await?
    {
        return Ok(remote);
    }

    let (paths, ws_name, ctx) = load_local_workspace_context(state, &p.workspace).await?;
    let res = workspace_search(
        &ctx,
        &p.query,
        p.subpath.as_deref(),
        p.glob.as_deref(),
        p.max_results,
        p.context_lines,
    )
    .await
    .map_err(map_workspace_error);
    drop(ctx);

    let audit_target = format!("{}:{}", ws_name, p.subpath.as_deref().unwrap_or("."));
    let mut ev =
        AuditEvent::new(principal.as_str(), "workspace.search").with_local_path(audit_target);
    match &res {
        Ok(_) => ev = ev.with_result("ok"),
        Err(err) => ev = ev.with_result("error").with_error_code(err.code.as_str()),
    }
    let _ = audit_append(&paths, &ev);
    Ok(serde_json::to_value(res?).unwrap())
}

async fn handle_workspace_read(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p: WorkspaceReadParams = serde_json::from_value(params.clone())
        .map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if let Some(remote) = forward_workspace_if_remote(
        state,
        principal,
        "workspace.read",
        p.machine.as_deref(),
        &params,
        crate::peer::DEFAULT_PEER_TIMEOUT_MS,
    )
    .await?
    {
        return Ok(remote);
    }

    let (paths, ws_name, ctx) = load_local_workspace_context(state, &p.workspace).await?;
    let res = workspace_read(&ctx, &p.path, p.start_line, p.end_line, p.max_bytes)
        .map_err(map_workspace_error);
    drop(ctx);

    let audit_target = format!("{}:{}", ws_name, p.path);
    let mut ev =
        AuditEvent::new(principal.as_str(), "workspace.read").with_local_path(audit_target);
    match &res {
        Ok(_) => ev = ev.with_result("ok"),
        Err(err) => ev = ev.with_result("error").with_error_code(err.code.as_str()),
    }
    let _ = audit_append(&paths, &ev);
    Ok(serde_json::to_value(res?).unwrap())
}

async fn handle_workspace_edit(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p: WorkspaceEditParams = serde_json::from_value(params.clone())
        .map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if let Some(remote) = forward_workspace_if_remote(
        state,
        principal,
        "workspace.edit",
        p.machine.as_deref(),
        &params,
        crate::peer::DEFAULT_PEER_TIMEOUT_MS,
    )
    .await?
    {
        return Ok(remote);
    }

    let (paths, ws_name, ctx) = load_local_workspace_context(state, &p.workspace).await?;
    let res = workspace_edit(&ctx, &p.path, &p.old_text, &p.new_text, p.replace_all)
        .map_err(map_workspace_error);
    drop(ctx);

    let audit_target = format!("{}:{}", ws_name, p.path);
    let mut ev =
        AuditEvent::new(principal.as_str(), "workspace.edit").with_local_path(audit_target);
    match &res {
        Ok(_) => ev = ev.with_result("ok"),
        Err(err) => ev = ev.with_result("error").with_error_code(err.code.as_str()),
    }
    let _ = audit_append(&paths, &ev);
    Ok(serde_json::to_value(res?).unwrap())
}

async fn handle_workspace_write(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p: WorkspaceWriteParams = serde_json::from_value(params.clone())
        .map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if let Some(remote) = forward_workspace_if_remote(
        state,
        principal,
        "workspace.write",
        p.machine.as_deref(),
        &params,
        crate::peer::DEFAULT_PEER_TIMEOUT_MS,
    )
    .await?
    {
        return Ok(remote);
    }

    let (paths, ws_name, ctx) = load_local_workspace_context(state, &p.workspace).await?;
    let res = workspace_write(&ctx, &p.path, &p.content, p.create_dirs, p.overwrite)
        .map_err(map_workspace_error);
    drop(ctx);

    let audit_target = format!("{}:{}", ws_name, p.path);
    let mut ev =
        AuditEvent::new(principal.as_str(), "workspace.write").with_local_path(audit_target);
    match &res {
        Ok(w) => ev = ev.with_bytes(w.bytes_written as u64).with_result("ok"),
        Err(err) => ev = ev.with_result("error").with_error_code(err.code.as_str()),
    }
    let _ = audit_append(&paths, &ev);
    Ok(serde_json::to_value(res?).unwrap())
}

async fn handle_workspace_exec(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p: WorkspaceExecParams = serde_json::from_value(params.clone())
        .map_err(|e| RpcError::invalid_params(e.to_string()))?;
    let timeout_ms = p.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
    if let Some(remote) = forward_workspace_if_remote(
        state,
        principal,
        "workspace.exec",
        p.machine.as_deref(),
        &params,
        timeout_ms.saturating_add(15_000),
    )
    .await?
    {
        return Ok(remote);
    }

    let (paths, ws_name, ctx) = load_local_workspace_context(state, &p.workspace).await?;
    let env_vec: Vec<(String, String)> = p.env.into_iter().collect();
    let argv0_label = if let Some(first) = p.command.first() {
        sm_core::policy::binary_name(first)
    } else {
        "sh -c".to_string()
    };

    ensure_online_master(state).await;
    let master = {
        let mut st = state.lock().await;
        st.keys.effective_master().ok_or_else(RpcError::locked)?
    };
    let policy = Policy::load_verified(&paths, &master).map_err(|e| RpcError::from_core(&e))?;
    let require_os_sandbox = if cfg!(target_os = "macos") {
        true
    } else if cfg!(target_os = "linux") {
        !policy.workspace_allow_unsandboxed_linux
    } else {
        false
    };

    let spec = SandboxExecSpec {
        ctx,
        cwd: p.cwd.clone(),
        command: p.command,
        script: p.script,
        env: env_vec,
        timeout_ms,
        max_output_bytes: p.max_output_bytes.unwrap_or(DEFAULT_MAX_OUTPUT_BYTES),
        require_os_sandbox,
        block_git_push: false,
    };

    let res = workspace_exec(spec).await.map_err(map_workspace_error);

    let mut ev = AuditEvent::new(principal.as_str(), "workspace.exec")
        .with_local_path(&ws_name)
        .with_argv0(argv0_label);
    match &res {
        Ok(out) => {
            let tag = if out.timed_out {
                "timeout"
            } else if out.exit_code == Some(0) {
                "ok"
            } else {
                "error"
            };
            ev = ev.with_exit_code(out.exit_code).with_result(tag);
        }
        Err(err) => {
            ev = ev.with_result("error").with_error_code(err.code.as_str());
        }
    }
    let _ = audit_append(&paths, &ev);
    Ok(serde_json::to_value(res?).unwrap())
}

// --- sync.* & hub.* handlers ---

async fn handle_hub_online(state: &Arc<Mutex<DaemonState>>) -> Result<serde_json::Value, RpcError> {
    refresh_hub_tunnel_if_configured(state).await;

    let (hub_ctx, hub_url_cfg) = {
        let st = state.lock().await;
        let sync_cfg = SyncConfig::load(&st.paths).map_err(|e| RpcError::from_core(&e))?;
        if !sync_cfg.hub.enabled {
            return Ok(serde_json::to_value(HubOnlineResult {
                hub_enabled: false,
                hub_url: sync_cfg.hub.url,
                tunnel_connected: false,
                peers: Vec::new(),
            })
            .unwrap());
        }
        let ctx = crate::peer::resolve_hub_client_context(&st.paths, &st.vault)?
            .ok_or_else(|| RpcError::invalid_params("hub backend is not enabled"))?;
        (ctx, sync_cfg.hub.url)
    };

    let cluster_key = hub_ctx
        .local_identity
        .cluster_key_bytes()
        .map_err(|e| RpcError::from_core(&e))?;
    let cluster_id = derive_cluster_id(&cluster_key);
    let online = crate::hub::hub_list_online(
        &hub_ctx.hub_url,
        &hub_ctx.hub_token,
        &hub_ctx.local_identity.machine_id,
        Some(&cluster_id),
    )
    .await
    .map_err(crate::peer::map_hub_error)?;

    let tunnel_connected = is_hub_tunnel_connected(state).await;
    let local_id = hub_ctx.local_identity.machine_id.as_str();
    let peers = online
        .into_iter()
        .map(|p| HubOnlinePeerItem {
            is_local: p.machine_id == local_id,
            machine_id: p.machine_id,
            machine_name: p.machine_name,
            platform: p.platform,
            connected_at: p.connected_at,
        })
        .collect();

    Ok(serde_json::to_value(HubOnlineResult {
        hub_enabled: true,
        hub_url: hub_url_cfg.or(Some(hub_ctx.hub_url)),
        tunnel_connected,
        peers,
    })
    .unwrap())
}

async fn handle_sync_status(
    state: &Arc<Mutex<DaemonState>>,
) -> Result<serde_json::Value, RpcError> {
    refresh_hub_tunnel_if_configured(state).await;
    refresh_lan_service_if_configured(state).await;
    let (local, config, peer_count) = {
        let mut st = state.lock().await;
        let local =
            LocalMachineIdentity::load_optional(&st.paths).map_err(|e| RpcError::from_core(&e))?;
        let config = SyncConfig::load(&st.paths).map_err(|e| RpcError::from_core(&e))?;
        // Config writes refresh the daemon via sync.status. A live tunnel
        // won't reconnect on resume, so reconcile once at this transition.
        if st.auto_sync_paused
            && config.auto_sync_on_change
            && local.is_some()
            && has_any_enabled_sync_backend(&config)
        {
            st.auto_sync.trigger();
        }
        st.auto_sync_paused = !config.auto_sync_on_change;
        let machines = MachineStore::new(st.paths.clone())
            .list()
            .map_err(|e| RpcError::from_core(&e))?;
        let local_id = local.as_ref().map(|l| l.machine_id.clone());
        let peer_count = machines
            .iter()
            .filter(|m| local_id.as_deref() != Some(m.machine_id.as_str()))
            .count();
        (local, config, peer_count)
    };
    let hub_tunnel_connected = is_hub_tunnel_connected(state).await;
    let result = SyncStatusResult {
        machine_initialized: local.is_some(),
        local_machine_id: local.as_ref().map(|l| l.machine_id.clone()),
        local_machine_name: local.as_ref().map(|l| l.name.clone()),
        auto_sync_on_change: config.auto_sync_on_change,
        lan_enabled: config.lan_enabled,
        hub_enabled: config.hub.enabled,
        hub_url: config.hub.url,
        hub_tunnel_connected,
        peer_count,
    };
    Ok(serde_json::to_value(result).unwrap())
}

async fn handle_sync_run(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p: SyncRunParams = serde_json::from_value(params).unwrap_or_default();
    let res = execute_sync_run(state, principal.as_str(), p, SyncMode::Full).await?;
    Ok(serde_json::to_value(res).unwrap())
}

async fn execute_sync_run(
    state: &Arc<Mutex<DaemonState>>,
    audit_actor: &str,
    p: SyncRunParams,
    mode: SyncMode,
) -> Result<SyncRunResult, RpcError> {
    let sync_run_lock = {
        let st = state.lock().await;
        Arc::clone(&st.sync_run_lock)
    };
    let _sync_guard = sync_run_lock.lock().await;

    refresh_lan_service_if_configured(state).await;

    let (paths, sync_config, local_identity, lan_peers_arc, hub_sync_creds) = {
        let st = state.lock().await;
        let local_identity = LocalMachineIdentity::load(&st.paths).map_err(|e| match e {
            sm_core::Error::NotFound(_) => RpcError::invalid_params(
                "local machine identity not initialized; run `sm machine init` or `sm machine join` first",
            ),
            other => RpcError::from_core(&other),
        })?;
        let sync_config = SyncConfig::load(&st.paths).map_err(|e| RpcError::from_core(&e))?;

        let hub_creds = if sync_config.hub.enabled && p.peer.is_none() {
            crate::peer::resolve_hub_client_context(&st.paths, &st.vault)?
                .map(|ctx| (ctx.hub_url, ctx.hub_token))
        } else {
            None
        };

        (
            st.paths.clone(),
            sync_config,
            local_identity,
            Arc::clone(&st.lan_peers),
            hub_creds,
        )
    };

    let mut reports: Vec<SyncPeerReport> = Vec::new();

    // LAN encrypted peer discovery + direct E2EE TCP bidirectional ciphertext sync.
    if mode == SyncMode::Full && sync_config.lan_enabled {
        send_lan_probe_and_wait(state, crate::lan::LAN_PROBE_COLLECT_WAIT).await;
        let retired_ids: std::collections::HashSet<String> = list_retired_machine_ids(&paths)
            .unwrap_or_default()
            .into_iter()
            .collect();
        let active_lan_peers: Vec<crate::lan::LanPeerInfo> = lan_peers_arc
            .list_active()
            .into_iter()
            .filter(|peer| {
                peer.machine_id != local_identity.machine_id
                    && !retired_ids.contains(&peer.machine_id)
            })
            .collect();

        let targets: Vec<crate::lan::LanPeerInfo> = if let Some(ref selector) = p.peer {
            let trimmed = selector.trim();
            let store_match_id = MachineStore::new(paths.clone())
                .get(trimmed)
                .ok()
                .map(|r| r.machine_id);
            let matched: Vec<crate::lan::LanPeerInfo> = active_lan_peers
                .into_iter()
                .filter(|peer| {
                    peer.machine_name == trimmed
                        || peer.machine_id == trimmed
                        || store_match_id.as_deref() == Some(peer.machine_id.as_str())
                })
                .collect();
            if matched.is_empty() {
                return Err(RpcError::peer_unreachable(format!(
                    "peer '{trimmed}' is not currently reachable on LAN"
                )));
            }
            matched
        } else {
            active_lan_peers
        };

        for peer_info in targets {
            match crate::peer::sync_exchange_via_lan(&paths, &peer_info, 30_000).await {
                Ok((local_merged, remote_merged)) => {
                    let _ = audit_append(
                        &paths,
                        &AuditEvent::new(audit_actor, "sync.run")
                            .with_host(format!("lan:{}", peer_info.machine_name))
                            .with_result("ok"),
                    );
                    reports.push(SyncPeerReport {
                        backend: "lan".to_string(),
                        target: peer_info.machine_name.clone(),
                        ok: true,
                        error: None,
                        local_merged: Some(local_merged),
                        remote_merged: Some(remote_merged),
                        pulled_peers: Some(1),
                        pushed: Some(true),
                        bytes_pushed: None,
                        pruned_bundles: Vec::new(),
                    });
                }
                Err(err) => {
                    if err.code == RpcErrorCode::PeerUnreachable {
                        // Evict stale cached peer entry whose listener is no longer reachable.
                        lan_peers_arc.remove(&peer_info.machine_id);
                        if p.peer.is_none() && hub_sync_creds.is_some() {
                            tracing::debug!(
                                peer = %peer_info.machine_name,
                                error = %err,
                                "skipping unreachable cached LAN peer; Hub sync remains active"
                            );
                            continue;
                        }
                    }
                    let _ = audit_append(
                        &paths,
                        &AuditEvent::new(audit_actor, "sync.run")
                            .with_host(format!("lan:{}", peer_info.machine_name))
                            .with_result("error")
                            .with_error_code(err.code.as_str()),
                    );
                    reports.push(SyncPeerReport {
                        backend: "lan".to_string(),
                        target: peer_info.machine_name.clone(),
                        ok: false,
                        error: Some(err.to_string()),
                        local_merged: None,
                        remote_merged: None,
                        pulled_peers: None,
                        pushed: Some(false),
                        bytes_pushed: None,
                        pruned_bundles: Vec::new(),
                    });
                }
            }
        }
    } else if p.peer.is_some() {
        return Err(RpcError::peer_unreachable(
            "LAN peer sync is disabled (`sm sync config lan on` to enable)",
        ));
    }

    // Zero-trust Hub blind storage sync backend.
    if let Some((hub_url, hub_token)) = hub_sync_creds {
        let exchange = if mode == SyncMode::HubPull {
            crate::hub::pull_via_hub(&paths, &hub_url, &hub_token).await
        } else {
            crate::hub::sync_via_hub(&paths, &hub_url, &hub_token).await
        };
        let report = match exchange {
            Ok(r) => {
                let _ = audit_append(
                    &paths,
                    &AuditEvent::new(audit_actor, "sync.run")
                        .with_host(format!("hub:{hub_url}"))
                        .with_result("ok"),
                );
                SyncPeerReport {
                    backend: "hub".to_string(),
                    target: hub_url,
                    ok: true,
                    error: None,
                    local_merged: Some(r.merged),
                    remote_merged: None,
                    pulled_peers: Some(r.pulled_peers),
                    pushed: Some(r.pushed_bytes > 0),
                    bytes_pushed: Some(r.pushed_bytes),
                    pruned_bundles: r.pruned_bundles,
                }
            }
            Err(err) => {
                let mapped = crate::peer::map_hub_error(err);
                let _ = audit_append(
                    &paths,
                    &AuditEvent::new(audit_actor, "sync.run")
                        .with_host(format!("hub:{hub_url}"))
                        .with_result("error")
                        .with_error_code(mapped.code.as_str()),
                );
                SyncPeerReport {
                    backend: "hub".to_string(),
                    target: hub_url,
                    ok: false,
                    error: Some(mapped.to_string()),
                    local_merged: None,
                    remote_merged: None,
                    pulled_peers: None,
                    pushed: Some(false),
                    bytes_pushed: None,
                    pruned_bundles: Vec::new(),
                }
            }
        };
        drop(hub_token);
        reports.push(report);
    }

    // Push any newly merged retired machine IDs to the Hub revocation list.
    if let Ok(retired) = list_retired_machine_ids(&paths) {
        if !retired.is_empty() {
            revoke_machines_on_hub_best_effort(&paths, retired).await;
        }
    }

    // Refresh Hub reverse tunnel & LAN service in case sync pulled new credentials/config.
    ensure_online_master(state).await;
    refresh_hub_tunnel_if_configured(state).await;
    refresh_lan_service_if_configured(state).await;

    use sm_rpc::SyncRunStatus;
    let status = if !has_any_enabled_sync_backend(&sync_config) {
        SyncRunStatus::NotConfigured
    } else if reports.is_empty() {
        SyncRunStatus::NoPeers
    } else if reports.iter().all(|r| r.ok) {
        SyncRunStatus::Completed
    } else {
        SyncRunStatus::Failed
    };
    Ok(SyncRunResult {
        ok: status == SyncRunStatus::Completed,
        status,
        reports,
    })
}

/// Spawn `sm daemon run` in background if socket not alive.
pub fn ensure_daemon_running(paths: &SmPaths) -> anyhow::Result<()> {
    let sock = paths.socket_path();
    ensure_tokens(paths)?;
    private_fs().ensure_private_dir(&paths.runtime_dir())?;
    let agent_token = crate::auth_tokens::read_agent_token(paths)?;
    if sock.exists() {
        // Existing socket: attempt probing repeatedly (like the spawn loop) before giving up.
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_secs(8) {
            match crate::rpc_client::probe_compatible_daemon(
                &sock,
                Principal::Agent,
                agent_token.as_str(),
            ) {
                Ok(_) => return Ok(()),
                Err(_error) if crate::rpc_client::socket_alive(&sock) => {
                    // Socket alive but probe failed; continue retrying.
                }
                Err(_) => {
                    // Stale socket – break to recreate.
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        // If we exit the loop and the socket is still alive, we consider it unusable.
        if crate::rpc_client::socket_alive(&sock) {
            anyhow::bail!(
                "refusing to use the daemon at {}: probe failed after retries",
                sock.display()
            );
        }
        // Otherwise, stale socket – will be removed below.
    }

    let executable = process_control().current_executable_identity()?;
    let log = paths.runtime_dir().join("daemon.log");
    process_control()
        .spawn_detached(&executable, paths.root(), &log)
        .context("spawn sm daemon run")?;

    let start = std::time::Instant::now();
    let mut last_probe_error: Option<anyhow::Error> = None;
    while start.elapsed() < std::time::Duration::from_secs(8) {
        match crate::rpc_client::probe_compatible_daemon(
            &sock,
            Principal::Agent,
            agent_token.as_str(),
        ) {
            Ok(_) => return Ok(()),
            Err(error) => last_probe_error = Some(error),
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let log_tail = fs::read_to_string(&log).unwrap_or_default();
    let probe_detail = last_probe_error
        .as_ref()
        .map(|error| format!("last probe error: {error:#}\n"))
        .unwrap_or_default();
    let socket_state = if sock.exists() {
        "socket file exists".to_string()
    } else {
        "socket file missing".to_string()
    };
    Err(anyhow!(
        "daemon failed to start ({socket_state} at {}). {probe_detail}log:\n{log_tail}",
        sock.display()
    ))
}

pub fn daemon_status(paths: &SmPaths) -> String {
    let sock = paths.socket_path();
    let alive = crate::rpc_client::socket_alive(&sock);
    let hello = crate::auth_tokens::read_agent_token(paths)
        .ok()
        .and_then(|token| {
            crate::rpc_client::probe_compatible_daemon(&sock, Principal::Agent, token.as_str()).ok()
        });
    let server = hello
        .as_ref()
        .and_then(|hello| hello.server.as_deref())
        .unwrap_or("unknown/incompatible");
    let build_id = hello
        .as_ref()
        .and_then(|hello| hello.build_id.as_deref())
        .unwrap_or("unknown/incompatible");
    let pid = fs::read_to_string(paths.pid_file())
        .ok()
        .map(|s| s.trim().to_string());
    format!(
        "socket: {}\nalive: {}\nserver: {}\nbuild: {}\npid: {}\nhome: {}",
        sock.display(),
        alive,
        server,
        build_id,
        pid.unwrap_or_else(|| "-".into()),
        paths.root().display()
    )
}

pub fn stop_daemon(paths: &SmPaths) -> anyhow::Result<()> {
    let sock = paths.socket_path();
    let pid_path = paths.pid_file();
    let peer = inspect_active_daemon_peer(paths)?;

    let Some(peer) = peer else {
        return stop_without_rpc_peer(&sock, &pid_path);
    };

    let pid_text = fs::read_to_string(&pid_path)
        .map_err(|_| anyhow!("active daemon socket has no PID file; refusing cleanup"))?;
    let pid = pid_text
        .trim()
        .parse::<i32>()
        .context("invalid daemon pid file")?;
    if pid != peer.pid {
        anyhow::bail!(
            "daemon PID file does not match RPC socket peer (file {pid}, peer {})",
            peer.pid
        );
    }

    // The peer identity was validated by the RPC handshake and is the only
    // identity allowed to receive the termination signal.  ProcessControl
    // performs a final identity check immediately before each signal.
    process_control().terminate(
        peer.pid,
        &peer.executable,
        std::time::Duration::from_secs(3),
    )?;
    // A terminating process can disappear from the process table before
    // the kernel releases its file lock. Don't report a successful stop
    // or unlink another instance's socket until we own the singleton.
    let _lock = wait_for_daemon_lock(paths)?;
    if fs::read_to_string(&pid_path)? != pid_text {
        anyhow::bail!("daemon PID changed during shutdown; refusing cleanup");
    }
    local_rpc_transport().remove(&sock)?;
    private_fs().remove_private(&pid_path)?;
    Ok(())
}

fn wait_for_daemon_lock(paths: &SmPaths) -> anyhow::Result<sm_core::PrivateLock> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match private_fs().acquire_lock(&paths.daemon_lock_file()) {
            Ok(lock) => return Ok(lock),
            Err(sm_core::Error::Io(e))
                if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(e).context("could not confirm daemon lock release"),
        }
    }
}

fn stop_without_rpc_peer(sock: &Path, pid_path: &Path) -> anyhow::Result<()> {
    let pid_text = match fs::read_to_string(pid_path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if sock.exists() {
                anyhow::bail!(
                    "daemon RPC socket has no reachable peer and no PID file; refusing cleanup"
                );
            }
            // There is no daemon endpoint or bookkeeping left to clean.
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    let pid = pid_text
        .trim()
        .parse::<i32>()
        .context("invalid daemon pid file")?;
    let expected = process_control().current_executable_identity()?;

    match process_control().executable_identity(pid)? {
        Some(actual) if actual == expected => {
            if process_control().is_alive(pid, &expected)? {
                anyhow::bail!(
                    "daemon PID {pid} is a live sm process but its RPC socket peer is unavailable; refusing signal and cleanup"
                );
            }
        }
        Some(_) | None => {
            // A missing PID or a PID reused by another executable is stale
            // bookkeeping.  It is safe to remove only after this identity
            // check; no signal is sent in this branch.
        }
    }

    local_rpc_transport().remove(sock)?;
    private_fs().remove_private(pid_path)?;
    Ok(())
}

fn inspect_active_daemon_peer(paths: &SmPaths) -> anyhow::Result<Option<ServerIdentity>> {
    let sock = paths.socket_path();
    if !sock.exists() {
        return Ok(None);
    }

    let transport = local_rpc_transport();
    let identity = match transport.probe(&sock) {
        Ok(identity) => identity,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ) =>
        {
            return Ok(None)
        }
        Err(error) => {
            return Err(anyhow!(
                "unable to inspect RPC socket peer {}: {error}",
                sock.display()
            ));
        }
    };
    let expected = process_control().current_executable_identity()?;
    validate_server_identity(&identity, &expected)
        .map_err(|error| anyhow!("RPC socket peer identity rejected: {error}"))?;

    // A same-binary process can own a Unix socket without being an sm daemon.
    // Require the daemon RPC contract before allowing stop to signal it.
    let token = crate::auth_tokens::read_token(&paths.agent_token_file())
        .context("active RPC socket has no readable agent token")?;
    crate::rpc_client::probe_compatible_daemon(&sock, Principal::Agent, token.as_str())
        .context("active RPC socket is not a compatible sm daemon")?;
    Ok(Some(identity))
}

#[allow(dead_code)]
pub fn socket_path(paths: &SmPaths) -> PathBuf {
    paths.socket_path()
}

// silence unused SecretKind in some builds
#[allow(dead_code)]
fn _kind_touch(k: SecretKind) -> SecretKind {
    k
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::io::{Read, Write};
    #[cfg(unix)]
    use std::process::Command;
    #[cfg(unix)]
    use std::thread;
    #[cfg(unix)]
    use std::time::Duration;

    #[test]
    fn relay_ignores_origin_default_but_rejects_an_explicit_second_hop() {
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path());
        assert!(resolve_via_target(&paths, None, Some("origin"), true)
            .unwrap()
            .is_none());
        let err = resolve_via_target(&paths, Some("next"), Some("origin"), true).unwrap_err();
        assert_eq!(err.code, RpcErrorCode::PolicyDenied);
    }

    #[cfg(unix)]
    #[test]
    fn shutdown_waits_for_the_previous_instance_to_release_its_lock() {
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path());
        private_fs()
            .ensure_private_dir(&paths.runtime_dir())
            .unwrap();
        let held = private_fs()
            .acquire_lock(&paths.daemon_lock_file())
            .unwrap();
        let release = thread::spawn(move || {
            thread::sleep(Duration::from_millis(80));
            drop(held);
        });
        let _lock = wait_for_daemon_lock(&paths).unwrap();
        release.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn stop_refuses_a_pid_reused_by_an_unrelated_process() {
        let _test_guard = crate::platform::process::PROCESS_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path());
        private_fs()
            .ensure_private_dir(&paths.runtime_dir())
            .unwrap();
        let mut child = Command::new("sleep").arg("10").spawn().unwrap();
        private_fs()
            .atomic_write_private(&paths.pid_file(), format!("{}\n", child.id()).as_bytes())
            .unwrap();

        let result = stop_daemon(&paths);
        let alive = child.try_wait().unwrap().is_none();
        if alive {
            child.kill().unwrap();
        }
        let _ = child.wait();

        assert!(result.is_ok());
        assert!(alive, "stop_daemon terminated an unrelated process");
    }

    #[cfg(unix)]
    #[test]
    fn stop_ignores_a_stale_pid_without_signalling() {
        let _test_guard = crate::platform::process::PROCESS_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path());
        private_fs()
            .ensure_private_dir(&paths.runtime_dir())
            .unwrap();
        private_fs()
            .atomic_write_private(&paths.pid_file(), b"2147483647\n")
            .unwrap();

        stop_daemon(&paths).unwrap();
        assert!(!paths.pid_file().exists());
    }

    #[cfg(unix)]
    #[test]
    fn stop_refuses_active_socket_when_pid_file_is_missing() {
        let _test_guard = crate::platform::process::PROCESS_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path().join("home"));
        private_fs()
            .ensure_private_dir(&paths.runtime_dir())
            .unwrap();
        let (mut child, stop_file) = start_same_binary_socket_worker(dir.path(), &paths);

        let result = stop_daemon(&paths);
        assert!(result.is_err());
        assert!(paths.socket_path().exists());
        assert!(child.try_wait().unwrap().is_none());

        finish_same_binary_socket_worker(&mut child, &stop_file);
    }

    #[cfg(unix)]
    #[test]
    fn stop_refuses_active_socket_when_pid_file_does_not_match_peer() {
        let _test_guard = crate::platform::process::PROCESS_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path().join("home"));
        private_fs()
            .ensure_private_dir(&paths.runtime_dir())
            .unwrap();
        let (mut child, stop_file) = start_same_binary_socket_worker(dir.path(), &paths);
        private_fs()
            .atomic_write_private(
                &paths.pid_file(),
                format!("{}\n", child.id().saturating_add(1)).as_bytes(),
            )
            .unwrap();

        let result = stop_daemon(&paths);
        assert!(result.is_err());
        assert!(paths.socket_path().exists());
        assert!(child.try_wait().unwrap().is_none());

        finish_same_binary_socket_worker(&mut child, &stop_file);
    }

    #[cfg(unix)]
    #[test]
    fn stop_does_not_kill_same_binary_non_daemon_socket_peer() {
        let _test_guard = crate::platform::process::PROCESS_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path().join("home"));
        private_fs()
            .ensure_private_dir(&paths.runtime_dir())
            .unwrap();
        crate::auth_tokens::ensure_tokens(&paths).unwrap();
        let (mut child, stop_file) = start_same_binary_socket_worker(dir.path(), &paths);
        private_fs()
            .atomic_write_private(&paths.pid_file(), format!("{}\n", child.id()).as_bytes())
            .unwrap();

        let result = stop_daemon(&paths);
        assert!(result.is_err());
        assert!(paths.socket_path().exists());
        assert!(child.try_wait().unwrap().is_none());

        finish_same_binary_socket_worker(&mut child, &stop_file);
    }

    #[cfg(unix)]
    #[test]
    fn stop_refuses_when_running_daemon_socket_is_renamed() {
        let _test_guard = crate::platform::process::PROCESS_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path().join("home"));
        let mut child = start_running_daemon_worker(dir.path(), &paths);
        let moved_socket = dir.path().join("smd.sock.moved");
        std::fs::rename(paths.socket_path(), &moved_socket).unwrap();

        let result = stop_daemon(&paths);
        let alive = child.try_wait().unwrap().is_none();
        let pid_kept = paths.pid_file().is_file();
        let moved_kept = moved_socket.exists();
        finish_running_daemon_worker(&mut child, &paths, &moved_socket);

        assert!(result.is_err());
        assert!(
            alive,
            "stop_daemon terminated the daemon without a socket peer"
        );
        assert!(
            pid_kept,
            "stop_daemon removed PID bookkeeping without a peer"
        );
        assert!(moved_kept);
    }

    #[cfg(unix)]
    #[test]
    fn stop_refuses_when_running_daemon_socket_is_deleted() {
        let _test_guard = crate::platform::process::PROCESS_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path().join("home"));
        let mut child = start_running_daemon_worker(dir.path(), &paths);
        std::fs::remove_file(paths.socket_path()).unwrap();

        let result = stop_daemon(&paths);
        let alive = child.try_wait().unwrap().is_none();
        let pid_kept = paths.pid_file().is_file();
        finish_running_daemon_worker(&mut child, &paths, &dir.path().join("missing.sock"));

        assert!(result.is_err());
        assert!(
            alive,
            "stop_daemon terminated the daemon without a socket peer"
        );
        assert!(
            pid_kept,
            "stop_daemon removed PID bookkeeping without a peer"
        );
    }

    #[cfg(windows)]
    #[test]
    fn stop_refuses_a_live_same_binary_pid_without_named_pipe_peer() {
        let _test_guard = crate::platform::process::PROCESS_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path().join("home"));
        private_fs()
            .ensure_private_dir(&paths.runtime_dir())
            .unwrap();
        private_fs()
            .atomic_write_private(
                &paths.pid_file(),
                format!("{}\n", std::process::id()).as_bytes(),
            )
            .unwrap();

        let result = stop_daemon(&paths);
        assert!(result.is_err());
        assert!(paths.pid_file().is_file());
        assert!(!paths.socket_path().exists());
    }

    #[cfg(windows)]
    #[test]
    fn stop_cleans_a_dead_windows_pid_without_signalling() {
        let _test_guard = crate::platform::process::PROCESS_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path().join("home"));
        private_fs()
            .ensure_private_dir(&paths.runtime_dir())
            .unwrap();
        private_fs()
            .atomic_write_private(&paths.pid_file(), b"2147483647\n")
            .unwrap();

        stop_daemon(&paths).unwrap();
        assert!(!paths.pid_file().exists());
        assert!(!paths.socket_path().exists());
    }

    #[cfg(unix)]
    fn start_same_binary_socket_worker(
        parent: &std::path::Path,
        paths: &SmPaths,
    ) -> (std::process::Child, std::path::PathBuf) {
        let ready = parent.join(format!("ready-{}", std::process::id()));
        let stop = parent.join(format!("stop-{}", std::process::id()));
        let exe = std::env::current_exe().unwrap();
        let mut child = Command::new(exe)
            .args([
                "--exact",
                "daemon::tests::same_binary_socket_worker",
                "--nocapture",
            ])
            .env("SM_TEST_SOCKET", paths.socket_path())
            .env("SM_TEST_SOCKET_READY", &ready)
            .env("SM_TEST_SOCKET_STOP", &stop)
            .spawn()
            .unwrap();

        for _ in 0..300 {
            if ready.exists() {
                return (child, stop);
            }
            if child.try_wait().unwrap().is_some() {
                panic!("same-binary socket worker exited before becoming ready");
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("same-binary socket worker did not become ready");
    }

    #[cfg(unix)]
    fn finish_same_binary_socket_worker(child: &mut std::process::Child, stop: &std::path::Path) {
        let _ = std::fs::write(stop, b"stop");
        for _ in 0..100 {
            if child.try_wait().unwrap().is_some() {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    #[cfg(unix)]
    fn start_running_daemon_worker(
        parent: &std::path::Path,
        paths: &SmPaths,
    ) -> std::process::Child {
        let exe = std::env::current_exe().unwrap();
        let mut child = Command::new(exe)
            .args([
                "--exact",
                "daemon::tests::running_daemon_worker",
                "--nocapture",
            ])
            .env("SM_TEST_DAEMON_HOME", paths.root())
            .spawn()
            .unwrap();

        for _ in 0..300 {
            if paths.socket_path().exists() && paths.pid_file().is_file() {
                return child;
            }
            if child.try_wait().unwrap().is_some() {
                panic!("running daemon worker exited before becoming ready");
            }
            thread::sleep(Duration::from_millis(10));
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!(
            "running daemon worker did not become ready under {}",
            parent.display()
        );
    }

    #[cfg(unix)]
    fn finish_running_daemon_worker(
        child: &mut std::process::Child,
        paths: &SmPaths,
        moved_socket: &std::path::Path,
    ) {
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(paths.socket_path());
        let _ = std::fs::remove_file(moved_socket);
        let _ = std::fs::remove_file(paths.pid_file());
    }

    #[cfg(unix)]
    #[test]
    fn same_binary_socket_worker() {
        let (Ok(socket), Ok(ready), Ok(stop)) = (
            std::env::var("SM_TEST_SOCKET"),
            std::env::var("SM_TEST_SOCKET_READY"),
            std::env::var("SM_TEST_SOCKET_STOP"),
        ) else {
            return;
        };

        let socket = std::path::PathBuf::from(socket);
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        private_fs().set_private_endpoint(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        std::fs::write(ready, b"ready").unwrap();

        loop {
            if std::path::Path::new(&stop).exists() {
                break;
            }
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let mut first_byte = [0u8; 1];
                    let read = stream.read(&mut first_byte).unwrap_or(0);
                    if read > 0 {
                        let _ = stream.write_all(
                            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"not a daemon"}}
"#,
                        );
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        let _ = std::fs::remove_file(socket);
    }

    #[cfg(unix)]
    #[test]
    fn running_daemon_worker() {
        let Ok(home) = std::env::var("SM_TEST_DAEMON_HOME") else {
            return;
        };
        let paths = SmPaths::from_root(home);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            run_foreground(paths)
                .await
                .expect("running daemon worker failed");
        });
    }
}

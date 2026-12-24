//! LAN encrypted peer discovery (`SMLAN01\0` / `SMINV01\0`), mutually
//! authenticated E2EE TCP direct transport (`SMTCP02\0`), and one-time
//! pairing-code onboarding (`SMJOIN1\0`).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sm_core::crypto::{derive_wrapping_key, KdfParams};
use sm_core::{
    audit_append, build_invite_prove_sync, compute_invite_client_proof,
    compute_invite_server_proof, compute_lan_tcp_client_mac, compute_lan_tcp_server_mac, ct_eq,
    decode_base64, derive_cluster_id, derive_cluster_id_bytes, derive_invite_keys,
    derive_lan_tcp_session_keys, encode_base64, export_cluster_vault_tar_gz, generate_invite_code,
    list_retired_machine_ids, open_invite_accepted_response, open_lan_beacon,
    open_lan_stream_frame, seal_invite_payload, seal_lan_beacon, seal_lan_stream_frame,
    validate_invite_id, validate_machine_id, AuditEvent, InvitePayload, InviteWireRequest,
    InviteWireResponse, LocalMachineIdentity, SmPaths, INVITE_MAX_ATTEMPTS, LAN_INVITE_MAGIC,
    LAN_NONCE_LEN, LAN_TCP_CLUSTER_MAGIC, LAN_TCP_JOIN_MAGIC, MAX_INVITE_TTL_MS,
    MAX_JOIN_RESPONSE_BYTES, MAX_SYNC_BUNDLE_BYTES,
};
use sm_rpc::{RpcError, RpcErrorCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Mutex};
use zeroize::{Zeroize, Zeroizing};

use crate::auth_tokens::{read_agent_token, read_peer_forward_token};
use crate::peer::{
    handle_stage_cleanup, handle_stage_get_chunk, handle_stage_prepare, handle_stage_put_chunk,
    handle_sync_exchange_local, is_peer_rpc_allowed, sanitize_forwarded_params, PeerWireRequest,
    PeerWireResponse,
};
use crate::rpc_client::RpcClient;

pub const DEFAULT_LAN_DISCOVERY_PORT: u16 = 19876;
pub const LAN_DISCOVERY_PORT_ENV: &str = "SM_LAN_DISCOVERY_PORT";
pub const LAN_BIND_IP_ENV: &str = "SM_LAN_BIND_IP";
pub const LAN_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 83, 77);

pub const LAN_BEACON_INTERVAL: Duration = Duration::from_secs(5);
pub const LAN_PEER_TTL: Duration = Duration::from_secs(20);
pub const LAN_BEACON_CLOCK_SKEW_MS: i64 = 60_000;
pub const LAN_TCP_CONNECT_TIMEOUT: Duration = Duration::from_millis(500);
pub const LAN_PROBE_COLLECT_WAIT: Duration = Duration::from_millis(100);
pub const LAN_INVITE_DISCOVER_TIMEOUT: Duration = Duration::from_millis(700);

const MAX_LAN_UDP_PACKET: usize = 4096;
const MAX_LAN_HANDSHAKE_FRAME_BYTES: usize = 16 * 1024;
const MAX_LAN_TCP_FRAME_BYTES: usize = MAX_SYNC_BUNDLE_BYTES * 2;
const MAX_JOIN_HELLO_BYTES: usize = 4 * 1024;
const MAX_JOIN_PROVE_BYTES: usize = 16 * 1024;
const INVITE_CHALLENGE_TTL: Duration = Duration::from_secs(30);
const MAX_PENDING_CHALLENGES_PER_INVITE: usize = 4;

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

// --- Active LAN peer table ---

#[derive(Debug, Clone)]
pub struct LanPeerInfo {
    pub machine_id: String,
    pub machine_name: String,
    #[allow(dead_code)]
    pub platform: String,
    pub addr: SocketAddr,
    pub last_seen: Instant,
}

#[derive(Default)]
pub struct LanPeerTable {
    inner: std::sync::Mutex<HashMap<String, LanPeerInfo>>,
}

impl LanPeerTable {
    /// Insert or refresh a peer entry. Returns `true` if this peer was newly discovered.
    pub fn upsert(&self, info: LanPeerInfo) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        prune_locked(&mut guard);
        let is_new = !guard.contains_key(&info.machine_id);
        guard.insert(info.machine_id.clone(), info);
        is_new
    }

    pub fn get(&self, machine_id: &str) -> Option<LanPeerInfo> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        prune_locked(&mut guard);
        guard.get(machine_id).cloned()
    }

    pub fn list_active(&self) -> Vec<LanPeerInfo> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        prune_locked(&mut guard);
        let mut out: Vec<LanPeerInfo> = guard.values().cloned().collect();
        out.sort_by(|a, b| {
            a.machine_name
                .cmp(&b.machine_name)
                .then_with(|| a.machine_id.cmp(&b.machine_id))
        });
        out
    }

    pub fn remove(&self, machine_id: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(machine_id);
    }

    pub fn clear(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }
}

fn prune_locked(map: &mut HashMap<String, LanPeerInfo>) {
    map.retain(|_, info| info.last_seen.elapsed() <= LAN_PEER_TTL);
}

// --- One-time in-memory pairing sessions (`sm machine invite`) ---

struct PendingInviteChallenge {
    joiner_nonce: [u8; LAN_NONCE_LEN],
    inviter_nonce: [u8; LAN_NONCE_LEN],
    created_at: Instant,
}

pub struct InviteCreateMaterial {
    pub root_password: Zeroizing<String>,
    pub s_hub: Zeroizing<[u8; 32]>,
    pub s_device_vault: Zeroizing<[u8; 32]>,
    pub cluster_key: Zeroizing<String>,
    pub hub_url: Option<String>,
    pub hub_token: Option<Zeroizing<String>>,
    pub ttl_ms: u64,
    pub lan_enabled: bool,
}

struct InviteSession {
    secret_code: Zeroizing<String>,
    root_password: Zeroizing<String>,
    s_hub: Zeroizing<[u8; 32]>,
    s_device_vault: Zeroizing<[u8; 32]>,
    cluster_key: Zeroizing<String>,
    hub_url: Option<String>,
    hub_token: Option<Zeroizing<String>>,
    lan_enabled: bool,
    expires_at: Instant,
    attempts_remaining: u8,
    pending_challenges: Vec<PendingInviteChallenge>,
}

impl Drop for InviteSession {
    fn drop(&mut self) {
        self.secret_code.zeroize();
        self.root_password.zeroize();
        self.s_hub.zeroize();
        self.s_device_vault.zeroize();
        self.cluster_key.zeroize();
        if let Some(ref mut tok) = self.hub_token {
            tok.zeroize();
        }
        self.pending_challenges.clear();
    }
}

#[derive(Debug, Clone)]
pub struct CreatedInviteInfo {
    pub invite_id: String,
    pub code: Zeroizing<String>,
    pub expires_at_unix_secs: i64,
    pub max_attempts: u8,
}

#[derive(Default)]
pub struct InviteRegistry {
    sessions: Mutex<HashMap<String, InviteSession>>,
}

impl InviteRegistry {
    pub async fn create(&self, material: InviteCreateMaterial) -> CreatedInviteInfo {
        let mut guard = self.sessions.lock().await;
        prune_invites_locked(&mut guard);

        let (invite_id, secret_code, formatted) = loop {
            let candidate = generate_invite_code();
            if !guard.contains_key(&candidate.0) {
                break candidate;
            }
        };
        let ttl = Duration::from_millis(material.ttl_ms.clamp(1, MAX_INVITE_TTL_MS));
        let expires_at = Instant::now() + ttl;
        let expires_at_unix_secs = now_unix_secs() + ttl.as_secs().max(1) as i64;

        guard.insert(
            invite_id.clone(),
            InviteSession {
                secret_code,
                root_password: material.root_password,
                s_hub: material.s_hub,
                s_device_vault: material.s_device_vault,
                cluster_key: material.cluster_key,
                hub_url: material.hub_url,
                hub_token: material.hub_token,
                lan_enabled: material.lan_enabled,
                expires_at,
                attempts_remaining: INVITE_MAX_ATTEMPTS,
                pending_challenges: Vec::new(),
            },
        );

        CreatedInviteInfo {
            invite_id,
            code: formatted,
            expires_at_unix_secs,
            max_attempts: INVITE_MAX_ATTEMPTS,
        }
    }

    pub async fn list_active_ids(&self) -> Vec<String> {
        let mut guard = self.sessions.lock().await;
        prune_invites_locked(&mut guard);
        guard.keys().cloned().collect()
    }

    pub async fn has_active(&self, invite_id: &str) -> bool {
        let mut guard = self.sessions.lock().await;
        prune_invites_locked(&mut guard);
        guard.contains_key(invite_id)
    }
}

fn prune_invites_locked(map: &mut HashMap<String, InviteSession>) {
    let now = Instant::now();
    map.retain(|_, s| {
        s.pending_challenges
            .retain(|c| now.saturating_duration_since(c.created_at) <= INVITE_CHALLENGE_TTL);
        s.expires_at > now && s.attempts_remaining > 0
    });
}

// --- Invite wire protocol outcome (types live in `sm_core::lan_crypto`) ---

pub struct InviteProcessOutcome {
    pub response: InviteWireResponse,
    /// True when the invite session has been consumed or permanently destroyed
    /// (after 3 failed attempts or expiry) and any Hub route must be removed.
    pub destroyed_or_consumed: bool,
}

fn decode_nonce_32(b64: &str) -> Result<[u8; LAN_NONCE_LEN], &'static str> {
    let raw = decode_base64(b64).map_err(|_| "invalid nonce base64")?;
    if raw.len() != LAN_NONCE_LEN {
        return Err("nonce must be 32 bytes");
    }
    let mut out = [0u8; LAN_NONCE_LEN];
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Process a single [`InviteWireRequest`] against the in-memory [`InviteRegistry`].
///
/// Guarantees:
/// - Strict `max_attempts = 3`: wrong `client_proof` decrements counter and drops the
///   challenge; reaching 0 immediately zeroizes and removes the session.
/// - Single-use consumption: a valid `client_proof` immediately removes the session
///   from memory before running snapshot export and Argon2id derivation.
pub async fn handle_invite_wire_request(
    paths: &SmPaths,
    invites: &InviteRegistry,
    req: InviteWireRequest,
) -> InviteProcessOutcome {
    match req {
        InviteWireRequest::Hello {
            invite_id,
            joiner_nonce_b64,
        } => {
            let invite_id = match validate_invite_id(&invite_id) {
                Ok(id) => id,
                Err(_) => {
                    return InviteProcessOutcome {
                        response: InviteWireResponse::Error {
                            code: "invalid_invite_id".into(),
                            message: "invalid pairing code ID".into(),
                            attempts_remaining: Some(0),
                            destroyed: true,
                        },
                        destroyed_or_consumed: true,
                    };
                }
            };
            let joiner_nonce = match decode_nonce_32(&joiner_nonce_b64) {
                Ok(n) => n,
                Err(msg) => {
                    return InviteProcessOutcome {
                        response: InviteWireResponse::Error {
                            code: "invalid_request".into(),
                            message: msg.into(),
                            attempts_remaining: None,
                            destroyed: false,
                        },
                        destroyed_or_consumed: false,
                    };
                }
            };

            let mut guard = invites.sessions.lock().await;
            prune_invites_locked(&mut guard);
            let Some(session) = guard.get_mut(&invite_id) else {
                return InviteProcessOutcome {
                    response: InviteWireResponse::Error {
                        code: "invalid_or_expired".into(),
                        message: "pairing code not found, expired, or already used".into(),
                        attempts_remaining: Some(0),
                        destroyed: true,
                    },
                    destroyed_or_consumed: true,
                };
            };

            let mut inviter_nonce = [0u8; LAN_NONCE_LEN];
            rand::thread_rng().fill_bytes(&mut inviter_nonce);
            if session.pending_challenges.len() >= MAX_PENDING_CHALLENGES_PER_INVITE {
                session.pending_challenges.remove(0);
            }
            session.pending_challenges.push(PendingInviteChallenge {
                joiner_nonce,
                inviter_nonce,
                created_at: Instant::now(),
            });
            let remaining = session.attempts_remaining;
            InviteProcessOutcome {
                response: InviteWireResponse::Challenge {
                    inviter_nonce_b64: encode_base64(&inviter_nonce),
                    attempts_remaining: remaining,
                },
                destroyed_or_consumed: false,
            }
        }
        InviteWireRequest::Prove {
            invite_id,
            joiner_nonce_b64,
            inviter_nonce_b64,
            client_proof_b64,
            salt_em_new_b64,
        } => {
            let invite_id = match validate_invite_id(&invite_id) {
                Ok(id) => id,
                Err(_) => {
                    return InviteProcessOutcome {
                        response: InviteWireResponse::Error {
                            code: "invalid_invite_id".into(),
                            message: "invalid pairing code ID".into(),
                            attempts_remaining: Some(0),
                            destroyed: true,
                        },
                        destroyed_or_consumed: true,
                    };
                }
            };
            let joiner_nonce = match decode_nonce_32(&joiner_nonce_b64) {
                Ok(n) => n,
                Err(msg) => {
                    return InviteProcessOutcome {
                        response: InviteWireResponse::Error {
                            code: "invalid_request".into(),
                            message: msg.into(),
                            attempts_remaining: None,
                            destroyed: false,
                        },
                        destroyed_or_consumed: false,
                    };
                }
            };
            let inviter_nonce = match decode_nonce_32(&inviter_nonce_b64) {
                Ok(n) => n,
                Err(msg) => {
                    return InviteProcessOutcome {
                        response: InviteWireResponse::Error {
                            code: "invalid_request".into(),
                            message: msg.into(),
                            attempts_remaining: None,
                            destroyed: false,
                        },
                        destroyed_or_consumed: false,
                    };
                }
            };
            let provided_proof = match decode_base64(&client_proof_b64) {
                Ok(bytes) if bytes.len() == 32 => bytes,
                _ => {
                    return InviteProcessOutcome {
                        response: InviteWireResponse::Error {
                            code: "invalid_request".into(),
                            message: "invalid client_proof_b64".into(),
                            attempts_remaining: None,
                            destroyed: false,
                        },
                        destroyed_or_consumed: false,
                    };
                }
            };
            let em_kdf = match KdfParams::new_with_salt_b64(salt_em_new_b64) {
                Ok(k) => k,
                Err(e) => {
                    return InviteProcessOutcome {
                        response: InviteWireResponse::Error {
                            code: "invalid_request".into(),
                            message: e.to_string(),
                            attempts_remaining: None,
                            destroyed: false,
                        },
                        destroyed_or_consumed: false,
                    };
                }
            };

            // Atomically validate the pending challenge and snapshot `secret_code`
            // without holding the lock across Argon2id.
            let secret_code_copy = {
                let mut guard = invites.sessions.lock().await;
                prune_invites_locked(&mut guard);
                let Some(session) = guard.get_mut(&invite_id) else {
                    return InviteProcessOutcome {
                        response: InviteWireResponse::Error {
                            code: "invalid_or_expired".into(),
                            message: "pairing code not found, expired, or already used".into(),
                            attempts_remaining: Some(0),
                            destroyed: true,
                        },
                        destroyed_or_consumed: true,
                    };
                };
                let idx = session.pending_challenges.iter().position(|c| {
                    ct_eq(&c.joiner_nonce, &joiner_nonce) && ct_eq(&c.inviter_nonce, &inviter_nonce)
                });
                let Some(idx) = idx else {
                    return InviteProcessOutcome {
                        response: InviteWireResponse::Error {
                            code: "invalid_challenge".into(),
                            message: "missing or expired invite handshake challenge".into(),
                            attempts_remaining: Some(session.attempts_remaining),
                            destroyed: false,
                        },
                        destroyed_or_consumed: false,
                    };
                };
                session.pending_challenges.remove(idx);
                session.secret_code.clone()
            };

            let id_for_kdf = invite_id.clone();
            let derived = tokio::task::spawn_blocking(move || {
                derive_invite_keys(
                    &id_for_kdf,
                    secret_code_copy.as_str(),
                    &joiner_nonce,
                    &inviter_nonce,
                )
            })
            .await;
            let keys = match derived {
                Ok(Ok(k)) => k,
                _ => {
                    return InviteProcessOutcome {
                        response: InviteWireResponse::Error {
                            code: "internal".into(),
                            message: "invite key derivation failed".into(),
                            attempts_remaining: None,
                            destroyed: false,
                        },
                        destroyed_or_consumed: false,
                    };
                }
            };

            let expected_client_proof = compute_invite_client_proof(
                &keys.mac_key,
                &invite_id,
                &joiner_nonce,
                &inviter_nonce,
            );

            if !ct_eq(&expected_client_proof, &provided_proof) {
                let mut guard = invites.sessions.lock().await;
                prune_invites_locked(&mut guard);
                let Some(session) = guard.get_mut(&invite_id) else {
                    return InviteProcessOutcome {
                        response: InviteWireResponse::Error {
                            code: "invalid_code_revoked".into(),
                            message: "pairing code has been revoked or expired".into(),
                            attempts_remaining: Some(0),
                            destroyed: true,
                        },
                        destroyed_or_consumed: true,
                    };
                };
                session.attempts_remaining = session.attempts_remaining.saturating_sub(1);
                let remaining = session.attempts_remaining;
                if remaining == 0 {
                    // Immediately remove & drop (zeroize) the invite session.
                    let removed = guard.remove(&invite_id);
                    drop(removed);
                    let _ = audit_append(
                        paths,
                        &AuditEvent::new("human", "machine.invite_revoked")
                            .with_host(&invite_id)
                            .with_result("error")
                            .with_error_code("invalid_code_revoked"),
                    );
                    return InviteProcessOutcome {
                        response: InviteWireResponse::Error {
                            code: "invalid_code_revoked".into(),
                            message: "pairing code revoked after too many failed attempts".into(),
                            attempts_remaining: Some(0),
                            destroyed: true,
                        },
                        destroyed_or_consumed: true,
                    };
                }
                return InviteProcessOutcome {
                    response: InviteWireResponse::Error {
                        code: "invalid_code".into(),
                        message: format!("invalid pairing code ({remaining} attempt(s) remaining)"),
                        attempts_remaining: Some(remaining),
                        destroyed: false,
                    },
                    destroyed_or_consumed: false,
                };
            }

            // Correct code! Atomically consume and remove session BEFORE expensive work
            // so concurrent requests can never reuse a one-time pairing code.
            let consumed_session = {
                let mut guard = invites.sessions.lock().await;
                guard.remove(&invite_id)
            };
            let Some(session) = consumed_session else {
                return InviteProcessOutcome {
                    response: InviteWireResponse::Error {
                        code: "invalid_or_expired".into(),
                        message: "pairing code already consumed or expired".into(),
                        attempts_remaining: Some(0),
                        destroyed: true,
                    },
                    destroyed_or_consumed: true,
                };
            };

            let paths_clone = paths.clone();
            let root_pw = session.root_password.clone();
            let kdf_clone = em_kdf.clone();
            let build_res = tokio::task::spawn_blocking(move || {
                let em_pw_key = derive_wrapping_key(root_pw.as_bytes(), &kdf_clone)?;
                let tar_gz = export_cluster_vault_tar_gz(&paths_clone)?;
                Ok::<_, sm_core::Error>((em_pw_key, tar_gz))
            })
            .await;

            let (em_pw_key, tar_gz) = match build_res {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => {
                    return InviteProcessOutcome {
                        response: InviteWireResponse::Error {
                            code: "snapshot_failed".into(),
                            message: format!("failed to prepare join snapshot: {e}"),
                            attempts_remaining: Some(0),
                            destroyed: true,
                        },
                        destroyed_or_consumed: true,
                    };
                }
                Err(e) => {
                    return InviteProcessOutcome {
                        response: InviteWireResponse::Error {
                            code: "internal".into(),
                            message: format!("invite snapshot worker failed: {e}"),
                            attempts_remaining: Some(0),
                            destroyed: true,
                        },
                        destroyed_or_consumed: true,
                    };
                }
            };

            let payload = InvitePayload {
                s_hub_b64: encode_base64(&*session.s_hub),
                s_device_vault_b64: encode_base64(&*session.s_device_vault),
                cluster_key: session.cluster_key.as_str().to_string(),
                hub_url: session.hub_url.clone(),
                hub_token: session.hub_token.as_ref().map(|t| t.as_str().to_string()),
                argon_em_out_b64: encode_base64(&*em_pw_key),
                argon_em_kdf: em_kdf,
                vault_files_tar_gz_b64: encode_base64(&tar_gz),
                lan_enabled: session.lan_enabled,
            };
            drop(session);

            let plaintext = match serde_json::to_vec(&payload) {
                Ok(bytes) => Zeroizing::new(bytes),
                Err(e) => {
                    return InviteProcessOutcome {
                        response: InviteWireResponse::Error {
                            code: "internal".into(),
                            message: format!("encode invite payload: {e}"),
                            attempts_remaining: Some(0),
                            destroyed: true,
                        },
                        destroyed_or_consumed: true,
                    };
                }
            };
            let (nonce, ciphertext) = match seal_invite_payload(
                &keys.enc_key,
                &invite_id,
                &joiner_nonce,
                &inviter_nonce,
                &plaintext,
            ) {
                Ok(pair) => pair,
                Err(e) => {
                    return InviteProcessOutcome {
                        response: InviteWireResponse::Error {
                            code: "internal".into(),
                            message: format!("encrypt invite payload: {e}"),
                            attempts_remaining: Some(0),
                            destroyed: true,
                        },
                        destroyed_or_consumed: true,
                    };
                }
            };
            let server_proof = compute_invite_server_proof(
                &keys.mac_key,
                &invite_id,
                &joiner_nonce,
                &inviter_nonce,
            );

            let _ = audit_append(
                paths,
                &AuditEvent::new("human", "machine.invite_consumed")
                    .with_host(&invite_id)
                    .with_result("ok"),
            );

            InviteProcessOutcome {
                response: InviteWireResponse::Accepted {
                    server_proof_b64: encode_base64(&server_proof),
                    nonce_b64: encode_base64(&nonce),
                    ciphertext_b64: encode_base64(&ciphertext),
                },
                destroyed_or_consumed: true,
            }
        }
    }
}

// --- Beacon & invite discovery wire formats ---

#[derive(Debug, Serialize, Deserialize)]
struct LanBeaconPayload {
    kind: String, // "announce" | "probe"
    machine_id: String,
    machine_name: String,
    platform: String,
    tcp_port: u16,
    timestamp_ms: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct LanInviteBeacon {
    kind: String, // "invite_announce" | "invite_probe"
    invite_id: String,
    #[serde(default)]
    tcp_port: u16,
}

pub fn configured_discovery_port() -> u16 {
    std::env::var(LAN_DISCOVERY_PORT_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(DEFAULT_LAN_DISCOVERY_PORT)
}

pub fn configured_bind_ip() -> Ipv4Addr {
    std::env::var(LAN_BIND_IP_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<Ipv4Addr>().ok())
        .unwrap_or(Ipv4Addr::UNSPECIFIED)
}

fn discovery_send_targets(bind_ip: Ipv4Addr, port: u16) -> Vec<SocketAddr> {
    if bind_ip.is_loopback() {
        vec![
            SocketAddr::new(IpAddr::V4(LAN_MULTICAST_ADDR), port),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        ]
    } else {
        vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), port),
            SocketAddr::new(IpAddr::V4(LAN_MULTICAST_ADDR), port),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        ]
    }
}

fn bind_discovery_udp_socket(bind_ip: Ipv4Addr, port: u16) -> anyhow::Result<UdpSocket> {
    let std_sock = create_reusable_udp_socket(Ipv4Addr::UNSPECIFIED, port)
        .or_else(|_| create_reusable_udp_socket(bind_ip, port))
        .with_context(|| format!("bind LAN discovery UDP socket on port {port}"))?;
    let _ = std_sock.set_broadcast(true);
    let _ = std_sock.set_multicast_ttl_v4(1);
    let _ = std_sock.set_multicast_loop_v4(true);
    if bind_ip.is_loopback() {
        // Ensure loopback-isolated tests emit and receive multicast strictly via lo0
        // so `src_addr.ip()` matches the TCP listener bound to `127.0.0.1`.
        set_multicast_interface_v4(&std_sock, Ipv4Addr::LOCALHOST);
        let _ = std_sock.join_multicast_v4(&LAN_MULTICAST_ADDR, &Ipv4Addr::LOCALHOST);
    } else {
        let _ = std_sock.join_multicast_v4(&LAN_MULTICAST_ADDR, &Ipv4Addr::UNSPECIFIED);
        let _ = std_sock.join_multicast_v4(&LAN_MULTICAST_ADDR, &Ipv4Addr::LOCALHOST);
    }
    std_sock.set_nonblocking(true)?;
    UdpSocket::from_std(std_sock).context("convert LAN discovery UDP socket to tokio")
}

#[cfg(unix)]
fn set_multicast_interface_v4(sock: &std::net::UdpSocket, iface: Ipv4Addr) {
    use std::os::unix::io::AsRawFd;
    let addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(iface.octets()),
    };
    let _ = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_MULTICAST_IF,
            (&addr as *const libc::in_addr).cast(),
            std::mem::size_of::<libc::in_addr>() as libc::socklen_t,
        )
    };
}

#[cfg(windows)]
fn set_multicast_interface_v4(_sock: &std::net::UdpSocket, _iface: Ipv4Addr) {}

#[cfg(unix)]
fn create_reusable_udp_socket(bind_ip: Ipv4Addr, port: u16) -> io::Result<std::net::UdpSocket> {
    use std::os::unix::io::FromRawFd;

    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let sock = unsafe { std::net::UdpSocket::from_raw_fd(fd) };

    let yes: libc::c_int = 1;
    let rc_reuse = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&yes as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc_reuse != 0 {
        return Err(io::Error::last_os_error());
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "linux",
        target_os = "android",
    ))]
    {
        let _ = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                (&yes as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
    }

    let addr = SocketAddr::new(IpAddr::V4(bind_ip), port);
    let SocketAddr::V4(v4) = addr else {
        unreachable!();
    };
    let sin = libc::sockaddr_in {
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
        ))]
        sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: v4.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(v4.ip().octets()),
        },
        sin_zero: [0; 8],
    };
    let rc_bind = unsafe {
        libc::bind(
            fd,
            (&sin as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc_bind != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sock)
}

#[cfg(windows)]
fn create_reusable_udp_socket(bind_ip: Ipv4Addr, port: u16) -> io::Result<std::net::UdpSocket> {
    std::net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(bind_ip), port))
}

async fn send_udp_best_effort(udp: &UdpSocket, packet: &[u8], targets: &[SocketAddr]) {
    for target in targets {
        if let Err(err) = udp.send_to(packet, *target).await {
            tracing::trace!(target = %target, error = %err, "LAN UDP beacon send skipped");
        }
    }
}

fn build_sealed_beacon_packet(
    cluster_key: &[u8; 32],
    identity: &LocalMachineIdentity,
    tcp_port: u16,
    kind: &str,
) -> Option<Vec<u8>> {
    let payload = LanBeaconPayload {
        kind: kind.to_string(),
        machine_id: identity.machine_id.clone(),
        machine_name: identity.name.clone(),
        platform: identity.platform.clone(),
        tcp_port,
        timestamp_ms: now_unix_ms(),
    };
    let json = serde_json::to_vec(&payload).ok()?;
    seal_lan_beacon(cluster_key, &json).ok()
}

fn build_invite_beacon_packet(kind: &str, invite_id: &str, tcp_port: u16) -> Option<Vec<u8>> {
    let msg = LanInviteBeacon {
        kind: kind.to_string(),
        invite_id: invite_id.to_string(),
        tcp_port,
    };
    let json = serde_json::to_vec(&msg).ok()?;
    let mut pkt = Vec::with_capacity(LAN_INVITE_MAGIC.len() + json.len());
    pkt.extend_from_slice(LAN_INVITE_MAGIC);
    pkt.extend_from_slice(&json);
    Some(pkt)
}

// --- Background LAN service (TCP server + UDP discovery) ---

pub type OnLanSyncCallback = Arc<dyn Fn() + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanServiceKey {
    pub machine_id: String,
    pub machine_name: String,
    pub platform: String,
    pub cluster_key_fingerprint: [u8; 32],
    pub bind_ip: Ipv4Addr,
    pub discovery_port: u16,
}

pub struct LanServiceHandle {
    pub key: LanServiceKey,
    pub tcp_port: u16,
    udp_socket: Arc<UdpSocket>,
    identity: LocalMachineIdentity,
    cluster_key: Arc<Zeroizing<[u8; 32]>>,
    send_targets: Vec<SocketAddr>,
    shutdown_tx: Option<watch::Sender<bool>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl LanServiceHandle {
    pub async fn send_probe(&self) {
        if let Some(pkt) =
            build_sealed_beacon_packet(&self.cluster_key, &self.identity, self.tcp_port, "probe")
        {
            send_udp_best_effort(&self.udp_socket, &pkt, &self.send_targets).await;
        }
    }

    pub async fn send_invite_announce_now(&self, invite_id: &str) {
        if let Some(pkt) = build_invite_beacon_packet("invite_announce", invite_id, self.tcp_port) {
            send_udp_best_effort(&self.udp_socket, &pkt, &self.send_targets).await;
        }
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        for handle in self.tasks.drain(..) {
            let _ = handle.await;
        }
    }
}

pub async fn start_lan_service(
    paths: SmPaths,
    identity: LocalMachineIdentity,
    key: LanServiceKey,
    peers: Arc<LanPeerTable>,
    invites: Arc<InviteRegistry>,
    on_peer_discovered: Option<OnLanSyncCallback>,
    on_sync_merged: Option<OnLanSyncCallback>,
) -> anyhow::Result<LanServiceHandle> {
    let cluster_key = Arc::new(identity.cluster_key_bytes()?);
    let tcp_listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(key.bind_ip), 0))
        .await
        .with_context(|| format!("bind LAN TCP server on {}:0", key.bind_ip))?;
    let tcp_port = tcp_listener.local_addr()?.port();

    let udp_socket = Arc::new(bind_discovery_udp_socket(key.bind_ip, key.discovery_port)?);
    let send_targets = discovery_send_targets(key.bind_ip, key.discovery_port);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // TCP accept loop
    let tcp_task = {
        let paths = paths.clone();
        let identity = identity.clone();
        let cluster_key = Arc::clone(&cluster_key);
        let invites = Arc::clone(&invites);
        let on_sync_merged = on_sync_merged.clone();
        let mut shutdown_rx = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    res = tcp_listener.accept() => {
                        let Ok((stream, _peer_addr)) = res else {
                            continue;
                        };
                        let paths = paths.clone();
                        let identity = identity.clone();
                        let cluster_key = Arc::clone(&cluster_key);
                        let invites = Arc::clone(&invites);
                        let on_sync_merged = on_sync_merged.clone();
                        tokio::spawn(async move {
                            if let Err(err) = handle_lan_tcp_connection(
                                stream,
                                &paths,
                                &identity,
                                &cluster_key,
                                &invites,
                                on_sync_merged.as_ref(),
                            )
                            .await
                            {
                                tracing::debug!("LAN TCP connection closed: {err:#}");
                            }
                        });
                    }
                }
            }
        })
    };

    // UDP receive loop
    let udp_rx_task = {
        let paths = paths.clone();
        let identity = identity.clone();
        let cluster_key = Arc::clone(&cluster_key);
        let udp = Arc::clone(&udp_socket);
        let peers = Arc::clone(&peers);
        let invites = Arc::clone(&invites);
        let rx_targets = send_targets.clone();
        let discovery_port = key.discovery_port;
        let mut shutdown_rx = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_LAN_UDP_PACKET];
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    res = udp.recv_from(&mut buf) => {
                        let Ok((n, src_addr)) = res else {
                            continue;
                        };
                        let pkt = &buf[..n];
                        handle_udp_packet(
                            pkt,
                            src_addr,
                            discovery_port,
                            tcp_port,
                            &rx_targets,
                            &paths,
                            &identity,
                            &cluster_key,
                            &udp,
                            &peers,
                            &invites,
                            on_peer_discovered.as_ref(),
                        )
                        .await;
                    }
                }
            }
        })
    };

    // UDP periodic announce loop (immediately sends initial announce + probe on startup).
    let udp_tx_task = {
        let identity = identity.clone();
        let cluster_key = Arc::clone(&cluster_key);
        let udp = Arc::clone(&udp_socket);
        let invites = Arc::clone(&invites);
        let targets = send_targets.clone();
        let mut shutdown_rx = shutdown_rx.clone();
        tokio::spawn(async move {
            if let Some(pkt) =
                build_sealed_beacon_packet(&cluster_key, &identity, tcp_port, "announce")
            {
                send_udp_best_effort(&udp, &pkt, &targets).await;
            }
            if let Some(pkt) =
                build_sealed_beacon_packet(&cluster_key, &identity, tcp_port, "probe")
            {
                send_udp_best_effort(&udp, &pkt, &targets).await;
            }
            let mut ticker = tokio::time::interval(LAN_BEACON_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        if let Some(pkt) = build_sealed_beacon_packet(&cluster_key, &identity, tcp_port, "announce") {
                            send_udp_best_effort(&udp, &pkt, &targets).await;
                        }
                        for inv_id in invites.list_active_ids().await {
                            if let Some(pkt) = build_invite_beacon_packet("invite_announce", &inv_id, tcp_port) {
                                send_udp_best_effort(&udp, &pkt, &targets).await;
                            }
                        }
                    }
                }
            }
        })
    };

    tracing::info!(
        bind_ip = %key.bind_ip,
        tcp_port,
        discovery_port = key.discovery_port,
        "LAN discovery and E2EE TCP server started"
    );

    Ok(LanServiceHandle {
        key,
        tcp_port,
        udp_socket,
        identity,
        cluster_key,
        send_targets,
        shutdown_tx: Some(shutdown_tx),
        tasks: vec![tcp_task, udp_rx_task, udp_tx_task],
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_udp_packet(
    pkt: &[u8],
    src_addr: SocketAddr,
    discovery_port: u16,
    local_tcp_port: u16,
    send_targets: &[SocketAddr],
    paths: &SmPaths,
    identity: &LocalMachineIdentity,
    cluster_key: &[u8; 32],
    udp: &UdpSocket,
    peers: &LanPeerTable,
    invites: &InviteRegistry,
    on_peer_discovered: Option<&OnLanSyncCallback>,
) {
    if pkt.starts_with(LAN_INVITE_MAGIC) {
        let Ok(msg) = serde_json::from_slice::<LanInviteBeacon>(&pkt[LAN_INVITE_MAGIC.len()..])
        else {
            return;
        };
        if msg.kind != "invite_probe" {
            return;
        }
        let Ok(invite_id) = validate_invite_id(&msg.invite_id) else {
            return;
        };
        if invites.has_active(&invite_id).await {
            if let Some(reply) =
                build_invite_beacon_packet("invite_announce", &invite_id, local_tcp_port)
            {
                let _ = udp.send_to(&reply, src_addr).await;
            }
        }
        return;
    }

    let Ok(Some(pt)) = open_lan_beacon(cluster_key, pkt) else {
        return;
    };
    let Ok(payload) = serde_json::from_slice::<LanBeaconPayload>(&pt) else {
        return;
    };
    if payload.machine_id == identity.machine_id
        || validate_machine_id(&payload.machine_id).is_err()
    {
        return;
    }
    if payload.tcp_port == 0 {
        return;
    }
    let now_ms = now_unix_ms();
    if (now_ms - payload.timestamp_ms).abs() > LAN_BEACON_CLOCK_SKEW_MS {
        return;
    }
    if let Ok(retired) = list_retired_machine_ids(paths) {
        if retired.iter().any(|id| id == &payload.machine_id) {
            peers.remove(&payload.machine_id);
            return;
        }
    }

    let peer_ip = if src_addr.ip().is_unspecified() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        src_addr.ip()
    };
    let info = LanPeerInfo {
        machine_id: payload.machine_id.clone(),
        machine_name: payload.machine_name,
        platform: payload.platform,
        addr: SocketAddr::new(peer_ip, payload.tcp_port),
        last_seen: Instant::now(),
    };
    let is_new = peers.upsert(info);
    if payload.kind == "probe" {
        if let Some(reply) =
            build_sealed_beacon_packet(cluster_key, identity, local_tcp_port, "announce")
        {
            if src_addr.port() == discovery_port {
                // On shared SO_REUSEPORT discovery ports, multicast the reply so the
                // probing peer receives it instead of macOS/Linux routing unicast back to us.
                send_udp_best_effort(udp, &reply, send_targets).await;
            } else {
                let _ = udp.send_to(&reply, src_addr).await;
            }
        }
    }
    if is_new {
        if let Some(cb) = on_peer_discovered {
            cb();
        }
    }
}

// --- TCP framing helpers ---

async fn write_plain_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    max_len: usize,
) -> anyhow::Result<()> {
    if bytes.is_empty() || bytes.len() > max_len {
        anyhow::bail!("LAN frame size {} exceeds limit {max_len}", bytes.len());
    }
    writer.write_u32(bytes.len() as u32).await?;
    writer.write_all(bytes).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_plain_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> anyhow::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > max_len {
        anyhow::bail!("LAN frame size {len} exceeds limit {max_len}");
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

async fn write_json_plain<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    val: &T,
    max_len: usize,
) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec(val)?;
    write_plain_frame(writer, &bytes, max_len).await
}

async fn read_json_plain<R: AsyncRead + Unpin, T: serde::de::DeserializeOwned>(
    reader: &mut R,
    max_len: usize,
) -> anyhow::Result<Option<T>> {
    let Some(bytes) = read_plain_frame(reader, max_len).await? else {
        return Ok(None);
    };
    Ok(Some(serde_json::from_slice(&bytes)?))
}

async fn write_enc_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    key: &[u8; 32],
    direction: &str,
    seq: &mut u64,
    val: &T,
) -> anyhow::Result<()> {
    let pt = Zeroizing::new(serde_json::to_vec(val)?);
    if pt.len() > MAX_LAN_TCP_FRAME_BYTES {
        anyhow::bail!("LAN encrypted payload exceeds limit");
    }
    let sealed = seal_lan_stream_frame(key, direction, *seq, &pt)?;
    *seq = seq.saturating_add(1);
    write_plain_frame(writer, &sealed, MAX_LAN_TCP_FRAME_BYTES + 64).await
}

async fn read_enc_frame<R: AsyncRead + Unpin, T: serde::de::DeserializeOwned>(
    reader: &mut R,
    key: &[u8; 32],
    direction: &str,
    seq: &mut u64,
) -> anyhow::Result<Option<T>> {
    let Some(wire) = read_plain_frame(reader, MAX_LAN_TCP_FRAME_BYTES + 64).await? else {
        return Ok(None);
    };
    let pt = open_lan_stream_frame(key, direction, *seq, &wire)?;
    *seq = seq.saturating_add(1);
    Ok(Some(serde_json::from_slice(&pt)?))
}

// --- LAN TCP `SMTCP02\0` handshake structs ---

#[derive(Debug, Serialize, Deserialize)]
struct LanTcpClientHello {
    machine_id: String,
    cluster_id: String,
    c_nonce_b64: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct LanTcpServerHello {
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    machine_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    s_nonce_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server_mac_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct LanTcpClientAuth {
    client_mac_b64: String,
}

// --- Inbound LAN TCP server dispatcher ---

async fn handle_lan_tcp_connection(
    mut stream: TcpStream,
    paths: &SmPaths,
    identity: &LocalMachineIdentity,
    cluster_key: &[u8; 32],
    invites: &InviteRegistry,
    on_sync_merged: Option<&OnLanSyncCallback>,
) -> anyhow::Result<()> {
    let _ = stream.set_nodelay(true);
    let mut magic = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut magic))
        .await
        .context("read LAN TCP magic timed out")??;

    if &magic == LAN_TCP_JOIN_MAGIC {
        return handle_inbound_join_connection(stream, paths, invites).await;
    }
    if &magic != LAN_TCP_CLUSTER_MAGIC {
        anyhow::bail!("unknown LAN TCP protocol magic");
    }

    // 1. Read ClientHello
    let Some(hello): Option<LanTcpClientHello> = tokio::time::timeout(
        Duration::from_secs(5),
        read_json_plain(&mut stream, MAX_LAN_HANDSHAKE_FRAME_BYTES),
    )
    .await??
    else {
        return Ok(());
    };

    let expected_cluster_id_hex = derive_cluster_id(cluster_key);
    let cluster_id_bytes = derive_cluster_id_bytes(cluster_key);
    let c_nonce = match decode_nonce_32(&hello.c_nonce_b64) {
        Ok(n) => n,
        Err(msg) => {
            let _ = write_json_plain(
                &mut stream,
                &LanTcpServerHello {
                    ok: false,
                    machine_id: None,
                    s_nonce_b64: None,
                    server_mac_b64: None,
                    error: Some(msg.into()),
                },
                MAX_LAN_HANDSHAKE_FRAME_BYTES,
            )
            .await;
            return Ok(());
        }
    };

    let is_retired = list_retired_machine_ids(paths)
        .map(|ids| ids.iter().any(|id| id == &hello.machine_id))
        .unwrap_or(false);
    if !ct_eq(
        hello.cluster_id.as_bytes(),
        expected_cluster_id_hex.as_bytes(),
    ) || validate_machine_id(&hello.machine_id).is_err()
        || hello.machine_id == identity.machine_id
        || is_retired
    {
        let _ = write_json_plain(
            &mut stream,
            &LanTcpServerHello {
                ok: false,
                machine_id: None,
                s_nonce_b64: None,
                server_mac_b64: None,
                error: Some("unauthorized cluster peer".into()),
            },
            MAX_LAN_HANDSHAKE_FRAME_BYTES,
        )
        .await;
        return Ok(());
    }

    // 2. Send ServerHello with fresh s_nonce and server_mac
    let mut s_nonce = [0u8; LAN_NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut s_nonce);
    let server_mac = compute_lan_tcp_server_mac(
        cluster_key,
        &cluster_id_bytes,
        &identity.machine_id,
        &hello.machine_id,
        &c_nonce,
        &s_nonce,
    );
    write_json_plain(
        &mut stream,
        &LanTcpServerHello {
            ok: true,
            machine_id: Some(identity.machine_id.clone()),
            s_nonce_b64: Some(encode_base64(&s_nonce)),
            server_mac_b64: Some(encode_base64(&server_mac)),
            error: None,
        },
        MAX_LAN_HANDSHAKE_FRAME_BYTES,
    )
    .await?;

    // 3. Receive and verify ClientAuth
    let Some(c_auth): Option<LanTcpClientAuth> = tokio::time::timeout(
        Duration::from_secs(5),
        read_json_plain(&mut stream, MAX_LAN_HANDSHAKE_FRAME_BYTES),
    )
    .await??
    else {
        return Ok(());
    };
    let provided_c_mac =
        decode_base64(&c_auth.client_mac_b64).map_err(|_| anyhow!("invalid client_mac_b64"))?;
    let expected_c_mac = compute_lan_tcp_client_mac(
        cluster_key,
        &cluster_id_bytes,
        &hello.machine_id,
        &identity.machine_id,
        &c_nonce,
        &s_nonce,
    );
    if !ct_eq(&provided_c_mac, &expected_c_mac) {
        anyhow::bail!("LAN TCP mutual authentication failed");
    }

    let keys = derive_lan_tcp_session_keys(cluster_key, &c_nonce, &s_nonce)?;
    let mut rx_seq = 0u64;
    let mut tx_seq = 0u64;

    // 4. Read encrypted PeerWireRequest
    let Some(req): Option<PeerWireRequest> = tokio::time::timeout(
        Duration::from_secs(120),
        read_enc_frame(&mut stream, &keys.c2s_key, "c2s", &mut rx_seq),
    )
    .await??
    else {
        return Ok(());
    };

    let resp =
        dispatch_lan_peer_request(paths, identity, &hello.machine_id, req, on_sync_merged).await;
    write_enc_frame(&mut stream, &keys.s2c_key, "s2c", &mut tx_seq, &resp).await?;
    Ok(())
}

async fn dispatch_lan_peer_request(
    paths: &SmPaths,
    identity: &LocalMachineIdentity,
    from_machine_id: &str,
    req: PeerWireRequest,
    on_sync_merged: Option<&OnLanSyncCallback>,
) -> PeerWireResponse {
    match req {
        PeerWireRequest::PeerRpc { method, params, .. } => {
            if !is_peer_rpc_allowed(&method) {
                let _ = audit_append(
                    paths,
                    &AuditEvent::new("agent", &format!("lan-peer-rpc:{method}"))
                        .with_host(from_machine_id)
                        .with_result("permission_denied")
                        .with_error_code("permission_denied"),
                );
                return PeerWireResponse::failure(RpcError::permission_denied(format!(
                    "method '{method}' is not allowed over LAN peer transport"
                )));
            }
            let sanitized = match sanitize_forwarded_params(&method, params, Some(identity)) {
                Ok(v) => v,
                Err(e) => return PeerWireResponse::failure(e),
            };
            // Bridge inbound LAN PeerRpc strictly through local `peer_forward.token`
            // so the daemon enforces `Principal::Agent` + `CallOrigin::PeerForwarded`.
            let agent_token = match read_agent_token(paths) {
                Ok(t) => t,
                Err(e) => {
                    return PeerWireResponse::failure(RpcError::new(
                        RpcErrorCode::Internal,
                        format!("read agent token failed: {e}"),
                    ));
                }
            };
            let peer_fwd_token = match read_peer_forward_token(paths) {
                Ok(t) => t,
                Err(e) => {
                    return PeerWireResponse::failure(RpcError::new(
                        RpcErrorCode::Internal,
                        format!("read peer_forward token failed: {e}"),
                    ));
                }
            };
            let mut client = match RpcClient::connect_peer_forwarded(
                &paths.socket_path(),
                agent_token.as_str(),
                peer_fwd_token.as_str(),
            )
            .await
            {
                Ok(c) => c,
                Err(e) => {
                    return PeerWireResponse::failure(RpcError::new(
                        RpcErrorCode::Internal,
                        format!("local daemon bridge connect failed: {e}"),
                    ));
                }
            };
            match client.call_raw(&method, sanitized).await {
                Ok(val) => PeerWireResponse::success(val),
                Err(err) => {
                    if let Some(rpc_err) = err.downcast_ref::<RpcError>() {
                        PeerWireResponse::failure(rpc_err.clone())
                    } else {
                        PeerWireResponse::failure(RpcError::exec_failed(err.to_string()))
                    }
                }
            }
        }
        PeerWireRequest::SyncExchange {
            sealed_bundle_b64, ..
        } => match handle_sync_exchange_local(paths, &sealed_bundle_b64, Some(from_machine_id)) {
            Ok(res) => {
                if let Some(cb) = on_sync_merged {
                    cb();
                }
                PeerWireResponse::success(serde_json::to_value(res).unwrap())
            }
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
        PeerWireRequest::Sealed { .. } => PeerWireResponse::failure(RpcError::invalid_params(
            "nested sealed request is not allowed inside LAN E2EE session",
        )),
    }
}

async fn handle_inbound_join_connection(
    mut stream: TcpStream,
    paths: &SmPaths,
    invites: &InviteRegistry,
) -> anyhow::Result<()> {
    let Some(hello): Option<InviteWireRequest> = tokio::time::timeout(
        Duration::from_secs(10),
        read_json_plain(&mut stream, MAX_JOIN_HELLO_BYTES),
    )
    .await??
    else {
        return Ok(());
    };
    if !matches!(hello, InviteWireRequest::Hello { .. }) {
        let _ = write_json_plain(
            &mut stream,
            &InviteWireResponse::Error {
                code: "invalid_request".into(),
                message: "expected hello frame first".into(),
                attempts_remaining: None,
                destroyed: false,
            },
            MAX_JOIN_PROVE_BYTES,
        )
        .await;
        return Ok(());
    }
    let outcome1 = handle_invite_wire_request(paths, invites, hello).await;
    let is_challenge = matches!(outcome1.response, InviteWireResponse::Challenge { .. });
    write_json_plain(&mut stream, &outcome1.response, MAX_JOIN_PROVE_BYTES).await?;
    if !is_challenge {
        return Ok(());
    }

    let Some(prove): Option<InviteWireRequest> = tokio::time::timeout(
        Duration::from_secs(30),
        read_json_plain(&mut stream, MAX_JOIN_PROVE_BYTES),
    )
    .await??
    else {
        return Ok(());
    };
    if !matches!(prove, InviteWireRequest::Prove { .. }) {
        let _ = write_json_plain(
            &mut stream,
            &InviteWireResponse::Error {
                code: "invalid_request".into(),
                message: "expected prove frame second".into(),
                attempts_remaining: None,
                destroyed: false,
            },
            MAX_JOIN_PROVE_BYTES,
        )
        .await;
        return Ok(());
    }
    let outcome2 = handle_invite_wire_request(paths, invites, prove).await;
    write_json_plain(&mut stream, &outcome2.response, MAX_JOIN_RESPONSE_BYTES).await?;
    Ok(())
}

// --- Outbound LAN TCP E2EE client ---

/// Marker error distinguishing network/transport failures (eligible for Hub fallback)
/// from application-level `RpcError`s returned by an authenticated peer.
#[derive(Debug)]
pub enum LanCallError {
    Transport(String),
    Remote(RpcError),
}

impl LanCallError {
    pub fn into_rpc_error(self) -> RpcError {
        match self {
            Self::Transport(msg) => RpcError::peer_unreachable(msg),
            Self::Remote(err) => err,
        }
    }
}

pub async fn send_peer_wire_request_via_lan(
    paths: &SmPaths,
    expected_machine_id: &str,
    peer_addr: SocketAddr,
    request: &PeerWireRequest,
    timeout_ms: u64,
) -> Result<serde_json::Value, LanCallError> {
    let local_identity = LocalMachineIdentity::load(paths)
        .map_err(|e| LanCallError::Transport(format!("local identity unavailable: {e}")))?;
    let cluster_key = local_identity
        .cluster_key_bytes()
        .map_err(|e| LanCallError::Transport(format!("invalid local cluster_key: {e}")))?;
    if let Ok(retired) = list_retired_machine_ids(paths) {
        if retired.iter().any(|id| id == expected_machine_id) {
            return Err(LanCallError::Remote(RpcError::permission_denied(format!(
                "target machine '{expected_machine_id}' has been revoked"
            ))));
        }
    }

    let mut stream = tokio::time::timeout(LAN_TCP_CONNECT_TIMEOUT, TcpStream::connect(peer_addr))
        .await
        .map_err(|_| LanCallError::Transport(format!("LAN TCP connect timeout to {peer_addr}")))?
        .map_err(|e| {
            LanCallError::Transport(format!("LAN TCP connect to {peer_addr} failed: {e}"))
        })?;
    let _ = stream.set_nodelay(true);

    let io_timeout = Duration::from_millis(timeout_ms.max(1_000));
    let res = tokio::time::timeout(io_timeout, async {
        stream
            .write_all(LAN_TCP_CLUSTER_MAGIC)
            .await
            .map_err(|e| LanCallError::Transport(format!("write magic failed: {e}")))?;

        let cluster_id_hex = derive_cluster_id(&cluster_key);
        let cluster_id_bytes = derive_cluster_id_bytes(&cluster_key);
        let mut c_nonce = [0u8; LAN_NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut c_nonce);

        write_json_plain(
            &mut stream,
            &LanTcpClientHello {
                machine_id: local_identity.machine_id.clone(),
                cluster_id: cluster_id_hex,
                c_nonce_b64: encode_base64(&c_nonce),
            },
            MAX_LAN_HANDSHAKE_FRAME_BYTES,
        )
        .await
        .map_err(|e| LanCallError::Transport(format!("send client hello failed: {e}")))?;

        let server_hello: LanTcpServerHello =
            read_json_plain(&mut stream, MAX_LAN_HANDSHAKE_FRAME_BYTES)
                .await
                .map_err(|e| LanCallError::Transport(format!("read server hello failed: {e}")))?
                .ok_or_else(|| {
                    LanCallError::Transport("peer closed connection during LAN handshake".into())
                })?;
        if !server_hello.ok {
            return Err(LanCallError::Transport(
                server_hello
                    .error
                    .unwrap_or_else(|| "LAN handshake rejected".into()),
            ));
        }
        let server_id = server_hello
            .machine_id
            .ok_or_else(|| LanCallError::Transport("missing server machine_id".into()))?;
        if server_id != expected_machine_id {
            return Err(LanCallError::Transport(format!(
                "LAN peer machine_id mismatch: expected {expected_machine_id}, got {server_id}"
            )));
        }
        let s_nonce = server_hello
            .s_nonce_b64
            .as_deref()
            .ok_or_else(|| LanCallError::Transport("missing s_nonce".into()))
            .and_then(|s| decode_nonce_32(s).map_err(|m| LanCallError::Transport(m.into())))?;
        let server_mac_raw = server_hello
            .server_mac_b64
            .as_deref()
            .ok_or_else(|| LanCallError::Transport("missing server_mac".into()))
            .and_then(|s| {
                decode_base64(s).map_err(|m| LanCallError::Transport(format!("invalid mac: {m}")))
            })?;
        let expected_s_mac = compute_lan_tcp_server_mac(
            &cluster_key,
            &cluster_id_bytes,
            &server_id,
            &local_identity.machine_id,
            &c_nonce,
            &s_nonce,
        );
        if !ct_eq(&server_mac_raw, &expected_s_mac) {
            return Err(LanCallError::Transport(
                "LAN server mutual authentication MAC mismatch".into(),
            ));
        }

        let client_mac = compute_lan_tcp_client_mac(
            &cluster_key,
            &cluster_id_bytes,
            &local_identity.machine_id,
            &server_id,
            &c_nonce,
            &s_nonce,
        );
        write_json_plain(
            &mut stream,
            &LanTcpClientAuth {
                client_mac_b64: encode_base64(&client_mac),
            },
            MAX_LAN_HANDSHAKE_FRAME_BYTES,
        )
        .await
        .map_err(|e| LanCallError::Transport(format!("send client auth failed: {e}")))?;

        let keys = derive_lan_tcp_session_keys(&cluster_key, &c_nonce, &s_nonce)
            .map_err(|e| LanCallError::Transport(e.to_string()))?;
        let mut tx_seq = 0u64;
        let mut rx_seq = 0u64;

        write_enc_frame(&mut stream, &keys.c2s_key, "c2s", &mut tx_seq, request)
            .await
            .map_err(|e| LanCallError::Transport(format!("write encrypted request failed: {e}")))?;

        let wire_resp: PeerWireResponse =
            read_enc_frame(&mut stream, &keys.s2c_key, "s2c", &mut rx_seq)
                .await
                .map_err(|e| {
                    LanCallError::Transport(format!("read encrypted response failed: {e}"))
                })?
                .ok_or_else(|| {
                    LanCallError::Transport("peer closed LAN E2EE connection before reply".into())
                })?;

        if wire_resp.ok {
            wire_resp.result.ok_or_else(|| {
                LanCallError::Remote(RpcError::new(
                    RpcErrorCode::Internal,
                    "LAN peer returned empty result",
                ))
            })
        } else {
            Err(LanCallError::Remote(wire_resp.error.unwrap_or_else(|| {
                RpcError::exec_failed("LAN peer returned error without details")
            })))
        }
    })
    .await;

    match res {
        Ok(inner) => inner,
        Err(_) => Err(LanCallError::Transport(format!(
            "LAN TCP request timed out to {peer_addr}"
        ))),
    }
}

// --- Outbound pairing discovery & join clients ---

/// Broadcast an `invite_probe` containing ONLY `{ invite_id }` and listen for an
/// `invite_announce` unicast reply from the inviter on the local LAN.
pub async fn discover_invite_on_lan(invite_id: &str, timeout: Duration) -> Option<SocketAddr> {
    let port = configured_discovery_port();
    let bind_ip = configured_bind_ip();
    let std_sock = std::net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
        .or_else(|_| std::net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(bind_ip), 0)))
        .ok()?;
    let _ = std_sock.set_broadcast(true);
    let _ = std_sock.set_multicast_ttl_v4(1);
    let _ = std_sock.set_multicast_loop_v4(true);
    if bind_ip.is_loopback() {
        set_multicast_interface_v4(&std_sock, Ipv4Addr::LOCALHOST);
    }
    std_sock.set_nonblocking(true).ok()?;
    let udp = UdpSocket::from_std(std_sock).ok()?;

    let pkt = build_invite_beacon_packet("invite_probe", invite_id, 0)?;
    let targets = discovery_send_targets(bind_ip, port);
    send_udp_best_effort(&udp, &pkt, &targets).await;

    let deadline = Instant::now() + timeout;
    let mut buf = vec![0u8; MAX_LAN_UDP_PACKET];
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, udp.recv_from(&mut buf)).await {
            Ok(Ok((n, src_addr))) => {
                let raw = &buf[..n];
                if !raw.starts_with(LAN_INVITE_MAGIC) {
                    continue;
                }
                let Ok(msg) =
                    serde_json::from_slice::<LanInviteBeacon>(&raw[LAN_INVITE_MAGIC.len()..])
                else {
                    continue;
                };
                if msg.kind == "invite_announce"
                    && msg.invite_id.eq_ignore_ascii_case(invite_id)
                    && msg.tcp_port > 0
                {
                    let ip = if src_addr.ip().is_unspecified() {
                        IpAddr::V4(Ipv4Addr::LOCALHOST)
                    } else {
                        src_addr.ip()
                    };
                    return Some(SocketAddr::new(ip, msg.tcp_port));
                }
            }
            _ => break,
        }
    }
    None
}

/// Complete the two-step invite handshake directly over LAN TCP (`SMJOIN1\0`).
pub async fn join_via_lan_tcp(
    peer_addr: SocketAddr,
    invite_id: &str,
    secret_code: &str,
) -> anyhow::Result<InvitePayload> {
    let mut stream = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(peer_addr))
        .await
        .with_context(|| format!("connect to inviter at {peer_addr} timed out"))?
        .with_context(|| format!("connect to inviter at {peer_addr}"))?;
    let _ = stream.set_nodelay(true);
    stream.write_all(LAN_TCP_JOIN_MAGIC).await?;

    let mut joiner_nonce = [0u8; LAN_NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut joiner_nonce);

    write_json_plain(
        &mut stream,
        &InviteWireRequest::Hello {
            invite_id: invite_id.to_string(),
            joiner_nonce_b64: encode_base64(&joiner_nonce),
        },
        MAX_JOIN_HELLO_BYTES,
    )
    .await?;

    let hello_resp: InviteWireResponse = tokio::time::timeout(
        Duration::from_secs(10),
        read_json_plain(&mut stream, MAX_JOIN_PROVE_BYTES),
    )
    .await??
    .ok_or_else(|| anyhow!("inviter closed connection after hello"))?;

    let inviter_nonce = match hello_resp {
        InviteWireResponse::Challenge {
            inviter_nonce_b64, ..
        } => decode_nonce_32(&inviter_nonce_b64).map_err(|m| anyhow!(m))?,
        InviteWireResponse::Error { message, .. } => {
            anyhow::bail!("{message}");
        }
        InviteWireResponse::Accepted { .. } => {
            anyhow::bail!("unexpected invite response during hello");
        }
    };

    let id_owned = invite_id.to_string();
    let secret_owned = Zeroizing::new(secret_code.to_string());
    let cn = joiner_nonce;
    let sn = inviter_nonce;
    let (prove_req, keys) = tokio::task::spawn_blocking(move || {
        build_invite_prove_sync(&id_owned, secret_owned.as_str(), &cn, &sn)
    })
    .await??;

    write_json_plain(&mut stream, &prove_req, MAX_JOIN_PROVE_BYTES).await?;

    let prove_resp: InviteWireResponse = tokio::time::timeout(
        Duration::from_secs(30),
        read_json_plain(&mut stream, MAX_JOIN_RESPONSE_BYTES),
    )
    .await??
    .ok_or_else(|| anyhow!("inviter closed connection after prove"))?;

    Ok(open_invite_accepted_response(
        prove_resp,
        invite_id,
        &joiner_nonce,
        &inviter_nonce,
        &keys.mac_key,
        &keys.enc_key,
    )?)
}

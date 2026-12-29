//! Built-in zero-trust central Hub server (`sm hub`), blind ciphertext bundle
//! storage with retired-machine garbage collection, mutual challenge-response
//! HMAC authentication (`v2`), full-connection AEAD transport encryption,
//! reverse-tunnel peer registry, and end-to-end encrypted (E2EE) peer RPC
//! client & worker APIs.
//!
//! # Zero-trust security model
//! - The Hub server only holds `HubAuthToken` (access control) and stores
//!   opaque `SMSYNC1\0` sealed bundles on disk (`<data_dir>/bundles/`).
//! - The Hub server NEVER possesses `cluster_key`, vault master keys, or secret
//!   plaintext.
//! - Clients and the Hub perform mutual challenge-response HMAC-SHA256
//!   authentication (`sm/hub/client-auth-v2` and `sm/hub/server-auth-v2`) with
//!   independent 32-byte server & client nonces, so `HubAuthToken` is never
//!   transmitted on the wire and rogue/spoofed Hubs cannot forge `{ ok: true }`.
//! - Immediately after handshake, both sides derive directional session keys
//!   (`c2s_key`, `s2c_key`) via RFC 5869 HKDF-SHA256 and wrap every subsequent
//!   frame in XChaCha20-Poly1305 AEAD bound to `sm/hub/frame-v2:{dir}:{seq}`.
//! - Real-time peer RPC frames remain end-to-end encrypted (`SME2EE1\0`, HKDF +
//!   XChaCha20-Poly1305) between managed machines using `cluster_key`, with
//!   strict AAD binding on `(request_id, from_machine, to_machine, direction)`
//!   plus an encrypted UTC timestamp window and in-memory replay guard.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context};
use fs_err as fs;
use serde::{Deserialize, Serialize};
use sm_core::crypto::{decrypt_entry, encrypt_entry, KdfParams, MasterKey, NONCE_LEN};
use sm_core::hub_e2ee::{
    ct_eq, decode_base64, derive_cluster_id, encode_base64, generate_challenge_nonce, hmac_sha256,
    new_hub_request_id, now_rfc3339, now_unix_secs, open_e2ee_frame, open_e2ee_frame_with_ts,
    seal_e2ee_frame, E2eeReplayGuard, HubAuthToken, HUB_CHALLENGE_NONCE_LEN,
};
use sm_core::platform::private_fs;
use sm_core::{
    export_sync_bundle, merge_sync_bundle, open_sync_bundle, seal_sync_bundle, validate_machine_id,
    validate_machine_name, validate_machine_selector, LocalMachineIdentity, MachineStore, SmPaths,
    SyncItemKind, SyncMergeSummary, TombstoneStore, MAX_SYNC_BUNDLE_BYTES, SYNC_ENVELOPE_MAGIC,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Mutex, Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio::time;
use zeroize::Zeroizing;

const HUB_STATE_FILENAME: &str = "hub_state.json";
const HUB_STATE_FORMAT_VERSION: u32 = 1;
const ROOT_AUTH_MAX_FAILURES: u32 = 5;
const ROOT_AUTH_LOCK_SECS: i64 = 60;
const MASTER_SHARE_LEN: usize = 32;

/// Wire protocol version spoken by `sm hub`.
pub const HUB_PROTOCOL_VERSION: u32 = 2;
/// Maximum wire frame size before authentication completes (prevents unauth OOM DoS).
pub const MAX_AUTH_FRAME_BYTES: usize = 16 * 1024;
/// Maximum wire frame size after authentication completes.
pub const MAX_HUB_FRAME_BYTES: usize = MAX_SYNC_BUNDLE_BYTES + 64 * 1024;
/// Default handshake timeout for newly accepted TCP connections.
pub const DEFAULT_HUB_AUTH_TIMEOUT: Duration = Duration::from_secs(10);
/// Default idle read timeout for authenticated client sessions (prevents slowloris exhaustion).
pub const DEFAULT_HUB_CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Default maximum concurrent client + tunnel connections accepted by the Hub.
pub const MAX_HUB_CONCURRENT_CONNECTIONS: usize = 256;
/// Default relay RPC wait timeout in milliseconds (65s).
pub const DEFAULT_HUB_RELAY_TIMEOUT_MS: u64 = 65_000;
/// Hard ceiling for per-request relay timeout in milliseconds (5 min).
pub const MAX_HUB_RELAY_TIMEOUT_MS: u64 = 300_000;
/// Default keepalive ping interval on reverse tunnel connections.
pub const DEFAULT_HUB_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
/// Default keepalive idle timeout before tearing down a silent tunnel.
pub const DEFAULT_HUB_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(45);

const DEFAULT_CLUSTER_NAMESPACE: &str = "default";
const HUB_CLIENT_AUTH_V2_DOMAIN: &[u8] = b"sm/hub/client-auth-v2";
const HUB_SERVER_AUTH_V2_DOMAIN: &[u8] = b"sm/hub/server-auth-v2";
const HUB_TRANSPORT_HKDF_INFO_V2: &[u8] = b"sm/hub/transport-session-v2";
/// Overhead added by `sm_core::crypto::encrypt_entry`: 1B version + 24B XNonce + 16B Poly1305 tag.
const HUB_ENCRYPTED_FRAME_OVERHEAD: usize = 1 + NONCE_LEN + 16;
/// Maximum machine IDs accepted in a single `SyncPrune` request.
const MAX_HUB_PRUNE_BATCH: usize = 1024;

const TUNNEL_CHANNEL_CAPACITY: usize = 64;
const TUNNEL_BACKOFF_INITIAL: Duration = Duration::from_millis(100);
const TUNNEL_BACKOFF_MAX: Duration = Duration::from_secs(5);

/// Parse a Hub address in `tcp://host:port`, `smhub://host:port`, or `host:port`
/// form into a `host:port` string suitable for `TcpStream::connect`.
pub fn parse_hub_addr(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("hub address must not be empty");
    }
    let stripped = if let Some(rest) = trimmed.strip_prefix("tcp://") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("smhub://") {
        rest
    } else if trimmed.contains("://") {
        bail!("unsupported hub address scheme (expected tcp://, smhub://, or host:port)");
    } else {
        trimmed
    };

    let host_port = stripped.trim_end_matches('/');
    if host_port.is_empty()
        || host_port.contains('/')
        || host_port.contains('?')
        || host_port.contains('#')
        || host_port.contains('@')
        || host_port.chars().any(char::is_whitespace)
    {
        bail!("invalid hub address '{raw}'");
    }

    let (host, port_str) = if host_port.starts_with('[') {
        let Some(end_bracket) = host_port.find(']') else {
            bail!("invalid IPv6 hub address '{raw}'");
        };
        let host = &host_port[1..end_bracket];
        let rest = &host_port[end_bracket + 1..];
        let Some(port_str) = rest.strip_prefix(':') else {
            bail!("hub address '{raw}' must include ':port'");
        };
        (host, port_str)
    } else {
        let Some((host, port_str)) = host_port.rsplit_once(':') else {
            bail!("hub address '{raw}' must include ':port'");
        };
        if host.contains(':') {
            bail!("IPv6 hub address must wrap host in brackets: '{raw}'");
        }
        (host, port_str)
    };

    if host.is_empty() {
        bail!("hub address host must not be empty");
    }
    let port: u16 = port_str
        .parse()
        .with_context(|| format!("invalid port in hub address '{raw}'"))?;
    if port == 0 {
        bail!("hub address port must be non-zero");
    }

    Ok(host_port.to_string())
}

/// Stable wire error codes returned by the Hub server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubErrorCode {
    AuthFailed,
    MachineRevoked,
    InvalidRequest,
    TargetOffline,
    RelayTimeout,
    PayloadTooLarge,
    Internal,
}

/// Structured client-side Hub error for programmatic matching by callers/daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubClientError {
    AuthFailed(String),
    MachineRevoked(String),
    TargetOffline(String),
    RelayTimeout(String),
    PayloadTooLarge(String),
    InvalidRequest(String),
    Protocol(String),
}

impl std::fmt::Display for HubClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AuthFailed(msg) => write!(f, "hub auth_failed: {msg}"),
            Self::MachineRevoked(msg) => write!(f, "hub machine_revoked: {msg}"),
            Self::TargetOffline(msg) => write!(f, "hub target_offline: {msg}"),
            Self::RelayTimeout(msg) => write!(f, "hub relay_timeout: {msg}"),
            Self::PayloadTooLarge(msg) => write!(f, "hub payload_too_large: {msg}"),
            Self::InvalidRequest(msg) => write!(f, "hub invalid_request: {msg}"),
            Self::Protocol(msg) => write!(f, "hub protocol error: {msg}"),
        }
    }
}

impl std::error::Error for HubClientError {}

impl HubClientError {
    fn from_wire(code: HubErrorCode, message: String) -> Self {
        match code {
            HubErrorCode::AuthFailed => Self::AuthFailed(message),
            HubErrorCode::MachineRevoked => Self::MachineRevoked(message),
            HubErrorCode::TargetOffline => Self::TargetOffline(message),
            HubErrorCode::RelayTimeout => Self::RelayTimeout(message),
            HubErrorCode::PayloadTooLarge => Self::PayloadTooLarge(message),
            HubErrorCode::InvalidRequest => Self::InvalidRequest(message),
            HubErrorCode::Internal => Self::Protocol(message),
        }
    }
}

/// Authenticated connection role on the Hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubClientRole {
    Client,
    Tunnel,
}

impl HubClientRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Tunnel => "tunnel",
        }
    }
}

/// Step 1 of connection handshake (Server -> Client).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubChallengeFrame {
    pub version: u32,
    pub nonce_b64: String,
    pub server_time: i64,
}

/// Step 2 of connection handshake (Client -> Server).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubAuthFrame {
    pub version: u32,
    pub role: HubClientRole,
    pub machine_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// Non-sensitive derived cluster namespace (`hex(SHA256("sm-cluster-id-v1" || cluster_key))`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<String>,
    /// Fresh 32-byte client CSPRNG nonce (Base64) for mutual authentication and session HKDF.
    pub client_nonce_b64: String,
    pub mac_b64: String,
}

/// Step 3 of connection handshake (Server -> Client).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubAuthResultFrame {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<HubErrorCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Mutual-authentication MAC computed by the Hub server over `(server_nonce, client_nonce, role, machine_id, cluster_namespace)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_mac_b64: Option<String>,
}

/// Opaque sealed sync bundle returned from Hub blind storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubStoredBundle {
    pub machine_id: String,
    pub sealed_bundle_b64: String,
    pub size_bytes: usize,
}

/// Metadata describing a managed machine currently connected via reverse tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubOnlinePeer {
    pub machine_id: String,
    pub machine_name: String,
    pub platform: String,
    pub connected_at: String,
}

/// E2EE relay reply carried back to the caller by the Hub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubRelayResult {
    pub request_id: String,
    pub from_machine_id: String,
    pub to_machine_id: String,
    pub e2ee_frame: String,
}

/// Client-role request frames sent after authentication.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HubRequest {
    SyncPut {
        machine_id: String,
        sealed_bundle_b64: String,
    },
    SyncPullAll {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exclude_machine_id: Option<String>,
    },
    SyncPrune {
        machine_ids: Vec<String>,
    },
    ListOnline,
    RelayRpc {
        request_id: String,
        from_machine_id: String,
        target_selector: String,
        e2ee_frame: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
    RegisterClusterShare {
        cluster_id: String,
        root_password: String,
        s_hub_b64: String,
    },
    FetchOnlineShare {
        cluster_id: String,
        machine_id: String,
    },
    RevokeMachines {
        cluster_id: String,
        machine_ids: Vec<String>,
    },
    VerifyRootPassword {
        root_password: String,
    },
    InviteRegister {
        invite_id: String,
        ttl_ms: u64,
    },
    InviteCancel {
        invite_id: String,
    },
    Ping,
}

/// Client-role response frames returned by the Hub.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HubResponse {
    Ok {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bundles: Option<Vec<HubStoredBundle>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peers: Option<Vec<HubOnlinePeer>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relay: Option<HubRelayResult>,
    },
    SyncPruneAck {
        pruned_machine_ids: Vec<String>,
    },
    OnlineShare {
        s_hub_b64: String,
    },
    RevokeAck {
        revoked_machine_ids: Vec<String>,
    },
    Error {
        code: HubErrorCode,
        message: String,
    },
}

/// Unauthenticated, strictly rate-limited invite relay frame sent on frame 2
/// (after `HubChallengeFrame`) by a new machine joining with `--code`.
///
/// The Hub server only holds temporary `(invite_id -> cluster_id, inviter_machine_id, expires_at)`
/// routing metadata; it never sees `secret_code`, vault shares, or plaintext payloads.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubInviteExchangeFrame {
    pub version: u32,
    pub op: String, // "invite_exchange"
    pub invite_id: String,
    pub payload_json: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubInviteExchangeReply {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_json: Option<serde_json::Value>,
    #[serde(default)]
    pub destroyed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Server-to-worker frames sent over an active reverse tunnel.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HubToTunnelFrame {
    RelayRequest {
        request_id: String,
        from_machine_id: String,
        to_machine_id: String,
        e2ee_frame: String,
    },
    InviteRelay {
        request_id: String,
        invite_id: String,
        payload_json: serde_json::Value,
    },
    Revoked {
        reason: String,
    },
    Ping {
        ts: i64,
        /// Optional invalidation hint; older v2 receivers ignore this field.
        #[serde(default)]
        sync_changed: bool,
    },
    Pong {
        ts: i64,
    },
}

/// Worker-to-server frames sent over an active reverse tunnel.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum TunnelToHubFrame {
    RelayResponse {
        request_id: String,
        e2ee_frame: String,
    },
    RelayError {
        request_id: String,
        code: HubErrorCode,
        message: String,
    },
    InviteRelayResponse {
        request_id: String,
        payload_json: serde_json::Value,
        #[serde(default)]
        destroyed: bool,
    },
    Ping {
        ts: i64,
    },
    Pong {
        ts: i64,
    },
}

/// Write a `u32` big-endian length-prefixed UTF-8 JSON frame.
pub async fn write_frame<W, T>(writer: &mut W, frame: &T, max_len: usize) -> anyhow::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(frame).context("encode hub frame json")?;
    if payload.is_empty() || payload.len() > max_len {
        return Err(HubClientError::PayloadTooLarge(format!(
            "hub frame size {} exceeds limit {}",
            payload.len(),
            max_len
        ))
        .into());
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| HubClientError::PayloadTooLarge("hub frame length exceeds u32".into()))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Read a `u32` big-endian length-prefixed UTF-8 JSON frame, enforcing `max_len`.
///
/// Returns `Ok(None)` on clean EOF before the 4-byte length prefix.
pub async fn read_frame<R, T>(reader: &mut R, max_len: usize) -> anyhow::Result<Option<T>>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    let mut read = 0usize;
    while read < 4 {
        let n = reader.read(&mut len_buf[read..]).await?;
        if n == 0 {
            if read == 0 {
                return Ok(None);
            }
            return Err(
                HubClientError::Protocol("unexpected EOF reading frame length".into()).into(),
            );
        }
        read += n;
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(HubClientError::Protocol("zero-length hub frame".into()).into());
    }
    if len > max_len {
        return Err(HubClientError::PayloadTooLarge(format!(
            "hub frame length {len} exceeds maximum {max_len}"
        ))
        .into());
    }

    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let frame: T = serde_json::from_slice(&buf)
        .map_err(|e| HubClientError::Protocol(format!("decode hub frame json: {e}")))?;
    Ok(Some(frame))
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) -> anyhow::Result<()> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| anyhow!("canonical hub auth field exceeds u32 length"))?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

/// Compute the v2 client authentication MAC:
/// `HMAC-SHA256(hub_token, "sm/hub/client-auth-v2" || LP(server_nonce, client_nonce, role, machine_id, machine_name, platform, cluster_namespace))`.
#[allow(clippy::too_many_arguments)]
pub fn compute_hub_client_auth_v2_mac(
    token: &HubAuthToken,
    server_nonce: &[u8; HUB_CHALLENGE_NONCE_LEN],
    client_nonce: &[u8; HUB_CHALLENGE_NONCE_LEN],
    role: &str,
    machine_id: &str,
    machine_name: Option<&str>,
    platform: Option<&str>,
    cluster_namespace: &str,
) -> anyhow::Result<[u8; 32]> {
    let name_s = machine_name.unwrap_or("");
    let plat_s = platform.unwrap_or("");
    let mut buf = Vec::with_capacity(
        HUB_CLIENT_AUTH_V2_DOMAIN.len()
            + 28
            + HUB_CHALLENGE_NONCE_LEN * 2
            + role.len()
            + machine_id.len()
            + name_s.len()
            + plat_s.len()
            + cluster_namespace.len(),
    );
    buf.extend_from_slice(HUB_CLIENT_AUTH_V2_DOMAIN);
    push_len_prefixed(&mut buf, server_nonce)?;
    push_len_prefixed(&mut buf, client_nonce)?;
    push_len_prefixed(&mut buf, role.as_bytes())?;
    push_len_prefixed(&mut buf, machine_id.as_bytes())?;
    push_len_prefixed(&mut buf, name_s.as_bytes())?;
    push_len_prefixed(&mut buf, plat_s.as_bytes())?;
    push_len_prefixed(&mut buf, cluster_namespace.as_bytes())?;
    Ok(hmac_sha256(token.as_bytes(), &buf))
}

/// Compute the Base64-encoded v2 client authentication MAC.
#[allow(clippy::too_many_arguments)]
pub fn compute_hub_client_auth_v2_mac_b64(
    token: &HubAuthToken,
    server_nonce: &[u8; HUB_CHALLENGE_NONCE_LEN],
    client_nonce: &[u8; HUB_CHALLENGE_NONCE_LEN],
    role: &str,
    machine_id: &str,
    machine_name: Option<&str>,
    platform: Option<&str>,
    cluster_namespace: &str,
) -> anyhow::Result<String> {
    let mac = compute_hub_client_auth_v2_mac(
        token,
        server_nonce,
        client_nonce,
        role,
        machine_id,
        machine_name,
        platform,
        cluster_namespace,
    )?;
    Ok(encode_base64(&mac))
}

/// Constant-time verify a Base64-encoded v2 client authentication MAC.
#[allow(clippy::too_many_arguments)]
pub fn verify_hub_client_auth_v2_mac(
    token: &HubAuthToken,
    server_nonce: &[u8; HUB_CHALLENGE_NONCE_LEN],
    client_nonce: &[u8; HUB_CHALLENGE_NONCE_LEN],
    role: &str,
    machine_id: &str,
    machine_name: Option<&str>,
    platform: Option<&str>,
    cluster_namespace: &str,
    response_b64: &str,
) -> bool {
    let Ok(provided) = decode_base64(response_b64) else {
        return false;
    };
    if provided.len() != 32 {
        return false;
    }
    let Ok(expected) = compute_hub_client_auth_v2_mac(
        token,
        server_nonce,
        client_nonce,
        role,
        machine_id,
        machine_name,
        platform,
        cluster_namespace,
    ) else {
        return false;
    };
    ct_eq(&provided, &expected)
}

/// Compute the v2 server mutual-authentication MAC:
/// `HMAC-SHA256(hub_token, "sm/hub/server-auth-v2" || LP(server_nonce, client_nonce, role, machine_id, cluster_namespace))`.
pub fn compute_hub_server_auth_v2_mac(
    token: &HubAuthToken,
    server_nonce: &[u8; HUB_CHALLENGE_NONCE_LEN],
    client_nonce: &[u8; HUB_CHALLENGE_NONCE_LEN],
    role: &str,
    machine_id: &str,
    cluster_namespace: &str,
) -> anyhow::Result<[u8; 32]> {
    let mut buf = Vec::with_capacity(
        HUB_SERVER_AUTH_V2_DOMAIN.len()
            + 20
            + HUB_CHALLENGE_NONCE_LEN * 2
            + role.len()
            + machine_id.len()
            + cluster_namespace.len(),
    );
    buf.extend_from_slice(HUB_SERVER_AUTH_V2_DOMAIN);
    push_len_prefixed(&mut buf, server_nonce)?;
    push_len_prefixed(&mut buf, client_nonce)?;
    push_len_prefixed(&mut buf, role.as_bytes())?;
    push_len_prefixed(&mut buf, machine_id.as_bytes())?;
    push_len_prefixed(&mut buf, cluster_namespace.as_bytes())?;
    Ok(hmac_sha256(token.as_bytes(), &buf))
}

/// Compute the Base64-encoded v2 server mutual-authentication MAC.
pub fn compute_hub_server_auth_v2_mac_b64(
    token: &HubAuthToken,
    server_nonce: &[u8; HUB_CHALLENGE_NONCE_LEN],
    client_nonce: &[u8; HUB_CHALLENGE_NONCE_LEN],
    role: &str,
    machine_id: &str,
    cluster_namespace: &str,
) -> anyhow::Result<String> {
    let mac = compute_hub_server_auth_v2_mac(
        token,
        server_nonce,
        client_nonce,
        role,
        machine_id,
        cluster_namespace,
    )?;
    Ok(encode_base64(&mac))
}

/// Constant-time verify a Base64-encoded v2 server mutual-authentication MAC.
pub fn verify_hub_server_auth_v2_mac(
    token: &HubAuthToken,
    server_nonce: &[u8; HUB_CHALLENGE_NONCE_LEN],
    client_nonce: &[u8; HUB_CHALLENGE_NONCE_LEN],
    role: &str,
    machine_id: &str,
    cluster_namespace: &str,
    server_mac_b64: &str,
) -> bool {
    let Ok(provided) = decode_base64(server_mac_b64) else {
        return false;
    };
    if provided.len() != 32 {
        return false;
    }
    let Ok(expected) = compute_hub_server_auth_v2_mac(
        token,
        server_nonce,
        client_nonce,
        role,
        machine_id,
        cluster_namespace,
    ) else {
        return false;
    };
    ct_eq(&provided, &expected)
}

/// RFC 5869 HKDF-SHA256 Extract step using `sm_core::hub_e2ee::hmac_sha256`.
fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let zero_salt = [0u8; 32];
    let effective_salt = if salt.is_empty() {
        &zero_salt[..]
    } else {
        salt
    };
    Zeroizing::new(hmac_sha256(effective_salt, ikm))
}

/// RFC 5869 HKDF-SHA256 Expand step using `sm_core::hub_e2ee::hmac_sha256`.
fn hkdf_sha256_expand(prk: &[u8; 32], info: &[u8], okm: &mut [u8]) -> anyhow::Result<()> {
    const HASH_LEN: usize = 32;
    let blocks = okm.len().div_ceil(HASH_LEN);
    if blocks > 255 {
        bail!("HKDF-SHA256 output length exceeds 255 * HashLen");
    }
    let mut prev = Zeroizing::new([0u8; HASH_LEN]);
    let mut prev_len = 0usize;
    let mut input = Zeroizing::new(Vec::with_capacity(HASH_LEN + info.len() + 1));
    for (idx, chunk) in okm.chunks_mut(HASH_LEN).enumerate() {
        input.clear();
        input.extend_from_slice(&prev[..prev_len]);
        input.extend_from_slice(info);
        input.push((idx + 1) as u8);
        let block = hmac_sha256(prk, &input);
        chunk.copy_from_slice(&block[..chunk.len()]);
        *prev = block;
        prev_len = HASH_LEN;
    }
    Ok(())
}

/// Directional transport session keys derived via RFC 5869 HKDF-SHA256 and
/// automatically zeroized on drop.
pub struct HubSessionKeys {
    pub c2s_key: Zeroizing<[u8; 32]>,
    pub s2c_key: Zeroizing<[u8; 32]>,
}

/// Derive independent directional session keys `(c2s_key, s2c_key)` from
/// `(hub_token, server_nonce, client_nonce)` via RFC 5869 HKDF-SHA256 with
/// `info = b"sm/hub/transport-session-v2"`.
pub fn derive_hub_session_keys(
    token: &HubAuthToken,
    server_nonce: &[u8; HUB_CHALLENGE_NONCE_LEN],
    client_nonce: &[u8; HUB_CHALLENGE_NONCE_LEN],
) -> HubSessionKeys {
    let mut salt = [0u8; HUB_CHALLENGE_NONCE_LEN * 2];
    salt[..HUB_CHALLENGE_NONCE_LEN].copy_from_slice(server_nonce);
    salt[HUB_CHALLENGE_NONCE_LEN..].copy_from_slice(client_nonce);
    let prk = hkdf_sha256_extract(&salt, token.as_bytes());
    let mut okm = Zeroizing::new([0u8; 64]);
    hkdf_sha256_expand(&prk, HUB_TRANSPORT_HKDF_INFO_V2, &mut *okm)
        .expect("64-byte HKDF-SHA256 output is always valid");
    let mut c2s_key = Zeroizing::new([0u8; 32]);
    let mut s2c_key = Zeroizing::new([0u8; 32]);
    c2s_key.copy_from_slice(&okm[..32]);
    s2c_key.copy_from_slice(&okm[32..64]);
    HubSessionKeys { c2s_key, s2c_key }
}

/// Endpoint role of an encrypted Hub transport session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HubTransportSide {
    Client,
    Server,
}

async fn write_encrypted_frame_raw<W, T>(
    writer: &mut W,
    key: &Zeroizing<[u8; 32]>,
    dir: &'static str,
    seq: &mut u64,
    frame: &T,
    max_plaintext_len: usize,
) -> anyhow::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let next_seq = seq
        .checked_add(1)
        .ok_or_else(|| HubClientError::Protocol("hub transport tx sequence exhausted".into()))?;
    let plaintext = Zeroizing::new(serde_json::to_vec(frame).context("encode hub frame json")?);
    if plaintext.is_empty() || plaintext.len() > max_plaintext_len {
        return Err(HubClientError::PayloadTooLarge(format!(
            "hub frame size {} exceeds limit {}",
            plaintext.len(),
            max_plaintext_len
        ))
        .into());
    }
    let aad = format!("sm/hub/frame-v2:{dir}:{}", *seq);
    let mk = MasterKey::from_bytes(**key);
    let ciphertext = encrypt_entry(&mk, &aad, &plaintext)
        .map_err(|e| HubClientError::Protocol(format!("encrypt hub transport frame: {e}")))?;
    let len = u32::try_from(ciphertext.len())
        .map_err(|_| HubClientError::PayloadTooLarge("hub frame length exceeds u32".into()))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&ciphertext).await?;
    writer.flush().await?;
    *seq = next_seq;
    Ok(())
}

async fn read_encrypted_frame_raw<R, T>(
    reader: &mut R,
    key: &Zeroizing<[u8; 32]>,
    dir: &'static str,
    seq: &mut u64,
    max_plaintext_len: usize,
) -> anyhow::Result<Option<T>>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let next_seq = seq
        .checked_add(1)
        .ok_or_else(|| HubClientError::Protocol("hub transport rx sequence exhausted".into()))?;
    let mut len_buf = [0u8; 4];
    let mut read = 0usize;
    while read < 4 {
        let n = reader.read(&mut len_buf[read..]).await?;
        if n == 0 {
            if read == 0 {
                return Ok(None);
            }
            return Err(HubClientError::Protocol(
                "unexpected EOF reading encrypted frame length".into(),
            )
            .into());
        }
        read += n;
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(HubClientError::Protocol("zero-length encrypted hub frame".into()).into());
    }
    let max_wire_len = max_plaintext_len.saturating_add(HUB_ENCRYPTED_FRAME_OVERHEAD);
    if len > max_wire_len {
        return Err(HubClientError::PayloadTooLarge(format!(
            "encrypted hub frame length {len} exceeds maximum {max_wire_len}"
        ))
        .into());
    }

    let mut ciphertext = vec![0u8; len];
    reader.read_exact(&mut ciphertext).await?;

    let aad = format!("sm/hub/frame-v2:{dir}:{}", *seq);
    let mk = MasterKey::from_bytes(**key);
    let plaintext = Zeroizing::new(decrypt_entry(&mk, &aad, &ciphertext).map_err(|_| {
        HubClientError::AuthFailed("hub transport frame AEAD verification failed".into())
    })?);
    if plaintext.is_empty() || plaintext.len() > max_plaintext_len {
        return Err(HubClientError::PayloadTooLarge(format!(
            "decrypted hub frame size {} exceeds limit {}",
            plaintext.len(),
            max_plaintext_len
        ))
        .into());
    }

    *seq = next_seq;
    let frame: T = serde_json::from_slice(&plaintext)
        .map_err(|e| HubClientError::Protocol(format!("decode hub frame json: {e}")))?;
    Ok(Some(frame))
}

/// Full-connection AEAD-encrypted Hub transport wrapping an authenticated stream.
///
/// Every frame is encrypted with XChaCha20-Poly1305 using directional HKDF keys
/// (`c2s_key` / `s2c_key`) and strictly monotonic sequence numbers bound in AAD
/// (`sm/hub/frame-v2:{dir}:{seq}`), defeating eavesdropping, tampering, replay,
/// reordering, and direction reflection.
pub struct HubEncryptedTransport<S> {
    stream: S,
    tx_key: Zeroizing<[u8; 32]>,
    rx_key: Zeroizing<[u8; 32]>,
    tx_dir: &'static str,
    rx_dir: &'static str,
    tx_seq: u64,
    rx_seq: u64,
}

impl<S> HubEncryptedTransport<S> {
    pub fn new(stream: S, side: HubTransportSide, keys: HubSessionKeys) -> Self {
        match side {
            HubTransportSide::Client => Self {
                stream,
                tx_key: keys.c2s_key,
                rx_key: keys.s2c_key,
                tx_dir: "c2s",
                rx_dir: "s2c",
                tx_seq: 0,
                rx_seq: 0,
            },
            HubTransportSide::Server => Self {
                stream,
                tx_key: keys.s2c_key,
                rx_key: keys.c2s_key,
                tx_dir: "s2c",
                rx_dir: "c2s",
                tx_seq: 0,
                rx_seq: 0,
            },
        }
    }
}

impl<S> HubEncryptedTransport<S>
where
    S: AsyncWrite + Unpin,
{
    pub async fn write_frame<T: Serialize>(
        &mut self,
        frame: &T,
        max_plaintext_len: usize,
    ) -> anyhow::Result<()> {
        write_encrypted_frame_raw(
            &mut self.stream,
            &self.tx_key,
            self.tx_dir,
            &mut self.tx_seq,
            frame,
            max_plaintext_len,
        )
        .await
    }
}

impl<S> HubEncryptedTransport<S>
where
    S: AsyncRead + Unpin,
{
    pub async fn read_frame<T: for<'de> Deserialize<'de>>(
        &mut self,
        max_plaintext_len: usize,
    ) -> anyhow::Result<Option<T>> {
        read_encrypted_frame_raw(
            &mut self.stream,
            &self.rx_key,
            self.rx_dir,
            &mut self.rx_seq,
            max_plaintext_len,
        )
        .await
    }
}

/// Read half of a split [`HubEncryptedTransport<TcpStream>`].
pub struct HubEncryptedReader<R> {
    reader: R,
    rx_key: Zeroizing<[u8; 32]>,
    rx_dir: &'static str,
    rx_seq: u64,
}

impl<R> HubEncryptedReader<R>
where
    R: AsyncRead + Unpin,
{
    pub async fn read_frame<T: for<'de> Deserialize<'de>>(
        &mut self,
        max_plaintext_len: usize,
    ) -> anyhow::Result<Option<T>> {
        read_encrypted_frame_raw(
            &mut self.reader,
            &self.rx_key,
            self.rx_dir,
            &mut self.rx_seq,
            max_plaintext_len,
        )
        .await
    }
}

/// Write half of a split [`HubEncryptedTransport<TcpStream>`].
pub struct HubEncryptedWriter<W> {
    writer: W,
    tx_key: Zeroizing<[u8; 32]>,
    tx_dir: &'static str,
    tx_seq: u64,
}

impl<W> HubEncryptedWriter<W>
where
    W: AsyncWrite + Unpin,
{
    pub async fn write_frame<T: Serialize>(
        &mut self,
        frame: &T,
        max_plaintext_len: usize,
    ) -> anyhow::Result<()> {
        write_encrypted_frame_raw(
            &mut self.writer,
            &self.tx_key,
            self.tx_dir,
            &mut self.tx_seq,
            frame,
            max_plaintext_len,
        )
        .await
    }

    pub async fn shutdown(&mut self) -> std::io::Result<()> {
        self.writer.shutdown().await
    }
}

impl HubEncryptedTransport<TcpStream> {
    pub fn into_split(
        self,
    ) -> (
        HubEncryptedReader<OwnedReadHalf>,
        HubEncryptedWriter<OwnedWriteHalf>,
    ) {
        let (reader, writer) = self.stream.into_split();
        (
            HubEncryptedReader {
                reader,
                rx_key: self.rx_key,
                rx_dir: self.rx_dir,
                rx_seq: self.rx_seq,
            },
            HubEncryptedWriter {
                writer,
                tx_key: self.tx_key,
                tx_dir: self.tx_dir,
                tx_seq: self.tx_seq,
            },
        )
    }
}

/// Per-cluster online key share and machine revocation list stored on `sm hub`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HubClusterState {
    pub s_hub_b64: String,
    #[serde(default)]
    pub revoked_machines: BTreeSet<String>,
}

/// Persisted root trust anchor (`<data_dir>/hub_state.json`, mode `0600`).
/// Never stores plaintext root password.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubPersistedState {
    pub format_version: u32,
    pub root_kdf: KdfParams,
    pub root_hash_b64: String,
    #[serde(default)]
    pub clusters: BTreeMap<String, HubClusterState>,
}

fn hub_state_path(data_dir: &Path) -> PathBuf {
    data_dir.join(HUB_STATE_FILENAME)
}

fn derive_root_verifier_hash(
    kdf: &KdfParams,
    root_password: &str,
) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    sm_core::crypto::derive_wrapping_key(root_password.as_bytes(), kdf)
        .map_err(|e| anyhow!("argon2 derive failed: {e}"))
}

fn verify_root_password_hash(state: &HubPersistedState, root_password: &str) -> bool {
    if root_password.is_empty() {
        return false;
    }
    let Ok(expected) = decode_base64(&state.root_hash_b64) else {
        return false;
    };
    if expected.len() != 32 {
        return false;
    }
    let Ok(actual) = derive_root_verifier_hash(&state.root_kdf, root_password) else {
        return false;
    };
    ct_eq(&actual[..], &expected)
}

fn save_hub_state(data_dir: &Path, state: &HubPersistedState) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec_pretty(state).context("encode hub_state.json")?;
    private_fs()
        .atomic_write_private(&hub_state_path(data_dir), &bytes)
        .context("write hub_state.json")?;
    Ok(())
}

fn load_hub_state_optional(data_dir: &Path) -> anyhow::Result<Option<HubPersistedState>> {
    let path = hub_state_path(data_dir);
    if fs::symlink_metadata(&path).is_err() {
        return Ok(None);
    }
    private_fs()
        .validate_private_regular_file(&path)
        .with_context(|| format!("validate {}", path.display()))?;
    let bytes = fs::read(&path)?;
    let state: HubPersistedState =
        serde_json::from_slice(&bytes).context("decode hub_state.json")?;
    if state.format_version != HUB_STATE_FORMAT_VERSION {
        bail!(
            "unsupported hub_state.json format_version {}",
            state.format_version
        );
    }
    Ok(Some(state))
}

/// Initialize `<data_dir>/hub_state.json` (`0600`) and `<token_file>` (`0600`).
/// Refuses to overwrite an existing `hub_state.json`.
pub fn init_hub_state(
    data_dir: &Path,
    token_file: &Path,
    root_password: &str,
) -> anyhow::Result<bool> {
    if root_password.is_empty() {
        bail!("root password must not be empty");
    }
    private_fs()
        .ensure_private_dir(data_dir)
        .with_context(|| format!("prepare hub data_dir {}", data_dir.display()))?;
    private_fs()
        .ensure_private_dir(&data_dir.join("bundles"))
        .with_context(|| format!("prepare hub bundles dir {}", data_dir.display()))?;
    let state_path = hub_state_path(data_dir);
    if fs::symlink_metadata(&state_path).is_ok() {
        bail!(
            "hub_state.json already exists at {}; refusing to overwrite",
            state_path.display()
        );
    }
    let root_kdf = KdfParams::new_random();
    let root_hash = derive_root_verifier_hash(&root_kdf, root_password)?;
    let state = HubPersistedState {
        format_version: HUB_STATE_FORMAT_VERSION,
        root_kdf,
        root_hash_b64: encode_base64(&*root_hash),
        clusters: BTreeMap::new(),
    };
    save_hub_state(data_dir, &state)?;

    if let Some(parent) = token_file.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let (_token, created) = HubAuthToken::load_or_generate_file(token_file)
        .with_context(|| format!("load or create hub token {}", token_file.display()))?;
    Ok(created)
}

#[derive(Default)]
struct RootAuthRateLimiter {
    failed_attempts: u32,
    locked_until_unix_secs: i64,
}

impl RootAuthRateLimiter {
    fn check_allowed(&mut self, now_secs: i64) -> Result<(), (HubErrorCode, String)> {
        if self.locked_until_unix_secs > now_secs {
            let retry = self.locked_until_unix_secs - now_secs;
            return Err((
                HubErrorCode::AuthFailed,
                format!(
                    "root password temporarily locked due to too many failed attempts; retry in {retry}s"
                ),
            ));
        }
        if self.locked_until_unix_secs > 0 && self.locked_until_unix_secs <= now_secs {
            self.failed_attempts = 0;
            self.locked_until_unix_secs = 0;
        }
        Ok(())
    }

    fn record_failure(&mut self, now_secs: i64) {
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        if self.failed_attempts >= ROOT_AUTH_MAX_FAILURES {
            self.locked_until_unix_secs = now_secs + ROOT_AUTH_LOCK_SECS;
        }
    }

    fn record_success(&mut self) {
        self.failed_attempts = 0;
        self.locked_until_unix_secs = 0;
    }
}

/// Configuration for running an embedded [`HubServer`].
#[derive(Debug, Clone)]
pub struct HubServerConfig {
    pub listen_addr: String,
    pub data_dir: PathBuf,
    pub token: HubAuthToken,
    pub keepalive_interval: Duration,
    pub keepalive_timeout: Duration,
    pub default_relay_timeout: Duration,
    pub client_idle_timeout: Duration,
    pub max_connections: usize,
}

impl HubServerConfig {
    pub fn new(
        listen_addr: impl Into<String>,
        data_dir: impl Into<PathBuf>,
        token: HubAuthToken,
    ) -> Self {
        Self {
            listen_addr: listen_addr.into(),
            data_dir: data_dir.into(),
            token,
            keepalive_interval: DEFAULT_HUB_KEEPALIVE_INTERVAL,
            keepalive_timeout: DEFAULT_HUB_KEEPALIVE_TIMEOUT,
            default_relay_timeout: Duration::from_millis(DEFAULT_HUB_RELAY_TIMEOUT_MS),
            client_idle_timeout: DEFAULT_HUB_CLIENT_IDLE_TIMEOUT,
            max_connections: MAX_HUB_CONCURRENT_CONNECTIONS,
        }
    }
}

fn validate_cluster_namespace(cluster_id: Option<&str>) -> Result<String, &'static str> {
    let Some(raw) = cluster_id else {
        return Ok(DEFAULT_CLUSTER_NAMESPACE.to_string());
    };
    if raw.is_empty()
        || raw.len() > 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("cluster_id must be 1..=64 lowercase hex characters");
    }
    Ok(raw.to_string())
}

const MAX_INVITE_ROUTES: usize = 1024;
const INVITE_IP_WINDOW: Duration = Duration::from_secs(60);
const INVITE_IP_MAX_REQUESTS: usize = 30;
const INVITE_IP_MAX_TRACKED: usize = 4096;

struct InviteRouteEntry {
    cluster_id: String,
    inviter_machine_id: String,
    expires_at: Instant,
}

#[derive(Default)]
struct InviteRouteTable {
    routes: HashMap<String, InviteRouteEntry>,
}

impl InviteRouteTable {
    fn prune(&mut self) {
        let now = Instant::now();
        self.routes.retain(|_, entry| entry.expires_at > now);
    }

    fn register(
        &mut self,
        invite_id: String,
        cluster_id: String,
        inviter_machine_id: String,
        ttl_ms: u64,
    ) -> Result<(), (HubErrorCode, String)> {
        self.prune();
        if ttl_ms == 0 || ttl_ms > sm_core::MAX_INVITE_TTL_MS {
            return Err((
                HubErrorCode::InvalidRequest,
                "invite ttl_ms must be between 1 and 3600000".into(),
            ));
        }
        if self.routes.contains_key(&invite_id) {
            return Err((
                HubErrorCode::InvalidRequest,
                "invite_id already registered".into(),
            ));
        }
        if self.routes.len() >= MAX_INVITE_ROUTES {
            return Err((
                HubErrorCode::PayloadTooLarge,
                "hub invite route capacity reached".into(),
            ));
        }
        self.routes.insert(
            invite_id,
            InviteRouteEntry {
                cluster_id,
                inviter_machine_id,
                expires_at: Instant::now() + Duration::from_millis(ttl_ms),
            },
        );
        Ok(())
    }

    fn lookup(&mut self, invite_id: &str) -> Option<(String, String)> {
        self.prune();
        self.routes
            .get(invite_id)
            .map(|e| (e.cluster_id.clone(), e.inviter_machine_id.clone()))
    }

    fn remove(&mut self, invite_id: &str) {
        self.routes.remove(invite_id);
    }

    fn cancel_by_owner(&mut self, invite_id: &str, cluster_id: &str, machine_id: &str) {
        self.prune();
        let owns = self
            .routes
            .get(invite_id)
            .is_some_and(|e| e.cluster_id == cluster_id && e.inviter_machine_id == machine_id);
        if owns {
            self.routes.remove(invite_id);
        }
    }
}

#[derive(Default)]
struct InviteIpRateLimiter {
    buckets: HashMap<IpAddr, VecDeque<Instant>>,
}

impl InviteIpRateLimiter {
    fn check_and_record(&mut self, ip: IpAddr) -> bool {
        let now = Instant::now();
        if self.buckets.len() > INVITE_IP_MAX_TRACKED {
            self.buckets.retain(|_, q| {
                while q
                    .front()
                    .is_some_and(|ts| now.saturating_duration_since(*ts) > INVITE_IP_WINDOW)
                {
                    q.pop_front();
                }
                !q.is_empty()
            });
        }
        let queue = self.buckets.entry(ip).or_default();
        while queue
            .front()
            .is_some_and(|ts| now.saturating_duration_since(*ts) > INVITE_IP_WINDOW)
        {
            queue.pop_front();
        }
        if queue.len() >= INVITE_IP_MAX_REQUESTS {
            return false;
        }
        queue.push_back(now);
        true
    }
}

enum TunnelReply {
    Ok(String),
    Err(HubErrorCode, String),
}

type PendingRelayMap = Arc<Mutex<HashMap<String, oneshot::Sender<TunnelReply>>>>;
type PendingInviteMap = Arc<Mutex<HashMap<String, oneshot::Sender<(serde_json::Value, bool)>>>>;

struct TunnelPeerHandle {
    conn_id: u64,
    machine_id: String,
    machine_name: String,
    platform: String,
    connected_at: String,
    tx: mpsc::Sender<HubToTunnelFrame>,
    pending: PendingRelayMap,
    pending_invites: PendingInviteMap,
    sync_changed: Arc<Notify>,
    cancel_tx: watch::Sender<bool>,
}

#[derive(Clone)]
struct TunnelPeerTarget {
    machine_id: String,
    tx: mpsc::Sender<HubToTunnelFrame>,
    pending: PendingRelayMap,
    pending_invites: PendingInviteMap,
}

#[derive(Default)]
struct ClusterTunnelRegistry {
    peers_by_id: HashMap<String, TunnelPeerHandle>,
    id_by_name: HashMap<String, String>,
}

#[derive(Default)]
struct TunnelRegistry {
    by_cluster: HashMap<String, ClusterTunnelRegistry>,
}

impl TunnelRegistry {
    fn register(&mut self, cluster_id: &str, peer: TunnelPeerHandle) {
        let cluster = self.by_cluster.entry(cluster_id.to_string()).or_default();
        let machine_id = peer.machine_id.clone();
        let machine_name = peer.machine_name.clone();
        if let Some(old) = cluster.peers_by_id.remove(&machine_id) {
            if cluster.id_by_name.get(&old.machine_name) == Some(&old.machine_id) {
                cluster.id_by_name.remove(&old.machine_name);
            }
            let _ = old.cancel_tx.send(true);
        }
        cluster.id_by_name.insert(machine_name, machine_id.clone());
        cluster.peers_by_id.insert(machine_id, peer);
    }

    fn unregister(&mut self, cluster_id: &str, machine_id: &str, conn_id: u64) {
        let Some(cluster) = self.by_cluster.get_mut(cluster_id) else {
            return;
        };
        let matches = cluster
            .peers_by_id
            .get(machine_id)
            .map(|p| p.conn_id == conn_id)
            .unwrap_or(false);
        if matches {
            if let Some(removed) = cluster.peers_by_id.remove(machine_id) {
                if cluster.id_by_name.get(&removed.machine_name) == Some(&removed.machine_id) {
                    cluster.id_by_name.remove(&removed.machine_name);
                }
            }
        }
        if cluster.peers_by_id.is_empty() {
            self.by_cluster.remove(cluster_id);
        }
    }

    fn list_online(&self, cluster_id: &str) -> Vec<HubOnlinePeer> {
        let Some(cluster) = self.by_cluster.get(cluster_id) else {
            return Vec::new();
        };
        let mut peers: Vec<HubOnlinePeer> = cluster
            .peers_by_id
            .values()
            .map(|p| HubOnlinePeer {
                machine_id: p.machine_id.clone(),
                machine_name: p.machine_name.clone(),
                platform: p.platform.clone(),
                connected_at: p.connected_at.clone(),
            })
            .collect();
        peers.sort_by(|a, b| {
            a.machine_name
                .cmp(&b.machine_name)
                .then_with(|| a.machine_id.cmp(&b.machine_id))
        });
        peers
    }

    fn find(&self, cluster_id: &str, selector: &str) -> Option<TunnelPeerTarget> {
        let cluster = self.by_cluster.get(cluster_id)?;
        let peer = cluster.peers_by_id.get(selector).or_else(|| {
            cluster
                .id_by_name
                .get(selector)
                .and_then(|id| cluster.peers_by_id.get(id))
        })?;
        Some(TunnelPeerTarget {
            machine_id: peer.machine_id.clone(),
            tx: peer.tx.clone(),
            pending: Arc::clone(&peer.pending),
            pending_invites: Arc::clone(&peer.pending_invites),
        })
    }

    fn notify_bundle_changed(&self, cluster_id: &str, source: &str) {
        if let Some(cluster) = self.by_cluster.get(cluster_id) {
            for peer in cluster.peers_by_id.values() {
                if peer.machine_id != source {
                    // Coalesce bursts without competing for the RPC relay queue.
                    peer.sync_changed.notify_one();
                }
            }
        }
    }

    fn online_ids(&self, cluster_id: &str) -> HashSet<String> {
        let Some(cluster) = self.by_cluster.get(cluster_id) else {
            return HashSet::new();
        };
        cluster.peers_by_id.keys().cloned().collect()
    }

    fn revoke_peer(
        &mut self,
        cluster_id: &str,
        machine_id: &str,
    ) -> Option<(mpsc::Sender<HubToTunnelFrame>, watch::Sender<bool>)> {
        let cluster = self.by_cluster.get_mut(cluster_id)?;
        let removed = cluster.peers_by_id.remove(machine_id)?;
        if cluster.id_by_name.get(&removed.machine_name) == Some(&removed.machine_id) {
            cluster.id_by_name.remove(&removed.machine_name);
        }
        if cluster.peers_by_id.is_empty() {
            self.by_cluster.remove(cluster_id);
        }
        Some((removed.tx, removed.cancel_tx))
    }
}

struct HubState {
    data_dir: PathBuf,
    bundles_dir: PathBuf,
    token: HubAuthToken,
    keepalive_interval: Duration,
    keepalive_timeout: Duration,
    default_relay_timeout: Duration,
    client_idle_timeout: Duration,
    conn_semaphore: Arc<Semaphore>,
    next_conn_id: AtomicU64,
    registry: Mutex<TunnelRegistry>,
    invite_routes: Mutex<InviteRouteTable>,
    invite_ip_limiter: Mutex<InviteIpRateLimiter>,
    storage_lock: Mutex<()>,
    persisted: Mutex<Option<HubPersistedState>>,
    root_limiter: Mutex<RootAuthRateLimiter>,
}

impl HubState {
    fn new(config: HubServerConfig) -> anyhow::Result<Self> {
        let bundles_dir = config.data_dir.join("bundles");
        private_fs()
            .ensure_private_dir(&config.data_dir)
            .with_context(|| format!("prepare hub data_dir {}", config.data_dir.display()))?;
        private_fs()
            .ensure_private_dir(&bundles_dir)
            .with_context(|| format!("prepare hub bundles dir {}", bundles_dir.display()))?;
        let persisted = load_hub_state_optional(&config.data_dir)?;
        Ok(Self {
            data_dir: config.data_dir,
            bundles_dir,
            token: config.token,
            keepalive_interval: config.keepalive_interval,
            keepalive_timeout: config.keepalive_timeout,
            default_relay_timeout: config.default_relay_timeout,
            client_idle_timeout: config.client_idle_timeout,
            conn_semaphore: Arc::new(Semaphore::new(config.max_connections.max(1))),
            next_conn_id: AtomicU64::new(1),
            registry: Mutex::new(TunnelRegistry::default()),
            invite_routes: Mutex::new(InviteRouteTable::default()),
            invite_ip_limiter: Mutex::new(InviteIpRateLimiter::default()),
            storage_lock: Mutex::new(()),
            persisted: Mutex::new(persisted),
            root_limiter: Mutex::new(RootAuthRateLimiter::default()),
        })
    }

    async fn is_machine_revoked(&self, cluster_id: &str, machine_id: &str) -> bool {
        let guard = self.persisted.lock().await;
        guard
            .as_ref()
            .and_then(|st| st.clusters.get(cluster_id))
            .is_some_and(|c| c.revoked_machines.contains(machine_id))
    }

    async fn verify_root_password(
        &self,
        root_password: &str,
    ) -> Result<(), (HubErrorCode, String)> {
        let (root_kdf, root_hash_b64) = {
            let guard = self.persisted.lock().await;
            let Some(st) = guard.as_ref() else {
                return Err((
                    HubErrorCode::InvalidRequest,
                    "hub state not initialized; run 'sm hub init' first".into(),
                ));
            };
            (st.root_kdf.clone(), st.root_hash_b64.clone())
        };

        let now = now_unix_secs();
        {
            let mut limiter = self.root_limiter.lock().await;
            limiter.check_allowed(now)?;
        }

        let candidate = Zeroizing::new(root_password.to_string());
        let ok = tokio::task::spawn_blocking(move || {
            let tmp = HubPersistedState {
                format_version: HUB_STATE_FORMAT_VERSION,
                root_kdf,
                root_hash_b64,
                clusters: BTreeMap::new(),
            };
            verify_root_password_hash(&tmp, &candidate)
        })
        .await
        .map_err(|e| {
            (
                HubErrorCode::Internal,
                format!("root verify task failed: {e}"),
            )
        })?;

        let mut limiter = self.root_limiter.lock().await;
        if ok {
            limiter.record_success();
            Ok(())
        } else {
            limiter.record_failure(now_unix_secs());
            Err((HubErrorCode::AuthFailed, "invalid root password".into()))
        }
    }

    async fn register_cluster_share(
        &self,
        cluster_id: &str,
        root_password: &str,
        s_hub_b64: &str,
    ) -> Result<(), (HubErrorCode, String)> {
        let decoded = decode_base64(s_hub_b64).map_err(|_| {
            (
                HubErrorCode::InvalidRequest,
                "invalid s_hub_b64 encoding".into(),
            )
        })?;
        if decoded.len() != MASTER_SHARE_LEN {
            return Err((
                HubErrorCode::InvalidRequest,
                format!("s_hub must decode to {MASTER_SHARE_LEN} bytes"),
            ));
        }
        self.verify_root_password(root_password).await?;

        let mut guard = self.persisted.lock().await;
        let Some(st) = guard.as_mut() else {
            return Err((
                HubErrorCode::InvalidRequest,
                "hub state not initialized; run 'sm hub init' first".into(),
            ));
        };
        let entry = st.clusters.entry(cluster_id.to_string()).or_default();
        entry.s_hub_b64 = s_hub_b64.to_string();
        let snapshot = st.clone();
        let data_dir = self.data_dir.clone();
        tokio::task::spawn_blocking(move || save_hub_state(&data_dir, &snapshot))
            .await
            .map_err(|e| {
                (
                    HubErrorCode::Internal,
                    format!("state save task failed: {e}"),
                )
            })?
            .map_err(|e| (HubErrorCode::Internal, format!("save hub_state.json: {e}")))?;
        Ok(())
    }

    async fn fetch_online_share(
        &self,
        cluster_id: &str,
        machine_id: &str,
    ) -> Result<String, (HubErrorCode, String)> {
        let guard = self.persisted.lock().await;
        let Some(st) = guard.as_ref() else {
            return Err((
                HubErrorCode::InvalidRequest,
                "hub state not initialized; run 'sm hub init' first".into(),
            ));
        };
        let Some(cluster) = st.clusters.get(cluster_id) else {
            return Err((
                HubErrorCode::InvalidRequest,
                "cluster share not registered on this hub".into(),
            ));
        };
        if cluster.revoked_machines.contains(machine_id) {
            return Err((
                HubErrorCode::MachineRevoked,
                format!("machine '{machine_id}' has been revoked"),
            ));
        }
        if cluster.s_hub_b64.is_empty() {
            return Err((
                HubErrorCode::InvalidRequest,
                "cluster share not registered on this hub".into(),
            ));
        }
        Ok(cluster.s_hub_b64.clone())
    }

    async fn revoke_machines(
        &self,
        cluster_id: &str,
        machine_ids: &[String],
    ) -> Result<Vec<String>, (HubErrorCode, String)> {
        if machine_ids.len() > MAX_HUB_PRUNE_BATCH {
            return Err((
                HubErrorCode::InvalidRequest,
                format!("revoke_machines accepts at most {MAX_HUB_PRUNE_BATCH} machine_ids"),
            ));
        }
        let mut valid_ids = BTreeSet::new();
        for id in machine_ids {
            if validate_machine_id(id).is_err() {
                return Err((HubErrorCode::InvalidRequest, "invalid machine_id".into()));
            }
            valid_ids.insert(id.clone());
        }
        if valid_ids.is_empty() {
            return Ok(Vec::new());
        }

        let revoked_list: Vec<String> = valid_ids.into_iter().collect();
        {
            let mut guard = self.persisted.lock().await;
            let Some(st) = guard.as_mut() else {
                return Err((
                    HubErrorCode::InvalidRequest,
                    "hub state not initialized; run 'sm hub init' first".into(),
                ));
            };
            let entry = st.clusters.entry(cluster_id.to_string()).or_default();
            for id in &revoked_list {
                entry.revoked_machines.insert(id.clone());
            }
            let snapshot = st.clone();
            let data_dir = self.data_dir.clone();
            tokio::task::spawn_blocking(move || save_hub_state(&data_dir, &snapshot))
                .await
                .map_err(|e| {
                    (
                        HubErrorCode::Internal,
                        format!("state save task failed: {e}"),
                    )
                })?
                .map_err(|e| (HubErrorCode::Internal, format!("save hub_state.json: {e}")))?;
        }

        // Immediately notify and disconnect active reverse tunnels for revoked machines.
        let mut to_disconnect = Vec::new();
        {
            let mut reg = self.registry.lock().await;
            for id in &revoked_list {
                if let Some(peer) = reg.revoke_peer(cluster_id, id) {
                    to_disconnect.push((id.clone(), peer));
                }
            }
        }
        for (id, (tx, cancel_tx)) in to_disconnect {
            let _ = tx.try_send(HubToTunnelFrame::Revoked {
                reason: format!("machine '{id}' has been revoked by cluster administrator"),
            });
            let _ = cancel_tx.send(true);
        }

        Ok(revoked_list)
    }

    fn next_conn_id(&self) -> u64 {
        self.next_conn_id.fetch_add(1, Ordering::Relaxed)
    }

    fn cluster_bundles_dir(&self, cluster_id: &str) -> PathBuf {
        self.bundles_dir.join(cluster_id)
    }

    async fn store_bundle(
        &self,
        cluster_id: &str,
        machine_id: &str,
        sealed_bundle_b64: &str,
    ) -> Result<usize, (HubErrorCode, String)> {
        if validate_machine_id(machine_id).is_err() {
            return Err((HubErrorCode::InvalidRequest, "invalid machine_id".into()));
        }
        let max_b64_len = MAX_SYNC_BUNDLE_BYTES.div_ceil(3) * 4;
        if sealed_bundle_b64.len() > max_b64_len {
            return Err((
                HubErrorCode::PayloadTooLarge,
                "sealed bundle exceeds MAX_SYNC_BUNDLE_BYTES".into(),
            ));
        }
        let raw = decode_base64(sealed_bundle_b64)
            .map_err(|_| (HubErrorCode::InvalidRequest, "invalid base64 bundle".into()))?;
        if raw.len() > MAX_SYNC_BUNDLE_BYTES {
            return Err((
                HubErrorCode::PayloadTooLarge,
                "sealed bundle exceeds MAX_SYNC_BUNDLE_BYTES".into(),
            ));
        }
        if raw.len() < SYNC_ENVELOPE_MAGIC.len()
            || &raw[..SYNC_ENVELOPE_MAGIC.len()] != SYNC_ENVELOPE_MAGIC
        {
            return Err((
                HubErrorCode::InvalidRequest,
                "sealed bundle must begin with SMSYNC1 magic".into(),
            ));
        }

        let _guard = self.storage_lock.lock().await;
        let cluster_dir = self.cluster_bundles_dir(cluster_id);
        let path = cluster_dir.join(format!("{machine_id}.smsync"));
        let size = raw.len();
        tokio::task::spawn_blocking(move || -> sm_core::Result<()> {
            private_fs().ensure_private_dir(&cluster_dir)?;
            private_fs().atomic_write_private(&path, &raw)
        })
        .await
        .map_err(|e| (HubErrorCode::Internal, format!("storage task failed: {e}")))?
        .map_err(|e| (HubErrorCode::Internal, format!("bundle write failed: {e}")))?;
        Ok(size)
    }

    async fn pull_all_bundles(
        &self,
        cluster_id: &str,
        exclude_machine_id: Option<&str>,
    ) -> Result<Vec<HubStoredBundle>, (HubErrorCode, String)> {
        if let Some(ex) = exclude_machine_id {
            if validate_machine_id(ex).is_err() {
                return Err((
                    HubErrorCode::InvalidRequest,
                    "invalid exclude_machine_id".into(),
                ));
            }
        }
        let _guard = self.storage_lock.lock().await;
        let bundles_dir = self.cluster_bundles_dir(cluster_id);
        let exclude = exclude_machine_id.map(str::to_string);
        tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<HubStoredBundle>> {
            if !bundles_dir.is_dir() {
                return Ok(Vec::new());
            }
            let mut out = Vec::new();
            for entry in fs::read_dir(&bundles_dir)? {
                let entry = entry?;
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("smsync") {
                    continue;
                }
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                if validate_machine_id(stem).is_err() {
                    continue;
                }
                if exclude.as_deref() == Some(stem) {
                    continue;
                }
                private_fs().validate_private_regular_file(&path)?;
                let raw = fs::read(&path)?;
                if raw.len() < SYNC_ENVELOPE_MAGIC.len()
                    || raw.len() > MAX_SYNC_BUNDLE_BYTES
                    || &raw[..SYNC_ENVELOPE_MAGIC.len()] != SYNC_ENVELOPE_MAGIC
                {
                    continue;
                }
                out.push(HubStoredBundle {
                    machine_id: stem.to_string(),
                    sealed_bundle_b64: encode_base64(&raw),
                    size_bytes: raw.len(),
                });
            }
            out.sort_by(|a, b| a.machine_id.cmp(&b.machine_id));
            Ok(out)
        })
        .await
        .map_err(|e| (HubErrorCode::Internal, format!("storage task failed: {e}")))?
        .map_err(|e| (HubErrorCode::Internal, format!("bundle read failed: {e}")))
    }

    async fn prune_bundles(
        &self,
        cluster_id: &str,
        auth_machine_id: &str,
        machine_ids: &[String],
    ) -> Result<Vec<String>, (HubErrorCode, String)> {
        if machine_ids.len() > MAX_HUB_PRUNE_BATCH {
            return Err((
                HubErrorCode::InvalidRequest,
                format!("sync_prune accepts at most {MAX_HUB_PRUNE_BATCH} machine_ids"),
            ));
        }

        let mut candidates = BTreeSet::new();
        for id in machine_ids {
            if validate_machine_id(id).is_err() {
                return Err((HubErrorCode::InvalidRequest, "invalid machine_id".into()));
            }
            if id != auth_machine_id {
                candidates.insert(id.clone());
            }
        }
        if candidates.is_empty() {
            return Ok(Vec::new());
        }

        let _guard = self.storage_lock.lock().await;
        let online_ids = self.registry.lock().await.online_ids(cluster_id);
        let eligible: Vec<String> = candidates
            .into_iter()
            .filter(|id| !online_ids.contains(id))
            .collect();
        if eligible.is_empty() {
            return Ok(Vec::new());
        }

        let bundles_dir = self.cluster_bundles_dir(cluster_id);
        tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<String>> {
            if !bundles_dir.is_dir() {
                return Ok(Vec::new());
            }
            let mut pruned = Vec::new();
            for id in eligible {
                let path = bundles_dir.join(format!("{id}.smsync"));
                match fs::symlink_metadata(&path) {
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => return Err(err.into()),
                }
                private_fs().validate_private_regular_file(&path)?;
                private_fs().remove_private(&path)?;
                pruned.push(id);
            }
            Ok(pruned)
        })
        .await
        .map_err(|e| (HubErrorCode::Internal, format!("storage task failed: {e}")))?
        .map_err(|e| (HubErrorCode::Internal, format!("bundle prune failed: {e}")))
    }
}

/// Zero-trust central Hub server bound to a TCP listener.
pub struct HubServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    state: Arc<HubState>,
}

/// Handle to a running background [`HubServer`] supporting graceful shutdown.
pub struct HubServerHandle {
    local_addr: SocketAddr,
    shutdown_tx: Option<watch::Sender<bool>>,
    join_handle: JoinHandle<anyhow::Result<()>>,
}

impl HubServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn shutdown(mut self) -> anyhow::Result<()> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        self.join_handle
            .await
            .context("hub server task join error")?
    }
}

impl HubServer {
    /// Validate/prepare private storage directories and bind the TCP listener.
    pub async fn bind(config: HubServerConfig) -> anyhow::Result<Self> {
        let listen_addr = config
            .listen_addr
            .trim()
            .strip_prefix("tcp://")
            .or_else(|| config.listen_addr.trim().strip_prefix("smhub://"))
            .unwrap_or(config.listen_addr.trim())
            .trim_end_matches('/')
            .to_string();
        let state = Arc::new(HubState::new(config)?);
        let listener = TcpListener::bind(&listen_addr)
            .await
            .with_context(|| format!("bind hub listener on {listen_addr}"))?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            state,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Run the accept loop until `shutdown_rx` becomes `true`.
    pub async fn serve_until(self, mut shutdown_rx: watch::Receiver<bool>) -> anyhow::Result<()> {
        let Self {
            listener,
            local_addr,
            state,
        } = self;
        tracing::info!(addr = %local_addr, "sm hub listening");

        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer_addr)) => {
                            let Ok(permit) = Arc::clone(&state.conn_semaphore).try_acquire_owned() else {
                                tracing::warn!(peer = %peer_addr, "hub connection rejected: max concurrent connections reached");
                                drop(stream);
                                continue;
                            };
                            let state = Arc::clone(&state);
                            let conn_shutdown = shutdown_rx.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                if let Err(err) = handle_hub_connection(stream, peer_addr, state, conn_shutdown).await {
                                    tracing::debug!(peer = %peer_addr, "hub connection ended: {err:#}");
                                }
                            });
                        }
                        Err(err) => {
                            tracing::warn!("hub accept error: {err}");
                        }
                    }
                }
            }
        }

        // Explicitly drop listener before returning so the port is freed immediately.
        drop(listener);
        Ok(())
    }

    /// Spawn the Hub server onto the Tokio runtime and return a control handle.
    pub fn spawn(self) -> HubServerHandle {
        let local_addr = self.local_addr;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let join_handle = tokio::spawn(async move { self.serve_until(shutdown_rx).await });
        HubServerHandle {
            local_addr,
            shutdown_tx: Some(shutdown_tx),
            join_handle,
        }
    }
}

/// Convenience entry point for `sm hub run --listen <addr> --data-dir <dir> --token-file <path>`.
pub async fn run_hub_server(
    listen_addr: &str,
    data_dir: &Path,
    token_file: &Path,
) -> anyhow::Result<()> {
    let (token, created) = HubAuthToken::load_or_generate_file(token_file)
        .with_context(|| format!("load or create hub token {}", token_file.display()))?;
    if created {
        tracing::info!(
            token_file = %token_file.display(),
            "generated new 0600 hub auth token file"
        );
    }
    if fs::symlink_metadata(hub_state_path(data_dir)).is_err() {
        tracing::warn!(
            data_dir = %data_dir.display(),
            "hub_state.json missing; run `sm hub init --data-dir <dir>` to enable root trust anchor and key sharding"
        );
    }
    let server = HubServer::bind(HubServerConfig::new(listen_addr, data_dir, token)).await?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown_tx.send(true);
    });
    server.serve_until(shutdown_rx).await
}

async fn handle_hub_connection(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    state: Arc<HubState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let _ = stream.set_nodelay(true);

    // 1. Send server challenge nonce (plaintext handshake frame 1).
    let server_nonce = generate_challenge_nonce();
    let challenge = HubChallengeFrame {
        version: HUB_PROTOCOL_VERSION,
        nonce_b64: encode_base64(&server_nonce),
        server_time: now_unix_secs(),
    };
    write_frame(&mut stream, &challenge, MAX_AUTH_FRAME_BYTES).await?;

    // 2. Receive client auth frame (or restricted unauthenticated invite_exchange frame).
    let raw_opt: Option<serde_json::Value> = tokio::select! {
        changed = shutdown_rx.changed() => {
            let _ = changed;
            return Ok(());
        }
        res = time::timeout(DEFAULT_HUB_AUTH_TIMEOUT, read_frame(&mut stream, MAX_AUTH_FRAME_BYTES)) => {
            res.context("hub auth handshake timed out")??
        }
    };
    let Some(raw_frame) = raw_opt else {
        return Ok(());
    };

    if raw_frame.get("op").and_then(|v| v.as_str()) == Some("invite_exchange") {
        return handle_invite_exchange_connection(
            stream,
            peer_addr.ip(),
            state,
            raw_frame,
            shutdown_rx,
        )
        .await;
    }

    let auth: HubAuthFrame = serde_json::from_value(raw_frame).context("invalid hub auth frame")?;

    if auth.version != HUB_PROTOCOL_VERSION {
        let _ = write_frame(
            &mut stream,
            &HubAuthResultFrame {
                ok: false,
                error_code: Some(HubErrorCode::InvalidRequest),
                error: Some(format!("unsupported protocol version {}", auth.version)),
                server_mac_b64: None,
            },
            MAX_AUTH_FRAME_BYTES,
        )
        .await;
        return Ok(());
    }
    if validate_machine_id(&auth.machine_id).is_err() {
        let _ = write_frame(
            &mut stream,
            &HubAuthResultFrame {
                ok: false,
                error_code: Some(HubErrorCode::InvalidRequest),
                error: Some("invalid machine_id".into()),
                server_mac_b64: None,
            },
            MAX_AUTH_FRAME_BYTES,
        )
        .await;
        return Ok(());
    }

    let cluster_namespace = match validate_cluster_namespace(auth.cluster_id.as_deref()) {
        Ok(ns) => ns,
        Err(msg) => {
            let _ = write_frame(
                &mut stream,
                &HubAuthResultFrame {
                    ok: false,
                    error_code: Some(HubErrorCode::InvalidRequest),
                    error: Some(msg.into()),
                    server_mac_b64: None,
                },
                MAX_AUTH_FRAME_BYTES,
            )
            .await;
            return Ok(());
        }
    };

    let client_nonce = match decode_base64(&auth.client_nonce_b64) {
        Ok(bytes) if bytes.len() == HUB_CHALLENGE_NONCE_LEN => {
            let mut arr = [0u8; HUB_CHALLENGE_NONCE_LEN];
            arr.copy_from_slice(&bytes);
            arr
        }
        _ => {
            let _ = write_frame(
                &mut stream,
                &HubAuthResultFrame {
                    ok: false,
                    error_code: Some(HubErrorCode::InvalidRequest),
                    error: Some("invalid client_nonce_b64".into()),
                    server_mac_b64: None,
                },
                MAX_AUTH_FRAME_BYTES,
            )
            .await;
            return Ok(());
        }
    };

    if !verify_hub_client_auth_v2_mac(
        &state.token,
        &server_nonce,
        &client_nonce,
        auth.role.as_str(),
        &auth.machine_id,
        auth.machine_name.as_deref(),
        auth.platform.as_deref(),
        &cluster_namespace,
        &auth.mac_b64,
    ) {
        let _ = write_frame(
            &mut stream,
            &HubAuthResultFrame {
                ok: false,
                error_code: Some(HubErrorCode::AuthFailed),
                error: Some("invalid hub authentication MAC".into()),
                server_mac_b64: None,
            },
            MAX_AUTH_FRAME_BYTES,
        )
        .await;
        return Ok(());
    }

    if auth.role == HubClientRole::Tunnel {
        let valid_name = auth
            .machine_name
            .as_deref()
            .map(|n| validate_machine_name(n).is_ok())
            .unwrap_or(false);
        let valid_platform = auth
            .platform
            .as_deref()
            .map(|p| !p.trim().is_empty() && p.len() <= 64)
            .unwrap_or(false);
        if !valid_name || !valid_platform {
            let _ = write_frame(
                &mut stream,
                &HubAuthResultFrame {
                    ok: false,
                    error_code: Some(HubErrorCode::InvalidRequest),
                    error: Some("tunnel role requires valid machine_name and platform".into()),
                    server_mac_b64: None,
                },
                MAX_AUTH_FRAME_BYTES,
            )
            .await;
            return Ok(());
        }
    }

    if state
        .is_machine_revoked(&cluster_namespace, &auth.machine_id)
        .await
    {
        let _ = write_frame(
            &mut stream,
            &HubAuthResultFrame {
                ok: false,
                error_code: Some(HubErrorCode::MachineRevoked),
                error: Some(format!("machine '{}' has been revoked", auth.machine_id)),
                server_mac_b64: None,
            },
            MAX_AUTH_FRAME_BYTES,
        )
        .await;
        return Ok(());
    }

    // 3. Compute server mutual-auth MAC and derive session AEAD keys.
    let server_mac_b64 = compute_hub_server_auth_v2_mac_b64(
        &state.token,
        &server_nonce,
        &client_nonce,
        auth.role.as_str(),
        &auth.machine_id,
        &cluster_namespace,
    )?;
    let session_keys = derive_hub_session_keys(&state.token, &server_nonce, &client_nonce);

    match auth.role {
        HubClientRole::Client => {
            write_frame(
                &mut stream,
                &HubAuthResultFrame {
                    ok: true,
                    error_code: None,
                    error: None,
                    server_mac_b64: Some(server_mac_b64),
                },
                MAX_AUTH_FRAME_BYTES,
            )
            .await?;
            let transport =
                HubEncryptedTransport::new(stream, HubTransportSide::Server, session_keys);
            handle_client_session(
                transport,
                state,
                cluster_namespace,
                auth.machine_id,
                shutdown_rx,
            )
            .await
        }
        HubClientRole::Tunnel => {
            let machine_name = auth.machine_name.unwrap_or_else(|| auth.machine_id.clone());
            let platform = auth.platform.unwrap_or_else(|| "unknown".into());
            handle_tunnel_session(
                stream,
                session_keys,
                server_mac_b64,
                state,
                cluster_namespace,
                auth.machine_id,
                machine_name,
                platform,
                shutdown_rx,
            )
            .await
        }
    }
}

async fn handle_invite_exchange_connection(
    mut stream: TcpStream,
    peer_ip: IpAddr,
    state: Arc<HubState>,
    first_raw: serde_json::Value,
    mut shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    // Allow at most 2 frames (Hello + Prove) on a single unauthenticated invite connection.
    let mut current_raw = Some(first_raw);
    for _step in 0..2 {
        let raw = match current_raw.take() {
            Some(v) => v,
            None => {
                let next_opt: Option<serde_json::Value> = tokio::select! {
                    changed = shutdown_rx.changed() => {
                        let _ = changed;
                        return Ok(());
                    }
                    res = time::timeout(Duration::from_secs(30), read_frame(&mut stream, MAX_AUTH_FRAME_BYTES)) => {
                        match res {
                            Ok(Ok(v)) => v,
                            _ => return Ok(()),
                        }
                    }
                };
                match next_opt {
                    Some(v) => v,
                    None => return Ok(()),
                }
            }
        };

        if !state
            .invite_ip_limiter
            .lock()
            .await
            .check_and_record(peer_ip)
        {
            let _ = write_frame(
                &mut stream,
                &HubInviteExchangeReply {
                    ok: false,
                    payload_json: None,
                    destroyed: false,
                    error: Some("too many pairing requests from this IP; retry later".into()),
                },
                MAX_AUTH_FRAME_BYTES,
            )
            .await;
            return Ok(());
        }

        let req: HubInviteExchangeFrame =
            match serde_json::from_value::<HubInviteExchangeFrame>(raw) {
                Ok(r) if r.op == "invite_exchange" && r.version == HUB_PROTOCOL_VERSION => r,
                _ => {
                    let _ = write_frame(
                        &mut stream,
                        &HubInviteExchangeReply {
                            ok: false,
                            payload_json: None,
                            destroyed: true,
                            error: Some("invalid invite_exchange frame".into()),
                        },
                        MAX_AUTH_FRAME_BYTES,
                    )
                    .await;
                    return Ok(());
                }
            };

        let invite_id = match sm_core::validate_invite_id(&req.invite_id) {
            Ok(id) => id,
            Err(_) => {
                let _ = write_frame(
                    &mut stream,
                    &HubInviteExchangeReply {
                        ok: false,
                        payload_json: None,
                        destroyed: true,
                        error: Some("invalid invite_id".into()),
                    },
                    MAX_AUTH_FRAME_BYTES,
                )
                .await;
                return Ok(());
            }
        };

        let route = state.invite_routes.lock().await.lookup(&invite_id);
        let Some((cluster_id, inviter_machine_id)) = route else {
            let _ = write_frame(
                &mut stream,
                &HubInviteExchangeReply {
                    ok: false,
                    payload_json: None,
                    destroyed: true,
                    error: Some("pairing code not found, expired, or already used".into()),
                },
                MAX_AUTH_FRAME_BYTES,
            )
            .await;
            return Ok(());
        };

        let target = state
            .registry
            .lock()
            .await
            .find(&cluster_id, &inviter_machine_id);
        let Some(target) = target else {
            let _ = write_frame(
                &mut stream,
                &HubInviteExchangeReply {
                    ok: false,
                    payload_json: None,
                    destroyed: false,
                    error: Some("inviter machine is currently offline on Hub".into()),
                },
                MAX_AUTH_FRAME_BYTES,
            )
            .await;
            return Ok(());
        };

        let request_id = new_hub_request_id();
        let (reply_tx, reply_rx) = oneshot::channel();
        target
            .pending_invites
            .lock()
            .await
            .insert(request_id.clone(), reply_tx);

        if target
            .tx
            .send(HubToTunnelFrame::InviteRelay {
                request_id: request_id.clone(),
                invite_id: invite_id.clone(),
                payload_json: req.payload_json,
            })
            .await
            .is_err()
        {
            target.pending_invites.lock().await.remove(&request_id);
            let _ = write_frame(
                &mut stream,
                &HubInviteExchangeReply {
                    ok: false,
                    payload_json: None,
                    destroyed: false,
                    error: Some("inviter tunnel disconnected".into()),
                },
                MAX_AUTH_FRAME_BYTES,
            )
            .await;
            return Ok(());
        }

        let relay_res = tokio::time::timeout(Duration::from_secs(30), reply_rx).await;
        match relay_res {
            Ok(Ok((payload_json, destroyed))) => {
                if destroyed {
                    state.invite_routes.lock().await.remove(&invite_id);
                }
                write_frame(
                    &mut stream,
                    &HubInviteExchangeReply {
                        ok: true,
                        payload_json: Some(payload_json),
                        destroyed,
                        error: None,
                    },
                    sm_core::MAX_JOIN_RESPONSE_BYTES,
                )
                .await?;
                if destroyed {
                    return Ok(());
                }
            }
            _ => {
                target.pending_invites.lock().await.remove(&request_id);
                let _ = write_frame(
                    &mut stream,
                    &HubInviteExchangeReply {
                        ok: false,
                        payload_json: None,
                        destroyed: false,
                        error: Some("inviter timed out responding to pairing request".into()),
                    },
                    MAX_AUTH_FRAME_BYTES,
                )
                .await;
                return Ok(());
            }
        }
    }
    Ok(())
}

async fn handle_client_session(
    mut transport: HubEncryptedTransport<TcpStream>,
    state: Arc<HubState>,
    cluster_id: String,
    auth_machine_id: String,
    mut shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let idle_timeout = state.client_idle_timeout;
    loop {
        let req_opt: Option<HubRequest> = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = time::timeout(idle_timeout, transport.read_frame(MAX_HUB_FRAME_BYTES)) => {
                match res {
                    Ok(Ok(frame)) => frame,
                    Ok(Err(err)) => {
                        if matches!(
                            err.downcast_ref::<HubClientError>(),
                            Some(HubClientError::AuthFailed(_))
                        ) {
                            tracing::warn!(
                                machine_id = %auth_machine_id,
                                "hub transport AEAD authentication failed; closing connection"
                            );
                            break;
                        }
                        let code = match err.downcast_ref::<HubClientError>() {
                            Some(HubClientError::PayloadTooLarge(_)) => HubErrorCode::PayloadTooLarge,
                            _ => HubErrorCode::InvalidRequest,
                        };
                        let _ = transport
                            .write_frame(
                                &HubResponse::Error {
                                    code,
                                    message: err.to_string(),
                                },
                                MAX_HUB_FRAME_BYTES,
                            )
                            .await;
                        break;
                    }
                    Err(_) => {
                        tracing::debug!(machine_id = %auth_machine_id, "hub client session idle timeout");
                        break;
                    }
                }
            }
        };

        let Some(req) = req_opt else {
            break;
        };

        let resp = match req {
            HubRequest::Ping => HubResponse::Ok {
                bundles: None,
                peers: None,
                relay: None,
            },
            HubRequest::SyncPut {
                machine_id,
                sealed_bundle_b64,
            } => {
                if machine_id != auth_machine_id {
                    HubResponse::Error {
                        code: HubErrorCode::AuthFailed,
                        message: "sync_put machine_id must match authenticated machine_id".into(),
                    }
                } else {
                    match state
                        .store_bundle(&cluster_id, &machine_id, &sealed_bundle_b64)
                        .await
                    {
                        Ok(_bytes) => {
                            state
                                .registry
                                .lock()
                                .await
                                .notify_bundle_changed(&cluster_id, &machine_id);
                            HubResponse::Ok {
                                bundles: None,
                                peers: None,
                                relay: None,
                            }
                        }
                        Err((code, message)) => HubResponse::Error { code, message },
                    }
                }
            }
            HubRequest::SyncPullAll { exclude_machine_id } => {
                match state
                    .pull_all_bundles(&cluster_id, exclude_machine_id.as_deref())
                    .await
                {
                    Ok(bundles) => HubResponse::Ok {
                        bundles: Some(bundles),
                        peers: None,
                        relay: None,
                    },
                    Err((code, message)) => HubResponse::Error { code, message },
                }
            }
            HubRequest::SyncPrune { machine_ids } => {
                match state
                    .prune_bundles(&cluster_id, &auth_machine_id, &machine_ids)
                    .await
                {
                    Ok(pruned_machine_ids) => HubResponse::SyncPruneAck { pruned_machine_ids },
                    Err((code, message)) => HubResponse::Error { code, message },
                }
            }
            HubRequest::ListOnline => {
                let peers = state.registry.lock().await.list_online(&cluster_id);
                HubResponse::Ok {
                    bundles: None,
                    peers: Some(peers),
                    relay: None,
                }
            }
            HubRequest::RelayRpc {
                request_id,
                from_machine_id,
                target_selector,
                e2ee_frame,
                timeout_ms,
            } => {
                handle_relay_rpc(
                    &state,
                    &cluster_id,
                    &auth_machine_id,
                    request_id,
                    from_machine_id,
                    target_selector,
                    e2ee_frame,
                    timeout_ms,
                )
                .await
            }
            HubRequest::RegisterClusterShare {
                cluster_id: req_cluster_id,
                root_password,
                s_hub_b64,
            } => {
                if req_cluster_id != cluster_id {
                    HubResponse::Error {
                        code: HubErrorCode::AuthFailed,
                        message: "cluster_id must match authenticated cluster namespace".into(),
                    }
                } else {
                    match state
                        .register_cluster_share(&cluster_id, &root_password, &s_hub_b64)
                        .await
                    {
                        Ok(()) => HubResponse::Ok {
                            bundles: None,
                            peers: None,
                            relay: None,
                        },
                        Err((code, message)) => HubResponse::Error { code, message },
                    }
                }
            }
            HubRequest::FetchOnlineShare {
                cluster_id: req_cluster_id,
                machine_id,
            } => {
                if req_cluster_id != cluster_id || machine_id != auth_machine_id {
                    HubResponse::Error {
                        code: HubErrorCode::AuthFailed,
                        message: "fetch_online_share identity mismatch".into(),
                    }
                } else {
                    match state.fetch_online_share(&cluster_id, &machine_id).await {
                        Ok(s_hub_b64) => HubResponse::OnlineShare { s_hub_b64 },
                        Err((code, message)) => HubResponse::Error { code, message },
                    }
                }
            }
            HubRequest::RevokeMachines {
                cluster_id: req_cluster_id,
                machine_ids,
            } => {
                if req_cluster_id != cluster_id {
                    HubResponse::Error {
                        code: HubErrorCode::AuthFailed,
                        message: "cluster_id must match authenticated cluster namespace".into(),
                    }
                } else {
                    match state.revoke_machines(&cluster_id, &machine_ids).await {
                        Ok(revoked_machine_ids) => HubResponse::RevokeAck {
                            revoked_machine_ids,
                        },
                        Err((code, message)) => HubResponse::Error { code, message },
                    }
                }
            }
            HubRequest::VerifyRootPassword { root_password } => {
                match state.verify_root_password(&root_password).await {
                    Ok(()) => HubResponse::Ok {
                        bundles: None,
                        peers: None,
                        relay: None,
                    },
                    Err((code, message)) => HubResponse::Error { code, message },
                }
            }
            HubRequest::InviteRegister { invite_id, ttl_ms } => {
                match sm_core::validate_invite_id(&invite_id) {
                    Err(_) => HubResponse::Error {
                        code: HubErrorCode::InvalidRequest,
                        message: "invalid invite_id".into(),
                    },
                    Ok(canonical_id) => match state.invite_routes.lock().await.register(
                        canonical_id,
                        cluster_id.clone(),
                        auth_machine_id.clone(),
                        ttl_ms,
                    ) {
                        Ok(()) => HubResponse::Ok {
                            bundles: None,
                            peers: None,
                            relay: None,
                        },
                        Err((code, message)) => HubResponse::Error { code, message },
                    },
                }
            }
            HubRequest::InviteCancel { invite_id } => {
                if let Ok(canonical_id) = sm_core::validate_invite_id(&invite_id) {
                    state.invite_routes.lock().await.cancel_by_owner(
                        &canonical_id,
                        &cluster_id,
                        &auth_machine_id,
                    );
                }
                HubResponse::Ok {
                    bundles: None,
                    peers: None,
                    relay: None,
                }
            }
        };

        transport.write_frame(&resp, MAX_HUB_FRAME_BYTES).await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_relay_rpc(
    state: &HubState,
    cluster_id: &str,
    auth_machine_id: &str,
    request_id: String,
    from_machine_id: String,
    target_selector: String,
    e2ee_frame: String,
    timeout_ms: Option<u64>,
) -> HubResponse {
    if request_id.trim().is_empty() || request_id.len() > 128 {
        return HubResponse::Error {
            code: HubErrorCode::InvalidRequest,
            message: "invalid request_id".into(),
        };
    }
    if from_machine_id != auth_machine_id {
        return HubResponse::Error {
            code: HubErrorCode::AuthFailed,
            message: "relay from_machine_id must match authenticated machine_id".into(),
        };
    }
    if validate_machine_selector(&target_selector).is_err() {
        return HubResponse::Error {
            code: HubErrorCode::InvalidRequest,
            message: "invalid target_selector".into(),
        };
    }

    let Some(target) = state
        .registry
        .lock()
        .await
        .find(cluster_id, &target_selector)
    else {
        return HubResponse::Error {
            code: HubErrorCode::TargetOffline,
            message: format!("target machine '{target_selector}' is offline"),
        };
    };

    let (reply_tx, reply_rx) = oneshot::channel();
    {
        let mut pending = target.pending.lock().await;
        if pending.contains_key(&request_id) {
            return HubResponse::Error {
                code: HubErrorCode::InvalidRequest,
                message: "duplicate in-flight request_id".into(),
            };
        }
        pending.insert(request_id.clone(), reply_tx);
    }

    let forward = HubToTunnelFrame::RelayRequest {
        request_id: request_id.clone(),
        from_machine_id: from_machine_id.clone(),
        to_machine_id: target.machine_id.clone(),
        e2ee_frame,
    };

    if target.tx.send(forward).await.is_err() {
        target.pending.lock().await.remove(&request_id);
        return HubResponse::Error {
            code: HubErrorCode::TargetOffline,
            message: format!("target machine '{}' disconnected", target.machine_id),
        };
    }

    let timeout = match timeout_ms {
        Some(0) | None => state.default_relay_timeout,
        Some(ms) => Duration::from_millis(ms.min(MAX_HUB_RELAY_TIMEOUT_MS)),
    };

    match time::timeout(timeout, reply_rx).await {
        Ok(Ok(TunnelReply::Ok(resp_e2ee_frame))) => HubResponse::Ok {
            bundles: None,
            peers: None,
            relay: Some(HubRelayResult {
                request_id,
                from_machine_id: target.machine_id,
                to_machine_id: from_machine_id,
                e2ee_frame: resp_e2ee_frame,
            }),
        },
        Ok(Ok(TunnelReply::Err(code, message))) => HubResponse::Error { code, message },
        Ok(Err(_)) => HubResponse::Error {
            code: HubErrorCode::TargetOffline,
            message: format!(
                "target machine '{}' disconnected during relay",
                target.machine_id
            ),
        },
        Err(_) => {
            target.pending.lock().await.remove(&request_id);
            HubResponse::Error {
                code: HubErrorCode::RelayTimeout,
                message: format!(
                    "relay request to '{}' timed out after {}ms",
                    target.machine_id,
                    timeout.as_millis()
                ),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_tunnel_session(
    mut stream: TcpStream,
    session_keys: HubSessionKeys,
    server_mac_b64: String,
    state: Arc<HubState>,
    cluster_id: String,
    machine_id: String,
    machine_name: String,
    platform: String,
    mut shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let conn_id = state.next_conn_id();
    let (tx, mut rx) = mpsc::channel::<HubToTunnelFrame>(TUNNEL_CHANNEL_CAPACITY);
    let pending: PendingRelayMap = Arc::new(Mutex::new(HashMap::new()));
    let pending_invites: PendingInviteMap = Arc::new(Mutex::new(HashMap::new()));
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let sync_changed = Arc::new(Notify::new());

    // Register BEFORE acknowledging authentication so the peer is guaranteed
    // to be routable as soon as the worker observes `ok: true`.
    {
        let mut reg = state.registry.lock().await;
        reg.register(
            &cluster_id,
            TunnelPeerHandle {
                conn_id,
                machine_id: machine_id.clone(),
                machine_name: machine_name.clone(),
                platform,
                connected_at: now_rfc3339(),
                tx: tx.clone(),
                pending: Arc::clone(&pending),
                pending_invites: Arc::clone(&pending_invites),
                sync_changed: Arc::clone(&sync_changed),
                cancel_tx,
            },
        );
    }

    if let Err(err) = write_frame(
        &mut stream,
        &HubAuthResultFrame {
            ok: true,
            error_code: None,
            error: None,
            server_mac_b64: Some(server_mac_b64),
        },
        MAX_AUTH_FRAME_BYTES,
    )
    .await
    {
        state
            .registry
            .lock()
            .await
            .unregister(&cluster_id, &machine_id, conn_id);
        return Err(err);
    }

    let (mut reader, mut writer) =
        HubEncryptedTransport::new(stream, HubTransportSide::Server, session_keys).into_split();

    tracing::info!(machine_id = %machine_id, machine_name = %machine_name, conn_id, "hub tunnel registered");

    let mut writer_shutdown = shutdown_rx.clone();
    let mut writer_cancel = cancel_rx.clone();
    let keepalive_interval = state.keepalive_interval;
    let writer_task = tokio::spawn(async move {
        let mut ping_ticker = time::interval(keepalive_interval);
        ping_ticker.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        // Consume the immediate first tick so we wait one full interval before pinging.
        ping_ticker.tick().await;

        loop {
            tokio::select! {
                changed = writer_shutdown.changed() => {
                    if changed.is_err() || *writer_shutdown.borrow() {
                        break;
                    }
                }
                changed = writer_cancel.changed() => {
                    if changed.is_err() || *writer_cancel.borrow() {
                        break;
                    }
                }
                _ = ping_ticker.tick() => {
                    let ping = HubToTunnelFrame::Ping { ts: now_unix_secs(), sync_changed: false };
                    if writer.write_frame(&ping, MAX_HUB_FRAME_BYTES).await.is_err() {
                        break;
                    }
                }
                _ = sync_changed.notified() => {
                    let ping = HubToTunnelFrame::Ping { ts: now_unix_secs(), sync_changed: true };
                    if writer.write_frame(&ping, MAX_HUB_FRAME_BYTES).await.is_err() {
                        break;
                    }
                }
                maybe_frame = rx.recv() => {
                    let Some(frame) = maybe_frame else {
                        break;
                    };
                    if writer.write_frame(&frame, MAX_HUB_FRAME_BYTES).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = writer.shutdown().await;
    });

    let keepalive_timeout = state.keepalive_timeout;
    loop {
        let frame_res = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    break;
                }
                continue;
            }
            res = time::timeout(keepalive_timeout, reader.read_frame::<TunnelToHubFrame>(MAX_HUB_FRAME_BYTES)) => {
                res
            }
        };

        let frame_opt = match frame_res {
            Ok(Ok(opt)) => opt,
            Ok(Err(_)) | Err(_) => break,
        };
        let Some(frame) = frame_opt else {
            break;
        };

        match frame {
            TunnelToHubFrame::Ping { ts } => {
                if tx.send(HubToTunnelFrame::Pong { ts }).await.is_err() {
                    break;
                }
            }
            TunnelToHubFrame::Pong { .. } => {}
            TunnelToHubFrame::RelayResponse {
                request_id,
                e2ee_frame,
            } => {
                if let Some(reply_tx) = pending.lock().await.remove(&request_id) {
                    let _ = reply_tx.send(TunnelReply::Ok(e2ee_frame));
                }
            }
            TunnelToHubFrame::RelayError {
                request_id,
                code,
                message,
            } => {
                if let Some(reply_tx) = pending.lock().await.remove(&request_id) {
                    let _ = reply_tx.send(TunnelReply::Err(code, message));
                }
            }
            TunnelToHubFrame::InviteRelayResponse {
                request_id,
                payload_json,
                destroyed,
            } => {
                if let Some(reply_tx) = pending_invites.lock().await.remove(&request_id) {
                    let _ = reply_tx.send((payload_json, destroyed));
                }
            }
        }
    }

    // Unregister from the Hub registry FIRST so the peer immediately stops
    // receiving new relays and its stored `tx`/`cancel_tx` clones are dropped,
    // waking `writer_task` without waiting for the next keepalive tick.
    state
        .registry
        .lock()
        .await
        .unregister(&cluster_id, &machine_id, conn_id);
    drop(tx);
    let _ = writer_task.await;
    pending.lock().await.clear();
    pending_invites.lock().await.clear();
    tracing::info!(machine_id = %machine_id, conn_id, "hub tunnel disconnected");
    Ok(())
}

/// Connect to the Hub TCP endpoint, complete v2 mutual challenge-response HMAC
/// authentication, and upgrade the stream into an AEAD-encrypted session.
async fn connect_and_authenticate(
    hub_addr: &str,
    hub_token: &HubAuthToken,
    role: HubClientRole,
    machine_id: &str,
    machine_name: Option<&str>,
    platform: Option<&str>,
    cluster_id: Option<&str>,
) -> anyhow::Result<HubEncryptedTransport<TcpStream>> {
    validate_machine_id(machine_id).map_err(|e| anyhow!("invalid machine_id: {e}"))?;
    let cluster_namespace = validate_cluster_namespace(cluster_id)
        .map_err(|msg| HubClientError::InvalidRequest(msg.into()))?;
    let addr = parse_hub_addr(hub_addr)?;
    let mut stream = time::timeout(DEFAULT_HUB_AUTH_TIMEOUT, TcpStream::connect(&addr))
        .await
        .context("timed out connecting to hub")?
        .with_context(|| format!("connect to hub {addr}"))?;
    let _ = stream.set_nodelay(true);

    let challenge: HubChallengeFrame = time::timeout(
        DEFAULT_HUB_AUTH_TIMEOUT,
        read_frame(&mut stream, MAX_AUTH_FRAME_BYTES),
    )
    .await
    .context("timed out waiting for hub challenge")??
    .ok_or_else(|| HubClientError::Protocol("hub closed connection before challenge".into()))?;

    if challenge.version != HUB_PROTOCOL_VERSION {
        return Err(HubClientError::Protocol(format!(
            "unsupported hub protocol version {}",
            challenge.version
        ))
        .into());
    }
    let server_nonce_vec = decode_base64(&challenge.nonce_b64)
        .map_err(|_| HubClientError::Protocol("invalid base64 challenge nonce".into()))?;
    if server_nonce_vec.len() != HUB_CHALLENGE_NONCE_LEN {
        return Err(HubClientError::Protocol("invalid challenge nonce length".into()).into());
    }
    let mut server_nonce = [0u8; HUB_CHALLENGE_NONCE_LEN];
    server_nonce.copy_from_slice(&server_nonce_vec);

    let client_nonce = generate_challenge_nonce();
    let mac_b64 = compute_hub_client_auth_v2_mac_b64(
        hub_token,
        &server_nonce,
        &client_nonce,
        role.as_str(),
        machine_id,
        machine_name,
        platform,
        &cluster_namespace,
    )
    .map_err(|e| anyhow!("compute hub client auth MAC: {e}"))?;

    let auth = HubAuthFrame {
        version: HUB_PROTOCOL_VERSION,
        role,
        machine_id: machine_id.to_string(),
        machine_name: machine_name.map(str::to_string),
        platform: platform.map(str::to_string),
        cluster_id: cluster_id.map(str::to_string),
        client_nonce_b64: encode_base64(&client_nonce),
        mac_b64,
    };
    time::timeout(
        DEFAULT_HUB_AUTH_TIMEOUT,
        write_frame(&mut stream, &auth, MAX_AUTH_FRAME_BYTES),
    )
    .await
    .context("timed out sending hub authentication")??;

    let result: HubAuthResultFrame = time::timeout(
        DEFAULT_HUB_AUTH_TIMEOUT,
        read_frame(&mut stream, MAX_AUTH_FRAME_BYTES),
    )
    .await
    .context("timed out waiting for hub auth result")??
    .ok_or_else(|| HubClientError::AuthFailed("hub closed connection during auth".into()))?;

    if !result.ok {
        let code = result.error_code.unwrap_or(HubErrorCode::AuthFailed);
        let msg = result
            .error
            .unwrap_or_else(|| "hub rejected authentication".into());
        return Err(HubClientError::from_wire(code, msg).into());
    }

    let Some(server_mac_b64) = result.server_mac_b64.as_deref() else {
        return Err(
            HubClientError::AuthFailed("hub server failed mutual authentication".into()).into(),
        );
    };
    if !verify_hub_server_auth_v2_mac(
        hub_token,
        &server_nonce,
        &client_nonce,
        role.as_str(),
        machine_id,
        &cluster_namespace,
        server_mac_b64,
    ) {
        return Err(
            HubClientError::AuthFailed("hub server failed mutual authentication".into()).into(),
        );
    }

    let session_keys = derive_hub_session_keys(hub_token, &server_nonce, &client_nonce);
    Ok(HubEncryptedTransport::new(
        stream,
        HubTransportSide::Client,
        session_keys,
    ))
}

async fn send_client_request(
    transport: &mut HubEncryptedTransport<TcpStream>,
    req: &HubRequest,
    timeout: Duration,
) -> anyhow::Result<HubResponse> {
    time::timeout(timeout, transport.write_frame(req, MAX_HUB_FRAME_BYTES))
        .await
        .map_err(|_| HubClientError::RelayTimeout("timed out sending hub request".into()))??;
    let resp = time::timeout(timeout, transport.read_frame(MAX_HUB_FRAME_BYTES))
        .await
        .map_err(|_| HubClientError::RelayTimeout("timed out waiting for hub response".into()))??
        .ok_or_else(|| HubClientError::Protocol("hub closed connection before response".into()))?;
    Ok(resp)
}

/// Summary returned by [`sync_via_hub`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubSyncReport {
    pub pulled_peers: usize,
    pub merged: SyncMergeSummary,
    pub pushed_bytes: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pruned_bundles: Vec<String>,
}

fn accumulate_merge_summary(total: &mut SyncMergeSummary, delta: &SyncMergeSummary) {
    total.secrets_added += delta.secrets_added;
    total.secrets_updated += delta.secrets_updated;
    total.secrets_deleted += delta.secrets_deleted;
    total.profiles_added += delta.profiles_added;
    total.profiles_updated += delta.profiles_updated;
    total.profiles_deleted += delta.profiles_deleted;
    total.machines_added += delta.machines_added;
    total.machines_updated += delta.machines_updated;
    total.machines_deleted += delta.machines_deleted;
    total.tombstones_added += delta.tombstones_added;
}

/// Synchronize the local vault with the Hub blind storage:
/// 1. Pull all other nodes' sealed `SMSYNC1\0` bundles from the Hub;
/// 2. Open each bundle locally with `cluster_key` and merge deterministically;
/// 3. Export the converged local vault, seal with `cluster_key`, and push back;
/// 4. Garbage-collect zombie bundles belonging to retired/deleted machines.
///
/// Works whether the local vault is locked or unlocked.
pub async fn sync_via_hub(
    paths: &SmPaths,
    hub_addr: &str,
    hub_token: &HubAuthToken,
) -> anyhow::Result<HubSyncReport> {
    exchange_with_hub(paths, hub_addr, hub_token, true).await
}

/// Respond to an invalidation by pulling only. Publishing on receipt would
/// trigger another invalidation on every peer and create a feedback loop.
pub async fn pull_via_hub(
    paths: &SmPaths,
    hub_addr: &str,
    hub_token: &HubAuthToken,
) -> anyhow::Result<HubSyncReport> {
    exchange_with_hub(paths, hub_addr, hub_token, false).await
}

async fn exchange_with_hub(
    paths: &SmPaths,
    hub_addr: &str,
    hub_token: &HubAuthToken,
    publish: bool,
) -> anyhow::Result<HubSyncReport> {
    let local_identity =
        LocalMachineIdentity::load(paths).context("load local machine identity for hub sync")?;
    let cluster_key = local_identity
        .cluster_key_bytes()
        .context("decode cluster_key for hub sync")?;
    let cluster_id = derive_cluster_id(&cluster_key);

    let mut transport = connect_and_authenticate(
        hub_addr,
        hub_token,
        HubClientRole::Client,
        &local_identity.machine_id,
        None,
        None,
        Some(&cluster_id),
    )
    .await?;

    let pull_resp = send_client_request(
        &mut transport,
        &HubRequest::SyncPullAll {
            exclude_machine_id: Some(local_identity.machine_id.clone()),
        },
        Duration::from_secs(30),
    )
    .await?;

    let remote_bundles = match pull_resp {
        HubResponse::Ok { bundles, .. } => bundles.unwrap_or_default(),
        HubResponse::Error { code, message } => {
            return Err(HubClientError::from_wire(code, message).into());
        }
        HubResponse::SyncPruneAck { .. }
        | HubResponse::OnlineShare { .. }
        | HubResponse::RevokeAck { .. } => {
            return Err(HubClientError::Protocol(
                "unexpected response variant to sync_pull_all".into(),
            )
            .into());
        }
    };

    let remote_machine_ids: Vec<String> = remote_bundles
        .iter()
        .map(|item| item.machine_id.clone())
        .collect();

    let mut report = HubSyncReport::default();
    for item in remote_bundles {
        let sealed_bytes = decode_base64(&item.sealed_bundle_b64)
            .with_context(|| format!("decode bundle from peer '{}'", item.machine_id))?;
        let bundle = open_sync_bundle(&sealed_bytes, &cluster_key)
            .with_context(|| format!("open sealed bundle from peer '{}'", item.machine_id))?;
        let delta = merge_sync_bundle(paths, &bundle)
            .with_context(|| format!("merge bundle from peer '{}'", item.machine_id))?;
        accumulate_merge_summary(&mut report.merged, &delta);
        report.pulled_peers += 1;
    }

    if !publish {
        return Ok(report);
    }

    let local_bundle = export_sync_bundle(paths).context("export local sync bundle")?;
    let sealed_local =
        seal_sync_bundle(&local_bundle, &cluster_key).context("seal local sync bundle")?;
    let pushed_bytes = sealed_local.len();
    let sealed_bundle_b64 = encode_base64(&sealed_local);

    let put_resp = send_client_request(
        &mut transport,
        &HubRequest::SyncPut {
            machine_id: local_identity.machine_id.clone(),
            sealed_bundle_b64,
        },
        Duration::from_secs(30),
    )
    .await?;

    match put_resp {
        HubResponse::Ok { .. } => {
            report.pushed_bytes = pushed_bytes;
        }
        HubResponse::Error { code, message } => {
            return Err(HubClientError::from_wire(code, message).into());
        }
        HubResponse::SyncPruneAck { .. }
        | HubResponse::OnlineShare { .. }
        | HubResponse::RevokeAck { .. } => {
            return Err(
                HubClientError::Protocol("unexpected response variant to sync_put".into()).into(),
            );
        }
    }

    // Automatic GC of zombie bundles for retired/deleted machines:
    // Collect local `SyncItemKind::Machine` tombstones excluding still-live
    // machines (and self), intersect with the remote bundles we just pulled,
    // and ask the Hub to securely delete them if offline.
    if !remote_machine_ids.is_empty() {
        let tombstones = TombstoneStore::new(paths.clone())
            .list()
            .context("load tombstones for hub zombie bundle GC")?;
        let live_machines: HashSet<String> = MachineStore::new(paths.clone())
            .list()
            .context("load machine store for hub zombie bundle GC")?
            .into_iter()
            .map(|m| m.machine_id)
            .collect();
        let retired_ids: HashSet<String> = tombstones
            .into_iter()
            .filter(|t| t.kind == SyncItemKind::Machine)
            .map(|t| t.id)
            .filter(|id| id != &local_identity.machine_id && !live_machines.contains(id))
            .collect();
        let stale_remote_ids: Vec<String> = remote_machine_ids
            .into_iter()
            .filter(|id| retired_ids.contains(id))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        for chunk in stale_remote_ids.chunks(MAX_HUB_PRUNE_BATCH) {
            let prune_resp = send_client_request(
                &mut transport,
                &HubRequest::SyncPrune {
                    machine_ids: chunk.to_vec(),
                },
                Duration::from_secs(30),
            )
            .await?;
            match prune_resp {
                HubResponse::SyncPruneAck { pruned_machine_ids } => {
                    report.pruned_bundles.extend(pruned_machine_ids);
                }
                HubResponse::Error { code, message } => {
                    return Err(HubClientError::from_wire(code, message).into());
                }
                HubResponse::Ok { .. }
                | HubResponse::OnlineShare { .. }
                | HubResponse::RevokeAck { .. } => {
                    return Err(HubClientError::Protocol(
                        "unexpected hub response variant to sync_prune".into(),
                    )
                    .into());
                }
            }
        }
    }

    Ok(report)
}

/// Query the Hub for managed machines currently online via reverse tunnel.
pub async fn hub_list_online(
    hub_addr: &str,
    hub_token: &HubAuthToken,
    local_machine_id: &str,
    cluster_id: Option<&str>,
) -> anyhow::Result<Vec<HubOnlinePeer>> {
    let mut transport = connect_and_authenticate(
        hub_addr,
        hub_token,
        HubClientRole::Client,
        local_machine_id,
        None,
        None,
        cluster_id,
    )
    .await?;

    let resp = send_client_request(
        &mut transport,
        &HubRequest::ListOnline,
        Duration::from_secs(15),
    )
    .await?;
    match resp {
        HubResponse::Ok { peers, .. } => Ok(peers.unwrap_or_default()),
        HubResponse::Error { code, message } => {
            Err(HubClientError::from_wire(code, message).into())
        }
        HubResponse::SyncPruneAck { .. }
        | HubResponse::OnlineShare { .. }
        | HubResponse::RevokeAck { .. } => Err(HubClientError::Protocol(
            "unexpected hub response variant to list_online".into(),
        )
        .into()),
    }
}

/// Resolve a peer selector (machine ID or machine name) strictly from the local
/// trusted `MachineStore` (authenticated via `SMSYNC1` sync). Never queries an
/// untrusted Hub's `ListOnline` to determine an E2EE target `machine_id`.
#[allow(dead_code)]
pub fn resolve_target_machine_id(paths: &SmPaths, selector: &str) -> sm_core::Result<String> {
    validate_machine_selector(selector)?;
    let rec = MachineStore::new(paths.clone()).get(selector)?;
    Ok(rec.machine_id)
}

/// Send an end-to-end encrypted JSON request to an exact trusted `target_machine_id`
/// via the Hub relay, and authenticate + decrypt the peer's E2EE JSON response.
///
/// The caller MUST supply a canonical `target_machine_id` resolved from local trusted
/// `MachineStore`; this function never trusts Hub `ListOnline` to map machine names.
pub async fn call_peer_via_hub(
    hub_addr: &str,
    hub_token: &HubAuthToken,
    local_identity: &LocalMachineIdentity,
    target_machine_id: &str,
    request_json: &serde_json::Value,
    timeout_ms: u64,
) -> anyhow::Result<serde_json::Value> {
    validate_machine_id(target_machine_id)
        .map_err(|e| anyhow!("invalid target machine_id: {e}"))?;
    let cluster_key = local_identity
        .cluster_key_bytes()
        .context("decode cluster_key for hub peer call")?;
    let cluster_id = derive_cluster_id(&cluster_key);

    let mut transport = connect_and_authenticate(
        hub_addr,
        hub_token,
        HubClientRole::Client,
        &local_identity.machine_id,
        None,
        None,
        Some(&cluster_id),
    )
    .await?;

    let request_id = new_hub_request_id();
    let req_bytes = serde_json::to_vec(request_json).context("serialize peer request json")?;
    let sealed_req = seal_e2ee_frame(
        &cluster_key,
        &request_id,
        &local_identity.machine_id,
        target_machine_id,
        false,
        &req_bytes,
    )
    .context("seal E2EE hub request")?;

    let effective_timeout_ms = if timeout_ms == 0 {
        DEFAULT_HUB_RELAY_TIMEOUT_MS
    } else {
        timeout_ms.min(MAX_HUB_RELAY_TIMEOUT_MS)
    };
    let client_wait = Duration::from_millis(effective_timeout_ms.saturating_add(5_000));

    let resp = send_client_request(
        &mut transport,
        &HubRequest::RelayRpc {
            request_id: request_id.clone(),
            from_machine_id: local_identity.machine_id.clone(),
            target_selector: target_machine_id.to_string(),
            e2ee_frame: sealed_req,
            timeout_ms: Some(effective_timeout_ms),
        },
        client_wait,
    )
    .await?;

    let relay = match resp {
        HubResponse::Ok {
            relay: Some(relay), ..
        } => relay,
        HubResponse::Ok { relay: None, .. } => {
            return Err(
                HubClientError::Protocol("hub returned ok without relay payload".into()).into(),
            );
        }
        HubResponse::Error { code, message } => {
            return Err(HubClientError::from_wire(code, message).into());
        }
        HubResponse::SyncPruneAck { .. }
        | HubResponse::OnlineShare { .. }
        | HubResponse::RevokeAck { .. } => {
            return Err(HubClientError::Protocol(
                "unexpected hub response variant to relay_rpc".into(),
            )
            .into());
        }
    };

    if relay.request_id != request_id {
        return Err(HubClientError::AuthFailed("relay response request_id mismatch".into()).into());
    }

    let plaintext = open_e2ee_frame(
        &cluster_key,
        &request_id,
        target_machine_id,
        &local_identity.machine_id,
        true,
        &relay.e2ee_frame,
    )
    .map_err(|e| HubClientError::AuthFailed(format!("E2EE response verification failed: {e}")))?;

    let value: serde_json::Value = serde_json::from_slice(&plaintext)
        .map_err(|e| HubClientError::Protocol(format!("decode peer response json: {e}")))?;
    Ok(value)
}

/// Async request handler executed by a reverse-tunnel worker after E2EE
/// authentication and replay validation succeed.
pub type HubTunnelHandler = Arc<
    dyn Fn(String, serde_json::Value) -> Pin<Box<dyn Future<Output = serde_json::Value> + Send>>
        + Send
        + Sync,
>;

/// Control handle for a background Hub reverse-tunnel worker.
pub struct HubTunnelHandle {
    state_rx: watch::Receiver<(bool, u64)>,
    shutdown_tx: Option<watch::Sender<bool>>,
    join_handle: JoinHandle<()>,
}

impl HubTunnelHandle {
    /// Returns `true` if the worker currently has an authenticated tunnel to the Hub.
    pub fn is_connected(&self) -> bool {
        self.state_rx.borrow().0
    }

    /// Monotonically increasing counter of successful tunnel connections established.
    pub fn connect_count(&self) -> u64 {
        self.state_rx.borrow().1
    }

    /// Wait until the reverse tunnel reaches the connected state, or time out.
    pub async fn wait_connected(&mut self, timeout: Duration) -> anyhow::Result<()> {
        if self.state_rx.borrow().0 {
            return Ok(());
        }
        time::timeout(timeout, async {
            while self.state_rx.changed().await.is_ok() {
                if self.state_rx.borrow().0 {
                    return Ok(());
                }
            }
            Err(anyhow!("hub tunnel worker exited before connecting"))
        })
        .await
        .context("timed out waiting for hub tunnel to connect")?
    }

    /// Wait until the reverse tunnel establishes a new connection after `prev_count`.
    pub async fn wait_reconnect_after(
        &mut self,
        prev_count: u64,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        {
            let (connected, count) = *self.state_rx.borrow();
            if connected && count > prev_count {
                return Ok(());
            }
        }
        time::timeout(timeout, async {
            while self.state_rx.changed().await.is_ok() {
                let (connected, count) = *self.state_rx.borrow();
                if connected && count > prev_count {
                    return Ok(());
                }
            }
            Err(anyhow!("hub tunnel worker exited before reconnecting"))
        })
        .await
        .context("timed out waiting for hub tunnel to reconnect")?
    }

    /// Gracefully stop the background tunnel worker and close its connection.
    pub async fn shutdown(mut self) -> anyhow::Result<()> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        self.join_handle
            .await
            .context("hub tunnel worker join error")?;
        Ok(())
    }
}

/// Register (or rebuild) a cluster's online share `S_hub` on an initialized Hub.
pub async fn hub_register_cluster_share(
    hub_addr: &str,
    hub_token: &HubAuthToken,
    machine_id: &str,
    cluster_id: &str,
    root_password: &str,
    s_hub: &[u8; MASTER_SHARE_LEN],
) -> anyhow::Result<()> {
    let mut transport = connect_and_authenticate(
        hub_addr,
        hub_token,
        HubClientRole::Client,
        machine_id,
        None,
        None,
        Some(cluster_id),
    )
    .await?;
    let resp = send_client_request(
        &mut transport,
        &HubRequest::RegisterClusterShare {
            cluster_id: cluster_id.to_string(),
            root_password: root_password.to_string(),
            s_hub_b64: encode_base64(s_hub),
        },
        Duration::from_secs(15),
    )
    .await?;
    match resp {
        HubResponse::Ok { .. } => Ok(()),
        HubResponse::Error { code, message } => {
            Err(HubClientError::from_wire(code, message).into())
        }
        _ => Err(HubClientError::Protocol(
            "unexpected hub response to register_cluster_share".into(),
        )
        .into()),
    }
}

/// Fetch the cluster's online share `S_hub` from the Hub.
/// Returns `HubClientError::MachineRevoked` if this machine has been revoked.
pub async fn hub_fetch_online_share(
    hub_addr: &str,
    hub_token: &HubAuthToken,
    machine_id: &str,
    cluster_id: &str,
) -> anyhow::Result<Zeroizing<[u8; MASTER_SHARE_LEN]>> {
    let mut transport = connect_and_authenticate(
        hub_addr,
        hub_token,
        HubClientRole::Client,
        machine_id,
        None,
        None,
        Some(cluster_id),
    )
    .await?;
    let resp = send_client_request(
        &mut transport,
        &HubRequest::FetchOnlineShare {
            cluster_id: cluster_id.to_string(),
            machine_id: machine_id.to_string(),
        },
        Duration::from_secs(15),
    )
    .await?;
    match resp {
        HubResponse::OnlineShare { s_hub_b64 } => {
            let decoded = Zeroizing::new(
                decode_base64(&s_hub_b64)
                    .map_err(|_| HubClientError::Protocol("invalid s_hub_b64".into()))?,
            );
            if decoded.len() != MASTER_SHARE_LEN {
                return Err(HubClientError::Protocol("invalid s_hub byte length".into()).into());
            }
            let mut out = Zeroizing::new([0u8; MASTER_SHARE_LEN]);
            out.copy_from_slice(&decoded);
            Ok(out)
        }
        HubResponse::Error { code, message } => {
            Err(HubClientError::from_wire(code, message).into())
        }
        _ => Err(
            HubClientError::Protocol("unexpected hub response to fetch_online_share".into()).into(),
        ),
    }
}

/// Revoke retired/deleted machine IDs on the Hub so their tunnels and share fetches are blocked.
pub async fn hub_revoke_machines(
    hub_addr: &str,
    hub_token: &HubAuthToken,
    machine_id: &str,
    cluster_id: &str,
    machine_ids: Vec<String>,
) -> anyhow::Result<Vec<String>> {
    if machine_ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut transport = connect_and_authenticate(
        hub_addr,
        hub_token,
        HubClientRole::Client,
        machine_id,
        None,
        None,
        Some(cluster_id),
    )
    .await?;
    let resp = send_client_request(
        &mut transport,
        &HubRequest::RevokeMachines {
            cluster_id: cluster_id.to_string(),
            machine_ids,
        },
        Duration::from_secs(15),
    )
    .await?;
    match resp {
        HubResponse::RevokeAck {
            revoked_machine_ids,
        } => Ok(revoked_machine_ids),
        HubResponse::Error { code, message } => {
            Err(HubClientError::from_wire(code, message).into())
        }
        _ => Err(
            HubClientError::Protocol("unexpected hub response to revoke_machines".into()).into(),
        ),
    }
}

/// Authoritatively verify the root password against the Hub (enforces server-side brute-force lockout).
pub async fn hub_verify_root_password(
    hub_addr: &str,
    hub_token: &HubAuthToken,
    machine_id: &str,
    cluster_id: &str,
    root_password: &str,
) -> anyhow::Result<()> {
    let mut transport = connect_and_authenticate(
        hub_addr,
        hub_token,
        HubClientRole::Client,
        machine_id,
        None,
        None,
        Some(cluster_id),
    )
    .await?;
    let resp = send_client_request(
        &mut transport,
        &HubRequest::VerifyRootPassword {
            root_password: root_password.to_string(),
        },
        Duration::from_secs(15),
    )
    .await?;
    match resp {
        HubResponse::Ok { .. } => Ok(()),
        HubResponse::Error { code, message } => {
            Err(HubClientError::from_wire(code, message).into())
        }
        _ => Err(HubClientError::Protocol(
            "unexpected hub response to verify_root_password".into(),
        )
        .into()),
    }
}

/// Async handler for one-time pairing-code relay frames arriving over the Hub tunnel.
/// Returns `(response_json, destroyed_or_consumed)`.
pub type HubInviteHandler = Arc<
    dyn Fn(
            String,
            serde_json::Value,
        ) -> Pin<Box<dyn Future<Output = (serde_json::Value, bool)> + Send>>
        + Send
        + Sync,
>;

/// Register a short-lived `invite_id` route on the Hub (stores zero secret material).
pub async fn hub_register_invite(
    hub_addr: &str,
    hub_token: &HubAuthToken,
    machine_id: &str,
    cluster_id: &str,
    invite_id: &str,
    ttl_ms: u64,
) -> anyhow::Result<()> {
    let mut transport = connect_and_authenticate(
        hub_addr,
        hub_token,
        HubClientRole::Client,
        machine_id,
        None,
        None,
        Some(cluster_id),
    )
    .await?;
    let resp = send_client_request(
        &mut transport,
        &HubRequest::InviteRegister {
            invite_id: invite_id.to_string(),
            ttl_ms,
        },
        Duration::from_secs(10),
    )
    .await?;
    match resp {
        HubResponse::Ok { .. } => Ok(()),
        HubResponse::Error { code, message } => {
            Err(HubClientError::from_wire(code, message).into())
        }
        _ => Err(
            HubClientError::Protocol("unexpected hub response to invite_register".into()).into(),
        ),
    }
}

/// Remove a previously registered `invite_id` route on the Hub (best-effort cleanup).
#[allow(dead_code)]
pub async fn hub_cancel_invite(
    hub_addr: &str,
    hub_token: &HubAuthToken,
    machine_id: &str,
    cluster_id: &str,
    invite_id: &str,
) -> anyhow::Result<()> {
    let mut transport = connect_and_authenticate(
        hub_addr,
        hub_token,
        HubClientRole::Client,
        machine_id,
        None,
        None,
        Some(cluster_id),
    )
    .await?;
    let _ = send_client_request(
        &mut transport,
        &HubRequest::InviteCancel {
            invite_id: invite_id.to_string(),
        },
        Duration::from_secs(5),
    )
    .await?;
    Ok(())
}

/// Complete the two-step one-time pairing handshake relayed through an untrusted `sm hub`.
pub async fn invite_exchange_via_hub(
    hub_addr: &str,
    invite_id: &str,
    secret_code: &str,
) -> anyhow::Result<sm_core::InvitePayload> {
    let addr = parse_hub_addr(hub_addr)?;
    let mut stream = time::timeout(Duration::from_secs(5), TcpStream::connect(&addr))
        .await
        .with_context(|| format!("connect to hub {addr} timed out"))?
        .with_context(|| format!("connect to hub {addr}"))?;
    let _ = stream.set_nodelay(true);

    // Discard challenge nonce (frame 1); invite exchange uses its own per-invite nonces + PAKE proof.
    let _challenge: HubChallengeFrame = time::timeout(
        DEFAULT_HUB_AUTH_TIMEOUT,
        read_frame(&mut stream, MAX_AUTH_FRAME_BYTES),
    )
    .await
    .context("hub invite challenge timed out")??
    .ok_or_else(|| anyhow!("hub closed connection before challenge"))?;

    let mut joiner_nonce = [0u8; sm_core::LAN_NONCE_LEN];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut joiner_nonce);

    let hello_req = sm_core::InviteWireRequest::Hello {
        invite_id: invite_id.to_string(),
        joiner_nonce_b64: encode_base64(&joiner_nonce),
    };
    write_frame(
        &mut stream,
        &HubInviteExchangeFrame {
            version: HUB_PROTOCOL_VERSION,
            op: "invite_exchange".into(),
            invite_id: invite_id.to_string(),
            payload_json: serde_json::to_value(&hello_req)?,
        },
        MAX_AUTH_FRAME_BYTES,
    )
    .await?;

    let reply1: HubInviteExchangeReply = time::timeout(
        Duration::from_secs(30),
        read_frame(&mut stream, MAX_AUTH_FRAME_BYTES),
    )
    .await
    .context("hub invite hello reply timed out")??
    .ok_or_else(|| anyhow!("hub closed connection after invite hello"))?;
    if !reply1.ok {
        anyhow::bail!(
            "{}",
            reply1
                .error
                .unwrap_or_else(|| "hub rejected invite request".into())
        );
    }
    let hello_resp: sm_core::InviteWireResponse = serde_json::from_value(
        reply1
            .payload_json
            .ok_or_else(|| anyhow!("missing invite reply"))?,
    )?;
    let inviter_nonce = match hello_resp {
        sm_core::InviteWireResponse::Challenge {
            inviter_nonce_b64, ..
        } => {
            let bytes =
                decode_base64(&inviter_nonce_b64).map_err(|_| anyhow!("invalid inviter nonce"))?;
            if bytes.len() != sm_core::LAN_NONCE_LEN {
                anyhow::bail!("invalid inviter nonce length");
            }
            let mut arr = [0u8; sm_core::LAN_NONCE_LEN];
            arr.copy_from_slice(&bytes);
            arr
        }
        sm_core::InviteWireResponse::Error { message, .. } => anyhow::bail!("{message}"),
        sm_core::InviteWireResponse::Accepted { .. } => {
            anyhow::bail!("unexpected accepted response during hello")
        }
    };

    let id_owned = invite_id.to_string();
    let secret_owned = Zeroizing::new(secret_code.to_string());
    let cn = joiner_nonce;
    let sn = inviter_nonce;
    let (prove_req, keys) = tokio::task::spawn_blocking(move || {
        sm_core::build_invite_prove_sync(&id_owned, secret_owned.as_str(), &cn, &sn)
    })
    .await??;

    write_frame(
        &mut stream,
        &HubInviteExchangeFrame {
            version: HUB_PROTOCOL_VERSION,
            op: "invite_exchange".into(),
            invite_id: invite_id.to_string(),
            payload_json: serde_json::to_value(&prove_req)?,
        },
        MAX_AUTH_FRAME_BYTES,
    )
    .await?;

    let reply2: HubInviteExchangeReply = time::timeout(
        Duration::from_secs(35),
        read_frame(&mut stream, sm_core::MAX_JOIN_RESPONSE_BYTES),
    )
    .await
    .context("hub invite prove reply timed out")??
    .ok_or_else(|| anyhow!("hub closed connection after invite prove"))?;
    if !reply2.ok {
        anyhow::bail!(
            "{}",
            reply2
                .error
                .unwrap_or_else(|| "hub rejected invite prove request".into())
        );
    }
    let prove_resp: sm_core::InviteWireResponse = serde_json::from_value(
        reply2
            .payload_json
            .ok_or_else(|| anyhow!("missing invite prove reply"))?,
    )?;
    Ok(sm_core::open_invite_accepted_response(
        prove_resp,
        invite_id,
        &joiner_nonce,
        &inviter_nonce,
        &keys.mac_key,
        &keys.enc_key,
    )?)
}

/// Spawn a background worker that maintains an outbound reverse tunnel to the
/// Hub (requiring zero inbound listening ports), automatically reconnects with
/// exponential backoff, authenticates incoming E2EE frames, enforces replay
/// protection, invokes `handler`, and encrypts responses back to the caller.
pub fn spawn_hub_tunnel_worker(
    hub_addr: String,
    hub_token: HubAuthToken,
    local_identity: LocalMachineIdentity,
    handler: HubTunnelHandler,
) -> HubTunnelHandle {
    spawn_hub_tunnel_worker_full(
        hub_addr,
        hub_token,
        local_identity,
        handler,
        HubTunnelCallbacks::default(),
    )
}

/// Event notification on the authenticated reverse tunnel.
pub type HubTunnelCallback = Arc<dyn Fn() + Send + Sync>;

#[derive(Default)]
pub struct HubTunnelCallbacks {
    pub on_invite: Option<HubInviteHandler>,
    pub on_connected: Option<HubTunnelCallback>,
    pub on_revoked: Option<HubTunnelCallback>,
    pub on_sync_changed: Option<HubTunnelCallback>,
}

/// Variant of [`spawn_hub_tunnel_worker`] accepting optional `on_connected` and `on_revoked` hooks.
#[allow(dead_code)]
pub fn spawn_hub_tunnel_worker_with_callbacks(
    hub_addr: String,
    hub_token: HubAuthToken,
    local_identity: LocalMachineIdentity,
    handler: HubTunnelHandler,
    on_connected: Option<HubTunnelCallback>,
    on_revoked: Option<HubTunnelCallback>,
) -> HubTunnelHandle {
    spawn_hub_tunnel_worker_full(
        hub_addr,
        hub_token,
        local_identity,
        handler,
        HubTunnelCallbacks {
            on_connected,
            on_revoked,
            ..Default::default()
        },
    )
}

/// Full variant of [`spawn_hub_tunnel_worker`] also handling relayed pairing-code handshakes.
pub fn spawn_hub_tunnel_worker_full(
    hub_addr: String,
    hub_token: HubAuthToken,
    local_identity: LocalMachineIdentity,
    handler: HubTunnelHandler,
    callbacks: HubTunnelCallbacks,
) -> HubTunnelHandle {
    let (state_tx, state_rx) = watch::channel((false, 0u64));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let join_handle = tokio::spawn(async move {
        run_tunnel_worker_loop(
            hub_addr,
            hub_token,
            local_identity,
            handler,
            callbacks,
            state_tx,
            shutdown_rx,
        )
        .await;
    });

    HubTunnelHandle {
        state_rx,
        shutdown_tx: Some(shutdown_tx),
        join_handle,
    }
}

async fn run_tunnel_worker_loop(
    hub_addr: String,
    hub_token: HubAuthToken,
    local_identity: LocalMachineIdentity,
    handler: HubTunnelHandler,
    callbacks: HubTunnelCallbacks,
    state_tx: watch::Sender<(bool, u64)>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let cluster_key = match local_identity.cluster_key_bytes() {
        Ok(k) => Arc::new(k),
        Err(err) => {
            tracing::error!("invalid local cluster_key for hub tunnel worker: {err}");
            return;
        }
    };
    let cluster_id = derive_cluster_id(&cluster_key);
    let replay_guard = Arc::new(Mutex::new(E2eeReplayGuard::default()));
    let mut backoff = TUNNEL_BACKOFF_INITIAL;
    let mut connect_count = 0u64;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let connect_res = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = connect_and_authenticate(
                &hub_addr,
                &hub_token,
                HubClientRole::Tunnel,
                &local_identity.machine_id,
                Some(&local_identity.name),
                Some(&local_identity.platform),
                Some(&cluster_id),
            ) => res,
        };

        match connect_res {
            Ok(stream) => {
                backoff = TUNNEL_BACKOFF_INITIAL;
                connect_count = connect_count.saturating_add(1);
                let _ = state_tx.send((true, connect_count));
                if let Some(cb) = &callbacks.on_connected {
                    cb();
                }
                tracing::info!(
                    machine_id = %local_identity.machine_id,
                    connect_count,
                    "hub reverse tunnel connected"
                );
                let was_revoked = run_single_tunnel_connection(
                    stream,
                    &local_identity,
                    Arc::clone(&cluster_key),
                    Arc::clone(&replay_guard),
                    Arc::clone(&handler),
                    &callbacks,
                    &mut shutdown_rx,
                )
                .await
                .unwrap_or(false);
                let _ = state_tx.send((false, connect_count));
                if was_revoked {
                    tracing::warn!(
                        machine_id = %local_identity.machine_id,
                        "hub reported this machine is revoked; stopping tunnel"
                    );
                    if let Some(cb) = &callbacks.on_revoked {
                        cb();
                    }
                    break;
                }
            }
            Err(err) => {
                let _ = state_tx.send((false, connect_count));
                if matches!(
                    err.downcast_ref::<HubClientError>(),
                    Some(HubClientError::MachineRevoked(_))
                ) {
                    tracing::warn!(
                        machine_id = %local_identity.machine_id,
                        "hub rejected tunnel handshake: machine revoked"
                    );
                    if let Some(cb) = &callbacks.on_revoked {
                        cb();
                    }
                    break;
                }
                tracing::debug!(
                    "hub tunnel connect failed (retrying in {:?}): {err:#}",
                    backoff
                );
            }
        }

        if *shutdown_rx.borrow() {
            break;
        }

        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(TUNNEL_BACKOFF_MAX);
    }

    let _ = state_tx.send((false, connect_count));
}

async fn run_single_tunnel_connection(
    transport: HubEncryptedTransport<TcpStream>,
    local_identity: &LocalMachineIdentity,
    cluster_key: Arc<zeroize::Zeroizing<[u8; 32]>>,
    replay_guard: Arc<Mutex<E2eeReplayGuard>>,
    handler: HubTunnelHandler,
    callbacks: &HubTunnelCallbacks,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> anyhow::Result<bool> {
    let mut was_revoked = false;
    let (mut reader, mut writer) = transport.into_split();
    let (out_tx, mut out_rx) = mpsc::channel::<TunnelToHubFrame>(TUNNEL_CHANNEL_CAPACITY);
    let (conn_cancel_tx, mut conn_cancel_rx) = watch::channel(false);

    let mut writer_shutdown = shutdown_rx.clone();
    let writer_task = tokio::spawn(async move {
        let mut ping_ticker = time::interval(DEFAULT_HUB_KEEPALIVE_INTERVAL);
        ping_ticker.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        ping_ticker.tick().await;

        loop {
            tokio::select! {
                changed = writer_shutdown.changed() => {
                    if changed.is_err() || *writer_shutdown.borrow() {
                        break;
                    }
                }
                changed = conn_cancel_rx.changed() => {
                    if changed.is_err() || *conn_cancel_rx.borrow() {
                        break;
                    }
                }
                _ = ping_ticker.tick() => {
                    if writer.write_frame(&TunnelToHubFrame::Ping { ts: now_unix_secs() }, MAX_HUB_FRAME_BYTES).await.is_err() {
                        break;
                    }
                }
                maybe_frame = out_rx.recv() => {
                    let Some(frame) = maybe_frame else {
                        break;
                    };
                    if writer.write_frame(&frame, MAX_HUB_FRAME_BYTES).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = writer.shutdown().await;
    });

    loop {
        let frame_res = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = time::timeout(
                DEFAULT_HUB_KEEPALIVE_TIMEOUT,
                reader.read_frame::<HubToTunnelFrame>(MAX_HUB_FRAME_BYTES),
            ) => res,
        };

        let frame_opt = match frame_res {
            Ok(Ok(opt)) => opt,
            Ok(Err(_)) | Err(_) => break,
        };
        let Some(frame) = frame_opt else {
            break;
        };

        match frame {
            HubToTunnelFrame::Revoked { reason } => {
                tracing::warn!(reason = %reason, "received revocation frame from hub");
                was_revoked = true;
                break;
            }
            HubToTunnelFrame::Ping { ts, sync_changed } => {
                if sync_changed {
                    if let Some(cb) = &callbacks.on_sync_changed {
                        cb();
                    }
                }
                if out_tx.send(TunnelToHubFrame::Pong { ts }).await.is_err() {
                    break;
                }
            }
            HubToTunnelFrame::Pong { .. } => {}
            HubToTunnelFrame::InviteRelay {
                request_id,
                invite_id,
                payload_json,
            } => {
                let Some(inv_handler) = callbacks.on_invite.clone() else {
                    let _ = out_tx
                        .send(TunnelToHubFrame::InviteRelayResponse {
                            request_id,
                            payload_json: serde_json::json!({
                                "status": "error",
                                "code": "unsupported",
                                "message": "inviter does not support invite relay",
                                "destroyed": true
                            }),
                            destroyed: true,
                        })
                        .await;
                    continue;
                };
                let out_tx_clone = out_tx.clone();
                tokio::spawn(async move {
                    let (resp_json, destroyed) = (inv_handler)(invite_id, payload_json).await;
                    let _ = out_tx_clone
                        .send(TunnelToHubFrame::InviteRelayResponse {
                            request_id,
                            payload_json: resp_json,
                            destroyed,
                        })
                        .await;
                });
            }
            HubToTunnelFrame::RelayRequest {
                request_id,
                from_machine_id,
                to_machine_id,
                e2ee_frame,
            } => {
                if to_machine_id != local_identity.machine_id {
                    let _ = out_tx
                        .send(TunnelToHubFrame::RelayError {
                            request_id,
                            code: HubErrorCode::AuthFailed,
                            message: "e2ee target machine mismatch".into(),
                        })
                        .await;
                    continue;
                }

                // 1. Authenticate & decrypt E2EE request BEFORE invoking handler.
                let (plaintext, frame_ts) = match open_e2ee_frame_with_ts(
                    &cluster_key,
                    &request_id,
                    &from_machine_id,
                    &local_identity.machine_id,
                    false,
                    &e2ee_frame,
                ) {
                    Ok(pt) => pt,
                    Err(_) => {
                        let _ = out_tx
                            .send(TunnelToHubFrame::RelayError {
                                request_id,
                                code: HubErrorCode::AuthFailed,
                                message: "e2ee authentication failed".into(),
                            })
                            .await;
                        continue;
                    }
                };

                // 2. Enforce in-memory replay protection (with high-water timestamp floor) BEFORE invoking handler.
                {
                    let mut guard = replay_guard.lock().await;
                    if guard
                        .check_and_record_with_ts(
                            &from_machine_id,
                            &request_id,
                            false,
                            frame_ts,
                            now_unix_secs(),
                        )
                        .is_err()
                    {
                        let _ = out_tx
                            .send(TunnelToHubFrame::RelayError {
                                request_id,
                                code: HubErrorCode::AuthFailed,
                                message: "replayed e2ee request rejected".into(),
                            })
                            .await;
                        continue;
                    }
                }

                // 3. Parse JSON request payload.
                let req_value: serde_json::Value = match serde_json::from_slice(&plaintext) {
                    Ok(v) => v,
                    Err(_) => {
                        let _ = out_tx
                            .send(TunnelToHubFrame::RelayError {
                                request_id,
                                code: HubErrorCode::InvalidRequest,
                                message: "invalid json payload inside e2ee request".into(),
                            })
                            .await;
                        continue;
                    }
                };

                // 4. Execute handler asynchronously so slow requests never stall heartbeats.
                let handler = Arc::clone(&handler);
                let out_tx_clone = out_tx.clone();
                let cluster_key_clone = Arc::clone(&cluster_key);
                let local_machine_id = local_identity.machine_id.clone();
                tokio::spawn(async move {
                    let resp_val = (handler)(from_machine_id.clone(), req_value).await;
                    let resp_frame = match serde_json::to_vec(&resp_val) {
                        Ok(resp_bytes) => match seal_e2ee_frame(
                            &cluster_key_clone,
                            &request_id,
                            &local_machine_id,
                            &from_machine_id,
                            true,
                            &resp_bytes,
                        ) {
                            Ok(sealed) => TunnelToHubFrame::RelayResponse {
                                request_id,
                                e2ee_frame: sealed,
                            },
                            Err(err) => TunnelToHubFrame::RelayError {
                                request_id,
                                code: HubErrorCode::Internal,
                                message: format!("seal e2ee response failed: {err}"),
                            },
                        },
                        Err(err) => TunnelToHubFrame::RelayError {
                            request_id,
                            code: HubErrorCode::Internal,
                            message: format!("encode response json failed: {err}"),
                        },
                    };
                    let _ = out_tx_clone.send(resp_frame).await;
                });
            }
        }
    }

    let _ = conn_cancel_tx.send(true);
    drop(out_tx);
    let _ = writer_task.await;
    Ok(was_revoked)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc5869_hkdf_sha256_test_case_1() {
        // RFC 5869 Appendix A.1 Test Case 1
        let ikm = [0x0bu8; 22];
        let salt = decode_hex("000102030405060708090a0b0c");
        let info = decode_hex("f0f1f2f3f4f5f6f7f8f9");
        let expected_prk =
            decode_hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
        let expected_okm = decode_hex(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        );

        let prk = hkdf_sha256_extract(&salt, &ikm);
        assert_eq!(prk.as_slice(), expected_prk.as_slice());

        let mut okm = vec![0u8; 42];
        hkdf_sha256_expand(&prk, &info, &mut okm).unwrap();
        assert_eq!(okm, expected_okm);
    }

    #[test]
    fn derive_session_keys_produces_distinct_directional_keys() {
        let token = HubAuthToken::generate();
        let server_nonce = generate_challenge_nonce();
        let client_nonce = generate_challenge_nonce();
        let k1 = derive_hub_session_keys(&token, &server_nonce, &client_nonce);
        let k2 = derive_hub_session_keys(&token, &server_nonce, &client_nonce);
        assert_eq!(*k1.c2s_key, *k2.c2s_key);
        assert_eq!(*k1.s2c_key, *k2.s2c_key);
        assert_ne!(*k1.c2s_key, *k1.s2c_key);

        let mut other_nonce = client_nonce;
        other_nonce[0] ^= 0x01;
        let k3 = derive_hub_session_keys(&token, &server_nonce, &other_nonce);
        assert_ne!(*k1.c2s_key, *k3.c2s_key);
        assert_ne!(*k1.s2c_key, *k3.s2c_key);
    }

    #[tokio::test]
    async fn encrypted_transport_blocks_replay_reordering_tamper_and_reflection() {
        let token = HubAuthToken::generate();
        let server_nonce = generate_challenge_nonce();
        let client_nonce = generate_challenge_nonce();

        // 1. Normal multi-frame bidirectional exchange succeeds.
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let mut client = HubEncryptedTransport::new(
            c_io,
            HubTransportSide::Client,
            derive_hub_session_keys(&token, &server_nonce, &client_nonce),
        );
        let mut server = HubEncryptedTransport::new(
            s_io,
            HubTransportSide::Server,
            derive_hub_session_keys(&token, &server_nonce, &client_nonce),
        );

        client
            .write_frame(&HubRequest::Ping, MAX_HUB_FRAME_BYTES)
            .await
            .unwrap();
        client
            .write_frame(&HubRequest::ListOnline, MAX_HUB_FRAME_BYTES)
            .await
            .unwrap();
        let r0: HubRequest = server
            .read_frame(MAX_HUB_FRAME_BYTES)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(r0, HubRequest::Ping));
        let r1: HubRequest = server
            .read_frame(MAX_HUB_FRAME_BYTES)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(r1, HubRequest::ListOnline));

        // 2. Capture two raw wire frames from client (seq 0 and seq 1) to test replay, reorder, reflection, and tamper.
        let mut wire_buf = Vec::new();
        let mut c_seq = 0u64;
        let keys = derive_hub_session_keys(&token, &server_nonce, &client_nonce);
        write_encrypted_frame_raw(
            &mut wire_buf,
            &keys.c2s_key,
            "c2s",
            &mut c_seq,
            &HubRequest::Ping,
            MAX_HUB_FRAME_BYTES,
        )
        .await
        .unwrap();
        let frame0 = wire_buf.clone();
        wire_buf.clear();
        write_encrypted_frame_raw(
            &mut wire_buf,
            &keys.c2s_key,
            "c2s",
            &mut c_seq,
            &HubRequest::ListOnline,
            MAX_HUB_FRAME_BYTES,
        )
        .await
        .unwrap();
        let frame1 = wire_buf;

        // 2a. Replay frame0 after frame0 was already consumed (rx_seq expects 1, frame0 used 0).
        let mut replay_input = Vec::new();
        replay_input.extend_from_slice(&frame0);
        replay_input.extend_from_slice(&frame0);
        let mut cursor = std::io::Cursor::new(replay_input);
        let mut rx_seq = 0u64;
        let ok0: HubRequest = read_encrypted_frame_raw(
            &mut cursor,
            &keys.c2s_key,
            "c2s",
            &mut rx_seq,
            MAX_HUB_FRAME_BYTES,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(matches!(ok0, HubRequest::Ping));
        let replay_err = read_encrypted_frame_raw::<_, HubRequest>(
            &mut cursor,
            &keys.c2s_key,
            "c2s",
            &mut rx_seq,
            MAX_HUB_FRAME_BYTES,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            replay_err.downcast_ref::<HubClientError>(),
            Some(HubClientError::AuthFailed(_))
        ));

        // 2b. Reorder / dropped frame (feeding frame1 when rx_seq expects 0).
        let mut reorder_cursor = std::io::Cursor::new(frame1.clone());
        let mut rx_seq = 0u64;
        let reorder_err = read_encrypted_frame_raw::<_, HubRequest>(
            &mut reorder_cursor,
            &keys.c2s_key,
            "c2s",
            &mut rx_seq,
            MAX_HUB_FRAME_BYTES,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            reorder_err.downcast_ref::<HubClientError>(),
            Some(HubClientError::AuthFailed(_))
        ));

        // 2c. Direction reflection (feeding c2s frame0 into client's s2c reader).
        let mut reflect_cursor = std::io::Cursor::new(frame0.clone());
        let mut rx_seq = 0u64;
        let reflect_err = read_encrypted_frame_raw::<_, HubRequest>(
            &mut reflect_cursor,
            &keys.s2c_key,
            "s2c",
            &mut rx_seq,
            MAX_HUB_FRAME_BYTES,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            reflect_err.downcast_ref::<HubClientError>(),
            Some(HubClientError::AuthFailed(_))
        ));

        // 2d. 1-bit tamper in ciphertext body.
        let mut tampered = frame0;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let mut tamper_cursor = std::io::Cursor::new(tampered);
        let mut rx_seq = 0u64;
        let tamper_err = read_encrypted_frame_raw::<_, HubRequest>(
            &mut tamper_cursor,
            &keys.c2s_key,
            "c2s",
            &mut rx_seq,
            MAX_HUB_FRAME_BYTES,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            tamper_err.downcast_ref::<HubClientError>(),
            Some(HubClientError::AuthFailed(_))
        ));
    }
}

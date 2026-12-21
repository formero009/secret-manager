//! Zero-trust cryptographic primitives for `sm hub`:
//!
//! - [`HubAuthToken`]: 256-bit random access token (`smhub1_` + Base32 nopad),
//!   zeroized on drop, redacted in `Debug`, and persisted with strict 0600 permissions.
//! - Challenge-response HMAC-SHA256 authentication (RFC 2104 over `sha2::Sha256`)
//!   so `hub_token` is never transmitted in plaintext over the wire.
//! - End-to-end encrypted RPC frames (`seal_e2ee_frame` / `open_e2ee_frame`)
//!   using per-frame random 32-byte salt + 24-byte XNonce, HKDF-SHA256 key
//!   derivation from the cluster's 256-bit `cluster_key`, XChaCha20-Poly1305
//!   AEAD with canonical length-prefixed AAD binding (`request_id`,
//!   `from_machine`, `to_machine`, direction), and an encrypted UTC timestamp
//!   window (±300s) plus [`E2eeReplayGuard`] to defeat replay attacks.

use std::collections::{HashMap, VecDeque};
use std::path::Path;

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use chrono::Utc;
use data_encoding::{BASE32_NOPAD, BASE64};
use fs_err as fs;
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::NONCE_LEN;
use crate::error::{Error, Result};
use crate::machine::CLUSTER_KEY_LEN;
use crate::platform::private_fs;

/// Byte length of a [`HubAuthToken`] (256-bit).
pub const HUB_AUTH_TOKEN_BYTES: usize = 32;
/// Text prefix for [`HubAuthToken`], matching the `smk1_` style of `MigrationKey`.
pub const HUB_AUTH_TOKEN_PREFIX: &str = "smhub1_";
/// Byte length of the Hub authentication challenge nonce.
pub const HUB_CHALLENGE_NONCE_LEN: usize = 32;

/// Binary magic header of an E2EE Hub RPC frame.
pub const HUB_E2EE_MAGIC: &[u8; 8] = b"SME2EE1\0";
/// Current binary version of an E2EE Hub RPC frame.
pub const HUB_E2EE_VERSION: u8 = 1;

const HUB_E2EE_SALT_LEN: usize = 32;
const HUB_E2EE_HEADER_LEN: usize = HUB_E2EE_MAGIC.len() + 1 + HUB_E2EE_SALT_LEN + NONCE_LEN;
const HUB_E2EE_TAG_LEN: usize = 16;
const HUB_E2EE_INNER_TS_LEN: usize = 8;

const HUB_AUTH_HMAC_DOMAIN: &[u8] = b"sm/hub/auth-v1";
const HUB_E2EE_HKDF_INFO: &[u8] = b"sm/hub/e2ee-rpc-v1";
const HUB_CLUSTER_ID_DOMAIN: &[u8] = b"sm-cluster-id-v1";

/// Maximum allowed clock skew / replay window for E2EE frames (±5 minutes).
pub const HUB_E2EE_CLOCK_SKEW_SECS: i64 = 300;
/// Maximum plaintext JSON payload size for a single E2EE RPC frame (16 MiB).
pub const MAX_HUB_E2EE_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Default capacity for the in-memory E2EE replay guard.
pub const HUB_REPLAY_CACHE_CAPACITY: usize = 4096;

/// 256-bit Hub access token (`smhub1_` + uppercase Base32 without padding).
///
/// The Hub server uses this token solely to authenticate access to the relay /
/// blind-storage service. It never grants decryption of vault bundles or E2EE
/// RPC frames, which require the cluster-only `cluster_key`.
pub struct HubAuthToken(Zeroizing<[u8; HUB_AUTH_TOKEN_BYTES]>);

impl Clone for HubAuthToken {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(*self.0))
    }
}

impl PartialEq for HubAuthToken {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(self.0.as_ref(), other.0.as_ref())
    }
}

impl Eq for HubAuthToken {}

impl std::fmt::Debug for HubAuthToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HubAuthToken([REDACTED])")
    }
}

impl HubAuthToken {
    /// Generate a fresh 256-bit random Hub auth token using the OS CSPRNG.
    pub fn generate() -> Self {
        let mut raw = [0u8; HUB_AUTH_TOKEN_BYTES];
        OsRng.fill_bytes(&mut raw);
        Self(Zeroizing::new(raw))
    }

    /// Construct from raw 32-byte material.
    pub fn from_bytes(raw: [u8; HUB_AUTH_TOKEN_BYTES]) -> Self {
        Self(Zeroizing::new(raw))
    }

    /// Parse `smhub1_` + RFC 4648 Base32 without padding.
    ///
    /// Only trailing CR/LF characters are stripped; spaces, tabs, padding, and
    /// unexpected characters are rejected.
    pub fn parse(input: &str) -> Result<Self> {
        let text = input.trim_end_matches(['\r', '\n']);
        let Some(encoded) = text
            .strip_prefix(HUB_AUTH_TOKEN_PREFIX)
            .or_else(|| text.strip_prefix("SMHUB1_"))
        else {
            return Err(Error::InvalidInput(
                "hub auth token must start with 'smhub1_'".into(),
            ));
        };
        if encoded.is_empty()
            || encoded.chars().any(|ch| !ch.is_ascii_alphanumeric())
            || encoded.contains('=')
        {
            return Err(Error::InvalidInput(
                "hub auth token contains invalid base32 characters".into(),
            ));
        }
        let upper = encoded.to_ascii_uppercase();
        let decoded =
            Zeroizing::new(BASE32_NOPAD.decode(upper.as_bytes()).map_err(|_| {
                Error::InvalidInput("invalid hub auth token base32 encoding".into())
            })?);
        if decoded.len() != HUB_AUTH_TOKEN_BYTES {
            return Err(Error::InvalidInput(format!(
                "hub auth token must decode to {HUB_AUTH_TOKEN_BYTES} bytes"
            )));
        }
        let mut raw = [0u8; HUB_AUTH_TOKEN_BYTES];
        raw.copy_from_slice(&decoded);
        Ok(Self(Zeroizing::new(raw)))
    }

    /// Encode as `smhub1_` + uppercase Base32 (no padding) in a zeroizing buffer.
    pub fn to_token_string(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{HUB_AUTH_TOKEN_PREFIX}{}",
            BASE32_NOPAD.encode(&self.0[..]).to_ascii_uppercase()
        ))
    }

    /// Access the raw 32-byte token material.
    pub fn as_bytes(&self) -> &[u8; HUB_AUTH_TOKEN_BYTES] {
        &self.0
    }

    /// Read and validate a [`HubAuthToken`] from a private `0600` file.
    ///
    /// Rejects symlinks, non-owner files, and overly permissive file modes.
    pub fn read_from_file(path: &Path) -> Result<Self> {
        private_fs().validate_private_regular_file(path)?;
        let content = Zeroizing::new(fs::read_to_string(path)?);
        Self::parse(&content)
    }

    /// Atomically persist this token to a private `0600` file.
    pub fn write_to_file(&self, path: &Path) -> Result<()> {
        let mut text = self.to_token_string();
        text.push('\n');
        private_fs().atomic_write_private(path, text.as_bytes())
    }

    /// Load an existing private token file, or generate and write one if absent.
    ///
    /// Returns `(token, created)`.
    pub fn load_or_generate_file(path: &Path) -> Result<(Self, bool)> {
        if fs::symlink_metadata(path).is_ok() {
            let token = Self::read_from_file(path)?;
            Ok((token, false))
        } else {
            let token = Self::generate();
            token.write_to_file(path)?;
            Ok((token, true))
        }
    }
}

/// Constant-time byte-slice equality check.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// RFC 2104 HMAC-SHA256 implemented directly over `sha2::Sha256`.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;

    let mut key_block = Zeroizing::new([0u8; BLOCK_LEN]);
    if key.len() > BLOCK_LEN {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_LEN]);
    for i in 0..BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad.as_slice());
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad.as_slice());
    outer.update(inner_hash);
    let out = outer.finalize();

    let mut mac = [0u8; 32];
    mac.copy_from_slice(&out);
    mac
}

/// Generate a fresh 32-byte random challenge nonce using the OS CSPRNG.
pub fn generate_challenge_nonce() -> [u8; HUB_CHALLENGE_NONCE_LEN] {
    let mut nonce = [0u8; HUB_CHALLENGE_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| Error::InvalidInput("canonical field exceeds u32 length".into()))?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

fn build_auth_mac_input(
    nonce: &[u8; HUB_CHALLENGE_NONCE_LEN],
    role: &str,
    machine_id: &str,
    machine_name: Option<&str>,
    platform: Option<&str>,
    cluster_id: Option<&str>,
) -> Result<Vec<u8>> {
    let name_s = machine_name.unwrap_or("");
    let plat_s = platform.unwrap_or("");
    let cluster_s = cluster_id.unwrap_or("");
    let mut buf = Vec::with_capacity(
        HUB_AUTH_HMAC_DOMAIN.len()
            + HUB_CHALLENGE_NONCE_LEN
            + 20
            + role.len()
            + machine_id.len()
            + name_s.len()
            + plat_s.len()
            + cluster_s.len(),
    );
    buf.extend_from_slice(HUB_AUTH_HMAC_DOMAIN);
    buf.extend_from_slice(nonce);
    push_len_prefixed(&mut buf, role.as_bytes())?;
    push_len_prefixed(&mut buf, machine_id.as_bytes())?;
    push_len_prefixed(&mut buf, name_s.as_bytes())?;
    push_len_prefixed(&mut buf, plat_s.as_bytes())?;
    push_len_prefixed(&mut buf, cluster_s.as_bytes())?;
    Ok(buf)
}

/// Compute the challenge-response authentication MAC binding nonce, role, machine_id,
/// and handshake metadata (`machine_name`, `platform`, `cluster_id`):
/// `HMAC-SHA256(hub_token_bytes, "sm/hub/auth-v1" || nonce || LP(role) || LP(machine_id) || LP(machine_name) || LP(platform) || LP(cluster_id))`.
pub fn compute_hub_auth_mac(
    token: &HubAuthToken,
    nonce: &[u8; HUB_CHALLENGE_NONCE_LEN],
    role: &str,
    machine_id: &str,
    machine_name: Option<&str>,
    platform: Option<&str>,
    cluster_id: Option<&str>,
) -> Result<[u8; 32]> {
    let input = build_auth_mac_input(nonce, role, machine_id, machine_name, platform, cluster_id)?;
    Ok(hmac_sha256(token.as_bytes(), &input))
}

/// Compute the Base64-encoded challenge-response authentication MAC.
pub fn compute_hub_auth_mac_b64(
    token: &HubAuthToken,
    nonce: &[u8; HUB_CHALLENGE_NONCE_LEN],
    role: &str,
    machine_id: &str,
    machine_name: Option<&str>,
    platform: Option<&str>,
    cluster_id: Option<&str>,
) -> Result<String> {
    let mac = compute_hub_auth_mac(
        token,
        nonce,
        role,
        machine_id,
        machine_name,
        platform,
        cluster_id,
    )?;
    Ok(BASE64.encode(&mac))
}

/// Constant-time verify a Base64-encoded challenge-response MAC.
#[allow(clippy::too_many_arguments)]
pub fn verify_hub_auth_mac(
    token: &HubAuthToken,
    nonce: &[u8; HUB_CHALLENGE_NONCE_LEN],
    role: &str,
    machine_id: &str,
    machine_name: Option<&str>,
    platform: Option<&str>,
    cluster_id: Option<&str>,
    response_b64: &str,
) -> bool {
    let Ok(provided) = BASE64.decode(response_b64.as_bytes()) else {
        return false;
    };
    if provided.len() != 32 {
        return false;
    }
    let Ok(expected) = compute_hub_auth_mac(
        token,
        nonce,
        role,
        machine_id,
        machine_name,
        platform,
        cluster_id,
    ) else {
        return false;
    };
    ct_eq(&provided, &expected)
}

/// Derive a non-reversible hex cluster identifier from `cluster_key`:
/// `hex(SHA256("sm-cluster-id-v1" || cluster_key))`.
pub fn derive_cluster_id(cluster_key: &[u8; CLUSTER_KEY_LEN]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(HUB_CLUSTER_ID_DOMAIN);
    hasher.update(cluster_key);
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn validate_aad_field(label: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.len() > 256 || value.contains('\0') {
        return Err(Error::InvalidInput(format!(
            "invalid E2EE {label}: must be 1..=256 bytes without NUL"
        )));
    }
    Ok(())
}

fn build_e2ee_aad(
    header: &[u8],
    request_id: &str,
    from_machine: &str,
    to_machine: &str,
    is_response: bool,
) -> Result<Vec<u8>> {
    validate_aad_field("request_id", request_id)?;
    validate_aad_field("from_machine", from_machine)?;
    validate_aad_field("to_machine", to_machine)?;

    let direction = if is_response {
        b"resp".as_slice()
    } else {
        b"req".as_slice()
    };
    let mut aad = Vec::with_capacity(
        header.len()
            + 16
            + request_id.len()
            + from_machine.len()
            + to_machine.len()
            + direction.len(),
    );
    aad.extend_from_slice(header);
    push_len_prefixed(&mut aad, request_id.as_bytes())?;
    push_len_prefixed(&mut aad, from_machine.as_bytes())?;
    push_len_prefixed(&mut aad, to_machine.as_bytes())?;
    push_len_prefixed(&mut aad, direction)?;
    Ok(aad)
}

fn derive_e2ee_frame_key(
    cluster_key: &[u8; CLUSTER_KEY_LEN],
    salt: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), cluster_key);
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf.expand(HUB_E2EE_HKDF_INFO, &mut *key)
        .map_err(|_| Error::Crypto("hub E2EE key derivation failed".into()))?;
    Ok(key)
}

/// Structured helper representing an E2EE frame envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubE2eeFrame {
    pub encoded: String,
}

impl HubE2eeFrame {
    pub fn seal(
        cluster_key: &[u8; CLUSTER_KEY_LEN],
        request_id: &str,
        from_machine: &str,
        to_machine: &str,
        is_response: bool,
        plaintext_json: &[u8],
    ) -> Result<Self> {
        let encoded = seal_e2ee_frame(
            cluster_key,
            request_id,
            from_machine,
            to_machine,
            is_response,
            plaintext_json,
        )?;
        Ok(Self { encoded })
    }

    pub fn open(
        &self,
        cluster_key: &[u8; CLUSTER_KEY_LEN],
        expected_request_id: &str,
        expected_from: &str,
        expected_to: &str,
        expect_response: bool,
    ) -> Result<Vec<u8>> {
        open_e2ee_frame(
            cluster_key,
            expected_request_id,
            expected_from,
            expected_to,
            expect_response,
            &self.encoded,
        )
    }

    pub fn as_str(&self) -> &str {
        &self.encoded
    }
}

/// Seal a plaintext JSON payload into an end-to-end encrypted Base64 frame
/// bound to `(request_id, from_machine, to_machine, direction)` and the current
/// UTC timestamp.
pub fn seal_e2ee_frame(
    cluster_key: &[u8; CLUSTER_KEY_LEN],
    request_id: &str,
    from_machine: &str,
    to_machine: &str,
    is_response: bool,
    plaintext_json: &[u8],
) -> Result<String> {
    seal_e2ee_frame_at(
        cluster_key,
        request_id,
        from_machine,
        to_machine,
        is_response,
        plaintext_json,
        Utc::now().timestamp(),
    )
}

/// Seal an E2EE frame using an explicit UTC unix timestamp (seconds).
pub fn seal_e2ee_frame_at(
    cluster_key: &[u8; CLUSTER_KEY_LEN],
    request_id: &str,
    from_machine: &str,
    to_machine: &str,
    is_response: bool,
    plaintext_json: &[u8],
    timestamp_secs: i64,
) -> Result<String> {
    if plaintext_json.len() > MAX_HUB_E2EE_FRAME_BYTES {
        return Err(Error::InvalidInput(
            "E2EE frame plaintext exceeds maximum allowed size".into(),
        ));
    }

    let mut salt = [0u8; HUB_E2EE_SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let mut header = Vec::with_capacity(HUB_E2EE_HEADER_LEN);
    header.extend_from_slice(HUB_E2EE_MAGIC);
    header.push(HUB_E2EE_VERSION);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce_bytes);
    debug_assert_eq!(header.len(), HUB_E2EE_HEADER_LEN);

    let aad = build_e2ee_aad(&header, request_id, from_machine, to_machine, is_response)?;

    let mut inner = Zeroizing::new(Vec::with_capacity(
        HUB_E2EE_INNER_TS_LEN + plaintext_json.len(),
    ));
    inner.extend_from_slice(&timestamp_secs.to_be_bytes());
    inner.extend_from_slice(plaintext_json);

    let frame_key = derive_e2ee_frame_key(cluster_key, &salt)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&*frame_key));
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: inner.as_slice(),
                aad: aad.as_slice(),
            },
        )
        .map_err(|_| Error::Crypto("hub E2EE frame encrypt failed".into()))?;

    let mut raw = Vec::with_capacity(header.len() + ciphertext.len());
    raw.extend_from_slice(&header);
    raw.extend_from_slice(&ciphertext);
    Ok(BASE64.encode(&raw))
}

/// Authenticate, decrypt, and validate an E2EE Base64 frame against the
/// expected routing metadata and the default ±300s timestamp window.
pub fn open_e2ee_frame(
    cluster_key: &[u8; CLUSTER_KEY_LEN],
    expected_request_id: &str,
    expected_from: &str,
    expected_to: &str,
    expect_response: bool,
    frame_b64: &str,
) -> Result<Vec<u8>> {
    open_e2ee_frame_at(
        cluster_key,
        expected_request_id,
        expected_from,
        expected_to,
        expect_response,
        frame_b64,
        Utc::now().timestamp(),
        HUB_E2EE_CLOCK_SKEW_SECS,
    )
}

/// Authenticate, decrypt, and validate an E2EE Base64 frame against the
/// expected routing metadata and the default ±300s timestamp window,
/// returning `(plaintext, frame_unix_secs)`.
pub fn open_e2ee_frame_with_ts(
    cluster_key: &[u8; CLUSTER_KEY_LEN],
    expected_request_id: &str,
    expected_from: &str,
    expected_to: &str,
    expect_response: bool,
    frame_b64: &str,
) -> Result<(Vec<u8>, i64)> {
    open_e2ee_frame_at_with_ts(
        cluster_key,
        expected_request_id,
        expected_from,
        expected_to,
        expect_response,
        frame_b64,
        Utc::now().timestamp(),
        HUB_E2EE_CLOCK_SKEW_SECS,
    )
}

/// Authenticate, decrypt, and validate an E2EE Base64 frame against an explicit
/// reference UTC timestamp and skew tolerance (seconds).
#[allow(clippy::too_many_arguments)]
pub fn open_e2ee_frame_at(
    cluster_key: &[u8; CLUSTER_KEY_LEN],
    expected_request_id: &str,
    expected_from: &str,
    expected_to: &str,
    expect_response: bool,
    frame_b64: &str,
    now_secs: i64,
    max_skew_secs: i64,
) -> Result<Vec<u8>> {
    let (payload, _) = open_e2ee_frame_at_with_ts(
        cluster_key,
        expected_request_id,
        expected_from,
        expected_to,
        expect_response,
        frame_b64,
        now_secs,
        max_skew_secs,
    )?;
    Ok(payload)
}

/// Authenticate, decrypt, and validate an E2EE Base64 frame against an explicit
/// reference UTC timestamp and skew tolerance (seconds), returning `(plaintext, frame_unix_secs)`.
#[allow(clippy::too_many_arguments)]
pub fn open_e2ee_frame_at_with_ts(
    cluster_key: &[u8; CLUSTER_KEY_LEN],
    expected_request_id: &str,
    expected_from: &str,
    expected_to: &str,
    expect_response: bool,
    frame_b64: &str,
    now_secs: i64,
    max_skew_secs: i64,
) -> Result<(Vec<u8>, i64)> {
    let max_raw_bytes =
        HUB_E2EE_HEADER_LEN + HUB_E2EE_INNER_TS_LEN + MAX_HUB_E2EE_FRAME_BYTES + HUB_E2EE_TAG_LEN;
    let max_b64_bytes = max_raw_bytes.div_ceil(3) * 4;
    if frame_b64.len() > max_b64_bytes {
        return Err(Error::Crypto("hub E2EE frame exceeds maximum size".into()));
    }

    let raw = BASE64
        .decode(frame_b64.as_bytes())
        .map_err(|_| Error::Crypto("invalid base64 in hub E2EE frame".into()))?;
    if raw.len() < HUB_E2EE_HEADER_LEN + HUB_E2EE_INNER_TS_LEN + HUB_E2EE_TAG_LEN {
        return Err(Error::Crypto("hub E2EE frame is too short".into()));
    }
    if raw.len() > max_raw_bytes {
        return Err(Error::Crypto("hub E2EE frame exceeds maximum size".into()));
    }
    if &raw[..HUB_E2EE_MAGIC.len()] != HUB_E2EE_MAGIC {
        return Err(Error::Crypto("invalid hub E2EE frame magic".into()));
    }
    let version = raw[HUB_E2EE_MAGIC.len()];
    if version != HUB_E2EE_VERSION {
        return Err(Error::Crypto(format!(
            "unsupported hub E2EE frame version: {version}"
        )));
    }

    let header = &raw[..HUB_E2EE_HEADER_LEN];
    let salt_start = HUB_E2EE_MAGIC.len() + 1;
    let salt_end = salt_start + HUB_E2EE_SALT_LEN;
    let salt = &raw[salt_start..salt_end];
    let nonce_bytes = &raw[salt_end..HUB_E2EE_HEADER_LEN];
    let ciphertext = &raw[HUB_E2EE_HEADER_LEN..];

    let aad = build_e2ee_aad(
        header,
        expected_request_id,
        expected_from,
        expected_to,
        expect_response,
    )?;

    let frame_key = derive_e2ee_frame_key(cluster_key, salt)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&*frame_key));
    let nonce = XNonce::from_slice(nonce_bytes);
    let inner = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: aad.as_slice(),
                },
            )
            .map_err(|_| Error::Crypto("hub E2EE frame decrypt/authenticate failed".into()))?,
    );

    if inner.len() < HUB_E2EE_INNER_TS_LEN {
        return Err(Error::Crypto("hub E2EE inner payload truncated".into()));
    }
    let mut ts_bytes = [0u8; 8];
    ts_bytes.copy_from_slice(&inner[..HUB_E2EE_INNER_TS_LEN]);
    let ts = i64::from_be_bytes(ts_bytes);
    let skew = now_secs.saturating_sub(ts).abs();
    if skew > max_skew_secs {
        return Err(Error::Crypto(format!(
            "hub E2EE frame timestamp outside allowed window (skew={skew}s)"
        )));
    }

    let payload = inner[HUB_E2EE_INNER_TS_LEN..].to_vec();
    if payload.len() > MAX_HUB_E2EE_FRAME_BYTES {
        return Err(Error::Crypto(
            "hub E2EE payload exceeds maximum allowed size".into(),
        ));
    }
    Ok((payload, ts))
}

/// Bounded in-memory replay guard tracking seen `(from_machine, request_id, is_response)`
/// tuples within the replay window, plus a high-water timestamp floor (`min_accepted_unix_secs`)
/// raised on capacity eviction so cache-flooding cannot re-enable replay of evicted frames.
#[derive(Debug)]
pub struct E2eeReplayGuard {
    capacity: usize,
    ttl_secs: i64,
    min_accepted_unix_secs: Option<i64>,
    seen: HashMap<(String, String, bool), i64>,
    order: VecDeque<((String, String, bool), i64)>,
}

impl Default for E2eeReplayGuard {
    fn default() -> Self {
        Self::new(HUB_REPLAY_CACHE_CAPACITY, HUB_E2EE_CLOCK_SKEW_SECS * 2)
    }
}

impl E2eeReplayGuard {
    pub fn new(capacity: usize, ttl_secs: i64) -> Self {
        Self {
            capacity: capacity.max(1),
            ttl_secs: ttl_secs.max(1),
            min_accepted_unix_secs: None,
            seen: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Record a frame key if unseen; returns `Err(Error::Crypto(_))` on replay.
    pub fn check_and_record(
        &mut self,
        from_machine: &str,
        request_id: &str,
        is_response: bool,
        now_secs: i64,
    ) -> Result<()> {
        self.check_and_record_with_ts(from_machine, request_id, is_response, now_secs, now_secs)
    }

    /// Record a frame key with its authenticated inner frame timestamp `frame_ts`.
    ///
    /// If capacity eviction previously occurred, rejects any frame with
    /// `frame_ts <= min_accepted_unix_secs` to prevent cache-exhaustion replay.
    pub fn check_and_record_with_ts(
        &mut self,
        from_machine: &str,
        request_id: &str,
        is_response: bool,
        frame_ts: i64,
        now_secs: i64,
    ) -> Result<()> {
        self.evict_expired(now_secs);
        if let Some(floor_ts) = self.min_accepted_unix_secs {
            if frame_ts <= floor_ts {
                return Err(Error::Crypto(
                    "replayed or evicted-window hub E2EE frame rejected".into(),
                ));
            }
        }
        let key = (
            from_machine.to_string(),
            request_id.to_string(),
            is_response,
        );
        if self.seen.contains_key(&key) {
            return Err(Error::Crypto("replayed hub E2EE frame detected".into()));
        }
        while self.seen.len() >= self.capacity {
            if let Some((oldest_key, oldest_ts)) = self.order.pop_front() {
                if self.seen.get(&oldest_key) == Some(&oldest_ts) {
                    self.seen.remove(&oldest_key);
                    self.min_accepted_unix_secs = Some(
                        self.min_accepted_unix_secs
                            .map_or(oldest_ts, |cur| cur.max(oldest_ts)),
                    );
                }
            } else {
                break;
            }
        }
        self.seen.insert(key.clone(), frame_ts);
        self.order.push_back((key, frame_ts));
        Ok(())
    }

    fn evict_expired(&mut self, now_secs: i64) {
        while let Some((_, ts)) = self.order.front() {
            if now_secs.saturating_sub(*ts) > self.ttl_secs {
                if let Some((key, recorded_ts)) = self.order.pop_front() {
                    if self.seen.get(&key) == Some(&recorded_ts) {
                        self.seen.remove(&key);
                    }
                }
            } else {
                break;
            }
        }
    }
}

/// Encode bytes as standard Base64.
pub fn encode_base64(bytes: &[u8]) -> String {
    BASE64.encode(bytes)
}

/// Decode standard Base64 bytes.
pub fn decode_base64(input: &str) -> Result<Vec<u8>> {
    BASE64
        .decode(input.as_bytes())
        .map_err(|_| Error::InvalidInput("invalid base64 encoding".into()))
}

/// Generate a fresh UUID v4 request identifier for Hub RPC frames.
pub fn new_hub_request_id() -> String {
    Uuid::new_v4().to_string()
}

/// Return current UTC Unix timestamp in seconds.
pub fn now_unix_secs() -> i64 {
    Utc::now().timestamp()
}

/// Return current UTC timestamp formatted as RFC 3339.
pub fn now_rfc3339() -> String {
    Utc::now().to_rfc3339()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn hmac_sha256_matches_rfc4231_vectors() {
        // RFC 4231 Test Case 1
        let key1 = [0x0bu8; 20];
        let data1 = b"Hi There";
        let mac1 = hmac_sha256(&key1, data1);
        let hex1: String = mac1.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex1,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // RFC 4231 Test Case 2
        let mac2 = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        let hex2: String = mac2.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex2,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RFC 4231 Test Case 6 (key > block size = 131 bytes of 0xaa)
        let key6 = [0xaau8; 131];
        let data6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
        let mac6 = hmac_sha256(&key6, data6);
        let hex6: String = mac6.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex6,
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn hub_auth_token_roundtrip_debug_redaction_and_file_permissions() {
        let token = HubAuthToken::generate();
        let encoded = token.to_token_string();
        assert!(encoded.starts_with(HUB_AUTH_TOKEN_PREFIX));
        assert_eq!(encoded.len(), HUB_AUTH_TOKEN_PREFIX.len() + 52);

        let debug = format!("{token:?}");
        assert_eq!(debug, "HubAuthToken([REDACTED])");
        assert!(!debug.contains(encoded.as_str()));

        let parsed = HubAuthToken::parse(&format!("{}\r\n", encoded.as_str())).unwrap();
        assert_eq!(parsed, token);

        // Rejects wrong prefix / trailing spaces / padding.
        assert!(HubAuthToken::parse(&format!("{} ", encoded.as_str())).is_err());
        assert!(HubAuthToken::parse(&encoded.replace("smhub1_", "smk1_")).is_err());

        // Strict 0600 file read/write validation.
        let dir = tempdir().unwrap();
        let token_path = dir.path().join("hub.token");
        let (created_tok, created) = HubAuthToken::load_or_generate_file(&token_path).unwrap();
        assert!(created);
        let (reloaded_tok, created2) = HubAuthToken::load_or_generate_file(&token_path).unwrap();
        assert!(!created2);
        assert_eq!(created_tok, reloaded_tok);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            // Broad permissions must be rejected.
            fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(HubAuthToken::read_from_file(&token_path).is_err());
        }
    }

    #[test]
    fn challenge_response_mac_binds_nonce_role_machine_id_and_metadata() {
        let token = HubAuthToken::generate();
        let wrong_token = HubAuthToken::generate();
        let nonce = generate_challenge_nonce();

        let mac = compute_hub_auth_mac_b64(
            &token,
            &nonce,
            "tunnel",
            "machine-a",
            Some("node-a"),
            Some("macos"),
            Some("cluster-1"),
        )
        .unwrap();
        assert!(verify_hub_auth_mac(
            &token,
            &nonce,
            "tunnel",
            "machine-a",
            Some("node-a"),
            Some("macos"),
            Some("cluster-1"),
            &mac
        ));

        // Wrong token, nonce, role, machine_id, machine_name, platform, or cluster_id must all fail.
        assert!(!verify_hub_auth_mac(
            &wrong_token,
            &nonce,
            "tunnel",
            "machine-a",
            Some("node-a"),
            Some("macos"),
            Some("cluster-1"),
            &mac
        ));
        let mut other_nonce = nonce;
        other_nonce[0] ^= 0x01;
        assert!(!verify_hub_auth_mac(
            &token,
            &other_nonce,
            "tunnel",
            "machine-a",
            Some("node-a"),
            Some("macos"),
            Some("cluster-1"),
            &mac
        ));
        assert!(!verify_hub_auth_mac(
            &token,
            &nonce,
            "client",
            "machine-a",
            Some("node-a"),
            Some("macos"),
            Some("cluster-1"),
            &mac
        ));
        assert!(!verify_hub_auth_mac(
            &token,
            &nonce,
            "tunnel",
            "machine-b",
            Some("node-a"),
            Some("macos"),
            Some("cluster-1"),
            &mac
        ));
        assert!(!verify_hub_auth_mac(
            &token,
            &nonce,
            "tunnel",
            "machine-a",
            Some("spoofed-name"),
            Some("macos"),
            Some("cluster-1"),
            &mac
        ));
        assert!(!verify_hub_auth_mac(
            &token,
            &nonce,
            "tunnel",
            "machine-a",
            Some("node-a"),
            Some("linux"),
            Some("cluster-1"),
            &mac
        ));
        assert!(!verify_hub_auth_mac(
            &token,
            &nonce,
            "tunnel",
            "machine-a",
            Some("node-a"),
            Some("macos"),
            Some("cluster-2"),
            &mac
        ));

        // Length-prefix prevents concatenation ambiguity ("ab"+"c" != "a"+"bc").
        let mac_ambig =
            compute_hub_auth_mac_b64(&token, &nonce, "ab", "c", None, None, None).unwrap();
        assert!(!verify_hub_auth_mac(
            &token, &nonce, "a", "bc", None, None, None, &mac_ambig
        ));
    }

    #[test]
    fn e2ee_frame_roundtrip_aad_binding_tamper_and_time_window() {
        let mut cluster_key = [0u8; 32];
        OsRng.fill_bytes(&mut cluster_key);
        let mut wrong_key = cluster_key;
        wrong_key[0] ^= 0xff;

        let req_id = new_hub_request_id();
        let pt = br#"{"method":"workspace.read","secret":"never-visible-to-hub"}"#;
        let now = 1_800_000_000i64;

        let frame =
            seal_e2ee_frame_at(&cluster_key, &req_id, "node-a", "node-b", false, pt, now).unwrap();

        // Ciphertext never contains plaintext substrings.
        assert!(!frame.contains("never-visible-to-hub"));
        assert!(!frame.contains("workspace.read"));

        // Exact match decrypts cleanly.
        let opened = open_e2ee_frame_at(
            &cluster_key,
            &req_id,
            "node-a",
            "node-b",
            false,
            &frame,
            now + 60,
            HUB_E2EE_CLOCK_SKEW_SECS,
        )
        .unwrap();
        assert_eq!(opened, pt);

        // Wrong cluster key rejected.
        assert!(open_e2ee_frame_at(
            &wrong_key,
            &req_id,
            "node-a",
            "node-b",
            false,
            &frame,
            now,
            HUB_E2EE_CLOCK_SKEW_SECS,
        )
        .is_err());

        // Any AAD field mismatch rejected (request_id, from, to, direction).
        assert!(open_e2ee_frame_at(
            &cluster_key,
            "other-req",
            "node-a",
            "node-b",
            false,
            &frame,
            now,
            HUB_E2EE_CLOCK_SKEW_SECS,
        )
        .is_err());
        assert!(open_e2ee_frame_at(
            &cluster_key,
            &req_id,
            "node-evil",
            "node-b",
            false,
            &frame,
            now,
            HUB_E2EE_CLOCK_SKEW_SECS,
        )
        .is_err());
        assert!(open_e2ee_frame_at(
            &cluster_key,
            &req_id,
            "node-a",
            "node-c",
            false,
            &frame,
            now,
            HUB_E2EE_CLOCK_SKEW_SECS,
        )
        .is_err());
        assert!(open_e2ee_frame_at(
            &cluster_key,
            &req_id,
            "node-a",
            "node-b",
            true,
            &frame,
            now,
            HUB_E2EE_CLOCK_SKEW_SECS,
        )
        .is_err());

        // Expired or far-future timestamp rejected.
        assert!(open_e2ee_frame_at(
            &cluster_key,
            &req_id,
            "node-a",
            "node-b",
            false,
            &frame,
            now + HUB_E2EE_CLOCK_SKEW_SECS + 1,
            HUB_E2EE_CLOCK_SKEW_SECS,
        )
        .is_err());
        assert!(open_e2ee_frame_at(
            &cluster_key,
            &req_id,
            "node-a",
            "node-b",
            false,
            &frame,
            now - HUB_E2EE_CLOCK_SKEW_SECS - 1,
            HUB_E2EE_CLOCK_SKEW_SECS,
        )
        .is_err());

        // Single-bit ciphertext tamper rejected.
        let mut raw = BASE64.decode(frame.as_bytes()).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let tampered = BASE64.encode(&raw);
        assert!(open_e2ee_frame_at(
            &cluster_key,
            &req_id,
            "node-a",
            "node-b",
            false,
            &tampered,
            now,
            HUB_E2EE_CLOCK_SKEW_SECS,
        )
        .is_err());
    }

    #[test]
    fn replay_guard_rejects_duplicates_evicts_expired_and_raises_watermark_on_capacity() {
        let mut guard = E2eeReplayGuard::new(2, 10);
        guard.check_and_record("a", "r1", false, 100).unwrap();
        assert!(guard.check_and_record("a", "r1", false, 105).is_err());
        // Different direction or sender is distinct.
        guard.check_and_record("a", "r1", true, 105).unwrap();
        // After TTL expires, evicted and allowed again (outside clock skew in real life).
        guard.check_and_record("a", "r1", false, 120).unwrap();

        // Capacity overflow raises min_accepted_unix_secs watermark, blocking replay of evicted entries.
        let mut cap_guard = E2eeReplayGuard::new(2, 600);
        cap_guard
            .check_and_record_with_ts("a", "req-1", false, 1000, 1000)
            .unwrap();
        cap_guard
            .check_and_record_with_ts("a", "req-2", false, 1001, 1001)
            .unwrap();
        // 3rd entry evicts req-1 (ts=1000) and raises watermark to 1000.
        cap_guard
            .check_and_record_with_ts("a", "req-3", false, 1002, 1002)
            .unwrap();
        // Attempting to replay evicted req-1 (ts=1000 <= 1000) MUST fail!
        assert!(cap_guard
            .check_and_record_with_ts("a", "req-1", false, 1000, 1003)
            .is_err());
        // Newer frame (ts=1003 > 1000) still succeeds.
        cap_guard
            .check_and_record_with_ts("a", "req-4", false, 1003, 1003)
            .unwrap();
    }
}

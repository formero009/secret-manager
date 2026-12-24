//! Cryptographic primitives for LAN encrypted discovery beacons, mutually
//! authenticated LAN TCP E2EE sessions (`SMTCP02\0`), and one-time pairing-code
//! onboarding (`sm1-XXXX-XXXX-XXXX`).

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{derive_wrapping_key, KdfParams, NONCE_LEN};
use crate::error::{Error, Result};
use crate::hub_e2ee::{ct_eq, decode_base64, encode_base64, hmac_sha256};
use crate::machine::CLUSTER_KEY_LEN;

// Note: `derive_wrapping_key` is intentionally unused here; re-exported via `crypto` for callers.
#[allow(unused_imports)]
use derive_wrapping_key as _derive_wrapping_key_marker;

pub const MAX_INVITE_TTL_MS: u64 = 60 * 60 * 1000;
pub const MAX_JOIN_RESPONSE_BYTES: usize = 40 * 1024 * 1024;

pub const LAN_BEACON_MAGIC: &[u8; 8] = b"SMLAN01\0";
pub const LAN_INVITE_MAGIC: &[u8; 8] = b"SMINV01\0";
pub const LAN_TCP_CLUSTER_MAGIC: &[u8; 8] = b"SMTCP02\0";
pub const LAN_TCP_JOIN_MAGIC: &[u8; 8] = b"SMJOIN1\0";

pub const LAN_CLUSTER_ID_LEN: usize = 32;
pub const LAN_BEACON_HEADER_LEN: usize = LAN_BEACON_MAGIC.len() + LAN_CLUSTER_ID_LEN + NONCE_LEN;
pub const LAN_BEACON_TAG_LEN: usize = 16;
pub const LAN_NONCE_LEN: usize = 32;
pub const LAN_MAX_BEACON_PAYLOAD_BYTES: usize = 2048;

const LAN_CLUSTER_ID_DOMAIN: &[u8] = b"sm-cluster-id-v1";
const LAN_BEACON_HKDF_INFO: &[u8] = b"sm/lan/beacon-v1";
const LAN_TCP_SERVER_MAC_DOMAIN: &[u8] = b"sm/lan/tcp/s-mac-v2";
const LAN_TCP_CLIENT_MAC_DOMAIN: &[u8] = b"sm/lan/tcp/c-mac-v2";
const LAN_TCP_C2S_INFO: &[u8] = b"sm/lan/tcp/c2s-v2";
const LAN_TCP_S2C_INFO: &[u8] = b"sm/lan/tcp/s2c-v2";
const LAN_STREAM_AAD_DOMAIN: &[u8] = b"sm/lan/tcp/frame-v2";

/// Unambiguous 32-character alphabet (omits `0`, `O`, `1`, `I`).
pub const PAIRING_ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
pub const INVITE_ID_LEN: usize = 4;
pub const INVITE_SECRET_LEN: usize = 8;
pub const INVITE_MAX_ATTEMPTS: u8 = 3;

const INVITE_MAC_INFO: &[u8] = b"sm/invite/mac-v1";
const INVITE_AEAD_INFO: &[u8] = b"sm/invite/aead-v1";
const INVITE_CLIENT_PROOF_DOMAIN: &[u8] = b"sm/invite/client-v1";
const INVITE_SERVER_PROOF_DOMAIN: &[u8] = b"sm/invite/server-v1";
const INVITE_PAYLOAD_AAD_DOMAIN: &[u8] = b"sm/invite/payload-v1";
const INVITE_ARGON2_SALT_DOMAIN: &[u8] = b"sm/invite/argon-salt-v1";

/// Derive the raw 32-byte cluster namespace fingerprint
/// `SHA256("sm-cluster-id-v1" || cluster_key)`.
pub fn derive_cluster_id_bytes(cluster_key: &[u8; CLUSTER_KEY_LEN]) -> [u8; LAN_CLUSTER_ID_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(LAN_CLUSTER_ID_DOMAIN);
    hasher.update(cluster_key);
    let digest = hasher.finalize();
    let mut out = [0u8; LAN_CLUSTER_ID_LEN];
    out.copy_from_slice(&digest);
    out
}

fn push_lp(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn derive_beacon_key(
    cluster_key: &[u8; CLUSTER_KEY_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<Zeroizing<[u8; 32]>> {
    let hkdf = Hkdf::<Sha256>::new(Some(nonce), cluster_key);
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf.expand(LAN_BEACON_HKDF_INFO, &mut *key)
        .map_err(|_| Error::Crypto("lan beacon HKDF expand failed".into()))?;
    Ok(key)
}

/// Seal a LAN UDP discovery beacon:
/// `b"SMLAN01\0" (8B) || cluster_id_bytes (32B) || nonce (24B) || XChaCha20-Poly1305(payload)`.
pub fn seal_lan_beacon(
    cluster_key: &[u8; CLUSTER_KEY_LEN],
    payload_json: &[u8],
) -> Result<Vec<u8>> {
    if payload_json.is_empty() || payload_json.len() > LAN_MAX_BEACON_PAYLOAD_BYTES {
        return Err(Error::InvalidInput(
            "lan beacon payload out of range".into(),
        ));
    }
    let cluster_id = derive_cluster_id_bytes(cluster_key);
    let mut nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce);
    let key = derive_beacon_key(cluster_key, &nonce)?;

    let mut header = Vec::with_capacity(LAN_BEACON_HEADER_LEN);
    header.extend_from_slice(LAN_BEACON_MAGIC);
    header.extend_from_slice(&cluster_id);
    header.extend_from_slice(&nonce);
    debug_assert_eq!(header.len(), LAN_BEACON_HEADER_LEN);

    let cipher = XChaCha20Poly1305::new(Key::from_slice(&*key));
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: payload_json,
                aad: &header,
            },
        )
        .map_err(|_| Error::Crypto("lan beacon encrypt failed".into()))?;

    let mut out = Vec::with_capacity(header.len() + ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Attempt to decrypt and authenticate a LAN UDP discovery beacon.
///
/// Returns `Ok(None)` when the packet does not match our magic or `cluster_id_bytes`
/// (e.g. another cluster on the same LAN), or when AEAD authentication fails.
pub fn open_lan_beacon(
    cluster_key: &[u8; CLUSTER_KEY_LEN],
    packet: &[u8],
) -> Result<Option<Vec<u8>>> {
    if packet.len() < LAN_BEACON_HEADER_LEN + LAN_BEACON_TAG_LEN {
        return Ok(None);
    }
    if &packet[..LAN_BEACON_MAGIC.len()] != LAN_BEACON_MAGIC {
        return Ok(None);
    }
    let expected_cluster_id = derive_cluster_id_bytes(cluster_key);
    let id_start = LAN_BEACON_MAGIC.len();
    let id_end = id_start + LAN_CLUSTER_ID_LEN;
    if !ct_eq(&packet[id_start..id_end], &expected_cluster_id) {
        return Ok(None);
    }

    let nonce_end = id_end + NONCE_LEN;
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&packet[id_end..nonce_end]);
    let header = &packet[..LAN_BEACON_HEADER_LEN];
    let ct = &packet[LAN_BEACON_HEADER_LEN..];
    if ct.len() > LAN_MAX_BEACON_PAYLOAD_BYTES + LAN_BEACON_TAG_LEN {
        return Ok(None);
    }

    let key = derive_beacon_key(cluster_key, &nonce)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&*key));
    match cipher.decrypt(
        XNonce::from_slice(&nonce),
        Payload {
            msg: ct,
            aad: header,
        },
    ) {
        Ok(pt) => Ok(Some(pt)),
        Err(_) => Ok(None),
    }
}

/// Directional symmetric keys for an authenticated `SMTCP02\0` LAN session.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct LanSessionKeys {
    pub c2s_key: [u8; 32],
    pub s2c_key: [u8; 32],
}

pub fn compute_lan_tcp_server_mac(
    cluster_key: &[u8; CLUSTER_KEY_LEN],
    cluster_id_bytes: &[u8; LAN_CLUSTER_ID_LEN],
    server_machine_id: &str,
    client_machine_id: &str,
    c_nonce: &[u8; LAN_NONCE_LEN],
    s_nonce: &[u8; LAN_NONCE_LEN],
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(
        LAN_TCP_SERVER_MAC_DOMAIN.len()
            + LAN_CLUSTER_ID_LEN
            + server_machine_id.len()
            + client_machine_id.len()
            + 2 * LAN_NONCE_LEN
            + 16,
    );
    msg.extend_from_slice(LAN_TCP_SERVER_MAC_DOMAIN);
    msg.extend_from_slice(cluster_id_bytes);
    push_lp(&mut msg, server_machine_id.as_bytes());
    push_lp(&mut msg, client_machine_id.as_bytes());
    msg.extend_from_slice(c_nonce);
    msg.extend_from_slice(s_nonce);
    hmac_sha256(cluster_key, &msg)
}

pub fn compute_lan_tcp_client_mac(
    cluster_key: &[u8; CLUSTER_KEY_LEN],
    cluster_id_bytes: &[u8; LAN_CLUSTER_ID_LEN],
    client_machine_id: &str,
    server_machine_id: &str,
    c_nonce: &[u8; LAN_NONCE_LEN],
    s_nonce: &[u8; LAN_NONCE_LEN],
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(
        LAN_TCP_CLIENT_MAC_DOMAIN.len()
            + LAN_CLUSTER_ID_LEN
            + client_machine_id.len()
            + server_machine_id.len()
            + 2 * LAN_NONCE_LEN
            + 16,
    );
    msg.extend_from_slice(LAN_TCP_CLIENT_MAC_DOMAIN);
    msg.extend_from_slice(cluster_id_bytes);
    push_lp(&mut msg, client_machine_id.as_bytes());
    push_lp(&mut msg, server_machine_id.as_bytes());
    msg.extend_from_slice(c_nonce);
    msg.extend_from_slice(s_nonce);
    hmac_sha256(cluster_key, &msg)
}

pub fn derive_lan_tcp_session_keys(
    cluster_key: &[u8; CLUSTER_KEY_LEN],
    c_nonce: &[u8; LAN_NONCE_LEN],
    s_nonce: &[u8; LAN_NONCE_LEN],
) -> Result<LanSessionKeys> {
    let mut salt = [0u8; 2 * LAN_NONCE_LEN];
    salt[..LAN_NONCE_LEN].copy_from_slice(c_nonce);
    salt[LAN_NONCE_LEN..].copy_from_slice(s_nonce);
    let hkdf = Hkdf::<Sha256>::new(Some(&salt), cluster_key);
    let mut c2s_key = [0u8; 32];
    let mut s2c_key = [0u8; 32];
    hkdf.expand(LAN_TCP_C2S_INFO, &mut c2s_key)
        .map_err(|_| Error::Crypto("lan tcp HKDF c2s failed".into()))?;
    hkdf.expand(LAN_TCP_S2C_INFO, &mut s2c_key)
        .map_err(|_| Error::Crypto("lan tcp HKDF s2c failed".into()))?;
    Ok(LanSessionKeys { c2s_key, s2c_key })
}

fn build_lan_stream_aad(direction: &str, seq: u64, nonce: &[u8; NONCE_LEN]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(LAN_STREAM_AAD_DOMAIN.len() + direction.len() + 44);
    aad.extend_from_slice(LAN_STREAM_AAD_DOMAIN);
    push_lp(&mut aad, direction.as_bytes());
    aad.extend_from_slice(&seq.to_be_bytes());
    aad.extend_from_slice(nonce);
    aad
}

/// Seal a single encrypted LAN TCP stream frame bound to `(direction, seq)`.
/// Returned bytes layout: `nonce (24B) || ciphertext || tag (16B)`.
pub fn seal_lan_stream_frame(
    key: &[u8; 32],
    direction: &str,
    seq: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce);
    let aad = build_lan_stream_aad(direction, seq, &nonce);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Crypto("lan tcp frame encrypt failed".into()))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Open a single encrypted LAN TCP stream frame bound to `(direction, seq)`.
pub fn open_lan_stream_frame(
    key: &[u8; 32],
    direction: &str,
    seq: u64,
    wire: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if wire.len() < NONCE_LEN + 16 {
        return Err(Error::Crypto("lan tcp encrypted frame too short".into()));
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&wire[..NONCE_LEN]);
    let ct = &wire[NONCE_LEN..];
    let aad = build_lan_stream_aad(direction, seq, &nonce);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let pt = cipher
        .decrypt(XNonce::from_slice(&nonce), Payload { msg: ct, aad: &aad })
        .map_err(|_| Error::Crypto("lan tcp frame authentication failed".into()))?;
    Ok(Zeroizing::new(pt))
}

// --- One-time pairing-code helpers (`sm1-XXXX-XXXX-XXXX`) ---

fn random_pairing_chars(len: usize) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(len));
    let mut rng = rand::thread_rng();
    for _ in 0..len {
        let mut b = [0u8; 1];
        rng.fill_bytes(&mut b);
        // 256 is an exact multiple of 32, so modulo introduces zero bias.
        let ch = PAIRING_ALPHABET[(b[0] & 0x1f) as usize] as char;
        out.push(ch);
    }
    out
}

/// Generate a one-time pairing code `sm1-<4>-<4>-<4>`.
/// Returns `(invite_id, secret_code, formatted_code)`.
pub fn generate_invite_code() -> (String, Zeroizing<String>, Zeroizing<String>) {
    let invite_id_z = random_pairing_chars(INVITE_ID_LEN);
    let invite_id = invite_id_z.as_str().to_string();
    let secret_code = random_pairing_chars(INVITE_SECRET_LEN);
    let formatted = Zeroizing::new(format!(
        "sm1-{}-{}-{}",
        invite_id,
        &secret_code[..4],
        &secret_code[4..8]
    ));
    (invite_id, secret_code, formatted)
}

/// Validate that `invite_id` is strictly 4 characters from [`PAIRING_ALPHABET`] (case-insensitive)
/// and return the canonical uppercase string.
pub fn validate_invite_id(raw: &str) -> Result<String> {
    let upper = raw.trim().to_ascii_uppercase();
    if upper.len() != INVITE_ID_LEN || !upper.bytes().all(|b| PAIRING_ALPHABET.contains(&b)) {
        return Err(Error::InvalidInput("invalid invite_id format".into()));
    }
    Ok(upper)
}

/// Parse a user-supplied pairing code `sm1-XXXX-XXXX-XXXX` (case-insensitive)
/// into `(invite_id, secret_code)`.
pub fn parse_invite_code(raw: &str) -> Result<(String, Zeroizing<String>)> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("sm1-")
        .or_else(|| trimmed.strip_prefix("SM1-"))
        .ok_or_else(|| {
            Error::InvalidInput("invalid pairing code: expected format sm1-XXXX-XXXX-XXXX".into())
        })?;
    let cleaned = Zeroizing::new(rest.replace('-', "").to_ascii_uppercase());
    if cleaned.len() != INVITE_ID_LEN + INVITE_SECRET_LEN
        || !cleaned.bytes().all(|b| PAIRING_ALPHABET.contains(&b))
    {
        return Err(Error::InvalidInput(
            "invalid pairing code: expected 12 unambiguous characters after 'sm1-'".into(),
        ));
    }
    let invite_id = cleaned[..INVITE_ID_LEN].to_string();
    let secret_code = Zeroizing::new(cleaned[INVITE_ID_LEN..].to_string());
    Ok((invite_id, secret_code))
}

/// Derived directional keys for an in-flight pairing handshake.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct InviteSessionKeys {
    pub mac_key: [u8; 32],
    pub enc_key: [u8; 32],
}

/// Memory-hard derivation of `(mac_key, enc_key)` from `(invite_id, secret_code, joiner_nonce, inviter_nonce)`.
pub fn derive_invite_keys(
    invite_id: &str,
    secret_code: &str,
    joiner_nonce: &[u8; LAN_NONCE_LEN],
    inviter_nonce: &[u8; LAN_NONCE_LEN],
) -> Result<InviteSessionKeys> {
    let mut salt_hasher = Sha256::new();
    salt_hasher.update(INVITE_ARGON2_SALT_DOMAIN);
    push_lp_hash(&mut salt_hasher, invite_id.as_bytes());
    salt_hasher.update(joiner_nonce);
    salt_hasher.update(inviter_nonce);
    let salt_digest = salt_hasher.finalize();
    let salt = &salt_digest[..16];

    let mut ikm_input = Zeroizing::new(Vec::with_capacity(invite_id.len() + 1 + secret_code.len()));
    ikm_input.extend_from_slice(invite_id.as_bytes());
    ikm_input.push(b':');
    ikm_input.extend_from_slice(secret_code.as_bytes());

    // Pairing codes are short-lived, single-use, online rate-limited (3 strikes max),
    // and carry 40 bits of CSPRNG entropy. 16 MiB / t=2 stays memory-hard against GPU
    // attacks while keeping handshake latency responsive (even in debug builds).
    let params = Params::new(16 * 1024, 2, 1, Some(32))
        .map_err(|e| Error::Crypto(format!("invite argon2 params: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut stretched = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(&ikm_input, salt, &mut *stretched)
        .map_err(|e| Error::Crypto(format!("invite argon2 derive: {e}")))?;

    let mut hkdf_salt = [0u8; 2 * LAN_NONCE_LEN];
    hkdf_salt[..LAN_NONCE_LEN].copy_from_slice(joiner_nonce);
    hkdf_salt[LAN_NONCE_LEN..].copy_from_slice(inviter_nonce);
    let hkdf = Hkdf::<Sha256>::new(Some(&hkdf_salt), &*stretched);

    let mut mac_key = [0u8; 32];
    let mut enc_key = [0u8; 32];
    hkdf.expand(INVITE_MAC_INFO, &mut mac_key)
        .map_err(|_| Error::Crypto("invite HKDF mac expand failed".into()))?;
    hkdf.expand(INVITE_AEAD_INFO, &mut enc_key)
        .map_err(|_| Error::Crypto("invite HKDF aead expand failed".into()))?;
    Ok(InviteSessionKeys { mac_key, enc_key })
}

fn push_lp_hash(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u32).to_be_bytes());
    hasher.update(bytes);
}

pub fn compute_invite_client_proof(
    mac_key: &[u8; 32],
    invite_id: &str,
    joiner_nonce: &[u8; LAN_NONCE_LEN],
    inviter_nonce: &[u8; LAN_NONCE_LEN],
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(
        INVITE_CLIENT_PROOF_DOMAIN.len() + invite_id.len() + 2 * LAN_NONCE_LEN + 8,
    );
    msg.extend_from_slice(INVITE_CLIENT_PROOF_DOMAIN);
    push_lp(&mut msg, invite_id.as_bytes());
    msg.extend_from_slice(joiner_nonce);
    msg.extend_from_slice(inviter_nonce);
    hmac_sha256(mac_key, &msg)
}

pub fn compute_invite_server_proof(
    mac_key: &[u8; 32],
    invite_id: &str,
    joiner_nonce: &[u8; LAN_NONCE_LEN],
    inviter_nonce: &[u8; LAN_NONCE_LEN],
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(
        INVITE_SERVER_PROOF_DOMAIN.len() + invite_id.len() + 2 * LAN_NONCE_LEN + 8,
    );
    msg.extend_from_slice(INVITE_SERVER_PROOF_DOMAIN);
    push_lp(&mut msg, invite_id.as_bytes());
    msg.extend_from_slice(joiner_nonce);
    msg.extend_from_slice(inviter_nonce);
    hmac_sha256(mac_key, &msg)
}

fn build_invite_payload_aad(
    invite_id: &str,
    joiner_nonce: &[u8; LAN_NONCE_LEN],
    inviter_nonce: &[u8; LAN_NONCE_LEN],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        INVITE_PAYLOAD_AAD_DOMAIN.len() + invite_id.len() + 2 * LAN_NONCE_LEN + 8,
    );
    aad.extend_from_slice(INVITE_PAYLOAD_AAD_DOMAIN);
    push_lp(&mut aad, invite_id.as_bytes());
    aad.extend_from_slice(joiner_nonce);
    aad.extend_from_slice(inviter_nonce);
    aad
}

pub fn seal_invite_payload(
    enc_key: &[u8; 32],
    invite_id: &str,
    joiner_nonce: &[u8; LAN_NONCE_LEN],
    inviter_nonce: &[u8; LAN_NONCE_LEN],
    plaintext: &[u8],
) -> Result<([u8; NONCE_LEN], Vec<u8>)> {
    let mut nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce);
    let aad = build_invite_payload_aad(invite_id, joiner_nonce, inviter_nonce);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(enc_key));
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Crypto("invite payload encrypt failed".into()))?;
    Ok((nonce, ct))
}

pub fn open_invite_payload(
    enc_key: &[u8; 32],
    invite_id: &str,
    joiner_nonce: &[u8; LAN_NONCE_LEN],
    inviter_nonce: &[u8; LAN_NONCE_LEN],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let aad = build_invite_payload_aad(invite_id, joiner_nonce, inviter_nonce);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(enc_key));
    let pt = cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Crypto("invite payload decryption failed".into()))?;
    Ok(Zeroizing::new(pt))
}

// --- Shared invite wire protocol types (used by both LAN TCP `SMJOIN1\0` and Hub relay) ---

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum InviteWireRequest {
    Hello {
        invite_id: String,
        joiner_nonce_b64: String,
    },
    Prove {
        invite_id: String,
        joiner_nonce_b64: String,
        inviter_nonce_b64: String,
        client_proof_b64: String,
        salt_em_new_b64: String,
    },
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum InviteWireResponse {
    Challenge {
        inviter_nonce_b64: String,
        attempts_remaining: u8,
    },
    Accepted {
        server_proof_b64: String,
        nonce_b64: String,
        ciphertext_b64: String,
    },
    Error {
        code: String,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attempts_remaining: Option<u8>,
        #[serde(default)]
        destroyed: bool,
    },
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct InvitePayload {
    pub s_hub_b64: String,
    pub s_device_vault_b64: String,
    pub cluster_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_token: Option<String>,
    pub argon_em_out_b64: String,
    pub argon_em_kdf: KdfParams,
    pub vault_files_tar_gz_b64: String,
    pub lan_enabled: bool,
}

impl Drop for InvitePayload {
    fn drop(&mut self) {
        self.s_hub_b64.zeroize();
        self.s_device_vault_b64.zeroize();
        self.cluster_key.zeroize();
        if let Some(ref mut tok) = self.hub_token {
            tok.zeroize();
        }
        self.argon_em_out_b64.zeroize();
    }
}

/// Synchronously derive `(mac_key, enc_key)` and build the `Prove` frame.
pub fn build_invite_prove_sync(
    invite_id: &str,
    secret_code: &str,
    joiner_nonce: &[u8; LAN_NONCE_LEN],
    inviter_nonce: &[u8; LAN_NONCE_LEN],
) -> Result<(InviteWireRequest, InviteSessionKeys)> {
    let keys = derive_invite_keys(invite_id, secret_code, joiner_nonce, inviter_nonce)?;
    let client_proof =
        compute_invite_client_proof(&keys.mac_key, invite_id, joiner_nonce, inviter_nonce);
    let salt_em_new = KdfParams::generate_salt_b64();
    let req = InviteWireRequest::Prove {
        invite_id: invite_id.to_string(),
        joiner_nonce_b64: encode_base64(joiner_nonce),
        inviter_nonce_b64: encode_base64(inviter_nonce),
        client_proof_b64: encode_base64(&client_proof),
        salt_em_new_b64: salt_em_new,
    };
    Ok((req, keys))
}

/// Verify `server_proof` and decrypt an `Accepted` invite response into [`InvitePayload`].
pub fn open_invite_accepted_response(
    resp: InviteWireResponse,
    invite_id: &str,
    joiner_nonce: &[u8; LAN_NONCE_LEN],
    inviter_nonce: &[u8; LAN_NONCE_LEN],
    mac_key: &[u8; 32],
    enc_key: &[u8; 32],
) -> Result<InvitePayload> {
    match resp {
        InviteWireResponse::Accepted {
            server_proof_b64,
            nonce_b64,
            ciphertext_b64,
        } => {
            let server_proof = decode_base64(&server_proof_b64)
                .map_err(|_| Error::Crypto("invalid server_proof".into()))?;
            let expected_s_proof =
                compute_invite_server_proof(mac_key, invite_id, joiner_nonce, inviter_nonce);
            if !ct_eq(&server_proof, &expected_s_proof) {
                return Err(Error::Crypto(
                    "inviter server proof verification failed".into(),
                ));
            }
            let nonce_vec =
                decode_base64(&nonce_b64).map_err(|_| Error::Crypto("invalid nonce".into()))?;
            if nonce_vec.len() != NONCE_LEN {
                return Err(Error::Crypto("invalid invite payload nonce length".into()));
            }
            let mut nonce = [0u8; NONCE_LEN];
            nonce.copy_from_slice(&nonce_vec);
            let ct = decode_base64(&ciphertext_b64)
                .map_err(|_| Error::Crypto("invalid ciphertext".into()))?;
            let pt =
                open_invite_payload(enc_key, invite_id, joiner_nonce, inviter_nonce, &nonce, &ct)?;
            serde_json::from_slice(&pt)
                .map_err(|e| Error::Crypto(format!("decode invite payload json: {e}")))
        }
        InviteWireResponse::Error { message, .. } => Err(Error::InvalidInput(message)),
        InviteWireResponse::Challenge { .. } => Err(Error::InvalidInput(
            "unexpected challenge response after prove".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_beacon_roundtrip_and_cluster_isolation() {
        let k1 = [0x11u8; 32];
        let k2 = [0x22u8; 32];
        let payload = br#"{"kind":"announce","machine_id":"m1"}"#;
        let pkt = seal_lan_beacon(&k1, payload).unwrap();
        assert_eq!(&pkt[..8], LAN_BEACON_MAGIC);
        assert_eq!(open_lan_beacon(&k1, &pkt).unwrap().unwrap(), payload);
        assert!(open_lan_beacon(&k2, &pkt).unwrap().is_none());

        let mut tampered = pkt.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(open_lan_beacon(&k1, &tampered).unwrap().is_none());
    }

    #[test]
    fn lan_tcp_stream_blocks_reflection_and_reorder() {
        let ck = [0x33u8; 32];
        let cn = [0x44u8; 32];
        let sn = [0x55u8; 32];
        let keys = derive_lan_tcp_session_keys(&ck, &cn, &sn).unwrap();
        let f0 = seal_lan_stream_frame(&keys.c2s_key, "c2s", 0, b"hello").unwrap();
        assert_eq!(
            &*open_lan_stream_frame(&keys.c2s_key, "c2s", 0, &f0).unwrap(),
            b"hello"
        );
        assert!(open_lan_stream_frame(&keys.c2s_key, "c2s", 1, &f0).is_err());
        assert!(open_lan_stream_frame(&keys.s2c_key, "s2c", 0, &f0).is_err());
    }

    #[test]
    fn invite_code_format_and_case_insensitive_parse() {
        let (id, secret, formatted) = generate_invite_code();
        assert!(formatted.starts_with("sm1-"));
        assert_eq!(id.len(), 4);
        assert_eq!(secret.len(), 8);
        let (pid, psec) = parse_invite_code(&formatted.to_ascii_lowercase()).unwrap();
        assert_eq!(pid, id);
        assert_eq!(psec.as_str(), secret.as_str());
        assert!(parse_invite_code("sm1-0000-1111-OOOO").is_err());
        assert!(parse_invite_code("bad-code").is_err());
    }
}

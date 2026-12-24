//! Device-local dual-slot key capsule (`$SM_HOME/device_capsule.json`, mode `0600`).
//!
//! This file is strictly bound to the local machine's OS keystore key `K_keychain`
//! and MUST NEVER be synced or exported in normal backups or cluster join packages.
//!
//! Slots:
//! - `online_slot`: sealed with `HKDF-SHA256(K_keychain, salt, "sm/capsule/online-v1")`.
//!   Contains `s_device_vault` (so `M = S_hub ^ S_device_vault`) plus `hub_token` and
//!   `hub_url` so the daemon can authenticate to `sm hub` without a bootstrap deadlock.
//! - `emergency_slot`: sealed with
//!   `HKDF-SHA256(Argon2id(root_password, salt_em) || K_keychain, salt, "sm/capsule/emergency-v1")`.
//!   Contains `(master_key, s_hub, cluster_key, hub_token, hub_url)` for single-use
//!   TTY `sm get`, `sm offline-unlock`, `sm policy`, and `sm hub rebuild`.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use chrono::Utc;
use data_encoding::BASE64;
use fs_err as fs;
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{
    combine_master_shares, derive_wrapping_key, KdfParams, MasterKey, MASTER_KEY_LEN, NONCE_LEN,
};
use crate::error::{Error, Result};
use crate::keystore::DEVICE_KEY_LEN;
use crate::machine::validate_machine_id;
use crate::paths::SmPaths;
use crate::platform::private_fs;

pub const DEVICE_CAPSULE_FORMAT_VERSION: u32 = 1;
const CAPSULE_AAD_DOMAIN: &[u8] = b"sm/capsule/v1";
const ONLINE_HKDF_INFO: &[u8] = b"sm/capsule/online-v1";
const EMERGENCY_HKDF_INFO: &[u8] = b"sm/capsule/emergency-v1";
const HKDF_SALT_LEN: usize = 32;

const BACKOFF_MAX_FAILURES: u32 = 5;
const BACKOFF_LOCK_SECS: i64 = 60;

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct OnlineSlotPayload {
    pub s_device_vault_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_url: Option<String>,
}

impl std::fmt::Debug for OnlineSlotPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnlineSlotPayload")
            .field("s_device_vault_b64", &"[REDACTED]")
            .field("hub_token", &self.hub_token.as_ref().map(|_| "[REDACTED]"))
            .field("hub_url", &self.hub_url)
            .finish()
    }
}

impl OnlineSlotPayload {
    pub fn s_device_vault_bytes(&self) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>> {
        decode_32_b64(&self.s_device_vault_b64, "s_device_vault")
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct EmergencySlotPayload {
    pub master_key_b64: String,
    pub s_hub_b64: String,
    pub cluster_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_url: Option<String>,
}

impl std::fmt::Debug for EmergencySlotPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmergencySlotPayload")
            .field("master_key_b64", &"[REDACTED]")
            .field("s_hub_b64", &"[REDACTED]")
            .field("cluster_key", &"[REDACTED]")
            .field("hub_token", &self.hub_token.as_ref().map(|_| "[REDACTED]"))
            .field("hub_url", &self.hub_url)
            .finish()
    }
}

impl EmergencySlotPayload {
    pub fn master_key(&self) -> Result<MasterKey> {
        let raw = decode_32_b64(&self.master_key_b64, "master_key")?;
        Ok(MasterKey::from_bytes(*raw))
    }

    pub fn s_hub_bytes(&self) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>> {
        decode_32_b64(&self.s_hub_b64, "s_hub")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnlineSlot {
    pub hkdf_salt_b64: String,
    pub wrapped_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmergencySlot {
    pub kdf: KdfParams,
    pub hkdf_salt_b64: String,
    pub wrapped_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceCapsule {
    pub format_version: u32,
    pub machine_id: String,
    pub online_slot: OnlineSlot,
    pub emergency_slot: EmergencySlot,
}

pub struct CapsuleCreateParams<'a> {
    pub machine_id: &'a str,
    pub master: &'a MasterKey,
    pub s_hub: &'a [u8; MASTER_KEY_LEN],
    pub s_device_vault: &'a [u8; MASTER_KEY_LEN],
    pub cluster_key: &'a str,
    pub root_password: &'a str,
    pub k_keychain: &'a [u8; DEVICE_KEY_LEN],
    pub hub_token: Option<&'a str>,
    pub hub_url: Option<&'a str>,
}

/// Parameters for creating a [`DeviceCapsule`] during invite-code onboarding,
/// where the inviter has already computed `pw_key = Argon2id(root_password, kdf)`
/// so the plaintext `root_password` never leaves the inviter machine.
pub struct CapsulePrecomputedEmParams<'a> {
    pub machine_id: &'a str,
    pub master: &'a MasterKey,
    pub s_hub: &'a [u8; MASTER_KEY_LEN],
    pub s_device_vault: &'a [u8; MASTER_KEY_LEN],
    pub cluster_key: &'a str,
    pub em_kdf: KdfParams,
    pub em_pw_key: &'a [u8; MASTER_KEY_LEN],
    pub k_keychain: &'a [u8; DEVICE_KEY_LEN],
    pub hub_token: Option<&'a str>,
    pub hub_url: Option<&'a str>,
}

impl DeviceCapsule {
    pub fn create(params: CapsuleCreateParams<'_>) -> Result<Self> {
        validate_machine_id(params.machine_id)?;
        if params.root_password.is_empty() {
            return Err(Error::InvalidInput(
                "root password must not be empty".into(),
            ));
        }
        let combined = combine_master_shares(params.s_hub, params.s_device_vault);
        if combined.as_bytes() != params.master.as_bytes() {
            return Err(Error::Crypto(
                "master key shares do not match master key".into(),
            ));
        }

        let online_payload = OnlineSlotPayload {
            s_device_vault_b64: BASE64.encode(params.s_device_vault),
            hub_token: params.hub_token.map(str::to_string),
            hub_url: params.hub_url.map(str::to_string),
        };
        let emergency_payload = EmergencySlotPayload {
            master_key_b64: BASE64.encode(params.master.as_bytes()),
            s_hub_b64: BASE64.encode(params.s_hub),
            cluster_key: params.cluster_key.to_string(),
            hub_token: params.hub_token.map(str::to_string),
            hub_url: params.hub_url.map(str::to_string),
        };

        let online_slot = seal_online_slot(
            params.machine_id,
            DEVICE_CAPSULE_FORMAT_VERSION,
            params.k_keychain,
            &online_payload,
        )?;
        let emergency_slot = seal_emergency_slot(
            params.machine_id,
            DEVICE_CAPSULE_FORMAT_VERSION,
            params.root_password,
            params.k_keychain,
            &emergency_payload,
        )?;

        Ok(Self {
            format_version: DEVICE_CAPSULE_FORMAT_VERSION,
            machine_id: params.machine_id.to_string(),
            online_slot,
            emergency_slot,
        })
    }

    pub fn create_with_precomputed_em_kdf(params: CapsulePrecomputedEmParams<'_>) -> Result<Self> {
        validate_machine_id(params.machine_id)?;
        let combined = combine_master_shares(params.s_hub, params.s_device_vault);
        if combined.as_bytes() != params.master.as_bytes() {
            return Err(Error::Crypto(
                "master key shares do not match master key".into(),
            ));
        }

        let online_payload = OnlineSlotPayload {
            s_device_vault_b64: BASE64.encode(params.s_device_vault),
            hub_token: params.hub_token.map(str::to_string),
            hub_url: params.hub_url.map(str::to_string),
        };
        let emergency_payload = EmergencySlotPayload {
            master_key_b64: BASE64.encode(params.master.as_bytes()),
            s_hub_b64: BASE64.encode(params.s_hub),
            cluster_key: params.cluster_key.to_string(),
            hub_token: params.hub_token.map(str::to_string),
            hub_url: params.hub_url.map(str::to_string),
        };

        let online_slot = seal_online_slot(
            params.machine_id,
            DEVICE_CAPSULE_FORMAT_VERSION,
            params.k_keychain,
            &online_payload,
        )?;
        let emergency_slot = seal_emergency_slot_with_pw_key(
            params.machine_id,
            DEVICE_CAPSULE_FORMAT_VERSION,
            params.em_kdf,
            params.em_pw_key,
            params.k_keychain,
            &emergency_payload,
        )?;

        Ok(Self {
            format_version: DEVICE_CAPSULE_FORMAT_VERSION,
            machine_id: params.machine_id.to_string(),
            online_slot,
            emergency_slot,
        })
    }

    pub fn save(&self, paths: &SmPaths) -> Result<()> {
        let data = serde_json::to_vec_pretty(self)
            .map_err(|e| Error::Internal(format!("device capsule encode: {e}")))?;
        private_fs().atomic_write_private(&paths.device_capsule_file(), &data)
    }

    pub fn load(paths: &SmPaths) -> Result<Self> {
        let path = paths.device_capsule_file();
        if fs::symlink_metadata(&path).is_err() {
            return Err(Error::NotFound(
                "device_capsule.json missing; this machine is not bound to this vault".into(),
            ));
        }
        private_fs().validate_private_regular_file(&path)?;
        let data = fs::read(&path)?;
        let capsule: Self = serde_json::from_slice(&data)
            .map_err(|e| Error::Internal(format!("device capsule decode: {e}")))?;
        if capsule.format_version != DEVICE_CAPSULE_FORMAT_VERSION {
            return Err(Error::InvalidInput(format!(
                "unsupported device capsule format version: {}",
                capsule.format_version
            )));
        }
        validate_machine_id(&capsule.machine_id)?;
        Ok(capsule)
    }

    pub fn load_optional(paths: &SmPaths) -> Result<Option<Self>> {
        if fs::symlink_metadata(paths.device_capsule_file()).is_err() {
            return Ok(None);
        }
        Self::load(paths).map(Some)
    }

    pub fn unlock_online(&self, k_keychain: &[u8; DEVICE_KEY_LEN]) -> Result<OnlineSlotPayload> {
        open_online_slot(
            &self.machine_id,
            self.format_version,
            k_keychain,
            &self.online_slot,
        )
    }

    pub fn unlock_emergency(
        &self,
        root_password: &str,
        k_keychain: &[u8; DEVICE_KEY_LEN],
    ) -> Result<EmergencySlotPayload> {
        if root_password.is_empty() {
            return Err(Error::UnlockFailed);
        }
        open_emergency_slot(
            &self.machine_id,
            self.format_version,
            root_password,
            k_keychain,
            &self.emergency_slot,
        )
    }

    /// Re-seal both slots with updated Hub URL/token while preserving the same
    /// `master_key`, `s_hub`, `s_device_vault`, and `cluster_key`.
    pub fn with_updated_hub_binding(
        &self,
        root_password: &str,
        k_keychain: &[u8; DEVICE_KEY_LEN],
        hub_url: Option<&str>,
        hub_token: Option<&str>,
    ) -> Result<(Self, EmergencySlotPayload)> {
        let mut em = self.unlock_emergency(root_password, k_keychain)?;
        let master = em.master_key()?;
        let s_hub = em.s_hub_bytes()?;
        let mut s_device_vault = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        for i in 0..MASTER_KEY_LEN {
            s_device_vault[i] = master.as_bytes()[i] ^ s_hub[i];
        }
        em.hub_url = hub_url.map(str::to_string);
        em.hub_token = hub_token.map(str::to_string);
        let updated = Self::create(CapsuleCreateParams {
            machine_id: &self.machine_id,
            master: &master,
            s_hub: &s_hub,
            s_device_vault: &s_device_vault,
            cluster_key: &em.cluster_key,
            root_password,
            k_keychain,
            hub_token,
            hub_url,
        })?;
        Ok((updated, em))
    }

    /// Re-seal `emergency_slot` with a new root password while preserving all keys and Hub binding.
    pub fn with_changed_root_password(
        &self,
        current_password: &str,
        new_password: &str,
        k_keychain: &[u8; DEVICE_KEY_LEN],
    ) -> Result<Self> {
        let em = self.unlock_emergency(current_password, k_keychain)?;
        let master = em.master_key()?;
        let s_hub = em.s_hub_bytes()?;
        let mut s_device_vault = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        for i in 0..MASTER_KEY_LEN {
            s_device_vault[i] = master.as_bytes()[i] ^ s_hub[i];
        }
        Self::create(CapsuleCreateParams {
            machine_id: &self.machine_id,
            master: &master,
            s_hub: &s_hub,
            s_device_vault: &s_device_vault,
            cluster_key: &em.cluster_key,
            root_password: new_password,
            k_keychain,
            hub_token: em.hub_token.as_deref(),
            hub_url: em.hub_url.as_deref(),
        })
    }
}

/// Lightweight local rate-limit / backoff record (`runtime/get_backoff.json`, mode `0600`)
/// defending `emergency_slot` against unlimited offline brute-force when Hub is unreachable.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalBackoff {
    #[serde(default)]
    pub failed_attempts: u32,
    #[serde(default)]
    pub locked_until_unix_secs: i64,
}

impl LocalBackoff {
    pub fn load(paths: &SmPaths) -> Self {
        let path = paths.get_backoff_file();
        if fs::symlink_metadata(&path).is_err() {
            return Self::default();
        }
        if private_fs().validate_private_regular_file(&path).is_err() {
            return Self::default();
        }
        fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    fn save(&self, paths: &SmPaths) -> Result<()> {
        private_fs().ensure_private_dir(&paths.runtime_dir())?;
        let data = serde_json::to_vec(self)
            .map_err(|e| Error::Internal(format!("backoff encode: {e}")))?;
        private_fs().atomic_write_private(&paths.get_backoff_file(), &data)
    }

    pub fn check_allowed(paths: &SmPaths) -> Result<()> {
        let state = Self::load(paths);
        let now = Utc::now().timestamp();
        if state.locked_until_unix_secs > now {
            let remaining = state.locked_until_unix_secs - now;
            return Err(Error::InvalidInput(format!(
                "too many failed root password attempts; retry in {remaining}s"
            )));
        }
        Ok(())
    }

    pub fn record_failure(paths: &SmPaths) -> Result<()> {
        let mut state = Self::load(paths);
        let now = Utc::now().timestamp();
        if state.locked_until_unix_secs > 0 && state.locked_until_unix_secs <= now {
            state.failed_attempts = 0;
            state.locked_until_unix_secs = 0;
        }
        state.failed_attempts = state.failed_attempts.saturating_add(1);
        if state.failed_attempts >= BACKOFF_MAX_FAILURES {
            state.locked_until_unix_secs = now + BACKOFF_LOCK_SECS;
        }
        state.save(paths)
    }

    pub fn record_success(paths: &SmPaths) -> Result<()> {
        let path = paths.get_backoff_file();
        if fs::symlink_metadata(&path).is_ok() {
            private_fs().remove_private(&path)?;
        }
        Ok(())
    }
}

fn push_lp(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = (bytes.len() as u32).to_be_bytes();
    buf.extend_from_slice(&len);
    buf.extend_from_slice(bytes);
}

fn build_capsule_aad(format_version: u32, machine_id: &str, slot_kind: &str) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(CAPSULE_AAD_DOMAIN.len() + 16 + machine_id.len() + slot_kind.len());
    aad.extend_from_slice(CAPSULE_AAD_DOMAIN);
    push_lp(&mut aad, &format_version.to_be_bytes());
    push_lp(&mut aad, machine_id.as_bytes());
    push_lp(&mut aad, slot_kind.as_bytes());
    aad
}

fn derive_hkdf_key(salt: &[u8], ikm: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf.expand(info, &mut *out)
        .map_err(|_| Error::Crypto("capsule HKDF expand failed".into()))?;
    Ok(out)
}

fn aead_seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<String> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Crypto("capsule encrypt failed".into()))?;
    let mut packed = Vec::with_capacity(NONCE_LEN + ct.len());
    packed.extend_from_slice(&nonce_bytes);
    packed.extend_from_slice(&ct);
    Ok(BASE64.encode(&packed))
}

fn aead_open(key: &[u8; 32], aad: &[u8], wrapped_b64: &str) -> Result<Zeroizing<Vec<u8>>> {
    let packed = BASE64
        .decode(wrapped_b64.as_bytes())
        .map_err(|_| Error::Crypto("invalid capsule base64".into()))?;
    if packed.len() < NONCE_LEN + 16 {
        return Err(Error::Crypto("capsule blob too short".into()));
    }
    let (nonce_bytes, ct) = packed.split_at(NONCE_LEN);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let pt = cipher
        .decrypt(XNonce::from_slice(nonce_bytes), Payload { msg: ct, aad })
        .map_err(|_| Error::UnlockFailed)?;
    Ok(Zeroizing::new(pt))
}

fn seal_online_slot(
    machine_id: &str,
    format_version: u32,
    k_keychain: &[u8; DEVICE_KEY_LEN],
    payload: &OnlineSlotPayload,
) -> Result<OnlineSlot> {
    let mut hkdf_salt = [0u8; HKDF_SALT_LEN];
    rand::thread_rng().fill_bytes(&mut hkdf_salt);
    let key = derive_hkdf_key(&hkdf_salt, k_keychain, ONLINE_HKDF_INFO)?;
    let aad = build_capsule_aad(format_version, machine_id, "online");
    let pt = Zeroizing::new(
        serde_json::to_vec(payload)
            .map_err(|e| Error::Internal(format!("online slot encode: {e}")))?,
    );
    let wrapped_b64 = aead_seal(&key, &aad, &pt)?;
    Ok(OnlineSlot {
        hkdf_salt_b64: BASE64.encode(&hkdf_salt),
        wrapped_b64,
    })
}

fn open_online_slot(
    machine_id: &str,
    format_version: u32,
    k_keychain: &[u8; DEVICE_KEY_LEN],
    slot: &OnlineSlot,
) -> Result<OnlineSlotPayload> {
    let hkdf_salt = BASE64
        .decode(slot.hkdf_salt_b64.as_bytes())
        .map_err(|_| Error::Crypto("invalid online slot salt".into()))?;
    let key = derive_hkdf_key(&hkdf_salt, k_keychain, ONLINE_HKDF_INFO)?;
    let aad = build_capsule_aad(format_version, machine_id, "online");
    let pt = aead_open(&key, &aad, &slot.wrapped_b64)?;
    serde_json::from_slice(&pt).map_err(|e| Error::Crypto(format!("online slot decode: {e}")))
}

fn seal_emergency_slot(
    machine_id: &str,
    format_version: u32,
    root_password: &str,
    k_keychain: &[u8; DEVICE_KEY_LEN],
    payload: &EmergencySlotPayload,
) -> Result<EmergencySlot> {
    let kdf = KdfParams::new_random();
    let pw_key = derive_wrapping_key(root_password.as_bytes(), &kdf)?;
    seal_emergency_slot_with_pw_key(
        machine_id,
        format_version,
        kdf,
        &pw_key,
        k_keychain,
        payload,
    )
}

fn seal_emergency_slot_with_pw_key(
    machine_id: &str,
    format_version: u32,
    kdf: KdfParams,
    pw_key: &[u8; MASTER_KEY_LEN],
    k_keychain: &[u8; DEVICE_KEY_LEN],
    payload: &EmergencySlotPayload,
) -> Result<EmergencySlot> {
    let mut ikm = Zeroizing::new([0u8; MASTER_KEY_LEN + DEVICE_KEY_LEN]);
    ikm[..MASTER_KEY_LEN].copy_from_slice(pw_key);
    ikm[MASTER_KEY_LEN..].copy_from_slice(k_keychain);

    let mut hkdf_salt = [0u8; HKDF_SALT_LEN];
    rand::thread_rng().fill_bytes(&mut hkdf_salt);
    let key = derive_hkdf_key(&hkdf_salt, &*ikm, EMERGENCY_HKDF_INFO)?;
    let aad = build_capsule_aad(format_version, machine_id, "emergency");
    let pt = Zeroizing::new(
        serde_json::to_vec(payload)
            .map_err(|e| Error::Internal(format!("emergency slot encode: {e}")))?,
    );
    let wrapped_b64 = aead_seal(&key, &aad, &pt)?;
    Ok(EmergencySlot {
        kdf,
        hkdf_salt_b64: BASE64.encode(&hkdf_salt),
        wrapped_b64,
    })
}

fn open_emergency_slot(
    machine_id: &str,
    format_version: u32,
    root_password: &str,
    k_keychain: &[u8; DEVICE_KEY_LEN],
    slot: &EmergencySlot,
) -> Result<EmergencySlotPayload> {
    let pw_key = derive_wrapping_key(root_password.as_bytes(), &slot.kdf)?;
    let mut ikm = Zeroizing::new([0u8; MASTER_KEY_LEN + DEVICE_KEY_LEN]);
    ikm[..MASTER_KEY_LEN].copy_from_slice(&*pw_key);
    ikm[MASTER_KEY_LEN..].copy_from_slice(k_keychain);

    let hkdf_salt = BASE64
        .decode(slot.hkdf_salt_b64.as_bytes())
        .map_err(|_| Error::Crypto("invalid emergency slot salt".into()))?;
    let key = derive_hkdf_key(&hkdf_salt, &*ikm, EMERGENCY_HKDF_INFO)?;
    let aad = build_capsule_aad(format_version, machine_id, "emergency");
    let pt = aead_open(&key, &aad, &slot.wrapped_b64)?;
    serde_json::from_slice(&pt).map_err(|e| Error::Crypto(format!("emergency slot decode: {e}")))
}

fn decode_32_b64(input: &str, label: &str) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>> {
    let decoded = Zeroizing::new(
        BASE64
            .decode(input.as_bytes())
            .map_err(|_| Error::Crypto(format!("invalid base64 for {label}")))?,
    );
    if decoded.len() != MASTER_KEY_LEN {
        return Err(Error::Crypto(format!(
            "{label} must decode to {MASTER_KEY_LEN} bytes"
        )));
    }
    let mut out = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    out.copy_from_slice(&decoded);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::split_master_key;
    use crate::keystore::DeviceKeystore;

    #[test]
    fn capsule_online_and_emergency_roundtrip_and_aad_binding() {
        let master = MasterKey::generate();
        let (s_hub, s_device_vault) = split_master_key(&master);
        let k_keychain = DeviceKeystore::generate_key();
        let wrong_k = DeviceKeystore::generate_key();
        let machine_id = "11111111-2222-4333-8444-555555555555";

        let capsule = DeviceCapsule::create(CapsuleCreateParams {
            machine_id,
            master: &master,
            s_hub: &s_hub,
            s_device_vault: &s_device_vault,
            cluster_key: "CLUSTERKEYEXAMPLE",
            root_password: "root-password-123",
            k_keychain: &k_keychain,
            hub_token: Some("smhub1_TOKEN"),
            hub_url: Some("smhub://127.0.0.1:9999"),
        })
        .unwrap();

        let online = capsule.unlock_online(&k_keychain).unwrap();
        assert_eq!(*online.s_device_vault_bytes().unwrap(), *s_device_vault);
        assert_eq!(online.hub_token.as_deref(), Some("smhub1_TOKEN"));
        assert_eq!(online.hub_url.as_deref(), Some("smhub://127.0.0.1:9999"));
        assert!(capsule.unlock_online(&wrong_k).is_err());

        let em = capsule
            .unlock_emergency("root-password-123", &k_keychain)
            .unwrap();
        assert_eq!(em.master_key().unwrap().as_bytes(), master.as_bytes());
        assert_eq!(*em.s_hub_bytes().unwrap(), *s_hub);
        assert_eq!(em.cluster_key, "CLUSTERKEYEXAMPLE");
        assert!(capsule
            .unlock_emergency("wrong-password", &k_keychain)
            .is_err());
        assert!(capsule
            .unlock_emergency("root-password-123", &wrong_k)
            .is_err());

        // Machine ID AAD tampering must fail decryption.
        let mut tampered = capsule.clone();
        tampered.machine_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into();
        assert!(tampered.unlock_online(&k_keychain).is_err());
        assert!(tampered
            .unlock_emergency("root-password-123", &k_keychain)
            .is_err());
    }

    #[test]
    fn local_backoff_locks_after_five_failures() {
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path());
        for _ in 0..4 {
            assert!(LocalBackoff::check_allowed(&paths).is_ok());
            LocalBackoff::record_failure(&paths).unwrap();
        }
        assert!(LocalBackoff::check_allowed(&paths).is_ok());
        LocalBackoff::record_failure(&paths).unwrap();
        assert!(LocalBackoff::check_allowed(&paths).is_err());
        LocalBackoff::record_success(&paths).unwrap();
        assert!(LocalBackoff::check_allowed(&paths).is_ok());
    }
}

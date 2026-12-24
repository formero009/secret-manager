//! Key derivation and AEAD for vault master key + entry blobs.

use argon2::{password_hash::SaltString, Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use data_encoding::{BASE32_NOPAD, HEXLOWER};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Error, Result};

pub const MASTER_KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24; // XChaCha20
pub const RECOVERY_KEY_BYTES: usize = 32;

/// Argon2id parameters (interactive-ish; tunable later via format_version).
pub const ARGON2_M_KIB: u32 = 64 * 1024; // 64 MiB
pub const ARGON2_T: u32 = 3;
pub const ARGON2_P: u32 = 1;

const LINEAGE_HKDF_SALT: &[u8] = b"sm/vault/lineage-salt-v1";
const LINEAGE_HKDF_INFO: &[u8] = b"sm/vault/lineage-id-v1";
const RECOVERY_SLOT_LINEAGE_PREFIX: &[u8] = b"sm/vault/recovery-slot-v1:";
const DISASTER_SLOT_LINEAGE_PREFIX: &[u8] = b"sm/vault/disaster-slot-v2:";
const DISASTER_HKDF_INFO: &[u8] = b"sm/vault/disaster-v1";
const DISASTER_HKDF_SALT_LEN: usize = 32;

/// Split a 32-byte master key into two XOR shares `(s_hub, s_device_vault)`
/// such that `master == s_hub ^ s_device_vault`.
pub fn split_master_key(
    master: &MasterKey,
) -> (
    Zeroizing<[u8; MASTER_KEY_LEN]>,
    Zeroizing<[u8; MASTER_KEY_LEN]>,
) {
    let mut s_hub = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    rand::thread_rng().fill_bytes(&mut *s_hub);
    let mut s_device_vault = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    for i in 0..MASTER_KEY_LEN {
        s_device_vault[i] = master.as_bytes()[i] ^ s_hub[i];
    }
    (s_hub, s_device_vault)
}

/// Recombine two 32-byte XOR shares back into the master key.
pub fn combine_master_shares(
    s_hub: &[u8; MASTER_KEY_LEN],
    s_device_vault: &[u8; MASTER_KEY_LEN],
) -> MasterKey {
    let mut key = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    for i in 0..MASTER_KEY_LEN {
        key[i] = s_hub[i] ^ s_device_vault[i];
    }
    MasterKey::from_bytes(*key)
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey(pub [u8; MASTER_KEY_LEN]);

impl MasterKey {
    pub fn generate() -> Self {
        let mut key = [0u8; MASTER_KEY_LEN];
        rand::thread_rng().fill_bytes(&mut key);
        Self(key)
    }

    pub fn as_bytes(&self) -> &[u8; MASTER_KEY_LEN] {
        &self.0
    }

    pub fn from_bytes(bytes: [u8; MASTER_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Derive a deterministic, one-way 64-character lowercase hex lineage fingerprint
    /// identifying vaults sharing the same underlying master key without exposing
    /// any master key material.
    pub fn lineage_id(&self) -> String {
        let hkdf = Hkdf::<Sha256>::new(Some(LINEAGE_HKDF_SALT), self.as_bytes());
        let mut out = [0u8; 32];
        hkdf.expand(LINEAGE_HKDF_INFO, &mut out)
            .expect("32-byte HKDF-SHA256 expand never fails");
        HEXLOWER.encode(&out)
    }
}

/// Recovery key: 32 random bytes encoded as base32 (no padding).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryKey {
    raw: [u8; RECOVERY_KEY_BYTES],
}

impl RecoveryKey {
    pub fn generate() -> Self {
        let mut raw = [0u8; RECOVERY_KEY_BYTES];
        rand::thread_rng().fill_bytes(&mut raw);
        Self { raw }
    }

    pub fn from_base32(s: &str) -> Result<Self> {
        let cleaned: String = s
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect::<String>()
            .to_uppercase();
        let decoded = BASE32_NOPAD
            .decode(cleaned.as_bytes())
            .map_err(|_| Error::InvalidInput("invalid recovery key encoding".into()))?;
        if decoded.len() != RECOVERY_KEY_BYTES {
            return Err(Error::InvalidInput(format!(
                "recovery key must decode to {RECOVERY_KEY_BYTES} bytes, got {}",
                decoded.len()
            )));
        }
        let mut raw = [0u8; RECOVERY_KEY_BYTES];
        raw.copy_from_slice(&decoded);
        Ok(Self { raw })
    }

    pub fn to_base32(&self) -> String {
        BASE32_NOPAD.encode(&self.raw)
    }

    /// Material used as Argon2 password for the recovery slot.
    pub fn kdf_password(&self) -> &[u8] {
        &self.raw
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParams {
    pub algorithm: String,
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
    /// base64 salt for Argon2 (via password-hash encoding we store raw salt bytes as base64)
    pub salt_b64: String,
}

impl KdfParams {
    pub fn new_random() -> Self {
        let salt = SaltString::generate(&mut rand::thread_rng());
        Self {
            algorithm: "argon2id".into(),
            m_kib: ARGON2_M_KIB,
            t: ARGON2_T,
            p: ARGON2_P,
            salt_b64: salt.as_str().to_string(),
        }
    }

    pub fn new_with_salt_b64(salt_b64: String) -> Result<Self> {
        let _ = SaltString::from_b64(&salt_b64)
            .map_err(|e| Error::InvalidInput(format!("invalid argon2 salt: {e}")))?;
        Ok(Self {
            algorithm: "argon2id".into(),
            m_kib: ARGON2_M_KIB,
            t: ARGON2_T,
            p: ARGON2_P,
            salt_b64,
        })
    }

    pub fn generate_salt_b64() -> String {
        SaltString::generate(&mut rand::thread_rng())
            .as_str()
            .to_string()
    }

    fn argon2(&self) -> Result<Argon2<'static>> {
        let params = Params::new(self.m_kib, self.t, self.p, Some(MASTER_KEY_LEN))
            .map_err(|e| Error::Crypto(format!("argon2 params: {e}")))?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }

    fn salt(&self) -> Result<SaltString> {
        SaltString::from_b64(&self.salt_b64)
            .map_err(|e| Error::Crypto(format!("invalid salt: {e}")))
    }
}

/// One unlock slot wrapping the master key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrapSlot {
    pub id: String,
    pub kdf: KdfParams,
    /// XChaCha20-Poly1305 ciphertext of master_key (nonce || ciphertext+tag)
    pub wrapped_b64: String,
}

/// Payload stored inside the dual-factor `disaster_slot` of `master.wrap` (v2).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DisasterSlotPayload {
    pub master_key_b64: String,
    pub s_hub_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_key: Option<String>,
}

impl std::fmt::Debug for DisasterSlotPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DisasterSlotPayload")
            .field("master_key_b64", &"[REDACTED]")
            .field("s_hub_b64", &"[REDACTED]")
            .field(
                "cluster_key",
                &self.cluster_key.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl DisasterSlotPayload {
    pub fn master_key(&self) -> Result<MasterKey> {
        let raw = Zeroizing::new(
            data_encoding::BASE64
                .decode(self.master_key_b64.as_bytes())
                .map_err(|_| Error::Crypto("invalid disaster master_key base64".into()))?,
        );
        if raw.len() != MASTER_KEY_LEN {
            return Err(Error::Crypto("invalid disaster master_key length".into()));
        }
        let mut bytes = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        bytes.copy_from_slice(&raw);
        Ok(MasterKey::from_bytes(*bytes))
    }

    pub fn s_hub_bytes(&self) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>> {
        let raw = Zeroizing::new(
            data_encoding::BASE64
                .decode(self.s_hub_b64.as_bytes())
                .map_err(|_| Error::Crypto("invalid disaster s_hub base64".into()))?,
        );
        if raw.len() != MASTER_KEY_LEN {
            return Err(Error::Crypto("invalid disaster s_hub length".into()));
        }
        let mut bytes = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        bytes.copy_from_slice(&raw);
        Ok(bytes)
    }
}

/// Dual-factor disaster-recovery slot sealed with `HKDF-SHA256(Argon2id(root_password, salt_dis) || RecoveryKey_raw, salt, "sm/vault/disaster-v1")`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisasterSlot {
    pub kdf: KdfParams,
    pub hkdf_salt_b64: String,
    pub wrapped_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MasterWrap {
    pub format_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slots: Vec<WrapSlot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disaster_slot: Option<DisasterSlot>,
}

impl MasterWrap {
    /// Legacy v1 creator kept solely for v1 migration conversion tests.
    pub fn create(master: &MasterKey, password: &str, recovery: &RecoveryKey) -> Result<Self> {
        let password_slot = wrap_slot("password", master, password.as_bytes())?;
        let recovery_slot = wrap_slot("recovery", master, recovery.kdf_password())?;
        Ok(Self {
            format_version: 1,
            lineage_id: None,
            slots: vec![password_slot, recovery_slot],
            disaster_slot: None,
        })
    }

    /// Create a v2 `master.wrap` containing ONLY the dual-factor `disaster_slot`
    /// (requiring BOTH `root_password` and `RecoveryKey` to unwrap).
    pub fn create_v2(
        master: &MasterKey,
        s_hub: &[u8; MASTER_KEY_LEN],
        cluster_key: Option<&str>,
        root_password: &str,
        recovery: &RecoveryKey,
    ) -> Result<Self> {
        if root_password.is_empty() {
            return Err(Error::InvalidInput(
                "root password must not be empty".into(),
            ));
        }
        let payload = DisasterSlotPayload {
            master_key_b64: data_encoding::BASE64.encode(master.as_bytes()),
            s_hub_b64: data_encoding::BASE64.encode(s_hub),
            cluster_key: cluster_key.map(str::to_string),
        };
        let disaster_slot = wrap_disaster_slot(&payload, root_password, recovery)?;
        Ok(Self {
            format_version: 2,
            lineage_id: Some(master.lineage_id()),
            slots: Vec::new(),
            disaster_slot: Some(disaster_slot),
        })
    }

    /// Unwrap the v2 `disaster_slot` using BOTH `root_password` and `RecoveryKey`.
    pub fn unlock_disaster(
        &self,
        root_password: &str,
        recovery: &RecoveryKey,
    ) -> Result<DisasterSlotPayload> {
        let slot = self
            .disaster_slot
            .as_ref()
            .ok_or_else(|| Error::Crypto("disaster_slot missing in master.wrap".into()))?;
        unwrap_disaster_slot(slot, root_password, recovery)
    }

    /// Re-wrap `disaster_slot` with a new root password while preserving all keys and the recovery key.
    pub fn change_password_v2(
        &self,
        current_password: &str,
        recovery: &RecoveryKey,
        new_password: &str,
    ) -> Result<Self> {
        if new_password.is_empty() {
            return Err(Error::InvalidInput("password must not be empty".into()));
        }
        let payload = self.unlock_disaster(current_password, recovery)?;
        let lineage_id = self
            .lineage_id
            .clone()
            .or_else(|| payload.master_key().ok().map(|mk| mk.lineage_id()));
        let disaster_slot = wrap_disaster_slot(&payload, new_password, recovery)?;
        Ok(Self {
            format_version: 2,
            lineage_id,
            slots: Vec::new(),
            disaster_slot: Some(disaster_slot),
        })
    }

    pub fn unlock_with_password(&self, password: &str) -> Result<MasterKey> {
        let slot = self
            .slots
            .iter()
            .find(|s| s.id == "password")
            .ok_or_else(|| Error::Crypto("password slot missing".into()))?;
        unwrap_slot(slot, password.as_bytes())
    }

    pub fn unlock_with_recovery(&self, recovery: &RecoveryKey) -> Result<MasterKey> {
        let slot = self
            .slots
            .iter()
            .find(|s| s.id == "recovery")
            .ok_or_else(|| Error::Crypto("recovery slot missing".into()))?;
        unwrap_slot(slot, recovery.kdf_password())
    }

    /// Try password first, then treat input as recovery key base32.
    pub fn unlock_auto(&self, secret: &str) -> Result<MasterKey> {
        if let Ok(mk) = self.unlock_with_password(secret) {
            return Ok(mk);
        }
        match RecoveryKey::from_base32(secret) {
            Ok(rk) => self
                .unlock_with_recovery(&rk)
                .map_err(|_| Error::UnlockFailed),
            Err(_) => Err(Error::UnlockFailed),
        }
    }

    /// Replace the password slot while preserving recovery (and any other) slots.
    ///
    /// Caller must supply the current master key (vault unlocked). Recovery key material
    /// is unchanged — only the password wrapping is re-derived.
    pub fn change_password(&self, master: &MasterKey, new_password: &str) -> Result<Self> {
        if new_password.is_empty() {
            return Err(Error::InvalidInput("password must not be empty".into()));
        }
        // Verify the provided master actually unwraps with at least one existing slot
        // is caller's responsibility; we only rewrap.
        let mut slots: Vec<WrapSlot> = self
            .slots
            .iter()
            .filter(|s| s.id != "password")
            .cloned()
            .collect();
        let password_slot = wrap_slot("password", master, new_password.as_bytes())?;
        // Keep password first for readability.
        slots.insert(0, password_slot);
        Ok(Self {
            format_version: self.format_version,
            lineage_id: self.lineage_id.clone(),
            slots,
            disaster_slot: self.disaster_slot.clone(),
        })
    }

    /// Compute a stable 64-character lowercase hex fingerprint of the `disaster_slot`
    /// lineage (stable across `change_password_v2` rotations when `lineage_id` is stored).
    pub fn disaster_slot_lineage_id(&self) -> Option<String> {
        let slot = self.disaster_slot.as_ref()?;
        let mut hasher = Sha256::new();
        hasher.update(DISASTER_SLOT_LINEAGE_PREFIX);
        if let Some(lid) = self.lineage_id.as_deref() {
            hasher.update(lid.as_bytes());
        } else {
            hasher.update(slot.kdf.salt_b64.as_bytes());
            hasher.update(b":");
            hasher.update(slot.hkdf_salt_b64.as_bytes());
            hasher.update(b":");
            hasher.update(slot.wrapped_b64.as_bytes());
        }
        Some(HEXLOWER.encode(&hasher.finalize()))
    }

    /// Compute a stable 64-character lowercase hex fingerprint of the `recovery` wrap
    /// slot (v1) or falls back to `disaster_slot_lineage_id` (v2).
    pub fn recovery_slot_lineage_id(&self) -> Option<String> {
        if let Some(slot) = self.slots.iter().find(|s| s.id == "recovery") {
            let mut hasher = Sha256::new();
            hasher.update(RECOVERY_SLOT_LINEAGE_PREFIX);
            hasher.update(slot.kdf.salt_b64.as_bytes());
            hasher.update(b":");
            hasher.update(slot.wrapped_b64.as_bytes());
            return Some(HEXLOWER.encode(&hasher.finalize()));
        }
        self.disaster_slot_lineage_id()
    }
}

pub fn derive_wrapping_key(
    password: &[u8],
    kdf: &KdfParams,
) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>> {
    let argon2 = kdf.argon2()?;
    let salt = kdf.salt()?;
    // Use hash_password to get PHC string, then extract hash — cleaner: use hash_password_into
    let mut out = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    argon2
        .hash_password_into(password, salt.as_str().as_bytes(), &mut *out)
        .map_err(|e| Error::Crypto(format!("argon2 derive: {e}")))?;
    Ok(out)
}

fn wrap_disaster_slot(
    payload: &DisasterSlotPayload,
    root_password: &str,
    recovery: &RecoveryKey,
) -> Result<DisasterSlot> {
    let kdf = KdfParams::new_random();
    let pw_key = derive_wrapping_key(root_password.as_bytes(), &kdf)?;
    let mut ikm = Zeroizing::new([0u8; MASTER_KEY_LEN + RECOVERY_KEY_BYTES]);
    ikm[..MASTER_KEY_LEN].copy_from_slice(&*pw_key);
    ikm[MASTER_KEY_LEN..].copy_from_slice(recovery.kdf_password());

    let mut hkdf_salt = [0u8; DISASTER_HKDF_SALT_LEN];
    rand::thread_rng().fill_bytes(&mut hkdf_salt);
    let hkdf = Hkdf::<Sha256>::new(Some(&hkdf_salt), &*ikm);
    let mut wrap_key = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    hkdf.expand(DISASTER_HKDF_INFO, &mut *wrap_key)
        .map_err(|_| Error::Crypto("disaster slot HKDF expand failed".into()))?;

    let pt = Zeroizing::new(
        serde_json::to_vec(payload)
            .map_err(|e| Error::Internal(format!("disaster payload encode: {e}")))?,
    );
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&*wrap_key));
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: pt.as_slice(),
                aad: DISASTER_HKDF_INFO,
            },
        )
        .map_err(|_| Error::Crypto("disaster slot encrypt failed".into()))?;
    let mut packed = Vec::with_capacity(NONCE_LEN + ct.len());
    packed.extend_from_slice(&nonce_bytes);
    packed.extend_from_slice(&ct);
    Ok(DisasterSlot {
        kdf,
        hkdf_salt_b64: data_encoding::BASE64.encode(&hkdf_salt),
        wrapped_b64: data_encoding::BASE64.encode(&packed),
    })
}

fn unwrap_disaster_slot(
    slot: &DisasterSlot,
    root_password: &str,
    recovery: &RecoveryKey,
) -> Result<DisasterSlotPayload> {
    if root_password.is_empty() {
        return Err(Error::UnlockFailed);
    }
    let pw_key = derive_wrapping_key(root_password.as_bytes(), &slot.kdf)?;
    let mut ikm = Zeroizing::new([0u8; MASTER_KEY_LEN + RECOVERY_KEY_BYTES]);
    ikm[..MASTER_KEY_LEN].copy_from_slice(&*pw_key);
    ikm[MASTER_KEY_LEN..].copy_from_slice(recovery.kdf_password());

    let hkdf_salt = data_encoding::BASE64
        .decode(slot.hkdf_salt_b64.as_bytes())
        .map_err(|_| Error::Crypto("invalid disaster slot salt".into()))?;
    let hkdf = Hkdf::<Sha256>::new(Some(&hkdf_salt), &*ikm);
    let mut wrap_key = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    hkdf.expand(DISASTER_HKDF_INFO, &mut *wrap_key)
        .map_err(|_| Error::Crypto("disaster slot HKDF expand failed".into()))?;

    let packed = data_encoding::BASE64
        .decode(slot.wrapped_b64.as_bytes())
        .map_err(|_| Error::Crypto("invalid disaster wrap encoding".into()))?;
    if packed.len() < NONCE_LEN + 16 {
        return Err(Error::Crypto("disaster wrap blob too short".into()));
    }
    let (nonce_bytes, ct) = packed.split_at(NONCE_LEN);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&*wrap_key));
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(nonce_bytes),
                Payload {
                    msg: ct,
                    aad: DISASTER_HKDF_INFO,
                },
            )
            .map_err(|_| Error::UnlockFailed)?,
    );
    serde_json::from_slice(&pt).map_err(|e| Error::Crypto(format!("disaster payload decode: {e}")))
}

fn wrap_slot(id: &str, master: &MasterKey, password: &[u8]) -> Result<WrapSlot> {
    let kdf = KdfParams::new_random();
    let wrap_key = derive_wrapping_key(password, &kdf)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&*wrap_key));
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);
    let aad = id.as_bytes();
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: master.as_bytes(),
                aad,
            },
        )
        .map_err(|_| Error::Crypto("wrap encrypt failed".into()))?;
    let mut packed = Vec::with_capacity(NONCE_LEN + ct.len());
    packed.extend_from_slice(&nonce_bytes);
    packed.extend_from_slice(&ct);
    Ok(WrapSlot {
        id: id.to_string(),
        kdf,
        wrapped_b64: data_encoding::BASE64.encode(&packed),
    })
}

fn unwrap_slot(slot: &WrapSlot, password: &[u8]) -> Result<MasterKey> {
    let wrap_key = derive_wrapping_key(password, &slot.kdf)?;
    let packed = data_encoding::BASE64
        .decode(slot.wrapped_b64.as_bytes())
        .map_err(|_| Error::Crypto("invalid wrap encoding".into()))?;
    if packed.len() < NONCE_LEN + 16 {
        return Err(Error::Crypto("wrap blob too short".into()));
    }
    let (nonce_bytes, ct) = packed.split_at(NONCE_LEN);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&*wrap_key));
    let nonce = XNonce::from_slice(nonce_bytes);
    let aad = slot.id.as_bytes();
    let pt = cipher
        .decrypt(nonce, Payload { msg: ct, aad })
        .map_err(|_| Error::UnlockFailed)?;
    if pt.len() != MASTER_KEY_LEN {
        return Err(Error::Crypto("bad master key length".into()));
    }
    let mut key = [0u8; MASTER_KEY_LEN];
    key.copy_from_slice(&pt);
    Ok(MasterKey::from_bytes(key))
}

/// Encrypt entry payload with master key. AAD binds entry id.
pub fn encrypt_entry(master: &MasterKey, entry_id: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(master.as_bytes()));
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: entry_id.as_bytes(),
            },
        )
        .map_err(|_| Error::Crypto("entry encrypt failed".into()))?;
    let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
    out.push(1u8); // version
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decrypt_entry(master: &MasterKey, entry_id: &str, blob: &[u8]) -> Result<Vec<u8>> {
    if blob.is_empty() {
        return Err(Error::Crypto("empty entry blob".into()));
    }
    let version = blob[0];
    if version != 1 {
        return Err(Error::Crypto(format!(
            "unsupported entry version {version}"
        )));
    }
    if blob.len() < 1 + NONCE_LEN + 16 {
        return Err(Error::Crypto("entry blob too short".into()));
    }
    let nonce_bytes = &blob[1..1 + NONCE_LEN];
    let ct = &blob[1 + NONCE_LEN..];
    let cipher = XChaCha20Poly1305::new(Key::from_slice(master.as_bytes()));
    let nonce = XNonce::from_slice(nonce_bytes);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ct,
                aad: entry_id.as_bytes(),
            },
        )
        .map_err(|_| Error::Crypto("entry decrypt failed".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_unwrap_password_and_recovery() {
        let master = MasterKey::generate();
        let recovery = RecoveryKey::generate();
        let wrap = MasterWrap::create(&master, "correct horse battery", &recovery).unwrap();

        let mk1 = wrap.unlock_with_password("correct horse battery").unwrap();
        assert_eq!(mk1.as_bytes(), master.as_bytes());

        let mk2 = wrap.unlock_with_recovery(&recovery).unwrap();
        assert_eq!(mk2.as_bytes(), master.as_bytes());

        assert!(matches!(
            wrap.unlock_with_password("wrong"),
            Err(Error::UnlockFailed)
        ));
    }

    #[test]
    fn recovery_base32_roundtrip() {
        let rk = RecoveryKey::generate();
        let s = rk.to_base32();
        let rk2 = RecoveryKey::from_base32(&s).unwrap();
        assert_eq!(rk.kdf_password(), rk2.kdf_password());
        // whitespace / lowercase tolerant
        let spaced = s
            .chars()
            .enumerate()
            .flat_map(|(i, c)| {
                if i > 0 && i % 4 == 0 {
                    vec![' ', c.to_ascii_lowercase()]
                } else {
                    vec![c.to_ascii_lowercase()]
                }
            })
            .collect::<String>();
        let rk3 = RecoveryKey::from_base32(&spaced).unwrap();
        assert_eq!(rk.kdf_password(), rk3.kdf_password());
    }

    #[test]
    fn entry_aead_roundtrip_and_tamper() {
        let master = MasterKey::generate();
        let id = "entry-1";
        let pt = b"{\"kind\":\"password\",\"value\":\"s3cret\"}";
        let blob = encrypt_entry(&master, id, pt).unwrap();
        let out = decrypt_entry(&master, id, &blob).unwrap();
        assert_eq!(out, pt);

        // wrong id AAD
        assert!(decrypt_entry(&master, "other", &blob).is_err());

        // wrong key
        let other = MasterKey::generate();
        assert!(decrypt_entry(&other, id, &blob).is_err());

        // tamper
        let mut bad = blob.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        assert!(decrypt_entry(&master, id, &bad).is_err());
    }

    #[test]
    fn unlock_auto_prefers_password_then_recovery() {
        let master = MasterKey::generate();
        let recovery = RecoveryKey::generate();
        let wrap = MasterWrap::create(&master, "pw", &recovery).unwrap();
        assert_eq!(
            wrap.unlock_auto("pw").unwrap().as_bytes(),
            master.as_bytes()
        );
        assert_eq!(
            wrap.unlock_auto(&recovery.to_base32()).unwrap().as_bytes(),
            master.as_bytes()
        );
        assert!(matches!(wrap.unlock_auto("nope"), Err(Error::UnlockFailed)));
    }

    #[test]
    fn change_password_keeps_recovery_slot() {
        let master = MasterKey::generate();
        let recovery = RecoveryKey::generate();
        let wrap = MasterWrap::create(&master, "old-pass", &recovery).unwrap();
        let wrap2 = wrap.change_password(&master, "new-pass").unwrap();
        assert!(matches!(
            wrap2.unlock_with_password("old-pass"),
            Err(Error::UnlockFailed)
        ));
        assert_eq!(
            wrap2.unlock_with_password("new-pass").unwrap().as_bytes(),
            master.as_bytes()
        );
        assert_eq!(
            wrap2.unlock_with_recovery(&recovery).unwrap().as_bytes(),
            master.as_bytes()
        );
        assert_eq!(
            wrap.recovery_slot_lineage_id(),
            wrap2.recovery_slot_lineage_id()
        );
    }

    #[test]
    fn lineage_id_and_recovery_slot_fingerprint_are_deterministic_and_distinct() {
        let master_a = MasterKey::generate();
        let master_b = MasterKey::generate();
        let id_a = master_a.lineage_id();
        let id_a_again = MasterKey::from_bytes(*master_a.as_bytes()).lineage_id();
        let id_b = master_b.lineage_id();

        assert_eq!(id_a.len(), 64);
        assert!(id_a
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_eq!(id_a, id_a_again);
        assert_ne!(id_a, id_b);

        let rec_a = RecoveryKey::generate();
        let rec_b = RecoveryKey::generate();
        let wrap_a = MasterWrap::create(&master_a, "pw-a", &rec_a).unwrap();
        let wrap_b = MasterWrap::create(&master_b, "pw-b", &rec_b).unwrap();
        let rec_fp_a = wrap_a.recovery_slot_lineage_id().unwrap();
        let rec_fp_b = wrap_b.recovery_slot_lineage_id().unwrap();
        assert_eq!(rec_fp_a.len(), 64);
        assert_ne!(rec_fp_a, rec_fp_b);

        let wrap_a_rotated = wrap_a.change_password(&master_a, "pw-a-new").unwrap();
        assert_eq!(wrap_a_rotated.recovery_slot_lineage_id(), Some(rec_fp_a));
    }
}

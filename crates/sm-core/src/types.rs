use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::{Error, Result};

/// Maximum UTF-8 byte length for user-supplied non-secret descriptions.
pub const MAX_DESCRIPTION_LEN: usize = 1024;

/// Default monotonic revision for legacy items lacking a `revision` field.
pub fn default_revision() -> u64 {
    1
}

/// Synchronization scope of a secret or profile.
///
/// Serialized as `"cluster"` / `"local"` for storage and RPC stability;
/// formatted for human CLI display as `"sync"` / `"local"`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncScope {
    #[default]
    Cluster,
    Local,
}

impl SyncScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cluster => "sync",
            Self::Local => "local",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "cluster" | "sync" => Some(Self::Cluster),
            "local" => Some(Self::Local),
            _ => None,
        }
    }
}

impl std::fmt::Display for SyncScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for SyncScope {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s).ok_or_else(|| {
            Error::InvalidInput(format!(
                "invalid sync scope '{s}' (expected sync|cluster|local)"
            ))
        })
    }
}

/// Result of sweeping expired secrets or profiles.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepSummary {
    pub removed_local: usize,
    pub removed_cluster: usize,
    pub tombstones_written: usize,
}

impl SweepSummary {
    pub fn total_removed(&self) -> usize {
        self.removed_local + self.removed_cluster
    }
}

/// Compute an absolute UTC expiration timestamp from a positive TTL in milliseconds.
pub fn expires_at_from_ttl_ms(ttl_ms: u64) -> Result<DateTime<Utc>> {
    if ttl_ms == 0 {
        return Err(Error::InvalidInput(
            "ttl_ms must be greater than zero".into(),
        ));
    }
    let ms_i64 = i64::try_from(ttl_ms)
        .map_err(|_| Error::InvalidInput("ttl_ms overflows duration range".into()))?;
    let delta = chrono::Duration::try_milliseconds(ms_i64)
        .ok_or_else(|| Error::InvalidInput("ttl_ms overflows duration range".into()))?;
    Utc::now()
        .checked_add_signed(delta)
        .ok_or_else(|| Error::InvalidInput("ttl_ms overflows timestamp range".into()))
}

/// Resolve a tri-state expiration patch from `(ttl_ms, persist)`.
///
/// - `(None, false)` => `Ok(None)` (preserve existing expiry)
/// - `(None, true)` => `Ok(Some(None))` (clear expiry to permanent)
/// - `(Some(ms), false)` => `Ok(Some(Some(now + ms)))`
/// - `(Some(_), true)` => error (mutually exclusive)
pub fn resolve_expires_at_patch(
    ttl_ms: Option<u64>,
    persist: bool,
) -> Result<Option<Option<DateTime<Utc>>>> {
    if persist && ttl_ms.is_some() {
        return Err(Error::InvalidInput(
            "ttl and persist are mutually exclusive".into(),
        ));
    }
    if persist {
        return Ok(Some(None));
    }
    if let Some(ms) = ttl_ms {
        return Ok(Some(Some(expires_at_from_ttl_ms(ms)?)));
    }
    Ok(None)
}

/// Format an optional expiration timestamp as a compact remaining duration string.
pub fn format_ttl_remaining(expires_at: Option<DateTime<Utc>>) -> String {
    let Some(exp) = expires_at else {
        return "-".into();
    };
    let millis = exp.signed_duration_since(Utc::now()).num_milliseconds();
    if millis <= 0 {
        return "expired".into();
    }
    let secs = (millis + 999) / 1000;
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    let rem_s = secs % 60;
    if days > 0 {
        if hours > 0 {
            format!("{days}d{hours}h")
        } else {
            format!("{days}d")
        }
    } else if hours > 0 {
        if mins > 0 {
            format!("{hours}h{mins}m")
        } else {
            format!("{hours}h")
        }
    } else if mins > 0 {
        if rem_s > 0 {
            format!("{mins}m{rem_s}s")
        } else {
            format!("{mins}m")
        }
    } else {
        format!("{rem_s}s")
    }
}

/// Format an optional RFC3339 expiration timestamp as a compact remaining duration string.
pub fn format_ttl_remaining_rfc3339(expires_at: Option<&str>) -> String {
    let Some(raw) = expires_at else {
        return "-".into();
    };
    match DateTime::parse_from_rfc3339(raw) {
        Ok(dt) => format_ttl_remaining(Some(dt.with_timezone(&Utc))),
        Err(_) => raw.to_string(),
    }
}

/// Validate and normalize an optional human-readable non-secret description.
///
/// Whitespace-only strings normalize to `None` (allowing callers to clear a
/// description by passing an empty string). NUL bytes and values exceeding
/// [`MAX_DESCRIPTION_LEN`] are rejected.
pub fn normalize_description(desc: Option<String>) -> Result<Option<String>> {
    match desc {
        None => Ok(None),
        Some(raw) => {
            if raw.contains('\0') {
                return Err(Error::InvalidInput(
                    "description must not contain NUL bytes".into(),
                ));
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            if trimmed.len() > MAX_DESCRIPTION_LEN {
                return Err(Error::InvalidInput(format!(
                    "description exceeds max length of {MAX_DESCRIPTION_LEN} bytes"
                )));
            }
            Ok(Some(trimmed.to_string()))
        }
    }
}

/// Validate an existing description stored in a struct.
pub fn validate_description(desc: Option<&str>) -> Result<()> {
    if let Some(raw) = desc {
        if raw.contains('\0') {
            return Err(Error::InvalidInput(
                "description must not contain NUL bytes".into(),
            ));
        }
        if raw.len() > MAX_DESCRIPTION_LEN {
            return Err(Error::InvalidInput(format!(
                "description exceeds max length of {MAX_DESCRIPTION_LEN} bytes"
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    Password,
    PrivateKey,
    Token,
    Blob,
}

impl SecretKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::PrivateKey => "private_key",
            Self::Token => "token",
            Self::Blob => "blob",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "password" => Some(Self::Password),
            "private_key" => Some(Self::PrivateKey),
            "token" => Some(Self::Token),
            "blob" => Some(Self::Blob),
            _ => None,
        }
    }
}

impl std::fmt::Display for SecretKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Plaintext payload stored inside an encrypted entry blob.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SecretPayload {
    Password {
        value: String,
    },
    PrivateKey {
        value: String,
        #[serde(default)]
        format: String,
        #[serde(default)]
        passphrase: Option<String>,
    },
    Token {
        value: String,
    },
    Blob {
        value: String,
    },
}

impl Drop for SecretPayload {
    fn drop(&mut self) {
        match self {
            Self::Password { value } | Self::Token { value } | Self::Blob { value } => {
                value.zeroize();
            }
            Self::PrivateKey {
                value, passphrase, ..
            } => {
                value.zeroize();
                if let Some(passphrase) = passphrase {
                    passphrase.zeroize();
                }
            }
        }
    }
}

impl SecretPayload {
    pub fn kind(&self) -> SecretKind {
        match self {
            Self::Password { .. } => SecretKind::Password,
            Self::PrivateKey { .. } => SecretKind::PrivateKey,
            Self::Token { .. } => SecretKind::Token,
            Self::Blob { .. } => SecretKind::Blob,
        }
    }

    pub fn value(&self) -> &str {
        match self {
            Self::Password { value }
            | Self::PrivateKey { value, .. }
            | Self::Token { value }
            | Self::Blob { value } => value,
        }
    }

    pub fn from_kind_and_value(kind: SecretKind, value: String) -> Self {
        match kind {
            SecretKind::Password => Self::Password { value },
            SecretKind::PrivateKey => Self::PrivateKey {
                value,
                format: "openssh".to_string(),
                passphrase: None,
            },
            SecretKind::Token => Self::Token { value },
            SecretKind::Blob => Self::Blob { value },
        }
    }
}

/// Manifest index entry (no secret plaintext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryMeta {
    pub id: String,
    pub name: String,
    pub kind: SecretKind,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default = "default_revision")]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    #[serde(default)]
    pub scope: SyncScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl EntryMeta {
    pub fn is_expired(&self) -> bool {
        self.is_expired_at(Utc::now())
    }

    pub fn is_expired_at(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|exp| exp <= now)
    }
}

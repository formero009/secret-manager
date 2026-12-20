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
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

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
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryMeta {
    pub id: String,
    pub name: String,
    pub kind: SecretKind,
    #[serde(default)]
    pub labels: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

//! Independent package-v2 migration key.

use data_encoding::BASE32_NOPAD;
use rand::{rngs::OsRng, RngCore};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub const MIGRATION_KEY_BYTES: usize = 32;
const MIGRATION_KEY_PREFIX: &str = "smk1_";

/// A 256-bit package key. It intentionally has no `Debug` or `Display`
/// implementation so accidental formatting cannot expose its contents.
pub struct MigrationKey(Zeroizing<[u8; MIGRATION_KEY_BYTES]>);

impl Clone for MigrationKey {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(*self.0))
    }
}

impl MigrationKey {
    pub fn generate() -> Self {
        let mut raw = [0u8; MIGRATION_KEY_BYTES];
        OsRng.fill_bytes(&mut raw);
        Self(Zeroizing::new(raw))
    }

    /// Parse `smk1_` + RFC 4648 Base32 without padding. Only trailing CR/LF
    /// are tolerated; spaces and other characters are never normalized away.
    pub fn from_base32(input: &str) -> Result<Self> {
        let text = input.trim_end_matches(['\r', '\n']);
        let Some(encoded) = text
            .strip_prefix(MIGRATION_KEY_PREFIX)
            .or_else(|| text.strip_prefix("SMK1_"))
        else {
            return Err(Error::MigrationKeyInvalid);
        };
        if encoded.is_empty()
            || encoded.chars().any(|ch| !ch.is_ascii_alphanumeric())
            || encoded.contains('=')
        {
            return Err(Error::MigrationKeyInvalid);
        }
        let upper = encoded.to_ascii_uppercase();
        let decoded = BASE32_NOPAD
            .decode(upper.as_bytes())
            .map_err(|_| Error::MigrationKeyInvalid)?;
        if decoded.len() != MIGRATION_KEY_BYTES {
            return Err(Error::MigrationKeyInvalid);
        }
        let mut raw = [0u8; MIGRATION_KEY_BYTES];
        raw.copy_from_slice(&decoded);
        Ok(Self(Zeroizing::new(raw)))
    }

    pub fn to_base32(&self) -> String {
        format!(
            "{MIGRATION_KEY_PREFIX}{}",
            BASE32_NOPAD.encode(&self.0[..]).to_ascii_uppercase()
        )
    }

    pub(crate) fn as_bytes(&self) -> &[u8; MIGRATION_KEY_BYTES] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_is_uppercase_and_fixed_length() {
        let key = MigrationKey::generate();
        let encoded = key.to_base32();
        assert!(encoded.starts_with("smk1_"));
        assert_eq!(encoded.len(), 5 + 52);
        assert_eq!(
            MigrationKey::from_base32(&encoded).unwrap().to_base32(),
            encoded
        );
        assert_eq!(
            MigrationKey::from_base32(&(encoded.to_ascii_uppercase() + "\r\n"))
                .unwrap()
                .to_base32(),
            encoded
        );
    }

    #[test]
    fn parser_does_not_ignore_spaces_or_trailing_other_characters() {
        let encoded = MigrationKey::generate().to_base32();
        assert!(matches!(
            MigrationKey::from_base32(&format!("{} ", encoded)),
            Err(Error::MigrationKeyInvalid)
        ));
        assert!(matches!(
            MigrationKey::from_base32(&format!("{}\t", encoded)),
            Err(Error::MigrationKeyInvalid)
        ));
        assert!(matches!(
            MigrationKey::from_base32(&encoded.replace("smk1_", "smk2_")),
            Err(Error::MigrationKeyInvalid)
        ));
    }
}

//! Core vault, crypto, paths, and types for the `sm` secret manager (P0).

pub mod crypto;
pub mod error;
pub mod paths;
pub mod session;
pub mod types;
pub mod vault;

pub use error::{Error, ErrorCode, Result};
pub use paths::SmPaths;
pub use session::Session;
pub use types::{EntryMeta, SecretKind, SecretPayload};
pub use vault::{Vault, VaultStatus};

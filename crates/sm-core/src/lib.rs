//! Core vault, crypto, paths, and types for the `sm` secret manager.

pub mod audit;
pub mod crypto;
pub mod error;
pub mod paths;
pub mod policy;
pub mod profile;
pub mod session;
pub mod types;
pub mod vault;

pub use audit::{append as audit_append, AuditEvent};
pub use error::{Error, ErrorCode, Result};
pub use paths::SmPaths;
pub use policy::{HttpPolicy, Policy, PolicyPrincipal, DEFAULT_POLICY_JSON};
pub use profile::{
    JumpHop, ProfileAction, ProfileAuth, ProfileListEntry, ProfileStore, SshOptions, SshProfile,
    SshProfileInput,
};
pub use session::Session;
pub use types::{EntryMeta, SecretKind, SecretPayload};
pub use vault::{Vault, VaultStatus};

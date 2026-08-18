//! Core vault, crypto, paths, and types for the `sm` secret manager.

pub mod audit;
pub mod crypto;
pub mod error;
pub mod migrate;
pub mod paths;
pub mod platform;
pub mod policy;
pub mod profile;
pub mod session;
pub mod types;
pub mod vault;

pub use audit::{append as audit_append, tail as audit_tail, AuditEvent};
pub use error::{Error, ErrorCode, Result};
pub use migrate::{
    convert_legacy_v1, export_package, import_package, ExportOptions, ExportSummary, ImportSummary,
    MigrationKey, MigrationWarning,
};
pub use paths::SmPaths;
pub use platform::{
    platform_paths, private_fs, PlatformPaths, PrivateFs, PrivateLock, PrivateTemp,
};
pub use policy::{HttpPolicy, Policy, PolicyPrincipal, TransferPolicy, DEFAULT_POLICY_JSON};
pub use profile::{
    collect_secret_refs, validate_config_data, ConfigProfile, ConfigProfileInput, JumpHop, Profile,
    ProfileAction, ProfileAuth, ProfileListEntry, ProfileStore, SshOptions, SshProfile,
    SshProfileInput,
};
pub use session::Session;
pub use types::{EntryMeta, SecretKind, SecretPayload};
pub use vault::{Vault, VaultStatus, FORMAT_VERSION};

//! Core vault, crypto, paths, and types for the `sm` secret manager.

pub mod audit;
pub mod crypto;
pub mod error;
pub mod machine;
pub mod migrate;
pub mod paths;
pub mod platform;
pub mod policy;
pub mod profile;
pub mod session;
pub mod sync;
pub mod tombstone;
pub mod types;
pub mod vault;
pub mod workspace;

pub use audit::{append as audit_append, tail as audit_tail, AuditEvent};
pub use error::{Error, ErrorCode, Result};
pub use machine::{
    current_platform, decode_cluster_key, encode_cluster_key, generate_cluster_key,
    validate_machine_id, validate_machine_name, validate_machine_selector, LocalMachineIdentity,
    MachineRecord, MachineSshEndpoint, MachineStore, CLUSTER_KEY_LEN,
};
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
pub use sync::{
    export_sync_bundle, merge_sync_bundle, open_sync_bundle, seal_sync_bundle, DirectSyncConfig,
    GitSyncConfig, HubSyncConfig, S3SyncConfig, SyncBundle, SyncConfig, SyncMergeSummary,
    SyncSecretEntry, MAX_SYNC_BUNDLE_BYTES, SYNC_BUNDLE_FORMAT_VERSION, SYNC_CONFIG_FORMAT_VERSION,
    SYNC_ENVELOPE_MAGIC, SYNC_ENVELOPE_VERSION,
};
pub use tombstone::{
    SyncItemKind, TombstoneFile, TombstoneRecord, TombstoneStore, TOMBSTONE_FORMAT_VERSION,
};
pub use types::{
    default_revision, normalize_description, validate_description, EntryMeta, SecretKind,
    SecretPayload, MAX_DESCRIPTION_LEN,
};
pub use vault::{Vault, VaultStatus, FORMAT_VERSION};
pub use workspace::{
    validate_workspace_name, WorkspaceEntry, WorkspaceMode, WorkspaceStore,
    WORKSPACES_FORMAT_VERSION,
};

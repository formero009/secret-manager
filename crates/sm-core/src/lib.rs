//! Core vault, crypto, paths, and types for the `sm` secret manager.

pub mod audit;
pub mod capsule;
pub mod crypto;
pub mod error;
pub mod hub_e2ee;
pub mod keystore;
pub mod lan_crypto;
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
pub use capsule::{
    CapsuleCreateParams, CapsulePrecomputedEmParams, DeviceCapsule, EmergencySlot,
    EmergencySlotPayload, LocalBackoff, OnlineSlot, OnlineSlotPayload,
    DEVICE_CAPSULE_FORMAT_VERSION,
};
pub use crypto::{
    combine_master_shares, split_master_key, DisasterSlot, DisasterSlotPayload, MasterKey,
    MasterWrap, RecoveryKey,
};
pub use error::{Error, ErrorCode, Result};
pub use hub_e2ee::{
    compute_hub_auth_mac, compute_hub_auth_mac_b64, ct_eq, decode_base64, derive_cluster_id,
    encode_base64, generate_challenge_nonce, hmac_sha256, new_hub_request_id, now_rfc3339,
    now_unix_secs, open_e2ee_frame, open_e2ee_frame_at, open_e2ee_frame_at_with_ts,
    open_e2ee_frame_with_ts, seal_e2ee_frame, seal_e2ee_frame_at, verify_hub_auth_mac,
    E2eeReplayGuard, HubAuthToken, HubE2eeFrame, HUB_AUTH_TOKEN_BYTES, HUB_AUTH_TOKEN_PREFIX,
    HUB_CHALLENGE_NONCE_LEN, HUB_E2EE_CLOCK_SKEW_SECS, HUB_E2EE_MAGIC, HUB_E2EE_VERSION,
    HUB_REPLAY_CACHE_CAPACITY, MAX_HUB_E2EE_FRAME_BYTES,
};
pub use keystore::{DeviceKeystore, DEVICE_KEYSTORE_ENV, DEVICE_KEY_LEN, MACOS_KEYCHAIN_SERVICE};
pub use lan_crypto::{
    build_invite_prove_sync, compute_invite_client_proof, compute_invite_server_proof,
    compute_lan_tcp_client_mac, compute_lan_tcp_server_mac, derive_cluster_id_bytes,
    derive_invite_keys, derive_lan_tcp_session_keys, generate_invite_code,
    open_invite_accepted_response, open_invite_payload, open_lan_beacon, open_lan_stream_frame,
    parse_invite_code, seal_invite_payload, seal_lan_beacon, seal_lan_stream_frame,
    validate_invite_id, InvitePayload, InviteSessionKeys, InviteWireRequest, InviteWireResponse,
    LanSessionKeys, INVITE_ID_LEN, INVITE_MAX_ATTEMPTS, INVITE_SECRET_LEN, LAN_BEACON_MAGIC,
    LAN_CLUSTER_ID_LEN, LAN_INVITE_MAGIC, LAN_NONCE_LEN, LAN_TCP_CLUSTER_MAGIC, LAN_TCP_JOIN_MAGIC,
    MAX_INVITE_TTL_MS, MAX_JOIN_RESPONSE_BYTES, PAIRING_ALPHABET,
};
pub use machine::{
    current_platform, decode_cluster_key, encode_cluster_key, generate_cluster_key,
    validate_machine_id, validate_machine_name, validate_machine_selector, LocalMachineIdentity,
    MachineRecord, MachineStore, CLUSTER_KEY_LEN,
};
pub use migrate::{
    convert_legacy_v1, export_cluster_vault_tar_gz, export_join_package,
    export_join_package_with_hub_token, export_package, import_join_package,
    import_join_package_with_hub_token, import_package, install_cluster_vault_from_tar_gz,
    validate_cluster_import_target, ClusterJoinBootstrap, ExportOptions, ExportSummary,
    ImportSummary, MigrationKey, MigrationWarning, CLUSTER_JOIN_FORMAT_VERSION,
    MAX_CLUSTER_SNAPSHOT_GZ_BYTES,
};
pub use paths::SmPaths;
pub use platform::{
    platform_paths, private_fs, PlatformPaths, PrivateFs, PrivateLock, PrivateTemp,
};
pub use policy::{
    is_forbidden_secret_run_binary, HttpPolicy, Policy, PolicyPrincipal, TransferPolicy,
    DEFAULT_POLICY_JSON,
};
pub use profile::{
    collect_secret_refs, validate_config_data, validate_ssh_host, validate_ssh_user,
    validate_strict_host_key_checking, ConfigProfile, ConfigProfileInput, JumpHop, Profile,
    ProfileAction, ProfileAuth, ProfileListEntry, ProfileStore, SshOptions, SshProfile,
    SshProfileInput,
};
pub use session::Session;
pub use sync::{
    export_sync_bundle, list_retired_machine_ids, merge_sync_bundle, open_sync_bundle,
    seal_sync_bundle, HubSyncConfig, SyncBundle, SyncConfig, SyncMergeSummary, SyncSecretEntry,
    MAX_SYNC_BUNDLE_BYTES, SYNC_BUNDLE_FORMAT_VERSION, SYNC_CONFIG_FORMAT_VERSION,
    SYNC_ENVELOPE_MAGIC, SYNC_ENVELOPE_VERSION,
};
pub use tombstone::{
    SyncItemKind, TombstoneFile, TombstoneRecord, TombstoneStore, TOMBSTONE_FORMAT_VERSION,
};
pub use types::{
    default_revision, expires_at_from_ttl_ms, format_ttl_remaining, format_ttl_remaining_rfc3339,
    normalize_description, resolve_expires_at_patch, validate_description, EntryMeta, SecretKind,
    SecretPayload, SweepSummary, SyncScope, MAX_DESCRIPTION_LEN,
};
pub use vault::{InitShardedOutcome, Vault, VaultStatus, FORMAT_VERSION};
pub use workspace::{
    validate_workspace_name, WorkspaceEntry, WorkspaceMode, WorkspaceStore,
    WORKSPACES_FORMAT_VERSION,
};

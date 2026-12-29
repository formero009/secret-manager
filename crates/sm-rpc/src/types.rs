//! JSON-RPC 2.0 wire types and method params/results for P1.

use serde::{Deserialize, Serialize};
use sm_core::{EntryMeta, SecretKind, SyncScope};
use zeroize::Zeroize;

use crate::error::RpcError;
use crate::permission::Principal;

pub const JSONRPC_VERSION: &str = "2.0";

/// Auth material sent with `rpc.hello` (and optionally echoed for one-shot).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthParams {
    pub principal: Principal,
    pub token: String,
    /// Optional internal token used strictly by authenticated peer forwarding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_forward_token: Option<String>,
}

impl Drop for AuthParams {
    fn drop(&mut self) {
        self.token.zeroize();
        self.peer_forward_token.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloResult {
    pub principal: Principal,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlockParams {
    /// Password or recovery key (server tries both).
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub recovery_key: Option<String>,
}

impl Drop for UnlockParams {
    fn drop(&mut self) {
        self.password.zeroize();
        self.recovery_key.zeroize();
    }
}

impl UnlockParams {
    pub fn secret(&self) -> Option<&str> {
        self.password
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| self.recovery_key.as_deref().filter(|s| !s.is_empty()))
    }
}

/// Parameters for `session.offline_unlock` (human-only; daemon verifies root password
/// against `DeviceKeystore` + `device_capsule.json -> emergency_slot`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineUnlockParams {
    pub root_password: String,
    /// Duration in milliseconds (default 1h, max 24h).
    pub ttl_ms: u64,
}

impl Drop for OfflineUnlockParams {
    fn drop(&mut self) {
        self.root_password.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionStatusResult {
    pub unlocked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
    pub principal: Principal,
    pub initialized: bool,
    pub home: String,
    pub entry_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretListResult {
    pub entries: Vec<SecretListEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretListEntry {
    pub name: String,
    pub kind: SecretKind,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default = "sm_core::default_revision")]
    pub revision: u64,
    #[serde(default)]
    pub scope: SyncScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

impl From<&EntryMeta> for SecretListEntry {
    fn from(m: &EntryMeta) -> Self {
        Self {
            name: m.name.clone(),
            kind: m.kind,
            labels: m.labels.clone(),
            description: m.description.clone(),
            revision: m.revision,
            scope: m.scope,
            expires_at: m.expires_at.map(|t| t.to_rfc3339()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NameParams {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretDescribeResult {
    pub name: String,
    pub kind: SecretKind,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default = "sm_core::default_revision")]
    pub revision: u64,
    #[serde(default)]
    pub scope: SyncScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub id: String,
    pub created_at: String,
    pub updated_at: String,
}

impl From<&EntryMeta> for SecretDescribeResult {
    fn from(m: &EntryMeta) -> Self {
        Self {
            name: m.name.clone(),
            kind: m.kind,
            labels: m.labels.clone(),
            description: m.description.clone(),
            revision: m.revision,
            scope: m.scope,
            expires_at: m.expires_at.map(|t| t.to_rfc3339()),
            id: m.id.clone(),
            created_at: m.created_at.to_rfc3339(),
            updated_at: m.updated_at.to_rfc3339(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretGetResult {
    pub kind: SecretKind,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretSetParams {
    pub name: String,
    pub kind: SecretKind,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<SyncScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub persist: bool,
}

impl Drop for SecretSetParams {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretSetResult {
    pub name: String,
    pub kind: SecretKind,
    pub id: String,
    #[serde(default)]
    pub scope: SyncScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OkResult {
    pub ok: bool,
}

/// Incoming JSON-RPC request (line-delimited).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
    pub id: serde_json::Value,
}

impl JsonRpcRequest {
    pub fn new(id: impl Into<serde_json::Value>, method: &str, params: serde_json::Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.into(),
            method: method.into(),
            params,
            id: id.into(),
        }
    }
}

fn zeroize_json_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => text.zeroize(),
        serde_json::Value::Array(values) => {
            for value in values {
                zeroize_json_value(value);
            }
        }
        serde_json::Value::Object(values) => {
            for value in values.values_mut() {
                zeroize_json_value(value);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

impl Drop for JsonRpcRequest {
    fn drop(&mut self) {
        self.jsonrpc.zeroize();
        self.method.zeroize();
        zeroize_json_value(&mut self.params);
        zeroize_json_value(&mut self.id);
    }
}

/// Outgoing JSON-RPC response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<serde_json::Value>,
    pub id: serde_json::Value,
}

impl JsonRpcResponse {
    pub fn success(id: serde_json::Value, result: serde_json::Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.into(),
            result: Some(result),
            error: None,
            id,
        }
    }

    pub fn failure(id: serde_json::Value, err: &RpcError) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.into(),
            result: None,
            error: Some(err.to_jsonrpc_error()),
            id,
        }
    }

    pub fn sm_code(&self) -> Option<String> {
        self.error
            .as_ref()
            .and_then(|e| e.get("data"))
            .and_then(|d| d.get("sm_code"))
            .and_then(|c| c.as_str())
            .map(|s| s.to_string())
    }
}

/// Parse sm_code from a JSON-RPC error response value.
pub fn extract_sm_code(error: &serde_json::Value) -> Option<String> {
    error
        .get("data")
        .and_then(|d| d.get("sm_code"))
        .and_then(|c| c.as_str())
        .map(|s| s.to_string())
}

// --- use.run (P2) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretEnvBinding {
    pub secret: String,
    pub as_env: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UseRunParams {
    #[serde(default, rename = "with")]
    pub with_secrets: Vec<SecretEnvBinding>,
    #[serde(default)]
    pub with_files: Vec<SecretEnvBinding>,
    #[serde(default)]
    pub stdin_secret: Option<String>,
    pub argv: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UseRunResult {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub redacted: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub timed_out: bool,
}

// --- profile.* + use.ssh (P3) + config profiles ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileListParams {
    #[serde(default)]
    pub action: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileListResult {
    pub profiles: Vec<ProfileListItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileListItem {
    pub name: String,
    pub action: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub auth_type: String,
    #[serde(default)]
    pub secret_ref: String,
    #[serde(default)]
    pub jump_count: usize,
    /// All secret refs (SSH chain or config `$secret` nodes).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_machine: Option<String>,
    #[serde(default)]
    pub scope: SyncScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

impl From<&sm_core::SshProfile> for ProfileListItem {
    fn from(p: &sm_core::SshProfile) -> Self {
        Self {
            name: p.name.clone(),
            action: p.action.as_str().to_string(),
            host: p.host.clone(),
            port: p.port,
            user: p.user.clone(),
            auth_type: p.auth.auth_type().to_string(),
            secret_ref: p.auth.secret_ref().to_string(),
            jump_count: p.jumps.len(),
            secret_refs: p.all_secret_refs(),
            labels: vec![],
            description: p.description.clone(),
            via_machine: p.via_machine.clone(),
            scope: p.scope,
            expires_at: p.expires_at.map(|t| t.to_rfc3339()),
        }
    }
}

impl From<&sm_core::ConfigProfile> for ProfileListItem {
    fn from(p: &sm_core::ConfigProfile) -> Self {
        let refs = p.all_secret_refs();
        let first = refs.first().cloned().unwrap_or_default();
        Self {
            name: p.name.clone(),
            action: p.action.as_str().to_string(),
            host: String::new(),
            port: 0,
            user: String::new(),
            auth_type: String::new(),
            secret_ref: first,
            jump_count: 0,
            secret_refs: refs,
            labels: p.labels.clone(),
            description: p.description.clone(),
            via_machine: p.via_machine.clone(),
            scope: p.scope,
            expires_at: p.expires_at.map(|t| t.to_rfc3339()),
        }
    }
}

impl From<&sm_core::Profile> for ProfileListItem {
    fn from(p: &sm_core::Profile) -> Self {
        match p {
            sm_core::Profile::Ssh(s) => ProfileListItem::from(s),
            sm_core::Profile::Config(c) => ProfileListItem::from(c),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileGetResult {
    pub profile: sm_core::Profile,
}

/// Unified profile.set params.
///
/// - **SSH** (default when `action` omitted/empty/`ssh`): requires host/user/auth.
/// - **Config** (`action=config`): requires `data` JSON; sensitive leaves are
///   `{"$secret":"name"}` only (never expanded for agents).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSetParams {
    pub name: String,
    /// `ssh` (default) | `config` | (reserved) `http`
    #[serde(default)]
    pub action: Option<String>,
    // --- SSH fields ---
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default = "default_ssh_port_opt")]
    pub port: Option<u16>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub auth: Option<sm_core::ProfileAuth>,
    #[serde(default)]
    pub jumps: Vec<sm_core::JumpHop>,
    #[serde(default)]
    pub options: sm_core::SshOptions,
    // --- Config fields ---
    /// Arbitrary JSON configuration body (config profiles).
    #[serde(default)]
    pub data: Option<serde_json::Value>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_machine: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<SyncScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub persist: bool,
}

fn default_ssh_port() -> u16 {
    22
}

fn default_ssh_port_opt() -> Option<u16> {
    None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSetResult {
    pub name: String,
    pub id: String,
    pub action: String,
    #[serde(default)]
    pub scope: SyncScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// Create an SSH profile from an existing SSH profile while reusing its auth and jumps.
///
/// Only non-secret connection metadata is copied. The password/key remains a vault ref.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileCloneParams {
    pub source: String,
    pub name: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub user: Option<String>,
}

/// Ad-hoc auth in use.ssh params.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UseSshAuth {
    Password { secret: String },
    PrivateKey { secret: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UseSshJump {
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    pub user: String,
    pub auth: UseSshAuth,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UseSshParams {
    /// Saved profile name (preferred).
    #[serde(default)]
    pub profile: Option<String>,
    /// Ad-hoc target when profile is absent.
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub auth: Option<UseSshAuth>,
    #[serde(default)]
    pub jumps: Vec<UseSshJump>,
    /// Remote command argv. Required unless `script` is supplied.
    #[serde(default)]
    pub command: Vec<String>,
    /// Explicit multi-line POSIX shell script sent to `sh -s` on the target's stdin.
    /// Mutually exclusive with `command`; this is not a shell escape hatch for argv mode.
    #[serde(default)]
    pub script: Option<String>,
    #[serde(default)]
    pub allocate_tty: Option<bool>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Optional managed machine selector (name or machine_id) to relay through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// Internal hop guard set by peer forwarding to prevent recursive/cyclic hops (max_hops = 1).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forwarded_via: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UseSshResult {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub redacted: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub timed_out: bool,
}

// --- use.http (P5) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UseHttpParams {
    /// HTTP method (GET, POST, ...). Default GET.
    #[serde(default = "default_http_method")]
    pub method: String,
    pub url: String,
    /// Header map; values may contain `{{secret:name}}` templates (server-expanded).
    #[serde(default)]
    pub headers: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Optional saved HTTP profile name (host allowlist / defaults). MVP may ignore extras.
    #[serde(default)]
    pub profile: Option<String>,
    /// Optional managed machine selector (name or machine_id) to relay through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// Internal hop guard set by peer forwarding to prevent recursive/cyclic hops (max_hops = 1).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forwarded_via: bool,
}

fn default_http_method() -> String {
    "GET".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UseHttpResult {
    pub status: u16,
    #[serde(default)]
    pub headers: std::collections::HashMap<String, String>,
    pub body: String,
    pub redacted: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub timed_out: bool,
}

// --- use.transfer (P11 / SPEC §5.5a) ---

/// Transfer direction: local↔remote over SSH auth context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    /// Local → remote (`scp` put).
    Put,
    /// Remote → local (`scp` get).
    Get,
}

impl TransferDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Put => "put",
            Self::Get => "get",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UseTransferParams {
    pub direction: TransferDirection,
    /// Saved SSH profile name (preferred).
    #[serde(default)]
    pub profile: Option<String>,
    /// Ad-hoc target when profile is absent (same model as use.ssh).
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub auth: Option<UseSshAuth>,
    #[serde(default)]
    pub jumps: Vec<UseSshJump>,
    /// Absolute or relative local filesystem path (daemon-visible).
    pub local_path: String,
    /// Remote path string (scp semantics).
    pub remote_path: String,
    /// Directory tree when true (scp -r). Default false.
    #[serde(default)]
    pub recursive: bool,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Optional managed machine selector (name or machine_id) to relay through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// Internal hop guard set by peer forwarding to prevent recursive/cyclic hops (max_hops = 1).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forwarded_via: bool,
}

/// Path-level transfer summary — **never** includes file body or secrets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UseTransferResult {
    pub exit_code: Option<i32>,
    /// Bytes counted on the local side (put: source size; get: destination size).
    pub bytes: u64,
    /// Optional hex sha256 of the local-side file when a single regular file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Redacted stderr from scp (no secrets / temp paths preferred).
    #[serde(default)]
    pub stderr_redacted: String,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub timed_out: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redacted: bool,
}

// --- peer.exec & peer.transfer (human-only, direct cluster peers) ---

/// Direct argv execution across managed cluster peers (human-only; never exposed to Agent/MCP).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerExecParams {
    pub machine: String,
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// Redacted result returned by `peer.exec`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerExecResult {
    pub machine: String,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub timed_out: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redacted: bool,
    /// Transport used: `"local"` | `"lan"` | `"hub"`.
    pub transport: String,
}

/// Host-path streaming transfer across managed cluster peers (human-only; never exposed to Agent/MCP).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerTransferParams {
    pub direction: TransferDirection,
    pub machine: String,
    pub local_path: String,
    pub remote_path: String,
    #[serde(default)]
    pub recursive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// Streaming peer transfer summary — **never** includes file body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerTransferResult {
    pub direction: TransferDirection,
    pub machine: String,
    pub local_path: String,
    pub remote_path: String,
    pub bytes: u64,
    pub sha256: String,
    pub duration_ms: u64,
    /// Transport used: `"lan"` | `"hub"`.
    pub transport: String,
}

// --- machine.* (MM1/MM3) ---

/// Safe machine metadata view (never includes cluster_key or plaintext credentials).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineListItem {
    pub machine_id: String,
    pub name: String,
    pub platform: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub hub_enabled: bool,
    #[serde(default)]
    pub is_local: bool,
    #[serde(default = "sm_core::default_revision")]
    pub revision: u64,
    /// Unified online state: `"local"` | `"online"` | `"offline"`.
    #[serde(default = "default_machine_status")]
    pub status: String,
    /// Active transports when online (e.g. `["lan"]`, `["hub"]`, `["lan", "hub"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transports: Vec<String>,
    /// Non-sensitive LAN socket address metadata when discovered via LAN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_addr: Option<String>,
}

fn default_machine_status() -> String {
    "offline".to_string()
}

impl MachineListItem {
    pub fn from_record(r: &sm_core::MachineRecord, is_local: bool) -> Self {
        Self {
            machine_id: r.machine_id.clone(),
            name: r.name.clone(),
            platform: r.platform.clone(),
            description: r.description.clone(),
            hub_enabled: r.hub_enabled,
            is_local,
            revision: r.revision,
            status: if is_local { "local" } else { "offline" }.to_string(),
            transports: Vec::new(),
            lan_addr: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineListResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_machine_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_machine_name: Option<String>,
    pub machines: Vec<MachineListItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineInitParams {
    pub name: String,
    /// Optional existing cluster key when joining an existing cluster (zeroized on drop).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub hub_enabled: bool,
}

impl Drop for MachineInitParams {
    fn drop(&mut self) {
        self.cluster_key.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineInitResult {
    pub machine_id: String,
    pub name: String,
    pub platform: String,
    pub joined: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineSetParams {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineSetResult {
    pub machine: sm_core::MachineRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineDeleteParams {
    #[serde(alias = "name")]
    pub selector: String,
}

/// Parameters for `machine.invite` (human-only; root password is read strictly from `/dev/tty`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineInviteParams {
    pub root_password: String,
    /// Invite lifetime in milliseconds (`1..=3_600_000`, default 5m).
    pub ttl_ms: u64,
}

impl Drop for MachineInviteParams {
    fn drop(&mut self) {
        self.root_password.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineInviteResult {
    pub code: String,
    pub invite_id: String,
    pub expires_at_unix_secs: i64,
    pub max_attempts: u8,
    pub lan_enabled: bool,
    pub hub_registered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_url: Option<String>,
}

// --- workspace.* (MM2/MM3) ---

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkspaceListParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceItem {
    pub name: String,
    pub path: String,
    pub mode: sm_core::WorkspaceMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl From<&sm_core::WorkspaceEntry> for WorkspaceItem {
    fn from(w: &sm_core::WorkspaceEntry) -> Self {
        Self {
            name: w.name.clone(),
            path: w.path.clone(),
            mode: w.mode,
            description: w.description.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceListResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    pub workspaces: Vec<WorkspaceItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceAddParams {
    pub name: String,
    pub path: String,
    #[serde(default)]
    pub mode: sm_core::WorkspaceMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub overwrite: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceAddResult {
    pub workspace: WorkspaceItem,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceRemoveParams {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceLsParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    pub workspace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_entries: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceLsEntry {
    pub path: String,
    pub kind: String,
    pub size_bytes: u64,
    pub blocked_sensitive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceLsResult {
    pub path: String,
    pub entries: Vec<WorkspaceLsEntry>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceSearchParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    pub workspace: String,
    pub query: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub glob: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_results: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_lines: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceSearchMatch {
    pub path: String,
    pub line: usize,
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_before: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_after: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceSearchResult {
    pub query: String,
    pub backend: String,
    pub matches: Vec<WorkspaceSearchMatch>,
    pub truncated: bool,
    pub redacted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceReadParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    pub workspace: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceReadResult {
    pub path: String,
    pub content: String,
    pub start_line: usize,
    pub end_line: usize,
    pub total_lines: usize,
    pub truncated: bool,
    pub redacted: bool,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceEditParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    pub workspace: String,
    pub path: String,
    pub old_text: String,
    pub new_text: String,
    #[serde(default)]
    pub replace_all: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceEditResult {
    pub path: String,
    pub replacements: usize,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceWriteParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    pub workspace: String,
    pub path: String,
    pub content: String,
    #[serde(default)]
    pub create_dirs: bool,
    #[serde(default)]
    pub overwrite: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceWriteResult {
    pub path: String,
    pub bytes_written: usize,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceExecParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    pub workspace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
    #[serde(default)]
    pub env: std::collections::HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_bytes: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceExecResult {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub truncated: bool,
    pub redacted: bool,
    pub sandbox_backend: String,
}

// --- sync.* (MM1/MM3) ---

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncRunParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPeerReport {
    pub backend: String,
    pub target: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_merged: Option<sm_core::SyncMergeSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_merged: Option<sm_core::SyncMergeSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pulled_peers: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pushed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_pushed: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pruned_bundles: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncRunStatus {
    NotConfigured,
    NoPeers,
    Completed,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncRunResult {
    pub ok: bool,
    pub status: SyncRunStatus,
    pub reports: Vec<SyncPeerReport>,
}

fn default_auto_sync_on_change() -> bool {
    true
}

fn default_lan_enabled() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncStatusResult {
    pub machine_initialized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_machine_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_machine_name: Option<String>,
    #[serde(default = "default_auto_sync_on_change")]
    pub auto_sync_on_change: bool,
    #[serde(default = "default_lan_enabled")]
    pub lan_enabled: bool,
    pub hub_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_url: Option<String>,
    #[serde(default)]
    pub hub_tunnel_connected: bool,
    pub peer_count: usize,
}

// --- hub.* (MM5) ---

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubOnlinePeerItem {
    pub machine_id: String,
    pub machine_name: String,
    pub platform: String,
    pub connected_at: String,
    #[serde(default)]
    pub is_local: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubOnlineResult {
    pub hub_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_url: Option<String>,
    #[serde(default)]
    pub tunnel_connected: bool,
    pub peers: Vec<HubOnlinePeerItem>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_json_deserializes_with_defaults() {
        let s: SecretSetParams =
            serde_json::from_str(r#"{"name":"a","kind":"token","value":"v"}"#).unwrap();
        assert!(s.description.is_none());

        let p: ProfileSetParams = serde_json::from_str(
            r#"{"name":"p","host":"10.0.0.1","user":"root","auth":{"type":"password","secret":"s"}}"#,
        )
        .unwrap();
        assert!(p.description.is_none());
        assert!(p.via_machine.is_none());

        let u: UseSshParams = serde_json::from_str(r#"{"command":["id"]}"#).unwrap();
        assert!(u.via.is_none());
        assert!(!u.forwarded_via);

        let t: UseTransferParams = serde_json::from_str(
            r#"{"direction":"put","local_path":"/tmp/a","remote_path":"/tmp/b"}"#,
        )
        .unwrap();
        assert!(t.via.is_none());
        assert!(!t.forwarded_via);

        let h: UseHttpParams = serde_json::from_str(r#"{"url":"https://example.com"}"#).unwrap();
        assert!(h.via.is_none());
        assert!(!h.forwarded_via);

        let sr: SyncPeerReport =
            serde_json::from_str(r#"{"backend":"direct","target":"node-b","ok":true}"#).unwrap();
        assert!(sr.pulled_peers.is_none());
        assert!(sr.pushed.is_none());
        assert!(sr.bytes_pushed.is_none());
        assert!(sr.pruned_bundles.is_empty());

        let ss: SyncStatusResult = serde_json::from_str(
            r#"{"machine_initialized":true,"hub_enabled":false,"peer_count":0}"#,
        )
        .unwrap();
        assert!(ss.auto_sync_on_change);
        assert!(ss.lan_enabled);
        assert!(ss.hub_url.is_none());
        assert!(!ss.hub_tunnel_connected);
    }

    #[test]
    fn use_ssh_params_omits_default_via_and_forwarded_via() {
        let u = UseSshParams {
            profile: Some("p".into()),
            host: None,
            port: None,
            user: None,
            auth: None,
            jumps: vec![],
            command: vec!["id".into()],
            script: None,
            allocate_tty: None,
            timeout_ms: None,
            via: None,
            forwarded_via: false,
        };
        let v = serde_json::to_value(&u).unwrap();
        assert!(v.get("via").is_none());
        assert!(v.get("forwarded_via").is_none());
    }
}

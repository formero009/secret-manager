//! JSON-RPC 2.0 wire types and method params/results for P1.

use serde::{Deserialize, Serialize};
use sm_core::{EntryMeta, SecretKind};
use zeroize::Zeroize;

use crate::error::RpcError;
use crate::permission::Principal;

pub const JSONRPC_VERSION: &str = "2.0";

/// Auth material sent with `rpc.hello` (and optionally echoed for one-shot).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthParams {
    pub principal: Principal,
    pub token: String,
}

impl Drop for AuthParams {
    fn drop(&mut self) {
        self.token.zeroize();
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
}

impl From<&EntryMeta> for SecretListEntry {
    fn from(m: &EntryMeta) -> Self {
        Self {
            name: m.name.clone(),
            kind: m.kind,
            labels: m.labels.clone(),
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

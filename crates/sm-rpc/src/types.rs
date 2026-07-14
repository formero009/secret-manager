//! JSON-RPC 2.0 wire types and method params/results for P1.

use serde::{Deserialize, Serialize};
use sm_core::{EntryMeta, SecretKind};

use crate::error::RpcError;
use crate::permission::Principal;

pub const JSONRPC_VERSION: &str = "2.0";

/// Auth material sent with `rpc.hello` (and optionally echoed for one-shot).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthParams {
    pub principal: Principal,
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloResult {
    pub principal: Principal,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlockParams {
    /// Password or recovery key (server tries both).
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub recovery_key: Option<String>,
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

// --- profile.* + use.ssh (P3) ---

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
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth_type: String,
    pub secret_ref: String,
    pub jump_count: usize,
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
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileGetResult {
    pub profile: sm_core::SshProfile,
}

/// profile.set params: either full profile object or SshProfileInput fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSetParams {
    pub name: String,
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    pub user: String,
    pub auth: sm_core::ProfileAuth,
    #[serde(default)]
    pub jumps: Vec<sm_core::JumpHop>,
    #[serde(default)]
    pub options: sm_core::SshOptions,
}

fn default_ssh_port() -> u16 {
    22
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSetResult {
    pub name: String,
    pub id: String,
    pub action: String,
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
    /// Remote command argv (required).
    pub command: Vec<String>,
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


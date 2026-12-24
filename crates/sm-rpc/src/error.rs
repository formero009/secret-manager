use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Stable RPC error codes (aligned with docs/03-rpc-and-cli.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcErrorCode {
    Locked,
    PermissionDenied,
    NotFound,
    PolicyDenied,
    ExecFailed,
    InvalidParams,
    UnlockFailed,
    NotInitialized,
    AlreadyInitialized,
    AlreadyExists,
    Unauthorized,
    Internal,
    MethodNotFound,
    MigrationInProgress,
    PeerUnreachable,
    SyncAuthFailed,
    SyncConflict,
    WorkspaceConflict,
    Expired,
}

impl RpcErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Locked => "locked",
            Self::PermissionDenied => "permission_denied",
            Self::NotFound => "not_found",
            Self::PolicyDenied => "policy_denied",
            Self::ExecFailed => "exec_failed",
            Self::InvalidParams => "invalid_params",
            Self::UnlockFailed => "unlock_failed",
            Self::NotInitialized => "not_initialized",
            Self::AlreadyInitialized => "already_initialized",
            Self::AlreadyExists => "already_exists",
            Self::Unauthorized => "unauthorized",
            Self::Internal => "internal",
            Self::MethodNotFound => "method_not_found",
            Self::MigrationInProgress => "migration_in_progress",
            Self::PeerUnreachable => "peer_unreachable",
            Self::SyncAuthFailed => "sync_auth_failed",
            Self::SyncConflict => "sync_conflict",
            Self::WorkspaceConflict => "workspace_conflict",
            Self::Expired => "expired",
        }
    }

    /// JSON-RPC 2.0 numeric code space (application: -32000..-32099).
    pub fn jsonrpc_code(self) -> i32 {
        match self {
            Self::MethodNotFound => -32601,
            Self::InvalidParams => -32602,
            Self::Internal => -32603,
            Self::Locked => -32001,
            Self::PermissionDenied => -32002,
            Self::NotFound => -32003,
            Self::PolicyDenied => -32004,
            Self::ExecFailed => -32005,
            Self::UnlockFailed => -32006,
            Self::NotInitialized => -32007,
            Self::AlreadyInitialized => -32008,
            Self::AlreadyExists => -32009,
            Self::Unauthorized => -32010,
            Self::MigrationInProgress => -32011,
            Self::PeerUnreachable => -32012,
            Self::SyncAuthFailed => -32013,
            Self::SyncConflict => -32014,
            Self::WorkspaceConflict => -32015,
            Self::Expired => -32016,
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "locked" => Some(Self::Locked),
            "permission_denied" => Some(Self::PermissionDenied),
            "not_found" => Some(Self::NotFound),
            "policy_denied" => Some(Self::PolicyDenied),
            "exec_failed" => Some(Self::ExecFailed),
            "invalid_params" => Some(Self::InvalidParams),
            "unlock_failed" => Some(Self::UnlockFailed),
            "not_initialized" => Some(Self::NotInitialized),
            "already_initialized" => Some(Self::AlreadyInitialized),
            "already_exists" => Some(Self::AlreadyExists),
            "unauthorized" => Some(Self::Unauthorized),
            "internal" => Some(Self::Internal),
            "method_not_found" => Some(Self::MethodNotFound),
            "migration_in_progress" => Some(Self::MigrationInProgress),
            "peer_unreachable" => Some(Self::PeerUnreachable),
            "sync_auth_failed" => Some(Self::SyncAuthFailed),
            "sync_conflict" => Some(Self::SyncConflict),
            "workspace_conflict" => Some(Self::WorkspaceConflict),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }
}

impl std::fmt::Display for RpcErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Error, Serialize, Deserialize)]
#[error("{code}: {message}")]
pub struct RpcError {
    pub code: RpcErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl RpcError {
    pub fn new(code: RpcErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub fn with_data(mut self, data: serde_json::Value) -> Self {
        self.data = Some(data);
        self
    }

    pub fn locked() -> Self {
        Self::new(RpcErrorCode::Locked, "vault is locked")
    }

    pub fn permission_denied(msg: impl Into<String>) -> Self {
        Self::new(RpcErrorCode::PermissionDenied, msg)
    }

    pub fn not_found(what: impl Into<String>) -> Self {
        Self::new(RpcErrorCode::NotFound, what)
    }

    pub fn invalid_params(msg: impl Into<String>) -> Self {
        Self::new(RpcErrorCode::InvalidParams, msg)
    }

    pub fn policy_denied(msg: impl Into<String>) -> Self {
        Self::new(RpcErrorCode::PolicyDenied, msg)
    }

    pub fn exec_failed(msg: impl Into<String>) -> Self {
        Self::new(RpcErrorCode::ExecFailed, msg)
    }

    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self::new(RpcErrorCode::Unauthorized, msg)
    }

    pub fn peer_unreachable(msg: impl Into<String>) -> Self {
        Self::new(RpcErrorCode::PeerUnreachable, msg)
    }

    pub fn sync_auth_failed(msg: impl Into<String>) -> Self {
        Self::new(RpcErrorCode::SyncAuthFailed, msg)
    }

    pub fn sync_conflict(msg: impl Into<String>) -> Self {
        Self::new(RpcErrorCode::SyncConflict, msg)
    }

    pub fn workspace_conflict(msg: impl Into<String>) -> Self {
        Self::new(RpcErrorCode::WorkspaceConflict, msg)
    }

    pub fn expired(msg: impl Into<String>) -> Self {
        Self::new(RpcErrorCode::Expired, msg)
    }

    pub fn method_not_found(method: &str) -> Self {
        Self::new(
            RpcErrorCode::MethodNotFound,
            format!("method not found: {method}"),
        )
    }

    pub fn from_core(err: &sm_core::Error) -> Self {
        use sm_core::Error as E;
        match err {
            E::AlreadyInitialized => Self::new(RpcErrorCode::AlreadyInitialized, err.to_string()),
            E::NotInitialized => Self::new(RpcErrorCode::NotInitialized, err.to_string()),
            E::Locked => Self::locked(),
            E::UnlockFailed => Self::new(RpcErrorCode::UnlockFailed, err.to_string()),
            E::NotFound(n) => Self::not_found(format!("secret not found: {n}")),
            E::Expired(_) => Self::expired(err.to_string()),
            E::AlreadyExists(n) => {
                Self::new(RpcErrorCode::AlreadyExists, format!("already exists: {n}"))
            }
            E::InvalidInput(m) => Self::invalid_params(m.clone()),
            E::Io(e) => Self::new(RpcErrorCode::Internal, format!("io: {e}")),
            E::Crypto(m) => Self::new(RpcErrorCode::Internal, format!("crypto: {m}")),
            E::PolicyDenied(m) => Self::policy_denied(m.clone()),
            E::Internal(m) => Self::new(RpcErrorCode::Internal, m.clone()),
            E::Other(e) => Self::new(RpcErrorCode::Internal, e.to_string()),
            E::MigrationInProgress => Self::new(RpcErrorCode::MigrationInProgress, err.to_string()),
            E::MigrationKeyInvalid
            | E::MigrationKeyRequired
            | E::MigrationKeyFileInsecure
            | E::UnsupportedPackage
            | E::LegacyPackageRequiresConversion
            | E::UnsafeMigrationArchive
            | E::ImportTargetNotEmpty => Self::invalid_params(err.to_string()),
        }
    }

    /// JSON-RPC 2.0 error object body.
    pub fn to_jsonrpc_error(&self) -> serde_json::Value {
        let mut obj = serde_json::json!({
            "code": self.code.jsonrpc_code(),
            "message": self.message,
        });
        let mut data = serde_json::Map::new();
        data.insert(
            "sm_code".into(),
            serde_json::Value::String(self.code.as_str().into()),
        );
        if let Some(extra) = &self.data {
            data.insert("extra".into(), extra.clone());
        }
        obj.as_object_mut()
            .unwrap()
            .insert("data".into(), serde_json::Value::Object(data));
        obj
    }
}

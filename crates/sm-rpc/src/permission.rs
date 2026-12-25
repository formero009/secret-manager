use serde::{Deserialize, Serialize};

use crate::error::{RpcError, RpcErrorCode};
use crate::methods::Method;

/// Connection principal. Agent cannot self-promote to human.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Principal {
    Human,
    Agent,
}

impl Principal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Agent => "agent",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "human" => Some(Self::Human),
            "agent" => Some(Self::Agent),
            _ => None,
        }
    }

    pub fn to_policy(self) -> sm_core::PolicyPrincipal {
        match self {
            Self::Human => sm_core::PolicyPrincipal::Human,
            Self::Agent => sm_core::PolicyPrincipal::Agent,
        }
    }
}

impl std::fmt::Display for Principal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Permission matrix (SPEC §4 / docs/03-rpc-and-cli.md).
pub fn allowed(principal: Principal, method: Method) -> bool {
    match method {
        Method::RpcHello => true,
        Method::SessionStatus
        | Method::SecretList
        | Method::SecretDescribe
        | Method::UseRun
        | Method::UseSsh
        | Method::UseHttp
        | Method::UseTransfer
        | Method::ProfileList
        | Method::ProfileGet
        | Method::MachineList
        | Method::WorkspaceList
        | Method::WorkspaceLs
        | Method::WorkspaceSearch
        | Method::WorkspaceRead
        | Method::WorkspaceEdit
        | Method::WorkspaceWrite
        | Method::WorkspaceExec
        | Method::SyncRun
        | Method::SyncStatus
        | Method::HubOnline => true,
        Method::SessionUnlock | Method::SessionOfflineUnlock | Method::SessionLock => {
            principal == Principal::Human
        }
        // Plaintext secret retrieval over daemon RPC is unconditionally disabled.
        Method::SecretGet => false,
        // Direct host command execution & host-path streaming transfer across managed peers
        // are strictly human-only and never exposed to Agent/MCP.
        Method::PeerExec | Method::PeerTransfer => principal == Principal::Human,
        Method::SecretSet | Method::SecretDelete => principal == Principal::Human,
        Method::ProfileSet | Method::ProfileClone | Method::ProfileDelete => {
            principal == Principal::Human
        }
        Method::MachineInit
        | Method::MachineSet
        | Method::MachineDelete
        | Method::MachineInvite
        | Method::WorkspaceAdd
        | Method::WorkspaceRemove => principal == Principal::Human,
    }
}

/// Return `Ok(())` if principal may call method, else `permission_denied`.
pub fn check(principal: Principal, method: Method) -> Result<(), RpcError> {
    if allowed(principal, method) {
        Ok(())
    } else {
        Err(RpcError::new(
            RpcErrorCode::PermissionDenied,
            format!(
                "principal '{principal}' is not allowed to call '{}'",
                method.as_str()
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_cannot_get_or_mutate() {
        assert!(!allowed(Principal::Agent, Method::SecretGet));
        assert!(!allowed(Principal::Human, Method::SecretGet));
        assert!(!allowed(Principal::Agent, Method::PeerExec));
        assert!(!allowed(Principal::Agent, Method::PeerTransfer));
        assert!(!allowed(Principal::Agent, Method::SecretSet));
        assert!(!allowed(Principal::Agent, Method::SecretDelete));
        assert!(!allowed(Principal::Agent, Method::SessionUnlock));
        assert!(!allowed(Principal::Agent, Method::SessionOfflineUnlock));
        assert!(!allowed(Principal::Agent, Method::SessionLock));
        assert!(!allowed(Principal::Agent, Method::ProfileSet));
        assert!(!allowed(Principal::Agent, Method::ProfileClone));
        assert!(!allowed(Principal::Agent, Method::ProfileDelete));
        assert!(!allowed(Principal::Agent, Method::MachineInit));
        assert!(!allowed(Principal::Agent, Method::MachineSet));
        assert!(!allowed(Principal::Agent, Method::MachineDelete));
        assert!(!allowed(Principal::Agent, Method::MachineInvite));
        assert!(!allowed(Principal::Agent, Method::WorkspaceAdd));
        assert!(!allowed(Principal::Agent, Method::WorkspaceRemove));
    }

    #[test]
    fn agent_can_list_describe_status_run_ssh_http_profile_meta() {
        assert!(allowed(Principal::Agent, Method::SecretList));
        assert!(allowed(Principal::Agent, Method::SecretDescribe));
        assert!(allowed(Principal::Agent, Method::SessionStatus));
        assert!(allowed(Principal::Agent, Method::RpcHello));
        assert!(allowed(Principal::Agent, Method::UseRun));
        assert!(allowed(Principal::Agent, Method::UseSsh));
        assert!(allowed(Principal::Agent, Method::UseHttp));
        assert!(allowed(Principal::Agent, Method::UseTransfer));
        assert!(allowed(Principal::Agent, Method::ProfileList));
        assert!(allowed(Principal::Agent, Method::ProfileGet));
        assert!(allowed(Principal::Agent, Method::MachineList));
        assert!(allowed(Principal::Agent, Method::WorkspaceList));
        assert!(allowed(Principal::Agent, Method::WorkspaceLs));
        assert!(allowed(Principal::Agent, Method::WorkspaceSearch));
        assert!(allowed(Principal::Agent, Method::WorkspaceRead));
        assert!(allowed(Principal::Agent, Method::WorkspaceEdit));
        assert!(allowed(Principal::Agent, Method::WorkspaceWrite));
        assert!(allowed(Principal::Agent, Method::WorkspaceExec));
        assert!(allowed(Principal::Agent, Method::SyncRun));
        assert!(allowed(Principal::Agent, Method::SyncStatus));
        assert!(allowed(Principal::Agent, Method::HubOnline));
    }

    #[test]
    fn human_full_access() {
        for m in [
            Method::SessionUnlock,
            Method::SessionOfflineUnlock,
            Method::SessionLock,
            Method::SessionStatus,
            Method::SecretList,
            Method::SecretDescribe,
            Method::SecretSet,
            Method::SecretDelete,
            Method::ProfileList,
            Method::ProfileGet,
            Method::ProfileSet,
            Method::ProfileClone,
            Method::ProfileDelete,
            Method::UseRun,
            Method::UseSsh,
            Method::UseHttp,
            Method::UseTransfer,
            Method::PeerExec,
            Method::PeerTransfer,
            Method::MachineList,
            Method::MachineInit,
            Method::MachineSet,
            Method::MachineDelete,
            Method::MachineInvite,
            Method::WorkspaceList,
            Method::WorkspaceAdd,
            Method::WorkspaceRemove,
            Method::WorkspaceLs,
            Method::WorkspaceSearch,
            Method::WorkspaceRead,
            Method::WorkspaceEdit,
            Method::WorkspaceWrite,
            Method::WorkspaceExec,
            Method::SyncRun,
            Method::SyncStatus,
            Method::HubOnline,
        ] {
            assert!(allowed(Principal::Human, m), "{m:?}");
        }
    }

    #[test]
    fn check_returns_permission_denied() {
        let err = check(Principal::Agent, Method::SecretGet).unwrap_err();
        assert_eq!(err.code, RpcErrorCode::PermissionDenied);
        let err = check(Principal::Human, Method::SecretGet).unwrap_err();
        assert_eq!(err.code, RpcErrorCode::PermissionDenied);
        let err = check(Principal::Agent, Method::ProfileSet).unwrap_err();
        assert_eq!(err.code, RpcErrorCode::PermissionDenied);
        let err = check(Principal::Agent, Method::ProfileClone).unwrap_err();
        assert_eq!(err.code, RpcErrorCode::PermissionDenied);
        for m in [
            Method::MachineInit,
            Method::MachineSet,
            Method::MachineDelete,
            Method::MachineInvite,
            Method::WorkspaceAdd,
            Method::WorkspaceRemove,
            Method::PeerExec,
            Method::PeerTransfer,
        ] {
            let err = check(Principal::Agent, m).unwrap_err();
            assert_eq!(err.code, RpcErrorCode::PermissionDenied, "{m:?}");
        }
    }
}

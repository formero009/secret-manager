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
}

impl std::fmt::Display for Principal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Permission matrix for P1 methods (SPEC §4 / docs/03-rpc-and-cli.md).
///
/// | method            | human | agent |
/// |-------------------|-------|-------|
/// | rpc.hello         | ✅    | ✅    |
/// | session.unlock    | ✅    | ❌    |
/// | session.lock      | ✅    | ❌    |
/// | session.status    | ✅    | ✅*   |
/// | secret.list       | ✅    | ✅    |
/// | secret.describe   | ✅    | ✅    |
/// | secret.get        | ✅    | ❌    |
/// | secret.set        | ✅    | ❌    |
/// | secret.delete     | ✅    | ❌    |
///
/// \* agent status is allowed but must not reveal sensitive material.
pub fn allowed(principal: Principal, method: Method) -> bool {
    match method {
        Method::RpcHello => true,
        Method::SessionStatus | Method::SecretList | Method::SecretDescribe => true,
        Method::SessionUnlock | Method::SessionLock => principal == Principal::Human,
        Method::SecretGet | Method::SecretSet | Method::SecretDelete => {
            principal == Principal::Human
        }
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
        assert!(!allowed(Principal::Agent, Method::SecretSet));
        assert!(!allowed(Principal::Agent, Method::SecretDelete));
        assert!(!allowed(Principal::Agent, Method::SessionUnlock));
        assert!(!allowed(Principal::Agent, Method::SessionLock));
    }

    #[test]
    fn agent_can_list_describe_status() {
        assert!(allowed(Principal::Agent, Method::SecretList));
        assert!(allowed(Principal::Agent, Method::SecretDescribe));
        assert!(allowed(Principal::Agent, Method::SessionStatus));
        assert!(allowed(Principal::Agent, Method::RpcHello));
    }

    #[test]
    fn human_full_access_p1() {
        for m in [
            Method::SessionUnlock,
            Method::SessionLock,
            Method::SessionStatus,
            Method::SecretList,
            Method::SecretDescribe,
            Method::SecretGet,
            Method::SecretSet,
            Method::SecretDelete,
        ] {
            assert!(allowed(Principal::Human, m), "{m:?}");
        }
    }

    #[test]
    fn check_returns_permission_denied() {
        let err = check(Principal::Agent, Method::SecretGet).unwrap_err();
        assert_eq!(err.code, RpcErrorCode::PermissionDenied);
    }
}

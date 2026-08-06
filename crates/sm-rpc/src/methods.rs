//! Well-known JSON-RPC method names for sm daemon.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    RpcHello,
    SessionUnlock,
    SessionLock,
    SessionStatus,
    SecretList,
    SecretDescribe,
    SecretGet,
    SecretSet,
    SecretDelete,
    ProfileList,
    ProfileGet,
    ProfileSet,
    ProfileClone,
    ProfileDelete,
    UseRun,
    UseSsh,
    UseHttp,
    UseTransfer,
}

pub const METHOD_NAMES: &[&str] = &[
    "rpc.hello",
    "session.unlock",
    "session.lock",
    "session.status",
    "secret.list",
    "secret.describe",
    "secret.get",
    "secret.set",
    "secret.delete",
    "profile.list",
    "profile.get",
    "profile.set",
    "profile.clone",
    "profile.delete",
    "use.run",
    "use.ssh",
    "use.http",
    "use.transfer",
];

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RpcHello => "rpc.hello",
            Self::SessionUnlock => "session.unlock",
            Self::SessionLock => "session.lock",
            Self::SessionStatus => "session.status",
            Self::SecretList => "secret.list",
            Self::SecretDescribe => "secret.describe",
            Self::SecretGet => "secret.get",
            Self::SecretSet => "secret.set",
            Self::SecretDelete => "secret.delete",
            Self::ProfileList => "profile.list",
            Self::ProfileGet => "profile.get",
            Self::ProfileSet => "profile.set",
            Self::ProfileClone => "profile.clone",
            Self::ProfileDelete => "profile.delete",
            Self::UseRun => "use.run",
            Self::UseSsh => "use.ssh",
            Self::UseHttp => "use.http",
            Self::UseTransfer => "use.transfer",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "rpc.hello" => Some(Self::RpcHello),
            "session.unlock" => Some(Self::SessionUnlock),
            "session.lock" => Some(Self::SessionLock),
            "session.status" => Some(Self::SessionStatus),
            "secret.list" => Some(Self::SecretList),
            "secret.describe" => Some(Self::SecretDescribe),
            "secret.get" => Some(Self::SecretGet),
            "secret.set" => Some(Self::SecretSet),
            "secret.delete" => Some(Self::SecretDelete),
            "profile.list" => Some(Self::ProfileList),
            "profile.get" => Some(Self::ProfileGet),
            "profile.set" => Some(Self::ProfileSet),
            "profile.clone" => Some(Self::ProfileClone),
            "profile.delete" => Some(Self::ProfileDelete),
            "use.run" => Some(Self::UseRun),
            "use.ssh" => Some(Self::UseSsh),
            "use.http" => Some(Self::UseHttp),
            "use.transfer" => Some(Self::UseTransfer),
            _ => None,
        }
    }
}

impl std::fmt::Display for Method {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

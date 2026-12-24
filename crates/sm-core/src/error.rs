use thiserror::Error;

/// Stable error codes (aligned with future RPC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    AlreadyInitialized,
    NotInitialized,
    Locked,
    UnlockFailed,
    NotFound,
    Expired,
    AlreadyExists,
    InvalidInput,
    Io,
    Crypto,
    PolicyDenied,
    Internal,
    MigrationKeyInvalid,
    MigrationKeyRequired,
    MigrationKeyFileInsecure,
    UnsupportedPackage,
    LegacyPackageRequiresConversion,
    UnsafeMigrationArchive,
    ImportTargetNotEmpty,
    MigrationInProgress,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AlreadyInitialized => "already_initialized",
            Self::NotInitialized => "not_initialized",
            Self::Locked => "locked",
            Self::UnlockFailed => "unlock_failed",
            Self::NotFound => "not_found",
            Self::Expired => "expired",
            Self::AlreadyExists => "already_exists",
            Self::InvalidInput => "invalid_input",
            Self::Io => "io",
            Self::Crypto => "crypto",
            Self::PolicyDenied => "policy_denied",
            Self::Internal => "internal",
            Self::MigrationKeyInvalid => "migration_key_invalid",
            Self::MigrationKeyRequired => "migration_key_required",
            Self::MigrationKeyFileInsecure => "migration_key_file_insecure",
            Self::UnsupportedPackage => "unsupported_package",
            Self::LegacyPackageRequiresConversion => "legacy_package_requires_conversion",
            Self::UnsafeMigrationArchive => "unsafe_migration_archive",
            Self::ImportTargetNotEmpty => "import_target_not_empty",
            Self::MigrationInProgress => "migration_in_progress",
        }
    }
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("vault already initialized")]
    AlreadyInitialized,
    #[error("vault not initialized")]
    NotInitialized,
    #[error("vault is locked; run `sm unlock` first")]
    Locked,
    #[error("unlock failed: wrong password or recovery key")]
    UnlockFailed,
    #[error("secret not found: {0}")]
    NotFound(String),
    #[error("item '{0}' has expired")]
    Expired(String),
    #[error("secret already exists: {0}")]
    AlreadyExists(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("policy denied: {0}")]
    PolicyDenied(String),
    #[error("internal error: {0}")]
    Internal(String),
    #[error("migration key is invalid")]
    MigrationKeyInvalid,
    #[error("migration key file is required in non-interactive mode")]
    MigrationKeyRequired,
    #[error("migration key file is insecure")]
    MigrationKeyFileInsecure,
    #[error("unsupported migration package")]
    UnsupportedPackage,
    #[error("legacy package requires explicit convert-v1")]
    LegacyPackageRequiresConversion,
    #[error("unsafe migration archive")]
    UnsafeMigrationArchive,
    #[error("import target is not empty")]
    ImportTargetNotEmpty,
    #[error("migration is already in progress")]
    MigrationInProgress,
    #[error("{0}")]
    Other(#[from] anyhow::Error),
}

impl Error {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::AlreadyInitialized => ErrorCode::AlreadyInitialized,
            Self::NotInitialized => ErrorCode::NotInitialized,
            Self::Locked => ErrorCode::Locked,
            Self::UnlockFailed => ErrorCode::UnlockFailed,
            Self::NotFound(_) => ErrorCode::NotFound,
            Self::Expired(_) => ErrorCode::Expired,
            Self::AlreadyExists(_) => ErrorCode::AlreadyExists,
            Self::InvalidInput(_) => ErrorCode::InvalidInput,
            Self::Io(_) => ErrorCode::Io,
            Self::Crypto(_) => ErrorCode::Crypto,
            Self::PolicyDenied(_) => ErrorCode::PolicyDenied,
            Self::Internal(_) | Self::Other(_) => ErrorCode::Internal,
            Self::MigrationKeyInvalid => ErrorCode::MigrationKeyInvalid,
            Self::MigrationKeyRequired => ErrorCode::MigrationKeyRequired,
            Self::MigrationKeyFileInsecure => ErrorCode::MigrationKeyFileInsecure,
            Self::UnsupportedPackage => ErrorCode::UnsupportedPackage,
            Self::LegacyPackageRequiresConversion => ErrorCode::LegacyPackageRequiresConversion,
            Self::UnsafeMigrationArchive => ErrorCode::UnsafeMigrationArchive,
            Self::ImportTargetNotEmpty => ErrorCode::ImportTargetNotEmpty,
            Self::MigrationInProgress => ErrorCode::MigrationInProgress,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

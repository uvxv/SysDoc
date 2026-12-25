//! Error categories raised by `sysdoc-guard`.

use thiserror::Error;

/// Security, policy, token, and audit errors raised by the guard boundary.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GuardError {
    // --- Policy Denied (Exit Code 8) ---
    #[error("operation blocked by lock mode: {0}")]
    LockModeBlocked(String),

    #[error("security policy denied operation: {0}")]
    PolicyDenied(String),

    #[error("deny-zone policy violation: {0}")]
    DenyZoneViolation(String),

    #[error("unsafe mutation target: {0}")]
    UnsafeTarget(String),

    #[error("explicit user confirmation is required: {0}")]
    ConfirmationRequired(String),

    // --- Token Invalid (Exit Code 9) ---
    #[error("malformed approval token: {0}")]
    TokenMalformed(String),

    #[error("approval token signature verification failed: {0}")]
    TokenSignatureInvalid(String),

    #[error("approval token has expired: {0}")]
    TokenExpired(String),

    #[error("approval token has already been used (replay rejected): {0}")]
    TokenReplayed(String),

    #[error("manifest does not match signed approval token: {0}")]
    ManifestMismatch(String),

    // --- Audit Errors (Exit Code 10) ---
    #[error("audit log integrity verification failed: {0}")]
    AuditChainCorrupted(String),

    #[error("failed to write audit log entry: {0}")]
    AuditWriteFailed(String),

    // --- Internal / Keystore Failure (Exit Code 7) ---
    #[error("signing key store failure: {0}")]
    KeyStoreFailure(String),
}

impl From<GuardError> for sysdoc_core::CoreError {
    fn from(err: GuardError) -> Self {
        match err {
            GuardError::DenyZoneViolation(m)
            | GuardError::UnsafeTarget(m)
            | GuardError::PolicyDenied(m)
            | GuardError::LockModeBlocked(m) => Self::UnsafePath(m),
            other => Self::ProviderFailure(other.to_string()),
        }
    }
}

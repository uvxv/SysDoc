//! Documented exit codes and protocol error code mappings for SysDoc v1.

use serde::{Deserialize, Serialize};
use sysdoc_guard::GuardError;

/// Canonical process exit codes shared by `sysdoc-cli` and `python/sysdoc/engine_client.py`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitCode {
    /// Request succeeded (`status == "success"`).
    Ok = 0,
    /// Invalid CLI arguments or interactive TTY invocation without input.
    InvalidCliUsage = 2,
    /// Malformed JSON, oversized payload (> 1 MiB), or invalid request envelope.
    ProtocolParseError = 3,
    /// Unsupported `protocol_version` (only `1` is supported).
    UnsupportedVersion = 4,
    /// Unrecognized protocol `command`.
    UnknownCommand = 5,
    /// Invalid or out-of-bounds command `arguments`.
    InvalidArguments = 6,
    /// Runtime inspection or internal execution error.
    ExecutionError = 7,
    /// Phase 2 security policy, lock-mode, deny-zone, or confirmation denial.
    PolicyDenied = 8,
    /// Phase 2 approval token malformed, invalid signature, expired, replayed, or manifest mismatch.
    TokenInvalid = 9,
    /// Phase 2 audit chain corrupted or audit write failure.
    AuditError = 10,
}

impl ExitCode {
    /// Returns the numeric process exit code.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl From<ExitCode> for std::process::ExitCode {
    fn from(code: ExitCode) -> Self {
        Self::from(code.as_u8())
    }
}

/// Machine-readable Protocol v1 error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProtocolErrorCode {
    InvalidCliArgs,
    PayloadTooLarge,
    MalformedJson,
    InvalidRequest,
    UnsupportedProtocolVersion,
    UnknownCommand,
    InvalidArguments,
    ProviderError,
    InternalError,
    UnsupportedFeature,
    // Phase 2 + Phase 3 Policy Denied (Exit 8)
    LockModeBlocked,
    PolicyDenied,
    DenyZoneViolation,
    UnsafeTarget,
    ConfirmationRequired,
    // Phase 2 Token Invalid (Exit 9)
    TokenMalformed,
    TokenSignatureInvalid,
    TokenExpired,
    TokenReplayed,
    ManifestMismatch,
    // Phase 2 Audit Error (Exit 10)
    AuditChainCorrupted,
    AuditWriteFailed,
}

impl ProtocolErrorCode {
    /// Maps each protocol error code to its canonical process exit code.
    pub const fn exit_code(self) -> ExitCode {
        match self {
            Self::InvalidCliArgs => ExitCode::InvalidCliUsage,
            Self::PayloadTooLarge | Self::MalformedJson | Self::InvalidRequest => {
                ExitCode::ProtocolParseError
            }
            Self::UnsupportedProtocolVersion => ExitCode::UnsupportedVersion,
            Self::UnknownCommand => ExitCode::UnknownCommand,
            Self::InvalidArguments => ExitCode::InvalidArguments,
            Self::ProviderError | Self::InternalError | Self::UnsupportedFeature => {
                ExitCode::ExecutionError
            }
            Self::LockModeBlocked
            | Self::PolicyDenied
            | Self::DenyZoneViolation
            | Self::UnsafeTarget
            | Self::ConfirmationRequired => ExitCode::PolicyDenied,
            Self::TokenMalformed
            | Self::TokenSignatureInvalid
            | Self::TokenExpired
            | Self::TokenReplayed
            | Self::ManifestMismatch => ExitCode::TokenInvalid,
            Self::AuditChainCorrupted | Self::AuditWriteFailed => ExitCode::AuditError,
        }
    }
}

impl From<&GuardError> for ProtocolErrorCode {
    fn from(err: &GuardError) -> Self {
        match err {
            GuardError::LockModeBlocked(_) => Self::LockModeBlocked,
            GuardError::PolicyDenied(_) => Self::PolicyDenied,
            GuardError::DenyZoneViolation(_) => Self::DenyZoneViolation,
            GuardError::UnsafeTarget(_) => Self::UnsafeTarget,
            GuardError::ConfirmationRequired(_) => Self::ConfirmationRequired,
            GuardError::TokenMalformed(_) => Self::TokenMalformed,
            GuardError::TokenSignatureInvalid(_) => Self::TokenSignatureInvalid,
            GuardError::TokenExpired(_) => Self::TokenExpired,
            GuardError::TokenReplayed(_) => Self::TokenReplayed,
            GuardError::ManifestMismatch(_) => Self::ManifestMismatch,
            GuardError::AuditChainCorrupted(_) => Self::AuditChainCorrupted,
            GuardError::AuditWriteFailed(_) => Self::AuditWriteFailed,
            GuardError::KeyStoreFailure(_) => Self::InternalError,
        }
    }
}

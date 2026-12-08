//! Platform-independent domain errors for SysDoc.

use thiserror::Error;

/// Errors raised by core domain validation or inspection providers.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// Query arguments violate domain policy or bounds.
    #[error("invalid query: {0}")]
    InvalidQuery(String),

    /// An underlying platform inspection provider failed.
    #[error("inspection provider failure: {0}")]
    ProviderFailure(String),
}

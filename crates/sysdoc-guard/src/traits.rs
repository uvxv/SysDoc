//! Token-gated mutation trait boundary between `sysdoc-guard` and `sysdoc-platform`.

use serde::{Deserialize, Serialize};

use crate::error::GuardError;
use crate::token::VerifiedExecutionToken;

/// Per-item skip diagnostic emitted during safe mutation execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedMutationItem {
    pub path: String,
    pub reason: String,
}

/// Execution outcome produced by `SafeStorageMutator::apply_storage_cleanup`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageCleanupExecution {
    pub targets_attempted: u32,
    pub targets_deleted: u32,
    pub targets_skipped: u32,
    pub bytes_reclaimed: u64,
    pub post_check_verified: bool,
    pub skipped_items: Vec<SkippedMutationItem>,
}

/// Contract implemented by `sysdoc-platform` for safe, token-gated storage mutations.
///
/// Consuming `VerifiedExecutionToken` **by value** makes token reuse impossible in Rust's type system.
pub trait SafeStorageMutator: Send + Sync {
    fn apply_storage_cleanup(
        &self,
        token: VerifiedExecutionToken,
    ) -> Result<StorageCleanupExecution, GuardError>;
}

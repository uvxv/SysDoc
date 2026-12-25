//! Token-gated mutation trait boundary between `sysdoc-guard` and `sysdoc-platform`.

use serde::{Deserialize, Serialize};
use sysdoc_core::{QuarantineAction, StartupState, TuningBackend, TuningLeverKind};

use crate::error::GuardError;
use crate::startup::{BackupReceipt, VerifiedBackupSnapshot};
use crate::token::VerifiedExecutionToken;
use crate::tuning::{TuningBackupReceipt, VerifiedTuningBackupSnapshot};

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

/// Execution outcome produced by `SafeStartupMutator`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupMutationExecution {
    pub entry_id: String,
    pub name: String,
    pub location: String,
    pub previous_state: Option<StartupState>,
    pub resulting_state: StartupState,
    pub backup_id: String,
    pub backup_path: String,
    pub post_check_verified: bool,
}

/// Contract implemented by `sysdoc-platform` for backup-first, user-scoped startup mutations.
///
/// Every method consumes a sealed `VerifiedExecutionToken` **plus** a verified backup capability
/// (`BackupReceipt` or `VerifiedBackupSnapshot`) by value so OS mutations cannot proceed without
/// both cryptographic approval and verified backup state.
pub trait SafeStartupMutator: Send + Sync {
    fn apply_startup_toggle(
        &self,
        token: VerifiedExecutionToken,
        backup_receipt: BackupReceipt,
    ) -> Result<StartupMutationExecution, GuardError>;

    fn apply_startup_restore(
        &self,
        token: VerifiedExecutionToken,
        verified_backup: VerifiedBackupSnapshot,
    ) -> Result<StartupMutationExecution, GuardError>;
}

/// Execution outcome produced by `SafeTuningMutator`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuningMutationExecution {
    pub lever_id: String,
    pub kind: TuningLeverKind,
    pub backend: TuningBackend,
    pub previous_value_id: Option<String>,
    pub resulting_value_id: String,
    pub resulting_label: String,
    pub backup_id: String,
    pub backup_path: String,
    pub post_check_verified: bool,
}

/// Contract implemented by `sysdoc-platform` for backup-first, reversible tuning mutations.
///
/// Every method consumes a sealed `VerifiedExecutionToken` **plus** a verified backup capability
/// (`TuningBackupReceipt` or `VerifiedTuningBackupSnapshot`) by value.
pub trait SafeTuningMutator: Send + Sync {
    fn apply_tuning_change(
        &self,
        token: VerifiedExecutionToken,
        backup_receipt: TuningBackupReceipt,
    ) -> Result<TuningMutationExecution, GuardError>;

    fn apply_tuning_restore(
        &self,
        token: VerifiedExecutionToken,
        verified_backup: VerifiedTuningBackupSnapshot,
    ) -> Result<TuningMutationExecution, GuardError>;
}

/// Execution outcome produced by `SafeQuarantineMutator`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineMutationExecution {
    pub action: QuarantineAction,
    pub quarantine_id: String,
    pub original_path: String,
    pub vault_path: String,
    pub content_sha256: String,
    pub file_size_bytes: u64,
    pub finding_id: Option<String>,
    pub vault_verified: bool,
    pub post_check_verified: bool,
}

/// Contract implemented by `sysdoc-platform` for guarded `.sdq` quarantine vault mutations.
///
/// Consumes `VerifiedExecutionToken` by value so no quarantine, restore, or purge can run unapproved.
pub trait SafeQuarantineMutator: Send + Sync {
    fn apply_quarantine_mutation(
        &self,
        token: VerifiedExecutionToken,
    ) -> Result<QuarantineMutationExecution, GuardError>;
}

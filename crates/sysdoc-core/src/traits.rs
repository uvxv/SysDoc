//! Platform-independent provider trait implemented by OS adapters.

use crate::error::CoreError;
use crate::models::{
    CapabilitiesReport, ProcessQuery, ProcessSnapshotReport, StorageAnalyzeQuery,
    StorageAnalyzeReport, SystemInfoQuery, SystemInfoReport,
};

/// Contract implemented by OS-specific inspection backends in `sysdoc-platform`.
pub trait SystemInspectionProvider: Send + Sync {
    /// Returns engine capability and platform support metadata.
    fn capabilities(
        &self,
        engine_name: &str,
        engine_version: &str,
        protocol_version: u32,
    ) -> Result<CapabilitiesReport, CoreError>;

    /// Returns an unprivileged read-only snapshot of OS, CPU, memory, and disks.
    fn system_info(&self, query: &SystemInfoQuery) -> Result<SystemInfoReport, CoreError>;

    /// Returns an unprivileged read-only snapshot of active processes.
    fn system_processes(&self, query: &ProcessQuery) -> Result<ProcessSnapshotReport, CoreError>;
}

/// Read-only disk/directory analyzer trait implemented in `sysdoc-platform`.
pub trait StorageAnalysisProvider: Send + Sync {
    /// Analyzes disk usage under `query.path` (or user home) without mutating files.
    fn analyze_storage(
        &self,
        query: &StorageAnalyzeQuery,
    ) -> Result<StorageAnalyzeReport, CoreError>;
}

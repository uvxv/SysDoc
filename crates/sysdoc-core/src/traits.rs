//! Platform-independent provider trait implemented by OS adapters.

use std::path::{Path, PathBuf};

use crate::error::CoreError;
use crate::models::{
    CapabilitiesReport, HardwareInventoryReport, HardwarePowerStateReport, HardwareSensorsReport,
    LogsRecentQuery, LogsRecentReport, NetworkConnectionsQuery, NetworkConnectionsReport,
    NetworkInterfacesReport, PackagesListQuery, PackagesListReport, ProcessQuery,
    ProcessSnapshotReport, SecurityPostureQuery, SecurityPostureReport, ServicesListQuery,
    ServicesListReport, StartupListQuery, StartupListReport, StorageAnalyzeQuery,
    StorageAnalyzeReport, StorageTreeQuery, StorageTreeReport, SystemInfoQuery, SystemInfoReport,
    TasksListQuery, TasksListReport, TuningListReport,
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

/// Read-only cross-platform startup discovery trait implemented in `sysdoc-platform`.
pub trait StartupInspectionProvider: Send + Sync {
    /// Discovers user-scoped and system-scoped startup entries without mutating OS state.
    fn list_startup_entries(
        &self,
        query: &StartupListQuery,
    ) -> Result<StartupListReport, CoreError>;
}

/// Read-only unprivileged hardware inventory, user-space sensors, and power state trait (Phase 5A).
pub trait HardwareInspectionProvider: Send + Sync {
    /// Collects unprivileged CPU, RAM, motherboard/BIOS, GPU, and storage device inventory.
    fn hardware_inventory(&self) -> Result<HardwareInventoryReport, CoreError>;

    /// Collects unprivileged user-space temperature and fan readings (zero ring-0 drivers).
    fn hardware_sensors(&self) -> Result<HardwareSensorsReport, CoreError>;

    /// Collects unprivileged AC/battery power state, active OS power plan, battery health, and wake events.
    fn hardware_power_state(&self) -> Result<HardwarePowerStateReport, CoreError>;
}

/// Read-only bounded directory tree and opt-in 3-stage duplicate analyzer trait (Phase 5A).
pub trait StorageTreeProvider: Send + Sync {
    /// Analyzes hierarchical directory sizes and optional exact SHA-256 duplicates without mutating files.
    fn storage_tree(&self, query: &StorageTreeQuery) -> Result<StorageTreeReport, CoreError>;
}

/// Read-only unprivileged network interface and active socket visibility trait (Phase 5A).
pub trait NetworkInspectionProvider: Send + Sync {
    /// Collects network interfaces, counters, best-effort DNS/gateway, and warm session throughput deltas.
    fn network_interfaces(&self) -> Result<NetworkInterfacesReport, CoreError>;

    /// Collects unprivileged active TCP/UDP sockets, listeners, and accessible owning PIDs.
    fn network_connections(
        &self,
        query: &NetworkConnectionsQuery,
    ) -> Result<NetworkConnectionsReport, CoreError>;
}

/// Read-only unprivileged OS error, boot warning, and crash dump metadata timeline trait.
pub trait LogsInspectionProvider: Send + Sync {
    /// Collects bounded recent OS error/boot events and crash dump metadata without elevation.
    fn logs_recent(&self, query: &LogsRecentQuery) -> Result<LogsRecentReport, CoreError>;
}

/// Read-only discovery trait for reversible tuning levers (`tuning.list`).
pub trait TuningInspectionProvider: Send + Sync {
    /// Discovers unprivileged reversible tuning levers and active values without mutating OS state.
    fn list_tuning_levers(&self) -> Result<TuningListReport, CoreError>;
}

/// Read-only cross-OS services, scheduled tasks, and installed packages discovery trait.
pub trait InventoryInspectionProvider: Send + Sync {
    /// Discovers OS services read-only without mutating service configuration.
    fn list_services(&self, query: &ServicesListQuery) -> Result<ServicesListReport, CoreError>;

    /// Discovers OS scheduled tasks/timers/cron jobs read-only.
    fn list_tasks(&self, query: &TasksListQuery) -> Result<TasksListReport, CoreError>;

    /// Discovers installed software packages read-only without invoking network package searches.
    fn list_packages(&self, query: &PackagesListQuery) -> Result<PackagesListReport, CoreError>;
}

/// Read-only Tier 1 OS defense posture and startup/task binary hygiene discovery trait.
pub trait SecurityPostureProvider: Send + Sync {
    /// Collects unprivileged AV/MAC/encryption/firewall/reboot posture and binary hygiene anomalies.
    fn security_posture(
        &self,
        query: &SecurityPostureQuery,
    ) -> Result<SecurityPostureReport, CoreError>;
}

/// OS-agnostic read-only filesystem safety probe injected into `sysdoc-scanner`.
///
/// Implemented in `sysdoc-platform` so `sysdoc-scanner` stays 100% free of `#[cfg(target_os)]`,
/// `MetadataExt`, `sysdoc-guard`, and `sysdoc-platform`.
pub trait PathSafetyProbe: Send + Sync {
    /// Returns true if `path` itself is a symlink or OS reparse point (NTFS junction/mount point) without following it.
    fn is_symlink_or_reparse_point(&self, path: &Path) -> Result<bool, std::io::Error>;

    /// Validates that `path` contains no unsafe traversal or leaf symlink/reparse traps and returns a normalized path.
    fn validate_safe_input_path(&self, path: &Path) -> Result<PathBuf, CoreError>;
}

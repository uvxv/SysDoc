//! Platform-independent domain models for SysDoc.

use crate::policy::DEFAULT_PROCESS_LIMIT;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// Explains why an optional or platform-specific field is serialized as `null`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvailabilityNote {
    pub field: String,
    pub reason: String,
}

/// Identifies the host operating system and architecture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformDescriptor {
    pub os: String,
    pub arch: String,
    pub family: String,
}

/// Feature flags advertised by the engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureFlags {
    pub system_info: bool,
    pub system_processes: bool,
    pub serve_mode: bool,
    #[serde(default)]
    pub guard_foundation: bool,
    #[serde(default)]
    pub storage_analyze: bool,
    #[serde(default)]
    pub storage_clean: bool,
    #[serde(default)]
    pub audit_chain: bool,
    #[serde(default)]
    pub startup_inspection: bool,
    #[serde(default)]
    pub startup_management: bool,
    #[serde(default)]
    pub hardware_telemetry: bool,
    #[serde(default)]
    pub storage_tree: bool,
    #[serde(default)]
    pub network_visibility: bool,
    #[serde(default)]
    pub logs_inspection: bool,
    #[serde(default)]
    pub user_deny_zones: bool,
    #[serde(default)]
    pub dev_bloat_cleanup: bool,
    #[serde(default)]
    pub tuning_management: bool,
    #[serde(default)]
    pub inventory_inspection: bool,
    #[serde(default)]
    pub security_posture: bool,
    #[serde(default)]
    pub yara_scan: bool,
    #[serde(default)]
    pub quarantine_management: bool,
}

/// Response payload for the `capabilities` command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitiesReport {
    pub engine_name: String,
    pub engine_version: String,
    pub protocol_version: u32,
    pub supported_protocol_versions: Vec<u32>,
    pub platform: PlatformDescriptor,
    pub execution_modes: Vec<String>,
    pub supported_commands: Vec<String>,
    pub feature_flags: FeatureFlags,
    pub requires_elevation: bool,
}

/// Runtime container / WSL environment hints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentHints {
    pub is_wsl: Option<bool>,
    pub is_container: Option<bool>,
}

/// Operating system metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsSummary {
    pub name: Option<String>,
    pub os_version: Option<String>,
    pub long_os_version: Option<String>,
    pub kernel_version: Option<String>,
    pub hostname: Option<String>,
    pub arch: String,
    pub uptime_seconds: u64,
    pub boot_time_epoch_seconds: u64,
    pub environment: EnvironmentHints,
}

/// Unix-style 1/5/15-minute load averages (`null` on Windows).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadAverage {
    pub one_min: f64,
    pub five_min: f64,
    pub fifteen_min: f64,
}

/// CPU identification and utilization summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CpuSummary {
    pub brand: Option<String>,
    pub vendor_id: Option<String>,
    pub physical_core_count: Option<u32>,
    pub logical_core_count: u32,
    pub frequency_mhz: Option<u64>,
    pub global_usage_percent: Option<f32>,
    pub load_average: Option<LoadAverage>,
}

/// Physical and swap memory summary in explicit bytes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemorySummary {
    pub total_bytes: u64,
    pub available_bytes: Option<u64>,
    pub used_bytes: u64,
    pub usage_percent: Option<f32>,
    pub total_swap_bytes: u64,
    pub used_swap_bytes: u64,
}

/// Mounted filesystem / disk volume summary in explicit bytes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskSummary {
    pub name: String,
    pub mount_point: String,
    pub file_system: Option<String>,
    pub kind: String,
    pub is_removable: bool,
    pub is_read_only: bool,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
    pub usage_percent: Option<f32>,
}

/// Query options for `system.info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemInfoQuery {
    pub sample_cpu_usage: bool,
}

impl Default for SystemInfoQuery {
    fn default() -> Self {
        Self {
            sample_cpu_usage: true,
        }
    }
}

/// Response payload for `system.info`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemInfoReport {
    pub os: OsSummary,
    pub cpu: CpuSummary,
    pub memory: MemorySummary,
    pub disks: Vec<DiskSummary>,
    pub availability: Vec<AvailabilityNote>,
}

/// Supported sorting strategies for `system.processes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProcessSortField {
    #[default]
    MemoryDesc,
    CpuDesc,
    PidAsc,
    NameAsc,
}

/// Query options for `system.processes`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessQuery {
    pub limit: u32,
    pub sort_by: ProcessSortField,
    pub name_contains: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub min_cpu_percent: Option<f32>,
    #[serde(default)]
    pub min_memory_bytes: Option<u64>,
    pub sample_cpu_usage: bool,
}

impl Default for ProcessQuery {
    fn default() -> Self {
        Self {
            limit: DEFAULT_PROCESS_LIMIT,
            sort_by: ProcessSortField::MemoryDesc,
            name_contains: None,
            status: None,
            min_cpu_percent: None,
            min_memory_bytes: None,
            sample_cpu_usage: true,
        }
    }
}

/// Read-only snapshot of a single OS process.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessSummary {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub name: String,
    pub status: String,
    pub cpu_usage_percent: Option<f32>,
    pub memory_rss_bytes: u64,
    pub memory_virtual_bytes: u64,
    pub run_time_seconds: u64,
    pub start_time_epoch_seconds: Option<u64>,
    pub exe_path: Option<String>,
    pub cwd: Option<String>,
    pub user_id: Option<String>,
    pub disk_read_bytes: Option<u64>,
    pub disk_written_bytes: Option<u64>,
    pub access_restricted: bool,
}

/// Response payload for `system.processes`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessSnapshotReport {
    pub total_process_count: u32,
    pub matched_process_count: u32,
    pub returned_process_count: u32,
    pub processes: Vec<ProcessSummary>,
    pub availability: Vec<AvailabilityNote>,
}

/// Query options for `storage.analyze`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageAnalyzeQuery {
    pub path: Option<String>,
    pub max_depth: u32,
    pub top_n: u32,
    pub max_entries: u32,
    #[serde(default)]
    pub profile: Option<String>,
}

/// Matched reproducible developer bloat artifact directory discovered during profile scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BloatArtifactEntry {
    pub path: String,
    pub category: String,
    pub artifact_kind: String,
    pub verification_marker: Option<String>,
    pub size_bytes: u64,
    pub file_count: u64,
}

/// Directory size subtotal recorded during `storage.analyze`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryUsageEntry {
    pub path: String,
    pub size_bytes: u64,
    pub file_count: u64,
}

/// Largest file entry recorded during `storage.analyze`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileUsageEntry {
    pub path: String,
    pub size_bytes: u64,
}

/// Response payload for `storage.analyze`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageAnalyzeReport {
    pub root_path: String,
    pub total_bytes: u64,
    pub total_files: u64,
    pub total_directories: u64,
    pub total_symlinks_skipped: u64,
    pub permission_denied_count: u64,
    pub other_error_count: u64,
    pub truncated: bool,
    pub truncation_reasons: Vec<String>,
    pub largest_directories: Vec<DirectoryUsageEntry>,
    pub largest_files: Vec<FileUsageEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_artifacts: Vec<BloatArtifactEntry>,
}

/// Query options for `storage.preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoragePreviewQuery {
    pub categories: Option<Vec<String>>,
    pub min_age_seconds: u64,
    pub max_candidates: u32,
    pub ttl_seconds: u64,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub root_path: Option<String>,
}

/// Per-category rollup inside `storage.preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryPreviewSummary {
    pub category: String,
    pub candidate_count: u32,
    pub estimated_reclaimable_bytes: u64,
}

/// Skipped entry counts inside `storage.preview`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedPreviewCounts {
    pub total_skipped: u64,
    pub permission_denied: u64,
    pub symlink_skipped: u64,
    pub in_use_or_recent: u64,
    pub deny_zone: u64,
}

/// Candidate entry discovered by `storage.preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewCandidateEntry {
    pub path: String,
    pub allowlist_root: String,
    pub category: String,
    pub kind: String,
    pub size_bytes: u64,
    pub modified_epoch_ms: u64,
    pub reason: String,
}

/// Response payload for `storage.preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoragePreviewReport {
    pub lock_mode: String,
    pub lock_mode_allows_apply: bool,
    pub custom_clean_roots_active: bool,
    pub total_candidates: u32,
    pub estimated_reclaimable_bytes: u64,
    pub truncated: bool,
    pub categories: Vec<CategoryPreviewSummary>,
    pub candidates: Vec<PreviewCandidateEntry>,
    pub skipped: SkippedPreviewCounts,
    pub approval_token: String,
    pub token_id: String,
    pub manifest_sha256: String,
    pub issued_at_epoch_ms: u64,
    pub expires_at_epoch_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_artifacts: Vec<BloatArtifactEntry>,
}

/// Per-item skip entry inside `storage.apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedApplyItem {
    pub path: String,
    pub reason: String,
}

/// Response payload for `storage.apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageApplyReport {
    pub lock_mode: String,
    pub custom_clean_roots_active: bool,
    pub token_id: String,
    pub manifest_sha256: String,
    pub status: String,
    pub targets_attempted: u32,
    pub targets_deleted: u32,
    pub targets_skipped: u32,
    pub bytes_reclaimed: u64,
    pub post_check_verified: bool,
    pub skipped_items: Vec<SkippedApplyItem>,
    pub audit_sequence: u64,
    pub audit_entry_hash: String,
}

/// Ownership and privilege scope of a discovered startup entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupScope {
    User,
    System,
}

impl StartupScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::System => "system",
        }
    }
}

/// Effective enabled/disabled lifecycle state of a startup entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupState {
    Enabled,
    Disabled,
    Unknown,
}

impl StartupState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Unknown => "unknown",
        }
    }
}

/// OS-specific or sandbox mechanism backing a startup entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupKind {
    WindowsRegistryRun,
    WindowsRegistryRunOnce,
    WindowsStartupFolder,
    WindowsScheduledTask,
    LinuxXdgAutostart,
    LinuxSystemdUserUnit,
    LinuxSystemdSystemUnit,
    MacosLaunchAgent,
    MacosLaunchDaemon,
}

impl StartupKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WindowsRegistryRun => "windows_registry_run",
            Self::WindowsRegistryRunOnce => "windows_registry_run_once",
            Self::WindowsStartupFolder => "windows_startup_folder",
            Self::WindowsScheduledTask => "windows_scheduled_task",
            Self::LinuxXdgAutostart => "linux_xdg_autostart",
            Self::LinuxSystemdUserUnit => "linux_systemd_user_unit",
            Self::LinuxSystemdSystemUnit => "linux_systemd_system_unit",
            Self::MacosLaunchAgent => "macos_launch_agent",
            Self::MacosLaunchDaemon => "macos_launch_daemon",
        }
    }
}

/// Supported user-scoped startup mutation actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupAction {
    Disable,
    Enable,
    Restore,
}

impl StartupAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disable => "disable",
            Self::Enable => "enable",
            Self::Restore => "restore",
        }
    }

    pub const fn operation_name(self) -> &'static str {
        match self {
            Self::Disable => "startup.disable",
            Self::Enable => "startup.enable",
            Self::Restore => "startup.restore",
        }
    }
}

/// Platform-independent representation of a discovered OS or sandbox startup entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupEntry {
    pub entry_id: String,
    pub name: String,
    pub scope: StartupScope,
    pub kind: StartupKind,
    pub state: StartupState,
    pub command: Option<String>,
    pub location: String,
    pub modifiable: bool,
    pub unmodifiable_reason: Option<String>,
    pub source_description: String,
    pub effect_summary: String,
    pub content_sha256: String,
}

/// Filter options for `startup.list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupListQuery {
    pub scope: Option<StartupScope>,
    pub state: Option<StartupState>,
    pub modifiable_only: bool,
}

/// Response payload for `startup.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupListReport {
    pub sandbox_active: bool,
    pub total_count: u32,
    pub returned_count: u32,
    pub modifiable_count: u32,
    pub entries: Vec<StartupEntry>,
    pub availability_notes: Vec<AvailabilityNote>,
}

/// Query options for `startup.preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupPreviewQuery {
    pub action: StartupAction,
    pub entry_id: Option<String>,
    pub backup_id: Option<String>,
    pub ttl_seconds: u64,
}

/// Response payload for `startup.preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupPreviewReport {
    pub action: StartupAction,
    pub lock_mode: String,
    pub lock_mode_allows_apply: bool,
    pub sandbox_active: bool,
    pub entry_id: String,
    pub name: String,
    pub scope: StartupScope,
    pub kind: StartupKind,
    pub location: String,
    pub current_state: Option<StartupState>,
    pub proposed_state: StartupState,
    pub backup_id: Option<String>,
    pub will_create_backup: bool,
    pub diff_summary: String,
    pub approval_token: String,
    pub token_id: String,
    pub manifest_sha256: String,
    pub issued_at_epoch_ms: u64,
    pub expires_at_epoch_ms: u64,
}

/// Response payload for `startup.apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupApplyReport {
    pub action: StartupAction,
    pub lock_mode: String,
    pub sandbox_active: bool,
    pub token_id: String,
    pub manifest_sha256: String,
    pub entry_id: String,
    pub name: String,
    pub location: String,
    pub previous_state: Option<StartupState>,
    pub resulting_state: StartupState,
    pub backup_id: String,
    pub backup_path: String,
    pub backup_verified: bool,
    pub post_check_verified: bool,
    pub status: String,
    pub audit_sequence: u64,
    pub audit_entry_hash: String,
}

/// Query options for `startup.backups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupBackupsQuery {
    pub limit: u32,
    pub entry_id: Option<String>,
}

/// Single verified or flagged backup entry returned by `startup.backups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupBackupItem {
    pub backup_id: String,
    pub created_epoch_ms: u64,
    pub entry_id: String,
    pub name: String,
    pub scope: StartupScope,
    pub kind: StartupKind,
    pub location: String,
    pub original_state: StartupState,
    pub payload_sha256: String,
    pub snapshot_hmac_sha256: String,
    pub checksum_valid: bool,
    pub corrupt_reason: Option<String>,
}

/// Response payload for `startup.backups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupBackupsReport {
    pub backups_dir: String,
    pub total_backups: u32,
    pub returned_backups: u32,
    pub backups: Vec<StartupBackupItem>,
}

// --- Phase 5A Read-Only Hardware Telemetry, Disk Tree & Network Visibility Models ---

/// Unprivileged CPU topology and identification inventory (`hardware.inventory`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareCpuInventory {
    pub brand: Option<String>,
    pub vendor_id: Option<String>,
    pub arch: String,
    pub physical_core_count: Option<u32>,
    pub logical_core_count: u32,
    pub base_frequency_mhz: Option<u64>,
}

/// Physical RAM and best-effort DIMM slot summary (`hardware.inventory`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareMemoryInventory {
    pub total_bytes: u64,
    pub total_swap_bytes: u64,
    pub populated_slots: Option<u32>,
    pub total_slots: Option<u32>,
    pub memory_type: Option<String>,
    pub speed_mts: Option<u32>,
}

/// System, motherboard, and firmware/BIOS identification (`hardware.inventory`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareBoardInventory {
    pub system_vendor: Option<String>,
    pub product_name: Option<String>,
    pub product_version: Option<String>,
    pub board_vendor: Option<String>,
    pub board_name: Option<String>,
    pub board_version: Option<String>,
    pub bios_version: Option<String>,
}

/// Best-effort unprivileged GPU adapter summary (`hardware.inventory`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareGpuEntry {
    pub name: String,
    pub vendor: Option<String>,
    pub pci_address: Option<String>,
    pub vram_bytes: Option<u64>,
    pub driver_version: Option<String>,
}

/// Storage device / volume hardware summary (`hardware.inventory`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareStorageDeviceEntry {
    pub name: String,
    pub mount_point: String,
    pub model: Option<String>,
    pub kind: String,
    pub file_system: Option<String>,
    pub capacity_bytes: u64,
    pub available_bytes: u64,
    pub is_removable: bool,
    pub is_read_only: bool,
}

/// Response payload for `hardware.inventory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareInventoryReport {
    pub cpu: HardwareCpuInventory,
    pub memory: HardwareMemoryInventory,
    pub board: HardwareBoardInventory,
    pub gpus: Vec<HardwareGpuEntry>,
    pub storage_devices: Vec<HardwareStorageDeviceEntry>,
    pub availability_notes: Vec<AvailabilityNote>,
}

/// User-space hardware sensor reading (`hardware.sensors`; zero ring-0 drivers).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SensorReading {
    pub label: String,
    pub category: String,
    pub temperature_celsius: Option<f32>,
    pub max_celsius: Option<f32>,
    pub critical_celsius: Option<f32>,
    pub rpm: Option<u32>,
    pub source: String,
}

/// Response payload for `hardware.sensors`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardwareSensorsReport {
    pub readings: Vec<SensorReading>,
    pub availability_notes: Vec<AvailabilityNote>,
}

/// Host power supply source (`hardware.power_state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerSource {
    Ac,
    Battery,
    Unknown,
}

impl PowerSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ac => "ac",
            Self::Battery => "battery",
            Self::Unknown => "unknown",
        }
    }
}

/// Laptop battery charge, health, wear, and runtime estimate (`hardware.power_state`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatteryHealthEntry {
    pub name: String,
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub state: String,
    pub charge_percent: Option<f32>,
    pub design_capacity_mwh: Option<u64>,
    pub full_charge_capacity_mwh: Option<u64>,
    pub current_energy_mwh: Option<u64>,
    pub wear_percent: Option<f32>,
    pub cycle_count: Option<u32>,
    pub time_to_empty_seconds: Option<u64>,
    pub time_to_full_seconds: Option<u64>,
}

/// Best-effort recent OS wake or resume event (`hardware.power_state`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeEventEntry {
    pub timestamp: Option<String>,
    pub wake_type: Option<String>,
    pub reason: String,
    pub source: String,
}

/// Response payload for `hardware.power_state`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardwarePowerStateReport {
    pub power_source: PowerSource,
    pub active_power_plan: Option<String>,
    pub batteries: Vec<BatteryHealthEntry>,
    pub recent_wake_events: Vec<WakeEventEntry>,
    pub availability_notes: Vec<AvailabilityNote>,
}

/// Query options for `storage.tree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageTreeQuery {
    pub path: Option<String>,
    pub max_depth: u32,
    pub top_dirs: u32,
    pub top_files: u32,
    pub max_entries: u32,
    pub find_duplicates: bool,
    pub min_duplicate_bytes: u64,
    pub max_duplicate_groups: u32,
}

impl Default for StorageTreeQuery {
    fn default() -> Self {
        use crate::policy::{
            DEFAULT_MAX_DUPLICATE_GROUPS, DEFAULT_MIN_DUPLICATE_BYTES, DEFAULT_TREE_MAX_DEPTH,
            DEFAULT_TREE_MAX_ENTRIES, DEFAULT_TREE_TOP_DIRS, DEFAULT_TREE_TOP_FILES,
        };
        Self {
            path: None,
            max_depth: DEFAULT_TREE_MAX_DEPTH,
            top_dirs: DEFAULT_TREE_TOP_DIRS,
            top_files: DEFAULT_TREE_TOP_FILES,
            max_entries: DEFAULT_TREE_MAX_ENTRIES,
            find_duplicates: false,
            min_duplicate_bytes: DEFAULT_MIN_DUPLICATE_BYTES,
            max_duplicate_groups: DEFAULT_MAX_DUPLICATE_GROUPS,
        }
    }
}

/// Bounded hierarchical directory tree node inside `storage.tree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageTreeNode {
    pub name: String,
    pub path: String,
    pub depth: u32,
    pub size_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub children: Vec<StorageTreeNode>,
}

/// Verified exact SHA-256 duplicate file group discovered by `storage.tree` (read-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateFileGroup {
    pub sha256: String,
    pub file_size_bytes: u64,
    pub reclaimable_bytes: u64,
    pub paths: Vec<String>,
}

/// Response payload for `storage.tree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageTreeReport {
    pub root_path: String,
    pub max_depth: u32,
    pub walked_entries: u64,
    pub total_bytes: u64,
    pub total_files: u64,
    pub total_directories: u64,
    pub skipped_symlinks: u64,
    pub skipped_permission_denied: u64,
    pub other_error_count: u64,
    pub truncated: bool,
    pub max_entries_reached: bool,
    pub truncation_reasons: Vec<String>,
    pub tree: StorageTreeNode,
    pub top_directories: Vec<DirectoryUsageEntry>,
    pub top_files: Vec<FileUsageEntry>,
    pub duplicate_scan_enabled: bool,
    pub total_duplicate_reclaimable_bytes: u64,
    pub duplicate_hash_errors: u64,
    pub duplicate_groups: Vec<DuplicateFileGroup>,
}

/// Read-only network interface inventory and throughput entry (`network.interfaces`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkInterfaceEntry {
    pub name: String,
    pub is_up: bool,
    pub operational_state: String,
    pub interface_type: String,
    pub mac_address: Option<String>,
    pub mtu: Option<u64>,
    pub ipv4_addresses: Vec<String>,
    pub ipv6_addresses: Vec<String>,
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
    pub rx_packets_total: u64,
    pub tx_packets_total: u64,
    pub rx_bytes_per_sec: Option<f64>,
    pub tx_bytes_per_sec: Option<f64>,
    pub link_speed_mbps: Option<u64>,
    pub wifi_ssid: Option<String>,
    pub wifi_link_speed_mbps: Option<u64>,
}

/// Response payload for `network.interfaces`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkInterfacesReport {
    pub interfaces: Vec<NetworkInterfaceEntry>,
    pub dns_servers: Vec<String>,
    pub default_gateway: Option<String>,
    pub warm_throughput_sampled: bool,
    pub availability_notes: Vec<AvailabilityNote>,
}

/// Transport protocol for `network.connections`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SocketProtocol {
    Tcp,
    Udp,
}

impl SocketProtocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// Validated filter options for `network.connections`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConnectionsQuery {
    pub protocol: Option<SocketProtocol>,
    pub listening_only: bool,
    pub port: Option<u16>,
    pub pid: Option<u32>,
    pub limit: u32,
}

impl Default for NetworkConnectionsQuery {
    fn default() -> Self {
        Self {
            protocol: None,
            listening_only: false,
            port: None,
            pid: None,
            limit: crate::policy::DEFAULT_CONNECTIONS_LIMIT,
        }
    }
}

/// Unprivileged active TCP/UDP socket or listener (`network.connections`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConnectionEntry {
    pub protocol: SocketProtocol,
    pub ip_version: u8,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: Option<String>,
    pub remote_port: Option<u16>,
    pub state: String,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
}

/// Response payload for `network.connections`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConnectionsReport {
    pub total_connection_count: u32,
    pub matched_connection_count: u32,
    pub returned_connection_count: u32,
    pub connections: Vec<NetworkConnectionEntry>,
    pub availability_notes: Vec<AvailabilityNote>,
}

/// Returns `true` when `conn` is a TCP listener (`state == "listen"`) or an unbound UDP socket (`remote_port == None`).
pub fn connection_is_listening(conn: &NetworkConnectionEntry) -> bool {
    match conn.protocol {
        SocketProtocol::Tcp => conn.state == "listen",
        SocketProtocol::Udp => conn.remote_port.is_none(),
    }
}

/// Deterministically filters, sorts, and bounds `network.connections` results across all OSes.
pub fn filter_sort_and_count_connections(
    mut connections: Vec<NetworkConnectionEntry>,
    query: &NetworkConnectionsQuery,
) -> (Vec<NetworkConnectionEntry>, u32) {
    if let Some(proto) = query.protocol {
        connections.retain(|c| c.protocol == proto);
    }
    if query.listening_only {
        connections.retain(connection_is_listening);
    }
    if let Some(port) = query.port {
        connections.retain(|c| c.local_port == port || c.remote_port == Some(port));
    }
    if let Some(pid) = query.pid {
        connections.retain(|c| c.pid == Some(pid));
    }

    let matched_count = connections.len() as u32;
    connections.sort_by(|a, b| {
        let a_listen = connection_is_listening(a);
        let b_listen = connection_is_listening(b);
        b_listen
            .cmp(&a_listen)
            .then_with(|| a.protocol.cmp(&b.protocol))
            .then_with(|| a.local_port.cmp(&b.local_port))
            .then_with(|| a.local_addr.cmp(&b.local_addr))
            .then_with(|| a.remote_port.cmp(&b.remote_port))
            .then_with(|| a.remote_addr.cmp(&b.remote_addr))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    connections.truncate(query.limit as usize);
    (connections, matched_count)
}

/// Computes a percentage rounded to two decimal places when `total > 0`.
pub fn compute_usage_percent(used: u64, total: u64) -> Option<f32> {
    if total == 0 {
        return None;
    }
    let ratio = (used as f64 / total as f64) * 100.0;
    let rounded = (ratio * 100.0).round() / 100.0;
    Some(rounded.clamp(0.0, 100.0) as f32)
}

/// Filters, sorts, and limits process snapshots deterministically, returning `(returned, matched_count)`.
pub fn filter_sort_and_count_processes(
    mut processes: Vec<ProcessSummary>,
    query: &ProcessQuery,
) -> (Vec<ProcessSummary>, u32) {
    if let Some(needle) = query
        .name_contains
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let needle_lower = needle.to_lowercase();
        processes.retain(|proc_item| proc_item.name.to_lowercase().contains(&needle_lower));
    }

    if let Some(status_filter) = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let normalized_filter = status_filter.to_ascii_lowercase();
        processes.retain(|proc_item| process_status_matches(&proc_item.status, &normalized_filter));
    }

    if let Some(min_cpu) = query.min_cpu_percent {
        processes.retain(|proc_item| {
            proc_item
                .cpu_usage_percent
                .is_some_and(|cpu| cpu >= min_cpu)
        });
    }

    if let Some(min_mem) = query.min_memory_bytes {
        processes.retain(|proc_item| proc_item.memory_rss_bytes >= min_mem);
    }

    let matched_count = processes.len() as u32;
    processes.sort_by(|a, b| compare_processes(a, b, query.sort_by));
    processes.truncate(query.limit as usize);
    (processes, matched_count)
}

/// Filters, sorts, and limits process snapshots deterministically.
pub fn filter_and_sort_processes(
    processes: Vec<ProcessSummary>,
    query: &ProcessQuery,
) -> Vec<ProcessSummary> {
    filter_sort_and_count_processes(processes, query).0
}

/// Matches a normalized `ProcessSummary::status` against a lowercase filter token or alias.
pub fn process_status_matches(actual_status: &str, normalized_filter: &str) -> bool {
    let actual = actual_status.trim().to_ascii_lowercase();
    match normalized_filter {
        "running" | "run" => actual == "run" || actual == "running",
        "sleeping" | "sleep" => actual == "sleep" || actual == "disk_sleep" || actual == "sleeping",
        "stopped" | "stop" => actual == "stop" || actual == "suspended" || actual == "stopped",
        other => actual == other,
    }
}

fn compare_processes(
    a: &ProcessSummary,
    b: &ProcessSummary,
    sort_by: ProcessSortField,
) -> Ordering {
    let primary = match sort_by {
        ProcessSortField::MemoryDesc => b.memory_rss_bytes.cmp(&a.memory_rss_bytes),
        ProcessSortField::CpuDesc => {
            let a_cpu = a.cpu_usage_percent.unwrap_or(-1.0);
            let b_cpu = b.cpu_usage_percent.unwrap_or(-1.0);
            b_cpu.total_cmp(&a_cpu)
        }
        ProcessSortField::PidAsc => a.pid.cmp(&b.pid),
        ProcessSortField::NameAsc => {
            let a_name = a.name.to_lowercase();
            let b_name = b.name.to_lowercase();
            a_name.cmp(&b_name).then_with(|| a.name.cmp(&b.name))
        }
    };

    primary.then_with(|| a.pid.cmp(&b.pid))
}

// --- Read-Only Crash & Boot Timeline Models (`logs.recent`) ---

/// Minimum severity threshold accepted by `logs.recent`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogSeverityFilter {
    Critical,
    #[default]
    Error,
    Warning,
    All,
}

impl LogSeverityFilter {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::Error => "error",
            Self::Warning => "warning",
            Self::All => "all",
        }
    }

    pub fn from_filter_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "critical" => Some(Self::Critical),
            "error" => Some(Self::Error),
            "warning" => Some(Self::Warning),
            "all" => Some(Self::All),
            _ => None,
        }
    }

    pub fn matches_event_severity(self, event_severity: &str) -> bool {
        let normalized = event_severity.trim().to_ascii_lowercase();
        match self {
            Self::Critical => normalized == "critical",
            Self::Error => matches!(normalized.as_str(), "critical" | "error"),
            Self::Warning => matches!(normalized.as_str(), "critical" | "error" | "warning"),
            Self::All => true,
        }
    }
}

/// High-level diagnostic category for a `logs.recent` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogEventCategory {
    OsError,
    BootWarning,
    CrashDump,
}

impl LogEventCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OsError => "os_error",
            Self::BootWarning => "boot_warning",
            Self::CrashDump => "crash_dump",
        }
    }
}

/// Query options for `logs.recent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogsRecentQuery {
    pub limit: u32,
    pub since_hours: u32,
    pub severity: LogSeverityFilter,
    pub include_crash_dumps: bool,
}

impl Default for LogsRecentQuery {
    fn default() -> Self {
        use crate::policy::{DEFAULT_LOGS_RECENT_LIMIT, DEFAULT_LOGS_SINCE_HOURS};
        Self {
            limit: DEFAULT_LOGS_RECENT_LIMIT,
            since_hours: DEFAULT_LOGS_SINCE_HOURS,
            severity: LogSeverityFilter::Error,
            include_crash_dumps: true,
        }
    }
}

/// Normalized read-only OS error, boot anomaly, or crash dump metadata entry (`logs.recent`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEventEntry {
    pub timestamp_epoch_ms: u64,
    pub timestamp_iso: String,
    pub severity: String,
    pub source: String,
    pub event_id: Option<String>,
    pub category: LogEventCategory,
    pub summary: String,
    pub details: Option<String>,
    pub artifact_path: Option<String>,
}

/// Response payload for `logs.recent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogsRecentReport {
    pub sandbox_active: bool,
    pub since_hours: u32,
    pub cutoff_epoch_ms: u64,
    pub severity_filter: LogSeverityFilter,
    pub include_crash_dumps: bool,
    pub total_matched_count: u32,
    pub returned_count: u32,
    pub events: Vec<LogEventEntry>,
    pub availability_notes: Vec<AvailabilityNote>,
}

/// Filters, deduplicates, sorts newest-first, and bounds `LogEventEntry` items deterministically.
pub fn filter_sort_and_count_log_events(
    entries: Vec<LogEventEntry>,
    query: &LogsRecentQuery,
    cutoff_epoch_ms: u64,
) -> (Vec<LogEventEntry>, u32) {
    let mut filtered: Vec<LogEventEntry> = entries
        .into_iter()
        .filter(|e| {
            if e.timestamp_epoch_ms < cutoff_epoch_ms {
                return false;
            }
            if !query.include_crash_dumps && e.category == LogEventCategory::CrashDump {
                return false;
            }
            query.severity.matches_event_severity(&e.severity)
        })
        .collect();

    filtered.sort_by(|a, b| {
        b.timestamp_epoch_ms
            .cmp(&a.timestamp_epoch_ms)
            .then_with(|| a.category.as_str().cmp(b.category.as_str()))
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.event_id.cmp(&b.event_id))
            .then_with(|| a.summary.cmp(&b.summary))
            .then_with(|| a.artifact_path.cmp(&b.artifact_path))
    });

    filtered.dedup_by(|a, b| {
        a.timestamp_epoch_ms == b.timestamp_epoch_ms
            && a.category == b.category
            && a.source == b.source
            && a.event_id == b.event_id
            && a.summary == b.summary
            && a.artifact_path == b.artifact_path
    });

    let matched_count = filtered.len() as u32;
    filtered.truncate(query.limit as usize);
    (filtered, matched_count)
}

// --- Developer Bloat Cleanup Profiles & Guarded Reversible Tuning Models ---

/// Pre-scoped developer bloat cleanup profiles routed strictly through `DenyZonePolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum BloatProfile {
    #[serde(rename = "dev-node")]
    DevNode,
    #[serde(rename = "dev-rust")]
    DevRust,
    #[serde(rename = "dev-python")]
    DevPython,
    #[serde(rename = "dev-caches")]
    DevCaches,
    #[serde(rename = "dev-all")]
    DevAll,
}

impl BloatProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DevNode => "dev-node",
            Self::DevRust => "dev-rust",
            Self::DevPython => "dev-python",
            Self::DevCaches => "dev-caches",
            Self::DevAll => "dev-all",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dev-node" => Some(Self::DevNode),
            "dev-rust" => Some(Self::DevRust),
            "dev-python" => Some(Self::DevPython),
            "dev-caches" => Some(Self::DevCaches),
            "dev-all" => Some(Self::DevAll),
            _ => None,
        }
    }

    /// Returns true if this profile operates inside an explicit validated workspace `root_path`.
    pub const fn requires_workspace_root(self) -> bool {
        !matches!(self, Self::DevCaches)
    }

    /// Returns true if `category` is permitted inside a manifest signed for this bloat profile.
    pub fn allows_category(self, category: &str) -> bool {
        match self {
            Self::DevNode => category == "dev_node",
            Self::DevRust => category == "dev_rust",
            Self::DevPython => category == "dev_python",
            Self::DevCaches => category == "dev_cache",
            Self::DevAll => matches!(category, "dev_node" | "dev_rust" | "dev_python"),
        }
    }
}

/// Supported reversible tuning lever domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TuningLeverKind {
    PowerPlan,
}

impl TuningLeverKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PowerPlan => "power_plan",
        }
    }
}

/// Underlying OS or sandbox backend servicing a reversible tuning lever.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TuningBackend {
    WindowsPowercfg,
    LinuxPowerProfilesCtl,
    MacosPmsetReadOnly,
    Sandbox,
}

impl TuningBackend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WindowsPowercfg => "windows_powercfg",
            Self::LinuxPowerProfilesCtl => "linux_powerprofilesctl",
            Self::MacosPmsetReadOnly => "macos_pmset_readonly",
            Self::Sandbox => "sandbox",
        }
    }
}

/// Supported guarded reversible tuning actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TuningAction {
    Apply,
    Restore,
}

impl TuningAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Apply => "apply",
            Self::Restore => "restore",
        }
    }

    pub const fn operation_name(self) -> &'static str {
        match self {
            Self::Apply => "tuning.apply",
            Self::Restore => "tuning.restore",
        }
    }
}

/// Discrete allowlisted target value for a reversible tuning lever.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuningOptionEntry {
    pub value_id: String,
    pub label: String,
    pub is_active: bool,
}

/// Read-only inspection descriptor of a reversible OS or sandbox tuning lever (`tuning.list`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuningLeverEntry {
    pub lever_id: String,
    pub kind: TuningLeverKind,
    pub backend: TuningBackend,
    pub title: String,
    pub current_value_id: Option<String>,
    pub current_label: Option<String>,
    pub options: Vec<TuningOptionEntry>,
    pub modifiable: bool,
    pub unmodifiable_reason: Option<String>,
    pub requires_lock_mode: String,
    pub state_sha256: String,
}

/// Response payload for `tuning.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuningListReport {
    pub sandbox_active: bool,
    pub lock_mode: String,
    pub lock_mode_allows_apply: bool,
    pub total_count: u32,
    pub modifiable_count: u32,
    pub levers: Vec<TuningLeverEntry>,
    pub availability_notes: Vec<AvailabilityNote>,
}

/// Query options for `tuning.preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuningPreviewQuery {
    pub action: TuningAction,
    pub lever_id: Option<String>,
    pub target_value_id: Option<String>,
    pub backup_id: Option<String>,
    pub ttl_seconds: u64,
}

/// Response payload for `tuning.preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuningPreviewReport {
    pub action: TuningAction,
    pub lock_mode: String,
    pub lock_mode_allows_apply: bool,
    pub sandbox_active: bool,
    pub lever_id: String,
    pub kind: TuningLeverKind,
    pub backend: TuningBackend,
    pub current_value_id: Option<String>,
    pub current_label: Option<String>,
    pub proposed_value_id: String,
    pub proposed_label: String,
    pub backup_id: Option<String>,
    pub will_create_backup: bool,
    pub diff_summary: String,
    pub approval_token: String,
    pub token_id: String,
    pub manifest_sha256: String,
    pub issued_at_epoch_ms: u64,
    pub expires_at_epoch_ms: u64,
}

/// Response payload for `tuning.apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuningApplyReport {
    pub action: TuningAction,
    pub lock_mode: String,
    pub sandbox_active: bool,
    pub token_id: String,
    pub manifest_sha256: String,
    pub lever_id: String,
    pub kind: TuningLeverKind,
    pub backend: TuningBackend,
    pub previous_value_id: Option<String>,
    pub resulting_value_id: String,
    pub resulting_label: String,
    pub backup_id: String,
    pub backup_path: String,
    pub backup_verified: bool,
    pub post_check_verified: bool,
    pub status: String,
    pub audit_sequence: u64,
    pub audit_entry_hash: String,
}

/// Query options for `tuning.backups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuningBackupsQuery {
    pub limit: u32,
    pub lever_id: Option<String>,
}

/// Single verified or flagged tuning backup entry returned by `tuning.backups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuningBackupItem {
    pub backup_id: String,
    pub created_epoch_ms: u64,
    pub lever_id: String,
    pub kind: TuningLeverKind,
    pub backend: TuningBackend,
    pub original_value_id: String,
    pub original_label: String,
    pub payload_sha256: String,
    pub snapshot_hmac_sha256: String,
    pub checksum_valid: bool,
    pub corrupt_reason: Option<String>,
}

/// Response payload for `tuning.backups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuningBackupsReport {
    pub backups_dir: String,
    pub total_backups: u32,
    pub returned_backups: u32,
    pub backups: Vec<TuningBackupItem>,
}

// --- Cross-OS Read-Only Inventory Models (`services.list`, `tasks.list`, `packages.list`) ---

/// Query options for `services.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServicesListQuery {
    pub scope: Option<String>,
    pub state: Option<String>,
    pub start_mode: Option<String>,
    pub name_contains: Option<String>,
    pub limit: u32,
}

impl Default for ServicesListQuery {
    fn default() -> Self {
        use crate::policy::DEFAULT_SERVICES_LIMIT;
        Self {
            scope: None,
            state: None,
            start_mode: None,
            name_contains: None,
            limit: DEFAULT_SERVICES_LIMIT,
        }
    }
}

/// Platform-independent read-only OS service descriptor (`services.list`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceEntry {
    pub service_id: String,
    pub name: String,
    pub display_name: Option<String>,
    pub scope: StartupScope,
    pub state: String,
    pub start_mode: String,
    pub binary_path: Option<String>,
    pub raw_command: Option<String>,
    pub account: Option<String>,
    pub pid: Option<u32>,
    pub source: String,
}

/// Response payload for `services.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServicesListReport {
    pub sandbox_active: bool,
    pub total_count: u32,
    pub matched_count: u32,
    pub returned_count: u32,
    pub services: Vec<ServiceEntry>,
    pub availability_notes: Vec<AvailabilityNote>,
}

/// Filters, sorts deterministically by `(name_lower, service_id)`, and truncates `ServiceEntry` items.
pub fn filter_sort_and_count_services(
    entries: Vec<ServiceEntry>,
    query: &ServicesListQuery,
) -> (Vec<ServiceEntry>, u32) {
    let scope_filter = query
        .scope
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s != "all" && !s.is_empty());
    let state_filter = query
        .state
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s != "all" && !s.is_empty());
    let mode_filter = query
        .start_mode
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s != "all" && !s.is_empty());
    let needle = query
        .name_contains
        .as_deref()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());

    let mut filtered: Vec<ServiceEntry> = entries
        .into_iter()
        .filter(|item| {
            if let Some(sc) = &scope_filter {
                if item.scope.as_str() != sc {
                    return false;
                }
            }
            if let Some(st) = &state_filter {
                if item.state.to_ascii_lowercase() != *st {
                    return false;
                }
            }
            if let Some(md) = &mode_filter {
                if item.start_mode.to_ascii_lowercase() != *md {
                    return false;
                }
            }
            if let Some(n) = &needle {
                let name_hit = item.name.to_lowercase().contains(n);
                let disp_hit = item
                    .display_name
                    .as_deref()
                    .is_some_and(|d| d.to_lowercase().contains(n));
                if !name_hit && !disp_hit {
                    return false;
                }
            }
            true
        })
        .collect();

    filtered.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.service_id.cmp(&b.service_id))
    });
    let matched_count = filtered.len() as u32;
    filtered.truncate(query.limit as usize);
    (filtered, matched_count)
}

/// Query options for `tasks.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TasksListQuery {
    pub scope: Option<String>,
    pub state: Option<String>,
    pub name_contains: Option<String>,
    pub limit: u32,
}

impl Default for TasksListQuery {
    fn default() -> Self {
        use crate::policy::DEFAULT_TASKS_LIMIT;
        Self {
            scope: None,
            state: None,
            name_contains: None,
            limit: DEFAULT_TASKS_LIMIT,
        }
    }
}

/// Platform-independent read-only scheduled job descriptor (`tasks.list`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledTaskEntry {
    pub task_id: String,
    pub name: String,
    pub scope: StartupScope,
    pub state: String,
    pub schedule_summary: Option<String>,
    pub command: Option<String>,
    pub target_binary_path: Option<String>,
    pub location: String,
    pub run_as: Option<String>,
    pub source: String,
}

/// Response payload for `tasks.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TasksListReport {
    pub sandbox_active: bool,
    pub total_count: u32,
    pub matched_count: u32,
    pub returned_count: u32,
    pub tasks: Vec<ScheduledTaskEntry>,
    pub availability_notes: Vec<AvailabilityNote>,
}

/// Filters, sorts deterministically by `(name_lower, task_id)`, and truncates `ScheduledTaskEntry` items.
pub fn filter_sort_and_count_tasks(
    entries: Vec<ScheduledTaskEntry>,
    query: &TasksListQuery,
) -> (Vec<ScheduledTaskEntry>, u32) {
    let scope_filter = query
        .scope
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s != "all" && !s.is_empty());
    let state_filter = query
        .state
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s != "all" && !s.is_empty());
    let needle = query
        .name_contains
        .as_deref()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());

    let mut filtered: Vec<ScheduledTaskEntry> = entries
        .into_iter()
        .filter(|item| {
            if let Some(sc) = &scope_filter {
                if item.scope.as_str() != sc {
                    return false;
                }
            }
            if let Some(st) = &state_filter {
                if item.state.to_ascii_lowercase() != *st {
                    return false;
                }
            }
            if let Some(n) = &needle {
                if !item.name.to_lowercase().contains(n) {
                    return false;
                }
            }
            true
        })
        .collect();

    filtered.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.task_id.cmp(&b.task_id))
    });
    let matched_count = filtered.len() as u32;
    filtered.truncate(query.limit as usize);
    (filtered, matched_count)
}

/// Query options for `packages.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackagesListQuery {
    pub source: Option<String>,
    pub name_contains: Option<String>,
    pub limit: u32,
}

impl Default for PackagesListQuery {
    fn default() -> Self {
        use crate::policy::DEFAULT_PACKAGES_LIMIT;
        Self {
            source: None,
            name_contains: None,
            limit: DEFAULT_PACKAGES_LIMIT,
        }
    }
}

/// Platform-independent read-only installed software package descriptor (`packages.list`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledPackageEntry {
    pub package_id: String,
    pub name: String,
    pub version: String,
    pub publisher: Option<String>,
    pub architecture: Option<String>,
    pub source: String,
    pub scope: StartupScope,
    pub install_location: Option<String>,
    pub install_date: Option<String>,
}

/// Response payload for `packages.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackagesListReport {
    pub sandbox_active: bool,
    pub total_count: u32,
    pub matched_count: u32,
    pub returned_count: u32,
    pub packages: Vec<InstalledPackageEntry>,
    pub availability_notes: Vec<AvailabilityNote>,
}

/// Filters, sorts deterministically by `(name_lower, version, package_id)`, and truncates `InstalledPackageEntry` items.
pub fn filter_sort_and_count_packages(
    entries: Vec<InstalledPackageEntry>,
    query: &PackagesListQuery,
) -> (Vec<InstalledPackageEntry>, u32) {
    let source_filter = query
        .source
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s != "all" && !s.is_empty());
    let needle = query
        .name_contains
        .as_deref()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());

    let mut filtered: Vec<InstalledPackageEntry> = entries
        .into_iter()
        .filter(|item| {
            if let Some(src) = &source_filter {
                if item.source.to_ascii_lowercase() != *src {
                    return false;
                }
            }
            if let Some(n) = &needle {
                if !item.name.to_lowercase().contains(n) {
                    return false;
                }
            }
            true
        })
        .collect();

    filtered.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.package_id.cmp(&b.package_id))
    });
    let matched_count = filtered.len() as u32;
    filtered.truncate(query.limit as usize);
    (filtered, matched_count)
}

// --- Tier 1 Native AV Posture & Binary Hygiene Models (`security.posture`) ---

/// Query options for `security.posture`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityPostureQuery {
    pub include_hygiene: bool,
}

impl Default for SecurityPostureQuery {
    fn default() -> Self {
        Self {
            include_hygiene: true,
        }
    }
}

/// Read-only native antivirus / endpoint protection status (`security.posture`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntivirusPosture {
    pub provider: Option<String>,
    pub installed: Option<bool>,
    pub realtime_protection_enabled: Option<bool>,
    pub tamper_protection_enabled: Option<bool>,
    pub engine_version: Option<String>,
    pub signature_version: Option<String>,
    pub signatures_updated_epoch_ms: Option<u64>,
    pub signature_age_hours: Option<u64>,
}

/// Read-only mandatory access control & platform integrity status (`security.posture`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacEnforcementPosture {
    pub framework: Option<String>,
    pub mode: Option<String>,
    pub sip_enabled: Option<bool>,
    pub gatekeeper_enabled: Option<bool>,
}

/// Read-only full-disk encryption status (`security.posture`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskEncryptionPosture {
    pub provider: Option<String>,
    pub status: String,
    pub protected_volumes: Vec<String>,
}

impl Default for DiskEncryptionPosture {
    fn default() -> Self {
        Self {
            provider: None,
            status: "unknown".to_string(),
            protected_volumes: Vec::new(),
        }
    }
}

/// Read-only host firewall status (`security.posture`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallPosture {
    pub provider: Option<String>,
    pub status: String,
    pub profiles: std::collections::BTreeMap<String, bool>,
}

impl Default for FirewallPosture {
    fn default() -> Self {
        Self {
            provider: None,
            status: "unknown".to_string(),
            profiles: std::collections::BTreeMap::new(),
        }
    }
}

/// Read-only pending reboot detection (`security.posture`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebootPendingPosture {
    pub reboot_required: Option<bool>,
    pub reasons: Vec<String>,
}

/// Summary counts for startup/task binary hygiene inspection (`security.posture`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HygieneSummary {
    pub inspected_targets: u32,
    pub anomaly_count: u32,
}

/// Objective binary hygiene anomaly detected on a startup or scheduled task executable (`security.posture`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HygieneCandidateEntry {
    pub candidate_id: String,
    pub origin_kind: String,
    pub origin_id: String,
    pub origin_name: String,
    pub target_path: String,
    pub anomalies: Vec<String>,
    pub target_exists: bool,
    pub is_symlink_or_reparse: bool,
    pub is_world_writable: bool,
}

/// Response payload for `security.posture`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityPostureReport {
    pub sandbox_active: bool,
    pub antivirus: AntivirusPosture,
    pub mac_enforcement: MacEnforcementPosture,
    pub disk_encryption: DiskEncryptionPosture,
    pub firewall: FirewallPosture,
    pub reboot_pending: RebootPendingPosture,
    pub hygiene_summary: HygieneSummary,
    pub hygiene_candidates: Vec<HygieneCandidateEntry>,
    pub availability_notes: Vec<AvailabilityNote>,
}

// --- Tier 2 YARA-X & SHA-256 IOC Scanner Models (`security.rules.verify`, `security.scan`) ---

/// Query options for `security.rules.verify` (`rules_dir` accepts a directory OR a single `.yar`/`.yara` file).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesVerifyQuery {
    pub rules_dir: Option<String>,
}

/// Response payload for `security.rules.verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesVerifyReport {
    pub rules_dir: String,
    pub directory_exists: bool,
    #[serde(default)]
    pub target_kind: String,
    pub valid: bool,
    pub yara_x_version: String,
    pub rule_files_checked: u32,
    pub rules_loaded: u32,
    pub ioc_hashes_loaded: u32,
    pub allowlist_hashes_loaded: u32,
    pub rule_pack_sha256: Option<String>,
    pub compile_errors: Vec<String>,
    pub availability_notes: Vec<AvailabilityNote>,
}

/// Target scope accepted by `security.scan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanScope {
    StartupTargets,
    UserDownloads,
    HygieneCandidates,
    ExplicitPaths,
}

impl ScanScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StartupTargets => "startup_targets",
            Self::UserDownloads => "user_downloads",
            Self::HygieneCandidates => "hygiene_candidates",
            Self::ExplicitPaths => "explicit_paths",
        }
    }
}

/// Query options for `security.scan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityScanQuery {
    pub scope: ScanScope,
    pub paths: Option<Vec<String>>,
    pub rules_dir: Option<String>,
    pub max_files: u32,
    pub max_file_bytes: u64,
    pub per_file_timeout_ms: u64,
}

impl Default for SecurityScanQuery {
    fn default() -> Self {
        use crate::policy::{
            DEFAULT_SCAN_MAX_FILES, DEFAULT_SCAN_MAX_FILE_BYTES, DEFAULT_SCAN_PER_FILE_TIMEOUT_MS,
        };
        Self {
            scope: ScanScope::StartupTargets,
            paths: None,
            rules_dir: None,
            max_files: DEFAULT_SCAN_MAX_FILES,
            max_file_bytes: DEFAULT_SCAN_MAX_FILE_BYTES,
            per_file_timeout_ms: DEFAULT_SCAN_PER_FILE_TIMEOUT_MS,
        }
    }
}

/// Metadata-only YARA-X rule match evidence (never includes raw matched file bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedYaraRule {
    pub identifier: String,
    pub namespace: String,
    pub tags: Vec<String>,
    pub match_count: u32,
    pub match_offsets: Vec<u64>,
}

/// Matched SHA-256 IOC digest and optional `hashes.txt` label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedIocEntry {
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Immutable read-only scan finding emitted by `security.scan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanFinding {
    pub finding_id: String,
    pub path: String,
    pub file_size_bytes: u64,
    pub modified_epoch_ms: u64,
    pub content_sha256: String,
    pub matched_rules: Vec<MatchedYaraRule>,
    pub matched_iocs: Vec<MatchedIocEntry>,
}

/// Response payload for `security.scan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityScanReport {
    pub scope: ScanScope,
    pub rules_dir: String,
    pub rule_pack_sha256: Option<String>,
    pub rules_loaded: u32,
    pub ioc_hashes_loaded: u32,
    pub allowlist_hashes_loaded: u32,
    pub warm_cache_hit: bool,
    pub scan_status: String,
    pub files_discovered: u32,
    pub files_scanned: u32,
    pub files_allowlisted: u32,
    pub files_skipped_oversized: u32,
    pub files_skipped_symlink: u32,
    pub files_skipped_permission_denied: u32,
    pub files_timed_out: u32,
    pub truncated: bool,
    pub total_bytes_scanned: u64,
    pub finding_count: u32,
    pub findings: Vec<ScanFinding>,
    pub availability_notes: Vec<AvailabilityNote>,
}

// --- Tier 3 Guarded `.sdq` Quarantine Vault Models (`quarantine.*`) ---

/// Supported guarded `.sdq` quarantine vault actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineAction {
    Quarantine,
    Restore,
    Purge,
}

impl QuarantineAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quarantine => "quarantine",
            Self::Restore => "restore",
            Self::Purge => "purge",
        }
    }

    pub const fn operation_name(self) -> &'static str {
        match self {
            Self::Quarantine => "quarantine.quarantine",
            Self::Restore => "quarantine.restore",
            Self::Purge => "quarantine.purge",
        }
    }
}

/// Query options for `quarantine.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineListQuery {
    pub limit: u32,
}

impl Default for QuarantineListQuery {
    fn default() -> Self {
        use crate::policy::DEFAULT_QUARANTINE_LIST_LIMIT;
        Self {
            limit: DEFAULT_QUARANTINE_LIST_LIMIT,
        }
    }
}

/// Metadata-only `.sdq` quarantine item returned by `quarantine.list` (zero raw payload bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineVaultItem {
    pub quarantine_id: String,
    pub quarantined_epoch_ms: u64,
    pub original_path: String,
    pub file_size_bytes: u64,
    pub content_sha256: String,
    pub finding_id: Option<String>,
    pub vault_path: String,
    pub hmac_valid: bool,
    pub payload_valid: bool,
    pub corrupt_reason: Option<String>,
}

/// Response payload for `quarantine.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineListReport {
    pub quarantine_dir: String,
    pub total_items: u32,
    pub returned_items: u32,
    pub items: Vec<QuarantineVaultItem>,
}

/// Query options for `quarantine.preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinePreviewQuery {
    pub action: QuarantineAction,
    pub path: Option<String>,
    pub finding_id: Option<String>,
    pub expected_sha256: Option<String>,
    pub quarantine_id: Option<String>,
    pub ttl_seconds: u64,
}

/// Response payload for `quarantine.preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinePreviewReport {
    pub action: QuarantineAction,
    pub lock_mode: String,
    pub lock_mode_allows_apply: bool,
    pub quarantine_id: Option<String>,
    pub target_path: String,
    pub file_size_bytes: u64,
    pub content_sha256: String,
    pub finding_id: Option<String>,
    pub diff_summary: String,
    pub approval_token: String,
    pub token_id: String,
    pub manifest_sha256: String,
    pub issued_at_epoch_ms: u64,
    pub expires_at_epoch_ms: u64,
}

/// Response payload for `quarantine.apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineApplyReport {
    pub action: QuarantineAction,
    pub lock_mode: String,
    pub token_id: String,
    pub manifest_sha256: String,
    pub quarantine_id: String,
    pub original_path: String,
    pub vault_path: String,
    pub content_sha256: String,
    pub file_size_bytes: u64,
    pub finding_id: Option<String>,
    pub vault_verified: bool,
    pub post_check_verified: bool,
    pub status: String,
    pub audit_sequence: u64,
    pub audit_entry_hash: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_proc(pid: u32, name: &str, mem: u64, cpu: Option<f32>) -> ProcessSummary {
        ProcessSummary {
            pid,
            parent_pid: Some(1),
            name: name.to_string(),
            status: "run".to_string(),
            cpu_usage_percent: cpu,
            memory_rss_bytes: mem,
            memory_virtual_bytes: mem * 2,
            run_time_seconds: 10,
            start_time_epoch_seconds: Some(1_700_000_000),
            exe_path: Some(format!("/usr/bin/{name}")),
            cwd: Some("/tmp".to_string()),
            user_id: Some("1000".to_string()),
            disk_read_bytes: Some(0),
            disk_written_bytes: Some(0),
            access_restricted: false,
        }
    }

    #[test]
    fn computes_usage_percent_safely_on_zero_denominator() {
        assert_eq!(compute_usage_percent(50, 0), None);
        assert_eq!(compute_usage_percent(50, 200), Some(25.0));
        assert_eq!(compute_usage_percent(300, 200), Some(100.0));
    }

    #[test]
    fn filters_unicode_process_names_case_insensitively() {
        let items = vec![
            sample_proc(10, "CaféWorker", 100, Some(1.0)),
            sample_proc(20, "программа-тест", 300, Some(5.0)),
            sample_proc(30, "日本語プロセス", 200, Some(2.0)),
        ];

        let query_latin = ProcessQuery {
            limit: 10,
            sort_by: ProcessSortField::PidAsc,
            name_contains: Some("café".to_string()),
            sample_cpu_usage: true,
            ..ProcessQuery::default()
        };
        let matched_latin = filter_and_sort_processes(items.clone(), &query_latin);
        assert_eq!(matched_latin.len(), 1);
        assert_eq!(matched_latin[0].pid, 10);

        let query_cjk = ProcessQuery {
            limit: 10,
            sort_by: ProcessSortField::PidAsc,
            name_contains: Some("日本語".to_string()),
            sample_cpu_usage: true,
            ..ProcessQuery::default()
        };
        let matched_cjk = filter_and_sort_processes(items, &query_cjk);
        assert_eq!(matched_cjk.len(), 1);
        assert_eq!(matched_cjk[0].pid, 30);
    }

    #[test]
    fn filters_processes_by_status_cpu_memory_and_reports_matched_count() {
        let mut idle_proc = sample_proc(11, "idle-worker", 50, Some(0.2));
        idle_proc.status = "sleep".to_string();
        let busy_a = sample_proc(22, "busy-a", 500, Some(12.5));
        let busy_b = sample_proc(33, "busy-b", 900, Some(45.0));

        let query = ProcessQuery {
            limit: 1,
            sort_by: ProcessSortField::CpuDesc,
            status: Some("running".to_string()),
            min_cpu_percent: Some(10.0),
            min_memory_bytes: Some(400),
            sample_cpu_usage: true,
            ..ProcessQuery::default()
        };
        let (returned, matched_count) =
            filter_sort_and_count_processes(vec![idle_proc, busy_a, busy_b], &query);
        assert_eq!(matched_count, 2);
        assert_eq!(returned.len(), 1);
        assert_eq!(returned[0].pid, 33);
    }

    #[test]
    fn serializes_empty_disks_array_cleanly() {
        let report = SystemInfoReport {
            os: OsSummary {
                name: Some("Linux".to_string()),
                os_version: None,
                long_os_version: None,
                kernel_version: Some("6.8.0".to_string()),
                hostname: Some("container".to_string()),
                arch: "x86_64".to_string(),
                uptime_seconds: 120,
                boot_time_epoch_seconds: 1_700_000_000,
                environment: EnvironmentHints {
                    is_wsl: Some(false),
                    is_container: Some(true),
                },
            },
            cpu: CpuSummary {
                brand: Some("Virtual CPU".to_string()),
                vendor_id: None,
                physical_core_count: Some(2),
                logical_core_count: 2,
                frequency_mhz: None,
                global_usage_percent: None,
                load_average: Some(LoadAverage {
                    one_min: 0.1,
                    five_min: 0.2,
                    fifteen_min: 0.15,
                }),
            },
            memory: MemorySummary {
                total_bytes: 1024,
                available_bytes: Some(512),
                used_bytes: 512,
                usage_percent: Some(50.0),
                total_swap_bytes: 0,
                used_swap_bytes: 0,
            },
            disks: vec![],
            availability: vec![AvailabilityNote {
                field: "disks".to_string(),
                reason: "none_detected".to_string(),
            }],
        };

        assert!(report.disks.is_empty());
    }

    #[test]
    fn filters_connections_uniformly_for_tcp_listen_and_unbound_udp() {
        let entries = vec![
            NetworkConnectionEntry {
                protocol: SocketProtocol::Tcp,
                ip_version: 4,
                local_addr: "127.0.0.1".to_string(),
                local_port: 8080,
                remote_addr: None,
                remote_port: None,
                state: "listen".to_string(),
                pid: Some(100),
                process_name: Some("web".to_string()),
            },
            NetworkConnectionEntry {
                protocol: SocketProtocol::Tcp,
                ip_version: 4,
                local_addr: "127.0.0.1".to_string(),
                local_port: 51234,
                remote_addr: Some("127.0.0.1".to_string()),
                remote_port: Some(8080),
                state: "established".to_string(),
                pid: Some(101),
                process_name: Some("client".to_string()),
            },
            NetworkConnectionEntry {
                protocol: SocketProtocol::Udp,
                ip_version: 4,
                local_addr: "0.0.0.0".to_string(),
                local_port: 5353,
                remote_addr: None,
                remote_port: None,
                state: "unconnected".to_string(),
                pid: Some(102),
                process_name: Some("mdns".to_string()),
            },
            NetworkConnectionEntry {
                protocol: SocketProtocol::Udp,
                ip_version: 4,
                local_addr: "192.168.1.10".to_string(),
                local_port: 55000,
                remote_addr: Some("1.1.1.1".to_string()),
                remote_port: Some(53),
                state: "connected".to_string(),
                pid: Some(103),
                process_name: Some("resolver".to_string()),
            },
        ];

        let listen_q = NetworkConnectionsQuery {
            listening_only: true,
            ..NetworkConnectionsQuery::default()
        };
        let (listening, matched) = filter_sort_and_count_connections(entries.clone(), &listen_q);
        assert_eq!(matched, 2);
        assert_eq!(listening.len(), 2);
        assert_eq!(listening[0].local_port, 8080);
        assert_eq!(listening[1].local_port, 5353);

        let port_q = NetworkConnectionsQuery {
            port: Some(8080),
            ..NetworkConnectionsQuery::default()
        };
        let (by_port, matched_port) = filter_sort_and_count_connections(entries, &port_q);
        assert_eq!(matched_port, 2);
        assert_eq!(by_port[0].state, "listen");
        assert_eq!(by_port[1].state, "established");
    }

    #[test]
    fn filters_and_sorts_log_events_by_cutoff_severity_and_crash_dump_toggle() {
        let entries = vec![
            LogEventEntry {
                timestamp_epoch_ms: 2000,
                timestamp_iso: "1970-01-01T00:00:02.000Z".to_string(),
                severity: "warning".to_string(),
                source: "Kernel-Power".to_string(),
                event_id: Some("41".to_string()),
                category: LogEventCategory::BootWarning,
                summary: "Boot warning".to_string(),
                details: None,
                artifact_path: None,
            },
            LogEventEntry {
                timestamp_epoch_ms: 3000,
                timestamp_iso: "1970-01-01T00:00:03.000Z".to_string(),
                severity: "critical".to_string(),
                source: "crash_dump".to_string(),
                event_id: None,
                category: LogEventCategory::CrashDump,
                summary: "Crash dump app.dmp".to_string(),
                details: None,
                artifact_path: Some("/tmp/app.dmp".to_string()),
            },
            LogEventEntry {
                timestamp_epoch_ms: 2500,
                timestamp_iso: "1970-01-01T00:00:02.500Z".to_string(),
                severity: "error".to_string(),
                source: "Application Error".to_string(),
                event_id: Some("1000".to_string()),
                category: LogEventCategory::OsError,
                summary: "App fault".to_string(),
                details: None,
                artifact_path: None,
            },
            LogEventEntry {
                timestamp_epoch_ms: 500,
                timestamp_iso: "1970-01-01T00:00:00.500Z".to_string(),
                severity: "critical".to_string(),
                source: "Old".to_string(),
                event_id: None,
                category: LogEventCategory::OsError,
                summary: "Expired event".to_string(),
                details: None,
                artifact_path: None,
            },
        ];

        let default_q = LogsRecentQuery::default();
        let (err_events, err_matched) =
            filter_sort_and_count_log_events(entries.clone(), &default_q, 1000);
        assert_eq!(err_matched, 2);
        assert_eq!(err_events[0].timestamp_epoch_ms, 3000);
        assert_eq!(err_events[1].timestamp_epoch_ms, 2500);

        let no_dumps_q = LogsRecentQuery {
            include_crash_dumps: false,
            severity: LogSeverityFilter::Warning,
            ..LogsRecentQuery::default()
        };
        let (warn_events, warn_matched) =
            filter_sort_and_count_log_events(entries, &no_dumps_q, 1000);
        assert_eq!(warn_matched, 2);
        assert_eq!(warn_events[0].timestamp_epoch_ms, 2500);
        assert_eq!(warn_events[1].timestamp_epoch_ms, 2000);
    }
}

//! Typed Protocol v1 commands and strict argument schemas.

use serde::{Deserialize, Serialize};
use sysdoc_core::{
    LogSeverityFilter, LogsRecentQuery, NetworkConnectionsQuery, ProcessQuery, ProcessSortField,
    StartupAction, StartupBackupsQuery, StartupListQuery, StartupPreviewQuery, StorageAnalyzeQuery,
    StoragePreviewQuery, StorageTreeQuery, SystemInfoQuery, TuningAction, TuningBackupsQuery,
    TuningPreviewQuery, DEFAULT_ANALYZE_MAX_DEPTH, DEFAULT_ANALYZE_MAX_ENTRIES,
    DEFAULT_ANALYZE_TOP_N, DEFAULT_AUDIT_LIST_LIMIT, DEFAULT_CONNECTIONS_LIMIT,
    DEFAULT_LOGS_RECENT_LIMIT, DEFAULT_LOGS_SINCE_HOURS, DEFAULT_MAX_DUPLICATE_GROUPS,
    DEFAULT_MIN_DUPLICATE_BYTES, DEFAULT_PREVIEW_MAX_CANDIDATES, DEFAULT_PREVIEW_MIN_AGE_SECONDS,
    DEFAULT_PROCESS_LIMIT, DEFAULT_STARTUP_BACKUPS_LIMIT, DEFAULT_TREE_MAX_DEPTH,
    DEFAULT_TREE_MAX_ENTRIES, DEFAULT_TREE_TOP_DIRS, DEFAULT_TREE_TOP_FILES,
    DEFAULT_TUNING_BACKUPS_LIMIT,
};
use sysdoc_guard::{ManifestTarget, DEFAULT_TOKEN_TTL_SECONDS};

/// Canonical list of all Protocol v1 commands supported by the engine (25 commands).
pub const ALL_SUPPORTED_COMMANDS: &[&str] = &[
    "capabilities",
    "system.info",
    "system.processes",
    "session.shutdown",
    "guard.status",
    "audit.verify",
    "audit.list",
    "storage.analyze",
    "storage.preview",
    "storage.apply",
    "storage.tree",
    "startup.list",
    "startup.preview",
    "startup.apply",
    "startup.backups",
    "hardware.inventory",
    "hardware.sensors",
    "hardware.power_state",
    "network.interfaces",
    "network.connections",
    "logs.recent",
    "tuning.list",
    "tuning.preview",
    "tuning.apply",
    "tuning.backups",
];

/// Arguments for the `capabilities` command (`{}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitiesArgs {}

/// Arguments for the `session.shutdown` command (`{}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionShutdownArgs {}

/// Arguments for the `system.info` command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemInfoArgs {
    #[serde(default = "default_true")]
    pub sample_cpu_usage: bool,
}

impl Default for SystemInfoArgs {
    fn default() -> Self {
        Self {
            sample_cpu_usage: true,
        }
    }
}

impl From<SystemInfoArgs> for SystemInfoQuery {
    fn from(args: SystemInfoArgs) -> Self {
        Self {
            sample_cpu_usage: args.sample_cpu_usage,
        }
    }
}

/// Arguments for the `system.processes` command.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemProcessesArgs {
    #[serde(default = "default_limit")]
    pub limit: u32,
    #[serde(default)]
    pub sort_by: ProcessSortField,
    #[serde(default)]
    pub name_contains: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub min_cpu_percent: Option<f32>,
    #[serde(default)]
    pub min_memory_bytes: Option<u64>,
    #[serde(default = "default_true")]
    pub sample_cpu_usage: bool,
}

impl Default for SystemProcessesArgs {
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

impl From<SystemProcessesArgs> for ProcessQuery {
    fn from(args: SystemProcessesArgs) -> Self {
        Self {
            limit: args.limit,
            sort_by: args.sort_by,
            name_contains: args.name_contains,
            status: args.status,
            min_cpu_percent: args.min_cpu_percent,
            min_memory_bytes: args.min_memory_bytes,
            sample_cpu_usage: args.sample_cpu_usage,
        }
    }
}

/// Arguments for `guard.status` (`{}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardStatusArgs {}

/// Arguments for `audit.verify` (`{}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditVerifyArgs {}

/// Arguments for `audit.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditListArgs {
    #[serde(default = "default_audit_limit")]
    pub limit: u32,
}

impl Default for AuditListArgs {
    fn default() -> Self {
        Self {
            limit: DEFAULT_AUDIT_LIST_LIMIT,
        }
    }
}

/// Arguments for `storage.analyze`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageAnalyzeArgs {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "default_max_depth")]
    pub max_depth: u32,
    #[serde(default = "default_top_n")]
    pub top_n: u32,
    #[serde(default = "default_max_entries")]
    pub max_entries: u32,
    #[serde(default)]
    pub profile: Option<String>,
}

impl Default for StorageAnalyzeArgs {
    fn default() -> Self {
        Self {
            path: None,
            max_depth: DEFAULT_ANALYZE_MAX_DEPTH,
            top_n: DEFAULT_ANALYZE_TOP_N,
            max_entries: DEFAULT_ANALYZE_MAX_ENTRIES,
            profile: None,
        }
    }
}

impl From<StorageAnalyzeArgs> for StorageAnalyzeQuery {
    fn from(args: StorageAnalyzeArgs) -> Self {
        Self {
            path: args.path,
            max_depth: args.max_depth,
            top_n: args.top_n,
            max_entries: args.max_entries,
            profile: args.profile,
        }
    }
}

/// Arguments for `storage.preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoragePreviewArgs {
    #[serde(default)]
    pub categories: Option<Vec<String>>,
    #[serde(default = "default_min_age")]
    pub min_age_seconds: u64,
    #[serde(default = "default_max_candidates")]
    pub max_candidates: u32,
    #[serde(default = "default_ttl_seconds")]
    pub ttl_seconds: u64,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub root_path: Option<String>,
}

impl Default for StoragePreviewArgs {
    fn default() -> Self {
        Self {
            categories: None,
            min_age_seconds: DEFAULT_PREVIEW_MIN_AGE_SECONDS,
            max_candidates: DEFAULT_PREVIEW_MAX_CANDIDATES,
            ttl_seconds: DEFAULT_TOKEN_TTL_SECONDS,
            profile: None,
            root_path: None,
        }
    }
}

impl From<StoragePreviewArgs> for StoragePreviewQuery {
    fn from(args: StoragePreviewArgs) -> Self {
        Self {
            categories: args.categories,
            min_age_seconds: args.min_age_seconds,
            max_candidates: args.max_candidates,
            ttl_seconds: args.ttl_seconds,
            profile: args.profile,
            root_path: args.root_path,
        }
    }
}

/// Arguments for `storage.apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageApplyArgs {
    pub approval_token: String,
    pub manifest_sha256: String,
    pub confirm: bool,
    #[serde(default)]
    pub targets: Option<Vec<ManifestTarget>>,
}

/// Arguments for `startup.list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartupListArgs {
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub modifiable_only: bool,
}

/// Arguments for `startup.preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartupPreviewArgs {
    pub action: StartupAction,
    #[serde(default)]
    pub entry_id: Option<String>,
    #[serde(default)]
    pub backup_id: Option<String>,
    #[serde(default = "default_ttl_seconds")]
    pub ttl_seconds: u64,
}

impl From<StartupPreviewArgs> for StartupPreviewQuery {
    fn from(args: StartupPreviewArgs) -> Self {
        Self {
            action: args.action,
            entry_id: args.entry_id,
            backup_id: args.backup_id,
            ttl_seconds: args.ttl_seconds,
        }
    }
}

/// Arguments for `startup.apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartupApplyArgs {
    pub approval_token: String,
    pub manifest_sha256: String,
    #[serde(default = "default_true")]
    pub confirm: bool,
}

/// Arguments for `startup.backups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartupBackupsArgs {
    #[serde(default = "default_startup_backups_limit")]
    pub limit: u32,
    #[serde(default)]
    pub entry_id: Option<String>,
}

impl Default for StartupBackupsArgs {
    fn default() -> Self {
        Self {
            limit: DEFAULT_STARTUP_BACKUPS_LIMIT,
            entry_id: None,
        }
    }
}

impl From<StartupBackupsArgs> for StartupBackupsQuery {
    fn from(args: StartupBackupsArgs) -> Self {
        Self {
            limit: args.limit,
            entry_id: args.entry_id,
        }
    }
}

/// Arguments for `storage.tree` (Phase 5A).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageTreeArgs {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "default_tree_max_depth")]
    pub max_depth: u32,
    #[serde(default = "default_tree_top_dirs")]
    pub top_dirs: u32,
    #[serde(default = "default_tree_top_files")]
    pub top_files: u32,
    #[serde(default = "default_tree_max_entries")]
    pub max_entries: u32,
    #[serde(default)]
    pub find_duplicates: bool,
    #[serde(default = "default_min_duplicate_bytes")]
    pub min_duplicate_bytes: u64,
    #[serde(default = "default_max_duplicate_groups")]
    pub max_duplicate_groups: u32,
}

impl Default for StorageTreeArgs {
    fn default() -> Self {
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

impl From<StorageTreeArgs> for StorageTreeQuery {
    fn from(args: StorageTreeArgs) -> Self {
        Self {
            path: args.path,
            max_depth: args.max_depth,
            top_dirs: args.top_dirs,
            top_files: args.top_files,
            max_entries: args.max_entries,
            find_duplicates: args.find_duplicates,
            min_duplicate_bytes: args.min_duplicate_bytes,
            max_duplicate_groups: args.max_duplicate_groups,
        }
    }
}

/// Arguments for `hardware.inventory` (`{}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwareInventoryArgs {}

/// Arguments for `hardware.sensors` (`{}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwareSensorsArgs {}

/// Arguments for `hardware.power_state` (`{}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwarePowerStateArgs {}

/// Arguments for `network.interfaces` (`{}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkInterfacesArgs {}

/// Arguments for `network.connections`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConnectionsArgs {
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub listening_only: bool,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default = "default_connections_limit")]
    pub limit: u32,
}

impl Default for NetworkConnectionsArgs {
    fn default() -> Self {
        Self {
            protocol: None,
            listening_only: false,
            port: None,
            pid: None,
            limit: DEFAULT_CONNECTIONS_LIMIT,
        }
    }
}

/// Arguments for `logs.recent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogsRecentArgs {
    #[serde(default = "default_logs_limit")]
    pub limit: u32,
    #[serde(default = "default_logs_since_hours")]
    pub since_hours: u32,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default = "default_true")]
    pub include_crash_dumps: bool,
}

impl Default for LogsRecentArgs {
    fn default() -> Self {
        Self {
            limit: DEFAULT_LOGS_RECENT_LIMIT,
            since_hours: DEFAULT_LOGS_SINCE_HOURS,
            severity: Some(LogSeverityFilter::Error.as_str().to_string()),
            include_crash_dumps: true,
        }
    }
}

/// Arguments for `tuning.list` (`{}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TuningListArgs {}

/// Arguments for `tuning.preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TuningPreviewArgs {
    pub action: TuningAction,
    #[serde(default)]
    pub lever_id: Option<String>,
    #[serde(default)]
    pub target_value_id: Option<String>,
    #[serde(default)]
    pub backup_id: Option<String>,
    #[serde(default = "default_ttl_seconds")]
    pub ttl_seconds: u64,
}

impl From<TuningPreviewArgs> for TuningPreviewQuery {
    fn from(args: TuningPreviewArgs) -> Self {
        Self {
            action: args.action,
            lever_id: args.lever_id,
            target_value_id: args.target_value_id,
            backup_id: args.backup_id,
            ttl_seconds: args.ttl_seconds,
        }
    }
}

/// Arguments for `tuning.apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TuningApplyArgs {
    pub approval_token: String,
    pub manifest_sha256: String,
    #[serde(default = "default_true")]
    pub confirm: bool,
}

/// Arguments for `tuning.backups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TuningBackupsArgs {
    #[serde(default = "default_tuning_backups_limit")]
    pub limit: u32,
    #[serde(default)]
    pub lever_id: Option<String>,
}

impl Default for TuningBackupsArgs {
    fn default() -> Self {
        Self {
            limit: DEFAULT_TUNING_BACKUPS_LIMIT,
            lever_id: None,
        }
    }
}

impl From<TuningBackupsArgs> for TuningBackupsQuery {
    fn from(args: TuningBackupsArgs) -> Self {
        Self {
            limit: args.limit,
            lever_id: args.lever_id,
        }
    }
}

/// Validated Protocol v1 command ready for execution.
#[derive(Debug, Clone, PartialEq)]
pub enum ValidatedCommand {
    Capabilities(CapabilitiesArgs),
    SystemInfo(SystemInfoQuery),
    SystemProcesses(ProcessQuery),
    SessionShutdown(SessionShutdownArgs),
    GuardStatus(GuardStatusArgs),
    AuditVerify(AuditVerifyArgs),
    AuditList(AuditListArgs),
    StorageAnalyze(StorageAnalyzeQuery),
    StoragePreview(StoragePreviewQuery),
    StorageApply(StorageApplyArgs),
    StorageTree(StorageTreeQuery),
    StartupList(StartupListQuery),
    StartupPreview(StartupPreviewQuery),
    StartupApply(StartupApplyArgs),
    StartupBackups(StartupBackupsQuery),
    HardwareInventory(HardwareInventoryArgs),
    HardwareSensors(HardwareSensorsArgs),
    HardwarePowerState(HardwarePowerStateArgs),
    NetworkInterfaces(NetworkInterfacesArgs),
    NetworkConnections(NetworkConnectionsQuery),
    LogsRecent(LogsRecentQuery),
    TuningList(TuningListArgs),
    TuningPreview(TuningPreviewQuery),
    TuningApply(TuningApplyArgs),
    TuningBackups(TuningBackupsQuery),
}

/// Validated request carrying correlation metadata and typed command query.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidatedRequest {
    pub request_id: String,
    pub command: ValidatedCommand,
}

const fn default_true() -> bool {
    true
}

const fn default_limit() -> u32 {
    DEFAULT_PROCESS_LIMIT
}

const fn default_audit_limit() -> u32 {
    DEFAULT_AUDIT_LIST_LIMIT
}

const fn default_max_depth() -> u32 {
    DEFAULT_ANALYZE_MAX_DEPTH
}

const fn default_top_n() -> u32 {
    DEFAULT_ANALYZE_TOP_N
}

const fn default_max_entries() -> u32 {
    DEFAULT_ANALYZE_MAX_ENTRIES
}

const fn default_min_age() -> u64 {
    DEFAULT_PREVIEW_MIN_AGE_SECONDS
}

const fn default_max_candidates() -> u32 {
    DEFAULT_PREVIEW_MAX_CANDIDATES
}

const fn default_ttl_seconds() -> u64 {
    DEFAULT_TOKEN_TTL_SECONDS
}

const fn default_startup_backups_limit() -> u32 {
    DEFAULT_STARTUP_BACKUPS_LIMIT
}

const fn default_tree_max_depth() -> u32 {
    DEFAULT_TREE_MAX_DEPTH
}

const fn default_tree_top_dirs() -> u32 {
    DEFAULT_TREE_TOP_DIRS
}

const fn default_tree_top_files() -> u32 {
    DEFAULT_TREE_TOP_FILES
}

const fn default_tree_max_entries() -> u32 {
    DEFAULT_TREE_MAX_ENTRIES
}

const fn default_min_duplicate_bytes() -> u64 {
    DEFAULT_MIN_DUPLICATE_BYTES
}

const fn default_max_duplicate_groups() -> u32 {
    DEFAULT_MAX_DUPLICATE_GROUPS
}

const fn default_connections_limit() -> u32 {
    DEFAULT_CONNECTIONS_LIMIT
}

const fn default_logs_limit() -> u32 {
    DEFAULT_LOGS_RECENT_LIMIT
}

const fn default_logs_since_hours() -> u32 {
    DEFAULT_LOGS_SINCE_HOURS
}

const fn default_tuning_backups_limit() -> u32 {
    DEFAULT_TUNING_BACKUPS_LIMIT
}

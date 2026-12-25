//! Command-line argument definitions for the headless `sysdoc-cli` engine.

use clap::{Args, Parser, Subcommand, ValueEnum};
use sysdoc_core::{
    ProcessSortField, QuarantineAction, ScanScope, StartupAction, TuningAction,
    DEFAULT_ANALYZE_MAX_DEPTH, DEFAULT_ANALYZE_MAX_ENTRIES, DEFAULT_ANALYZE_TOP_N,
    DEFAULT_AUDIT_LIST_LIMIT, DEFAULT_CONNECTIONS_LIMIT, DEFAULT_LOGS_RECENT_LIMIT,
    DEFAULT_LOGS_SINCE_HOURS, DEFAULT_MAX_DUPLICATE_GROUPS, DEFAULT_MIN_DUPLICATE_BYTES,
    DEFAULT_PACKAGES_LIMIT, DEFAULT_PREVIEW_MAX_CANDIDATES, DEFAULT_PREVIEW_MIN_AGE_SECONDS,
    DEFAULT_PROCESS_LIMIT, DEFAULT_QUARANTINE_LIST_LIMIT, DEFAULT_SCAN_MAX_FILES,
    DEFAULT_SCAN_MAX_FILE_BYTES, DEFAULT_SCAN_PER_FILE_TIMEOUT_MS, DEFAULT_SERVICES_LIMIT,
    DEFAULT_STARTUP_BACKUPS_LIMIT, DEFAULT_TASKS_LIMIT, DEFAULT_TREE_MAX_DEPTH,
    DEFAULT_TREE_MAX_ENTRIES, DEFAULT_TREE_TOP_DIRS, DEFAULT_TREE_TOP_FILES,
    DEFAULT_TUNING_BACKUPS_LIMIT,
};
use sysdoc_guard::DEFAULT_TOKEN_TTL_SECONDS;
use sysdoc_protocol::{RequestEnvelope, PROTOCOL_VERSION};

/// Headless Protocol v1 system inspection and guarded maintenance engine for SysDoc.
#[derive(Debug, Parser)]
#[command(name = "sysdoc-cli", version, about)]
pub struct Cli {
    /// Read a single Protocol v1 JSON request from stdin.
    #[arg(long, conflicts_with = "request_json")]
    pub stdin: bool,

    /// Provide a single Protocol v1 JSON request inline as a CLI argument.
    #[arg(long, value_name = "JSON", conflicts_with = "stdin")]
    pub request_json: Option<String>,

    /// Pretty-print stdout JSON for manual debugging (still valid JSON, not NDJSON).
    #[arg(long, global = true)]
    pub pretty: bool,

    /// Tracing log level written strictly to stderr.
    #[arg(long, global = true, default_value = "warn", env = "SYSDOC_LOG")]
    pub log_level: String,

    /// Optional subcommand-to-request adapter or session-scoped `serve` worker.
    #[command(subcommand)]
    pub command: Option<CliSubcommand>,
}

/// Supported subcommand adapters and session modes.
#[derive(Debug, Subcommand)]
pub enum CliSubcommand {
    /// Run a persistent session-scoped NDJSON request/response worker over stdin/stdout.
    Serve,
    /// Query engine capabilities and supported Protocol v1 commands.
    Capabilities {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
    },
    /// Inspect OS, CPU, memory, and disk summaries.
    SystemInfo {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
        /// Skip the ~200 ms two-tick CPU usage sampling interval.
        #[arg(long)]
        no_cpu_sample: bool,
    },
    /// Inspect a bounded, sorted snapshot of running processes.
    SystemProcesses {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
        #[arg(long, default_value_t = DEFAULT_PROCESS_LIMIT)]
        limit: u32,
        #[arg(long, value_enum, default_value_t = CliSortBy::MemoryDesc)]
        sort_by: CliSortBy,
        #[arg(long)]
        name_contains: Option<String>,
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        min_cpu_percent: Option<f32>,
        #[arg(long)]
        min_memory_bytes: Option<u64>,
        /// Skip the ~200 ms two-tick CPU usage sampling interval.
        #[arg(long)]
        no_cpu_sample: bool,
    },
    /// Inspect active guard lock mode, keystore, deny-zones, and audit status.
    GuardStatus {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
    },
    /// Verify the hash-chained JSONL audit log.
    AuditVerify {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
    },
    /// List recent audit log entries.
    AuditList {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
        #[arg(long, default_value_t = DEFAULT_AUDIT_LIST_LIMIT)]
        limit: u32,
    },
    /// Read-only storage usage analyzer.
    StorageAnalyze {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
        #[arg(long)]
        path: Option<String>,
        #[arg(long, default_value_t = DEFAULT_ANALYZE_MAX_DEPTH)]
        max_depth: u32,
        #[arg(long, default_value_t = DEFAULT_ANALYZE_TOP_N)]
        top_n: u32,
        #[arg(long, default_value_t = DEFAULT_ANALYZE_MAX_ENTRIES)]
        max_entries: u32,
        #[arg(long)]
        profile: Option<String>,
    },
    /// Dry-run cleanup preview minting a signed approval token.
    StoragePreview {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
        #[arg(long = "category")]
        categories: Vec<String>,
        #[arg(long, default_value_t = DEFAULT_PREVIEW_MIN_AGE_SECONDS)]
        min_age_seconds: u64,
        #[arg(long, default_value_t = DEFAULT_PREVIEW_MAX_CANDIDATES)]
        max_candidates: u32,
        #[arg(long, default_value_t = DEFAULT_TOKEN_TTL_SECONDS)]
        ttl_seconds: u64,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        root_path: Option<String>,
    },
    /// Apply a signed storage cleanup manifest with explicit confirmation.
    StorageApply {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
        #[arg(long)]
        approval_token: String,
        #[arg(long)]
        manifest_sha256: String,
        #[arg(long)]
        confirm: bool,
    },
    /// Read-only cross-platform startup discovery.
    StartupList {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long)]
        state: Option<String>,
        #[arg(long)]
        modifiable_only: bool,
    },
    /// Dry-run preview of a user-scoped startup disable, enable, or restore action.
    StartupPreview {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
        #[arg(long, value_enum)]
        action: CliStartupAction,
        #[arg(long)]
        entry_id: Option<String>,
        #[arg(long)]
        backup_id: Option<String>,
        #[arg(long, default_value_t = DEFAULT_TOKEN_TTL_SECONDS)]
        ttl_seconds: u64,
    },
    /// Apply a signed user-scoped startup mutation token (requires ElevatedMaintenance).
    StartupApply {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
        #[arg(long)]
        approval_token: String,
        #[arg(long)]
        manifest_sha256: String,
        #[arg(long)]
        confirm: bool,
    },
    /// List HMAC-authenticated startup backup snapshots.
    StartupBackups {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
        #[arg(long, default_value_t = DEFAULT_STARTUP_BACKUPS_LIMIT)]
        limit: u32,
        #[arg(long)]
        entry_id: Option<String>,
    },
    /// Read-only hierarchical storage tree explorer and opt-in SHA-256 duplicate finder.
    StorageTree {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
        #[arg(long)]
        path: Option<String>,
        #[arg(long, default_value_t = DEFAULT_TREE_MAX_DEPTH)]
        max_depth: u32,
        #[arg(long, default_value_t = DEFAULT_TREE_TOP_DIRS)]
        top_dirs: u32,
        #[arg(long, default_value_t = DEFAULT_TREE_TOP_FILES)]
        top_files: u32,
        #[arg(long, default_value_t = DEFAULT_TREE_MAX_ENTRIES)]
        max_entries: u32,
        #[arg(long)]
        find_duplicates: bool,
        #[arg(long, default_value_t = DEFAULT_MIN_DUPLICATE_BYTES)]
        min_duplicate_bytes: u64,
        #[arg(long, default_value_t = DEFAULT_MAX_DUPLICATE_GROUPS)]
        max_duplicate_groups: u32,
    },
    /// Read-only unprivileged CPU, RAM, motherboard, GPU, and storage device inventory.
    HardwareInventory {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
    },
    /// Read-only unprivileged user-space temperature and fan sensor readings.
    HardwareSensors {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
    },
    /// Read-only AC/battery power source, active OS power plan, battery health, and wake history.
    HardwarePowerState {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
    },
    /// Read-only network interface inventory, byte/packet counters, and DNS/gateway hints.
    NetworkInterfaces {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
    },
    /// Read-only active TCP/UDP sockets, listeners, and accessible owning PIDs.
    NetworkConnections {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
        #[arg(long)]
        protocol: Option<String>,
        #[arg(long)]
        listening_only: bool,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = DEFAULT_CONNECTIONS_LIMIT)]
        limit: u32,
    },
    /// Read-only recent OS error/boot events and user crash dump metadata timeline.
    LogsRecent {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
        #[arg(long, default_value_t = DEFAULT_LOGS_RECENT_LIMIT)]
        limit: u32,
        #[arg(long, default_value_t = DEFAULT_LOGS_SINCE_HOURS)]
        since_hours: u32,
        #[arg(long, default_value = "error")]
        severity: String,
        /// Exclude crash dump file metadata entries from the timeline.
        #[arg(long)]
        no_crash_dumps: bool,
    },
    /// Read-only discovery of reversible OS or sandbox tuning levers.
    TuningList {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
    },
    /// Dry-run preview of a reversible tuning apply or restore action.
    TuningPreview {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
        #[arg(long, value_enum)]
        action: CliTuningAction,
        #[arg(long)]
        lever_id: Option<String>,
        #[arg(long)]
        target_value_id: Option<String>,
        #[arg(long)]
        backup_id: Option<String>,
        #[arg(long, default_value_t = DEFAULT_TOKEN_TTL_SECONDS)]
        ttl_seconds: u64,
    },
    /// Apply a signed reversible tuning mutation token (requires ElevatedMaintenance).
    TuningApply {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
        #[arg(long)]
        approval_token: String,
        #[arg(long)]
        manifest_sha256: String,
        #[arg(long)]
        confirm: bool,
    },
    /// List HMAC-authenticated reversible tuning backup snapshots.
    TuningBackups {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
        #[arg(long, default_value_t = DEFAULT_TUNING_BACKUPS_LIMIT)]
        limit: u32,
        #[arg(long)]
        lever_id: Option<String>,
    },
    /// Read-only cross-platform OS service discovery.
    ServicesList(ServicesListCliArgs),
    /// Read-only cross-platform scheduled tasks, timers, and cron jobs discovery.
    TasksList(TasksListCliArgs),
    /// Read-only cross-platform installed software packages discovery.
    PackagesList(PackagesListCliArgs),
    /// Read-only Tier 1 OS defense posture and binary hygiene inspection.
    SecurityPosture {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
        #[arg(long)]
        no_hygiene: bool,
    },
    /// Read-only Tier 2 YARA-X rule pack and SHA-256 IOC verification.
    SecurityRulesVerify {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
        #[arg(long)]
        rules_dir: Option<String>,
    },
    /// Read-only Tier 2 bounded YARA-X and SHA-256 IOC scan.
    SecurityScan(SecurityScanCliArgs),
    /// Read-only listing of neutralized `.sdq` quarantine vault items.
    QuarantineList {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
        #[arg(long, default_value_t = DEFAULT_QUARANTINE_LIST_LIMIT)]
        limit: u32,
    },
    /// Dry-run preview of a `.sdq` quarantine, restore, or purge operation.
    QuarantinePreview(QuarantinePreviewCliArgs),
    /// Apply a signed `.sdq` quarantine vault token (requires ElevatedMaintenance).
    QuarantineApply {
        #[arg(long, default_value = "cli-oneshot-1")]
        request_id: String,
        #[arg(long)]
        approval_token: String,
        #[arg(long)]
        manifest_sha256: String,
        #[arg(long)]
        confirm: bool,
    },
}

#[derive(Debug, Args)]
pub struct ServicesListCliArgs {
    #[arg(long, default_value = "cli-oneshot-1")]
    pub request_id: String,
    #[arg(long)]
    pub scope: Option<String>,
    #[arg(long)]
    pub state: Option<String>,
    #[arg(long)]
    pub start_mode: Option<String>,
    #[arg(long)]
    pub name_contains: Option<String>,
    #[arg(long, default_value_t = DEFAULT_SERVICES_LIMIT)]
    pub limit: u32,
}

#[derive(Debug, Args)]
pub struct TasksListCliArgs {
    #[arg(long, default_value = "cli-oneshot-1")]
    pub request_id: String,
    #[arg(long)]
    pub scope: Option<String>,
    #[arg(long)]
    pub state: Option<String>,
    #[arg(long)]
    pub name_contains: Option<String>,
    #[arg(long, default_value_t = DEFAULT_TASKS_LIMIT)]
    pub limit: u32,
}

#[derive(Debug, Args)]
pub struct PackagesListCliArgs {
    #[arg(long, default_value = "cli-oneshot-1")]
    pub request_id: String,
    #[arg(long)]
    pub source: Option<String>,
    #[arg(long)]
    pub name_contains: Option<String>,
    #[arg(long, default_value_t = DEFAULT_PACKAGES_LIMIT)]
    pub limit: u32,
}

#[derive(Debug, Args)]
pub struct SecurityScanCliArgs {
    #[arg(long, default_value = "cli-oneshot-1")]
    pub request_id: String,
    #[arg(long, value_enum)]
    pub scope: CliScanScope,
    #[arg(long = "path")]
    pub paths: Vec<String>,
    #[arg(long)]
    pub rules_dir: Option<String>,
    #[arg(long, default_value_t = DEFAULT_SCAN_MAX_FILES)]
    pub max_files: u32,
    #[arg(long, default_value_t = DEFAULT_SCAN_MAX_FILE_BYTES)]
    pub max_file_bytes: u64,
    #[arg(long, default_value_t = DEFAULT_SCAN_PER_FILE_TIMEOUT_MS)]
    pub per_file_timeout_ms: u64,
}

#[derive(Debug, Args)]
pub struct QuarantinePreviewCliArgs {
    #[arg(long, default_value = "cli-oneshot-1")]
    pub request_id: String,
    #[arg(long, value_enum)]
    pub action: CliQuarantineAction,
    #[arg(long)]
    pub path: Option<String>,
    #[arg(long)]
    pub finding_id: Option<String>,
    #[arg(long)]
    pub expected_sha256: Option<String>,
    #[arg(long)]
    pub quarantine_id: Option<String>,
    #[arg(long, default_value_t = DEFAULT_TOKEN_TTL_SECONDS)]
    pub ttl_seconds: u64,
}

/// Scan target scope selector for `security-scan`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliScanScope {
    #[value(name = "startup_targets")]
    StartupTargets,
    #[value(name = "user_downloads")]
    UserDownloads,
    #[value(name = "hygiene_candidates")]
    HygieneCandidates,
    #[value(name = "explicit_paths")]
    ExplicitPaths,
}

impl From<CliScanScope> for ScanScope {
    fn from(val: CliScanScope) -> Self {
        match val {
            CliScanScope::StartupTargets => Self::StartupTargets,
            CliScanScope::UserDownloads => Self::UserDownloads,
            CliScanScope::HygieneCandidates => Self::HygieneCandidates,
            CliScanScope::ExplicitPaths => Self::ExplicitPaths,
        }
    }
}

/// Quarantine vault action selector for `quarantine-preview`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliQuarantineAction {
    #[value(name = "quarantine")]
    Quarantine,
    #[value(name = "restore")]
    Restore,
    #[value(name = "purge")]
    Purge,
}

impl From<CliQuarantineAction> for QuarantineAction {
    fn from(val: CliQuarantineAction) -> Self {
        match val {
            CliQuarantineAction::Quarantine => Self::Quarantine,
            CliQuarantineAction::Restore => Self::Restore,
            CliQuarantineAction::Purge => Self::Purge,
        }
    }
}

/// Tuning mutation action selector for `tuning-preview`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliTuningAction {
    #[value(name = "apply")]
    Apply,
    #[value(name = "restore")]
    Restore,
}

impl From<CliTuningAction> for TuningAction {
    fn from(val: CliTuningAction) -> Self {
        match val {
            CliTuningAction::Apply => Self::Apply,
            CliTuningAction::Restore => Self::Restore,
        }
    }
}

/// Startup mutation action selector for `startup-preview`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliStartupAction {
    #[value(name = "disable")]
    Disable,
    #[value(name = "enable")]
    Enable,
    #[value(name = "restore")]
    Restore,
}

impl From<CliStartupAction> for StartupAction {
    fn from(val: CliStartupAction) -> Self {
        match val {
            CliStartupAction::Disable => Self::Disable,
            CliStartupAction::Enable => Self::Enable,
            CliStartupAction::Restore => Self::Restore,
        }
    }
}

/// Process sorting options exposed by the `system-processes` subcommand adapter.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliSortBy {
    #[value(name = "memory_desc")]
    MemoryDesc,
    #[value(name = "cpu_desc")]
    CpuDesc,
    #[value(name = "pid_asc")]
    PidAsc,
    #[value(name = "name_asc")]
    NameAsc,
}

impl From<CliSortBy> for ProcessSortField {
    fn from(value: CliSortBy) -> Self {
        match value {
            CliSortBy::MemoryDesc => Self::MemoryDesc,
            CliSortBy::CpuDesc => Self::CpuDesc,
            CliSortBy::PidAsc => Self::PidAsc,
            CliSortBy::NameAsc => Self::NameAsc,
        }
    }
}

impl CliSubcommand {
    /// Converts a one-shot CLI subcommand into a canonical Protocol v1 `RequestEnvelope`.
    pub fn into_request_envelope(self) -> RequestEnvelope {
        match self {
            Self::Serve => {
                unreachable!("CliSubcommand::Serve is handled directly by serve::run_serve_loop")
            }
            Self::Capabilities { request_id } => RequestEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id,
                command: "capabilities".to_string(),
                arguments: serde_json::json!({}),
            },
            Self::SystemInfo {
                request_id,
                no_cpu_sample,
            } => RequestEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id,
                command: "system.info".to_string(),
                arguments: serde_json::json!({
                    "sample_cpu_usage": !no_cpu_sample,
                }),
            },
            Self::SystemProcesses {
                request_id,
                limit,
                sort_by,
                name_contains,
                status,
                min_cpu_percent,
                min_memory_bytes,
                no_cpu_sample,
            } => {
                let sort_field: ProcessSortField = sort_by.into();
                let mut args = serde_json::json!({
                    "limit": limit,
                    "sort_by": sort_field,
                    "name_contains": name_contains,
                    "sample_cpu_usage": !no_cpu_sample,
                });
                if let Some(st) = status {
                    args["status"] = serde_json::Value::String(st);
                }
                if let Some(min_cpu) = min_cpu_percent {
                    args["min_cpu_percent"] = serde_json::json!(min_cpu);
                }
                if let Some(min_mem) = min_memory_bytes {
                    args["min_memory_bytes"] = serde_json::json!(min_mem);
                }
                RequestEnvelope {
                    protocol_version: PROTOCOL_VERSION,
                    request_id,
                    command: "system.processes".to_string(),
                    arguments: args,
                }
            }
            Self::GuardStatus { request_id } => RequestEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id,
                command: "guard.status".to_string(),
                arguments: serde_json::json!({}),
            },
            Self::AuditVerify { request_id } => RequestEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id,
                command: "audit.verify".to_string(),
                arguments: serde_json::json!({}),
            },
            Self::AuditList { request_id, limit } => RequestEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id,
                command: "audit.list".to_string(),
                arguments: serde_json::json!({ "limit": limit }),
            },
            Self::StorageAnalyze {
                request_id,
                path,
                max_depth,
                top_n,
                max_entries,
                profile,
            } => {
                let mut args = serde_json::json!({
                    "max_depth": max_depth,
                    "top_n": top_n,
                    "max_entries": max_entries,
                });
                if let Some(p) = path {
                    args["path"] = serde_json::Value::String(p);
                }
                if let Some(prof) = profile {
                    args["profile"] = serde_json::Value::String(prof);
                }
                RequestEnvelope {
                    protocol_version: PROTOCOL_VERSION,
                    request_id,
                    command: "storage.analyze".to_string(),
                    arguments: args,
                }
            }
            Self::StoragePreview {
                request_id,
                categories,
                min_age_seconds,
                max_candidates,
                ttl_seconds,
                profile,
                root_path,
            } => {
                let mut args = serde_json::json!({
                    "min_age_seconds": min_age_seconds,
                    "max_candidates": max_candidates,
                    "ttl_seconds": ttl_seconds,
                });
                if !categories.is_empty() {
                    args["categories"] = serde_json::json!(categories);
                }
                if let Some(prof) = profile {
                    args["profile"] = serde_json::Value::String(prof);
                }
                if let Some(rp) = root_path {
                    args["root_path"] = serde_json::Value::String(rp);
                }
                RequestEnvelope {
                    protocol_version: PROTOCOL_VERSION,
                    request_id,
                    command: "storage.preview".to_string(),
                    arguments: args,
                }
            }
            Self::StorageApply {
                request_id,
                approval_token,
                manifest_sha256,
                confirm,
            } => RequestEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id,
                command: "storage.apply".to_string(),
                arguments: serde_json::json!({
                    "approval_token": approval_token,
                    "manifest_sha256": manifest_sha256,
                    "confirm": confirm,
                }),
            },
            Self::StartupList {
                request_id,
                scope,
                state,
                modifiable_only,
            } => {
                let mut args = serde_json::json!({
                    "modifiable_only": modifiable_only,
                });
                if let Some(sc) = scope {
                    args["scope"] = serde_json::Value::String(sc);
                }
                if let Some(st) = state {
                    args["state"] = serde_json::Value::String(st);
                }
                RequestEnvelope {
                    protocol_version: PROTOCOL_VERSION,
                    request_id,
                    command: "startup.list".to_string(),
                    arguments: args,
                }
            }
            Self::StartupPreview {
                request_id,
                action,
                entry_id,
                backup_id,
                ttl_seconds,
            } => {
                let act: StartupAction = action.into();
                let mut args = serde_json::json!({
                    "action": act,
                    "ttl_seconds": ttl_seconds,
                });
                if let Some(eid) = entry_id {
                    args["entry_id"] = serde_json::Value::String(eid);
                }
                if let Some(bid) = backup_id {
                    args["backup_id"] = serde_json::Value::String(bid);
                }
                RequestEnvelope {
                    protocol_version: PROTOCOL_VERSION,
                    request_id,
                    command: "startup.preview".to_string(),
                    arguments: args,
                }
            }
            Self::StartupApply {
                request_id,
                approval_token,
                manifest_sha256,
                confirm,
            } => RequestEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id,
                command: "startup.apply".to_string(),
                arguments: serde_json::json!({
                    "approval_token": approval_token,
                    "manifest_sha256": manifest_sha256,
                    "confirm": confirm,
                }),
            },
            Self::StartupBackups {
                request_id,
                limit,
                entry_id,
            } => {
                let mut args = serde_json::json!({
                    "limit": limit,
                });
                if let Some(eid) = entry_id {
                    args["entry_id"] = serde_json::Value::String(eid);
                }
                RequestEnvelope {
                    protocol_version: PROTOCOL_VERSION,
                    request_id,
                    command: "startup.backups".to_string(),
                    arguments: args,
                }
            }
            Self::StorageTree {
                request_id,
                path,
                max_depth,
                top_dirs,
                top_files,
                max_entries,
                find_duplicates,
                min_duplicate_bytes,
                max_duplicate_groups,
            } => {
                let mut args = serde_json::json!({
                    "max_depth": max_depth,
                    "top_dirs": top_dirs,
                    "top_files": top_files,
                    "max_entries": max_entries,
                    "find_duplicates": find_duplicates,
                    "min_duplicate_bytes": min_duplicate_bytes,
                    "max_duplicate_groups": max_duplicate_groups,
                });
                if let Some(p) = path {
                    args["path"] = serde_json::Value::String(p);
                }
                RequestEnvelope {
                    protocol_version: PROTOCOL_VERSION,
                    request_id,
                    command: "storage.tree".to_string(),
                    arguments: args,
                }
            }
            Self::HardwareInventory { request_id } => RequestEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id,
                command: "hardware.inventory".to_string(),
                arguments: serde_json::json!({}),
            },
            Self::HardwareSensors { request_id } => RequestEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id,
                command: "hardware.sensors".to_string(),
                arguments: serde_json::json!({}),
            },
            Self::HardwarePowerState { request_id } => RequestEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id,
                command: "hardware.power_state".to_string(),
                arguments: serde_json::json!({}),
            },
            Self::NetworkInterfaces { request_id } => RequestEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id,
                command: "network.interfaces".to_string(),
                arguments: serde_json::json!({}),
            },
            Self::NetworkConnections {
                request_id,
                protocol,
                listening_only,
                port,
                pid,
                limit,
            } => {
                let mut args = serde_json::json!({
                    "listening_only": listening_only,
                    "limit": limit,
                });
                if let Some(proto) = protocol {
                    args["protocol"] = serde_json::Value::String(proto);
                }
                if let Some(p) = port {
                    args["port"] = serde_json::json!(p);
                }
                if let Some(id) = pid {
                    args["pid"] = serde_json::json!(id);
                }
                RequestEnvelope {
                    protocol_version: PROTOCOL_VERSION,
                    request_id,
                    command: "network.connections".to_string(),
                    arguments: args,
                }
            }
            Self::LogsRecent {
                request_id,
                limit,
                since_hours,
                severity,
                no_crash_dumps,
            } => RequestEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id,
                command: "logs.recent".to_string(),
                arguments: serde_json::json!({
                    "limit": limit,
                    "since_hours": since_hours,
                    "severity": severity,
                    "include_crash_dumps": !no_crash_dumps,
                }),
            },
            Self::TuningList { request_id } => RequestEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id,
                command: "tuning.list".to_string(),
                arguments: serde_json::json!({}),
            },
            Self::TuningPreview {
                request_id,
                action,
                lever_id,
                target_value_id,
                backup_id,
                ttl_seconds,
            } => {
                let act: TuningAction = action.into();
                let mut args = serde_json::json!({
                    "action": act,
                    "ttl_seconds": ttl_seconds,
                });
                if let Some(lid) = lever_id {
                    args["lever_id"] = serde_json::Value::String(lid);
                }
                if let Some(tv) = target_value_id {
                    args["target_value_id"] = serde_json::Value::String(tv);
                }
                if let Some(bid) = backup_id {
                    args["backup_id"] = serde_json::Value::String(bid);
                }
                RequestEnvelope {
                    protocol_version: PROTOCOL_VERSION,
                    request_id,
                    command: "tuning.preview".to_string(),
                    arguments: args,
                }
            }
            Self::TuningApply {
                request_id,
                approval_token,
                manifest_sha256,
                confirm,
            } => RequestEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id,
                command: "tuning.apply".to_string(),
                arguments: serde_json::json!({
                    "approval_token": approval_token,
                    "manifest_sha256": manifest_sha256,
                    "confirm": confirm,
                }),
            },
            Self::TuningBackups {
                request_id,
                limit,
                lever_id,
            } => {
                let mut args = serde_json::json!({
                    "limit": limit,
                });
                if let Some(lid) = lever_id {
                    args["lever_id"] = serde_json::Value::String(lid);
                }
                RequestEnvelope {
                    protocol_version: PROTOCOL_VERSION,
                    request_id,
                    command: "tuning.backups".to_string(),
                    arguments: args,
                }
            }
            Self::ServicesList(ServicesListCliArgs {
                request_id,
                scope,
                state,
                start_mode,
                name_contains,
                limit,
            }) => {
                let mut args = serde_json::json!({ "limit": limit });
                if let Some(v) = scope {
                    args["scope"] = serde_json::Value::String(v);
                }
                if let Some(v) = state {
                    args["state"] = serde_json::Value::String(v);
                }
                if let Some(v) = start_mode {
                    args["start_mode"] = serde_json::Value::String(v);
                }
                if let Some(v) = name_contains {
                    args["name_contains"] = serde_json::Value::String(v);
                }
                RequestEnvelope {
                    protocol_version: PROTOCOL_VERSION,
                    request_id,
                    command: "services.list".to_string(),
                    arguments: args,
                }
            }
            Self::TasksList(TasksListCliArgs {
                request_id,
                scope,
                state,
                name_contains,
                limit,
            }) => {
                let mut args = serde_json::json!({ "limit": limit });
                if let Some(v) = scope {
                    args["scope"] = serde_json::Value::String(v);
                }
                if let Some(v) = state {
                    args["state"] = serde_json::Value::String(v);
                }
                if let Some(v) = name_contains {
                    args["name_contains"] = serde_json::Value::String(v);
                }
                RequestEnvelope {
                    protocol_version: PROTOCOL_VERSION,
                    request_id,
                    command: "tasks.list".to_string(),
                    arguments: args,
                }
            }
            Self::PackagesList(PackagesListCliArgs {
                request_id,
                source,
                name_contains,
                limit,
            }) => {
                let mut args = serde_json::json!({ "limit": limit });
                if let Some(v) = source {
                    args["source"] = serde_json::Value::String(v);
                }
                if let Some(v) = name_contains {
                    args["name_contains"] = serde_json::Value::String(v);
                }
                RequestEnvelope {
                    protocol_version: PROTOCOL_VERSION,
                    request_id,
                    command: "packages.list".to_string(),
                    arguments: args,
                }
            }
            Self::SecurityPosture {
                request_id,
                no_hygiene,
            } => RequestEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id,
                command: "security.posture".to_string(),
                arguments: serde_json::json!({
                    "include_hygiene": !no_hygiene,
                }),
            },
            Self::SecurityRulesVerify {
                request_id,
                rules_dir,
            } => {
                let mut args = serde_json::json!({});
                if let Some(v) = rules_dir {
                    args["rules_dir"] = serde_json::Value::String(v);
                }
                RequestEnvelope {
                    protocol_version: PROTOCOL_VERSION,
                    request_id,
                    command: "security.rules.verify".to_string(),
                    arguments: args,
                }
            }
            Self::SecurityScan(SecurityScanCliArgs {
                request_id,
                scope,
                paths,
                rules_dir,
                max_files,
                max_file_bytes,
                per_file_timeout_ms,
            }) => {
                let sc: ScanScope = scope.into();
                let mut args = serde_json::json!({
                    "scope": sc,
                    "max_files": max_files,
                    "max_file_bytes": max_file_bytes,
                    "per_file_timeout_ms": per_file_timeout_ms,
                });
                if !paths.is_empty() {
                    args["paths"] = serde_json::json!(paths);
                }
                if let Some(v) = rules_dir {
                    args["rules_dir"] = serde_json::Value::String(v);
                }
                RequestEnvelope {
                    protocol_version: PROTOCOL_VERSION,
                    request_id,
                    command: "security.scan".to_string(),
                    arguments: args,
                }
            }
            Self::QuarantineList { request_id, limit } => RequestEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id,
                command: "quarantine.list".to_string(),
                arguments: serde_json::json!({ "limit": limit }),
            },
            Self::QuarantinePreview(QuarantinePreviewCliArgs {
                request_id,
                action,
                path,
                finding_id,
                expected_sha256,
                quarantine_id,
                ttl_seconds,
            }) => {
                let act: QuarantineAction = action.into();
                let mut args = serde_json::json!({
                    "action": act,
                    "ttl_seconds": ttl_seconds,
                });
                if let Some(v) = path {
                    args["path"] = serde_json::Value::String(v);
                }
                if let Some(v) = finding_id {
                    args["finding_id"] = serde_json::Value::String(v);
                }
                if let Some(v) = expected_sha256 {
                    args["expected_sha256"] = serde_json::Value::String(v);
                }
                if let Some(v) = quarantine_id {
                    args["quarantine_id"] = serde_json::Value::String(v);
                }
                RequestEnvelope {
                    protocol_version: PROTOCOL_VERSION,
                    request_id,
                    command: "quarantine.preview".to_string(),
                    arguments: args,
                }
            }
            Self::QuarantineApply {
                request_id,
                approval_token,
                manifest_sha256,
                confirm,
            } => RequestEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id,
                command: "quarantine.apply".to_string(),
                arguments: serde_json::json!({
                    "approval_token": approval_token,
                    "manifest_sha256": manifest_sha256,
                    "confirm": confirm,
                }),
            },
        }
    }
}

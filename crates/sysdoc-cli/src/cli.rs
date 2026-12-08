//! Command-line argument definitions for the headless `sysdoc-cli` engine.

use clap::{Parser, Subcommand, ValueEnum};
use sysdoc_core::{
    ProcessSortField, DEFAULT_ANALYZE_MAX_DEPTH, DEFAULT_ANALYZE_MAX_ENTRIES,
    DEFAULT_ANALYZE_TOP_N, DEFAULT_AUDIT_LIST_LIMIT, DEFAULT_PREVIEW_MAX_CANDIDATES,
    DEFAULT_PREVIEW_MIN_AGE_SECONDS, DEFAULT_PROCESS_LIMIT,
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

    /// Optional subcommand-to-request adapter for direct one-shot invocation.
    #[command(subcommand)]
    pub command: Option<CliSubcommand>,
}

/// Supported subcommand adapters that normalize into Protocol v1 `RequestEnvelope`s.
#[derive(Debug, Subcommand)]
pub enum CliSubcommand {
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
    /// Converts a CLI subcommand into a canonical Protocol v1 `RequestEnvelope`.
    pub fn into_request_envelope(self) -> RequestEnvelope {
        match self {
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
                no_cpu_sample,
            } => {
                let sort_field: ProcessSortField = sort_by.into();
                RequestEnvelope {
                    protocol_version: PROTOCOL_VERSION,
                    request_id,
                    command: "system.processes".to_string(),
                    arguments: serde_json::json!({
                        "limit": limit,
                        "sort_by": sort_field,
                        "name_contains": name_contains,
                        "sample_cpu_usage": !no_cpu_sample,
                    }),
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
            } => {
                let mut args = serde_json::json!({
                    "max_depth": max_depth,
                    "top_n": top_n,
                    "max_entries": max_entries,
                });
                if let Some(p) = path {
                    args["path"] = serde_json::Value::String(p);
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
            } => {
                let mut args = serde_json::json!({
                    "min_age_seconds": min_age_seconds,
                    "max_candidates": max_candidates,
                    "ttl_seconds": ttl_seconds,
                });
                if !categories.is_empty() {
                    args["categories"] = serde_json::json!(categories);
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
        }
    }
}

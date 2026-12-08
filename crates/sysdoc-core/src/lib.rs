//! Core domain models, policies, errors, and provider traits for SysDoc.

pub mod error;
pub mod models;
pub mod policy;
pub mod traits;

pub use error::CoreError;
pub use models::{
    compute_usage_percent, filter_and_sort_processes, filter_sort_and_count_processes,
    process_status_matches, AvailabilityNote, CapabilitiesReport, CategoryPreviewSummary,
    CpuSummary, DirectoryUsageEntry, DiskSummary, EnvironmentHints, FeatureFlags, FileUsageEntry,
    LoadAverage, MemorySummary, OsSummary, PlatformDescriptor, PreviewCandidateEntry, ProcessQuery,
    ProcessSnapshotReport, ProcessSortField, ProcessSummary, SkippedApplyItem,
    SkippedPreviewCounts, StartupAction, StartupApplyReport, StartupBackupItem,
    StartupBackupsQuery, StartupBackupsReport, StartupEntry, StartupKind, StartupListQuery,
    StartupListReport, StartupPreviewQuery, StartupPreviewReport, StartupScope, StartupState,
    StorageAnalyzeQuery, StorageAnalyzeReport, StorageApplyReport, StoragePreviewQuery,
    StoragePreviewReport, SystemInfoQuery, SystemInfoReport,
};
pub use policy::{
    validate_audit_list_limit, validate_process_query, validate_startup_backups_query,
    validate_startup_preview_query, validate_storage_analyze_query, validate_storage_preview_query,
    ALLOWED_CLEAN_CATEGORIES, ALLOWED_PROCESS_STATUS_FILTERS, DEFAULT_ANALYZE_MAX_DEPTH,
    DEFAULT_ANALYZE_MAX_ENTRIES, DEFAULT_ANALYZE_TOP_N, DEFAULT_AUDIT_LIST_LIMIT,
    DEFAULT_PREVIEW_MAX_CANDIDATES, DEFAULT_PREVIEW_MIN_AGE_SECONDS, DEFAULT_PROCESS_LIMIT,
    DEFAULT_STARTUP_BACKUPS_LIMIT, MAX_ANALYZE_MAX_DEPTH, MAX_ANALYZE_MAX_ENTRIES,
    MAX_ANALYZE_TOP_N, MAX_AUDIT_LIST_LIMIT, MAX_NAME_FILTER_CHARS, MAX_PREVIEW_MAX_CANDIDATES,
    MAX_PREVIEW_MIN_AGE_SECONDS, MAX_PROCESS_LIMIT, MAX_STARTUP_BACKUPS_LIMIT,
    MAX_STARTUP_ID_CHARS, MIN_ANALYZE_MAX_DEPTH, MIN_ANALYZE_MAX_ENTRIES, MIN_ANALYZE_TOP_N,
    MIN_AUDIT_LIST_LIMIT, MIN_PREVIEW_MAX_CANDIDATES, MIN_PROCESS_LIMIT, MIN_STARTUP_BACKUPS_LIMIT,
};
pub use traits::{StartupInspectionProvider, StorageAnalysisProvider, SystemInspectionProvider};

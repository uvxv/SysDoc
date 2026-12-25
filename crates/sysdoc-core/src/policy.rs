//! Platform-independent safety and query bounds policies.

use crate::error::CoreError;
use crate::models::{
    BloatProfile, LogsRecentQuery, NetworkConnectionsQuery, PackagesListQuery, ProcessQuery,
    QuarantineAction, QuarantineListQuery, QuarantinePreviewQuery, RulesVerifyQuery, ScanScope,
    SecurityScanQuery, ServicesListQuery, StartupAction, StartupBackupsQuery, StartupPreviewQuery,
    StorageAnalyzeQuery, StoragePreviewQuery, StorageTreeQuery, TasksListQuery, TuningAction,
    TuningBackupsQuery, TuningPreviewQuery,
};

/// Default number of process records returned when `limit` is omitted.
pub const DEFAULT_PROCESS_LIMIT: u32 = 50;

/// Minimum allowed `limit` for process snapshots.
pub const MIN_PROCESS_LIMIT: u32 = 1;

/// Maximum allowed `limit` for process snapshots.
pub const MAX_PROCESS_LIMIT: u32 = 1000;

/// Maximum Unicode scalar character count allowed for `name_contains` filters.
pub const MAX_NAME_FILTER_CHARS: usize = 256;

/// Defaults and bounds for `storage.analyze`.
pub const DEFAULT_ANALYZE_MAX_DEPTH: u32 = 4;
pub const MIN_ANALYZE_MAX_DEPTH: u32 = 1;
pub const MAX_ANALYZE_MAX_DEPTH: u32 = 32;
pub const DEFAULT_ANALYZE_TOP_N: u32 = 20;
pub const MIN_ANALYZE_TOP_N: u32 = 1;
pub const MAX_ANALYZE_TOP_N: u32 = 200;
pub const DEFAULT_ANALYZE_MAX_ENTRIES: u32 = 200_000;
pub const MIN_ANALYZE_MAX_ENTRIES: u32 = 100;
pub const MAX_ANALYZE_MAX_ENTRIES: u32 = 500_000;

/// Defaults and bounds for `storage.preview`.
pub const DEFAULT_PREVIEW_MIN_AGE_SECONDS: u64 = 3600;
pub const MAX_PREVIEW_MIN_AGE_SECONDS: u64 = 31_536_000;
pub const DEFAULT_PREVIEW_MAX_CANDIDATES: u32 = 5000;
pub const MIN_PREVIEW_MAX_CANDIDATES: u32 = 1;
pub const MAX_PREVIEW_MAX_CANDIDATES: u32 = 100_000;
pub const ALLOWED_CLEAN_CATEGORIES: &[&str] = &["user_temp", "user_cache"];
pub const ALLOWED_BLOAT_PROFILES: &[&str] = &[
    "dev-node",
    "dev-rust",
    "dev-python",
    "dev-caches",
    "dev-all",
];

/// Defaults and bounds for `audit.list`.
pub const DEFAULT_AUDIT_LIST_LIMIT: u32 = 50;
pub const MIN_AUDIT_LIST_LIMIT: u32 = 1;
pub const MAX_AUDIT_LIST_LIMIT: u32 = 200;

/// Canonical process status filter values accepted by `system.processes`.
pub const ALLOWED_PROCESS_STATUS_FILTERS: &[&str] = &[
    "running",
    "run",
    "sleeping",
    "sleep",
    "disk_sleep",
    "idle",
    "stopped",
    "stop",
    "suspended",
    "zombie",
    "dead",
    "tracing",
    "parked",
    "lock_blocked",
    "wakekill",
    "waking",
    "unknown",
];

/// Defaults and bounds for `startup.backups` and `startup.preview`.
pub const DEFAULT_STARTUP_BACKUPS_LIMIT: u32 = 50;
pub const MIN_STARTUP_BACKUPS_LIMIT: u32 = 1;
pub const MAX_STARTUP_BACKUPS_LIMIT: u32 = 200;
pub const MAX_STARTUP_ID_CHARS: usize = 128;

/// Defaults and bounds for `storage.tree` (Phase 5A).
pub const DEFAULT_TREE_MAX_DEPTH: u32 = 4;
pub const MIN_TREE_MAX_DEPTH: u32 = 1;
pub const MAX_TREE_MAX_DEPTH: u32 = 16;
pub const DEFAULT_TREE_TOP_DIRS: u32 = 20;
pub const DEFAULT_TREE_TOP_FILES: u32 = 20;
pub const MIN_TREE_TOP_ITEMS: u32 = 1;
pub const MAX_TREE_TOP_ITEMS: u32 = 200;
pub const DEFAULT_TREE_MAX_ENTRIES: u32 = 200_000;
pub const MIN_TREE_MAX_ENTRIES: u32 = 100;
pub const MAX_TREE_MAX_ENTRIES: u32 = 500_000;
pub const DEFAULT_MIN_DUPLICATE_BYTES: u64 = 1_048_576;
pub const MIN_DUPLICATE_BYTES_FLOOR: u64 = 1;
pub const MAX_MIN_DUPLICATE_BYTES: u64 = 1_099_511_627_776;
pub const DEFAULT_MAX_DUPLICATE_GROUPS: u32 = 50;
pub const MIN_MAX_DUPLICATE_GROUPS: u32 = 1;
pub const MAX_MAX_DUPLICATE_GROUPS: u32 = 200;

/// Defaults and bounds for `network.connections` (Phase 5A).
// Adjustable:
pub const DEFAULT_CONNECTIONS_LIMIT: u32 = 100;
pub const MIN_CONNECTIONS_LIMIT: u32 = 1;
pub const MAX_CONNECTIONS_LIMIT: u32 = 2000;

/// Defaults and bounds for `logs.recent`.
pub const DEFAULT_LOGS_RECENT_LIMIT: u32 = 50;
pub const MIN_LOGS_RECENT_LIMIT: u32 = 1;
pub const MAX_LOGS_RECENT_LIMIT: u32 = 500;
pub const DEFAULT_LOGS_SINCE_HOURS: u32 = 24;
pub const MIN_LOGS_SINCE_HOURS: u32 = 1;
pub const MAX_LOGS_SINCE_HOURS: u32 = 720;

/// Defaults and bounds for `tuning.backups` and `tuning.preview`.
pub const DEFAULT_TUNING_BACKUPS_LIMIT: u32 = 50;
pub const MIN_TUNING_BACKUPS_LIMIT: u32 = 1;
pub const MAX_TUNING_BACKUPS_LIMIT: u32 = 200;
pub const MAX_TUNING_ID_CHARS: usize = 128;

/// Defaults and bounds for read-only inventory (`services.list`, `tasks.list`, `packages.list`).
pub const MIN_INVENTORY_LIMIT: u32 = 1;
pub const DEFAULT_SERVICES_LIMIT: u32 = 200;
pub const MAX_SERVICES_LIMIT: u32 = 2000;
pub const DEFAULT_TASKS_LIMIT: u32 = 200;
pub const MAX_TASKS_LIMIT: u32 = 2000;
pub const DEFAULT_PACKAGES_LIMIT: u32 = 500;
pub const MAX_PACKAGES_LIMIT: u32 = 5000;
pub const ALLOWED_INVENTORY_SCOPES: &[&str] = &["user", "system", "all"];
pub const ALLOWED_SERVICE_STATES: &[&str] = &["running", "stopped", "disabled", "unknown", "all"];
pub const ALLOWED_SERVICE_START_MODES: &[&str] =
    &["auto", "manual", "disabled", "static", "unknown", "all"];
pub const ALLOWED_TASK_STATES: &[&str] = &["enabled", "disabled", "running", "unknown", "all"];
pub const ALLOWED_PACKAGE_SOURCES: &[&str] = &[
    "windows_registry",
    "dpkg",
    "rpm",
    "flatpak",
    "macos_applications",
    "homebrew",
    "sandbox",
    "all",
];

/// Defaults and bounds for `security.scan`.
pub const DEFAULT_SCAN_MAX_FILES: u32 = 2500;
pub const MIN_SCAN_MAX_FILES: u32 = 1;
pub const MAX_SCAN_MAX_FILES: u32 = 25_000;
pub const DEFAULT_SCAN_MAX_FILE_BYTES: u64 = 33_554_432;
pub const MIN_SCAN_MAX_FILE_BYTES: u64 = 1024;
pub const MAX_SCAN_MAX_FILE_BYTES: u64 = 134_217_728;
pub const DEFAULT_SCAN_PER_FILE_TIMEOUT_MS: u64 = 2000;
pub const MIN_SCAN_PER_FILE_TIMEOUT_MS: u64 = 50;
pub const MAX_SCAN_PER_FILE_TIMEOUT_MS: u64 = 30_000;
pub const MAX_EXPLICIT_SCAN_PATHS: usize = 128;

/// Defaults and bounds for `quarantine.list` and `quarantine.preview`.
pub const DEFAULT_QUARANTINE_LIST_LIMIT: u32 = 50;
pub const MIN_QUARANTINE_LIST_LIMIT: u32 = 1;
pub const MAX_QUARANTINE_LIST_LIMIT: u32 = 500;
pub const MAX_QUARANTINE_ID_CHARS: usize = 128;
pub const MAX_FINDING_ID_CHARS: usize = 128;

/// Validates a `ProcessQuery` against Phase 1 + Phase 3A safety and resource bounds.
pub fn validate_process_query(query: &ProcessQuery) -> Result<(), CoreError> {
    if query.limit < MIN_PROCESS_LIMIT || query.limit > MAX_PROCESS_LIMIT {
        return Err(CoreError::InvalidQuery(format!(
            "limit must be between {MIN_PROCESS_LIMIT} and {MAX_PROCESS_LIMIT}, got {}",
            query.limit
        )));
    }

    if let Some(filter) = &query.name_contains {
        let char_count = filter.chars().count();
        if char_count > MAX_NAME_FILTER_CHARS {
            return Err(CoreError::InvalidQuery(format!(
                "name_contains must be at most {MAX_NAME_FILTER_CHARS} characters, got {char_count}"
            )));
        }
    }

    if let Some(status) = &query.status {
        let normalized = status.trim().to_ascii_lowercase();
        if normalized.is_empty() || !ALLOWED_PROCESS_STATUS_FILTERS.contains(&normalized.as_str()) {
            return Err(CoreError::InvalidQuery(format!(
                "unsupported process status filter '{status}'; allowed: {}",
                ALLOWED_PROCESS_STATUS_FILTERS.join(", ")
            )));
        }
    }

    if let Some(min_cpu) = query.min_cpu_percent {
        if !min_cpu.is_finite() || !(0.0..=100.0).contains(&min_cpu) {
            return Err(CoreError::InvalidQuery(format!(
                "min_cpu_percent must be a finite number between 0.0 and 100.0, got {min_cpu}"
            )));
        }
    }

    Ok(())
}

/// Validates bounds for `storage.analyze`.
pub fn validate_storage_analyze_query(query: &StorageAnalyzeQuery) -> Result<(), CoreError> {
    if !(MIN_ANALYZE_MAX_DEPTH..=MAX_ANALYZE_MAX_DEPTH).contains(&query.max_depth) {
        return Err(CoreError::InvalidQuery(format!(
            "max_depth must be between {MIN_ANALYZE_MAX_DEPTH} and {MAX_ANALYZE_MAX_DEPTH}, got {}",
            query.max_depth
        )));
    }
    if !(MIN_ANALYZE_TOP_N..=MAX_ANALYZE_TOP_N).contains(&query.top_n) {
        return Err(CoreError::InvalidQuery(format!(
            "top_n must be between {MIN_ANALYZE_TOP_N} and {MAX_ANALYZE_TOP_N}, got {}",
            query.top_n
        )));
    }
    if !(MIN_ANALYZE_MAX_ENTRIES..=MAX_ANALYZE_MAX_ENTRIES).contains(&query.max_entries) {
        return Err(CoreError::InvalidQuery(format!(
            "max_entries must be between {MIN_ANALYZE_MAX_ENTRIES} and {MAX_ANALYZE_MAX_ENTRIES}, got {}",
            query.max_entries
        )));
    }
    if let Some(p) = &query.path {
        if p.trim().is_empty() || p.contains('\0') {
            return Err(CoreError::InvalidQuery(
                "path must be a non-empty string without null bytes".to_string(),
            ));
        }
    }
    if let Some(raw_prof) = &query.profile {
        let Some(prof) = BloatProfile::parse(raw_prof) else {
            return Err(CoreError::InvalidQuery(format!(
                "unsupported developer bloat profile '{raw_prof}'; allowed: {}",
                ALLOWED_BLOAT_PROFILES.join(", ")
            )));
        };
        if !prof.requires_workspace_root() && query.path.is_some() {
            return Err(CoreError::InvalidQuery(
                "path must not be specified when profile is 'dev-caches'; dev-caches scans allowlisted OS developer cache roots only"
                    .to_string(),
            ));
        }
        if prof.requires_workspace_root() && query.path.is_none() {
            return Err(CoreError::InvalidQuery(format!(
                "path is required when profile is '{}'",
                prof.as_str()
            )));
        }
    }
    Ok(())
}

/// Validates bounds for `storage.preview`.
pub fn validate_storage_preview_query(query: &StoragePreviewQuery) -> Result<(), CoreError> {
    if query.min_age_seconds > MAX_PREVIEW_MIN_AGE_SECONDS {
        return Err(CoreError::InvalidQuery(format!(
            "min_age_seconds must be <= {MAX_PREVIEW_MIN_AGE_SECONDS}, got {}",
            query.min_age_seconds
        )));
    }
    if !(MIN_PREVIEW_MAX_CANDIDATES..=MAX_PREVIEW_MAX_CANDIDATES).contains(&query.max_candidates) {
        return Err(CoreError::InvalidQuery(format!(
            "max_candidates must be between {MIN_PREVIEW_MAX_CANDIDATES} and {MAX_PREVIEW_MAX_CANDIDATES}, got {}",
            query.max_candidates
        )));
    }
    if !(1..=900).contains(&query.ttl_seconds) {
        return Err(CoreError::InvalidQuery(format!(
            "ttl_seconds must be between 1 and 900, got {}",
            query.ttl_seconds
        )));
    }
    if query.profile.is_some() && query.categories.is_some() {
        return Err(CoreError::InvalidQuery(
            "categories and profile are mutually exclusive in storage.preview".to_string(),
        ));
    }
    if let Some(cats) = &query.categories {
        if cats.is_empty() {
            return Err(CoreError::InvalidQuery(
                "categories cannot be empty when explicitly specified".to_string(),
            ));
        }
        for cat in cats {
            if !ALLOWED_CLEAN_CATEGORIES.contains(&cat.as_str()) {
                return Err(CoreError::InvalidQuery(format!(
                    "unsupported cleanup category '{cat}'; allowed: {}",
                    ALLOWED_CLEAN_CATEGORIES.join(", ")
                )));
            }
        }
    }
    if let Some(rp) = &query.root_path {
        if rp.trim().is_empty() || rp.contains('\0') {
            return Err(CoreError::InvalidQuery(
                "root_path must be a non-empty string without null bytes".to_string(),
            ));
        }
    }
    match &query.profile {
        None => {
            if query.root_path.is_some() {
                return Err(CoreError::InvalidQuery(
                    "root_path may only be specified alongside a developer bloat profile"
                        .to_string(),
                ));
            }
        }
        Some(raw_prof) => {
            let Some(prof) = BloatProfile::parse(raw_prof) else {
                return Err(CoreError::InvalidQuery(format!(
                    "unsupported developer bloat profile '{raw_prof}'; allowed: {}",
                    ALLOWED_BLOAT_PROFILES.join(", ")
                )));
            };
            if !prof.requires_workspace_root() && query.root_path.is_some() {
                return Err(CoreError::InvalidQuery(
                    "root_path must not be specified when profile is 'dev-caches'; dev-caches scans allowlisted OS developer cache roots only"
                        .to_string(),
                ));
            }
            if prof.requires_workspace_root() && query.root_path.is_none() {
                return Err(CoreError::InvalidQuery(format!(
                    "root_path is required when profile is '{}'",
                    prof.as_str()
                )));
            }
        }
    }
    Ok(())
}

/// Validates `limit` for `audit.list`.
pub fn validate_audit_list_limit(limit: u32) -> Result<(), CoreError> {
    if !(MIN_AUDIT_LIST_LIMIT..=MAX_AUDIT_LIST_LIMIT).contains(&limit) {
        return Err(CoreError::InvalidQuery(format!(
            "limit must be between {MIN_AUDIT_LIST_LIMIT} and {MAX_AUDIT_LIST_LIMIT}, got {limit}"
        )));
    }
    Ok(())
}

/// Validates arguments for `startup.preview`.
pub fn validate_startup_preview_query(query: &StartupPreviewQuery) -> Result<(), CoreError> {
    if !(1..=900).contains(&query.ttl_seconds) {
        return Err(CoreError::InvalidQuery(format!(
            "ttl_seconds must be between 1 and 900, got {}",
            query.ttl_seconds
        )));
    }

    match query.action {
        StartupAction::Disable | StartupAction::Enable => {
            if query.backup_id.is_some() {
                return Err(CoreError::InvalidQuery(format!(
                    "backup_id must not be set when action is '{}'",
                    query.action.as_str()
                )));
            }
            validate_required_identifier(query.entry_id.as_deref(), "entry_id")?;
        }
        StartupAction::Restore => {
            if query.entry_id.is_some() {
                return Err(CoreError::InvalidQuery(
                    "entry_id must not be set when action is 'restore'".to_string(),
                ));
            }
            validate_required_identifier(query.backup_id.as_deref(), "backup_id")?;
        }
    }

    Ok(())
}

/// Validates arguments for `startup.backups`.
pub fn validate_startup_backups_query(query: &StartupBackupsQuery) -> Result<(), CoreError> {
    if !(MIN_STARTUP_BACKUPS_LIMIT..=MAX_STARTUP_BACKUPS_LIMIT).contains(&query.limit) {
        return Err(CoreError::InvalidQuery(format!(
            "limit must be between {MIN_STARTUP_BACKUPS_LIMIT} and {MAX_STARTUP_BACKUPS_LIMIT}, got {}",
            query.limit
        )));
    }
    if let Some(entry_id) = &query.entry_id {
        validate_required_identifier(Some(entry_id.as_str()), "entry_id")?;
    }
    Ok(())
}

/// Validates bounds for `storage.tree`.
pub fn validate_storage_tree_query(query: &StorageTreeQuery) -> Result<(), CoreError> {
    if !(MIN_TREE_MAX_DEPTH..=MAX_TREE_MAX_DEPTH).contains(&query.max_depth) {
        return Err(CoreError::InvalidQuery(format!(
            "max_depth must be between {MIN_TREE_MAX_DEPTH} and {MAX_TREE_MAX_DEPTH}, got {}",
            query.max_depth
        )));
    }
    if !(MIN_TREE_TOP_ITEMS..=MAX_TREE_TOP_ITEMS).contains(&query.top_dirs) {
        return Err(CoreError::InvalidQuery(format!(
            "top_dirs must be between {MIN_TREE_TOP_ITEMS} and {MAX_TREE_TOP_ITEMS}, got {}",
            query.top_dirs
        )));
    }
    if !(MIN_TREE_TOP_ITEMS..=MAX_TREE_TOP_ITEMS).contains(&query.top_files) {
        return Err(CoreError::InvalidQuery(format!(
            "top_files must be between {MIN_TREE_TOP_ITEMS} and {MAX_TREE_TOP_ITEMS}, got {}",
            query.top_files
        )));
    }
    if !(MIN_TREE_MAX_ENTRIES..=MAX_TREE_MAX_ENTRIES).contains(&query.max_entries) {
        return Err(CoreError::InvalidQuery(format!(
            "max_entries must be between {MIN_TREE_MAX_ENTRIES} and {MAX_TREE_MAX_ENTRIES}, got {}",
            query.max_entries
        )));
    }
    if !(MIN_DUPLICATE_BYTES_FLOOR..=MAX_MIN_DUPLICATE_BYTES).contains(&query.min_duplicate_bytes) {
        return Err(CoreError::InvalidQuery(format!(
            "min_duplicate_bytes must be between {MIN_DUPLICATE_BYTES_FLOOR} and {MAX_MIN_DUPLICATE_BYTES}, got {}",
            query.min_duplicate_bytes
        )));
    }
    if !(MIN_MAX_DUPLICATE_GROUPS..=MAX_MAX_DUPLICATE_GROUPS).contains(&query.max_duplicate_groups)
    {
        return Err(CoreError::InvalidQuery(format!(
            "max_duplicate_groups must be between {MIN_MAX_DUPLICATE_GROUPS} and {MAX_MAX_DUPLICATE_GROUPS}, got {}",
            query.max_duplicate_groups
        )));
    }
    if let Some(p) = &query.path {
        if p.trim().is_empty() || p.contains('\0') {
            return Err(CoreError::InvalidQuery(
                "path must be a non-empty string without null bytes".to_string(),
            ));
        }
    }
    Ok(())
}

/// Validates bounds for `network.connections`.
pub fn validate_network_connections_query(
    query: &NetworkConnectionsQuery,
) -> Result<(), CoreError> {
    if !(MIN_CONNECTIONS_LIMIT..=MAX_CONNECTIONS_LIMIT).contains(&query.limit) {
        return Err(CoreError::InvalidQuery(format!(
            "limit must be between {MIN_CONNECTIONS_LIMIT} and {MAX_CONNECTIONS_LIMIT}, got {}",
            query.limit
        )));
    }
    if query.port == Some(0) {
        return Err(CoreError::InvalidQuery(
            "port must be between 1 and 65535 when specified, got 0".to_string(),
        ));
    }
    Ok(())
}

/// Validates bounds for `logs.recent`.
pub fn validate_logs_recent_query(query: &LogsRecentQuery) -> Result<(), CoreError> {
    if !(MIN_LOGS_RECENT_LIMIT..=MAX_LOGS_RECENT_LIMIT).contains(&query.limit) {
        return Err(CoreError::InvalidQuery(format!(
            "limit must be between {MIN_LOGS_RECENT_LIMIT} and {MAX_LOGS_RECENT_LIMIT}, got {}",
            query.limit
        )));
    }
    if !(MIN_LOGS_SINCE_HOURS..=MAX_LOGS_SINCE_HOURS).contains(&query.since_hours) {
        return Err(CoreError::InvalidQuery(format!(
            "since_hours must be between {MIN_LOGS_SINCE_HOURS} and {MAX_LOGS_SINCE_HOURS}, got {}",
            query.since_hours
        )));
    }
    Ok(())
}

/// Validates arguments for `tuning.preview`.
pub fn validate_tuning_preview_query(query: &TuningPreviewQuery) -> Result<(), CoreError> {
    if !(1..=900).contains(&query.ttl_seconds) {
        return Err(CoreError::InvalidQuery(format!(
            "ttl_seconds must be between 1 and 900, got {}",
            query.ttl_seconds
        )));
    }

    match query.action {
        TuningAction::Apply => {
            if query.backup_id.is_some() {
                return Err(CoreError::InvalidQuery(
                    "backup_id must not be set when action is 'apply'".to_string(),
                ));
            }
            validate_tuning_identifier(query.lever_id.as_deref(), "lever_id")?;
            validate_tuning_identifier(query.target_value_id.as_deref(), "target_value_id")?;
        }
        TuningAction::Restore => {
            if query.lever_id.is_some() || query.target_value_id.is_some() {
                return Err(CoreError::InvalidQuery(
                    "lever_id and target_value_id must not be set when action is 'restore'"
                        .to_string(),
                ));
            }
            validate_tuning_identifier(query.backup_id.as_deref(), "backup_id")?;
        }
    }

    Ok(())
}

/// Validates arguments for `tuning.backups`.
pub fn validate_tuning_backups_query(query: &TuningBackupsQuery) -> Result<(), CoreError> {
    if !(MIN_TUNING_BACKUPS_LIMIT..=MAX_TUNING_BACKUPS_LIMIT).contains(&query.limit) {
        return Err(CoreError::InvalidQuery(format!(
            "limit must be between {MIN_TUNING_BACKUPS_LIMIT} and {MAX_TUNING_BACKUPS_LIMIT}, got {}",
            query.limit
        )));
    }
    if let Some(lever_id) = &query.lever_id {
        validate_tuning_identifier(Some(lever_id.as_str()), "lever_id")?;
    }
    Ok(())
}

fn validate_tuning_identifier(raw: Option<&str>, field_name: &str) -> Result<(), CoreError> {
    let Some(val) = raw else {
        return Err(CoreError::InvalidQuery(format!(
            "{field_name} is required and must be a non-empty string"
        )));
    };
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(CoreError::InvalidQuery(format!(
            "{field_name} must be a non-empty string without null bytes"
        )));
    }
    let count = trimmed.chars().count();
    if count > MAX_TUNING_ID_CHARS {
        return Err(CoreError::InvalidQuery(format!(
            "{field_name} must be at most {MAX_TUNING_ID_CHARS} characters, got {count}"
        )));
    }
    Ok(())
}

fn validate_required_identifier(raw: Option<&str>, field_name: &str) -> Result<(), CoreError> {
    let Some(val) = raw else {
        return Err(CoreError::InvalidQuery(format!(
            "{field_name} is required and must be a non-empty string"
        )));
    };
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(CoreError::InvalidQuery(format!(
            "{field_name} must be a non-empty string without null bytes"
        )));
    }
    let count = trimmed.chars().count();
    if count > MAX_STARTUP_ID_CHARS {
        return Err(CoreError::InvalidQuery(format!(
            "{field_name} must be at most {MAX_STARTUP_ID_CHARS} characters, got {count}"
        )));
    }
    Ok(())
}

fn validate_optional_name_filter(filter: Option<&str>) -> Result<(), CoreError> {
    if let Some(f) = filter {
        if f.contains('\0') {
            return Err(CoreError::InvalidQuery(
                "name_contains must not contain null bytes".to_string(),
            ));
        }
        let count = f.chars().count();
        if count > MAX_NAME_FILTER_CHARS {
            return Err(CoreError::InvalidQuery(format!(
                "name_contains must be at most {MAX_NAME_FILTER_CHARS} characters, got {count}"
            )));
        }
    }
    Ok(())
}

fn validate_optional_enum_str(
    raw: Option<&str>,
    field_name: &str,
    allowed: &[&str],
) -> Result<(), CoreError> {
    if let Some(v) = raw {
        let norm = v.trim().to_ascii_lowercase();
        if norm.is_empty() || !allowed.contains(&norm.as_str()) {
            return Err(CoreError::InvalidQuery(format!(
                "unsupported {field_name} '{v}'; allowed: {}",
                allowed.join(", ")
            )));
        }
    }
    Ok(())
}

/// Validates bounds for `services.list`.
pub fn validate_services_list_query(query: &ServicesListQuery) -> Result<(), CoreError> {
    if !(MIN_INVENTORY_LIMIT..=MAX_SERVICES_LIMIT).contains(&query.limit) {
        return Err(CoreError::InvalidQuery(format!(
            "limit must be between {MIN_INVENTORY_LIMIT} and {MAX_SERVICES_LIMIT}, got {}",
            query.limit
        )));
    }
    validate_optional_enum_str(query.scope.as_deref(), "scope", ALLOWED_INVENTORY_SCOPES)?;
    validate_optional_enum_str(query.state.as_deref(), "state", ALLOWED_SERVICE_STATES)?;
    validate_optional_enum_str(
        query.start_mode.as_deref(),
        "start_mode",
        ALLOWED_SERVICE_START_MODES,
    )?;
    validate_optional_name_filter(query.name_contains.as_deref())?;
    Ok(())
}

/// Validates bounds for `tasks.list`.
pub fn validate_tasks_list_query(query: &TasksListQuery) -> Result<(), CoreError> {
    if !(MIN_INVENTORY_LIMIT..=MAX_TASKS_LIMIT).contains(&query.limit) {
        return Err(CoreError::InvalidQuery(format!(
            "limit must be between {MIN_INVENTORY_LIMIT} and {MAX_TASKS_LIMIT}, got {}",
            query.limit
        )));
    }
    validate_optional_enum_str(query.scope.as_deref(), "scope", ALLOWED_INVENTORY_SCOPES)?;
    validate_optional_enum_str(query.state.as_deref(), "state", ALLOWED_TASK_STATES)?;
    validate_optional_name_filter(query.name_contains.as_deref())?;
    Ok(())
}

/// Validates bounds for `packages.list`.
pub fn validate_packages_list_query(query: &PackagesListQuery) -> Result<(), CoreError> {
    if !(MIN_INVENTORY_LIMIT..=MAX_PACKAGES_LIMIT).contains(&query.limit) {
        return Err(CoreError::InvalidQuery(format!(
            "limit must be between {MIN_INVENTORY_LIMIT} and {MAX_PACKAGES_LIMIT}, got {}",
            query.limit
        )));
    }
    validate_optional_enum_str(query.source.as_deref(), "source", ALLOWED_PACKAGE_SOURCES)?;
    validate_optional_name_filter(query.name_contains.as_deref())?;
    Ok(())
}

/// Validates arguments for `security.rules.verify`.
pub fn validate_rules_verify_query(query: &RulesVerifyQuery) -> Result<(), CoreError> {
    if let Some(p) = &query.rules_dir {
        if p.trim().is_empty() || p.contains('\0') {
            return Err(CoreError::InvalidQuery(
                "rules_dir must be a non-empty string without null bytes".to_string(),
            ));
        }
    }
    Ok(())
}

/// Validates bounds and scope/path rules for `security.scan`.
pub fn validate_security_scan_query(query: &SecurityScanQuery) -> Result<(), CoreError> {
    if !(MIN_SCAN_MAX_FILES..=MAX_SCAN_MAX_FILES).contains(&query.max_files) {
        return Err(CoreError::InvalidQuery(format!(
            "max_files must be between {MIN_SCAN_MAX_FILES} and {MAX_SCAN_MAX_FILES}, got {}",
            query.max_files
        )));
    }
    if !(MIN_SCAN_MAX_FILE_BYTES..=MAX_SCAN_MAX_FILE_BYTES).contains(&query.max_file_bytes) {
        return Err(CoreError::InvalidQuery(format!(
            "max_file_bytes must be between {MIN_SCAN_MAX_FILE_BYTES} and {MAX_SCAN_MAX_FILE_BYTES}, got {}",
            query.max_file_bytes
        )));
    }
    if !(MIN_SCAN_PER_FILE_TIMEOUT_MS..=MAX_SCAN_PER_FILE_TIMEOUT_MS)
        .contains(&query.per_file_timeout_ms)
    {
        return Err(CoreError::InvalidQuery(format!(
            "per_file_timeout_ms must be between {MIN_SCAN_PER_FILE_TIMEOUT_MS} and {MAX_SCAN_PER_FILE_TIMEOUT_MS}, got {}",
            query.per_file_timeout_ms
        )));
    }
    if let Some(rd) = &query.rules_dir {
        if rd.trim().is_empty() || rd.contains('\0') {
            return Err(CoreError::InvalidQuery(
                "rules_dir must be a non-empty string without null bytes".to_string(),
            ));
        }
    }

    match query.scope {
        ScanScope::ExplicitPaths => {
            let Some(paths) = &query.paths else {
                return Err(CoreError::InvalidQuery(
                    "paths is required and must be non-empty when scope is 'explicit_paths'"
                        .to_string(),
                ));
            };
            if paths.is_empty() || paths.len() > MAX_EXPLICIT_SCAN_PATHS {
                return Err(CoreError::InvalidQuery(format!(
                    "paths must contain between 1 and {MAX_EXPLICIT_SCAN_PATHS} entries, got {}",
                    paths.len()
                )));
            }
            for item in paths {
                if item.trim().is_empty() || item.contains('\0') {
                    return Err(CoreError::InvalidQuery(
                        "each path in paths must be a non-empty string without null bytes"
                            .to_string(),
                    ));
                }
            }
        }
        ScanScope::StartupTargets | ScanScope::UserDownloads | ScanScope::HygieneCandidates => {
            if query.paths.as_ref().is_some_and(|p| !p.is_empty()) {
                return Err(CoreError::InvalidQuery(format!(
                    "paths must not be specified when scope is '{}'",
                    query.scope.as_str()
                )));
            }
        }
    }

    Ok(())
}

/// Validates bounds for `quarantine.list`.
pub fn validate_quarantine_list_query(query: &QuarantineListQuery) -> Result<(), CoreError> {
    if !(MIN_QUARANTINE_LIST_LIMIT..=MAX_QUARANTINE_LIST_LIMIT).contains(&query.limit) {
        return Err(CoreError::InvalidQuery(format!(
            "limit must be between {MIN_QUARANTINE_LIST_LIMIT} and {MAX_QUARANTINE_LIST_LIMIT}, got {}",
            query.limit
        )));
    }
    Ok(())
}

/// Validates arguments for `quarantine.preview`.
pub fn validate_quarantine_preview_query(query: &QuarantinePreviewQuery) -> Result<(), CoreError> {
    if !(1..=900).contains(&query.ttl_seconds) {
        return Err(CoreError::InvalidQuery(format!(
            "ttl_seconds must be between 1 and 900, got {}",
            query.ttl_seconds
        )));
    }

    match query.action {
        QuarantineAction::Quarantine => {
            if query.quarantine_id.is_some() {
                return Err(CoreError::InvalidQuery(
                    "quarantine_id must not be set when action is 'quarantine'".to_string(),
                ));
            }
            let Some(p) = &query.path else {
                return Err(CoreError::InvalidQuery(
                    "path is required when action is 'quarantine'".to_string(),
                ));
            };
            if p.trim().is_empty() || p.contains('\0') {
                return Err(CoreError::InvalidQuery(
                    "path must be a non-empty string without null bytes".to_string(),
                ));
            }
            if let Some(fid) = &query.finding_id {
                let trimmed = fid.trim();
                if trimmed.is_empty()
                    || trimmed.contains('\0')
                    || trimmed.chars().count() > MAX_FINDING_ID_CHARS
                {
                    return Err(CoreError::InvalidQuery(format!(
                        "finding_id must be a non-empty string of at most {MAX_FINDING_ID_CHARS} characters"
                    )));
                }
            }
            if let Some(sha) = &query.expected_sha256 {
                let trimmed = sha.trim();
                if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(CoreError::InvalidQuery(
                        "expected_sha256 must be a 64-character hexadecimal SHA-256 digest"
                            .to_string(),
                    ));
                }
            }
        }
        QuarantineAction::Restore | QuarantineAction::Purge => {
            if query.path.is_some() || query.finding_id.is_some() || query.expected_sha256.is_some()
            {
                return Err(CoreError::InvalidQuery(format!(
                    "path, finding_id, and expected_sha256 must not be set when action is '{}'",
                    query.action.as_str()
                )));
            }
            let Some(qid) = &query.quarantine_id else {
                return Err(CoreError::InvalidQuery(format!(
                    "quarantine_id is required when action is '{}'",
                    query.action.as_str()
                )));
            };
            let trimmed = qid.trim();
            if trimmed.is_empty()
                || trimmed.contains('\0')
                || trimmed.chars().count() > MAX_QUARANTINE_ID_CHARS
            {
                return Err(CoreError::InvalidQuery(format!(
                    "quarantine_id must be a non-empty string of at most {MAX_QUARANTINE_ID_CHARS} characters"
                )));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ProcessSortField;

    #[test]
    fn accepts_valid_query_bounds() {
        let query = ProcessQuery {
            limit: DEFAULT_PROCESS_LIMIT,
            sort_by: ProcessSortField::MemoryDesc,
            name_contains: Some("rust".to_string()),
            status: Some("running".to_string()),
            min_cpu_percent: Some(5.0),
            min_memory_bytes: Some(1024),
            sample_cpu_usage: true,
        };
        assert!(validate_process_query(&query).is_ok());
    }

    #[test]
    fn rejects_out_of_range_limits() {
        for bad_limit in [0, 1001] {
            let query = ProcessQuery {
                limit: bad_limit,
                sort_by: ProcessSortField::MemoryDesc,
                sample_cpu_usage: false,
                ..ProcessQuery::default()
            };
            assert!(validate_process_query(&query).is_err());
        }
    }

    #[test]
    fn checks_unicode_char_count_for_name_filter() {
        let at_limit = "é".repeat(MAX_NAME_FILTER_CHARS);
        let ok_query = ProcessQuery {
            limit: 10,
            sort_by: ProcessSortField::NameAsc,
            name_contains: Some(at_limit),
            sample_cpu_usage: false,
            ..ProcessQuery::default()
        };
        assert!(validate_process_query(&ok_query).is_ok());

        let over_limit = "é".repeat(MAX_NAME_FILTER_CHARS + 1);
        let err_query = ProcessQuery {
            limit: 10,
            sort_by: ProcessSortField::NameAsc,
            name_contains: Some(over_limit),
            sample_cpu_usage: false,
            ..ProcessQuery::default()
        };
        assert!(validate_process_query(&err_query).is_err());
    }

    #[test]
    fn rejects_invalid_process_status_and_cpu_bounds() {
        let bad_status = ProcessQuery {
            status: Some("bogus_state".to_string()),
            ..ProcessQuery::default()
        };
        assert!(validate_process_query(&bad_status).is_err());

        for bad_cpu in [-0.1_f32, 100.1_f32, f32::NAN, f32::INFINITY] {
            let q = ProcessQuery {
                min_cpu_percent: Some(bad_cpu),
                ..ProcessQuery::default()
            };
            assert!(validate_process_query(&q).is_err());
        }
    }

    #[test]
    fn validates_storage_tree_and_network_connections_bounds() {
        assert!(validate_storage_tree_query(&StorageTreeQuery::default()).is_ok());
        assert!(validate_storage_tree_query(&StorageTreeQuery {
            max_depth: 0,
            ..StorageTreeQuery::default()
        })
        .is_err());
        assert!(validate_storage_tree_query(&StorageTreeQuery {
            max_depth: MAX_TREE_MAX_DEPTH + 1,
            ..StorageTreeQuery::default()
        })
        .is_err());
        assert!(validate_storage_tree_query(&StorageTreeQuery {
            min_duplicate_bytes: 0,
            ..StorageTreeQuery::default()
        })
        .is_err());

        assert!(validate_network_connections_query(&NetworkConnectionsQuery::default()).is_ok());
        assert!(
            validate_network_connections_query(&NetworkConnectionsQuery {
                port: Some(0),
                ..NetworkConnectionsQuery::default()
            })
            .is_err()
        );
        assert!(
            validate_network_connections_query(&NetworkConnectionsQuery {
                limit: MAX_CONNECTIONS_LIMIT + 1,
                ..NetworkConnectionsQuery::default()
            })
            .is_err()
        );

        assert!(validate_logs_recent_query(&LogsRecentQuery::default()).is_ok());
        assert!(validate_logs_recent_query(&LogsRecentQuery {
            limit: 0,
            ..LogsRecentQuery::default()
        })
        .is_err());
        assert!(validate_logs_recent_query(&LogsRecentQuery {
            limit: MAX_LOGS_RECENT_LIMIT + 1,
            ..LogsRecentQuery::default()
        })
        .is_err());
        assert!(validate_logs_recent_query(&LogsRecentQuery {
            since_hours: 0,
            ..LogsRecentQuery::default()
        })
        .is_err());
        assert!(validate_logs_recent_query(&LogsRecentQuery {
            since_hours: MAX_LOGS_SINCE_HOURS + 1,
            ..LogsRecentQuery::default()
        })
        .is_err());
    }
}

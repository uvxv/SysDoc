//! Platform-independent safety and query bounds policies.

use crate::error::CoreError;
use crate::models::{ProcessQuery, StorageAnalyzeQuery, StoragePreviewQuery};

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
pub const MAX_PREVIEW_MAX_CANDIDATES: u32 = 10_000;
pub const ALLOWED_CLEAN_CATEGORIES: &[&str] = &["user_temp", "user_cache"];

/// Defaults and bounds for `audit.list`.
pub const DEFAULT_AUDIT_LIST_LIMIT: u32 = 50;
pub const MIN_AUDIT_LIST_LIMIT: u32 = 1;
pub const MAX_AUDIT_LIST_LIMIT: u32 = 200;

/// Validates a `ProcessQuery` against Phase 1 safety and resource bounds.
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
                name_contains: None,
                sample_cpu_usage: false,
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
        };
        assert!(validate_process_query(&ok_query).is_ok());

        let over_limit = "é".repeat(MAX_NAME_FILTER_CHARS + 1);
        let err_query = ProcessQuery {
            limit: 10,
            sort_by: ProcessSortField::NameAsc,
            name_contains: Some(over_limit),
            sample_cpu_usage: false,
        };
        assert!(validate_process_query(&err_query).is_err());
    }
}

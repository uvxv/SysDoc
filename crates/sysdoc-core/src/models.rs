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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessQuery {
    pub limit: u32,
    pub sort_by: ProcessSortField,
    pub name_contains: Option<String>,
    pub sample_cpu_usage: bool,
}

impl Default for ProcessQuery {
    fn default() -> Self {
        Self {
            limit: DEFAULT_PROCESS_LIMIT,
            sort_by: ProcessSortField::MemoryDesc,
            name_contains: None,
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
}

/// Query options for `storage.preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoragePreviewQuery {
    pub categories: Option<Vec<String>>,
    pub min_age_seconds: u64,
    pub max_candidates: u32,
    pub ttl_seconds: u64,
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

/// Computes a percentage rounded to two decimal places when `total > 0`.
pub fn compute_usage_percent(used: u64, total: u64) -> Option<f32> {
    if total == 0 {
        return None;
    }
    let ratio = (used as f64 / total as f64) * 100.0;
    let rounded = (ratio * 100.0).round() / 100.0;
    Some(rounded.clamp(0.0, 100.0) as f32)
}

/// Filters, sorts, and limits process snapshots deterministically.
pub fn filter_and_sort_processes(
    mut processes: Vec<ProcessSummary>,
    query: &ProcessQuery,
) -> Vec<ProcessSummary> {
    if let Some(needle) = query
        .name_contains
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let needle_lower = needle.to_lowercase();
        processes.retain(|proc_item| proc_item.name.to_lowercase().contains(&needle_lower));
    }

    processes.sort_by(|a, b| compare_processes(a, b, query.sort_by));
    processes.truncate(query.limit as usize);
    processes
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
        };
        let matched_latin = filter_and_sort_processes(items.clone(), &query_latin);
        assert_eq!(matched_latin.len(), 1);
        assert_eq!(matched_latin[0].pid, 10);

        let query_cjk = ProcessQuery {
            limit: 10,
            sort_by: ProcessSortField::PidAsc,
            name_contains: Some("日本語".to_string()),
            sample_cpu_usage: true,
        };
        let matched_cjk = filter_and_sort_processes(items, &query_cjk);
        assert_eq!(matched_cjk.len(), 1);
        assert_eq!(matched_cjk[0].pid, 30);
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
}

//! Unprivileged macOS DiagnosticReports (`.ips` / `.crash`) collector.

use std::fs;
use std::path::PathBuf;

use sysdoc_core::{
    filter_sort_and_count_log_events, AvailabilityNote, CoreError, LogEventEntry, LogsRecentQuery,
    LogsRecentReport,
};
use sysdoc_guard::PlatformGuardContext;

use crate::logs_common::{
    compute_cutoff_epoch_ms, current_unix_epoch_ms, metadata_modified_epoch_ms,
    read_bounded_utf8_prefix, try_collect_sandbox_logs, MAX_CRASH_DIR_SCAN_FILES,
    MAX_DIAGNOSTIC_REPORT_PREFIX_BYTES,
};
use crate::telemetry_parsers::{parse_macos_crash_report, parse_macos_ips_report};
use crate::MacosPlatformProvider;

pub(crate) fn collect_macos_logs_recent(
    provider: &MacosPlatformProvider,
    query: &LogsRecentQuery,
) -> Result<LogsRecentReport, CoreError> {
    if let Some(sandbox_report) = try_collect_sandbox_logs(provider, query)? {
        return Ok(sandbox_report);
    }

    let now_ms = current_unix_epoch_ms();
    let cutoff_epoch_ms = compute_cutoff_epoch_ms(now_ms, query.since_hours);
    // Allow 1-hour mtime slack before header timestamp parsing; final cutoff filter is exact.
    let mtime_prefilter_ms = cutoff_epoch_ms.saturating_sub(3_600_000);

    let mut raw_events: Vec<LogEventEntry> = Vec::new();
    let mut availability_notes = vec![AvailabilityNote {
        field: "macos.unified_log".to_string(),
        reason: "unified_log_skipped_unprivileged_diagnostic_reports_used".to_string(),
    }];

    let mut report_dirs = Vec::new();
    if let Some(home) = provider.user_home_dir() {
        report_dirs.push(home.join("Library").join("Logs").join("DiagnosticReports"));
    }
    report_dirs.push(PathBuf::from("/Library/Logs/DiagnosticReports"));

    let mut any_dir_scanned = false;
    for dir in report_dirs {
        let Ok(dir_meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if provider.is_symlink_or_reparse_point(&dir).unwrap_or(true) || !dir_meta.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        any_dir_scanned = true;

        for entry in entries.flatten().take(MAX_CRASH_DIR_SCAN_FILES) {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if provider.is_symlink_or_reparse_point(&path).unwrap_or(true) || !meta.is_file() {
                continue;
            }
            let mtime_ms = metadata_modified_epoch_ms(&meta).unwrap_or(now_ms);
            if mtime_ms < mtime_prefilter_ms {
                continue;
            }

            let name_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let path_str = path.to_string_lossy().into_owned();
            if name_lower.ends_with(".ips") {
                if let Some(prefix) =
                    read_bounded_utf8_prefix(&path, MAX_DIAGNOSTIC_REPORT_PREFIX_BYTES)
                {
                    if let Some(ev) =
                        parse_macos_ips_report(&prefix, Some(&path_str), Some(mtime_ms))
                    {
                        raw_events.push(ev);
                    }
                }
            } else if name_lower.ends_with(".crash") || name_lower.ends_with(".panic") {
                if let Some(prefix) =
                    read_bounded_utf8_prefix(&path, MAX_DIAGNOSTIC_REPORT_PREFIX_BYTES)
                {
                    if let Some(ev) =
                        parse_macos_crash_report(&prefix, Some(&path_str), Some(mtime_ms))
                    {
                        raw_events.push(ev);
                    }
                }
            }
        }
    }

    let (events, total_matched_count) =
        filter_sort_and_count_log_events(raw_events, query, cutoff_epoch_ms);
    let returned_count = events.len() as u32;

    if !any_dir_scanned {
        availability_notes.push(AvailabilityNote {
            field: "macos.diagnostic_reports".to_string(),
            reason: "directory_not_present_or_restricted".to_string(),
        });
    } else if events.is_empty() {
        availability_notes.push(AvailabilityNote {
            field: "macos.diagnostic_reports".to_string(),
            reason: "none_found_in_window".to_string(),
        });
    }

    Ok(LogsRecentReport {
        sandbox_active: false,
        since_hours: query.since_hours,
        cutoff_epoch_ms,
        severity_filter: query.severity,
        include_crash_dumps: query.include_crash_dumps,
        total_matched_count,
        returned_count,
        events,
        availability_notes,
    })
}

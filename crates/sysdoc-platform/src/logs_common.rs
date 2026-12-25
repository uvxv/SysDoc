//! Shared cross-OS helpers and `SYSDOC_CUSTOM_LOGS_DIR` sandbox for `logs.recent`.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sysdoc_core::{
    filter_sort_and_count_log_events, validate_logs_recent_query, AvailabilityNote, CoreError,
    LogEventCategory, LogEventEntry, LogsRecentQuery, LogsRecentReport,
};

use sysdoc_guard::PlatformGuardContext;

use crate::telemetry_parsers::{
    epoch_ms_to_iso8601_utc, parse_linux_journalctl_jsonl, parse_macos_crash_report,
    parse_macos_ips_report, parse_windows_wevtutil_xml,
};

/// Optional test-sandbox override redirecting `logs.recent` to deterministic log/crash fixtures.
pub const ENV_CUSTOM_LOGS_DIR: &str = "SYSDOC_CUSTOM_LOGS_DIR";

/// Maximum prefix bytes read from any single diagnostic text/JSON report (`.ips`, `.crash`).
pub const MAX_DIAGNOSTIC_REPORT_PREFIX_BYTES: usize = 65_536;

/// Maximum bytes read from a sandboxed `.wevt.xml` or `.journal.jsonl` fixture file.
const MAX_SANDBOX_LOG_STREAM_BYTES: usize = 524_288;

/// Maximum files inspected in a single crash/diagnostic report directory scan.
pub const MAX_CRASH_DIR_SCAN_FILES: usize = 500;

/// Returns current wall-clock Unix epoch milliseconds.
pub fn current_unix_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Computes the cutoff timestamp (`now - since_hours * 3_600_000 ms`).
pub fn compute_cutoff_epoch_ms(now_epoch_ms: u64, since_hours: u32) -> u64 {
    let window_ms = u64::from(since_hours).saturating_mul(3_600_000);
    now_epoch_ms.saturating_sub(window_ms)
}

/// Extracts `modified()` timestamp as Unix epoch milliseconds from filesystem `Metadata`.
pub fn metadata_modified_epoch_ms(meta: &fs::Metadata) -> Option<u64> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
}

/// Reads at most `max_bytes` from `path` as lossy UTF-8 without loading multi-MB payloads.
pub fn read_bounded_utf8_prefix(path: &Path, max_bytes: usize) -> Option<String> {
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(max_bytes as u64).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Builds a metadata-only `LogEventEntry` for a binary crash dump (`.dmp`, `.core`) without reading payload bytes.
pub fn build_crash_dump_metadata_entry(
    path: &Path,
    size_bytes: u64,
    modified_epoch_ms: u64,
    source_tag: &str,
) -> LogEventEntry {
    let filename = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "crash.dmp".to_string());
    let human_size = format_byte_size(size_bytes);
    let summary = format!("User crash dump {filename} ({human_size})");
    let details = format!(
        "Crash dump metadata discovered by {source_tag} (size_bytes={size_bytes}; binary payload not read)."
    );

    LogEventEntry {
        timestamp_epoch_ms: modified_epoch_ms,
        timestamp_iso: epoch_ms_to_iso8601_utc(modified_epoch_ms),
        severity: "critical".to_string(),
        source: source_tag.to_string(),
        event_id: None,
        category: LogEventCategory::CrashDump,
        summary,
        details: Some(details),
        artifact_path: Some(path.to_string_lossy().into_owned()),
    }
}

/// If `SYSDOC_CUSTOM_LOGS_DIR` is set, validates the sandbox directory and parses all supported
/// cross-OS fixture formats (`*.wevt.xml`, `*.journal.jsonl`, `*.ips`, `*.crash`, `*.dmp`, `*.core`).
pub fn try_collect_sandbox_logs(
    ops: &dyn PlatformGuardContext,
    query: &LogsRecentQuery,
) -> Result<Option<LogsRecentReport>, CoreError> {
    validate_logs_recent_query(query)?;

    let Some(raw_os) = std::env::var_os(ENV_CUSTOM_LOGS_DIR) else {
        return Ok(None);
    };
    let raw_str = raw_os.to_string_lossy();
    let trimmed = raw_str.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(CoreError::InvalidQuery(
            "SYSDOC_CUSTOM_LOGS_DIR must be a non-empty directory path without null bytes"
                .to_string(),
        ));
    }

    let sandbox_dir = PathBuf::from(trimmed);
    let dir_meta = fs::symlink_metadata(&sandbox_dir).map_err(|err| {
        CoreError::InvalidQuery(format!(
            "SYSDOC_CUSTOM_LOGS_DIR '{}' cannot be inspected: {err}",
            sandbox_dir.display()
        ))
    })?;
    if ops
        .is_symlink_or_reparse_point(&sandbox_dir)
        .unwrap_or(true)
    {
        return Err(CoreError::InvalidQuery(format!(
            "SYSDOC_CUSTOM_LOGS_DIR '{}' must not be a symlink or reparse point",
            sandbox_dir.display()
        )));
    }
    if !dir_meta.is_dir() {
        return Err(CoreError::InvalidQuery(format!(
            "SYSDOC_CUSTOM_LOGS_DIR '{}' is not a directory",
            sandbox_dir.display()
        )));
    }

    let now_ms = current_unix_epoch_ms();
    let cutoff_epoch_ms = compute_cutoff_epoch_ms(now_ms, query.since_hours);
    let mut raw_events = Vec::new();
    let mut availability_notes = Vec::new();
    let mut skipped_symlinks: u32 = 0;

    let read_dir = fs::read_dir(&sandbox_dir).map_err(|err| {
        CoreError::ProviderFailure(format!(
            "failed to read SYSDOC_CUSTOM_LOGS_DIR '{}': {err}",
            sandbox_dir.display()
        ))
    })?;

    for dir_entry in read_dir.flatten().take(MAX_CRASH_DIR_SCAN_FILES) {
        let entry_path = dir_entry.path();
        let Ok(meta) = fs::symlink_metadata(&entry_path) else {
            continue;
        };
        if ops.is_symlink_or_reparse_point(&entry_path).unwrap_or(true) {
            skipped_symlinks += 1;
            continue;
        }
        if !meta.is_file() {
            continue;
        }

        let name_lower = dir_entry.file_name().to_string_lossy().to_ascii_lowercase();
        let mtime_ms = metadata_modified_epoch_ms(&meta).unwrap_or(now_ms);
        let path_str = entry_path.to_string_lossy().into_owned();

        if name_lower.ends_with(".wevt.xml") {
            if let Some(xml) = read_bounded_utf8_prefix(&entry_path, MAX_SANDBOX_LOG_STREAM_BYTES) {
                raw_events.extend(parse_windows_wevtutil_xml(&xml));
            }
        } else if name_lower.ends_with(".journal.jsonl") {
            if let Some(jsonl) = read_bounded_utf8_prefix(&entry_path, MAX_SANDBOX_LOG_STREAM_BYTES)
            {
                raw_events.extend(parse_linux_journalctl_jsonl(&jsonl));
            }
        } else if name_lower.ends_with(".ips") {
            if let Some(prefix) =
                read_bounded_utf8_prefix(&entry_path, MAX_DIAGNOSTIC_REPORT_PREFIX_BYTES)
            {
                if let Some(ev) = parse_macos_ips_report(&prefix, Some(&path_str), Some(mtime_ms)) {
                    raw_events.push(ev);
                }
            }
        } else if name_lower.ends_with(".crash") || name_lower.ends_with(".panic") {
            if let Some(prefix) =
                read_bounded_utf8_prefix(&entry_path, MAX_DIAGNOSTIC_REPORT_PREFIX_BYTES)
            {
                if let Some(ev) = parse_macos_crash_report(&prefix, Some(&path_str), Some(mtime_ms))
                {
                    raw_events.push(ev);
                }
            }
        } else if (name_lower.ends_with(".dmp") || name_lower.ends_with(".core"))
            && query.include_crash_dumps
        {
            raw_events.push(build_crash_dump_metadata_entry(
                &entry_path,
                meta.len(),
                mtime_ms,
                "sandbox_crash_dump",
            ));
        }
    }

    if skipped_symlinks > 0 {
        availability_notes.push(AvailabilityNote {
            field: "sandbox.symlinks_skipped".to_string(),
            reason: format!("skipped_{skipped_symlinks}_symlink_or_reparse_entries"),
        });
    }

    let (events, total_matched_count) =
        filter_sort_and_count_log_events(raw_events, query, cutoff_epoch_ms);
    let returned_count = events.len() as u32;

    Ok(Some(LogsRecentReport {
        sandbox_active: true,
        since_hours: query.since_hours,
        cutoff_epoch_ms,
        severity_filter: query.severity,
        include_crash_dumps: query.include_crash_dumps,
        total_matched_count,
        returned_count,
        events,
        availability_notes,
    }))
}

fn format_byte_size(bytes: u64) -> String {
    const MIB: f64 = 1_048_576.0;
    const KIB: f64 = 1_024.0;
    if bytes >= 1_048_576 {
        format!("{:.2} MiB", (bytes as f64) / MIB)
    } else if bytes >= 1_024 {
        format!("{:.1} KiB", (bytes as f64) / KIB)
    } else {
        format!("{bytes} B")
    }
}

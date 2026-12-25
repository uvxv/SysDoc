//! Unprivileged Windows Event Log (`wevtutil.exe`) and user crash-dump metadata collector.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sysdoc_core::{
    filter_sort_and_count_log_events, AvailabilityNote, CoreError, LogEventEntry,
    LogSeverityFilter, LogsRecentQuery, LogsRecentReport,
};
use sysdoc_guard::PlatformGuardContext;

use crate::logs_common::{
    build_crash_dump_metadata_entry, compute_cutoff_epoch_ms, current_unix_epoch_ms,
    metadata_modified_epoch_ms, try_collect_sandbox_logs, MAX_CRASH_DIR_SCAN_FILES,
};
use crate::telemetry_parsers::parse_windows_wevtutil_xml;
use crate::WindowsPlatformProvider;

pub(crate) fn collect_windows_logs_recent(
    provider: &WindowsPlatformProvider,
    query: &LogsRecentQuery,
) -> Result<LogsRecentReport, CoreError> {
    if let Some(sandbox_report) = try_collect_sandbox_logs(provider, query)? {
        return Ok(sandbox_report);
    }

    let now_ms = current_unix_epoch_ms();
    let cutoff_epoch_ms = compute_cutoff_epoch_ms(now_ms, query.since_hours);
    let since_ms: u64 = u64::from(query.since_hours).saturating_mul(3_600_000);
    let per_channel_cap: u32 = query.limit.clamp(1, 500);

    let mut raw_events: Vec<LogEventEntry> = Vec::new();
    let mut availability_notes: Vec<AvailabilityNote> = Vec::new();

    let wevtutil_path = resolve_fixed_wevtutil_path();
    if wevtutil_path.is_file() {
        let level_xpath = match query.severity {
            LogSeverityFilter::Critical => "Level=1",
            LogSeverityFilter::Error => "Level=1 or Level=2",
            LogSeverityFilter::Warning => "Level=1 or Level=2 or Level=3",
            LogSeverityFilter::All => "Level>=0",
        };
        let xpath_arg = format!(
            "/q:*[System[({level_xpath}) and TimeCreated[timediff(@SystemTime) <= {since_ms}]]]"
        );
        let cap_arg = format!("/c:{per_channel_cap}");

        for channel in ["System", "Application"] {
            match query_wevtutil_channel(&wevtutil_path, channel, &cap_arg, &xpath_arg) {
                Some(xml_text) => {
                    raw_events.extend(parse_windows_wevtutil_xml(&xml_text));
                }
                None => {
                    availability_notes.push(AvailabilityNote {
                        field: format!("windows.event_log.{}", channel.to_ascii_lowercase()),
                        reason: "query_restricted_or_unavailable_unprivileged".to_string(),
                    });
                }
            }
        }
    } else {
        availability_notes.push(AvailabilityNote {
            field: "windows.wevtutil".to_string(),
            reason: "binary_not_found".to_string(),
        });
    }

    if query.include_crash_dumps {
        collect_windows_crash_dumps(provider, &mut raw_events, &mut availability_notes);
    }

    let (events, total_matched_count) =
        filter_sort_and_count_log_events(raw_events, query, cutoff_epoch_ms);
    let returned_count = events.len() as u32;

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

fn resolve_fixed_wevtutil_path() -> PathBuf {
    let sys_root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    sys_root.join("System32").join("wevtutil.exe")
}

fn query_wevtutil_channel(
    wevtutil_path: &Path,
    channel: &str,
    cap_arg: &str,
    xpath_arg: &str,
) -> Option<String> {
    for fmt_arg in ["/f:RenderedXml", "/f:xml"] {
        let output = Command::new(wevtutil_path)
            .args(["qe", channel, cap_arg, "/rd:true", fmt_arg, xpath_arg])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .ok()?;

        if !output.stdout.is_empty() || output.status.success() {
            return Some(String::from_utf8_lossy(&output.stdout).into_owned());
        }
    }
    None
}

fn collect_windows_crash_dumps(
    provider: &WindowsPlatformProvider,
    out: &mut Vec<LogEventEntry>,
    notes: &mut Vec<AvailabilityNote>,
) {
    let crash_dir = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(|p| PathBuf::from(p).join("CrashDumps"))
        .or_else(|| {
            provider
                .user_home_dir()
                .map(|h| h.join("AppData").join("Local").join("CrashDumps"))
        });

    let Some(dir) = crash_dir else {
        notes.push(AvailabilityNote {
            field: "windows.crash_dumps".to_string(),
            reason: "localappdata_unavailable".to_string(),
        });
        return;
    };

    let Ok(dir_meta) = fs::symlink_metadata(&dir) else {
        notes.push(AvailabilityNote {
            field: "windows.crash_dumps".to_string(),
            reason: "directory_not_present".to_string(),
        });
        return;
    };

    if provider.is_symlink_or_reparse_point(&dir).unwrap_or(true) || !dir_meta.is_dir() {
        notes.push(AvailabilityNote {
            field: "windows.crash_dumps".to_string(),
            reason: "unsafe_or_non_directory_skipped".to_string(),
        });
        return;
    }

    let Ok(entries) = fs::read_dir(&dir) else {
        notes.push(AvailabilityNote {
            field: "windows.crash_dumps".to_string(),
            reason: "permission_restricted".to_string(),
        });
        return;
    };

    for entry in entries.flatten().take(MAX_CRASH_DIR_SCAN_FILES) {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if provider.is_symlink_or_reparse_point(&path).unwrap_or(true) || !meta.is_file() {
            continue;
        }
        let name_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if !(name_lower.ends_with(".dmp")
            || name_lower.ends_with(".mdmp")
            || name_lower.ends_with(".hdmp"))
        {
            continue;
        }
        if let Some(mtime_ms) = metadata_modified_epoch_ms(&meta) {
            out.push(build_crash_dump_metadata_entry(
                &path,
                meta.len(),
                mtime_ms,
                "windows_crash_dump",
            ));
        }
    }
}

//! Unprivileged Linux `journalctl` and user/system crash-dump metadata collector.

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
use crate::telemetry_parsers::parse_linux_journalctl_jsonl;
use crate::LinuxPlatformProvider;

const JOURNALCTL_CANDIDATES: &[&str] = &["/usr/bin/journalctl", "/bin/journalctl"];

pub(crate) fn collect_linux_logs_recent(
    provider: &LinuxPlatformProvider,
    query: &LogsRecentQuery,
) -> Result<LogsRecentReport, CoreError> {
    if let Some(sandbox_report) = try_collect_sandbox_logs(provider, query)? {
        return Ok(sandbox_report);
    }

    let now_ms = current_unix_epoch_ms();
    let cutoff_epoch_ms = compute_cutoff_epoch_ms(now_ms, query.since_hours);
    let cutoff_epoch_secs = cutoff_epoch_ms / 1000;
    let since_arg = format!("@{cutoff_epoch_secs}");
    let cap_arg = query.limit.clamp(1, 500).to_string();
    let prio_arg = match query.severity {
        LogSeverityFilter::Critical => "2",
        LogSeverityFilter::Error => "3",
        LogSeverityFilter::Warning => "4",
        LogSeverityFilter::All => "7",
    };

    let mut raw_events: Vec<LogEventEntry> = Vec::new();
    let mut availability_notes: Vec<AvailabilityNote> = Vec::new();

    if let Some(journalctl_bin) = JOURNALCTL_CANDIDATES
        .iter()
        .map(Path::new)
        .find(|p| p.is_file())
    {
        let sys_out = run_journalctl(
            journalctl_bin,
            &[
                "--no-pager",
                "-o",
                "json",
                "-n",
                &cap_arg,
                "--since",
                &since_arg,
                "-p",
                prio_arg,
            ],
        );
        let user_out = run_journalctl(
            journalctl_bin,
            &[
                "--user",
                "--no-pager",
                "-o",
                "json",
                "-n",
                &cap_arg,
                "--since",
                &since_arg,
                "-p",
                prio_arg,
            ],
        );

        let mut any_ok = false;
        if let Some(text) = sys_out {
            any_ok = true;
            raw_events.extend(parse_linux_journalctl_jsonl(&text));
        }
        if let Some(text) = user_out {
            any_ok = true;
            raw_events.extend(parse_linux_journalctl_jsonl(&text));
        }

        if !any_ok {
            availability_notes.push(AvailabilityNote {
                field: "linux.journalctl".to_string(),
                reason: "journal_unavailable_or_permission_restricted".to_string(),
            });
        }
    } else {
        availability_notes.push(AvailabilityNote {
            field: "linux.journalctl".to_string(),
            reason: "binary_not_found".to_string(),
        });
    }

    if query.include_crash_dumps {
        collect_linux_crash_dumps(provider, &mut raw_events, &mut availability_notes);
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

fn run_journalctl(bin: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .ok()?;
    if output.status.success() || !output.stdout.is_empty() {
        Some(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        None
    }
}

fn collect_linux_crash_dumps(
    provider: &LinuxPlatformProvider,
    out: &mut Vec<LogEventEntry>,
    notes: &mut Vec<AvailabilityNote>,
) {
    let mut dirs = vec![
        PathBuf::from("/var/lib/systemd/coredump"),
        PathBuf::from("/var/crash"),
    ];
    if let Some(xdg_cache) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(xdg_cache).join("apport"));
    } else if let Some(home) = provider.user_home_dir() {
        dirs.push(home.join(".cache").join("apport"));
    }

    let mut any_readable = false;
    for dir in dirs {
        let Ok(dir_meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if provider.is_symlink_or_reparse_point(&dir).unwrap_or(true) || !dir_meta.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        any_readable = true;

        for entry in entries.flatten().take(MAX_CRASH_DIR_SCAN_FILES) {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if provider.is_symlink_or_reparse_point(&path).unwrap_or(true) || !meta.is_file() {
                continue;
            }
            let name_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let is_crash = name_lower.starts_with("core.")
                || name_lower.ends_with(".core")
                || name_lower.ends_with(".dmp")
                || name_lower.ends_with(".crash");
            if !is_crash {
                continue;
            }
            if let Some(mtime_ms) = metadata_modified_epoch_ms(&meta) {
                out.push(build_crash_dump_metadata_entry(
                    &path,
                    meta.len(),
                    mtime_ms,
                    "linux_crash_dump",
                ));
            }
        }
    }

    if !any_readable {
        notes.push(AvailabilityNote {
            field: "linux.crash_dumps".to_string(),
            reason: "no_accessible_crash_directories".to_string(),
        });
    }
}

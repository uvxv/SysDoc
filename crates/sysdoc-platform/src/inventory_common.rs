
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Cursor, ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use plist::Value as PlistValue;
use serde::de::DeserializeOwned;
use sysdoc_core::{
    filter_sort_and_count_packages, filter_sort_and_count_services, filter_sort_and_count_tasks,
    validate_packages_list_query, validate_services_list_query, validate_tasks_list_query,
    AvailabilityNote, CoreError, InstalledPackageEntry, PackagesListQuery, PackagesListReport,
    ScheduledTaskEntry, ServiceEntry, ServicesListQuery, ServicesListReport, StartupScope,
    TasksListQuery, TasksListReport,
};
use sysdoc_guard::{resolve_custom_inventory_dir, sha256_hex_bytes, DenyZonePolicy};

use crate::keystore_fs::PlatformFsOps;

/// Maximum JSON fixture size (`4 MiB`) accepted inside `SYSDOC_CUSTOM_INVENTORY_DIR`.
pub const MAX_SANDBOX_INVENTORY_JSON_BYTES: u64 = 4 * 1024 * 1024;

/// Computes a deterministic `"svc-<16hex>"` identifier for a service entry.
pub fn compute_service_id(
    scope: StartupScope,
    source: &str,
    name: &str,
    case_insensitive: bool,
) -> String {
    let key = if case_insensitive {
        name.to_lowercase()
    } else {
        name.to_string()
    };
    let preimage = format!("sysdoc.svc.v1|{}|{source}|{key}", scope.as_str());
    let hex = sha256_hex_bytes(preimage.as_bytes());
    format!("svc-{}", &hex[..16])
}

/// Computes a deterministic `"tsk-<16hex>"` identifier for a scheduled task entry.
pub fn compute_task_id(
    scope: StartupScope,
    source: &str,
    location: &str,
    case_insensitive: bool,
) -> String {
    let key = if case_insensitive {
        location.to_lowercase()
    } else {
        location.to_string()
    };
    let preimage = format!("sysdoc.tsk.v1|{}|{source}|{key}", scope.as_str());
    let hex = sha256_hex_bytes(preimage.as_bytes());
    format!("tsk-{}", &hex[..16])
}

/// Computes a deterministic `"pkg-<16hex>"` identifier for an installed package entry.
pub fn compute_package_id(
    scope: StartupScope,
    source: &str,
    name: &str,
    version: &str,
) -> String {
    let preimage = format!(
        "sysdoc.pkg.v1|{}|{source}|{}|{version}",
        scope.as_str(),
        name.to_lowercase()
    );
    let hex = sha256_hex_bytes(preimage.as_bytes());
    format!("pkg-{}", &hex[..16])
}

/// Runs a fixed absolute executable with an explicit argument array, zero shell interpolation,
/// bounded output capture, and an explicit wall-clock timeout.
pub fn run_fixed_command_bounded(
    program: &Path,
    args: &[&str],
    timeout_ms: u64,
    max_output_bytes: usize,
) -> Option<(i32, String, String)> {
    if !program.is_absolute() || !program.is_file() {
        return None;
    }

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;

    let stdout_pipe = child.stdout.take()?;
    let stderr_pipe = child.stderr.take()?;

    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe
            .take(max_output_bytes as u64)
            .read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe
            .take((max_output_bytes / 2).max(4096) as u64)
            .read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(-1),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };

    let stdout_str = out_handle.join().ok()?;
    let stderr_str = err_handle.join().ok()?;
    Some((exit_code, stdout_str, stderr_str))
}

/// Extracts the primary executable path from a raw OS service, startup, or scheduled-task command line.
pub fn extract_executable_path_from_command(raw_cmd: &str) -> Option<String> {
    let mut trimmed = raw_cmd.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Strip leading systemd ExecStart modifiers (`-`, `@`, `+`, `!`, `!!`).
    while let Some(first) = trimmed.chars().next() {
        if matches!(first, '-' | '@' | '+' | '!') && trimmed.len() > 1 {
            trimmed = trimmed[1..].trim_start();
        } else {
            break;
        }
    }

    if let Some(after_dquote) = trimmed.strip_prefix('"') {
        let end = after_dquote.find('"')?;
        let candidate = after_dquote[..end].trim();
        return normalize_extracted_exec_token(candidate);
    }
    if let Some(after_squote) = trimmed.strip_prefix('\'') {
        let end = after_squote.find('\'')?;
        let candidate = after_squote[..end].trim();
        return normalize_extracted_exec_token(candidate);
    }

    // Unquoted Windows paths containing spaces before `.exe` / `.sys` / `.bat` / `.cmd` / `.ps1` / `.dll`.
    let lower = trimmed.to_ascii_lowercase();
    for ext in [".exe", ".sys", ".bat", ".cmd", ".ps1", ".msc", ".dll"] {
        if let Some(pos) = lower.find(ext) {
            let end = pos + ext.len();
            if end == trimmed.len()
                || trimmed[end..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_whitespace() || c == ',' || c == '/')
            {
                return normalize_extracted_exec_token(trimmed[..end].trim());
            }
        }
    }

    let first_token = trimmed.split_whitespace().next()?;
    normalize_extracted_exec_token(first_token)
}

fn normalize_extracted_exec_token(token: &str) -> Option<String> {
    let cleaned = token.trim().trim_matches(['"', '\'']);
    if cleaned.is_empty() {
        return None;
    }

    let sys_root = std::env::var("SystemRoot")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\Windows".to_string());

    let lower = cleaned.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix(r"\systemroot\") {
        let orig_rest = &cleaned[r"\systemroot\".len()..];
        let _ = rest;
        return Some(format!(r"{sys_root}\{orig_rest}"));
    }
    if lower.starts_with("%systemroot%\\") || lower.starts_with("%systemroot%/") {
        let orig_rest = &cleaned["%systemroot%\\".len()..];
        return Some(format!(r"{sys_root}\{orig_rest}"));
    }
    if lower.starts_with("%windir%\\") || lower.starts_with("%windir%/") {
        let orig_rest = &cleaned["%windir%\\".len()..];
        return Some(format!(r"{sys_root}\{orig_rest}"));
    }
    if lower.starts_with(r"system32\") || lower.starts_with("system32/") {
        return Some(format!(r"{sys_root}\{cleaned}"));
    }
    if let Ok(prog_files) = std::env::var("ProgramFiles") {
        if lower.starts_with("%programfiles%\\") || lower.starts_with("%programfiles%/") {
            let orig_rest = &cleaned["%programfiles%\\".len()..];
            return Some(format!(r"{prog_files}\{orig_rest}"));
        }
    }
    if let Ok(user_prof) = std::env::var("USERPROFILE") {
        if lower.starts_with("%userprofile%\\") || lower.starts_with("%userprofile%/") {
            let orig_rest = &cleaned["%userprofile%\\".len()..];
            return Some(format!(r"{user_prof}\{orig_rest}"));
        }
    }
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        if lower.starts_with("%localappdata%\\") || lower.starts_with("%localappdata%/") {
            let orig_rest = &cleaned["%localappdata%\\".len()..];
            return Some(format!(r"{local_app}\{orig_rest}"));
        }
    }
    if let Ok(temp_dir) = std::env::var("TEMP") {
        if lower.starts_with("%temp%\\") || lower.starts_with("%temp%/") {
            let orig_rest = &cleaned["%temp%\\".len()..];
            return Some(format!(r"{temp_dir}\{orig_rest}"));
        }
    }

    Some(cleaned.to_string())
}

// --- Sandbox JSON Fixture Loaders (`SYSDOC_CUSTOM_INVENTORY_DIR`) ---

pub(crate) fn load_sandbox_json_file<T: DeserializeOwned>(
    fs_ops: &dyn PlatformFsOps,
    sandbox_dir: &Path,
    filename: &str,
) -> Result<Option<T>, CoreError> {
    let path = sandbox_dir.join(filename);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(CoreError::ProviderFailure(format!(
                "failed to stat sandbox inventory fixture '{}': {err}",
                path.display()
            )));
        }
    };
    let is_link = meta.file_type().is_symlink()
        || fs_ops
            .is_symlink_or_reparse_point(&path)
            .map_err(|err| {
                CoreError::UnsafePath(format!(
                    "failed inspecting symlink/reparse status of '{}': {err}",
                    path.display()
                ))
            })?;
    if is_link || !meta.is_file() {
        return Err(CoreError::UnsafePath(format!(
            "sandbox inventory fixture '{}' must be a regular non-symlink file",
            path.display()
        )));
    }
    if meta.len() > MAX_SANDBOX_INVENTORY_JSON_BYTES {
        return Err(CoreError::UnsafePath(format!(
            "sandbox inventory fixture '{}' exceeds {} bytes",
            path.display(),
            MAX_SANDBOX_INVENTORY_JSON_BYTES
        )));
    }

    let file = File::open(&path).map_err(|err| {
        CoreError::ProviderFailure(format!(
            "failed opening sandbox inventory fixture '{}': {err}",
            path.display()
        ))
    })?;
    let mut bytes = Vec::new();
    file.take(MAX_SANDBOX_INVENTORY_JSON_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| {
            CoreError::ProviderFailure(format!(
                "failed reading sandbox inventory fixture '{}': {err}",
                path.display()
            ))
        })?;
    if bytes.len() as u64 > MAX_SANDBOX_INVENTORY_JSON_BYTES {
        return Err(CoreError::UnsafePath(format!(
            "sandbox inventory fixture '{}' exceeds {} bytes",
            path.display(),
            MAX_SANDBOX_INVENTORY_JSON_BYTES
        )));
    }

    let parsed: T = serde_json::from_slice(&bytes).map_err(|err| {
        CoreError::InvalidQuery(format!(
            "malformed sandbox inventory JSON '{}': {err}",
            path.display()
        ))
    })?;
    Ok(Some(parsed))
}

/// Checks `SYSDOC_CUSTOM_INVENTORY_DIR` and returns sandboxed `ServicesListReport` when active.
pub fn try_collect_sandbox_services(
    fs_ops: &dyn PlatformFsOps,
    query: &ServicesListQuery,
) -> Result<Option<ServicesListReport>, CoreError> {
    validate_services_list_query(query)?;
    let policy = DenyZonePolicy::from_context(fs_ops);
    let Some(sandbox_dir) = resolve_custom_inventory_dir(fs_ops, &policy)? else {
        return Ok(None);
    };

    let entries: Vec<ServiceEntry> =
        load_sandbox_json_file(fs_ops, &sandbox_dir, "services.json")?.unwrap_or_default();
    Ok(Some(finalize_services_report(
        entries,
        Vec::new(),
        true,
        query,
    )))
}

/// Checks `SYSDOC_CUSTOM_INVENTORY_DIR` and returns sandboxed `TasksListReport` when active.
pub fn try_collect_sandbox_tasks(
    fs_ops: &dyn PlatformFsOps,
    query: &TasksListQuery,
) -> Result<Option<TasksListReport>, CoreError> {
    validate_tasks_list_query(query)?;
    let policy = DenyZonePolicy::from_context(fs_ops);
    let Some(sandbox_dir) = resolve_custom_inventory_dir(fs_ops, &policy)? else {
        return Ok(None);
    };

    let entries: Vec<ScheduledTaskEntry> =
        load_sandbox_json_file(fs_ops, &sandbox_dir, "tasks.json")?.unwrap_or_default();
    Ok(Some(finalize_tasks_report(entries, Vec::new(), true, query)))
}

/// Checks `SYSDOC_CUSTOM_INVENTORY_DIR` and returns sandboxed `PackagesListReport` when active.
pub fn try_collect_sandbox_packages(
    fs_ops: &dyn PlatformFsOps,
    query: &PackagesListQuery,
) -> Result<Option<PackagesListReport>, CoreError> {
    validate_packages_list_query(query)?;
    let policy = DenyZonePolicy::from_context(fs_ops);
    let Some(sandbox_dir) = resolve_custom_inventory_dir(fs_ops, &policy)? else {
        return Ok(None);
    };

    let entries: Vec<InstalledPackageEntry> =
        load_sandbox_json_file(fs_ops, &sandbox_dir, "packages.json")?.unwrap_or_default();
    Ok(Some(finalize_packages_report(
        entries,
        Vec::new(),
        true,
        query,
    )))
}

pub fn finalize_services_report(
    entries: Vec<ServiceEntry>,
    availability_notes: Vec<AvailabilityNote>,
    sandbox_active: bool,
    query: &ServicesListQuery,
) -> ServicesListReport {
    let total_count = entries.len() as u32;
    let (services, matched_count) = filter_sort_and_count_services(entries, query);
    let returned_count = services.len() as u32;
    ServicesListReport {
        sandbox_active,
        total_count,
        matched_count,
        returned_count,
        services,
        availability_notes,
    }
}

pub fn finalize_tasks_report(
    entries: Vec<ScheduledTaskEntry>,
    availability_notes: Vec<AvailabilityNote>,
    sandbox_active: bool,
    query: &TasksListQuery,
) -> TasksListReport {
    let total_count = entries.len() as u32;
    let (tasks, matched_count) = filter_sort_and_count_tasks(entries, query);
    let returned_count = tasks.len() as u32;
    TasksListReport {
        sandbox_active,
        total_count,
        matched_count,
        returned_count,
        tasks,
        availability_notes,
    }
}

pub fn finalize_packages_report(
    entries: Vec<InstalledPackageEntry>,
    availability_notes: Vec<AvailabilityNote>,
    sandbox_active: bool,
    query: &PackagesListQuery,
) -> PackagesListReport {
    let total_count = entries.len() as u32;
    let (packages, matched_count) = filter_sort_and_count_packages(entries, query);
    let returned_count = packages.len() as u32;
    PackagesListReport {
        sandbox_active,
        total_count,
        matched_count,
        returned_count,
        packages,
        availability_notes,
    }
}

// --- Windows Inventory Parsers (`sc.exe queryex`, SCM Start Modes, Task Scheduler XML) ---

/// Maps Windows SCM `Start` DWORD values (`0..=4`) into normalized start modes.
pub const fn normalize_windows_scm_start_mode(start_dword: u32) -> &'static str {
    match start_dword {
        0..=2 => "auto",
        3 => "manual",
        4 => "disabled",
        _ => "unknown",
    }
}

/// Locale-independent parser for Windows `sc.exe queryex type= service state= all`.
///
/// Keys returned map lowercase `service_name` -> `(normalized_state, pid_opt)`.
/// Uses numeric `STATE : <code>` (`4` = running, `1|2|3|5|6|7` = stopped) and `PID : <u32>`.
pub fn parse_windows_sc_queryex(stdout: &str) -> BTreeMap<String, (String, Option<u32>)> {
    let mut map: BTreeMap<String, (String, Option<u32>)> = BTreeMap::new();
    let mut current_name: Option<String> = None;
    let mut current_state: Option<String> = None;
    let mut current_pid: Option<u32> = None;

    let flush = |map: &mut BTreeMap<String, (String, Option<u32>)>,
                 name: &mut Option<String>,
                 state: &mut Option<String>,
                 pid: &mut Option<u32>| {
        if let Some(svc) = name.take() {
            let st = state.take().unwrap_or_else(|| "unknown".to_string());
            let p = pid.take().filter(|v| *v > 0);
            map.insert(svc.to_lowercase(), (st, p));
        }
    };

    for raw_line in stdout.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((lhs, rhs)) = trimmed.split_once(':') else {
            continue;
        };
        let key = lhs.trim().to_ascii_uppercase();
        let val = rhs.trim();

        if key == "SERVICE_NAME" {
            flush(&mut map, &mut current_name, &mut current_state, &mut current_pid);
            if !val.is_empty() {
                current_name = Some(val.to_string());
            }
        } else if key == "STATE" {
            if let Some(code_tok) = val.split_whitespace().next() {
                if let Ok(code) = code_tok.parse::<u32>() {
                    let norm = match code {
                        4 => "running",
                        1..=3 | 5..=7 => "stopped",
                        _ => "unknown",
                    };
                    current_state = Some(norm.to_string());
                }
            }
        } else if key == "PID" {
            if let Some(pid_tok) = val.split_whitespace().next() {
                if let Ok(p) = pid_tok.parse::<u32>() {
                    current_pid = (p > 0).then_some(p);
                }
            }
        }
    }
    flush(&mut map, &mut current_name, &mut current_state, &mut current_pid);
    map
}

/// Decodes UTF-8 (with optional BOM) or UTF-16LE/BE bytes used by Windows Task Scheduler XML files.
pub fn decode_xml_bytes_lossy(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let text = String::from_utf8_lossy(bytes);
    text.strip_prefix('\u{feff}').unwrap_or(&text).to_string()
}

/// Parses a Windows Task Scheduler XML definition into a `ScheduledTaskEntry`.
pub fn parse_windows_task_xml(
    xml: &str,
    task_name: &str,
    location: &str,
    default_scope: StartupScope,
    current_username_lower: Option<&str>,
) -> Option<ScheduledTaskEntry> {
    if !xml.contains("<Task") {
        return None;
    }

    let settings_block = extract_xml_tag_body(xml, "Settings").unwrap_or(xml);
    let enabled_raw = extract_xml_tag_body(settings_block, "Enabled")
        .map(|s| s.trim().to_ascii_lowercase());
    let state = match enabled_raw.as_deref() {
        Some("false") => "disabled",
        Some("true") | None => "enabled",
        _ => "unknown",
    }
    .to_string();

    let principals_block = extract_xml_tag_body(xml, "Principals").unwrap_or("");
    let run_as = extract_xml_tag_body(principals_block, "UserId")
        .or_else(|| extract_xml_tag_body(principals_block, "GroupId"))
        .map(|s| xml_unescape(s.trim()))
        .filter(|s| !s.is_empty());

    let scope = match (&run_as, current_username_lower) {
        (Some(account), Some(cur_user)) if !cur_user.is_empty() => {
            let acc_lower = account.to_lowercase();
            if acc_lower == cur_user || acc_lower.ends_with(&format!("\\{cur_user}")) {
                StartupScope::User
            } else {
                default_scope
            }
        }
        _ => default_scope,
    };

    let exec_block = extract_xml_tag_body(xml, "Exec");
    let raw_cmd_tag = exec_block
        .and_then(|b| extract_xml_tag_body(b, "Command"))
        .map(|s| xml_unescape(s.trim()))
        .filter(|s| !s.is_empty());
    let raw_args_tag = exec_block
        .and_then(|b| extract_xml_tag_body(b, "Arguments"))
        .map(|s| xml_unescape(s.trim()))
        .filter(|s| !s.is_empty());

    let full_command = match (&raw_cmd_tag, &raw_args_tag) {
        (Some(c), Some(a)) => Some(format!("{c} {a}")),
        (Some(c), None) => Some(c.clone()),
        (None, _) => extract_xml_tag_body(xml, "ClassId")
            .map(|clsid| format!("COMHandler:{}", xml_unescape(clsid.trim()))),
    };

    let target_binary_path = raw_cmd_tag
        .as_deref()
        .and_then(extract_executable_path_from_command);

    let mut triggers = Vec::new();
    if let Some(trig_block) = extract_xml_tag_body(xml, "Triggers") {
        for (tag, label) in [
            ("CalendarTrigger", "calendar"),
            ("TimeTrigger", "time"),
            ("LogonTrigger", "logon"),
            ("BootTrigger", "boot"),
            ("EventTrigger", "event"),
            ("IdleTrigger", "idle"),
            ("RegistrationTrigger", "registration"),
            ("SessionStateChangeTrigger", "session_change"),
        ] {
            if trig_block.contains(&format!("<{tag}")) {
                triggers.push(label);
            }
        }
    }
    let schedule_summary = (!triggers.is_empty()).then(|| triggers.join(","));
    let task_id = compute_task_id(scope, "windows_task_scheduler", location, true);

    Some(ScheduledTaskEntry {
        task_id,
        name: task_name.to_string(),
        scope,
        state,
        schedule_summary,
        command: full_command,
        target_binary_path,
        location: location.to_string(),
        run_as,
        source: "windows_task_scheduler".to_string(),
    })
}

fn extract_xml_tag_body<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open_exact = format!("<{tag}>");
    let open_attr = format!("<{tag} ");
    let start_tag_pos = xml
        .find(&open_exact)
        .or_else(|| xml.find(&open_attr))?;
    let after_gt = xml[start_tag_pos..].find('>')? + start_tag_pos + 1;
    // Reject self-closing tag `<Tag .../>`
    if xml[start_tag_pos..after_gt].trim_end().ends_with("/>") {
        return None;
    }
    let close_tag = format!("</{tag}>");
    let end_pos = xml[after_gt..].find(&close_tag)? + after_gt;
    Some(&xml[after_gt..end_pos])
}

fn xml_unescape(raw: &str) -> String {
    raw.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

// --- Linux Inventory Parsers (`systemd`, `crontab`, `dpkg`, `rpm`, `flatpak`) ---

/// Parses `systemctl list-units --type=service --all --no-pager --plain --no-legend`.
///
/// Maps `unit_name` (e.g. `sshd.service`) -> `(active_state, sub_state, description)`.
pub fn parse_linux_systemctl_list_units(
    stdout: &str,
) -> BTreeMap<String, (String, String, Option<String>)> {
    let mut out = BTreeMap::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(unit) = parts.next() else {
            continue;
        };
        if !unit.ends_with(".service") {
            continue;
        }
        let Some(_load) = parts.next() else {
            continue;
        };
        let Some(active) = parts.next() else {
            continue;
        };
        let Some(sub) = parts.next() else {
            continue;
        };
        let desc: String = parts.collect::<Vec<_>>().join(" ");
        let norm_state = match active {
            "active" | "reloading" | "activating" => "running",
            "inactive" | "failed" | "deactivating" => "stopped",
            _ => "unknown",
        };
        out.insert(
            unit.to_string(),
            (
                norm_state.to_string(),
                sub.to_string(),
                (!desc.is_empty()).then_some(desc),
            ),
        );
    }
    out
}

/// Parses a Linux `systemd` `.service` unit file into a `ServiceEntry`.
pub fn parse_linux_systemd_service_unit(
    unit_name: &str,
    content: &str,
    scope: StartupScope,
    is_enabled_symlink_present: bool,
    runtime_state: Option<&(String, String, Option<String>)>,
) -> ServiceEntry {
    let mut description: Option<String> = None;
    let mut exec_start: Option<String> = None;
    let mut account: Option<String> = None;
    let mut has_install_section = false;
    let mut section = "";

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = &line[1..line.len() - 1];
            if section.eq_ignore_ascii_case("Install") {
                has_install_section = true;
            }
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        if section.eq_ignore_ascii_case("Unit") && key.eq_ignore_ascii_case("Description") {
            description = Some(val.to_string());
        } else if section.eq_ignore_ascii_case("Service") {
            if key.eq_ignore_ascii_case("ExecStart") && exec_start.is_none() {
                exec_start = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("User") {
                account = Some(val.to_string());
            }
        }
    }

    let start_mode = if is_enabled_symlink_present {
        "auto"
    } else if has_install_section {
        "disabled"
    } else {
        "static"
    }
    .to_string();

    let (state, rt_desc) = match runtime_state {
        Some((st, _sub, desc)) => (st.clone(), desc.clone()),
        None => (
            if is_enabled_symlink_present {
                "unknown".to_string()
            } else {
                "stopped".to_string()
            },
            None,
        ),
    };

    let binary_path = exec_start
        .as_deref()
        .and_then(extract_executable_path_from_command);
    let clean_name = unit_name.strip_suffix(".service").unwrap_or(unit_name);
    let service_id = compute_service_id(scope, "systemd", unit_name, false);

    ServiceEntry {
        service_id,
        name: clean_name.to_string(),
        display_name: description.or(rt_desc),
        scope,
        state,
        start_mode,
        binary_path,
        raw_command: exec_start,
        account,
        pid: None,
        source: "systemd".to_string(),
    }
}

/// Parses a Linux `systemd` `.timer` unit file into a `ScheduledTaskEntry`.
pub fn parse_linux_systemd_timer_unit(
    timer_name: &str,
    location: &str,
    content: &str,
    scope: StartupScope,
    is_enabled: bool,
    target_service_exec: Option<&str>,
) -> ScheduledTaskEntry {
    let mut schedules = Vec::new();
    let mut section = "";
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = &line[1..line.len() - 1];
            continue;
        }
        if !section.eq_ignore_ascii_case("Timer") {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if !val.is_empty()
                && (key.eq_ignore_ascii_case("OnCalendar")
                    || key.eq_ignore_ascii_case("OnBootSec")
                    || key.eq_ignore_ascii_case("OnUnitActiveSec")
                    || key.eq_ignore_ascii_case("OnStartupSec"))
            {
                schedules.push(format!("{key}={val}"));
            }
        }
    }

    let command = target_service_exec.map(ToString::to_string);
    let target_binary_path = target_service_exec.and_then(extract_executable_path_from_command);
    let task_id = compute_task_id(scope, "systemd_timer", location, false);

    ScheduledTaskEntry {
        task_id,
        name: timer_name.to_string(),
        scope,
        state: if is_enabled { "enabled" } else { "disabled" }.to_string(),
        schedule_summary: (!schedules.is_empty()).then(|| schedules.join("; ")),
        command,
        target_binary_path,
        location: location.to_string(),
        run_as: None,
        source: "systemd_timer".to_string(),
    }
}

/// Parses Linux `/etc/crontab`, `/etc/cron.d/*` (`has_user_column = true`), or user crontabs (`has_user_column = false`).
pub fn parse_linux_crontab_lines(
    content: &str,
    source_path: &str,
    scope: StartupScope,
    has_user_column: bool,
) -> Vec<ScheduledTaskEntry> {
    let mut out = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Skip environment variable assignments like `SHELL=/bin/sh` or `PATH=...`
        let first_tok = line.split_whitespace().next().unwrap_or("");
        if !first_tok.starts_with('@')
            && !first_tok.starts_with('*')
            && !first_tok.chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            continue;
        }

        let (schedule, run_as, cmd_str) = if first_tok.starts_with('@') {
            let mut it = line.splitn(if has_user_column { 3 } else { 2 }, char::is_whitespace);
            let sched = it.next().unwrap_or("").trim();
            let rest = it.next().unwrap_or("").trim_start();
            if has_user_column {
                let mut it2 = rest.splitn(2, char::is_whitespace);
                let usr = it2.next().unwrap_or("").trim();
                let cmd = it2.next().unwrap_or("").trim();
                if usr.is_empty() || cmd.is_empty() {
                    continue;
                }
                (sched.to_string(), Some(usr.to_string()), cmd.to_string())
            } else {
                if rest.is_empty() {
                    continue;
                }
                (sched.to_string(), None, rest.to_string())
            }
        } else {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            let min_tokens = if has_user_column { 7 } else { 6 };
            if tokens.len() < min_tokens {
                continue;
            }
            let sched = tokens[..5].join(" ");
            let usr = has_user_column.then(|| tokens[5].to_string());
            let cmd_tokens_skip = if has_user_column { 6 } else { 5 };
            let cmd = skip_n_whitespace_tokens(line, cmd_tokens_skip);
            if cmd.is_empty() {
                continue;
            }
            (sched, usr, cmd.to_string())
        };

        let location = format!("{source_path}:{}", idx + 1);
        let task_id = compute_task_id(scope, "cron", &location, false);
        let target_binary_path = extract_executable_path_from_command(&cmd_str);
        let base_name = Path::new(source_path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "cron".to_string());

        out.push(ScheduledTaskEntry {
            task_id,
            name: format!("{base_name}#{}", idx + 1),
            scope,
            state: "enabled".to_string(),
            schedule_summary: Some(schedule),
            command: Some(cmd_str),
            target_binary_path,
            location,
            run_as,
            source: "cron".to_string(),
        });
    }
    out
}

fn skip_n_whitespace_tokens(mut s: &str, count: usize) -> &str {
    for _ in 0..count {
        s = s.trim_start();
        let tok_len = s.find(char::is_whitespace).unwrap_or(s.len());
        s = &s[tok_len..];
    }
    s.trim()
}

/// Parses Debian/Ubuntu `/var/lib/dpkg/status` stanzas into installed packages.
pub fn parse_linux_dpkg_status(content: &str) -> Vec<InstalledPackageEntry> {
    let mut out = Vec::new();
    for stanza in content.split("\n\n") {
        let mut pkg_name: Option<String> = None;
        let mut status_installed = false;
        let mut version: Option<String> = None;
        let mut arch: Option<String> = None;
        let mut maintainer: Option<String> = None;

        for line in stanza.lines() {
            if line.starts_with(' ') || line.starts_with('\t') {
                continue;
            }
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("Package") {
                pkg_name = (!val.is_empty()).then(|| val.to_string());
            } else if key.eq_ignore_ascii_case("Status") {
                status_installed = val.split_whitespace().any(|t| t == "installed");
            } else if key.eq_ignore_ascii_case("Version") {
                version = (!val.is_empty()).then(|| val.to_string());
            } else if key.eq_ignore_ascii_case("Architecture") {
                arch = (!val.is_empty()).then(|| val.to_string());
            } else if key.eq_ignore_ascii_case("Maintainer") {
                maintainer = (!val.is_empty()).then(|| val.to_string());
            }
        }

        if status_installed {
            if let (Some(name), Some(ver)) = (pkg_name, version) {
                let package_id = compute_package_id(StartupScope::System, "dpkg", &name, &ver);
                out.push(InstalledPackageEntry {
                    package_id,
                    name,
                    version: ver,
                    publisher: maintainer,
                    architecture: arch,
                    source: "dpkg".to_string(),
                    scope: StartupScope::System,
                    install_location: None,
                    install_date: None,
                });
            }
        }
    }
    out
}

/// Parses `rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{VENDOR}\t%{INSTALLTIME}\n'`.
pub fn parse_linux_rpm_qa_lines(stdout: &str) -> Vec<InstalledPackageEntry> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        if cols.len() < 2 {
            continue;
        }
        let name = cols[0].trim();
        let ver = cols[1].trim();
        if name.is_empty() || ver.is_empty() {
            continue;
        }
        let arch = cols
            .get(2)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && *s != "(none)")
            .map(ToString::to_string);
        let vendor = cols
            .get(3)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && *s != "(none)")
            .map(ToString::to_string);
        let install_date = cols
            .get(4)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && *s != "(none)")
            .map(ToString::to_string);

        let package_id = compute_package_id(StartupScope::System, "rpm", name, ver);
        out.push(InstalledPackageEntry {
            package_id,
            name: name.to_string(),
            version: ver.to_string(),
            publisher: vendor,
            architecture: arch,
            source: "rpm".to_string(),
            scope: StartupScope::System,
            install_location: None,
            install_date,
        });
    }
    out
}

/// Parses a Flatpak `metadata` INI file into an `InstalledPackageEntry`.
pub fn parse_linux_flatpak_metadata(
    app_id: &str,
    branch_or_version: &str,
    arch: Option<String>,
    content: &str,
    scope: StartupScope,
    install_location: &str,
) -> Option<InstalledPackageEntry> {
    if app_id.trim().is_empty() {
        return None;
    }
    let mut name = app_id.to_string();
    for line in content.lines() {
        if let Some((k, v)) = line.trim().split_once('=') {
            if k.trim().eq_ignore_ascii_case("name") && !v.trim().is_empty() {
                name = v.trim().to_string();
                break;
            }
        }
    }
    let version = if branch_or_version.trim().is_empty() {
        "stable".to_string()
    } else {
        branch_or_version.trim().to_string()
    };
    let package_id = compute_package_id(scope, "flatpak", &name, &version);
    Some(InstalledPackageEntry {
        package_id,
        name,
        version,
        publisher: None,
        architecture: arch,
        source: "flatpak".to_string(),
        scope,
        install_location: Some(install_location.to_string()),
        install_date: None,
    })
}

// --- macOS Inventory Parsers (`launchctl list`, `launchd` plists, `/Applications/*.app` Info.plist) ---

/// Parses `/bin/launchctl list` tab-separated output (`PID\tStatus\tLabel`).
pub fn parse_macos_launchctl_list(stdout: &str) -> BTreeMap<String, (Option<u32>, i64)> {
    let mut out = BTreeMap::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("PID") {
            continue;
        }
        let mut cols = trimmed.split_whitespace();
        let Some(pid_col) = cols.next() else {
            continue;
        };
        let Some(status_col) = cols.next() else {
            continue;
        };
        let label: String = cols.collect::<Vec<_>>().join(" ");
        if label.is_empty() {
            continue;
        }
        let pid = (pid_col != "-").then(|| pid_col.parse::<u32>().ok()).flatten();
        let status = status_col.parse::<i64>().unwrap_or(0);
        out.insert(label, (pid, status));
    }
    out
}

/// Parses a macOS `LaunchAgents` / `LaunchDaemons` plist into a `ServiceEntry` and optional calendar/interval `ScheduledTaskEntry`.
pub fn parse_macos_launchd_service_and_task(
    plist_bytes: &[u8],
    location: &str,
    scope: StartupScope,
    launchctl_runtime: &BTreeMap<String, (Option<u32>, i64)>,
) -> Option<(ServiceEntry, Option<ScheduledTaskEntry>)> {
    let val = PlistValue::from_reader(Cursor::new(plist_bytes)).ok()?;
    let dict = val.as_dictionary()?;

    let label = dict
        .get("Label")
        .and_then(PlistValue::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();

    let disabled = dict
        .get("Disabled")
        .and_then(PlistValue::as_boolean)
        .unwrap_or(false);
    let run_at_load = dict
        .get("RunAtLoad")
        .and_then(PlistValue::as_boolean)
        .unwrap_or(false);
    let keep_alive = match dict.get("KeepAlive") {
        Some(PlistValue::Boolean(b)) => *b,
        Some(PlistValue::Dictionary(d)) => !d.is_empty(),
        _ => false,
    };
    let account = dict
        .get("UserName")
        .and_then(PlistValue::as_string)
        .map(ToString::to_string);

    let mut args_vec: Vec<String> = Vec::new();
    if let Some(prog) = dict.get("Program").and_then(PlistValue::as_string) {
        if !prog.trim().is_empty() {
            args_vec.push(prog.trim().to_string());
        }
    }
    if let Some(arr) = dict.get("ProgramArguments").and_then(PlistValue::as_array) {
        if args_vec.is_empty() {
            for item in arr {
                if let Some(s) = item.as_string() {
                    args_vec.push(s.to_string());
                }
            }
        } else {
            for item in arr.iter().skip(1) {
                if let Some(s) = item.as_string() {
                    args_vec.push(s.to_string());
                }
            }
        }
    }

    let binary_path = args_vec.first().cloned();
    let raw_command = (!args_vec.is_empty()).then(|| args_vec.join(" "));

    let start_mode = if disabled {
        "disabled"
    } else if run_at_load || keep_alive {
        "auto"
    } else {
        "manual"
    }
    .to_string();

    let (state, pid) = match launchctl_runtime.get(&label) {
        Some((Some(p), _)) => ("running".to_string(), Some(*p)),
        Some((None, _)) => (
            if disabled {
                "disabled".to_string()
            } else {
                "stopped".to_string()
            },
            None,
        ),
        None => (
            if disabled {
                "disabled".to_string()
            } else {
                "stopped".to_string()
            },
            None,
        ),
    };

    let service_id = compute_service_id(scope, "launchd", &label, true);
    let svc = ServiceEntry {
        service_id,
        name: label.clone(),
        display_name: Some(label.clone()),
        scope,
        state,
        start_mode,
        binary_path: binary_path.clone(),
        raw_command: raw_command.clone(),
        account: account.clone(),
        pid,
        source: "launchd".to_string(),
    };

    let start_interval = dict
        .get("StartInterval")
        .and_then(PlistValue::as_unsigned_integer)
        .or_else(|| {
            dict.get("StartInterval")
                .and_then(PlistValue::as_signed_integer)
                .and_then(|v| u64::try_from(v).ok())
        });
    let has_calendar = dict.contains_key("StartCalendarInterval");

    let task_opt = if start_interval.is_some() || has_calendar {
        let sched = match (start_interval, has_calendar) {
            (Some(sec), true) => format!("every {sec}s + calendar"),
            (Some(sec), false) => format!("every {sec}s"),
            (None, true) => "StartCalendarInterval".to_string(),
            (None, false) => String::new(),
        };
        let task_id = compute_task_id(scope, "launchd_scheduled", location, true);
        Some(ScheduledTaskEntry {
            task_id,
            name: label,
            scope,
            state: if disabled { "disabled" } else { "enabled" }.to_string(),
            schedule_summary: Some(sched),
            command: raw_command,
            target_binary_path: binary_path,
            location: location.to_string(),
            run_as: account,
            source: "launchd_scheduled".to_string(),
        })
    } else {
        None
    };

    Some((svc, task_opt))
}

/// Parses macOS `/Applications/*.app/Contents/Info.plist` into an `InstalledPackageEntry`.
pub fn parse_macos_app_info_plist(
    plist_bytes: &[u8],
    app_bundle_path: &Path,
    scope: StartupScope,
) -> Option<InstalledPackageEntry> {
    let val = PlistValue::from_reader(Cursor::new(plist_bytes)).ok()?;
    let dict = val.as_dictionary()?;

    let fallback_name = app_bundle_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();

    let name = dict
        .get("CFBundleDisplayName")
        .and_then(PlistValue::as_string)
        .or_else(|| dict.get("CFBundleName").and_then(PlistValue::as_string))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or(fallback_name);
    if name.is_empty() {
        return None;
    }

    let version = dict
        .get("CFBundleShortVersionString")
        .and_then(PlistValue::as_string)
        .or_else(|| dict.get("CFBundleVersion").and_then(PlistValue::as_string))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_string();

    let bundle_id = dict
        .get("CFBundleIdentifier")
        .and_then(PlistValue::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let package_id = compute_package_id(scope, "macos_applications", &name, &version);
    Some(InstalledPackageEntry {
        package_id,
        name,
        version,
        publisher: bundle_id,
        architecture: None,
        source: "macos_applications".to_string(),
        scope,
        install_location: Some(app_bundle_path.to_string_lossy().into_owned()),
        install_date: None,
    })
}

/// Scans a Homebrew Cellar root (`/opt/homebrew/Cellar` or `/usr/local/Cellar`) read-only.
pub fn scan_homebrew_cellar_dir(cellar_root: &Path) -> Vec<InstalledPackageEntry> {
    let Ok(formulae) = fs::read_dir(cellar_root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for f_entry in formulae.flatten() {
        let f_path = f_entry.path();
        let Ok(meta) = fs::symlink_metadata(&f_path) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        let name = f_entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || name.is_empty() {
            continue;
        }
        let Ok(versions) = fs::read_dir(&f_path) else {
            continue;
        };
        let mut ver_dirs: Vec<(String, PathBuf)> = versions
            .flatten()
            .filter_map(|v| {
                let vp = v.path();
                let vm = fs::symlink_metadata(&vp).ok()?;
                if !vm.is_dir() || vm.file_type().is_symlink() {
                    return None;
                }
                let vname = v.file_name().to_string_lossy().into_owned();
                (!vname.starts_with('.')).then_some((vname, vp))
            })
            .collect();
        ver_dirs.sort_by(|a, b| a.0.cmp(&b.0));
        if let Some((ver, vp)) = ver_dirs.pop() {
            let package_id = compute_package_id(StartupScope::System, "homebrew", &name, &ver);
            out.push(InstalledPackageEntry {
                package_id,
                name,
                version: ver,
                publisher: Some("Homebrew".to_string()),
                architecture: None,
                source: "homebrew".to_string(),
                scope: StartupScope::System,
                install_location: Some(vp.to_string_lossy().into_owned()),
                install_date: None,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_executable_paths_across_quoted_unquoted_and_systemd_commands() {
        assert_eq!(
            extract_executable_path_from_command(
                r#""C:\Program Files\Vendor App\agent.exe" --background --port 9000"#
            )
            .as_deref(),
            Some(r"C:\Program Files\Vendor App\agent.exe")
        );
        assert_eq!(
            extract_executable_path_from_command(
                r"C:\Program Files\Common Files\Updater\svc.exe -k netsvcs"
            )
            .as_deref(),
            Some(r"C:\Program Files\Common Files\Updater\svc.exe")
        );
        assert_eq!(
            extract_executable_path_from_command("-/usr/sbin/sshd -D").as_deref(),
            Some("/usr/sbin/sshd")
        );
    }

    #[test]
    fn parses_windows_sc_queryex_locale_independently_and_task_xml() {
        let sc_sample = "\
SERVICE_NAME: WinDefend\r\n\
        TYPE               : 10  WIN32_OWN_PROCESS\r\n\
        STATE              : 4  RUNNING\r\n\
                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)\r\n\
        PID                : 3412\r\n\
\r\n\
SERVICE_NAME: Spooler\r\n\
        STATE              : 1  STOPPED\r\n\
        PID                : 0\r\n";

        let parsed = parse_windows_sc_queryex(sc_sample);
        assert_eq!(
            parsed.get("windefend"),
            Some(&("running".to_string(), Some(3412)))
        );
        assert_eq!(parsed.get("spooler"), Some(&("stopped".to_string(), None)));

        let xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>DESKTOP\alice</UserId></Principal></Principals>
  <Settings><Enabled>true</Enabled></Settings>
  <Actions Context="Author">
    <Exec>
      <Command>"C:\Users\alice\Downloads\helper.exe"</Command>
      <Arguments>--silent</Arguments>
    </Exec>
  </Actions>
</Task>"#;
        let task = parse_windows_task_xml(
            xml,
            "AliceHelper",
            r"\AliceHelper",
            StartupScope::System,
            Some("alice"),
        )
        .expect("parse task xml");
        assert_eq!(task.scope, StartupScope::User);
        assert_eq!(task.state, "enabled");
        assert_eq!(task.schedule_summary.as_deref(), Some("logon"));
        assert_eq!(
            task.target_binary_path.as_deref(),
            Some(r"C:\Users\alice\Downloads\helper.exe")
        );
    }

    #[test]
    fn parses_linux_systemd_crontab_dpkg_and_rpm() {
        let systemctl_out = "\
sshd.service loaded active running OpenBSD Secure Shell server\n\
cron.service loaded inactive dead Regular background program processing daemon\n";
        let rt = parse_linux_systemctl_list_units(systemctl_out);
        let unit = "\
[Unit]\nDescription=OpenBSD Secure Shell server\n\
[Service]\nExecStart=/usr/sbin/sshd -D\nUser=root\n\
[Install]\nWantedBy=multi-user.target\n";
        let svc = parse_linux_systemd_service_unit(
            "sshd.service",
            unit,
            StartupScope::System,
            true,
            rt.get("sshd.service"),
        );
        assert_eq!(svc.name, "sshd");
        assert_eq!(svc.state, "running");
        assert_eq!(svc.start_mode, "auto");
        assert_eq!(svc.binary_path.as_deref(), Some("/usr/sbin/sshd"));

        let cron_text = "\
SHELL=/bin/sh\n\
# comment\n\
15 3 * * * root /usr/local/bin/backup.sh --full\n\
@reboot alice /tmp/boot_hook.sh\n";
        let cron_tasks =
            parse_linux_crontab_lines(cron_text, "/etc/crontab", StartupScope::System, true);
        assert_eq!(cron_tasks.len(), 2);
        assert_eq!(
            cron_tasks[0].target_binary_path.as_deref(),
            Some("/usr/local/bin/backup.sh")
        );
        assert_eq!(cron_tasks[1].schedule_summary.as_deref(), Some("@reboot"));
        assert_eq!(
            cron_tasks[1].target_binary_path.as_deref(),
            Some("/tmp/boot_hook.sh")
        );

        let dpkg = "\
Package: curl\nStatus: install ok installed\nArchitecture: amd64\nMaintainer: Debian\nVersion: 8.5.0-2ubuntu10\n\n\
Package: removed-pkg\nStatus: deinstall ok config-files\nVersion: 1.0\n";
        let pkgs = parse_linux_dpkg_status(dpkg);
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "curl");
        assert_eq!(pkgs[0].version, "8.5.0-2ubuntu10");

        let rpm = "bash\t5.2.26-3.fc40\tx86_64\tFedora Project\t1712000000\n";
        let rpm_pkgs = parse_linux_rpm_qa_lines(rpm);
        assert_eq!(rpm_pkgs.len(), 1);
        assert_eq!(rpm_pkgs[0].name, "bash");
        assert_eq!(rpm_pkgs[0].architecture.as_deref(), Some("x86_64"));
    }

    #[test]
    fn parses_macos_launchctl_launchd_plist_and_app_info_plist() {
        let launchctl_out = "PID\tStatus\tLabel\n412\t0\tcom.example.agent\n-\t0\tcom.example.idle\n";
        let rt = parse_macos_launchctl_list(launchctl_out);

        let plist_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>com.example.agent</string>
    <key>ProgramArguments</key>
    <array><string>/Users/alice/Downloads/agent</string><string>--daemon</string></array>
    <key>RunAtLoad</key><true/>
    <key>StartInterval</key><integer>3600</integer>
</dict>
</plist>"#;
        let (svc, task_opt) = parse_macos_launchd_service_and_task(
            plist_xml,
            "/Users/alice/Library/LaunchAgents/com.example.agent.plist",
            StartupScope::User,
            &rt,
        )
        .expect("parse launchd plist");
        assert_eq!(svc.state, "running");
        assert_eq!(svc.pid, Some(412));
        assert_eq!(svc.start_mode, "auto");
        let task = task_opt.expect("scheduled launchd task");
        assert_eq!(task.schedule_summary.as_deref(), Some("every 3600s"));
        assert_eq!(
            task.target_binary_path.as_deref(),
            Some("/Users/alice/Downloads/agent")
        );

        let app_plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>CFBundleDisplayName</key><string>Visual Studio Code</string>
    <key>CFBundleShortVersionString</key><string>1.96.0</string>
    <key>CFBundleIdentifier</key><string>com.microsoft.VSCode</string>
</dict></plist>"#;
        let pkg = parse_macos_app_info_plist(
            app_plist,
            Path::new("/Applications/Visual Studio Code.app"),
            StartupScope::System,
        )
        .expect("parse app Info.plist");
        assert_eq!(pkg.name, "Visual Studio Code");
        assert_eq!(pkg.version, "1.96.0");
        assert_eq!(pkg.publisher.as_deref(), Some("com.microsoft.VSCode"));
    }
}

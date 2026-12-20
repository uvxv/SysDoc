//! Windows startup discovery and reversible user-scoped mutations (`HKCU\...\Run` & User Startup folder).

use std::borrow::Cow;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use sysdoc_core::{
    AvailabilityNote, CoreError, StartupAction, StartupEntry, StartupKind, StartupListQuery,
    StartupListReport, StartupScope, StartupState,
};
use sysdoc_guard::{
    normalize_policy_path, BackupReceipt, DenyZonePolicy, GuardEngine, GuardError,
    NewStartupBackup, PlatformGuardContext, SafeStartupMutator, StartupBackupFormat,
    StartupMutationExecution, VerifiedBackupSnapshot, VerifiedExecutionToken,
};
use winreg::enums::{
    RegType, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_BINARY, REG_DWORD,
    REG_DWORD_BIG_ENDIAN, REG_EXPAND_SZ, REG_FULL_RESOURCE_DESCRIPTOR, REG_LINK, REG_MULTI_SZ,
    REG_NONE, REG_QWORD, REG_RESOURCE_LIST, REG_RESOURCE_REQUIREMENTS_LIST, REG_SZ,
};
use winreg::types::FromRegValue;
use winreg::{RegKey, RegValue};

use crate::keystore_fs::PlatformFsOps;
use crate::startup_common::{
    atomic_write_startup_file, build_startup_list_report, compute_file_content_sha256,
    compute_registry_content_sha256, compute_startup_entry_id,
    ensure_safe_user_startup_file_target,
};
use crate::windows::WindowsPlatformProvider;

const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_ONCE_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
const WOW64_RUN_SUBKEY: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
const DISABLED_HKCU_RUN_SUBKEY: &str = r"Software\SysDoc\DisabledStartup\Run";
const HKCU_RUN_LOCATION_PREFIX: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\";

pub(crate) fn discover_windows_startup(
    provider: &WindowsPlatformProvider,
    query: &StartupListQuery,
) -> Result<StartupListReport, CoreError> {
    let mut entries: Vec<StartupEntry> = Vec::new();
    let mut notes: Vec<AvailabilityNote> = Vec::new();

    // 1. User HKCU Run (enabled) + quarantined disabled HKCU Run values
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    collect_registry_key(
        &hkcu,
        RUN_SUBKEY,
        "HKCU",
        StartupScope::User,
        StartupKind::WindowsRegistryRun,
        StartupState::Enabled,
        true,
        None,
        &mut entries,
        &mut notes,
    );
    collect_disabled_hkcu_run(&hkcu, &mut entries);

    // 2. User HKCU RunOnce (transient one-shot hooks -> read-only)
    collect_registry_key(
        &hkcu,
        RUN_ONCE_SUBKEY,
        "HKCU",
        StartupScope::User,
        StartupKind::WindowsRegistryRunOnce,
        StartupState::Enabled,
        false,
        Some("run_once_transient_entry_read_only"),
        &mut entries,
        &mut notes,
    );

    // 3. Machine-wide HKLM Run / RunOnce / WOW6432Node Run (system -> read-only)
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    collect_registry_key(
        &hklm,
        RUN_SUBKEY,
        "HKLM",
        StartupScope::System,
        StartupKind::WindowsRegistryRun,
        StartupState::Enabled,
        false,
        Some("system_scoped_read_only"),
        &mut entries,
        &mut notes,
    );
    collect_registry_key(
        &hklm,
        WOW64_RUN_SUBKEY,
        "HKLM",
        StartupScope::System,
        StartupKind::WindowsRegistryRun,
        StartupState::Enabled,
        false,
        Some("system_scoped_read_only"),
        &mut entries,
        &mut notes,
    );
    collect_registry_key(
        &hklm,
        RUN_ONCE_SUBKEY,
        "HKLM",
        StartupScope::System,
        StartupKind::WindowsRegistryRunOnce,
        StartupState::Enabled,
        false,
        Some("system_scoped_read_only"),
        &mut entries,
        &mut notes,
    );

    // 4. User Startup folder (enabled) + quarantined disabled startup-folder items
    if let Some(user_startup_dir) = user_startup_folder_path(provider) {
        collect_startup_folder_entries(
            provider,
            &user_startup_dir,
            &user_startup_dir,
            StartupScope::User,
            StartupState::Enabled,
            &mut entries,
        );
        let quarantine_dir = disabled_startup_folder_dir(provider);
        if quarantine_dir.is_dir() {
            collect_startup_folder_entries(
                provider,
                &quarantine_dir,
                &user_startup_dir,
                StartupScope::User,
                StartupState::Disabled,
                &mut entries,
            );
        }
    }

    // 5. Common (All Users) Startup folder (system -> read-only)
    if let Some(common_dir) = common_startup_folder_path() {
        collect_startup_folder_entries(
            provider,
            &common_dir,
            &common_dir,
            StartupScope::System,
            StartupState::Enabled,
            &mut entries,
        );
    }

    // 6. Unprivileged readable Scheduled Tasks discovery
    collect_unprivileged_scheduled_tasks(&mut entries, &mut notes);

    Ok(build_startup_list_report(entries, notes, false, query))
}

#[allow(clippy::too_many_arguments)]
fn collect_registry_key(
    hive: &RegKey,
    subkey_path: &str,
    hive_label: &str,
    scope: StartupScope,
    kind: StartupKind,
    state: StartupState,
    modifiable: bool,
    unmodifiable_reason: Option<&str>,
    out: &mut Vec<StartupEntry>,
    notes: &mut Vec<AvailabilityNote>,
) {
    let key = match hive.open_subkey_with_flags(subkey_path, KEY_READ) {
        Ok(k) => k,
        Err(err) if err.kind() == ErrorKind::NotFound => return,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            notes.push(AvailabilityNote {
                field: format!("{hive_label}\\{subkey_path}"),
                reason: "os_permission_boundary_unprivileged".to_string(),
            });
            return;
        }
        Err(_) => return,
    };

    for val_res in key.enum_values() {
        let Ok((val_name, reg_val)) = val_res else {
            continue;
        };
        if val_name.trim().is_empty() {
            continue;
        }
        let location = format!(r"{hive_label}\{subkey_path}\{val_name}");
        let entry_id = compute_startup_entry_id(scope, kind, &location, true);
        let reg_type_u32 = reg_type_to_u32(&reg_val.vtype);
        let content_sha256 =
            compute_registry_content_sha256(scope, state, &val_name, reg_type_u32, &reg_val.bytes);
        let command = String::from_reg_value(&reg_val)
            .ok()
            .filter(|s| !s.trim().is_empty());

        let source_description = match (scope, kind) {
            (StartupScope::User, StartupKind::WindowsRegistryRun) => {
                format!("Current-user Windows Registry Run key ({hive_label}\\{subkey_path})")
            }
            (StartupScope::User, _) => {
                format!("Current-user Windows Registry RunOnce key ({hive_label}\\{subkey_path}, one-time)")
            }
            (StartupScope::System, _) => {
                format!("Machine-wide Windows Registry startup key ({hive_label}\\{subkey_path}, read-only)")
            }
        };
        let cmd_text = command.as_deref().unwrap_or("<binary registry value>");
        let effect_summary = format!("Runs '{cmd_text}' automatically during Windows logon.");

        out.push(StartupEntry {
            entry_id,
            name: val_name,
            scope,
            kind,
            state,
            command,
            location,
            modifiable,
            unmodifiable_reason: unmodifiable_reason.map(str::to_string),
            source_description,
            effect_summary,
            content_sha256,
        });
    }
}

fn collect_disabled_hkcu_run(hkcu: &RegKey, out: &mut Vec<StartupEntry>) {
    let Ok(key) = hkcu.open_subkey_with_flags(DISABLED_HKCU_RUN_SUBKEY, KEY_READ) else {
        return;
    };
    for val_res in key.enum_values() {
        let Ok((val_name, reg_val)) = val_res else {
            continue;
        };
        if val_name.trim().is_empty() {
            continue;
        }
        let canonical_location = format!("{HKCU_RUN_LOCATION_PREFIX}{val_name}");
        // Skip if an active enabled value with the same name also exists in HKCU Run.
        if out
            .iter()
            .any(|e| e.location.eq_ignore_ascii_case(&canonical_location))
        {
            continue;
        }
        let entry_id = compute_startup_entry_id(
            StartupScope::User,
            StartupKind::WindowsRegistryRun,
            &canonical_location,
            true,
        );
        let reg_type_u32 = reg_type_to_u32(&reg_val.vtype);
        let content_sha256 = compute_registry_content_sha256(
            StartupScope::User,
            StartupState::Disabled,
            &val_name,
            reg_type_u32,
            &reg_val.bytes,
        );
        let command = String::from_reg_value(&reg_val)
            .ok()
            .filter(|s| !s.trim().is_empty());
        let cmd_text = command.as_deref().unwrap_or("<binary registry value>");
        let effect_summary =
            format!("Disabled; will not launch '{cmd_text}' at Windows logon unless re-enabled.");

        out.push(StartupEntry {
            entry_id,
            name: val_name,
            scope: StartupScope::User,
            kind: StartupKind::WindowsRegistryRun,
            state: StartupState::Disabled,
            command,
            location: canonical_location,
            modifiable: true,
            unmodifiable_reason: None,
            source_description: format!(
                "Disabled current-user Registry Run entry (quarantined in HKCU\\{DISABLED_HKCU_RUN_SUBKEY})"
            ),
            effect_summary,
            content_sha256,
        });
    }
}

fn collect_startup_folder_entries(
    provider: &WindowsPlatformProvider,
    scan_dir: &Path,
    logical_startup_dir: &Path,
    scope: StartupScope,
    state: StartupState,
    out: &mut Vec<StartupEntry>,
) {
    let Ok(read_dir) = fs::read_dir(scan_dir) else {
        return;
    };
    let norm_logical_dir = normalize_policy_path(logical_startup_dir);

    for item in read_dir.flatten() {
        let file_name = item.file_name().to_string_lossy().into_owned();
        if file_name.starts_with('.') || file_name.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }

        let actual_path = item.path();
        let is_link = provider
            .is_symlink_or_reparse_point(&actual_path)
            .unwrap_or(true);
        if !is_link {
            let Ok(meta) = fs::symlink_metadata(&actual_path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
        }

        let logical_path = norm_logical_dir.join(&file_name);
        let location = logical_path.to_string_lossy().into_owned();
        if out
            .iter()
            .any(|e| e.location.eq_ignore_ascii_case(&location))
        {
            continue;
        }

        let raw_bytes = if is_link {
            Vec::new()
        } else {
            match fs::read(&actual_path) {
                Ok(b) => b,
                Err(_) => continue,
            }
        };

        let (modifiable, unmodifiable_reason) = if is_link {
            (false, Some("symlink_target_read_only".to_string()))
        } else if scope == StartupScope::System {
            (false, Some("system_scoped_read_only".to_string()))
        } else {
            (true, None)
        };

        let entry_id =
            compute_startup_entry_id(scope, StartupKind::WindowsStartupFolder, &location, true);
        let content_sha256 = compute_file_content_sha256(state, &raw_bytes);

        let source_description = match (scope, state) {
            (StartupScope::User, StartupState::Enabled) => format!(
                "Current-user Windows Startup folder ({})",
                norm_logical_dir.display()
            ),
            (StartupScope::User, _) => format!(
                "Disabled current-user Windows Startup folder item ({})",
                norm_logical_dir.display()
            ),
            (StartupScope::System, _) => format!(
                "All-users Common Startup folder ({}, read-only)",
                norm_logical_dir.display()
            ),
        };
        let effect_summary = match state {
            StartupState::Enabled => {
                format!("Executes Startup folder item '{file_name}' when the user signs in.")
            }
            StartupState::Disabled => {
                format!("Startup folder item '{file_name}' is disabled and quarantined.")
            }
            StartupState::Unknown => format!("Startup folder item '{file_name}'."),
        };

        out.push(StartupEntry {
            entry_id,
            name: file_name.clone(),
            scope,
            kind: StartupKind::WindowsStartupFolder,
            state,
            command: Some(location.clone()),
            location,
            modifiable,
            unmodifiable_reason,
            source_description,
            effect_summary,
            content_sha256,
        });
    }
}

fn collect_unprivileged_scheduled_tasks(
    out: &mut Vec<StartupEntry>,
    notes: &mut Vec<AvailabilityNote>,
) {
    let sys_root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let tasks_root = sys_root.join("System32").join("Tasks");
    if !tasks_root.is_dir() {
        return;
    }

    let mut skipped_restricted = false;
    let mut visited: usize = 0;
    scan_tasks_dir(
        &tasks_root,
        &tasks_root,
        0,
        &mut visited,
        &mut skipped_restricted,
        out,
    );

    if skipped_restricted {
        notes.push(AvailabilityNote {
            field: "windows.scheduled_tasks".to_string(),
            reason: "restricted_tasks_skipped_unprivileged".to_string(),
        });
    }
}

fn scan_tasks_dir(
    root: &Path,
    dir: &Path,
    depth: usize,
    visited: &mut usize,
    skipped_restricted: &mut bool,
    out: &mut Vec<StartupEntry>,
) {
    if depth > 3 || *visited >= 200 {
        return;
    }
    let read_dir = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) => {
            if err.kind() == ErrorKind::PermissionDenied {
                *skipped_restricted = true;
            }
            return;
        }
    };

    for entry_res in read_dir {
        if *visited >= 200 {
            break;
        }
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                if err.kind() == ErrorKind::PermissionDenied {
                    *skipped_restricted = true;
                }
                continue;
            }
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if depth == 0 && name.eq_ignore_ascii_case("Microsoft") {
            // Skip built-in OS maintenance tree under Tasks\Microsoft.
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            *skipped_restricted = true;
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            scan_tasks_dir(root, &path, depth + 1, visited, skipped_restricted, out);
            continue;
        }
        if !meta.is_file() || meta.len() > 262_144 {
            continue;
        }
        *visited += 1;
        let raw_bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(err) => {
                if err.kind() == ErrorKind::PermissionDenied {
                    *skipped_restricted = true;
                }
                continue;
            }
        };
        let xml = decode_task_xml(&raw_bytes);
        if !xml.contains("<LogonTrigger") && !xml.contains("<BootTrigger") {
            continue;
        }
        let state = if xml.contains("<Enabled>false</Enabled>")
            || xml.contains("<Enabled>False</Enabled>")
        {
            StartupState::Disabled
        } else {
            StartupState::Enabled
        };
        let command = extract_xml_tag(&xml, "Command");
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        let location = format!(r"TaskScheduler\{rel}");
        let entry_id = compute_startup_entry_id(
            StartupScope::System,
            StartupKind::WindowsScheduledTask,
            &location,
            true,
        );
        let content_sha256 = compute_file_content_sha256(state, &raw_bytes);
        let cmd_desc = command.as_deref().unwrap_or("<scheduled action>");
        let effect_summary = format!("Scheduled task running '{cmd_desc}' on logon or boot.");

        out.push(StartupEntry {
            entry_id,
            name,
            scope: StartupScope::System,
            kind: StartupKind::WindowsScheduledTask,
            state,
            command,
            location,
            modifiable: false,
            unmodifiable_reason: Some("scheduled_task_read_only".to_string()),
            source_description: "Windows Task Scheduler logon/boot task (read-only)".to_string(),
            effect_summary,
            content_sha256,
        });
    }
}

fn decode_task_xml(raw: &[u8]) -> String {
    // Windows Task Scheduler XML files are typically UTF-16LE with BOM 0xFF 0xFE.
    if raw.starts_with(&[0xFF, 0xFE]) && raw.len().is_multiple_of(2) {
        let (pairs, _) = raw[2..].as_chunks::<2>();
        let units: Vec<u16> = pairs.iter().copied().map(u16::from_le_bytes).collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(raw).into_owned()
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    let val = xml[start..end].trim().trim_matches('"');
    (!val.is_empty()).then(|| val.to_string())
}

fn user_startup_folder_path(provider: &WindowsPlatformProvider) -> Option<PathBuf> {
    if let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
        return Some(
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        );
    }
    provider.user_home_dir().map(|home| {
        home.join("AppData")
            .join("Roaming")
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup")
    })
}

fn common_startup_folder_path() -> Option<PathBuf> {
    let prog_data = std::env::var_os("ProgramData")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    let dir = prog_data
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("StartUp");
    dir.exists().then_some(dir)
}

fn disabled_startup_folder_dir(provider: &WindowsPlatformProvider) -> PathBuf {
    provider
        .guard_data_dir()
        .join("disabled_startup")
        .join("startup_folder")
}

fn parse_hkcu_run_value_name(location: &str) -> Result<String, GuardError> {
    if location.len() <= HKCU_RUN_LOCATION_PREFIX.len()
        || !location[..HKCU_RUN_LOCATION_PREFIX.len()]
            .eq_ignore_ascii_case(HKCU_RUN_LOCATION_PREFIX)
    {
        return Err(GuardError::PolicyDenied(format!(
            "registry startup location '{location}' is not inside user-scoped '{HKCU_RUN_LOCATION_PREFIX}'"
        )));
    }
    let value_name = &location[HKCU_RUN_LOCATION_PREFIX.len()..];
    if value_name.trim().is_empty() || value_name.contains('\\') || value_name.contains('\0') {
        return Err(GuardError::PolicyDenied(format!(
            "invalid registry value name in '{location}'"
        )));
    }
    Ok(value_name.to_string())
}

fn validate_user_startup_folder_file(
    provider: &WindowsPlatformProvider,
    policy: &DenyZonePolicy,
    location: &str,
) -> Result<(PathBuf, PathBuf, String), GuardError> {
    let startup_dir = user_startup_folder_path(provider).ok_or_else(|| {
        GuardError::PolicyDenied(
            "Windows user Startup folder path could not be resolved".to_string(),
        )
    })?;
    let target_path = PathBuf::from(location);
    ensure_safe_user_startup_file_target(provider, policy, &startup_dir, &target_path)?;

    let file_name = target_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty() && !n.eq_ignore_ascii_case("desktop.ini"))
        .ok_or_else(|| {
            GuardError::PolicyDenied(format!(
                "invalid Windows Startup folder target '{}'",
                target_path.display()
            ))
        })?;
    if target_path.parent().map(normalize_policy_path) != Some(normalize_policy_path(&startup_dir))
    {
        return Err(GuardError::PolicyDenied(format!(
            "Startup folder target '{}' must reside directly inside '{}'",
            target_path.display(),
            startup_dir.display()
        )));
    }
    Ok((startup_dir, target_path, file_name))
}

pub(crate) fn validate_windows_restore_target(
    provider: &WindowsPlatformProvider,
    policy: &DenyZonePolicy,
    kind: StartupKind,
    location: &str,
) -> Result<(), GuardError> {
    match kind {
        StartupKind::WindowsRegistryRun => {
            let _ = parse_hkcu_run_value_name(location)?;
            Ok(())
        }
        StartupKind::WindowsStartupFolder => {
            let _ = validate_user_startup_folder_file(provider, policy, location)?;
            Ok(())
        }
        other => Err(GuardError::PolicyDenied(format!(
            "Windows startup kind '{}' is read-only and cannot be modified or restored",
            other.as_str()
        ))),
    }
}

pub(crate) fn prepare_windows_toggle_backup(
    provider: &WindowsPlatformProvider,
    engine: &GuardEngine<'_>,
    token: &VerifiedExecutionToken,
) -> Result<BackupReceipt, GuardError> {
    let manifest = token.startup_manifest()?;
    let policy = engine.deny_zone_policy_strict()?;

    match manifest.kind {
        StartupKind::WindowsRegistryRun => {
            let val_name = parse_hkcu_run_value_name(&manifest.location)?;
            let hkcu = RegKey::predef(HKEY_CURRENT_USER);
            let (current_state, reg_val) = read_hkcu_run_or_disabled(&hkcu, &val_name)?;
            let reg_type_u32 = reg_type_to_u32(&reg_val.vtype);
            let actual_sha = compute_registry_content_sha256(
                StartupScope::User,
                current_state,
                &val_name,
                reg_type_u32,
                &reg_val.bytes,
            );
            if Some(actual_sha.as_str()) != manifest.expected_content_sha256.as_deref() {
                return Err(GuardError::PolicyDenied(format!(
                    "TOCTOU mismatch on HKCU Run value '{val_name}': modified since startup.preview"
                )));
            }

            engine
                .backup_manager()
                .create_and_verify_backup(NewStartupBackup {
                    entry_id: manifest.entry_id.clone(),
                    name: manifest.name.clone(),
                    scope: StartupScope::User,
                    kind: StartupKind::WindowsRegistryRun,
                    location: manifest.location.clone(),
                    original_state: current_state,
                    format: StartupBackupFormat::WindowsRegistryValue,
                    reg_value_type: Some(reg_type_u32),
                    raw_payload: reg_val.bytes.into_owned(),
                })
        }
        StartupKind::WindowsStartupFolder => {
            let (_startup_dir, active_path, file_name) =
                validate_user_startup_folder_file(provider, &policy, &manifest.location)?;
            let quarantine_dir = disabled_startup_folder_dir(provider);
            let quarantine_path = quarantine_dir.join(&file_name);

            let (current_state, source_path) = if active_path.exists() {
                (StartupState::Enabled, active_path)
            } else if quarantine_path.exists() {
                if provider
                    .is_symlink_or_reparse_point(&quarantine_path)
                    .unwrap_or(true)
                {
                    return Err(GuardError::UnsafeTarget(format!(
                        "quarantined startup item '{}' must not be a symlink or reparse point",
                        quarantine_path.display()
                    )));
                }
                (StartupState::Disabled, quarantine_path)
            } else {
                return Err(GuardError::PolicyDenied(format!(
                    "Windows Startup folder item '{}' no longer exists",
                    manifest.location
                )));
            };

            let raw_bytes = fs::read(&source_path).map_err(|err| {
                GuardError::PolicyDenied(format!(
                    "failed to read Startup folder item '{}': {err}",
                    source_path.display()
                ))
            })?;
            let actual_sha = compute_file_content_sha256(current_state, &raw_bytes);
            if Some(actual_sha.as_str()) != manifest.expected_content_sha256.as_deref() {
                return Err(GuardError::PolicyDenied(format!(
                    "TOCTOU mismatch on Startup folder item '{}': modified since startup.preview",
                    manifest.entry_id
                )));
            }

            engine
                .backup_manager()
                .create_and_verify_backup(NewStartupBackup {
                    entry_id: manifest.entry_id.clone(),
                    name: manifest.name.clone(),
                    scope: StartupScope::User,
                    kind: StartupKind::WindowsStartupFolder,
                    location: manifest.location.clone(),
                    original_state: current_state,
                    format: StartupBackupFormat::QuarantinedFile,
                    reg_value_type: None,
                    raw_payload: raw_bytes,
                })
        }
        other => Err(GuardError::PolicyDenied(format!(
            "Windows startup kind '{}' is not modifiable",
            other.as_str()
        ))),
    }
}

pub(crate) struct WindowsStartupMutator<'a> {
    provider: &'a WindowsPlatformProvider,
}

impl<'a> WindowsStartupMutator<'a> {
    pub(crate) fn new(provider: &'a WindowsPlatformProvider) -> Self {
        Self { provider }
    }
}

impl SafeStartupMutator for WindowsStartupMutator<'_> {
    fn apply_startup_toggle(
        &self,
        token: VerifiedExecutionToken,
        backup_receipt: BackupReceipt,
    ) -> Result<StartupMutationExecution, GuardError> {
        let manifest = token.startup_manifest()?;
        let policy = DenyZonePolicy::from_context_strict(self.provider)?;

        let (previous_state, resulting_state) = match manifest.kind {
            StartupKind::WindowsRegistryRun => {
                let val_name = parse_hkcu_run_value_name(&manifest.location)?;
                let hkcu = RegKey::predef(HKEY_CURRENT_USER);
                let (cur_state, reg_val) = read_hkcu_run_or_disabled(&hkcu, &val_name)?;
                let reg_type_u32 = reg_type_to_u32(&reg_val.vtype);
                let actual_sha = compute_registry_content_sha256(
                    StartupScope::User,
                    cur_state,
                    &val_name,
                    reg_type_u32,
                    &reg_val.bytes,
                );
                if Some(actual_sha.as_str()) != manifest.expected_content_sha256.as_deref() {
                    return Err(GuardError::PolicyDenied(format!(
                        "TOCTOU mismatch on HKCU Run value '{val_name}'"
                    )));
                }

                match manifest.action {
                    StartupAction::Disable => {
                        let (quarantine_key, _) = hkcu
                            .create_subkey(DISABLED_HKCU_RUN_SUBKEY)
                            .map_err(|err| {
                                GuardError::UnsafeTarget(format!(
                                    "failed to open HKCU disabled startup subkey: {err}"
                                ))
                            })?;
                        quarantine_key
                            .set_raw_value(&val_name, &reg_val)
                            .map_err(|err| {
                                GuardError::UnsafeTarget(format!(
                                    "failed to quarantine HKCU Run value '{val_name}': {err}"
                                ))
                            })?;
                        if let Ok(run_key) =
                            hkcu.open_subkey_with_flags(RUN_SUBKEY, KEY_READ | KEY_WRITE)
                        {
                            let _ = run_key.delete_value(&val_name);
                        }
                        (cur_state, StartupState::Disabled)
                    }
                    StartupAction::Enable => {
                        let (run_key, _) = hkcu.create_subkey(RUN_SUBKEY).map_err(|err| {
                            GuardError::UnsafeTarget(format!(
                                "failed to open HKCU Run subkey: {err}"
                            ))
                        })?;
                        run_key.set_raw_value(&val_name, &reg_val).map_err(|err| {
                            GuardError::UnsafeTarget(format!(
                                "failed to enable HKCU Run value '{val_name}': {err}"
                            ))
                        })?;
                        if let Ok(q_key) = hkcu
                            .open_subkey_with_flags(DISABLED_HKCU_RUN_SUBKEY, KEY_READ | KEY_WRITE)
                        {
                            let _ = q_key.delete_value(&val_name);
                        }
                        (cur_state, StartupState::Enabled)
                    }
                    StartupAction::Restore => {
                        return Err(GuardError::PolicyDenied(
                            "apply_startup_toggle called with Restore action".to_string(),
                        ));
                    }
                }
            }
            StartupKind::WindowsStartupFolder => {
                let (startup_dir, active_path, file_name) =
                    validate_user_startup_folder_file(self.provider, &policy, &manifest.location)?;
                let quarantine_dir = disabled_startup_folder_dir(self.provider);
                self.provider.ensure_private_dir(&quarantine_dir)?;
                let quarantine_path = quarantine_dir.join(&file_name);

                let (cur_state, raw_bytes) = if active_path.exists() {
                    let b = fs::read(&active_path).map_err(|err| {
                        GuardError::UnsafeTarget(format!(
                            "failed to read '{}': {err}",
                            active_path.display()
                        ))
                    })?;
                    (StartupState::Enabled, b)
                } else {
                    let b = fs::read(&quarantine_path).map_err(|err| {
                        GuardError::UnsafeTarget(format!(
                            "failed to read '{}': {err}",
                            quarantine_path.display()
                        ))
                    })?;
                    (StartupState::Disabled, b)
                };

                let actual_sha = compute_file_content_sha256(cur_state, &raw_bytes);
                if Some(actual_sha.as_str()) != manifest.expected_content_sha256.as_deref() {
                    return Err(GuardError::PolicyDenied(format!(
                        "TOCTOU mismatch on Startup folder item '{}'",
                        manifest.entry_id
                    )));
                }

                match manifest.action {
                    StartupAction::Disable => {
                        write_private_quarantine_file(&quarantine_path, &raw_bytes)?;
                        if active_path.exists() {
                            fs::remove_file(&active_path).map_err(|err| {
                                GuardError::UnsafeTarget(format!(
                                    "failed to remove disabled item from Startup folder '{}': {err}",
                                    active_path.display()
                                ))
                            })?;
                        }
                        (cur_state, StartupState::Disabled)
                    }
                    StartupAction::Enable => {
                        atomic_write_startup_file(
                            self.provider,
                            &policy,
                            &startup_dir,
                            &active_path,
                            &raw_bytes,
                        )?;
                        let _ = fs::remove_file(&quarantine_path);
                        (cur_state, StartupState::Enabled)
                    }
                    StartupAction::Restore => {
                        return Err(GuardError::PolicyDenied(
                            "apply_startup_toggle called with Restore action".to_string(),
                        ));
                    }
                }
            }
            other => {
                return Err(GuardError::PolicyDenied(format!(
                    "Windows startup kind '{}' is not modifiable",
                    other.as_str()
                )));
            }
        };

        let post_check_verified = resulting_state == manifest.target_post_state;
        Ok(StartupMutationExecution {
            entry_id: manifest.entry_id.clone(),
            name: manifest.name.clone(),
            location: manifest.location.clone(),
            previous_state: Some(previous_state),
            resulting_state,
            backup_id: backup_receipt.backup_id().to_string(),
            backup_path: backup_receipt.backup_path().to_string_lossy().into_owned(),
            post_check_verified,
        })
    }

    fn apply_startup_restore(
        &self,
        token: VerifiedExecutionToken,
        verified_backup: VerifiedBackupSnapshot,
    ) -> Result<StartupMutationExecution, GuardError> {
        let manifest = token.startup_manifest()?;
        let snap = verified_backup.snapshot();
        if Some(snap.backup_id.as_str()) != manifest.backup_id.as_deref()
            || Some(snap.payload_sha256.as_str())
                != manifest.expected_backup_payload_sha256.as_deref()
        {
            return Err(GuardError::ManifestMismatch(
                "verified backup does not match signed restore manifest".to_string(),
            ));
        }

        let policy = DenyZonePolicy::from_context_strict(self.provider)?;
        validate_windows_restore_target(self.provider, &policy, snap.kind, &snap.location)?;

        match snap.kind {
            StartupKind::WindowsRegistryRun => {
                let val_name = parse_hkcu_run_value_name(&snap.location)?;
                let vtype = snap
                    .reg_value_type
                    .and_then(u32_to_reg_type)
                    .ok_or_else(|| {
                        GuardError::PolicyDenied(format!(
                            "unsupported or missing reg_value_type in backup '{}'",
                            snap.backup_id
                        ))
                    })?;
                let hkcu = RegKey::predef(HKEY_CURRENT_USER);
                let prev_state = read_hkcu_run_or_disabled(&hkcu, &val_name)
                    .ok()
                    .map(|(st, _)| st);
                let reg_val = RegValue {
                    bytes: Cow::Borrowed(verified_backup.raw_payload_bytes()),
                    vtype,
                };

                if snap.original_state == StartupState::Disabled {
                    let (q_key, _) =
                        hkcu.create_subkey(DISABLED_HKCU_RUN_SUBKEY)
                            .map_err(|err| {
                                GuardError::UnsafeTarget(format!(
                                    "failed to open HKCU disabled startup subkey: {err}"
                                ))
                            })?;
                    q_key.set_raw_value(&val_name, &reg_val).map_err(|err| {
                        GuardError::UnsafeTarget(format!(
                            "failed to restore disabled HKCU Run value '{val_name}': {err}"
                        ))
                    })?;
                    if let Ok(run_key) =
                        hkcu.open_subkey_with_flags(RUN_SUBKEY, KEY_READ | KEY_WRITE)
                    {
                        let _ = run_key.delete_value(&val_name);
                    }
                } else {
                    let (run_key, _) = hkcu.create_subkey(RUN_SUBKEY).map_err(|err| {
                        GuardError::UnsafeTarget(format!("failed to open HKCU Run subkey: {err}"))
                    })?;
                    run_key.set_raw_value(&val_name, &reg_val).map_err(|err| {
                        GuardError::UnsafeTarget(format!(
                            "failed to restore HKCU Run value '{val_name}': {err}"
                        ))
                    })?;
                    if let Ok(q_key) =
                        hkcu.open_subkey_with_flags(DISABLED_HKCU_RUN_SUBKEY, KEY_READ | KEY_WRITE)
                    {
                        let _ = q_key.delete_value(&val_name);
                    }
                }

                let (after_state, after_val) = read_hkcu_run_or_disabled(&hkcu, &val_name)?;
                let post_check_verified = after_state == snap.original_state
                    && after_val.bytes.as_ref() == verified_backup.raw_payload_bytes();
                if !post_check_verified {
                    return Err(GuardError::UnsafeTarget(format!(
                        "post-restore verification failed for HKCU Run value '{val_name}'"
                    )));
                }

                Ok(StartupMutationExecution {
                    entry_id: snap.entry_id.clone(),
                    name: snap.name.clone(),
                    location: snap.location.clone(),
                    previous_state: prev_state,
                    resulting_state: after_state,
                    backup_id: snap.backup_id.clone(),
                    backup_path: verified_backup.backup_path().to_string_lossy().into_owned(),
                    post_check_verified,
                })
            }
            StartupKind::WindowsStartupFolder => {
                let (startup_dir, active_path, file_name) =
                    validate_user_startup_folder_file(self.provider, &policy, &snap.location)?;
                let quarantine_dir = disabled_startup_folder_dir(self.provider);
                self.provider.ensure_private_dir(&quarantine_dir)?;
                let quarantine_path = quarantine_dir.join(&file_name);

                let prev_state = if active_path.exists() {
                    Some(StartupState::Enabled)
                } else if quarantine_path.exists() {
                    Some(StartupState::Disabled)
                } else {
                    None
                };

                if snap.original_state == StartupState::Disabled {
                    write_private_quarantine_file(
                        &quarantine_path,
                        verified_backup.raw_payload_bytes(),
                    )?;
                    if active_path.exists() {
                        let _ = fs::remove_file(&active_path);
                    }
                    let verify_bytes = fs::read(&quarantine_path).map_err(|err| {
                        GuardError::UnsafeTarget(format!(
                            "post-restore read failed for '{}': {err}",
                            quarantine_path.display()
                        ))
                    })?;
                    let post_ok = verify_bytes == verified_backup.raw_payload_bytes()
                        && !active_path.exists();
                    Ok(StartupMutationExecution {
                        entry_id: snap.entry_id.clone(),
                        name: snap.name.clone(),
                        location: snap.location.clone(),
                        previous_state: prev_state,
                        resulting_state: StartupState::Disabled,
                        backup_id: snap.backup_id.clone(),
                        backup_path: verified_backup.backup_path().to_string_lossy().into_owned(),
                        post_check_verified: post_ok,
                    })
                } else {
                    atomic_write_startup_file(
                        self.provider,
                        &policy,
                        &startup_dir,
                        &active_path,
                        verified_backup.raw_payload_bytes(),
                    )?;
                    let _ = fs::remove_file(&quarantine_path);
                    let verify_bytes = fs::read(&active_path).map_err(|err| {
                        GuardError::UnsafeTarget(format!(
                            "post-restore read failed for '{}': {err}",
                            active_path.display()
                        ))
                    })?;
                    let post_ok = verify_bytes == verified_backup.raw_payload_bytes();
                    Ok(StartupMutationExecution {
                        entry_id: snap.entry_id.clone(),
                        name: snap.name.clone(),
                        location: snap.location.clone(),
                        previous_state: prev_state,
                        resulting_state: StartupState::Enabled,
                        backup_id: snap.backup_id.clone(),
                        backup_path: verified_backup.backup_path().to_string_lossy().into_owned(),
                        post_check_verified: post_ok,
                    })
                }
            }
            other => Err(GuardError::PolicyDenied(format!(
                "Windows startup kind '{}' cannot be restored",
                other.as_str()
            ))),
        }
    }
}

fn read_hkcu_run_or_disabled(
    hkcu: &RegKey,
    val_name: &str,
) -> Result<(StartupState, RegValue<'static>), GuardError> {
    if let Ok(run_key) = hkcu.open_subkey_with_flags(RUN_SUBKEY, KEY_READ) {
        if let Ok(val) = run_key.get_raw_value(val_name) {
            return Ok((StartupState::Enabled, val));
        }
    }
    if let Ok(q_key) = hkcu.open_subkey_with_flags(DISABLED_HKCU_RUN_SUBKEY, KEY_READ) {
        if let Ok(val) = q_key.get_raw_value(val_name) {
            return Ok((StartupState::Disabled, val));
        }
    }
    Err(GuardError::PolicyDenied(format!(
        "HKCU Run startup value '{val_name}' no longer exists"
    )))
}

fn write_private_quarantine_file(dest: &Path, raw_bytes: &[u8]) -> Result<(), GuardError> {
    use std::fs::OpenOptions;
    use std::io::Write;

    let parent = dest.parent().ok_or_else(|| {
        GuardError::UnsafeTarget(format!(
            "quarantine destination '{}' has no parent",
            dest.display()
        ))
    })?;
    fs::create_dir_all(parent).map_err(|err| {
        GuardError::UnsafeTarget(format!(
            "failed to create quarantine directory '{}': {err}",
            parent.display()
        ))
    })?;
    let mut rand_buf = [0u8; 8];
    getrandom::fill(&mut rand_buf).map_err(|err| {
        GuardError::KeyStoreFailure(format!("failed to generate quarantine temp name: {err}"))
    })?;
    let suffix: String = rand_buf.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = parent.join(format!(".sysdoc-qtmp-{suffix}"));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|err| {
                GuardError::UnsafeTarget(format!(
                    "failed to open quarantine temp file '{}': {err}",
                    tmp.display()
                ))
            })?;
        if let Err(err) = f
            .write_all(raw_bytes)
            .and_then(|()| f.flush())
            .and_then(|()| f.sync_data())
        {
            let _ = fs::remove_file(&tmp);
            return Err(GuardError::UnsafeTarget(format!(
                "failed to write quarantine file '{}': {err}",
                tmp.display()
            )));
        }
    }
    if let Err(err) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(GuardError::UnsafeTarget(format!(
            "failed to finalize quarantine file '{}': {err}",
            dest.display()
        )));
    }
    Ok(())
}

fn reg_type_to_u32(vtype: &RegType) -> u32 {
    match vtype {
        REG_NONE => 0,
        REG_SZ => 1,
        REG_EXPAND_SZ => 2,
        REG_BINARY => 3,
        REG_DWORD => 4,
        REG_DWORD_BIG_ENDIAN => 5,
        REG_LINK => 6,
        REG_MULTI_SZ => 7,
        REG_RESOURCE_LIST => 8,
        REG_FULL_RESOURCE_DESCRIPTOR => 9,
        REG_RESOURCE_REQUIREMENTS_LIST => 10,
        REG_QWORD => 11,
    }
}

fn u32_to_reg_type(raw: u32) -> Option<RegType> {
    match raw {
        0 => Some(REG_NONE),
        1 => Some(REG_SZ),
        2 => Some(REG_EXPAND_SZ),
        3 => Some(REG_BINARY),
        4 => Some(REG_DWORD),
        5 => Some(REG_DWORD_BIG_ENDIAN),
        6 => Some(REG_LINK),
        7 => Some(REG_MULTI_SZ),
        8 => Some(REG_RESOURCE_LIST),
        9 => Some(REG_FULL_RESOURCE_DESCRIPTOR),
        10 => Some(REG_RESOURCE_REQUIREMENTS_LIST),
        11 => Some(REG_QWORD),
        _ => None,
    }
}

//! Unprivileged Windows read-only inventory collectors (`services.list`, `tasks.list`, `packages.list`).

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use sysdoc_core::{
    validate_packages_list_query, validate_services_list_query, validate_tasks_list_query,
    AvailabilityNote, CoreError, InstalledPackageEntry, PackagesListQuery, PackagesListReport,
    ServiceEntry, ServicesListQuery, ServicesListReport, StartupScope, TasksListQuery,
    TasksListReport,
};
use walkdir::WalkDir;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

use crate::inventory_common::{
    compute_package_id, compute_service_id, decode_xml_bytes_lossy,
    extract_executable_path_from_command, finalize_packages_report, finalize_services_report,
    finalize_tasks_report, normalize_windows_scm_start_mode, parse_windows_sc_queryex,
    parse_windows_task_xml, run_fixed_command_bounded, try_collect_sandbox_packages,
    try_collect_sandbox_services, try_collect_sandbox_tasks,
};
use crate::windows::WindowsPlatformProvider;

const SCM_SERVICES_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Services";
const UNINSTALL_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
const UNINSTALL_WOW64_SUBKEY: &str =
    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
const MAX_TASK_XML_FILES: usize = 1500;
const MAX_TASK_XML_BYTES: u64 = 262_144;

pub(crate) fn collect_windows_services(
    provider: &WindowsPlatformProvider,
    query: &ServicesListQuery,
) -> Result<ServicesListReport, CoreError> {
    if let Some(sandbox_rep) = try_collect_sandbox_services(provider, query)? {
        return Ok(sandbox_rep);
    }
    validate_services_list_query(query)?;

    let mut notes = Vec::new();
    let sys_root = std::env::var("SystemRoot")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\Windows".to_string());
    let sc_exe = PathBuf::from(&sys_root).join("System32").join("sc.exe");

    let sc_runtime = match run_fixed_command_bounded(
        &sc_exe,
        &["queryex", "type=", "service", "state=", "all"],
        4500,
        4 * 1024 * 1024,
    ) {
        Some((_code, stdout, _stderr)) => parse_windows_sc_queryex(&stdout),
        None => {
            notes.push(AvailabilityNote {
                field: "services.runtime_state".to_string(),
                reason: "sc_queryex_unavailable".to_string(),
            });
            Default::default()
        }
    };

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut entries = Vec::new();

    match hklm.open_subkey_with_flags(SCM_SERVICES_SUBKEY, KEY_READ) {
        Ok(services_root) => {
            for sub_res in services_root.enum_keys() {
                let Ok(svc_name) = sub_res else {
                    continue;
                };
                if svc_name.trim().is_empty() {
                    continue;
                }
                let Ok(svc_key) = services_root.open_subkey_with_flags(&svc_name, KEY_READ) else {
                    continue;
                };
                let Ok(svc_type) = svc_key.get_value::<u32, _>("Type") else {
                    continue;
                };
                // Win32 own/share process (0x10 | 0x20) or per-user service (0x40); skip kernel drivers (0x01 | 0x02).
                if (svc_type & 0x70) == 0 {
                    continue;
                }

                let scope = if (svc_type & 0x40) != 0 {
                    StartupScope::User
                } else {
                    StartupScope::System
                };

                let start_mode = svc_key
                    .get_value::<u32, _>("Start")
                    .map(normalize_windows_scm_start_mode)
                    .unwrap_or("unknown")
                    .to_string();

                let display_name = svc_key
                    .get_value::<String, _>("DisplayName")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty() && !s.starts_with('@'));

                let raw_command = svc_key
                    .get_value::<String, _>("ImagePath")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());

                let binary_path = raw_command
                    .as_deref()
                    .and_then(extract_executable_path_from_command);

                let account = svc_key
                    .get_value::<String, _>("ObjectName")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());

                let (mut state, pid) = sc_runtime
                    .get(&svc_name.to_lowercase())
                    .cloned()
                    .unwrap_or_else(|| ("unknown".to_string(), None));

                if start_mode == "disabled" && state != "running" {
                    state = "disabled".to_string();
                }

                let service_id = compute_service_id(scope, "windows_scm", &svc_name, true);
                entries.push(ServiceEntry {
                    service_id,
                    name: svc_name,
                    display_name,
                    scope,
                    state,
                    start_mode,
                    binary_path,
                    raw_command,
                    account,
                    pid,
                    source: "windows_scm".to_string(),
                });
            }
        }
        Err(err) => {
            notes.push(AvailabilityNote {
                field: "services".to_string(),
                reason: format!("scm_registry_inaccessible:{err}"),
            });
        }
    }

    Ok(finalize_services_report(entries, notes, false, query))
}

pub(crate) fn collect_windows_tasks(
    provider: &WindowsPlatformProvider,
    query: &TasksListQuery,
) -> Result<TasksListReport, CoreError> {
    if let Some(sandbox_rep) = try_collect_sandbox_tasks(provider, query)? {
        return Ok(sandbox_rep);
    }
    validate_tasks_list_query(query)?;

    let sys_root = std::env::var("SystemRoot")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\Windows".to_string());
    let tasks_root = PathBuf::from(&sys_root).join("System32").join("Tasks");
    let current_user_lower = std::env::var("USERNAME")
        .ok()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());

    let mut entries = Vec::new();
    let mut notes = Vec::new();
    let mut permission_denied_seen = false;

    if tasks_root.is_dir() {
        for entry_res in WalkDir::new(&tasks_root)
            .follow_links(false)
            .max_depth(5)
            .into_iter()
        {
            if entries.len() >= MAX_TASK_XML_FILES {
                notes.push(AvailabilityNote {
                    field: "tasks".to_string(),
                    reason: "task_scan_cap_reached".to_string(),
                });
                break;
            }
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    if err
                        .io_error()
                        .is_some_and(|ioe| ioe.kind() == ErrorKind::PermissionDenied)
                    {
                        permission_denied_seen = true;
                    }
                    continue;
                }
            };
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let rel_location = path
                .strip_prefix(&tasks_root)
                .ok()
                .map(|rel| format!(r"\{}", rel.to_string_lossy().replace('/', r"\")))
                .unwrap_or_else(|| path.to_string_lossy().into_owned());
            let task_name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| rel_location.clone());

            let default_scope = if rel_location
                .to_ascii_lowercase()
                .starts_with(r"\microsoft\windows\")
            {
                StartupScope::System
            } else {
                StartupScope::System
            };

            let file = match File::open(path) {
                Ok(f) => f,
                Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                    permission_denied_seen = true;
                    continue;
                }
                Err(_) => continue,
            };
            let mut raw = Vec::new();
            if file
                .take(MAX_TASK_XML_BYTES)
                .read_to_end(&mut raw)
                .is_err()
            {
                continue;
            }
            let xml_str = decode_xml_bytes_lossy(&raw);
            if let Some(parsed) = parse_windows_task_xml(
                &xml_str,
                &task_name,
                &rel_location,
                default_scope,
                current_user_lower.as_deref(),
            ) {
                entries.push(parsed);
            }
        }
    } else {
        notes.push(AvailabilityNote {
            field: "tasks".to_string(),
            reason: "tasks_directory_not_found".to_string(),
        });
    }

    if permission_denied_seen {
        notes.push(AvailabilityNote {
            field: "tasks.system_protected".to_string(),
            reason: "os_permission_boundary_unprivileged".to_string(),
        });
    }

    Ok(finalize_tasks_report(entries, notes, false, query))
}

pub(crate) fn collect_windows_packages(
    provider: &WindowsPlatformProvider,
    query: &PackagesListQuery,
) -> Result<PackagesListReport, CoreError> {
    if let Some(sandbox_rep) = try_collect_sandbox_packages(provider, query)? {
        return Ok(sandbox_rep);
    }
    validate_packages_list_query(query)?;

    let mut entries = Vec::new();
    let mut notes = Vec::new();
    let mut seen: BTreeSet<(String, String, String)> = BTreeSet::new();

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);

    read_windows_uninstall_hive(
        &hklm,
        UNINSTALL_SUBKEY,
        StartupScope::System,
        Some("x64"),
        &mut seen,
        &mut entries,
        &mut notes,
    );
    read_windows_uninstall_hive(
        &hklm,
        UNINSTALL_WOW64_SUBKEY,
        StartupScope::System,
        Some("x86"),
        &mut seen,
        &mut entries,
        &mut notes,
    );
    read_windows_uninstall_hive(
        &hkcu,
        UNINSTALL_SUBKEY,
        StartupScope::User,
        None,
        &mut seen,
        &mut entries,
        &mut notes,
    );

    let _ = fs::metadata(Path::new(r"C:\"));
    Ok(finalize_packages_report(entries, notes, false, query))
}

fn read_windows_uninstall_hive(
    hive: &RegKey,
    subkey_path: &str,
    scope: StartupScope,
    arch_hint: Option<&str>,
    seen: &mut BTreeSet<(String, String, String)>,
    out: &mut Vec<InstalledPackageEntry>,
    notes: &mut Vec<AvailabilityNote>,
) {
    let root = match hive.open_subkey_with_flags(subkey_path, KEY_READ) {
        Ok(k) => k,
        Err(err) if err.kind() == ErrorKind::NotFound => return,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            notes.push(AvailabilityNote {
                field: subkey_path.to_string(),
                reason: "os_permission_boundary_unprivileged".to_string(),
            });
            return;
        }
        Err(_) => return,
    };

    for sub_res in root.enum_keys() {
        let Ok(sub_name) = sub_res else {
            continue;
        };
        let Ok(pkg_key) = root.open_subkey_with_flags(&sub_name, KEY_READ) else {
            continue;
        };
        if pkg_key.get_value::<u32, _>("SystemComponent").ok() == Some(1) {
            continue;
        }
        let Some(name) = pkg_key
            .get_value::<String, _>("DisplayName")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let version = pkg_key
            .get_value::<String, _>("DisplayVersion")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_string());

        let dedup_key = (
            scope.as_str().to_string(),
            name.to_lowercase(),
            version.to_lowercase(),
        );
        if !seen.insert(dedup_key) {
            continue;
        }

        let publisher = pkg_key
            .get_value::<String, _>("Publisher")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let install_location = pkg_key
            .get_value::<String, _>("InstallLocation")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let install_date = pkg_key
            .get_value::<String, _>("InstallDate")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let package_id = compute_package_id(scope, "windows_registry", &name, &version);
        out.push(InstalledPackageEntry {
            package_id,
            name,
            version,
            publisher,
            architecture: arch_hint.map(ToString::to_string),
            source: "windows_registry".to_string(),
            scope,
            install_location,
            install_date,
        });
    }
}

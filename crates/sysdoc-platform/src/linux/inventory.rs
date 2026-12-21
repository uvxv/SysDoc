//! Unprivileged Linux read-only inventory collectors (`services.list`, `tasks.list`, `packages.list`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use sysdoc_core::{
    validate_packages_list_query, validate_services_list_query, validate_tasks_list_query,
    AvailabilityNote, CoreError, InstalledPackageEntry, PackagesListQuery, PackagesListReport,
    ScheduledTaskEntry, ServiceEntry, ServicesListQuery, ServicesListReport, StartupScope,
    TasksListQuery, TasksListReport,
};
use sysdoc_guard::PlatformGuardContext;

use crate::inventory_common::{
    compute_service_id, finalize_packages_report, finalize_services_report, finalize_tasks_report,
    parse_linux_crontab_lines, parse_linux_dpkg_status, parse_linux_flatpak_metadata,
    parse_linux_rpm_qa_lines, parse_linux_systemctl_list_units, parse_linux_systemd_service_unit,
    parse_linux_systemd_timer_unit, run_fixed_command_bounded, try_collect_sandbox_packages,
    try_collect_sandbox_services, try_collect_sandbox_tasks,
};
use crate::linux::LinuxPlatformProvider;

const MAX_DPKG_STATUS_BYTES: u64 = 64 * 1024 * 1024;
const MAX_UNIT_FILE_BYTES: u64 = 262_144;

fn find_systemctl_binary() -> Option<PathBuf> {
    for candidate in ["/usr/bin/systemctl", "/bin/systemctl"] {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

pub(crate) fn collect_linux_services(
    provider: &LinuxPlatformProvider,
    query: &ServicesListQuery,
) -> Result<ServicesListReport, CoreError> {
    if let Some(sandbox_rep) = try_collect_sandbox_services(provider, query)? {
        return Ok(sandbox_rep);
    }
    validate_services_list_query(query)?;

    let mut notes = Vec::new();
    let systemctl_bin = find_systemctl_binary();

    let sys_runtime = systemctl_bin
        .as_deref()
        .and_then(|bin| {
            run_fixed_command_bounded(
                bin,
                &[
                    "list-units",
                    "--type=service",
                    "--all",
                    "--no-pager",
                    "--plain",
                    "--no-legend",
                ],
                3500,
                2 * 1024 * 1024,
            )
        })
        .filter(|(code, out, _)| *code == 0 || !out.trim().is_empty())
        .map(|(_, out, _)| parse_linux_systemctl_list_units(&out))
        .unwrap_or_else(|| {
            notes.push(AvailabilityNote {
                field: "services.systemctl".to_string(),
                reason: "systemd_bus_unavailable".to_string(),
            });
            BTreeMap::new()
        });

    let user_runtime = systemctl_bin
        .as_deref()
        .and_then(|bin| {
            run_fixed_command_bounded(
                bin,
                &[
                    "--user",
                    "list-units",
                    "--type=service",
                    "--all",
                    "--no-pager",
                    "--plain",
                    "--no-legend",
                ],
                2500,
                1024 * 1024,
            )
        })
        .filter(|(code, out, _)| *code == 0 || !out.trim().is_empty())
        .map(|(_, out, _)| parse_linux_systemctl_list_units(&out))
        .unwrap_or_default();

    let sys_enabled = collect_wants_unit_names(&[
        Path::new("/etc/systemd/system"),
        Path::new("/lib/systemd/system"),
        Path::new("/usr/lib/systemd/system"),
    ]);

    let mut entries: Vec<ServiceEntry> = Vec::new();
    let mut seen_sys: BTreeSet<String> = BTreeSet::new();

    for dir in [
        Path::new("/etc/systemd/system"),
        Path::new("/usr/lib/systemd/system"),
        Path::new("/lib/systemd/system"),
    ] {
        scan_systemd_service_dir(
            dir,
            StartupScope::System,
            &sys_enabled,
            &sys_runtime,
            &mut seen_sys,
            &mut entries,
        );
    }

    // Include runtime-only systemd units not backed by a static top-level file
    for (unit_name, (state, _sub, desc)) in &sys_runtime {
        if seen_sys.insert(unit_name.clone()) {
            let clean_name = unit_name.strip_suffix(".service").unwrap_or(unit_name);
            entries.push(ServiceEntry {
                service_id: compute_service_id(StartupScope::System, "systemd", unit_name, false),
                name: clean_name.to_string(),
                display_name: desc.clone(),
                scope: StartupScope::System,
                state: state.clone(),
                start_mode: if sys_enabled.contains(unit_name) {
                    "auto".to_string()
                } else {
                    "unknown".to_string()
                },
                binary_path: None,
                raw_command: None,
                account: None,
                pid: None,
                source: "systemd".to_string(),
            });
        }
    }

    if let Some(home) = provider.user_home_dir() {
        let user_dir = home.join(".config").join("systemd").join("user");
        let user_enabled = collect_wants_unit_names(&[user_dir.as_path()]);
        let mut seen_user = BTreeSet::new();
        scan_systemd_service_dir(
            &user_dir,
            StartupScope::User,
            &user_enabled,
            &user_runtime,
            &mut seen_user,
            &mut entries,
        );
    }

    Ok(finalize_services_report(entries, notes, false, query))
}

fn collect_wants_unit_names(base_dirs: &[&Path]) -> BTreeSet<String> {
    let mut enabled = BTreeSet::new();
    for base in base_dirs {
        let Ok(rd) = fs::read_dir(base) else {
            continue;
        };
        for item in rd.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".wants") {
                continue;
            }
            if let Ok(wants_rd) = fs::read_dir(item.path()) {
                for w in wants_rd.flatten() {
                    enabled.insert(w.file_name().to_string_lossy().into_owned());
                }
            }
        }
    }
    enabled
}

fn scan_systemd_service_dir(
    dir: &Path,
    scope: StartupScope,
    enabled_set: &BTreeSet<String>,
    runtime_map: &BTreeMap<String, (String, String, Option<String>)>,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<ServiceEntry>,
) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let unit_name = entry.file_name().to_string_lossy().into_owned();
        if !unit_name.ends_with(".service") || unit_name.contains('@') {
            continue;
        }
        if !seen.insert(unit_name.clone()) {
            continue;
        }
        let path = entry.path();
        let Some(content) = read_bounded_string(&path, MAX_UNIT_FILE_BYTES) else {
            continue;
        };
        let is_enabled = enabled_set.contains(&unit_name);
        let svc = parse_linux_systemd_service_unit(
            &unit_name,
            &content,
            scope,
            is_enabled,
            runtime_map.get(&unit_name),
        );
        out.push(svc);
    }
}

pub(crate) fn collect_linux_tasks(
    provider: &LinuxPlatformProvider,
    query: &TasksListQuery,
) -> Result<TasksListReport, CoreError> {
    if let Some(sandbox_rep) = try_collect_sandbox_tasks(provider, query)? {
        return Ok(sandbox_rep);
    }
    validate_tasks_list_query(query)?;

    let mut entries: Vec<ScheduledTaskEntry> = Vec::new();
    let mut notes: Vec<AvailabilityNote> = Vec::new();

    // 1. System and user systemd `.timer` units
    let sys_dirs = [
        Path::new("/etc/systemd/system"),
        Path::new("/usr/lib/systemd/system"),
        Path::new("/lib/systemd/system"),
    ];
    let sys_enabled = collect_wants_unit_names(&sys_dirs);
    let mut seen_timers = BTreeSet::new();
    for dir in sys_dirs {
        scan_systemd_timer_dir(
            dir,
            StartupScope::System,
            &sys_enabled,
            &mut seen_timers,
            &mut entries,
        );
    }

    if let Some(home) = provider.user_home_dir() {
        let user_dir = home.join(".config").join("systemd").join("user");
        let user_enabled = collect_wants_unit_names(&[user_dir.as_path()]);
        let mut seen_user_timers = BTreeSet::new();
        scan_systemd_timer_dir(
            &user_dir,
            StartupScope::User,
            &user_enabled,
            &mut seen_user_timers,
            &mut entries,
        );
    }

    // 2. Readable `/etc/crontab` and `/etc/cron.d/*`
    if let Some(crontab) = read_bounded_string(Path::new("/etc/crontab"), MAX_UNIT_FILE_BYTES) {
        entries.extend(parse_linux_crontab_lines(
            &crontab,
            "/etc/crontab",
            StartupScope::System,
            true,
        ));
    }
    if let Ok(cron_d) = fs::read_dir("/etc/cron.d") {
        for item in cron_d.flatten() {
            let p = item.path();
            if p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with('.'))
            {
                continue;
            }
            if let Some(body) = read_bounded_string(&p, MAX_UNIT_FILE_BYTES) {
                let loc = p.to_string_lossy().into_owned();
                entries.extend(parse_linux_crontab_lines(
                    &body,
                    &loc,
                    StartupScope::System,
                    true,
                ));
            }
        }
    }

    // 3. Per-user crontab if readable without elevation
    if let Ok(user) = std::env::var("USER") {
        if !user.trim().is_empty() {
            for spool_base in ["/var/spool/cron/crontabs", "/var/spool/cron"] {
                let user_cron = Path::new(spool_base).join(&user);
                match File::open(&user_cron) {
                    Ok(mut f) => {
                        let mut s = String::new();
                        let _ = f
                            .take(MAX_UNIT_FILE_BYTES)
                            .read_to_string(&mut s);
                        let loc = user_cron.to_string_lossy().into_owned();
                        entries.extend(parse_linux_crontab_lines(
                            &s,
                            &loc,
                            StartupScope::User,
                            false,
                        ));
                    }
                    Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                        notes.push(AvailabilityNote {
                            field: "tasks.user_crontab".to_string(),
                            reason: "os_permission_boundary_unprivileged".to_string(),
                        });
                    }
                    Err(_) => {}
                }
            }
        }
    }

    Ok(finalize_tasks_report(entries, notes, false, query))
}

fn scan_systemd_timer_dir(
    dir: &Path,
    scope: StartupScope,
    enabled_set: &BTreeSet<String>,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<ScheduledTaskEntry>,
) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for item in rd.flatten() {
        let timer_name = item.file_name().to_string_lossy().into_owned();
        if !timer_name.ends_with(".timer") || timer_name.contains('@') {
            continue;
        }
        if !seen.insert(timer_name.clone()) {
            continue;
        }
        let path = item.path();
        let Some(content) = read_bounded_string(&path, MAX_UNIT_FILE_BYTES) else {
            continue;
        };
        let svc_name = format!(
            "{}.service",
            timer_name.strip_suffix(".timer").unwrap_or(&timer_name)
        );
        let svc_exec = read_bounded_string(&dir.join(&svc_name), MAX_UNIT_FILE_BYTES).and_then(
            |svc_body| {
                let parsed = parse_linux_systemd_service_unit(
                    &svc_name,
                    &svc_body,
                    scope,
                    false,
                    None,
                );
                parsed.raw_command
            },
        );
        let loc = path.to_string_lossy().into_owned();
        let clean_name = timer_name.strip_suffix(".timer").unwrap_or(&timer_name);
        out.push(parse_linux_systemd_timer_unit(
            clean_name,
            &loc,
            &content,
            scope,
            enabled_set.contains(&timer_name),
            svc_exec.as_deref(),
        ));
    }
}

pub(crate) fn collect_linux_packages(
    provider: &LinuxPlatformProvider,
    query: &PackagesListQuery,
) -> Result<PackagesListReport, CoreError> {
    if let Some(sandbox_rep) = try_collect_sandbox_packages(provider, query)? {
        return Ok(sandbox_rep);
    }
    validate_packages_list_query(query)?;

    let mut entries = Vec::new();
    let mut notes = Vec::new();

    // 1. Debian/Ubuntu `/var/lib/dpkg/status`
    let dpkg_path = Path::new("/var/lib/dpkg/status");
    if dpkg_path.is_file() {
        if let Some(content) = read_bounded_string(dpkg_path, MAX_DPKG_STATUS_BYTES) {
            entries.extend(parse_linux_dpkg_status(&content));
        }
    }

    // 2. Fedora/RHEL/openSUSE `/usr/bin/rpm`
    for rpm_candidate in ["/usr/bin/rpm", "/bin/rpm"] {
        let rpm_bin = Path::new(rpm_candidate);
        if rpm_bin.is_file() && !dpkg_path.is_file() {
            if let Some((0, stdout, _)) = run_fixed_command_bounded(
                rpm_bin,
                &[
                    "-qa",
                    "--qf",
                    "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{VENDOR}\t%{INSTALLTIME}\n",
                ],
                5000,
                8 * 1024 * 1024,
            ) {
                entries.extend(parse_linux_rpm_qa_lines(&stdout));
            }
            break;
        }
    }

    // 3. Flatpak system and user apps
    scan_flatpak_app_root(Path::new("/var/lib/flatpak/app"), StartupScope::System, &mut entries);
    if let Some(home) = provider.user_home_dir() {
        scan_flatpak_app_root(
            &home.join(".local/share/flatpak/app"),
            StartupScope::User,
            &mut entries,
        );
    }

    if entries.is_empty() {
        notes.push(AvailabilityNote {
            field: "packages".to_string(),
            reason: "no_dpkg_rpm_or_flatpak_database_found".to_string(),
        });
    }

    Ok(finalize_packages_report(entries, notes, false, query))
}

fn scan_flatpak_app_root(
    app_root: &Path,
    scope: StartupScope,
    out: &mut Vec<InstalledPackageEntry>,
) {
    let Ok(rd) = fs::read_dir(app_root) else {
        return;
    };
    for app_entry in rd.flatten() {
        let app_id = app_entry.file_name().to_string_lossy().into_owned();
        let current_link = app_entry.path().join("current");
        let target_dir = fs::read_link(&current_link)
            .ok()
            .map(|rel| app_entry.path().join(rel))
            .unwrap_or(current_link);
        let arch = target_dir
            .parent()
            .and_then(|p| p.file_name())
            .map(|s| s.to_string_lossy().into_owned());
        let branch = target_dir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "stable".to_string());
        let meta_path = target_dir.join("active").join("metadata");
        if let Some(content) = read_bounded_string(&meta_path, 65_536) {
            let loc = app_entry.path().to_string_lossy().into_owned();
            if let Some(pkg) =
                parse_linux_flatpak_metadata(&app_id, &branch, arch, &content, scope, &loc)
            {
                out.push(pkg);
            }
        }
    }
}

fn read_bounded_string(path: &Path, max_bytes: u64) -> Option<String> {
    let file = File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(max_bytes).read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

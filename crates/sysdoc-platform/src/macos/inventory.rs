//! Unprivileged macOS read-only inventory collectors (`services.list`, `tasks.list`, `packages.list`).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use sysdoc_core::{
    validate_packages_list_query, validate_services_list_query, validate_tasks_list_query,
    AvailabilityNote, CoreError, InstalledPackageEntry, PackagesListQuery, PackagesListReport,
    ScheduledTaskEntry, ServiceEntry, ServicesListQuery, ServicesListReport, StartupScope,
    TasksListQuery, TasksListReport,
};
use sysdoc_guard::PlatformGuardContext;

use crate::inventory_common::{
    compute_task_id, finalize_packages_report, finalize_services_report, finalize_tasks_report,
    parse_macos_app_info_plist, parse_macos_launchctl_list, parse_macos_launchd_service_and_task,
    run_fixed_command_bounded, scan_homebrew_cellar_dir, try_collect_sandbox_packages,
    try_collect_sandbox_services, try_collect_sandbox_tasks,
};
use crate::macos::MacosPlatformProvider;

const MAX_PLIST_BYTES: u64 = 524_288;

pub(crate) fn collect_macos_services(
    provider: &MacosPlatformProvider,
    query: &ServicesListQuery,
) -> Result<ServicesListReport, CoreError> {
    if let Some(sandbox_rep) = try_collect_sandbox_services(provider, query)? {
        return Ok(sandbox_rep);
    }
    validate_services_list_query(query)?;

    let (services, _tasks, notes) = discover_macos_launchd_items(provider);
    Ok(finalize_services_report(services, notes, false, query))
}

pub(crate) fn collect_macos_tasks(
    provider: &MacosPlatformProvider,
    query: &TasksListQuery,
) -> Result<TasksListReport, CoreError> {
    if let Some(sandbox_rep) = try_collect_sandbox_tasks(provider, query)? {
        return Ok(sandbox_rep);
    }
    validate_tasks_list_query(query)?;

    let (_services, mut tasks, notes) = discover_macos_launchd_items(provider);

    // Include `/etc/periodic/{daily,weekly,monthly}` scripts
    for cadence in ["daily", "weekly", "monthly"] {
        let dir = PathBuf::from("/etc/periodic").join(cadence);
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for item in rd.flatten() {
            let p = item.path();
            if !p.is_file() {
                continue;
            }
            let loc = p.to_string_lossy().into_owned();
            let name = item.file_name().to_string_lossy().into_owned();
            let task_id = compute_task_id(StartupScope::System, "macos_periodic", &loc, true);
            tasks.push(ScheduledTaskEntry {
                task_id,
                name: format!("periodic-{cadence}-{name}"),
                scope: StartupScope::System,
                state: "enabled".to_string(),
                schedule_summary: Some(cadence.to_string()),
                command: Some(loc.clone()),
                target_binary_path: Some(loc.clone()),
                location: loc,
                run_as: Some("root".to_string()),
                source: "macos_periodic".to_string(),
            });
        }
    }

    Ok(finalize_tasks_report(tasks, notes, false, query))
}

fn discover_macos_launchd_items(
    provider: &MacosPlatformProvider,
) -> (
    Vec<ServiceEntry>,
    Vec<ScheduledTaskEntry>,
    Vec<AvailabilityNote>,
) {
    let mut notes = Vec::new();
    let launchctl_map: BTreeMap<String, (Option<u32>, i64)> = match run_fixed_command_bounded(
        Path::new("/bin/launchctl"),
        &["list"],
        3500,
        2 * 1024 * 1024,
    ) {
        Some((0, stdout, _)) => parse_macos_launchctl_list(&stdout),
        _ => {
            notes.push(AvailabilityNote {
                field: "services.launchctl".to_string(),
                reason: "launchctl_list_unavailable".to_string(),
            });
            BTreeMap::new()
        }
    };

    let mut dirs: Vec<(PathBuf, StartupScope)> = vec![
        (PathBuf::from("/Library/LaunchAgents"), StartupScope::System),
        (
            PathBuf::from("/Library/LaunchDaemons"),
            StartupScope::System,
        ),
    ];
    if let Some(home) = provider.user_home_dir() {
        dirs.push((
            home.join("Library").join("LaunchAgents"),
            StartupScope::User,
        ));
    }

    let mut services = Vec::new();
    let mut tasks = Vec::new();

    for (dir, scope) in dirs {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for item in rd.flatten() {
            let path = item.path();
            if path.extension().and_then(|e| e.to_str()) != Some("plist") {
                continue;
            }
            let Some(bytes) = read_bounded_bytes(&path, MAX_PLIST_BYTES) else {
                continue;
            };
            let loc = path.to_string_lossy().into_owned();
            if let Some((svc, task_opt)) =
                parse_macos_launchd_service_and_task(&bytes, &loc, scope, &launchctl_map)
            {
                services.push(svc);
                if let Some(t) = task_opt {
                    tasks.push(t);
                }
            }
        }
    }

    (services, tasks, notes)
}

pub(crate) fn collect_macos_packages(
    provider: &MacosPlatformProvider,
    query: &PackagesListQuery,
) -> Result<PackagesListReport, CoreError> {
    if let Some(sandbox_rep) = try_collect_sandbox_packages(provider, query)? {
        return Ok(sandbox_rep);
    }
    validate_packages_list_query(query)?;

    let mut entries: Vec<InstalledPackageEntry> = Vec::new();
    let notes: Vec<AvailabilityNote> = Vec::new();

    scan_macos_applications_dir(
        Path::new("/Applications"),
        StartupScope::System,
        &mut entries,
    );
    if let Some(home) = provider.user_home_dir() {
        scan_macos_applications_dir(&home.join("Applications"), StartupScope::User, &mut entries);
    }

    for cellar in ["/opt/homebrew/Cellar", "/usr/local/Cellar"] {
        let p = Path::new(cellar);
        if p.is_dir() {
            entries.extend(scan_homebrew_cellar_dir(p));
        }
    }

    Ok(finalize_packages_report(entries, notes, false, query))
}

fn scan_macos_applications_dir(
    apps_dir: &Path,
    scope: StartupScope,
    out: &mut Vec<InstalledPackageEntry>,
) {
    let Ok(rd) = fs::read_dir(apps_dir) else {
        return;
    };
    for item in rd.flatten() {
        let app_path = item.path();
        if app_path.extension().and_then(|e| e.to_str()) != Some("app") {
            continue;
        }
        let info_plist = app_path.join("Contents").join("Info.plist");
        let Some(bytes) = read_bounded_bytes(&info_plist, MAX_PLIST_BYTES) else {
            continue;
        };
        if let Some(pkg) = parse_macos_app_info_plist(&bytes, &app_path, scope) {
            out.push(pkg);
        }
    }
}

pub(crate) fn read_bounded_bytes(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
    let file = File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(max_bytes).read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

//! Linux platform adapter (supports native hosts, containers, and WSL).

mod hardware;
mod inventory;
mod logs;
mod network;
mod posture;
mod startup;
mod tuning;

use std::fs::{self, DirBuilder, Metadata, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use sysdoc_core::{
    CapabilitiesReport, CoreError, EnvironmentHints, HardwareInspectionProvider,
    HardwareInventoryReport, HardwarePowerStateReport, HardwareSensorsReport,
    InventoryInspectionProvider, LogsInspectionProvider, LogsRecentQuery, LogsRecentReport,
    NetworkConnectionsQuery, NetworkConnectionsReport, NetworkInspectionProvider,
    NetworkInterfacesReport, PackagesListQuery, PackagesListReport, PlatformDescriptor,
    ProcessQuery, ProcessSnapshotReport, SecurityPostureProvider, SecurityPostureQuery,
    SecurityPostureReport, ServicesListQuery, ServicesListReport, StartupKind, StartupListQuery,
    StartupListReport, SystemInfoQuery, SystemInfoReport, SystemInspectionProvider, TasksListQuery,
    TasksListReport, TuningListReport,
};
use sysdoc_guard::{
    AllowlistedRoot, BackupReceipt, DenyZonePolicy, GuardEngine, GuardError, PlatformGuardContext,
    SafeStartupMutator, SafeTuningMutator, TuningBackupReceipt, VerifiedExecutionToken,
};

use crate::common::{build_capabilities, WarmTelemetrySession};
use crate::keystore_fs::{env_guard_data_dir_override, PlatformFsOps};
use crate::{PlatformStartupOps, PlatformTuningOps};

const RESERVED_TMP_PREFIXES: &[&str] = &[
    ".X11-unix",
    ".ICE-unix",
    ".XIM-unix",
    ".font-unix",
    ".Test-unix",
    "systemd-private-",
    "ssh-",
    "tmux-",
];

/// Linux implementation of `SystemInspectionProvider`, `PlatformGuardContext`, `PlatformFsOps`, and `PlatformStartupOps`.
#[derive(Debug, Default)]
pub struct LinuxPlatformProvider {
    session: WarmTelemetrySession,
}

impl SystemInspectionProvider for LinuxPlatformProvider {
    fn capabilities(
        &self,
        engine_name: &str,
        engine_version: &str,
        protocol_version: u32,
    ) -> Result<CapabilitiesReport, CoreError> {
        Ok(build_capabilities(
            engine_name,
            engine_version,
            protocol_version,
            PlatformDescriptor {
                os: "linux".to_string(),
                arch: std::env::consts::ARCH.to_string(),
                family: "unix".to_string(),
            },
        ))
    }

    fn system_info(&self, query: &SystemInfoQuery) -> Result<SystemInfoReport, CoreError> {
        let environment = EnvironmentHints {
            is_wsl: Some(detect_wsl()),
            is_container: Some(detect_container()),
        };

        self.session
            .collect_system_info(query, environment, true, Vec::new())
    }

    fn system_processes(&self, query: &ProcessQuery) -> Result<ProcessSnapshotReport, CoreError> {
        self.session.collect_system_processes(query)
    }
}

impl PlatformGuardContext for LinuxPlatformProvider {
    fn guard_data_dir(&self) -> PathBuf {
        if let Some(override_dir) = env_guard_data_dir_override() {
            return override_dir;
        }
        if let Some(xdg_data) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(xdg_data).join("sysdoc").join("guard");
        }
        if let Some(home) = self.user_home_dir() {
            return home
                .join(".local")
                .join("share")
                .join("sysdoc")
                .join("guard");
        }
        PathBuf::from("/tmp").join("sysdoc-guard")
    }

    fn user_home_dir(&self) -> Option<PathBuf> {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }

    fn os_system_deny_roots(&self) -> Vec<PathBuf> {
        [
            "/bin", "/sbin", "/usr", "/etc", "/lib", "/lib32", "/lib64", "/boot", "/dev", "/proc",
            "/sys", "/run", "/var/lib", "/var/log", "/root", "/snap", "/opt",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect()
    }

    fn default_clean_allowlist_roots(&self) -> Vec<AllowlistedRoot> {
        let mut roots = vec![AllowlistedRoot {
            category: "user_temp".to_string(),
            path: PathBuf::from("/tmp"),
        }];
        if let Some(cache_home) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
            let base = PathBuf::from(cache_home);
            roots.push(AllowlistedRoot {
                category: "user_cache".to_string(),
                path: base.join("thumbnails"),
            });
            roots.push(AllowlistedRoot {
                category: "user_cache".to_string(),
                path: base.join("sysdoc"),
            });
        } else if let Some(home) = self.user_home_dir() {
            let base = home.join(".cache");
            roots.push(AllowlistedRoot {
                category: "user_cache".to_string(),
                path: base.join("thumbnails"),
            });
            roots.push(AllowlistedRoot {
                category: "user_cache".to_string(),
                path: base.join("sysdoc"),
            });
        }
        roots
    }

    fn default_dev_cache_allowlist_roots(&self) -> Vec<AllowlistedRoot> {
        let mut roots = Vec::new();
        let cache_base = std::env::var_os("XDG_CACHE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| self.user_home_dir().map(|h| h.join(".cache")));
        if let Some(base) = cache_base {
            for sub in ["pip", "npm", "yarn", "uv", "ruff", "mypy", "pytest"] {
                roots.push(AllowlistedRoot {
                    category: "dev_cache".to_string(),
                    path: base.join(sub),
                });
            }
        }
        if let Some(home) = self.user_home_dir() {
            let code_base = home.join(".config").join("Code");
            for sub in ["Cache", "CachedData"] {
                roots.push(AllowlistedRoot {
                    category: "dev_cache".to_string(),
                    path: code_base.join(sub),
                });
            }
        }
        roots
    }

    fn case_insensitive_paths(&self) -> bool {
        false
    }

    fn is_symlink_or_reparse_point(&self, path: &Path) -> Result<bool, std::io::Error> {
        Ok(fs::symlink_metadata(path)?.file_type().is_symlink())
    }

    fn ensure_private_vault_dir(&self, dir: &Path) -> Result<(), std::io::Error> {
        if !dir.exists() {
            DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        }
        Ok(())
    }

    fn create_private_vault_file(&self, path: &Path) -> Result<fs::File, std::io::Error> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
}

impl PlatformFsOps for LinuxPlatformProvider {
    fn ensure_private_dir(&self, dir: &Path) -> Result<(), GuardError> {
        if !dir.exists() {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|err| {
                    GuardError::KeyStoreFailure(format!(
                        "failed to create guard directory '{}': {err}",
                        dir.display()
                    ))
                })?;
        }
        Ok(())
    }

    fn create_and_write_key_file(&self, path: &Path, bytes: &[u8]) -> Result<bool, GuardError> {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(mut file) => {
                file.write_all(bytes).map_err(|err| {
                    GuardError::KeyStoreFailure(format!(
                        "failed to write signing key '{}': {err}",
                        path.display()
                    ))
                })?;
                let _ = file.sync_data();
                Ok(true)
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => Ok(false),
            Err(err) => Err(GuardError::KeyStoreFailure(format!(
                "failed to create signing key '{}': {err}",
                path.display()
            ))),
        }
    }

    fn check_key_permissions(&self, path: &Path) -> Result<bool, GuardError> {
        let meta = fs::symlink_metadata(path).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to stat Linux signing key '{}': {err}",
                path.display()
            ))
        })?;
        let mode = meta.permissions().mode();
        Ok(meta.is_file() && (mode & 0o077 == 0))
    }

    fn is_candidate_owned_and_eligible(
        &self,
        root: &AllowlistedRoot,
        entry_path: &Path,
        meta: &Metadata,
    ) -> bool {
        let Some(euid) = current_effective_uid() else {
            return false;
        };
        if meta.uid() != euid {
            return false;
        }
        if root.path == Path::new("/tmp") {
            if let Some(name) = entry_path.file_name().and_then(|n| n.to_str()) {
                if RESERVED_TMP_PREFIXES
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
                {
                    return false;
                }
            }
        }
        true
    }

    fn keystore_backend_name(&self) -> &'static str {
        "linux_0600_keyfile"
    }
}

impl PlatformStartupOps for LinuxPlatformProvider {
    fn discover_host_startup_entries(
        &self,
        query: &StartupListQuery,
    ) -> Result<StartupListReport, CoreError> {
        startup::discover_linux_startup(self, query)
    }

    fn validate_host_restore_target(
        &self,
        policy: &DenyZonePolicy,
        kind: StartupKind,
        location: &str,
    ) -> Result<(), GuardError> {
        startup::validate_linux_restore_target(self, policy, kind, location).map(|_| ())
    }

    fn prepare_host_toggle_backup(
        &self,
        engine: &GuardEngine<'_>,
        token: &VerifiedExecutionToken,
    ) -> Result<BackupReceipt, GuardError> {
        startup::prepare_linux_toggle_backup(self, engine, token)
    }

    fn host_startup_mutator(&self) -> Box<dyn SafeStartupMutator + '_> {
        Box::new(startup::LinuxStartupMutator::new(self))
    }
}

impl HardwareInspectionProvider for LinuxPlatformProvider {
    fn hardware_inventory(&self) -> Result<HardwareInventoryReport, CoreError> {
        hardware::collect_linux_hardware_inventory()
    }

    fn hardware_sensors(&self) -> Result<HardwareSensorsReport, CoreError> {
        hardware::collect_linux_hardware_sensors()
    }

    fn hardware_power_state(&self) -> Result<HardwarePowerStateReport, CoreError> {
        hardware::collect_linux_power_state()
    }
}

impl NetworkInspectionProvider for LinuxPlatformProvider {
    fn network_interfaces(&self) -> Result<NetworkInterfacesReport, CoreError> {
        let enrichment = network::collect_linux_network_enrichment();
        self.session.collect_network_interfaces(enrichment)
    }

    fn network_connections(
        &self,
        query: &NetworkConnectionsQuery,
    ) -> Result<NetworkConnectionsReport, CoreError> {
        network::collect_linux_network_connections(query)
    }
}

impl LogsInspectionProvider for LinuxPlatformProvider {
    fn logs_recent(&self, query: &LogsRecentQuery) -> Result<LogsRecentReport, CoreError> {
        logs::collect_linux_logs_recent(self, query)
    }
}

impl PlatformTuningOps for LinuxPlatformProvider {
    fn discover_host_tuning_levers(
        &self,
        lock_mode: &str,
        lock_mode_allows_apply: bool,
    ) -> Result<TuningListReport, CoreError> {
        Ok(tuning::discover_linux_tuning_levers(
            lock_mode,
            lock_mode_allows_apply,
        ))
    }

    fn prepare_host_tuning_backup(
        &self,
        engine: &GuardEngine<'_>,
        token: &VerifiedExecutionToken,
    ) -> Result<TuningBackupReceipt, GuardError> {
        tuning::prepare_linux_tuning_backup(engine, token)
    }

    fn host_tuning_mutator(&self) -> Box<dyn SafeTuningMutator + '_> {
        Box::new(tuning::LinuxTuningMutator)
    }
}

impl InventoryInspectionProvider for LinuxPlatformProvider {
    fn list_services(&self, query: &ServicesListQuery) -> Result<ServicesListReport, CoreError> {
        inventory::collect_linux_services(self, query)
    }

    fn list_tasks(&self, query: &TasksListQuery) -> Result<TasksListReport, CoreError> {
        inventory::collect_linux_tasks(self, query)
    }

    fn list_packages(&self, query: &PackagesListQuery) -> Result<PackagesListReport, CoreError> {
        inventory::collect_linux_packages(self, query)
    }
}

impl SecurityPostureProvider for LinuxPlatformProvider {
    fn security_posture(
        &self,
        query: &SecurityPostureQuery,
    ) -> Result<SecurityPostureReport, CoreError> {
        posture::collect_linux_security_posture(self, query)
    }
}

/// Safe pure-Rust effective UID lookup via `/proc/self/status` (`Uid:` column 2) with `/proc/self` metadata fallback.
pub(crate) fn current_effective_uid() -> Option<u32> {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        if let Some(uid) = parse_euid_from_proc_status(&status) {
            return Some(uid);
        }
    }
    fs::metadata("/proc/self").ok().map(|meta| meta.uid())
}

pub(crate) fn parse_euid_from_proc_status(status: &str) -> Option<u32> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            // Format: Uid:\t<real>\t<effective>\t<saved>\t<fs>
            return rest.split_whitespace().nth(1)?.parse::<u32>().ok();
        }
    }
    None
}

fn detect_wsl() -> bool {
    for path in ["/proc/sys/kernel/osrelease", "/proc/version"] {
        if let Ok(contents) = fs::read_to_string(path) {
            let lower = contents.to_lowercase();
            if lower.contains("microsoft") || lower.contains("wsl") {
                return true;
            }
        }
    }
    false
}

fn detect_container() -> bool {
    if Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists() {
        return true;
    }
    if let Ok(cgroup) = fs::read_to_string("/proc/1/cgroup") {
        let lower = cgroup.to_lowercase();
        if lower.contains("docker") || lower.contains("containerd") || lower.contains("kubepods") {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::parse_euid_from_proc_status;

    #[test]
    fn parses_euid_from_proc_status_text() {
        let sample = "Name:\tsysdoc\nUid:\t1000\t1001\t1001\t1001\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(parse_euid_from_proc_status(sample), Some(1001));
    }
}

//! macOS platform adapter (no elevated privileges required).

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

/// macOS implementation of `SystemInspectionProvider`, `PlatformGuardContext`, `PlatformFsOps`, and `PlatformStartupOps`.
#[derive(Debug, Default)]
pub struct MacosPlatformProvider {
    session: WarmTelemetrySession,
}

impl SystemInspectionProvider for MacosPlatformProvider {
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
                os: "macos".to_string(),
                arch: std::env::consts::ARCH.to_string(),
                family: "unix".to_string(),
            },
        ))
    }

    fn system_info(&self, query: &SystemInfoQuery) -> Result<SystemInfoReport, CoreError> {
        let environment = EnvironmentHints {
            is_wsl: Some(false),
            is_container: Some(false),
        };

        self.session
            .collect_system_info(query, environment, true, Vec::new())
    }

    fn system_processes(&self, query: &ProcessQuery) -> Result<ProcessSnapshotReport, CoreError> {
        self.session.collect_system_processes(query)
    }
}

impl PlatformGuardContext for MacosPlatformProvider {
    fn guard_data_dir(&self) -> PathBuf {
        if let Some(override_dir) = env_guard_data_dir_override() {
            return override_dir;
        }
        if let Some(home) = self.user_home_dir() {
            return home
                .join("Library")
                .join("Application Support")
                .join("SysDoc")
                .join("guard");
        }
        std::env::temp_dir().join("sysdoc-guard")
    }

    fn user_home_dir(&self) -> Option<PathBuf> {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }

    fn os_system_deny_roots(&self) -> Vec<PathBuf> {
        [
            "/System",
            "/Library",
            "/Applications",
            "/usr",
            "/bin",
            "/sbin",
            "/etc",
            "/private/etc",
            "/var/db",
            "/private/var/db",
            "/Volumes",
            "/cores",
            "/dev",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect()
    }

    fn default_clean_allowlist_roots(&self) -> Vec<AllowlistedRoot> {
        let mut roots = vec![AllowlistedRoot {
            category: "user_temp".to_string(),
            path: std::env::temp_dir(),
        }];
        if let Some(home) = self.user_home_dir() {
            roots.push(AllowlistedRoot {
                category: "user_cache".to_string(),
                path: home.join("Library").join("Caches").join("com.sysdoc.cache"),
            });
        }
        roots
    }

    fn default_dev_cache_allowlist_roots(&self) -> Vec<AllowlistedRoot> {
        let mut roots = Vec::new();
        if let Some(home) = self.user_home_dir() {
            let caches = home.join("Library").join("Caches");
            for sub in ["pip", "npm", "Yarn", "uv", "ruff", "mypy"] {
                roots.push(AllowlistedRoot {
                    category: "dev_cache".to_string(),
                    path: caches.join(sub),
                });
            }
            let code_base = home
                .join("Library")
                .join("Application Support")
                .join("Code");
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
        true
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

impl PlatformFsOps for MacosPlatformProvider {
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
                "failed to stat macOS signing key '{}': {err}",
                path.display()
            ))
        })?;
        let mode = meta.permissions().mode();
        Ok(meta.is_file() && (mode & 0o077 == 0))
    }

    fn is_candidate_owned_and_eligible(
        &self,
        _root: &AllowlistedRoot,
        _entry_path: &Path,
        meta: &Metadata,
    ) -> bool {
        let Some(home) = self.user_home_dir() else {
            return true;
        };
        match fs::metadata(home) {
            Ok(home_meta) => meta.uid() == home_meta.uid(),
            Err(_) => true,
        }
    }

    fn keystore_backend_name(&self) -> &'static str {
        "macos_0600_keyfile"
    }
}

impl PlatformStartupOps for MacosPlatformProvider {
    fn discover_host_startup_entries(
        &self,
        query: &StartupListQuery,
    ) -> Result<StartupListReport, CoreError> {
        startup::discover_macos_startup(self, query)
    }

    fn validate_host_restore_target(
        &self,
        policy: &DenyZonePolicy,
        kind: StartupKind,
        location: &str,
    ) -> Result<(), GuardError> {
        startup::validate_macos_restore_target(self, policy, kind, location).map(|_| ())
    }

    fn prepare_host_toggle_backup(
        &self,
        engine: &GuardEngine<'_>,
        token: &VerifiedExecutionToken,
    ) -> Result<BackupReceipt, GuardError> {
        startup::prepare_macos_toggle_backup(self, engine, token)
    }

    fn host_startup_mutator(&self) -> Box<dyn SafeStartupMutator + '_> {
        Box::new(startup::MacosStartupMutator::new(self))
    }
}

impl HardwareInspectionProvider for MacosPlatformProvider {
    fn hardware_inventory(&self) -> Result<HardwareInventoryReport, CoreError> {
        hardware::collect_macos_hardware_inventory()
    }

    fn hardware_sensors(&self) -> Result<HardwareSensorsReport, CoreError> {
        hardware::collect_macos_hardware_sensors()
    }

    fn hardware_power_state(&self) -> Result<HardwarePowerStateReport, CoreError> {
        hardware::collect_macos_power_state()
    }
}

impl NetworkInspectionProvider for MacosPlatformProvider {
    fn network_interfaces(&self) -> Result<NetworkInterfacesReport, CoreError> {
        let enrichment = network::collect_macos_network_enrichment();
        self.session.collect_network_interfaces(enrichment)
    }

    fn network_connections(
        &self,
        query: &NetworkConnectionsQuery,
    ) -> Result<NetworkConnectionsReport, CoreError> {
        network::collect_macos_network_connections(query)
    }
}

impl LogsInspectionProvider for MacosPlatformProvider {
    fn logs_recent(&self, query: &LogsRecentQuery) -> Result<LogsRecentReport, CoreError> {
        logs::collect_macos_logs_recent(self, query)
    }
}

impl PlatformTuningOps for MacosPlatformProvider {
    fn discover_host_tuning_levers(
        &self,
        lock_mode: &str,
        lock_mode_allows_apply: bool,
    ) -> Result<TuningListReport, CoreError> {
        Ok(tuning::discover_macos_tuning_levers(
            lock_mode,
            lock_mode_allows_apply,
        ))
    }

    fn prepare_host_tuning_backup(
        &self,
        engine: &GuardEngine<'_>,
        token: &VerifiedExecutionToken,
    ) -> Result<TuningBackupReceipt, GuardError> {
        tuning::prepare_macos_tuning_backup(engine, token)
    }

    fn host_tuning_mutator(&self) -> Box<dyn SafeTuningMutator + '_> {
        Box::new(tuning::MacosTuningMutator)
    }
}

impl InventoryInspectionProvider for MacosPlatformProvider {
    fn list_services(&self, query: &ServicesListQuery) -> Result<ServicesListReport, CoreError> {
        inventory::collect_macos_services(self, query)
    }

    fn list_tasks(&self, query: &TasksListQuery) -> Result<TasksListReport, CoreError> {
        inventory::collect_macos_tasks(self, query)
    }

    fn list_packages(&self, query: &PackagesListQuery) -> Result<PackagesListReport, CoreError> {
        inventory::collect_macos_packages(self, query)
    }
}

impl SecurityPostureProvider for MacosPlatformProvider {
    fn security_posture(
        &self,
        query: &SecurityPostureQuery,
    ) -> Result<SecurityPostureReport, CoreError> {
        posture::collect_macos_security_posture(self, query)
    }
}

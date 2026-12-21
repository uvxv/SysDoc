//! Windows platform adapter (no elevated privileges required).

mod hardware;
mod inventory;
mod logs;
mod network;
mod posture;
mod startup;
mod tuning;

use std::fs::{self, Metadata, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

use sysdoc_core::{
    AvailabilityNote, CapabilitiesReport, CoreError, EnvironmentHints, HardwareInspectionProvider,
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

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Windows implementation of `SystemInspectionProvider`, `PlatformGuardContext`, `PlatformFsOps`, and `PlatformStartupOps`.
#[derive(Debug, Default)]
pub struct WindowsPlatformProvider {
    session: WarmTelemetrySession,
}

impl SystemInspectionProvider for WindowsPlatformProvider {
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
                os: "windows".to_string(),
                arch: std::env::consts::ARCH.to_string(),
                family: "windows".to_string(),
            },
        ))
    }

    fn system_info(&self, query: &SystemInfoQuery) -> Result<SystemInfoReport, CoreError> {
        let environment = EnvironmentHints {
            is_wsl: Some(false),
            is_container: Some(false),
        };
        let extra_availability = vec![AvailabilityNote {
            field: "cpu.load_average".to_string(),
            reason: "unsupported_on_windows".to_string(),
        }];

        self.session
            .collect_system_info(query, environment, false, extra_availability)
    }

    fn system_processes(&self, query: &ProcessQuery) -> Result<ProcessSnapshotReport, CoreError> {
        self.session.collect_system_processes(query)
    }
}

impl PlatformGuardContext for WindowsPlatformProvider {
    fn guard_data_dir(&self) -> PathBuf {
        if let Some(override_dir) = env_guard_data_dir_override() {
            return override_dir;
        }
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(local_app_data).join("SysDoc").join("guard");
        }
        if let Some(home) = self.user_home_dir() {
            return home
                .join("AppData")
                .join("Local")
                .join("SysDoc")
                .join("guard");
        }
        std::env::temp_dir().join("SysDoc").join("guard")
    }

    fn user_home_dir(&self) -> Option<PathBuf> {
        std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }

    fn os_system_deny_roots(&self) -> Vec<PathBuf> {
        let mut roots = vec![
            PathBuf::from(r"C:\Windows"),
            PathBuf::from(r"C:\Program Files"),
            PathBuf::from(r"C:\Program Files (x86)"),
            PathBuf::from(r"C:\ProgramData"),
            PathBuf::from(r"C:\Boot"),
            PathBuf::from(r"C:\EFI"),
            PathBuf::from(r"C:\Recovery"),
            PathBuf::from(r"C:\System Volume Information"),
            PathBuf::from(r"C:\$Recycle.Bin"),
        ];
        for env_key in [
            "SystemRoot",
            "WINDIR",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramData",
        ] {
            if let Some(val) = std::env::var_os(env_key).filter(|v| !v.is_empty()) {
                roots.push(PathBuf::from(val));
            }
        }
        roots
    }

    fn default_clean_allowlist_roots(&self) -> Vec<AllowlistedRoot> {
        let mut roots = Vec::new();
        let temp_dir = std::env::temp_dir();
        roots.push(AllowlistedRoot {
            category: "user_temp".to_string(),
            path: temp_dir,
        });
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            roots.push(AllowlistedRoot {
                category: "user_cache".to_string(),
                path: PathBuf::from(local_app_data).join("SysDoc").join("cache"),
            });
        }
        roots
    }

    fn default_dev_cache_allowlist_roots(&self) -> Vec<AllowlistedRoot> {
        let mut roots = Vec::new();
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            let base = PathBuf::from(local_app_data);
            for rel in [
                &["pip", "Cache"][..],
                &["npm-cache"][..],
                &["Yarn", "Cache"][..],
                &["uv", "cache"][..],
                &["ruff", "cache"][..],
                &["mypy", "cache"][..],
            ] {
                let mut p = base.clone();
                for seg in rel {
                    p.push(seg);
                }
                roots.push(AllowlistedRoot {
                    category: "dev_cache".to_string(),
                    path: p,
                });
            }
        }
        if let Some(app_data) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
            let base = PathBuf::from(app_data).join("Code");
            for sub in ["Cache", "CachedData"] {
                roots.push(AllowlistedRoot {
                    category: "dev_cache".to_string(),
                    path: base.join(sub),
                });
            }
        }
        roots
    }

    fn case_insensitive_paths(&self) -> bool {
        true
    }

    fn is_symlink_or_reparse_point(&self, path: &Path) -> Result<bool, std::io::Error> {
        let meta = fs::symlink_metadata(path)?;
        Ok(meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0))
    }
}

impl PlatformFsOps for WindowsPlatformProvider {
    fn ensure_private_dir(&self, dir: &Path) -> Result<(), GuardError> {
        fs::create_dir_all(dir).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to create Windows guard directory '{}': {err}",
                dir.display()
            ))
        })
    }

    fn create_and_write_key_file(&self, path: &Path, bytes: &[u8]) -> Result<bool, GuardError> {
        match OpenOptions::new().write(true).create_new(true).open(path) {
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
        // User-scoped %LOCALAPPDATA% inherits Windows user-profile ACLs; verify key file is readable & non-dir.
        let meta = fs::symlink_metadata(path).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to stat Windows signing key '{}': {err}",
                path.display()
            ))
        })?;
        Ok(meta.is_file() && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0))
    }

    fn is_candidate_owned_and_eligible(
        &self,
        _root: &AllowlistedRoot,
        _entry_path: &Path,
        _meta: &Metadata,
    ) -> bool {
        true
    }

    fn keystore_backend_name(&self) -> &'static str {
        "windows_user_profile_acl_keyfile"
    }
}

impl PlatformStartupOps for WindowsPlatformProvider {
    fn discover_host_startup_entries(
        &self,
        query: &StartupListQuery,
    ) -> Result<StartupListReport, CoreError> {
        startup::discover_windows_startup(self, query)
    }

    fn validate_host_restore_target(
        &self,
        policy: &DenyZonePolicy,
        kind: StartupKind,
        location: &str,
    ) -> Result<(), GuardError> {
        startup::validate_windows_restore_target(self, policy, kind, location)
    }

    fn prepare_host_toggle_backup(
        &self,
        engine: &GuardEngine<'_>,
        token: &VerifiedExecutionToken,
    ) -> Result<BackupReceipt, GuardError> {
        startup::prepare_windows_toggle_backup(self, engine, token)
    }

    fn host_startup_mutator(&self) -> Box<dyn SafeStartupMutator + '_> {
        Box::new(startup::WindowsStartupMutator::new(self))
    }
}

impl HardwareInspectionProvider for WindowsPlatformProvider {
    fn hardware_inventory(&self) -> Result<HardwareInventoryReport, CoreError> {
        hardware::collect_windows_hardware_inventory()
    }

    fn hardware_sensors(&self) -> Result<HardwareSensorsReport, CoreError> {
        hardware::collect_windows_hardware_sensors()
    }

    fn hardware_power_state(&self) -> Result<HardwarePowerStateReport, CoreError> {
        hardware::collect_windows_power_state()
    }
}

impl NetworkInspectionProvider for WindowsPlatformProvider {
    fn network_interfaces(&self) -> Result<NetworkInterfacesReport, CoreError> {
        let enrichment = network::collect_windows_network_enrichment();
        self.session.collect_network_interfaces(enrichment)
    }

    fn network_connections(
        &self,
        query: &NetworkConnectionsQuery,
    ) -> Result<NetworkConnectionsReport, CoreError> {
        network::collect_windows_network_connections(query)
    }
}

impl LogsInspectionProvider for WindowsPlatformProvider {
    fn logs_recent(&self, query: &LogsRecentQuery) -> Result<LogsRecentReport, CoreError> {
        logs::collect_windows_logs_recent(self, query)
    }
}

impl PlatformTuningOps for WindowsPlatformProvider {
    fn discover_host_tuning_levers(
        &self,
        lock_mode: &str,
        lock_mode_allows_apply: bool,
    ) -> Result<TuningListReport, CoreError> {
        Ok(tuning::discover_windows_tuning_levers(
            lock_mode,
            lock_mode_allows_apply,
        ))
    }

    fn prepare_host_tuning_backup(
        &self,
        engine: &GuardEngine<'_>,
        token: &VerifiedExecutionToken,
    ) -> Result<TuningBackupReceipt, GuardError> {
        tuning::prepare_windows_tuning_backup(engine, token)
    }

    fn host_tuning_mutator(&self) -> Box<dyn SafeTuningMutator + '_> {
        Box::new(tuning::WindowsTuningMutator)
    }
}

impl InventoryInspectionProvider for WindowsPlatformProvider {
    fn list_services(&self, query: &ServicesListQuery) -> Result<ServicesListReport, CoreError> {
        inventory::collect_windows_services(self, query)
    }

    fn list_tasks(&self, query: &TasksListQuery) -> Result<TasksListReport, CoreError> {
        inventory::collect_windows_tasks(self, query)
    }

    fn list_packages(&self, query: &PackagesListQuery) -> Result<PackagesListReport, CoreError> {
        inventory::collect_windows_packages(self, query)
    }
}

impl SecurityPostureProvider for WindowsPlatformProvider {
    fn security_posture(
        &self,
        query: &SecurityPostureQuery,
    ) -> Result<SecurityPostureReport, CoreError> {
        posture::collect_windows_security_posture(self, query)
    }
}

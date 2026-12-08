//! macOS platform adapter (no elevated privileges required).

use std::fs::{self, DirBuilder, Metadata, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use sysdoc_core::{
    CapabilitiesReport, CoreError, EnvironmentHints, PlatformDescriptor, ProcessQuery,
    ProcessSnapshotReport, SystemInfoQuery, SystemInfoReport, SystemInspectionProvider,
};
use sysdoc_guard::{AllowlistedRoot, GuardError, PlatformGuardContext};

use crate::common::{build_capabilities, collect_system_info, collect_system_processes};
use crate::keystore_fs::{env_guard_data_dir_override, PlatformFsOps};

/// macOS implementation of `SystemInspectionProvider`, `PlatformGuardContext`, and `PlatformFsOps`.
#[derive(Debug, Default, Clone, Copy)]
pub struct MacosPlatformProvider;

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

        collect_system_info(query, environment, true, Vec::new())
    }

    fn system_processes(&self, query: &ProcessQuery) -> Result<ProcessSnapshotReport, CoreError> {
        collect_system_processes(query)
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

    fn case_insensitive_paths(&self) -> bool {
        true
    }

    fn is_symlink_or_reparse_point(&self, path: &Path) -> Result<bool, std::io::Error> {
        Ok(fs::symlink_metadata(path)?.file_type().is_symlink())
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

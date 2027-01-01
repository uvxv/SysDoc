//! Cross-platform OS adapter boundary for SysDoc.
//!
//! All `#[cfg(target_os = "...")]` branching is strictly isolated to this module.

mod common;
mod inventory_common;
mod keystore_fs;
mod logs_common;
mod posture_common;
mod startup_common;
mod startup_sandbox;
mod storage_analyze;
mod storage_bloat;
mod storage_clean;
mod storage_tree;
mod telemetry_parsers;
mod tuning_common;
mod tuning_sandbox;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "windows")]
mod windows;

use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use sysdoc_core::{
    validate_quarantine_list_query, validate_quarantine_preview_query,
    validate_security_scan_query, validate_startup_backups_query, validate_startup_preview_query,
    validate_tuning_backups_query, validate_tuning_preview_query, AvailabilityNote, CoreError,
    HardwareInspectionProvider, InventoryInspectionProvider, LogsInspectionProvider,
    NetworkInspectionProvider, PathSafetyProbe, QuarantineAction, QuarantineListQuery,
    QuarantineListReport, QuarantinePreviewQuery, QuarantinePreviewReport, ScanScope,
    SecurityPostureProvider, SecurityPostureQuery, SecurityScanQuery, StartupAction,
    StartupBackupsQuery, StartupBackupsReport, StartupInspectionProvider, StartupKind,
    StartupListQuery, StartupListReport, StartupPreviewQuery, StartupPreviewReport, StartupState,
    StorageAnalysisProvider, StorageAnalyzeQuery, StorageAnalyzeReport, StoragePreviewQuery,
    StoragePreviewReport, StorageTreeProvider, StorageTreeQuery, StorageTreeReport,
    SystemInspectionProvider, TasksListQuery, TuningAction, TuningBackend, TuningBackupsQuery,
    TuningBackupsReport, TuningInspectionProvider, TuningListReport, TuningPreviewQuery,
    TuningPreviewReport,
};
use sysdoc_guard::{
    inspect_lock_mode, normalize_policy_path, resolve_custom_startup_dir,
    resolve_custom_tuning_dir, BackupReceipt, DenyZonePolicy, GuardEngine, GuardError,
    PlatformGuardContext, QuarantineMutationExecution, QuarantineMutationManifest,
    SafeQuarantineMutator, SafeStartupMutator, SafeStorageMutator, SafeTuningMutator,
    SigningKeyProvider, StartupMutationExecution, StartupMutationManifest, TuningBackupReceipt,
    TuningMutationExecution, TuningMutationManifest, VerifiedExecutionToken,
};

pub use common::{OsHardwareEnrichment, OsInterfaceHint, OsNetworkEnrichment};
pub use inventory_common::{
    compute_package_id, compute_service_id, compute_task_id, decode_xml_bytes_lossy,
    extract_executable_path_from_command, normalize_windows_scm_start_mode,
    parse_linux_crontab_lines, parse_linux_dpkg_status, parse_linux_flatpak_metadata,
    parse_linux_rpm_qa_lines, parse_linux_systemctl_list_units, parse_linux_systemd_service_unit,
    parse_linux_systemd_timer_unit, parse_macos_app_info_plist, parse_macos_launchctl_list,
    parse_macos_launchd_service_and_task, parse_windows_sc_queryex, parse_windows_task_xml,
    run_fixed_command_bounded, scan_homebrew_cellar_dir,
};
pub use keystore_fs::{FsSigningKeyStore, PlatformFsOps};
pub use logs_common::{
    build_crash_dump_metadata_entry, compute_cutoff_epoch_ms, current_unix_epoch_ms,
    metadata_modified_epoch_ms, read_bounded_utf8_prefix, try_collect_sandbox_logs,
    ENV_CUSTOM_LOGS_DIR, MAX_CRASH_DIR_SCAN_FILES, MAX_DIAGNOSTIC_REPORT_PREFIX_BYTES,
};
pub use posture_common::{
    compute_signature_age_hours, evaluate_hygiene_candidates, inspect_clamav_db_dir,
    parse_clamav_cvd_header, parse_linux_lsm_posture, parse_linux_luks_posture,
    parse_macos_alf_plist, parse_macos_csrutil_status, parse_macos_fdesetup_status,
    parse_macos_spctl_status, parse_macos_xprotect_plist, posture_now_epoch_ms,
    windows_filetime_bytes_to_epoch_ms, PlatformPostureFsOps,
};
pub use startup_common::{
    compute_file_content_sha256, compute_registry_content_sha256, compute_startup_entry_id,
    parse_launchd_plist_bytes, parse_systemd_service_bytes, parse_xdg_desktop_bytes,
    set_launchd_plist_disabled, set_xdg_desktop_disabled, ParsedDesktopEntry, ParsedLaunchdPlist,
    ParsedSystemdUnit, StartupOperationError,
};
pub use storage_analyze::analyze_storage_with_ops;
pub use storage_bloat::{analyze_bloat_profile, preview_bloat_cleanup};
pub use storage_clean::{preview_storage_cleanup, PlatformStorageCleaner, StoragePreviewError};
pub use storage_tree::analyze_storage_tree_with_ops;
pub use telemetry_parsers::{
    epoch_ms_to_iso8601_utc, merge_macos_lsof_and_netstat, normalize_tcp_state_token,
    parse_linux_journalctl_jsonl, parse_linux_proc_net_ipv4, parse_linux_proc_net_ipv6,
    parse_linux_proc_net_route_gateway, parse_linux_proc_net_table, parse_macos_crash_report,
    parse_macos_ioreg_smart_battery_plist, parse_macos_ioreg_wake_events_plist,
    parse_macos_ips_report, parse_macos_lsof_sockets, parse_macos_netstat_an,
    parse_macos_pmset_active_plan, parse_macos_pmset_power_source,
    parse_macos_route_default_gateway, parse_macos_scutil_dns, parse_resolv_conf_dns,
    parse_timestamp_to_epoch_ms, parse_windows_powercfg_lastwake, parse_windows_wevtutil_xml,
    ParsedMacSmartBattery, ParsedProcNetSocket,
};
pub use tuning_common::{
    compute_tuning_state_sha256, ensure_known_option, format_power_profile_label,
    is_canonical_guid, is_safe_power_profile_id, map_known_windows_power_guid,
    parse_linux_powerprofilesctl_list, parse_windows_powercfg_active_scheme,
    parse_windows_powercfg_list, LivePowerInspection, TuningOperationError,
    POWER_ACTIVE_PLAN_LEVER_ID,
};

#[cfg(target_os = "linux")]
pub use linux::LinuxPlatformProvider;

#[cfg(target_os = "macos")]
pub use macos::MacosPlatformProvider;

#[cfg(target_os = "windows")]
pub use windows::WindowsPlatformProvider;

/// OS-specific startup discovery and reversible user-scoped mutation operations.
pub trait PlatformStartupOps: PlatformFsOps {
    /// Discovers host OS startup entries when `SYSDOC_CUSTOM_STARTUP_DIR` is not active.
    fn discover_host_startup_entries(
        &self,
        query: &StartupListQuery,
    ) -> Result<StartupListReport, CoreError>;

    /// Validates that a backup `kind` + `location` resolves inside a safe user-scoped startup boundary.
    fn validate_host_restore_target(
        &self,
        policy: &DenyZonePolicy,
        kind: StartupKind,
        location: &str,
    ) -> Result<(), GuardError>;

    /// Verifies live TOCTOU `content_sha256` and writes/verifies a pre-mutation `BackupReceipt`.
    fn prepare_host_toggle_backup(
        &self,
        engine: &GuardEngine<'_>,
        token: &VerifiedExecutionToken,
    ) -> Result<BackupReceipt, GuardError>;

    /// Returns the OS-specific `SafeStartupMutator`.
    fn host_startup_mutator(&self) -> Box<dyn SafeStartupMutator + '_>;
}

/// OS-specific reversible tuning discovery and backup-first mutation operations.
pub trait PlatformTuningOps: PlatformFsOps {
    /// Discovers host OS reversible tuning levers when `SYSDOC_CUSTOM_TUNING_DIR` is not active.
    fn discover_host_tuning_levers(
        &self,
        lock_mode: &str,
        lock_mode_allows_apply: bool,
    ) -> Result<TuningListReport, CoreError>;

    /// Verifies live TOCTOU `state_sha256` and writes/verifies a pre-mutation `TuningBackupReceipt`.
    fn prepare_host_tuning_backup(
        &self,
        engine: &GuardEngine<'_>,
        token: &VerifiedExecutionToken,
    ) -> Result<TuningBackupReceipt, GuardError>;

    /// Returns the OS-specific `SafeTuningMutator`.
    fn host_tuning_mutator(&self) -> Box<dyn SafeTuningMutator + '_>;
}

/// Composite OS runtime bundle exposing inspection, guard, storage, startup, hardware, network, logs, tuning, inventory, posture, and safety probe traits.
pub trait PlatformRuntime:
    SystemInspectionProvider
    + StorageAnalysisProvider
    + StorageTreeProvider
    + StartupInspectionProvider
    + PlatformStartupOps
    + HardwareInspectionProvider
    + NetworkInspectionProvider
    + LogsInspectionProvider
    + TuningInspectionProvider
    + PlatformTuningOps
    + InventoryInspectionProvider
    + SecurityPostureProvider
    + PathSafetyProbe
{
}

impl<T> PlatformRuntime for T where
    T: SystemInspectionProvider
        + StorageAnalysisProvider
        + StorageTreeProvider
        + StartupInspectionProvider
        + PlatformStartupOps
        + HardwareInspectionProvider
        + NetworkInspectionProvider
        + LogsInspectionProvider
        + TuningInspectionProvider
        + PlatformTuningOps
        + InventoryInspectionProvider
        + SecurityPostureProvider
        + PathSafetyProbe
{
}

#[cfg(target_os = "windows")]
impl StorageAnalysisProvider for WindowsPlatformProvider {
    fn analyze_storage(
        &self,
        query: &StorageAnalyzeQuery,
    ) -> Result<StorageAnalyzeReport, CoreError> {
        analyze_storage_with_ops(self, query)
    }
}

#[cfg(target_os = "linux")]
impl StorageAnalysisProvider for LinuxPlatformProvider {
    fn analyze_storage(
        &self,
        query: &StorageAnalyzeQuery,
    ) -> Result<StorageAnalyzeReport, CoreError> {
        analyze_storage_with_ops(self, query)
    }
}

#[cfg(target_os = "macos")]
impl StorageAnalysisProvider for MacosPlatformProvider {
    fn analyze_storage(
        &self,
        query: &StorageAnalyzeQuery,
    ) -> Result<StorageAnalyzeReport, CoreError> {
        analyze_storage_with_ops(self, query)
    }
}

#[cfg(target_os = "windows")]
impl StorageTreeProvider for WindowsPlatformProvider {
    fn storage_tree(&self, query: &StorageTreeQuery) -> Result<StorageTreeReport, CoreError> {
        analyze_storage_tree_with_ops(self, query)
    }
}

#[cfg(target_os = "linux")]
impl StorageTreeProvider for LinuxPlatformProvider {
    fn storage_tree(&self, query: &StorageTreeQuery) -> Result<StorageTreeReport, CoreError> {
        analyze_storage_tree_with_ops(self, query)
    }
}

#[cfg(target_os = "macos")]
impl StorageTreeProvider for MacosPlatformProvider {
    fn storage_tree(&self, query: &StorageTreeQuery) -> Result<StorageTreeReport, CoreError> {
        analyze_storage_tree_with_ops(self, query)
    }
}

#[cfg(target_os = "windows")]
impl StartupInspectionProvider for WindowsPlatformProvider {
    fn list_startup_entries(
        &self,
        query: &StartupListQuery,
    ) -> Result<StartupListReport, CoreError> {
        run_startup_list(self, query).map_err(|err| match err {
            StartupOperationError::Core(c) => c,
            StartupOperationError::Guard(g) => CoreError::from(g),
        })
    }
}

#[cfg(target_os = "linux")]
impl StartupInspectionProvider for LinuxPlatformProvider {
    fn list_startup_entries(
        &self,
        query: &StartupListQuery,
    ) -> Result<StartupListReport, CoreError> {
        run_startup_list(self, query).map_err(|err| match err {
            StartupOperationError::Core(c) => c,
            StartupOperationError::Guard(g) => CoreError::from(g),
        })
    }
}

#[cfg(target_os = "macos")]
impl StartupInspectionProvider for MacosPlatformProvider {
    fn list_startup_entries(
        &self,
        query: &StartupListQuery,
    ) -> Result<StartupListReport, CoreError> {
        run_startup_list(self, query).map_err(|err| match err {
            StartupOperationError::Core(c) => c,
            StartupOperationError::Guard(g) => CoreError::from(g),
        })
    }
}

#[cfg(target_os = "windows")]
impl TuningInspectionProvider for WindowsPlatformProvider {
    fn list_tuning_levers(&self) -> Result<TuningListReport, CoreError> {
        run_tuning_list(self).map_err(|err| match err {
            TuningOperationError::Core(c) => c,
            TuningOperationError::Guard(g) => CoreError::from(g),
        })
    }
}

#[cfg(target_os = "linux")]
impl TuningInspectionProvider for LinuxPlatformProvider {
    fn list_tuning_levers(&self) -> Result<TuningListReport, CoreError> {
        run_tuning_list(self).map_err(|err| match err {
            TuningOperationError::Core(c) => c,
            TuningOperationError::Guard(g) => CoreError::from(g),
        })
    }
}

#[cfg(target_os = "macos")]
impl TuningInspectionProvider for MacosPlatformProvider {
    fn list_tuning_levers(&self) -> Result<TuningListReport, CoreError> {
        run_tuning_list(self).map_err(|err| match err {
            TuningOperationError::Core(c) => c,
            TuningOperationError::Guard(g) => CoreError::from(g),
        })
    }
}

fn validate_path_safety_with_guard_ctx(
    ctx: &dyn PlatformGuardContext,
    path: &Path,
) -> Result<PathBuf, CoreError> {
    let lossy = path.to_string_lossy();
    if lossy.trim().is_empty() || lossy.contains('\0') {
        return Err(CoreError::InvalidQuery(
            "path must be non-empty and contain no null bytes".to_string(),
        ));
    }
    if !path.is_absolute() {
        return Err(CoreError::InvalidQuery(format!(
            "relative path '{}' is not permitted; provide an absolute path",
            path.display()
        )));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(CoreError::UnsafePath(format!(
                "parent traversal ('..') in '{}' is forbidden",
                path.display()
            )));
        }
    }
    match ctx.is_symlink_or_reparse_point(path) {
        Ok(true) => Err(CoreError::UnsafePath(format!(
            "path '{}' must not be a symlink or reparse point",
            path.display()
        ))),
        Ok(false) => Ok(normalize_policy_path(path)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(normalize_policy_path(path)),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => Err(CoreError::UnsafePath(
            format!("permission denied inspecting '{}': {err}", path.display()),
        )),
        Err(err) => Err(CoreError::ProviderFailure(format!(
            "failed inspecting path '{}': {err}",
            path.display()
        ))),
    }
}

#[cfg(target_os = "windows")]
impl PathSafetyProbe for WindowsPlatformProvider {
    fn is_symlink_or_reparse_point(&self, path: &Path) -> Result<bool, std::io::Error> {
        PlatformGuardContext::is_symlink_or_reparse_point(self, path)
    }

    fn validate_safe_input_path(&self, path: &Path) -> Result<PathBuf, CoreError> {
        validate_path_safety_with_guard_ctx(self, path)
    }
}

#[cfg(target_os = "linux")]
impl PathSafetyProbe for LinuxPlatformProvider {
    fn is_symlink_or_reparse_point(&self, path: &Path) -> Result<bool, std::io::Error> {
        PlatformGuardContext::is_symlink_or_reparse_point(self, path)
    }

    fn validate_safe_input_path(&self, path: &Path) -> Result<PathBuf, CoreError> {
        validate_path_safety_with_guard_ctx(self, path)
    }
}

#[cfg(target_os = "macos")]
impl PathSafetyProbe for MacosPlatformProvider {
    fn is_symlink_or_reparse_point(&self, path: &Path) -> Result<bool, std::io::Error> {
        PlatformGuardContext::is_symlink_or_reparse_point(self, path)
    }

    fn validate_safe_input_path(&self, path: &Path) -> Result<PathBuf, CoreError> {
        validate_path_safety_with_guard_ctx(self, path)
    }
}

/// Returns the default unprivileged `SystemInspectionProvider` for the current host OS.
pub fn default_provider() -> Box<dyn SystemInspectionProvider> {
    default_runtime()
}

/// Returns the composite Phase 1–3 runtime for the current host OS.
pub fn default_runtime() -> Box<dyn PlatformRuntime> {
    #[cfg(target_os = "windows")]
    {
        Box::new(WindowsPlatformProvider::default())
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(LinuxPlatformProvider::default())
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(MacosPlatformProvider::default())
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        compile_error!("Unsupported target_os for sysdoc-platform");
    }
}

/// Convenience helper constructing an OS-backed `FsSigningKeyStore`.
pub fn default_keystore(runtime: &dyn PlatformFsOps) -> FsSigningKeyStore<'_> {
    FsSigningKeyStore::new(runtime)
}

/// Convenience helper constructing a `GuardEngine` wired to `runtime` and `keystore`.
pub fn build_guard_engine<'a>(
    runtime: &'a dyn PlatformGuardContext,
    keystore: &'a dyn SigningKeyProvider,
) -> GuardEngine<'a> {
    GuardEngine::new(runtime, keystore)
}

/// Convenience helper running `storage.preview` with `runtime` and `engine`.
pub fn run_storage_preview(
    runtime: &dyn PlatformFsOps,
    engine: &GuardEngine<'_>,
    query: &StoragePreviewQuery,
) -> Result<StoragePreviewReport, StoragePreviewError> {
    preview_storage_cleanup(runtime, engine, query)
}

/// Convenience helper returning the token-gated `SafeStorageMutator`.
pub fn storage_mutator(runtime: &dyn PlatformFsOps) -> Box<dyn SafeStorageMutator + '_> {
    Box::new(PlatformStorageCleaner::new(runtime))
}

/// Executes `startup.list`, enforcing `DenyZonePolicy` when `SYSDOC_CUSTOM_STARTUP_DIR` is set.
pub fn run_startup_list(
    runtime: &dyn PlatformStartupOps,
    query: &StartupListQuery,
) -> Result<StartupListReport, StartupOperationError> {
    let (policy, _) = DenyZonePolicy::inspect_with_status(runtime);
    if let Some(sandbox_root) = resolve_custom_startup_dir(runtime, &policy)? {
        return Ok(startup_sandbox::list_sandbox_startup_entries(
            runtime,
            &sandbox_root,
            query,
        ));
    }
    Ok(runtime.discover_host_startup_entries(query)?)
}

/// Executes `startup.preview`, validating user-scope modifiability or backup HMAC/SHA-256 + boundary safety
/// before minting a signed `sd2.` approval token.
pub fn run_startup_preview(
    runtime: &dyn PlatformStartupOps,
    engine: &GuardEngine<'_>,
    query: &StartupPreviewQuery,
) -> Result<StartupPreviewReport, StartupOperationError> {
    validate_startup_preview_query(query)?;

    let policy = engine.deny_zone_policy_strict()?;
    let sandbox_opt = resolve_custom_startup_dir(runtime, &policy)?;
    let sandbox_active = sandbox_opt.is_some();

    match query.action {
        StartupAction::Disable | StartupAction::Enable => {
            let wanted_id = query.entry_id.as_deref().map(str::trim).unwrap_or_default();
            let list_report = match &sandbox_opt {
                Some(root) => startup_sandbox::list_sandbox_startup_entries(
                    runtime,
                    root,
                    &StartupListQuery::default(),
                ),
                None => runtime.discover_host_startup_entries(&StartupListQuery::default())?,
            };

            let entry = list_report
                .entries
                .into_iter()
                .find(|e| e.entry_id == wanted_id)
                .ok_or_else(|| {
                    CoreError::InvalidQuery(format!("unknown startup entry_id '{wanted_id}'"))
                })?;

            let manifest = StartupMutationManifest::build_toggle(
                query.action,
                entry.entry_id.clone(),
                entry.name.clone(),
                entry.scope,
                entry.modifiable,
                entry.unmodifiable_reason.as_deref(),
                entry.kind,
                entry.location.clone(),
                entry.state,
                entry.content_sha256.clone(),
            )?;

            // Re-validate target path against DenyZonePolicy and user startup directory boundary.
            if let Some(sandbox_root) = &sandbox_opt {
                startup_sandbox::validate_sandbox_restore_location(
                    runtime,
                    &policy,
                    sandbox_root,
                    &manifest.location,
                )?;
            } else {
                runtime.validate_host_restore_target(&policy, manifest.kind, &manifest.location)?;
            }

            let proposed_state = manifest.target_post_state;
            let diff_summary = format!(
                "Will {} user startup entry '{}' ({}) from '{}' to '{}' after creating a verified backup snapshot.",
                query.action.as_str(),
                entry.name,
                entry.location,
                entry.state.as_str(),
                proposed_state.as_str()
            );

            let minted =
                engine.mint_startup_preview_token(manifest, query.ttl_seconds, sandbox_active)?;
            Ok(StartupPreviewReport {
                action: query.action,
                lock_mode: minted.lock_mode.as_str().to_string(),
                lock_mode_allows_apply: minted.lock_mode.allows_startup_apply(),
                sandbox_active,
                entry_id: entry.entry_id,
                name: entry.name,
                scope: entry.scope,
                kind: entry.kind,
                location: entry.location,
                current_state: Some(entry.state),
                proposed_state,
                backup_id: None,
                will_create_backup: true,
                diff_summary,
                approval_token: minted.approval_token,
                token_id: minted.token_id,
                manifest_sha256: minted.manifest_sha256,
                issued_at_epoch_ms: minted.issued_at_epoch_ms,
                expires_at_epoch_ms: minted.expires_at_epoch_ms,
            })
        }
        StartupAction::Restore => {
            let backup_id = query
                .backup_id
                .as_deref()
                .map(str::trim)
                .unwrap_or_default();
            let verified = engine.backup_manager().load_and_verify_backup(backup_id)?;
            let snap = verified.snapshot();

            if let Some(sandbox_root) = &sandbox_opt {
                startup_sandbox::validate_sandbox_restore_location(
                    runtime,
                    &policy,
                    sandbox_root,
                    &snap.location,
                )?;
            } else {
                runtime.validate_host_restore_target(&policy, snap.kind, &snap.location)?;
            }

            let current_state = match &sandbox_opt {
                Some(root) => startup_sandbox::list_sandbox_startup_entries(
                    runtime,
                    root,
                    &StartupListQuery::default(),
                )
                .entries
                .into_iter()
                .find(|e| e.entry_id == snap.entry_id)
                .map(|e| e.state),
                None => runtime
                    .discover_host_startup_entries(&StartupListQuery::default())
                    .ok()
                    .and_then(|rep| {
                        rep.entries
                            .into_iter()
                            .find(|e| e.entry_id == snap.entry_id)
                            .map(|e| e.state)
                    }),
            };

            let manifest = StartupMutationManifest::build_restore(&verified)?;
            let diff_summary = format!(
                "Will restore user startup entry '{}' ({}) from verified backup '{}' to original state '{}'.",
                snap.name,
                snap.location,
                snap.backup_id,
                snap.original_state.as_str()
            );

            let entry_id = snap.entry_id.clone();
            let name = snap.name.clone();
            let scope = snap.scope;
            let kind = snap.kind;
            let location = snap.location.clone();
            let proposed_state = snap.original_state;
            let snap_backup_id = snap.backup_id.clone();

            let minted =
                engine.mint_startup_preview_token(manifest, query.ttl_seconds, sandbox_active)?;
            Ok(StartupPreviewReport {
                action: StartupAction::Restore,
                lock_mode: minted.lock_mode.as_str().to_string(),
                lock_mode_allows_apply: minted.lock_mode.allows_startup_apply(),
                sandbox_active,
                entry_id,
                name,
                scope,
                kind,
                location,
                current_state,
                proposed_state,
                backup_id: Some(snap_backup_id),
                will_create_backup: false,
                diff_summary,
                approval_token: minted.approval_token,
                token_id: minted.token_id,
                manifest_sha256: minted.manifest_sha256,
                issued_at_epoch_ms: minted.issued_at_epoch_ms,
                expires_at_epoch_ms: minted.expires_at_epoch_ms,
            })
        }
    }
}

/// Executes the backup-first or verified-restore mutation for `startup.apply` after token verification.
pub fn run_startup_apply_with_verified_token(
    runtime: &dyn PlatformStartupOps,
    engine: &GuardEngine<'_>,
    token: VerifiedExecutionToken,
) -> Result<(StartupMutationExecution, bool), GuardError> {
    let policy = engine.deny_zone_policy_strict()?;
    let sandbox_opt = resolve_custom_startup_dir(runtime, &policy)?;
    let sandbox_active = sandbox_opt.is_some();
    let action = token.startup_manifest()?.action;

    match action {
        StartupAction::Disable | StartupAction::Enable => match sandbox_opt {
            Some(sandbox_root) => {
                let receipt = startup_sandbox::prepare_sandbox_toggle_backup(
                    runtime,
                    engine,
                    &sandbox_root,
                    &token,
                )?;
                let mutator = startup_sandbox::SandboxStartupMutator::new(runtime, sandbox_root);
                let exec = mutator.apply_startup_toggle(token, receipt)?;
                Ok((exec, sandbox_active))
            }
            None => {
                let receipt = runtime.prepare_host_toggle_backup(engine, &token)?;
                let mutator = runtime.host_startup_mutator();
                let exec = mutator.apply_startup_toggle(token, receipt)?;
                Ok((exec, sandbox_active))
            }
        },
        StartupAction::Restore => {
            let backup_id = token
                .startup_manifest()?
                .backup_id
                .clone()
                .unwrap_or_default();
            let verified_backup = engine.backup_manager().load_and_verify_backup(&backup_id)?;
            match sandbox_opt {
                Some(sandbox_root) => {
                    startup_sandbox::validate_sandbox_restore_location(
                        runtime,
                        &policy,
                        &sandbox_root,
                        &verified_backup.snapshot().location,
                    )?;
                    let mutator =
                        startup_sandbox::SandboxStartupMutator::new(runtime, sandbox_root);
                    let exec = mutator.apply_startup_restore(token, verified_backup)?;
                    Ok((exec, sandbox_active))
                }
                None => {
                    runtime.validate_host_restore_target(
                        &policy,
                        verified_backup.snapshot().kind,
                        &verified_backup.snapshot().location,
                    )?;
                    let mutator = runtime.host_startup_mutator();
                    let exec = mutator.apply_startup_restore(token, verified_backup)?;
                    Ok((exec, sandbox_active))
                }
            }
        }
    }
}

/// Executes read-only `startup.backups` inventory with live HMAC + SHA-256 verification.
pub fn run_startup_backups(
    engine: &GuardEngine<'_>,
    query: &StartupBackupsQuery,
) -> Result<StartupBackupsReport, StartupOperationError> {
    validate_startup_backups_query(query)?;
    let mgr = engine.backup_manager();
    let backups_dir = mgr.backups_dir().to_string_lossy().into_owned();
    let (total_backups, backups) = mgr.list_backups(query.limit, query.entry_id.as_deref())?;
    let returned_backups = backups.len() as u32;
    Ok(StartupBackupsReport {
        backups_dir,
        total_backups,
        returned_backups,
        backups,
    })
}

/// Executes read-only `tuning.list`, enforcing `DenyZonePolicy` when `SYSDOC_CUSTOM_TUNING_DIR` is set.
pub fn run_tuning_list(
    runtime: &dyn PlatformTuningOps,
) -> Result<TuningListReport, TuningOperationError> {
    let lock_res = inspect_lock_mode(&runtime.guard_data_dir());
    let lock_mode = lock_res.effective_mode.as_str();
    let lock_allows = lock_res.effective_mode.allows_tuning_apply();
    let (policy, _) = DenyZonePolicy::inspect_with_status(runtime);

    if let Some(sandbox_root) = resolve_custom_tuning_dir(runtime, &policy)? {
        return Ok(tuning_sandbox::list_sandbox_tuning_levers(
            runtime,
            &sandbox_root,
            lock_mode,
            lock_allows,
        )?);
    }
    Ok(runtime.discover_host_tuning_levers(lock_mode, lock_allows)?)
}

/// Executes `tuning.preview`, validating modifiability or backup HMAC/SHA-256 integrity before minting an `sd2.` token.
pub fn run_tuning_preview(
    runtime: &dyn PlatformTuningOps,
    engine: &GuardEngine<'_>,
    query: &TuningPreviewQuery,
) -> Result<TuningPreviewReport, TuningOperationError> {
    validate_tuning_preview_query(query)?;

    let policy = engine.deny_zone_policy_strict()?;
    let sandbox_opt = resolve_custom_tuning_dir(runtime, &policy)?;
    let sandbox_active = sandbox_opt.is_some();

    let lock_res = engine.inspect_lock_mode();
    let list_report = match &sandbox_opt {
        Some(root) => tuning_sandbox::list_sandbox_tuning_levers(
            runtime,
            root,
            lock_res.effective_mode.as_str(),
            lock_res.effective_mode.allows_tuning_apply(),
        )?,
        None => runtime.discover_host_tuning_levers(
            lock_res.effective_mode.as_str(),
            lock_res.effective_mode.allows_tuning_apply(),
        )?,
    };

    match query.action {
        TuningAction::Apply => {
            let wanted_lever = query.lever_id.as_deref().map(str::trim).unwrap_or_default();
            let wanted_value = query
                .target_value_id
                .as_deref()
                .map(str::trim)
                .unwrap_or_default();

            let lever = list_report
                .levers
                .into_iter()
                .find(|l| l.lever_id == wanted_lever)
                .ok_or_else(|| {
                    CoreError::InvalidQuery(format!("unknown tuning lever_id '{wanted_lever}'"))
                })?;

            if !lever.modifiable {
                let reason = lever
                    .unmodifiable_reason
                    .as_deref()
                    .unwrap_or("non_modifiable_tuning_lever");
                return Err(GuardError::PolicyDenied(format!(
                    "tuning lever '{}' is not modifiable on this host ({reason})",
                    lever.lever_id
                ))
                .into());
            }

            let target_opt = lever
                .options
                .iter()
                .find(|o| o.value_id.eq_ignore_ascii_case(wanted_value))
                .cloned()
                .ok_or_else(|| {
                    let allowed: Vec<&str> =
                        lever.options.iter().map(|o| o.value_id.as_str()).collect();
                    CoreError::InvalidQuery(format!(
                        "unknown target_value_id '{wanted_value}' for tuning lever '{}'; available: {}",
                        lever.lever_id,
                        allowed.join(", ")
                    ))
                })?;

            let manifest = TuningMutationManifest::build_apply(
                lever.lever_id.clone(),
                lever.kind,
                lever.backend,
                lever.modifiable,
                lever.unmodifiable_reason.as_deref(),
                lever.current_value_id.clone(),
                lever.state_sha256.clone(),
                target_opt.value_id.clone(),
                target_opt.label.clone(),
            )?;

            let cur_disp = lever
                .current_label
                .as_deref()
                .or(lever.current_value_id.as_deref())
                .unwrap_or("<unknown>");
            let diff_summary = format!(
                "Will switch reversible tuning lever '{}' ({}) from '{}' to '{}' ({}) after creating an HMAC-verified backup snapshot.",
                lever.lever_id,
                lever.backend.as_str(),
                cur_disp,
                target_opt.label,
                target_opt.value_id
            );

            let minted =
                engine.mint_tuning_preview_token(manifest, query.ttl_seconds, sandbox_active)?;
            Ok(TuningPreviewReport {
                action: TuningAction::Apply,
                lock_mode: minted.lock_mode.as_str().to_string(),
                lock_mode_allows_apply: minted.lock_mode.allows_tuning_apply(),
                sandbox_active,
                lever_id: lever.lever_id,
                kind: lever.kind,
                backend: lever.backend,
                current_value_id: lever.current_value_id,
                current_label: lever.current_label,
                proposed_value_id: target_opt.value_id,
                proposed_label: target_opt.label,
                backup_id: None,
                will_create_backup: true,
                diff_summary,
                approval_token: minted.approval_token,
                token_id: minted.token_id,
                manifest_sha256: minted.manifest_sha256,
                issued_at_epoch_ms: minted.issued_at_epoch_ms,
                expires_at_epoch_ms: minted.expires_at_epoch_ms,
            })
        }
        TuningAction::Restore => {
            let backup_id = query
                .backup_id
                .as_deref()
                .map(str::trim)
                .unwrap_or_default();
            let verified = engine
                .tuning_backup_manager()
                .load_and_verify_backup(backup_id)?;
            let snap = verified.snapshot();

            if (snap.backend == TuningBackend::Sandbox) != sandbox_active {
                return Err(GuardError::PolicyDenied(format!(
                    "tuning backup '{}' targets backend '{}' which does not match current sandbox mode (sandbox_active={sandbox_active})",
                    snap.backup_id,
                    snap.backend.as_str()
                ))
                .into());
            }

            let lever_opt = list_report
                .levers
                .into_iter()
                .find(|l| l.lever_id == snap.lever_id);
            let (modifiable, unmod_reason, current_value_id, current_label) = match lever_opt {
                Some(l) => (
                    l.modifiable,
                    l.unmodifiable_reason,
                    l.current_value_id,
                    l.current_label,
                ),
                None => (
                    false,
                    Some("tuning_lever_not_available_on_host".to_string()),
                    None,
                    None,
                ),
            };

            let manifest = TuningMutationManifest::build_restore(
                &verified,
                modifiable,
                unmod_reason.as_deref(),
            )?;

            let diff_summary = format!(
                "Will restore reversible tuning lever '{}' ({}) from verified backup '{}' to '{}' ({}).",
                snap.lever_id,
                snap.backend.as_str(),
                snap.backup_id,
                snap.original_label,
                snap.original_value_id
            );

            let lever_id = snap.lever_id.clone();
            let kind = snap.kind;
            let backend = snap.backend;
            let proposed_value_id = snap.original_value_id.clone();
            let proposed_label = snap.original_label.clone();
            let snap_backup_id = snap.backup_id.clone();

            let minted =
                engine.mint_tuning_preview_token(manifest, query.ttl_seconds, sandbox_active)?;
            Ok(TuningPreviewReport {
                action: TuningAction::Restore,
                lock_mode: minted.lock_mode.as_str().to_string(),
                lock_mode_allows_apply: minted.lock_mode.allows_tuning_apply(),
                sandbox_active,
                lever_id,
                kind,
                backend,
                current_value_id,
                current_label,
                proposed_value_id,
                proposed_label,
                backup_id: Some(snap_backup_id),
                will_create_backup: false,
                diff_summary,
                approval_token: minted.approval_token,
                token_id: minted.token_id,
                manifest_sha256: minted.manifest_sha256,
                issued_at_epoch_ms: minted.issued_at_epoch_ms,
                expires_at_epoch_ms: minted.expires_at_epoch_ms,
            })
        }
    }
}

/// Executes the backup-first or verified-restore mutation for `tuning.apply` after token verification.
pub fn run_tuning_apply_with_verified_token(
    runtime: &dyn PlatformTuningOps,
    engine: &GuardEngine<'_>,
    token: VerifiedExecutionToken,
) -> Result<(TuningMutationExecution, bool), GuardError> {
    let policy = engine.deny_zone_policy_strict()?;
    let sandbox_opt = resolve_custom_tuning_dir(runtime, &policy)?;
    let sandbox_active = sandbox_opt.is_some();
    let action = token.tuning_manifest()?.action;

    match action {
        TuningAction::Apply => match sandbox_opt {
            Some(sandbox_root) => {
                let receipt = tuning_sandbox::prepare_sandbox_tuning_backup(
                    runtime,
                    engine,
                    &sandbox_root,
                    &token,
                )?;
                let mutator = tuning_sandbox::SandboxTuningMutator::new(runtime, sandbox_root);
                let exec = mutator.apply_tuning_change(token, receipt)?;
                Ok((exec, sandbox_active))
            }
            None => {
                let receipt = runtime.prepare_host_tuning_backup(engine, &token)?;
                let mutator = runtime.host_tuning_mutator();
                let exec = mutator.apply_tuning_change(token, receipt)?;
                Ok((exec, sandbox_active))
            }
        },
        TuningAction::Restore => {
            let backup_id = token
                .tuning_manifest()?
                .backup_id
                .clone()
                .unwrap_or_default();
            let verified_backup = engine
                .tuning_backup_manager()
                .load_and_verify_backup(&backup_id)?;
            if (verified_backup.snapshot().backend == TuningBackend::Sandbox) != sandbox_active {
                return Err(GuardError::PolicyDenied(format!(
                    "tuning backup '{}' backend '{}' does not match current sandbox mode",
                    verified_backup.snapshot().backup_id,
                    verified_backup.snapshot().backend.as_str()
                )));
            }
            match sandbox_opt {
                Some(sandbox_root) => {
                    let mutator = tuning_sandbox::SandboxTuningMutator::new(runtime, sandbox_root);
                    let exec = mutator.apply_tuning_restore(token, verified_backup)?;
                    Ok((exec, sandbox_active))
                }
                None => {
                    let mutator = runtime.host_tuning_mutator();
                    let exec = mutator.apply_tuning_restore(token, verified_backup)?;
                    Ok((exec, sandbox_active))
                }
            }
        }
    }
}

/// Executes read-only `tuning.backups` inventory with live HMAC + SHA-256 verification.
pub fn run_tuning_backups(
    engine: &GuardEngine<'_>,
    query: &TuningBackupsQuery,
) -> Result<TuningBackupsReport, TuningOperationError> {
    validate_tuning_backups_query(query)?;
    let mgr = engine.tuning_backup_manager();
    let backups_dir = mgr.backups_dir().to_string_lossy().into_owned();
    let (total_backups, backups) = mgr.list_backups(query.limit, query.lever_id.as_deref())?;
    let returned_backups = backups.len() as u32;
    Ok(TuningBackupsReport {
        backups_dir,
        total_backups,
        returned_backups,
        backups,
    })
}

/// Error type shared by quarantine list, preview, and apply helpers.
pub type QuarantineOperationError = StartupOperationError;

/// Token-gated `.sdq` quarantine vault OS mutator consuming `VerifiedExecutionToken` by value.
pub struct PlatformQuarantineMutator<'a> {
    ctx: &'a dyn PlatformGuardContext,
    keystore: &'a dyn SigningKeyProvider,
}

impl<'a> PlatformQuarantineMutator<'a> {
    pub fn new(ctx: &'a dyn PlatformGuardContext, keystore: &'a dyn SigningKeyProvider) -> Self {
        Self { ctx, keystore }
    }
}

impl SafeQuarantineMutator for PlatformQuarantineMutator<'_> {
    fn apply_quarantine_mutation(
        &self,
        token: VerifiedExecutionToken,
    ) -> Result<QuarantineMutationExecution, GuardError> {
        let manifest = token.quarantine_manifest()?;
        let mgr = sysdoc_guard::QuarantineVaultManager::new(self.ctx, self.keystore);
        match manifest.action {
            QuarantineAction::Quarantine => mgr.execute_quarantine(manifest),
            QuarantineAction::Restore => mgr.execute_restore(manifest),
            QuarantineAction::Purge => mgr.execute_purge(manifest),
        }
    }
}

/// Executes read-only `quarantine.list` with live `.sdq` HMAC + CTR-unmasked SHA-256 verification.
pub fn run_quarantine_list(
    engine: &GuardEngine<'_>,
    query: &QuarantineListQuery,
) -> Result<QuarantineListReport, QuarantineOperationError> {
    validate_quarantine_list_query(query)?;
    let mgr = engine.quarantine_manager();
    let quarantine_dir = mgr.quarantine_dir().to_string_lossy().into_owned();
    let (total_items, items) = mgr.list_items(query.limit)?;
    let returned_items = items.len() as u32;
    Ok(QuarantineListReport {
        quarantine_dir,
        total_items,
        returned_items,
        items,
    })
}

/// Executes `quarantine.preview`, validating `DenyZonePolicy` / `.sdq` HMAC+SHA-256 and minting an `sd2.` token.
pub fn run_quarantine_preview(
    engine: &GuardEngine<'_>,
    query: &QuarantinePreviewQuery,
) -> Result<QuarantinePreviewReport, QuarantineOperationError> {
    validate_quarantine_preview_query(query)?;
    let policy = engine.deny_zone_policy_strict()?;
    let mgr = engine.quarantine_manager();

    match query.action {
        QuarantineAction::Quarantine => {
            let raw_path_str = query.path.as_deref().map(str::trim).unwrap_or_default();
            let raw_path = Path::new(raw_path_str);
            let (validated_path, file_size_bytes, content_sha256) = mgr
                .inspect_candidate_file_for_preview(
                    &policy,
                    raw_path,
                    query.expected_sha256.as_deref(),
                )?;
            let target_path = validated_path.to_string_lossy().into_owned();
            let finding_id = query
                .finding_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);

            let manifest = QuarantineMutationManifest::build_quarantine(
                target_path.clone(),
                content_sha256.clone(),
                file_size_bytes,
                finding_id.clone(),
            )?;
            let diff_summary = format!(
                "Will neutralize '{}' ({} bytes, sha256={}) into an HMAC-authenticated .sdq vault container before removing the original file.",
                target_path, file_size_bytes, content_sha256
            );
            let minted = engine.mint_quarantine_preview_token(manifest, query.ttl_seconds)?;
            Ok(QuarantinePreviewReport {
                action: QuarantineAction::Quarantine,
                lock_mode: minted.lock_mode.as_str().to_string(),
                lock_mode_allows_apply: minted.lock_mode.allows_quarantine_apply(),
                quarantine_id: None,
                target_path,
                file_size_bytes,
                content_sha256,
                finding_id,
                diff_summary,
                approval_token: minted.approval_token,
                token_id: minted.token_id,
                manifest_sha256: minted.manifest_sha256,
                issued_at_epoch_ms: minted.issued_at_epoch_ms,
                expires_at_epoch_ms: minted.expires_at_epoch_ms,
            })
        }
        QuarantineAction::Restore => {
            let qid = query
                .quarantine_id
                .as_deref()
                .map(str::trim)
                .unwrap_or_default();
            let verified = mgr.load_and_verify_item(qid)?;
            let hdr = verified.header().clone();
            let validated_dest =
                policy.validate_quarantine_target(Path::new(&hdr.original_path))?;
            if std::fs::symlink_metadata(&validated_dest).is_ok() {
                return Err(GuardError::PolicyDenied(format!(
                    "cannot preview restore for '{}': destination '{}' already exists",
                    hdr.quarantine_id,
                    validated_dest.display()
                ))
                .into());
            }

            let manifest = QuarantineMutationManifest::build_restore(&verified)?;
            let target_path = validated_dest.to_string_lossy().into_owned();
            let diff_summary = format!(
                "Will verify .sdq container '{}' and atomically restore {} bytes (sha256={}) to '{}' without overwriting any existing file.",
                hdr.quarantine_id, hdr.file_size_bytes, hdr.content_sha256, target_path
            );
            let minted = engine.mint_quarantine_preview_token(manifest, query.ttl_seconds)?;
            Ok(QuarantinePreviewReport {
                action: QuarantineAction::Restore,
                lock_mode: minted.lock_mode.as_str().to_string(),
                lock_mode_allows_apply: minted.lock_mode.allows_quarantine_apply(),
                quarantine_id: Some(hdr.quarantine_id),
                target_path,
                file_size_bytes: hdr.file_size_bytes,
                content_sha256: hdr.content_sha256,
                finding_id: hdr.finding_id,
                diff_summary,
                approval_token: minted.approval_token,
                token_id: minted.token_id,
                manifest_sha256: minted.manifest_sha256,
                issued_at_epoch_ms: minted.issued_at_epoch_ms,
                expires_at_epoch_ms: minted.expires_at_epoch_ms,
            })
        }
        QuarantineAction::Purge => {
            let qid = query
                .quarantine_id
                .as_deref()
                .map(str::trim)
                .unwrap_or_default();
            let verified = mgr.load_and_verify_header(qid)?;
            let hdr = verified.header().clone();
            let manifest = QuarantineMutationManifest::build_purge(&verified)?;
            let diff_summary = format!(
                "Will permanently delete verified .sdq quarantine container '{}' (originally '{}', {} bytes).",
                hdr.quarantine_id, hdr.original_path, hdr.file_size_bytes
            );
            let minted = engine.mint_quarantine_preview_token(manifest, query.ttl_seconds)?;
            Ok(QuarantinePreviewReport {
                action: QuarantineAction::Purge,
                lock_mode: minted.lock_mode.as_str().to_string(),
                lock_mode_allows_apply: minted.lock_mode.allows_quarantine_apply(),
                quarantine_id: Some(hdr.quarantine_id),
                target_path: hdr.original_path,
                file_size_bytes: hdr.file_size_bytes,
                content_sha256: hdr.content_sha256,
                finding_id: hdr.finding_id,
                diff_summary,
                approval_token: minted.approval_token,
                token_id: minted.token_id,
                manifest_sha256: minted.manifest_sha256,
                issued_at_epoch_ms: minted.issued_at_epoch_ms,
                expires_at_epoch_ms: minted.expires_at_epoch_ms,
            })
        }
    }
}

/// Executes `quarantine.apply` consuming a move-only `VerifiedExecutionToken` via `SafeQuarantineMutator`.
pub fn run_quarantine_apply_with_verified_token(
    runtime: &dyn PlatformGuardContext,
    keystore: &dyn SigningKeyProvider,
    token: VerifiedExecutionToken,
) -> Result<QuarantineMutationExecution, GuardError> {
    let mutator = PlatformQuarantineMutator::new(runtime, keystore);
    mutator.apply_quarantine_mutation(token)
}

/// Resolves validated target files and/or directories for Tier 2 `security.scan` scopes.
pub fn resolve_scan_scope_targets(
    runtime: &dyn PlatformRuntime,
    query: &SecurityScanQuery,
) -> Result<(Vec<PathBuf>, Vec<AvailabilityNote>), CoreError> {
    validate_security_scan_query(query)?;
    let mut notes = Vec::new();
    let mut targets: Vec<PathBuf> = Vec::new();
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();

    match query.scope {
        ScanScope::StartupTargets => {
            if let Ok(st_rep) = runtime.list_startup_entries(&StartupListQuery::default()) {
                for entry in st_rep.entries {
                    if entry.state == StartupState::Disabled {
                        continue;
                    }
                    if let Some(cmd) = entry.command.as_deref() {
                        if let Some(bin) = extract_executable_path_from_command(cmd) {
                            let p = PathBuf::from(&bin);
                            if p.is_absolute()
                                && p.is_file()
                                && !PathSafetyProbe::is_symlink_or_reparse_point(runtime, &p)
                                    .unwrap_or(true)
                            {
                                let norm = normalize_policy_path(&p);
                                if seen.insert(norm.clone()) {
                                    targets.push(norm);
                                }
                            }
                        }
                    }
                }
            }
            if let Ok(tk_rep) = runtime.list_tasks(&TasksListQuery {
                limit: 500,
                ..TasksListQuery::default()
            }) {
                for task in tk_rep.tasks {
                    if task.state.eq_ignore_ascii_case("disabled") {
                        continue;
                    }
                    let bin_opt = task.target_binary_path.or_else(|| {
                        task.command
                            .as_deref()
                            .and_then(extract_executable_path_from_command)
                    });
                    if let Some(bin) = bin_opt {
                        let p = PathBuf::from(&bin);
                        if p.is_absolute()
                            && p.is_file()
                            && !PathSafetyProbe::is_symlink_or_reparse_point(runtime, &p)
                                .unwrap_or(true)
                        {
                            let norm = normalize_policy_path(&p);
                            if seen.insert(norm.clone()) {
                                targets.push(norm);
                            }
                        }
                    }
                }
            }
            if targets.is_empty() {
                notes.push(AvailabilityNote {
                    field: "scope.startup_targets".to_string(),
                    reason: "no_existing_startup_or_task_binaries_resolved".to_string(),
                });
            }
        }
        ScanScope::UserDownloads => {
            if let Some(home) = runtime.user_home_dir() {
                let dl = home.join("Downloads");
                match std::fs::symlink_metadata(&dl) {
                    Ok(meta) => {
                        let is_link = meta.file_type().is_symlink()
                            || PathSafetyProbe::is_symlink_or_reparse_point(runtime, &dl)
                                .unwrap_or(true);
                        if is_link {
                            return Err(CoreError::UnsafePath(format!(
                                "user Downloads directory '{}' must not be a symlink or reparse point",
                                dl.display()
                            )));
                        }
                        if meta.is_dir() {
                            targets.push(normalize_policy_path(&dl));
                        } else {
                            notes.push(AvailabilityNote {
                                field: "scope.user_downloads".to_string(),
                                reason: "downloads_path_is_not_directory".to_string(),
                            });
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => {
                        notes.push(AvailabilityNote {
                            field: "scope.user_downloads".to_string(),
                            reason: "downloads_directory_not_found".to_string(),
                        });
                    }
                    Err(err) => {
                        return Err(CoreError::ProviderFailure(format!(
                            "failed inspecting Downloads directory '{}': {err}",
                            dl.display()
                        )));
                    }
                }
            } else {
                notes.push(AvailabilityNote {
                    field: "scope.user_downloads".to_string(),
                    reason: "user_home_dir_unavailable".to_string(),
                });
            }
        }
        ScanScope::HygieneCandidates => {
            let posture = runtime.security_posture(&SecurityPostureQuery {
                include_hygiene: true,
            })?;
            for cand in posture.hygiene_candidates {
                if !cand.target_exists || cand.is_symlink_or_reparse {
                    continue;
                }
                let p = PathBuf::from(&cand.target_path);
                if p.is_absolute() && p.is_file() {
                    let norm = normalize_policy_path(&p);
                    if seen.insert(norm.clone()) {
                        targets.push(norm);
                    }
                }
            }
            if targets.is_empty() {
                notes.push(AvailabilityNote {
                    field: "scope.hygiene_candidates".to_string(),
                    reason: "no_scannable_hygiene_candidate_files".to_string(),
                });
            }
        }
        ScanScope::ExplicitPaths => {
            let raw_paths = query.paths.as_deref().unwrap_or(&[]);
            for raw in raw_paths {
                let raw_path = Path::new(raw.trim());
                let safe_path = runtime.validate_safe_input_path(raw_path)?;
                let meta = std::fs::symlink_metadata(raw_path).map_err(|err| match err.kind() {
                    ErrorKind::NotFound => CoreError::InvalidQuery(format!(
                        "explicit scan target '{}' does not exist",
                        raw_path.display()
                    )),
                    ErrorKind::PermissionDenied => CoreError::UnsafePath(format!(
                        "permission denied accessing scan target '{}': {err}",
                        raw_path.display()
                    )),
                    _ => CoreError::ProviderFailure(format!(
                        "failed inspecting scan target '{}': {err}",
                        raw_path.display()
                    )),
                })?;
                if !meta.is_file() && !meta.is_dir() {
                    return Err(CoreError::InvalidQuery(format!(
                        "explicit scan target '{}' must be a regular file or directory",
                        raw_path.display()
                    )));
                }
                if seen.insert(safe_path.clone()) {
                    targets.push(safe_path);
                }
            }
        }
    }

    Ok((targets, notes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use sysdoc_core::{ProcessQuery, ProcessSortField, SystemInfoQuery};
    use tempfile::TempDir;

    #[test]
    fn capabilities_reports_expected_platform_and_no_elevation() {
        let provider = default_provider();
        let caps = provider
            .capabilities("sysdoc-cli", env!("CARGO_PKG_VERSION"), 1)
            .expect("capabilities should succeed");

        assert_eq!(caps.engine_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(caps.protocol_version, 1);
        assert!(!caps.requires_elevation);
        assert_eq!(caps.execution_modes, vec!["oneshot", "serve"]);
        assert!(caps.feature_flags.serve_mode);
        assert!(caps.feature_flags.startup_inspection);
        assert!(caps.feature_flags.startup_management);
        assert!(caps
            .supported_commands
            .contains(&"session.shutdown".to_string()));
        assert!(caps
            .supported_commands
            .contains(&"startup.list".to_string()));
        assert!(caps
            .supported_commands
            .contains(&"startup.apply".to_string()));
    }

    #[test]
    fn system_info_collects_real_host_metrics_without_elevation() {
        let provider = default_provider();
        let info = provider
            .system_info(&SystemInfoQuery {
                sample_cpu_usage: false,
            })
            .expect("system_info should succeed");

        assert!(info.cpu.logical_core_count >= 1);
        assert!(info.memory.total_bytes > 0);
        assert_eq!(info.cpu.global_usage_percent, None);
        assert!(info
            .availability
            .iter()
            .any(|n| n.field == "cpu.global_usage_percent" && n.reason == "not_sampled"));
    }

    #[test]
    fn system_info_samples_cpu_usage_when_requested() {
        let provider = default_provider();
        let info = provider
            .system_info(&SystemInfoQuery {
                sample_cpu_usage: true,
            })
            .expect("system_info with CPU sampling should succeed");

        let usage = info
            .cpu
            .global_usage_percent
            .expect("global_usage_percent should be populated");
        assert!((0.0..=100.0).contains(&usage));
    }

    #[test]
    fn system_processes_normalizes_cpu_and_respects_limit() {
        let provider = default_provider();
        let snapshot = provider
            .system_processes(&ProcessQuery {
                limit: 5,
                sort_by: ProcessSortField::CpuDesc,
                sample_cpu_usage: true,
                ..ProcessQuery::default()
            })
            .expect("system_processes should succeed");

        assert!(snapshot.total_process_count > 0);
        assert!(snapshot.matched_process_count >= snapshot.returned_process_count);
        assert!(snapshot.returned_process_count <= 5);
        assert_eq!(
            snapshot.processes.len() as u32,
            snapshot.returned_process_count
        );

        for proc_item in &snapshot.processes {
            let cpu = proc_item
                .cpu_usage_percent
                .expect("cpu_usage_percent should be sampled");
            assert!((0.0..=100.0).contains(&cpu));
        }
    }

    #[test]
    fn storage_analyze_reads_temp_sandbox_without_mutating_files() {
        let tmp = TempDir::new().unwrap();
        let sub = tmp.path().join("nested_日本語");
        fs::create_dir_all(&sub).unwrap();
        let file_a = sub.join("a.bin");
        fs::write(&file_a, vec![1u8; 256]).unwrap();
        let before_mtime = fs::metadata(&file_a).unwrap().modified().unwrap();

        let runtime = default_runtime();
        let report = runtime
            .analyze_storage(&StorageAnalyzeQuery {
                path: Some(tmp.path().to_string_lossy().into_owned()),
                max_depth: 4,
                top_n: 10,
                max_entries: 1000,
                profile: None,
            })
            .expect("analyze should succeed");

        assert_eq!(report.total_files, 1);
        assert_eq!(report.total_bytes, 256);
        assert_eq!(report.largest_files[0].size_bytes, 256);
        let after_mtime = fs::metadata(&file_a).unwrap().modified().unwrap();
        assert_eq!(before_mtime, after_mtime);
    }
}

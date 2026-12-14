//! Cross-platform OS adapter boundary for SysDoc.
//!
//! All `#[cfg(target_os = "...")]` branching is strictly isolated to this module.

mod common;
mod keystore_fs;
mod logs_common;
mod startup_common;
mod startup_sandbox;
mod storage_analyze;
mod storage_clean;
mod storage_tree;
mod telemetry_parsers;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "windows")]
mod windows;

use sysdoc_core::{
    validate_startup_backups_query, validate_startup_preview_query, CoreError,
    HardwareInspectionProvider, LogsInspectionProvider, NetworkInspectionProvider, StartupAction,
    StartupBackupsQuery, StartupBackupsReport, StartupInspectionProvider, StartupKind,
    StartupListQuery, StartupListReport, StartupPreviewQuery, StartupPreviewReport,
    StorageAnalysisProvider, StorageAnalyzeQuery, StorageAnalyzeReport, StoragePreviewQuery,
    StoragePreviewReport, StorageTreeProvider, StorageTreeQuery, StorageTreeReport,
    SystemInspectionProvider,
};
use sysdoc_guard::{
    resolve_custom_startup_dir, BackupReceipt, DenyZonePolicy, GuardEngine, GuardError,
    PlatformGuardContext, SafeStartupMutator, SafeStorageMutator, SigningKeyProvider,
    StartupMutationExecution, StartupMutationManifest, VerifiedExecutionToken,
};

pub use common::{OsHardwareEnrichment, OsInterfaceHint, OsNetworkEnrichment};
pub use keystore_fs::{FsSigningKeyStore, PlatformFsOps};
pub use logs_common::{
    build_crash_dump_metadata_entry, compute_cutoff_epoch_ms, current_unix_epoch_ms,
    metadata_modified_epoch_ms, read_bounded_utf8_prefix, try_collect_sandbox_logs,
    ENV_CUSTOM_LOGS_DIR, MAX_CRASH_DIR_SCAN_FILES, MAX_DIAGNOSTIC_REPORT_PREFIX_BYTES,
};
pub use startup_common::{
    compute_file_content_sha256, compute_registry_content_sha256, compute_startup_entry_id,
    parse_launchd_plist_bytes, parse_systemd_service_bytes, parse_xdg_desktop_bytes,
    set_launchd_plist_disabled, set_xdg_desktop_disabled, ParsedDesktopEntry, ParsedLaunchdPlist,
    ParsedSystemdUnit, StartupOperationError,
};
pub use storage_analyze::analyze_storage_with_ops;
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

/// Composite OS runtime bundle exposing Phase 1–5A inspection, guard, storage, startup, hardware, and network providers.
pub trait PlatformRuntime:
    SystemInspectionProvider
    + StorageAnalysisProvider
    + StorageTreeProvider
    + StartupInspectionProvider
    + PlatformStartupOps
    + HardwareInspectionProvider
    + NetworkInspectionProvider
    + LogsInspectionProvider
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
    let policy = DenyZonePolicy::from_context(runtime);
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

    let policy = engine.deny_zone_policy();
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
    let policy = engine.deny_zone_policy();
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
            .capabilities("sysdoc-cli", "0.1.0", 1)
            .expect("capabilities should succeed");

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
            })
            .expect("analyze should succeed");

        assert_eq!(report.total_files, 1);
        assert_eq!(report.total_bytes, 256);
        assert_eq!(report.largest_files[0].size_bytes, 256);
        let after_mtime = fs::metadata(&file_a).unwrap().modified().unwrap();
        assert_eq!(before_mtime, after_mtime);
    }
}

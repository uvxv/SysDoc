//! Cross-platform OS adapter boundary for SysDoc.
//!
//! All `#[cfg(target_os = "...")]` branching is strictly isolated to this module.

mod common;
mod keystore_fs;
mod storage_analyze;
mod storage_clean;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "windows")]
mod windows;

use sysdoc_core::{
    CoreError, StorageAnalysisProvider, StorageAnalyzeQuery, StorageAnalyzeReport,
    StoragePreviewQuery, StoragePreviewReport, SystemInspectionProvider,
};
use sysdoc_guard::{GuardEngine, PlatformGuardContext, SafeStorageMutator, SigningKeyProvider};

pub use keystore_fs::{FsSigningKeyStore, PlatformFsOps};
pub use storage_analyze::analyze_storage_with_ops;
pub use storage_clean::{preview_storage_cleanup, PlatformStorageCleaner, StoragePreviewError};

#[cfg(target_os = "linux")]
pub use linux::LinuxPlatformProvider;

#[cfg(target_os = "macos")]
pub use macos::MacosPlatformProvider;

#[cfg(target_os = "windows")]
pub use windows::WindowsPlatformProvider;

/// Composite OS runtime bundle exposing Phase 1 inspection + Phase 2 guard/storage providers.
pub trait PlatformRuntime:
    SystemInspectionProvider + StorageAnalysisProvider + PlatformFsOps
{
}

impl<T> PlatformRuntime for T where
    T: SystemInspectionProvider + StorageAnalysisProvider + PlatformFsOps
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

/// Returns the default unprivileged `SystemInspectionProvider` for the current host OS.
pub fn default_provider() -> Box<dyn SystemInspectionProvider> {
    default_runtime()
}

/// Returns the composite Phase 1 + Phase 2 runtime for the current host OS.
pub fn default_runtime() -> Box<dyn PlatformRuntime> {
    #[cfg(target_os = "windows")]
    {
        Box::new(WindowsPlatformProvider)
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(LinuxPlatformProvider)
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(MacosPlatformProvider)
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
        assert_eq!(
            caps.supported_commands,
            vec!["capabilities", "system.info", "system.processes"]
        );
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
                name_contains: None,
                sample_cpu_usage: true,
            })
            .expect("system_processes should succeed");

        assert!(snapshot.total_process_count > 0);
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

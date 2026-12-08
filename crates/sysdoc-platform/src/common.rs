//! Shared `sysinfo` collection and normalization helpers for platform adapters.

use std::sync::Mutex;
use std::thread;
use std::time::Instant;

use sysdoc_core::{
    compute_usage_percent, filter_sort_and_count_processes, validate_process_query,
    AvailabilityNote, CapabilitiesReport, CoreError, CpuSummary, DiskSummary, EnvironmentHints,
    FeatureFlags, LoadAverage, MemorySummary, OsSummary, PlatformDescriptor, ProcessQuery,
    ProcessSnapshotReport, ProcessSummary, SystemInfoQuery, SystemInfoReport,
};
use sysinfo::{
    CpuRefreshKind, DiskKind, Disks, MemoryRefreshKind, ProcessRefreshKind, ProcessStatus,
    ProcessesToUpdate, RefreshKind, System, UpdateKind, MINIMUM_CPU_UPDATE_INTERVAL,
};
use tracing::debug;

#[derive(Debug)]
struct WarmState {
    sys: System,
    last_global_cpu_sample: Option<Instant>,
    last_process_cpu_sample: Option<Instant>,
}

/// Session-scoped warm `sysinfo::System` state avoiding repeated 200 ms cold-start sleeps in `serve` mode.
#[derive(Debug, Default)]
pub struct WarmTelemetrySession {
    inner: Mutex<Option<WarmState>>,
}

impl WarmTelemetrySession {
    /// Collects a read-only `SystemInfoReport`, reusing warm CPU tick state across `serve` requests.
    pub fn collect_system_info(
        &self,
        query: &SystemInfoQuery,
        environment: EnvironmentHints,
        include_load_average: bool,
        extra_availability: Vec<AvailabilityNote>,
    ) -> Result<SystemInfoReport, CoreError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            let cpu_refresh = CpuRefreshKind::nothing().with_usage().with_frequency();
            let mem_refresh = MemoryRefreshKind::everything();
            let sys = System::new_with_specifics(
                RefreshKind::nothing()
                    .with_cpu(cpu_refresh)
                    .with_memory(mem_refresh),
            )
            .map_err(|err| {
                CoreError::ProviderFailure(format!("failed to inspect system: {err}"))
            })?;
            *guard = Some(WarmState {
                sys,
                last_global_cpu_sample: Some(Instant::now()),
                last_process_cpu_sample: None,
            });
            if query.sample_cpu_usage {
                debug!("initial CPU baseline refresh across MINIMUM_CPU_UPDATE_INTERVAL");
                thread::sleep(MINIMUM_CPU_UPDATE_INTERVAL);
                let state = guard.as_mut().expect("initialized warm state");
                state
                    .sys
                    .refresh_cpu_specifics(CpuRefreshKind::nothing().with_usage().with_frequency());
                state.last_global_cpu_sample = Some(Instant::now());
            }
        } else {
            let state = guard.as_mut().expect("warm state exists");
            state
                .sys
                .refresh_memory_specifics(MemoryRefreshKind::everything());
            if query.sample_cpu_usage {
                match state.last_global_cpu_sample {
                    None => {
                        state.sys.refresh_cpu_specifics(
                            CpuRefreshKind::nothing().with_usage().with_frequency(),
                        );
                        thread::sleep(MINIMUM_CPU_UPDATE_INTERVAL);
                        state.sys.refresh_cpu_specifics(
                            CpuRefreshKind::nothing().with_usage().with_frequency(),
                        );
                    }
                    Some(prev) => {
                        let elapsed = prev.elapsed();
                        if elapsed < MINIMUM_CPU_UPDATE_INTERVAL {
                            thread::sleep(MINIMUM_CPU_UPDATE_INTERVAL - elapsed);
                        }
                        state.sys.refresh_cpu_specifics(
                            CpuRefreshKind::nothing().with_usage().with_frequency(),
                        );
                    }
                }
                state.last_global_cpu_sample = Some(Instant::now());
            } else {
                state
                    .sys
                    .refresh_cpu_specifics(CpuRefreshKind::nothing().with_frequency());
            }
        }

        let state = guard.as_ref().expect("warm state available");
        build_system_info_from_sys(
            &state.sys,
            query,
            environment,
            include_load_average,
            extra_availability,
        )
    }

    /// Collects a read-only `ProcessSnapshotReport`, reusing warm process CPU baselines across `serve` requests.
    pub fn collect_system_processes(
        &self,
        query: &ProcessQuery,
    ) -> Result<ProcessSnapshotReport, CoreError> {
        validate_process_query(query)?;

        let mut base_refresh = ProcessRefreshKind::nothing()
            .with_memory()
            .with_disk_usage()
            .with_exe(UpdateKind::OnlyIfNotSet)
            .with_cwd(UpdateKind::OnlyIfNotSet)
            .with_user(UpdateKind::OnlyIfNotSet);
        if query.sample_cpu_usage {
            base_refresh = base_refresh.with_cpu();
        }

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            let sys = System::new_with_specifics(
                RefreshKind::nothing()
                    .with_cpu(CpuRefreshKind::nothing())
                    .with_processes(base_refresh),
            )
            .map_err(|err| {
                CoreError::ProviderFailure(format!("failed to inspect processes: {err}"))
            })?;
            *guard = Some(WarmState {
                sys,
                last_global_cpu_sample: None,
                last_process_cpu_sample: Some(Instant::now()),
            });
            if query.sample_cpu_usage {
                debug!("initial process CPU baseline refresh across MINIMUM_CPU_UPDATE_INTERVAL");
                thread::sleep(MINIMUM_CPU_UPDATE_INTERVAL);
                let state = guard.as_mut().expect("initialized warm state");
                state.sys.refresh_processes_specifics(
                    ProcessesToUpdate::All,
                    true,
                    ProcessRefreshKind::nothing().with_cpu(),
                );
                state.last_process_cpu_sample = Some(Instant::now());
            }
        } else {
            let state = guard.as_mut().expect("warm state exists");
            if state.sys.cpus().is_empty() {
                state.sys.refresh_cpu_specifics(CpuRefreshKind::nothing());
            }
            if query.sample_cpu_usage {
                match state.last_process_cpu_sample {
                    None => {
                        state.sys.refresh_processes_specifics(
                            ProcessesToUpdate::All,
                            true,
                            base_refresh,
                        );
                        thread::sleep(MINIMUM_CPU_UPDATE_INTERVAL);
                        state.sys.refresh_processes_specifics(
                            ProcessesToUpdate::All,
                            true,
                            ProcessRefreshKind::nothing().with_cpu(),
                        );
                    }
                    Some(prev) => {
                        let elapsed = prev.elapsed();
                        if elapsed < MINIMUM_CPU_UPDATE_INTERVAL {
                            thread::sleep(MINIMUM_CPU_UPDATE_INTERVAL - elapsed);
                        }
                        state.sys.refresh_processes_specifics(
                            ProcessesToUpdate::All,
                            true,
                            base_refresh,
                        );
                    }
                }
                state.last_process_cpu_sample = Some(Instant::now());
            } else {
                state
                    .sys
                    .refresh_processes_specifics(ProcessesToUpdate::All, true, base_refresh);
            }
        }

        let state = guard.as_ref().expect("warm state available");
        Ok(build_process_snapshot_from_sys(&state.sys, query))
    }
}

/// Builds a `CapabilitiesReport` using the platform metadata provided by the OS adapter.
pub fn build_capabilities(
    engine_name: &str,
    engine_version: &str,
    protocol_version: u32,
    platform: PlatformDescriptor,
) -> CapabilitiesReport {
    CapabilitiesReport {
        engine_name: engine_name.to_string(),
        engine_version: engine_version.to_string(),
        protocol_version,
        supported_protocol_versions: vec![protocol_version],
        platform,
        execution_modes: vec!["oneshot".to_string(), "serve".to_string()],
        supported_commands: vec![
            "capabilities".to_string(),
            "system.info".to_string(),
            "system.processes".to_string(),
            "session.shutdown".to_string(),
            "guard.status".to_string(),
            "audit.verify".to_string(),
            "audit.list".to_string(),
            "storage.analyze".to_string(),
            "storage.preview".to_string(),
            "storage.apply".to_string(),
            "startup.list".to_string(),
            "startup.preview".to_string(),
            "startup.apply".to_string(),
            "startup.backups".to_string(),
        ],
        feature_flags: FeatureFlags {
            system_info: true,
            system_processes: true,
            serve_mode: true,
            guard_foundation: true,
            storage_analyze: true,
            storage_clean: true,
            audit_chain: true,
            startup_inspection: true,
            startup_management: true,
        },
        requires_elevation: false,
    }
}

fn build_system_info_from_sys(
    sys: &System,
    query: &SystemInfoQuery,
    environment: EnvironmentHints,
    include_load_average: bool,
    extra_availability: Vec<AvailabilityNote>,
) -> Result<SystemInfoReport, CoreError> {
    let global_usage_percent = if query.sample_cpu_usage {
        Some(round_percent(sys.global_cpu_usage()))
    } else {
        None
    };

    let mut availability = extra_availability;
    if !query.sample_cpu_usage {
        availability.push(AvailabilityNote {
            field: "cpu.global_usage_percent".to_string(),
            reason: "not_sampled".to_string(),
        });
    }

    let os = OsSummary {
        name: non_empty(System::name().ok()),
        os_version: non_empty(System::os_version().ok()),
        long_os_version: non_empty(System::long_os_version().ok()),
        kernel_version: non_empty(System::kernel_version().ok()),
        hostname: non_empty(System::host_name().ok()),
        arch: System::cpu_arch(),
        uptime_seconds: System::uptime().unwrap_or(0),
        boot_time_epoch_seconds: System::boot_time().unwrap_or(0),
        environment,
    };

    let cpus = sys.cpus();
    let logical_core_count = cpus.len() as u32;
    let first_cpu = cpus.first();
    let brand = first_cpu.and_then(|c| non_empty_str(c.brand()));
    let vendor_id = first_cpu.and_then(|c| non_empty_str(c.vendor_id()));
    let frequency_mhz = first_cpu.map(|c| c.frequency()).filter(|&freq| freq > 0);
    if frequency_mhz.is_none() {
        availability.push(AvailabilityNote {
            field: "cpu.frequency_mhz".to_string(),
            reason: "unavailable_from_os".to_string(),
        });
    }

    let physical_core_count = System::physical_core_count().ok().map(|n| n as u32);
    if physical_core_count.is_none() {
        availability.push(AvailabilityNote {
            field: "cpu.physical_core_count".to_string(),
            reason: "unavailable_from_os".to_string(),
        });
    }

    let load_average = if include_load_average {
        match System::load_average() {
            Ok(la) => Some(LoadAverage {
                one_min: round_f64_2(la.one),
                five_min: round_f64_2(la.five),
                fifteen_min: round_f64_2(la.fifteen),
            }),
            Err(_) => {
                availability.push(AvailabilityNote {
                    field: "cpu.load_average".to_string(),
                    reason: "unavailable_from_os".to_string(),
                });
                None
            }
        }
    } else {
        None
    };

    let cpu = CpuSummary {
        brand,
        vendor_id,
        physical_core_count,
        logical_core_count,
        frequency_mhz,
        global_usage_percent,
        load_average,
    };

    let total_bytes = sys.total_memory();
    let raw_available = sys.available_memory();
    let available_bytes = if total_bytes > 0 {
        Some(raw_available)
    } else {
        availability.push(AvailabilityNote {
            field: "memory.available_bytes".to_string(),
            reason: "unavailable_from_os".to_string(),
        });
        None
    };
    let used_bytes = sys.used_memory();
    let memory = MemorySummary {
        total_bytes,
        available_bytes,
        used_bytes,
        usage_percent: compute_usage_percent(used_bytes, total_bytes),
        total_swap_bytes: sys.total_swap(),
        used_swap_bytes: sys.used_swap(),
    };

    let disks: Vec<DiskSummary> = match Disks::new_with_refreshed_list() {
        Ok(disks_list) => {
            let mapped: Vec<DiskSummary> = disks_list
                .iter()
                .map(|disk| {
                    let total = disk.total_space();
                    let available = disk.available_space();
                    let used = total.saturating_sub(available);
                    DiskSummary {
                        name: disk.name().to_string_lossy().into_owned(),
                        mount_point: disk.mount_point().to_string_lossy().into_owned(),
                        file_system: non_empty_str(&disk.file_system().to_string_lossy()),
                        kind: format_disk_kind(disk.kind()).to_string(),
                        is_removable: disk.is_removable(),
                        is_read_only: disk.is_read_only(),
                        total_bytes: total,
                        available_bytes: available,
                        used_bytes: used,
                        usage_percent: compute_usage_percent(used, total),
                    }
                })
                .collect();
            if mapped.is_empty() {
                availability.push(AvailabilityNote {
                    field: "disks".to_string(),
                    reason: "none_detected".to_string(),
                });
            }
            mapped
        }
        Err(_) => {
            availability.push(AvailabilityNote {
                field: "disks".to_string(),
                reason: "unavailable_from_os".to_string(),
            });
            Vec::new()
        }
    };

    Ok(SystemInfoReport {
        os,
        cpu,
        memory,
        disks,
        availability,
    })
}

fn build_process_snapshot_from_sys(sys: &System, query: &ProcessQuery) -> ProcessSnapshotReport {
    let logical_cores = sys.cpus().len().max(1) as f32;
    let total_process_count = sys.processes().len() as u32;
    let mut any_restricted = false;

    let all_processes: Vec<ProcessSummary> = sys
        .processes()
        .iter()
        .map(|(pid, proc_item)| {
            let exe_path = proc_item
                .exe()
                .map(|path| path.to_string_lossy().into_owned());
            let cwd = proc_item
                .cwd()
                .map(|path| path.to_string_lossy().into_owned());
            let user_id = proc_item.user_id().map(|uid| uid.to_string());
            let access_restricted = exe_path.is_none() || cwd.is_none();
            if access_restricted {
                any_restricted = true;
            }

            let cpu_usage_percent = if query.sample_cpu_usage {
                let normalized = (proc_item.cpu_usage() / logical_cores).clamp(0.0, 100.0);
                Some(round_percent(normalized))
            } else {
                None
            };

            let disk = proc_item.disk_usage();
            let start_time = proc_item.start_time();

            ProcessSummary {
                pid: pid.as_u32(),
                parent_pid: proc_item.parent().map(|p| p.as_u32()),
                name: proc_item.name().to_string_lossy().into_owned(),
                status: format_process_status(proc_item.status()).to_string(),
                cpu_usage_percent,
                memory_rss_bytes: proc_item.memory(),
                memory_virtual_bytes: proc_item.virtual_memory(),
                run_time_seconds: proc_item.run_time(),
                start_time_epoch_seconds: (start_time > 0).then_some(start_time),
                exe_path,
                cwd,
                user_id,
                disk_read_bytes: Some(disk.total_read_bytes),
                disk_written_bytes: Some(disk.total_written_bytes),
                access_restricted,
            }
        })
        .collect();

    let (processes, matched_process_count) = filter_sort_and_count_processes(all_processes, query);
    let returned_process_count = processes.len() as u32;

    let mut availability = Vec::new();
    if !query.sample_cpu_usage {
        availability.push(AvailabilityNote {
            field: "processes[].cpu_usage_percent".to_string(),
            reason: "not_sampled".to_string(),
        });
    }
    if any_restricted {
        availability.push(AvailabilityNote {
            field: "processes[].exe_path|cwd".to_string(),
            reason: "os_permission_boundary_unprivileged".to_string(),
        });
    }

    ProcessSnapshotReport {
        total_process_count,
        matched_process_count,
        returned_process_count,
        processes,
        availability,
    }
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.and_then(|s| non_empty_str(&s))
}

fn non_empty_str(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn round_percent(value: f32) -> f32 {
    let clamped = value.clamp(0.0, 100.0);
    ((clamped * 100.0).round()) / 100.0
}

fn round_f64_2(value: f64) -> f64 {
    ((value * 100.0).round()) / 100.0
}

fn format_disk_kind(kind: DiskKind) -> &'static str {
    match kind {
        DiskKind::HDD => "hdd",
        DiskKind::SSD => "ssd",
        DiskKind::Unknown(_) => "unknown",
    }
}

fn format_process_status(status: ProcessStatus) -> &'static str {
    match status {
        ProcessStatus::Idle => "idle",
        ProcessStatus::Run => "run",
        ProcessStatus::Sleep => "sleep",
        ProcessStatus::Stop => "stop",
        ProcessStatus::Zombie => "zombie",
        ProcessStatus::Tracing => "tracing",
        ProcessStatus::Dead => "dead",
        ProcessStatus::Wakekill => "wakekill",
        ProcessStatus::Waking => "waking",
        ProcessStatus::Parked => "parked",
        ProcessStatus::LockBlocked => "lock_blocked",
        ProcessStatus::UninterruptibleDiskSleep => "disk_sleep",
        ProcessStatus::Suspended => "suspended",
        ProcessStatus::Unknown(_) => "unknown",
    }
}

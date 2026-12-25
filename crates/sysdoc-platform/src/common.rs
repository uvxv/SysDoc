//! Shared `sysinfo` collection and normalization helpers for platform adapters.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use starship_battery::units::{energy, ratio, thermodynamic_temperature, time};
use starship_battery::State as BatteryState;
use sysdoc_core::{
    compute_usage_percent, filter_sort_and_count_processes, validate_process_query,
    AvailabilityNote, BatteryHealthEntry, CapabilitiesReport, CoreError, CpuSummary, DiskSummary,
    EnvironmentHints, FeatureFlags, HardwareBoardInventory, HardwareCpuInventory, HardwareGpuEntry,
    HardwareInventoryReport, HardwareMemoryInventory, HardwareSensorsReport,
    HardwareStorageDeviceEntry, LoadAverage, MemorySummary, NetworkInterfaceEntry,
    NetworkInterfacesReport, OsSummary, PlatformDescriptor, PowerSource, ProcessQuery,
    ProcessSnapshotReport, ProcessSummary, SensorReading, SystemInfoQuery, SystemInfoReport,
};
use sysinfo::{
    Components, CpuRefreshKind, DiskKind, Disks, Gpus, InterfaceOperationalState,
    MemoryRefreshKind, Motherboard, Networks, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate,
    Product, RefreshKind, System, UpdateKind, MINIMUM_CPU_UPDATE_INTERVAL,
};
use tracing::debug;

const MIN_NETWORK_DELTA_INTERVAL: Duration = Duration::from_millis(5);

#[derive(Debug, Clone, Copy)]
struct InterfaceByteCounters {
    rx_bytes: u64,
    tx_bytes: u64,
}

#[derive(Debug)]
struct NetworkSampleBaseline {
    sampled_at: Instant,
    counters: HashMap<String, InterfaceByteCounters>,
}

/// Optional OS-specific interface classification and Wi-Fi metadata merged into `network.interfaces`.
#[derive(Debug, Clone, Default)]
pub struct OsInterfaceHint {
    pub interface_type: Option<String>,
    pub wifi_ssid: Option<String>,
    pub wifi_link_speed_mbps: Option<u64>,
}

/// Host-level DNS, default gateway, and per-interface metadata supplied by OS network adapters.
#[derive(Debug, Clone, Default)]
pub struct OsNetworkEnrichment {
    pub dns_servers: Vec<String>,
    pub default_gateway: Option<String>,
    pub interface_hints: HashMap<String, OsInterfaceHint>,
    pub extra_notes: Vec<AvailabilityNote>,
}

/// OS-specific hardware metadata merged into `hardware.inventory`.
#[derive(Debug, Clone, Default)]
pub struct OsHardwareEnrichment {
    pub board_override: HardwareBoardInventory,
    pub fallback_gpus: Vec<HardwareGpuEntry>,
    pub gpu_driver_versions: HashMap<String, String>,
    pub disk_models_by_name: HashMap<String, String>,
    pub ram_slots_unavailable_reason: &'static str,
    pub extra_notes: Vec<AvailabilityNote>,
}

#[derive(Debug)]
struct WarmState {
    sys: System,
    last_global_cpu_sample: Option<Instant>,
    last_process_cpu_sample: Option<Instant>,
}

/// Session-scoped warm `sysinfo::System` and network throughput state for `serve` mode.
#[derive(Debug, Default)]
pub struct WarmTelemetrySession {
    inner: Mutex<Option<WarmState>>,
    network_baseline: Mutex<Option<NetworkSampleBaseline>>,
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

    /// Collects `network.interfaces`, computing live `rx_bytes_per_sec` / `tx_bytes_per_sec` deltas on warm `serve` polls
    /// while returning `None` + `"throughput_requires_warm_session"` on cold / one-shot calls.
    pub fn collect_network_interfaces(
        &self,
        enrichment: OsNetworkEnrichment,
    ) -> Result<NetworkInterfacesReport, CoreError> {
        let mut net_guard = self
            .network_baseline
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        if let Some(prev) = net_guard.as_ref() {
            let elapsed = prev.sampled_at.elapsed();
            if elapsed < MIN_NETWORK_DELTA_INTERVAL {
                thread::sleep(MIN_NETWORK_DELTA_INTERVAL - elapsed);
            }
        }

        let networks = Networks::new_with_refreshed_list().map_err(|err| {
            CoreError::ProviderFailure(format!("failed to inspect network interfaces: {err}"))
        })?;
        let now = Instant::now();

        let elapsed_secs_opt = net_guard.as_ref().map(|prev| {
            now.saturating_duration_since(prev.sampled_at)
                .as_secs_f64()
                .max(0.001)
        });
        let warm_throughput_sampled = elapsed_secs_opt.is_some();

        let mut availability_notes = enrichment.extra_notes;
        if !warm_throughput_sampled {
            availability_notes.push(AvailabilityNote {
                field: "interfaces[].rx_bytes_per_sec|tx_bytes_per_sec".to_string(),
                reason: "throughput_requires_warm_session".to_string(),
            });
        }

        let mut next_counters: HashMap<String, InterfaceByteCounters> =
            HashMap::with_capacity(networks.len());
        let mut interfaces: Vec<NetworkInterfaceEntry> = Vec::with_capacity(networks.len());
        let mut any_counter_reset = false;
        let mut any_wifi_missing_ssid = false;

        for (raw_name, net_data) in &networks {
            let name = raw_name.to_string_lossy().into_owned();
            let rx_total = net_data.total_received();
            let tx_total = net_data.total_transmitted();
            next_counters.insert(
                name.clone(),
                InterfaceByteCounters {
                    rx_bytes: rx_total,
                    tx_bytes: tx_total,
                },
            );

            let mut ipv4_addresses = Vec::new();
            let mut ipv6_addresses = Vec::new();
            let mut has_loopback_ip = false;
            for ip_net in net_data.ip_networks() {
                if ip_net.addr.is_loopback() {
                    has_loopback_ip = true;
                }
                match ip_net.addr {
                    IpAddr::V4(_) => ipv4_addresses.push(ip_net.to_string()),
                    IpAddr::V6(_) => ipv6_addresses.push(ip_net.to_string()),
                }
            }
            ipv4_addresses.sort();
            ipv6_addresses.sort();

            let op_state = net_data.operational_state();
            let is_up = match op_state {
                InterfaceOperationalState::Up => true,
                InterfaceOperationalState::Unknown => {
                    !ipv4_addresses.is_empty() || !ipv6_addresses.is_empty()
                }
                _ => false,
            };
            let operational_state = op_state.to_string();

            let mac = net_data.mac_address();
            let mac_address = (!mac.is_unspecified()).then(|| mac.to_string());
            let mtu = (net_data.mtu() > 0).then_some(net_data.mtu());

            let link_speed_mbps = net_data
                .receive_link_speed()
                .or_else(|| net_data.transmit_link_speed())
                .map(|bps| bps / 1_000_000)
                .filter(|&mbps| mbps > 0);

            let hint = enrichment.interface_hints.get(&name);
            let interface_type = hint
                .and_then(|h| h.interface_type.clone())
                .unwrap_or_else(|| classify_interface_type(&name, has_loopback_ip));

            let wifi_ssid = hint.and_then(|h| h.wifi_ssid.clone());
            let wifi_link_speed_mbps = if interface_type == "wifi" {
                hint.and_then(|h| h.wifi_link_speed_mbps)
                    .or(link_speed_mbps)
            } else {
                None
            };
            if interface_type == "wifi" && is_up && wifi_ssid.is_none() {
                any_wifi_missing_ssid = true;
            }

            let (rx_bytes_per_sec, tx_bytes_per_sec) = match (net_guard.as_ref(), elapsed_secs_opt)
            {
                (Some(prev), Some(elapsed_secs)) => match prev.counters.get(&name) {
                    Some(prev_c) if rx_total >= prev_c.rx_bytes && tx_total >= prev_c.tx_bytes => {
                        let rx_rate =
                            round_f64_2((rx_total - prev_c.rx_bytes) as f64 / elapsed_secs);
                        let tx_rate =
                            round_f64_2((tx_total - prev_c.tx_bytes) as f64 / elapsed_secs);
                        (Some(rx_rate), Some(tx_rate))
                    }
                    _ => {
                        any_counter_reset = true;
                        (None, None)
                    }
                },
                _ => (None, None),
            };

            interfaces.push(NetworkInterfaceEntry {
                name,
                is_up,
                operational_state,
                interface_type,
                mac_address,
                mtu,
                ipv4_addresses,
                ipv6_addresses,
                rx_bytes_total: rx_total,
                tx_bytes_total: tx_total,
                rx_packets_total: net_data.total_packets_received(),
                tx_packets_total: net_data.total_packets_transmitted(),
                rx_bytes_per_sec,
                tx_bytes_per_sec,
                link_speed_mbps,
                wifi_ssid,
                wifi_link_speed_mbps,
            });
        }

        *net_guard = Some(NetworkSampleBaseline {
            sampled_at: now,
            counters: next_counters,
        });

        interfaces.sort_by(|a, b| {
            b.is_up
                .cmp(&a.is_up)
                .then_with(|| {
                    (a.interface_type == "loopback").cmp(&(b.interface_type == "loopback"))
                })
                .then_with(|| a.name.cmp(&b.name))
        });

        if any_counter_reset {
            availability_notes.push(AvailabilityNote {
                field: "interfaces[].rx_bytes_per_sec|tx_bytes_per_sec".to_string(),
                reason: "interface_counter_reset_or_hotplugged".to_string(),
            });
        }
        if any_wifi_missing_ssid {
            availability_notes.push(AvailabilityNote {
                field: "interfaces[].wifi_ssid".to_string(),
                reason: "os_privacy_or_unprivileged_restriction".to_string(),
            });
        }
        if enrichment.dns_servers.is_empty() {
            availability_notes.push(AvailabilityNote {
                field: "dns_servers".to_string(),
                reason: "none_detected_or_unavailable".to_string(),
            });
        }
        if enrichment.default_gateway.is_none() {
            availability_notes.push(AvailabilityNote {
                field: "default_gateway".to_string(),
                reason: "none_detected_or_unavailable".to_string(),
            });
        }

        Ok(NetworkInterfacesReport {
            interfaces,
            dns_servers: enrichment.dns_servers,
            default_gateway: enrichment.default_gateway,
            warm_throughput_sampled,
            availability_notes,
        })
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
            "storage.tree".to_string(),
            "startup.list".to_string(),
            "startup.preview".to_string(),
            "startup.apply".to_string(),
            "startup.backups".to_string(),
            "hardware.inventory".to_string(),
            "hardware.sensors".to_string(),
            "hardware.power_state".to_string(),
            "network.interfaces".to_string(),
            "network.connections".to_string(),
            "logs.recent".to_string(),
            "tuning.list".to_string(),
            "tuning.preview".to_string(),
            "tuning.apply".to_string(),
            "tuning.backups".to_string(),
            "services.list".to_string(),
            "tasks.list".to_string(),
            "packages.list".to_string(),
            "security.posture".to_string(),
            "security.rules.verify".to_string(),
            "security.scan".to_string(),
            "quarantine.list".to_string(),
            "quarantine.preview".to_string(),
            "quarantine.apply".to_string(),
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
            hardware_telemetry: true,
            storage_tree: true,
            network_visibility: true,
            logs_inspection: true,
            user_deny_zones: true,
            dev_bloat_cleanup: true,
            tuning_management: true,
            inventory_inspection: true,
            security_posture: true,
            yara_scan: false,
            quarantine_management: true,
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

/// Builds a read-only `HardwareInventoryReport` combining `sysinfo` (`System`, `Product`, `Motherboard`, `Gpus`, `Disks`)
/// with OS-specific unprivileged registry/sysfs enrichments.
pub fn collect_common_hardware_inventory(
    enrichment: OsHardwareEnrichment,
) -> Result<HardwareInventoryReport, CoreError> {
    let sys = System::new_with_specifics(
        RefreshKind::nothing()
            .with_cpu(CpuRefreshKind::nothing().with_frequency())
            .with_memory(MemoryRefreshKind::everything()),
    )
    .map_err(|err| {
        CoreError::ProviderFailure(format!("failed to inspect hardware inventory: {err}"))
    })?;

    let mut availability_notes = enrichment.extra_notes;

    let cpus = sys.cpus();
    let first_cpu = cpus.first();
    let brand = first_cpu.and_then(|c| non_empty_str(c.brand()));
    let vendor_id = first_cpu.and_then(|c| non_empty_str(c.vendor_id()));
    let base_frequency_mhz = first_cpu.map(|c| c.frequency()).filter(|&f| f > 0);
    if base_frequency_mhz.is_none() {
        availability_notes.push(AvailabilityNote {
            field: "cpu.base_frequency_mhz".to_string(),
            reason: "unavailable_from_os_or_virtualized".to_string(),
        });
    }
    let physical_core_count = System::physical_core_count().ok().map(|n| n as u32);
    if physical_core_count.is_none() {
        availability_notes.push(AvailabilityNote {
            field: "cpu.physical_core_count".to_string(),
            reason: "unavailable_from_os".to_string(),
        });
    }

    let cpu = HardwareCpuInventory {
        brand,
        vendor_id,
        arch: System::cpu_arch(),
        physical_core_count,
        logical_core_count: cpus.len() as u32,
        base_frequency_mhz,
    };

    let memory = HardwareMemoryInventory {
        total_bytes: sys.total_memory(),
        total_swap_bytes: sys.total_swap(),
        populated_slots: None,
        total_slots: None,
        memory_type: None,
        speed_mts: None,
    };
    availability_notes.push(AvailabilityNote {
        field: "memory.populated_slots|total_slots|memory_type|speed_mts".to_string(),
        reason: enrichment.ram_slots_unavailable_reason.to_string(),
    });

    let mb_opt = Motherboard::new().ok();
    let ov = enrichment.board_override;
    let board = HardwareBoardInventory {
        system_vendor: ov
            .system_vendor
            .or_else(|| non_empty(Product::vendor_name().ok())),
        product_name: ov.product_name.or_else(|| non_empty(Product::name().ok())),
        product_version: ov
            .product_version
            .or_else(|| non_empty(Product::version().ok())),
        board_vendor: ov
            .board_vendor
            .or_else(|| mb_opt.as_ref().and_then(|m| non_empty(m.vendor_name()))),
        board_name: ov
            .board_name
            .or_else(|| mb_opt.as_ref().and_then(|m| non_empty(m.name()))),
        board_version: ov
            .board_version
            .or_else(|| mb_opt.as_ref().and_then(|m| non_empty(m.version()))),
        bios_version: ov.bios_version,
    };
    if board.system_vendor.is_none()
        && board.product_name.is_none()
        && board.board_vendor.is_none()
        && board.board_name.is_none()
    {
        availability_notes.push(AvailabilityNote {
            field: "board".to_string(),
            reason: "unavailable_in_virtualized_or_restricted_environment".to_string(),
        });
    }

    let mut gpus: Vec<HardwareGpuEntry> = Vec::new();
    let mut any_gpu_missing_vram = false;
    if let Ok(gpu_list) = Gpus::new_with_refreshed_list() {
        for gpu in &gpu_list {
            let model_opt = gpu.model().and_then(non_empty_str);
            let vendor_opt = gpu.vendor().and_then(non_empty_str);
            let name = model_opt
                .clone()
                .or_else(|| vendor_opt.clone())
                .unwrap_or_else(|| "Unknown GPU".to_string());
            let pci_str = gpu.pci().to_string();
            let pci_address = (pci_str != "ffffffff:ff:ff.255").then_some(pci_str);
            let vram_bytes = gpu.total_memory().filter(|&v| v > 0);
            if vram_bytes.is_none() {
                any_gpu_missing_vram = true;
            }
            let driver_version = enrichment
                .gpu_driver_versions
                .get(&name.to_ascii_lowercase())
                .cloned();
            gpus.push(HardwareGpuEntry {
                name,
                vendor: vendor_opt,
                pci_address,
                vram_bytes,
                driver_version,
            });
        }
    }
    if gpus.is_empty() && !enrichment.fallback_gpus.is_empty() {
        gpus = enrichment.fallback_gpus;
    }
    if gpus.is_empty() {
        availability_notes.push(AvailabilityNote {
            field: "gpus".to_string(),
            reason: "none_detected_or_headless_environment".to_string(),
        });
    } else if any_gpu_missing_vram {
        availability_notes.push(AvailabilityNote {
            field: "gpus[].vram_bytes".to_string(),
            reason: "unified_or_shared_memory_or_unavailable".to_string(),
        });
    }

    let storage_devices: Vec<HardwareStorageDeviceEntry> = match Disks::new_with_refreshed_list() {
        Ok(disks_list) => {
            let mapped: Vec<HardwareStorageDeviceEntry> = disks_list
                .iter()
                .map(|disk| {
                    let name = disk.name().to_string_lossy().into_owned();
                    let model = enrichment.disk_models_by_name.get(&name).cloned();
                    HardwareStorageDeviceEntry {
                        name,
                        mount_point: disk.mount_point().to_string_lossy().into_owned(),
                        model,
                        kind: format_disk_kind(disk.kind()).to_string(),
                        file_system: non_empty_str(&disk.file_system().to_string_lossy()),
                        capacity_bytes: disk.total_space(),
                        available_bytes: disk.available_space(),
                        is_removable: disk.is_removable(),
                        is_read_only: disk.is_read_only(),
                    }
                })
                .collect();
            if mapped.is_empty() {
                availability_notes.push(AvailabilityNote {
                    field: "storage_devices".to_string(),
                    reason: "none_detected".to_string(),
                });
            }
            mapped
        }
        Err(_) => {
            availability_notes.push(AvailabilityNote {
                field: "storage_devices".to_string(),
                reason: "unavailable_from_os".to_string(),
            });
            Vec::new()
        }
    };

    Ok(HardwareInventoryReport {
        cpu,
        memory,
        board,
        gpus,
        storage_devices,
        availability_notes,
    })
}

/// Collects user-space sensor readings from `sysinfo::Components`, optional battery thermistors,
/// and OS-specific user-space sources (e.g. Linux `hwmon` fan RPMs) without loading any ring-0 driver.
pub fn collect_common_hardware_sensors(
    mut extra_readings: Vec<SensorReading>,
    empty_reason: &'static str,
) -> HardwareSensorsReport {
    let mut readings = Vec::new();
    let mut availability_notes = Vec::new();

    if let Ok(components) = Components::new_with_refreshed_list() {
        for comp in &components {
            let label = comp.label().trim();
            if label.is_empty() {
                continue;
            }
            let temp = comp
                .temperature()
                .filter(|v| v.is_finite())
                .map(round_f32_2);
            let max = comp.max().filter(|v| v.is_finite()).map(round_f32_2);
            let crit = comp.critical().filter(|v| v.is_finite()).map(round_f32_2);
            if temp.is_none() && max.is_none() && crit.is_none() {
                continue;
            }
            readings.push(SensorReading {
                label: label.to_string(),
                category: "temperature".to_string(),
                temperature_celsius: temp,
                max_celsius: max,
                critical_celsius: crit,
                rpm: None,
                source: "sysinfo_component".to_string(),
            });
        }
    }

    // Best-effort unprivileged battery thermistor reading via `starship-battery` when available.
    if let Ok(mgr) = starship_battery::Manager::new() {
        if let Ok(batteries) = mgr.batteries() {
            for (idx, bat_res) in batteries.enumerate() {
                if let Ok(bat) = bat_res {
                    if let Some(temp_q) = bat.temperature() {
                        let celsius = temp_q.get::<thermodynamic_temperature::degree_celsius>();
                        if celsius.is_finite() && (-40.0..=125.0).contains(&celsius) {
                            let label = bat
                                .model()
                                .and_then(non_empty_str)
                                .map(|m| format!("Battery {idx} ({m})"))
                                .unwrap_or_else(|| format!("Battery {idx}"));
                            if !readings
                                .iter()
                                .any(|r| r.label.eq_ignore_ascii_case(&label))
                            {
                                readings.push(SensorReading {
                                    label,
                                    category: "temperature".to_string(),
                                    temperature_celsius: Some(round_f32_2(celsius)),
                                    max_celsius: None,
                                    critical_celsius: None,
                                    rpm: None,
                                    source: "battery_thermistor".to_string(),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    readings.append(&mut extra_readings);
    readings.sort_by(|a, b| {
        a.category
            .cmp(&b.category)
            .then_with(|| a.label.cmp(&b.label))
    });

    if readings.is_empty() {
        availability_notes.push(AvailabilityNote {
            field: "readings".to_string(),
            reason: empty_reason.to_string(),
        });
    }

    HardwareSensorsReport {
        readings,
        availability_notes,
    }
}

/// Collects unprivileged battery health entries and inferred power source via `starship-battery`,
/// degrading cleanly to an empty list on desktops, VMs, or restricted driver access.
pub fn collect_common_batteries() -> (
    Vec<BatteryHealthEntry>,
    PowerSource,
    Option<AvailabilityNote>,
) {
    let mgr = match starship_battery::Manager::new() {
        Ok(m) => m,
        Err(_) => {
            return (
                Vec::new(),
                PowerSource::Unknown,
                Some(AvailabilityNote {
                    field: "batteries".to_string(),
                    reason: "battery_subsystem_unavailable_desktop_or_vm".to_string(),
                }),
            );
        }
    };

    let iter = match mgr.batteries() {
        Ok(it) => it,
        Err(_) => {
            return (
                Vec::new(),
                PowerSource::Unknown,
                Some(AvailabilityNote {
                    field: "batteries".to_string(),
                    reason: "battery_query_unavailable_desktop_or_vm".to_string(),
                }),
            );
        }
    };

    let mut batteries = Vec::new();
    let mut saw_discharging = false;
    let mut saw_ac_state = false;

    for (idx, bat_res) in iter.enumerate() {
        let Ok(bat) = bat_res else {
            continue;
        };

        let state_str = match bat.state() {
            BatteryState::Charging => {
                saw_ac_state = true;
                "charging"
            }
            BatteryState::Discharging => {
                saw_discharging = true;
                "discharging"
            }
            BatteryState::Full => {
                saw_ac_state = true;
                "full"
            }
            BatteryState::Empty => "empty",
            _ => "unknown",
        };

        let charge_pct_raw = bat.state_of_charge().get::<ratio::percent>();
        let charge_percent = charge_pct_raw
            .is_finite()
            .then(|| round_percent(charge_pct_raw));

        let design_mwh = positive_mwh(bat.energy_full_design().get::<energy::milliwatt_hour>());
        let full_mwh = positive_mwh(bat.energy_full().get::<energy::milliwatt_hour>());
        let cur_mwh = positive_mwh(bat.energy().get::<energy::milliwatt_hour>());

        let wear_percent = match (design_mwh, full_mwh) {
            (Some(d), Some(f)) if d > 0 => {
                if f >= d {
                    Some(0.0)
                } else {
                    let wear = (1.0 - (f as f64 / d as f64)) * 100.0;
                    Some(round_percent(wear as f32))
                }
            }
            _ => None,
        };

        let time_to_empty_seconds = bat
            .time_to_empty()
            .map(|t| t.get::<time::second>())
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map(|v| v.round() as u64);
        let time_to_full_seconds = bat
            .time_to_full()
            .map(|t| t.get::<time::second>())
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map(|v| v.round() as u64);

        batteries.push(BatteryHealthEntry {
            name: format!("Battery {idx}"),
            vendor: bat.vendor().and_then(non_empty_str),
            model: bat.model().and_then(non_empty_str),
            state: state_str.to_string(),
            charge_percent,
            design_capacity_mwh: design_mwh,
            full_charge_capacity_mwh: full_mwh,
            current_energy_mwh: cur_mwh,
            wear_percent,
            cycle_count: bat.cycle_count().filter(|&c| c > 0),
            time_to_empty_seconds,
            time_to_full_seconds,
        });
    }

    if batteries.is_empty() {
        return (
            Vec::new(),
            PowerSource::Unknown,
            Some(AvailabilityNote {
                field: "batteries".to_string(),
                reason: "no_battery_detected_desktop_or_vm".to_string(),
            }),
        );
    }

    let inferred_source = if saw_discharging && !saw_ac_state {
        PowerSource::Battery
    } else if saw_ac_state {
        PowerSource::Ac
    } else {
        PowerSource::Unknown
    };

    (batteries, inferred_source, None)
}

/// Builds a lightweight `PID -> process_name` lookup map for enriching `network.connections`.
pub fn collect_pid_process_names() -> HashMap<u32, String> {
    let Ok(sys) = System::new_with_specifics(
        RefreshKind::nothing().with_processes(ProcessRefreshKind::nothing().without_tasks()),
    ) else {
        return HashMap::new();
    };
    sys.processes()
        .iter()
        .filter_map(|(pid, proc_item)| {
            let name = proc_item.name().to_string_lossy();
            let trimmed = name.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some((pid.as_u32(), trimmed.to_string()))
            }
        })
        .collect()
}

fn classify_interface_type(name: &str, has_loopback_ip: bool) -> String {
    let lower = name.to_ascii_lowercase();
    if has_loopback_ip || lower == "lo" || lower == "lo0" || lower.contains("loopback") {
        "loopback".to_string()
    } else if lower.starts_with("wl")
        || lower.contains("wi-fi")
        || lower.contains("wifi")
        || lower.contains("wlan")
        || lower.contains("wireless")
    {
        "wifi".to_string()
    } else if lower.starts_with("tun")
        || lower.starts_with("tap")
        || lower.starts_with("utun")
        || lower.starts_with("wg")
        || lower.contains("tailscale")
        || lower.contains("wireguard")
        || lower.starts_with("ppp")
        || lower.starts_with("gif")
        || lower.starts_with("stf")
    {
        "tunnel".to_string()
    } else if lower.starts_with("docker")
        || lower.starts_with("veth")
        || lower.starts_with("br-")
        || lower.starts_with("bridge")
        || lower.starts_with("virbr")
        || lower.starts_with("vmnet")
        || lower.starts_with("vboxnet")
        || lower.contains("vethernet")
        || lower.contains("hyper-v")
        || lower.starts_with("awdl")
        || lower.starts_with("llw")
    {
        "virtual".to_string()
    } else if lower.starts_with("eth") || lower.starts_with("en") || lower.contains("ethernet") {
        "ethernet".to_string()
    } else {
        "other".to_string()
    }
}

fn positive_mwh(raw: f32) -> Option<u64> {
    if raw.is_finite() && raw > 0.0 {
        Some(raw.round() as u64)
    } else {
        None
    }
}

fn round_f32_2(value: f32) -> f32 {
    ((value * 100.0).round()) / 100.0
}

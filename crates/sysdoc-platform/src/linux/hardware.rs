//! Unprivileged pure-Rust Linux hardware inventory (`/sys/class/dmi`), `hwmon` sensors, and power-state collectors.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use sysdoc_core::{
    AvailabilityNote, CoreError, HardwareBoardInventory, HardwareInventoryReport,
    HardwarePowerStateReport, HardwareSensorsReport, PowerSource, SensorReading, WakeEventEntry,
};

use crate::common::{
    collect_common_batteries, collect_common_hardware_inventory, collect_common_hardware_sensors,
    OsHardwareEnrichment,
};

pub(crate) fn collect_linux_hardware_inventory() -> Result<HardwareInventoryReport, CoreError> {
    let board_override = HardwareBoardInventory {
        system_vendor: read_trimmed_file(Path::new("/sys/class/dmi/id/sys_vendor")),
        product_name: read_trimmed_file(Path::new("/sys/class/dmi/id/product_name")),
        product_version: read_trimmed_file(Path::new("/sys/class/dmi/id/product_version")),
        board_vendor: read_trimmed_file(Path::new("/sys/class/dmi/id/board_vendor")),
        board_name: read_trimmed_file(Path::new("/sys/class/dmi/id/board_name")),
        board_version: read_trimmed_file(Path::new("/sys/class/dmi/id/board_version")),
        bios_version: read_trimmed_file(Path::new("/sys/class/dmi/id/bios_version")),
    };

    let disk_models_by_name = collect_linux_block_device_models();

    collect_common_hardware_inventory(OsHardwareEnrichment {
        board_override,
        fallback_gpus: Vec::new(),
        gpu_driver_versions: HashMap::new(),
        disk_models_by_name,
        ram_slots_unavailable_reason: "requires_elevation_smbios",
        extra_notes: Vec::new(),
    })
}

pub(crate) fn collect_linux_hardware_sensors() -> Result<HardwareSensorsReport, CoreError> {
    let fan_readings = collect_linux_hwmon_fans();
    Ok(collect_common_hardware_sensors(
        fan_readings,
        "no_user_space_sensors_exposed_or_virtualized_environment",
    ))
}

pub(crate) fn collect_linux_power_state() -> Result<HardwarePowerStateReport, CoreError> {
    let (mut batteries, mut power_source, bat_note) = collect_common_batteries();
    let mut availability_notes = Vec::new();

    enrich_linux_power_supplies(&mut batteries, &mut power_source);

    if batteries.is_empty() {
        if let Some(note) = bat_note {
            availability_notes.push(note);
        }
        if power_source == PowerSource::Unknown {
            availability_notes.push(AvailabilityNote {
                field: "power_source".to_string(),
                reason: "no_power_supply_sysfs_exposed_or_virtualized".to_string(),
            });
        }
    }

    let active_power_plan = read_linux_power_profile();
    if active_power_plan.is_none() {
        availability_notes.push(AvailabilityNote {
            field: "active_power_plan".to_string(),
            reason: "acpi_platform_profile_and_cpufreq_unavailable".to_string(),
        });
    }

    let recent_wake_events = collect_linux_wakeup_sources();
    if recent_wake_events.is_empty() {
        availability_notes.push(AvailabilityNote {
            field: "recent_wake_events".to_string(),
            reason: "none_recorded_or_unavailable_unprivileged".to_string(),
        });
    }

    Ok(HardwarePowerStateReport {
        power_source,
        active_power_plan,
        batteries,
        recent_wake_events,
        availability_notes,
    })
}

fn collect_linux_block_device_models() -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Ok(entries) = fs::read_dir("/sys/block") else {
        return out;
    };
    for entry in entries.flatten() {
        let block_name = entry.file_name().to_string_lossy().into_owned();
        let model_path = entry.path().join("device").join("model");
        let Some(model) = read_trimmed_file(&model_path) else {
            continue;
        };
        out.insert(block_name.clone(), model.clone());
        out.insert(format!("/dev/{block_name}"), model.clone());
        // Also map common partition names (`/dev/nvme0n1p1`, `/dev/sda1`) displayed by `sysinfo::Disks`.
        if let Ok(sub_entries) = fs::read_dir(entry.path()) {
            for sub in sub_entries.flatten() {
                let sub_name = sub.file_name().to_string_lossy().into_owned();
                if sub_name.starts_with(&block_name) {
                    out.insert(sub_name.clone(), model.clone());
                    out.insert(format!("/dev/{sub_name}"), model.clone());
                }
            }
        }
    }
    out
}

fn collect_linux_hwmon_fans() -> Vec<SensorReading> {
    let mut fans = Vec::new();
    let Ok(hwmons) = fs::read_dir("/sys/class/hwmon") else {
        return fans;
    };
    for hwmon_entry in hwmons.flatten() {
        let dir = hwmon_entry.path();
        let chip_name = read_trimmed_file(&dir.join("name"))
            .unwrap_or_else(|| hwmon_entry.file_name().to_string_lossy().into_owned());

        let Ok(files) = fs::read_dir(&dir) else {
            continue;
        };
        for file_entry in files.flatten() {
            let fname = file_entry.file_name().to_string_lossy().into_owned();
            let Some(prefix) = fname
                .strip_suffix("_input")
                .filter(|p| p.starts_with("fan"))
            else {
                continue;
            };
            let Some(raw_rpm) = read_trimmed_file(&file_entry.path()) else {
                continue;
            };
            let Ok(rpm) = raw_rpm.parse::<u32>() else {
                continue;
            };
            let fan_label = read_trimmed_file(&dir.join(format!("{prefix}_label")))
                .unwrap_or_else(|| prefix.to_string());
            fans.push(SensorReading {
                label: format!("{chip_name} {fan_label}"),
                category: "fan".to_string(),
                temperature_celsius: None,
                max_celsius: None,
                critical_celsius: None,
                rpm: Some(rpm),
                source: "linux_hwmon".to_string(),
            });
        }
    }
    fans
}

fn enrich_linux_power_supplies(
    batteries: &mut [sysdoc_core::BatteryHealthEntry],
    power_source: &mut PowerSource,
) {
    let Ok(supplies) = fs::read_dir("/sys/class/power_supply") else {
        return;
    };
    let mut mains_online: Option<bool> = None;
    let mut sysfs_cycles: Vec<u32> = Vec::new();

    for entry in supplies.flatten() {
        let path = entry.path();
        let kind = read_trimmed_file(&path.join("type"))
            .unwrap_or_default()
            .to_ascii_lowercase();
        match kind.as_str() {
            "mains" | "usb" => match read_trimmed_file(&path.join("online")).as_deref() {
                Some("1") => mains_online = Some(true),
                Some("0") if mains_online.is_none() => mains_online = Some(false),
                _ => {}
            },
            "battery" => {
                if let Some(cyc) = read_trimmed_file(&path.join("cycle_count"))
                    .and_then(|s| s.parse::<u32>().ok())
                    .filter(|&c| c > 0)
                {
                    sysfs_cycles.push(cyc);
                }
            }
            _ => {}
        }
    }

    if *power_source == PowerSource::Unknown {
        match mains_online {
            Some(true) => *power_source = PowerSource::Ac,
            Some(false) if !batteries.is_empty() => *power_source = PowerSource::Battery,
            _ => {}
        }
    }

    for (idx, bat) in batteries.iter_mut().enumerate() {
        if bat.cycle_count.is_none() {
            bat.cycle_count = sysfs_cycles.get(idx).copied();
        }
    }
}

fn read_linux_power_profile() -> Option<String> {
    for candidate in [
        "/sys/firmware/acpi/platform_profile",
        "/sys/devices/system/cpu/cpu0/cpufreq/energy_performance_preference",
        "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor",
    ] {
        if let Some(val) = read_trimmed_file(Path::new(candidate)) {
            return Some(val);
        }
    }
    None
}

fn collect_linux_wakeup_sources() -> Vec<WakeEventEntry> {
    let Ok(entries) = fs::read_dir("/sys/class/wakeup") else {
        return Vec::new();
    };
    let mut candidates: Vec<(u64, String)> = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path();
        let active_count = read_trimmed_file(&dir.join("active_count"))
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        if active_count == 0 {
            continue;
        }
        let last_change = read_trimmed_file(&dir.join("last_change_ms"))
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        if last_change == 0 {
            continue;
        }
        let name = read_trimmed_file(&dir.join("name"))
            .unwrap_or_else(|| entry.file_name().to_string_lossy().into_owned());
        candidates.push((last_change, name));
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    candidates
        .into_iter()
        .take(3)
        .map(|(_ms, name)| WakeEventEntry {
            timestamp: None,
            wake_type: Some("acpi_or_kernel_wakeup".to_string()),
            reason: name,
            source: "linux_sysfs_wakeup".to_string(),
        })
        .collect()
}

fn read_trimmed_file(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

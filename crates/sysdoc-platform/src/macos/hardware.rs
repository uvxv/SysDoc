//! Unprivileged macOS hardware inventory, user-space sensors, and `ioreg` / `pmset` power-state collectors.

use std::collections::HashMap;
use std::path::Path;
use std::process::{Command, Stdio};

use sysdoc_core::{
    AvailabilityNote, BatteryHealthEntry, CoreError, HardwareBoardInventory,
    HardwareInventoryReport, HardwarePowerStateReport, HardwareSensorsReport, PowerSource,
};

use crate::common::{
    collect_common_batteries, collect_common_hardware_inventory, collect_common_hardware_sensors,
    OsHardwareEnrichment,
};
use crate::telemetry_parsers::{
    parse_macos_ioreg_smart_battery_plist, parse_macos_ioreg_wake_events_plist,
    parse_macos_pmset_active_plan, parse_macos_pmset_power_source, ParsedMacSmartBattery,
};

const BIN_IOREG: &str = "/usr/sbin/ioreg";
const BIN_PMSET: &str = "/usr/bin/pmset";

pub(crate) fn collect_macos_hardware_inventory() -> Result<HardwareInventoryReport, CoreError> {
    collect_common_hardware_inventory(OsHardwareEnrichment {
        board_override: HardwareBoardInventory::default(),
        fallback_gpus: Vec::new(),
        gpu_driver_versions: HashMap::new(),
        disk_models_by_name: HashMap::new(),
        ram_slots_unavailable_reason: "unified_memory_or_unprivileged_os",
        extra_notes: Vec::new(),
    })
}

pub(crate) fn collect_macos_hardware_sensors() -> Result<HardwareSensorsReport, CoreError> {
    Ok(collect_common_hardware_sensors(
        Vec::new(),
        "no_user_space_sensors_exposed_or_virtualized_environment",
    ))
}

pub(crate) fn collect_macos_power_state() -> Result<HardwarePowerStateReport, CoreError> {
    let (mut batteries, mut power_source, bat_note) = collect_common_batteries();
    let mut availability_notes = Vec::new();

    if let Some(parsed_sb) =
        run_fixed_macos_binary(BIN_IOREG, &["-rc", "AppleSmartBattery", "-a"], false)
            .and_then(|b| parse_macos_ioreg_smart_battery_plist(&b))
    {
        if let Some(ext) = parsed_sb.external_connected {
            power_source = if ext {
                PowerSource::Ac
            } else {
                PowerSource::Battery
            };
        }
        enrich_or_build_macos_battery(&mut batteries, &parsed_sb);
    }

    if power_source == PowerSource::Unknown {
        power_source = run_fixed_macos_binary(BIN_PMSET, &["-g", "batt"], true)
            .map(|b| parse_macos_pmset_power_source(&String::from_utf8_lossy(&b)))
            .unwrap_or(PowerSource::Unknown);
    }

    if batteries.is_empty() {
        if let Some(note) = bat_note {
            availability_notes.push(note);
        } else {
            availability_notes.push(AvailabilityNote {
                field: "batteries".to_string(),
                reason: "no_battery_detected_desktop_or_vm".to_string(),
            });
        }
    }
    if power_source == PowerSource::Unknown {
        availability_notes.push(AvailabilityNote {
            field: "power_source".to_string(),
            reason: "unavailable_in_virtualized_environment".to_string(),
        });
    }

    let active_power_plan = run_fixed_macos_binary(BIN_PMSET, &["-g"], true)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .and_then(|s| parse_macos_pmset_active_plan(&s));
    if active_power_plan.is_none() {
        availability_notes.push(AvailabilityNote {
            field: "active_power_plan".to_string(),
            reason: "unavailable_from_pmset".to_string(),
        });
    }

    let recent_wake_events =
        run_fixed_macos_binary(BIN_IOREG, &["-rc", "IOPMrootDomain", "-a"], false)
            .map(|b| parse_macos_ioreg_wake_events_plist(&b))
            .unwrap_or_default();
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

fn enrich_or_build_macos_battery(
    batteries: &mut Vec<BatteryHealthEntry>,
    sb: &ParsedMacSmartBattery,
) {
    if !sb.battery_installed {
        return;
    }
    if let Some(first) = batteries.first_mut() {
        if first.cycle_count.is_none() {
            first.cycle_count = sb.cycle_count.filter(|&c| c > 0);
        }
        if first.model.is_none() {
            first.model = sb.device_name.clone();
        }
        if first.vendor.is_none() {
            first.vendor = sb.manufacturer.clone();
        }
        return;
    }

    // Fallback construction when `starship-battery` found no entries on Apple Silicon but `AppleSmartBattery` is installed.
    let mv = sb.voltage_mv.unwrap_or(11_400);
    let to_mwh = |mah_opt: Option<u64>| -> Option<u64> {
        let mah = mah_opt.filter(|&v| v > 0)?;
        Some((mah.saturating_mul(mv)) / 1000)
    };
    let design_mwh = to_mwh(sb.design_capacity_raw);
    let full_mwh = to_mwh(sb.max_capacity_raw);
    let current_mwh = to_mwh(sb.current_capacity_raw);
    let charge_percent = match (sb.current_capacity_raw, sb.max_capacity_raw) {
        (Some(cur), Some(max)) if max > 0 => {
            let pct = ((cur as f64 / max as f64) * 100.0).clamp(0.0, 100.0);
            Some(((pct * 100.0).round() / 100.0) as f32)
        }
        _ => None,
    };
    let wear_percent = match (design_mwh, full_mwh) {
        (Some(d), Some(f)) if d > 0 => {
            if f >= d {
                Some(0.0)
            } else {
                let wear = ((1.0 - (f as f64 / d as f64)) * 100.0).clamp(0.0, 100.0);
                Some(((wear * 100.0).round() / 100.0) as f32)
            }
        }
        _ => None,
    };
    let state = if sb.fully_charged == Some(true) {
        "full"
    } else if sb.is_charging == Some(true) {
        "charging"
    } else if sb.external_connected == Some(false) {
        "discharging"
    } else {
        "unknown"
    };
    let rem_secs = sb.time_remaining_minutes.map(|m| m.saturating_mul(60));
    let (time_to_empty_seconds, time_to_full_seconds) = if state == "charging" {
        (None, rem_secs)
    } else if state == "discharging" {
        (rem_secs, None)
    } else {
        (None, None)
    };

    batteries.push(BatteryHealthEntry {
        name: "AppleSmartBattery".to_string(),
        vendor: sb.manufacturer.clone(),
        model: sb.device_name.clone(),
        state: state.to_string(),
        charge_percent,
        design_capacity_mwh: design_mwh,
        full_charge_capacity_mwh: full_mwh,
        current_energy_mwh: current_mwh,
        wear_percent,
        cycle_count: sb.cycle_count.filter(|&c| c > 0),
        time_to_empty_seconds,
        time_to_full_seconds,
    });
}

pub(crate) fn run_fixed_macos_binary(
    abs_path: &str,
    args: &[&str],
    preserve_partial_stdout: bool,
) -> Option<Vec<u8>> {
    let bin = Path::new(abs_path);
    if !bin.is_file() {
        return None;
    }
    let output = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if output.status.success() || (preserve_partial_stdout && !output.stdout.is_empty()) {
        Some(output.stdout)
    } else {
        None
    }
}

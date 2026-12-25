//! Unprivileged Windows hardware inventory, user-space sensor, and power-state collectors.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use sysdoc_core::{
    AvailabilityNote, CoreError, HardwareBoardInventory, HardwareGpuEntry, HardwareInventoryReport,
    HardwarePowerStateReport, HardwareSensorsReport, PowerSource,
};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, REG_BINARY, REG_DWORD, REG_QWORD};
use winreg::RegKey;

use crate::common::{
    collect_common_batteries, collect_common_hardware_inventory, collect_common_hardware_sensors,
    OsHardwareEnrichment,
};
use crate::telemetry_parsers::parse_windows_powercfg_lastwake;

const BIOS_SUBKEY: &str = r"HARDWARE\DESCRIPTION\System\BIOS";
const DISPLAY_CLASS_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";
const POWER_SCHEMES_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes";

pub(crate) fn collect_windows_hardware_inventory() -> Result<HardwareInventoryReport, CoreError> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut board_override = HardwareBoardInventory::default();

    if let Ok(bios_key) = hklm.open_subkey_with_flags(BIOS_SUBKEY, KEY_READ) {
        board_override.system_vendor = read_reg_str(&bios_key, "SystemManufacturer");
        board_override.product_name = read_reg_str(&bios_key, "SystemProductName");
        board_override.product_version = read_reg_str(&bios_key, "SystemVersion");
        board_override.board_vendor = read_reg_str(&bios_key, "BaseBoardManufacturer");
        board_override.board_name = read_reg_str(&bios_key, "BaseBoardProduct");
        board_override.board_version = read_reg_str(&bios_key, "BaseBoardVersion");
        board_override.bios_version = read_reg_str(&bios_key, "BIOSVersion");
    }

    let mut gpu_driver_versions = HashMap::new();
    let mut fallback_gpus = Vec::new();
    if let Ok(display_root) = hklm.open_subkey_with_flags(DISPLAY_CLASS_SUBKEY, KEY_READ) {
        for idx in 0..16 {
            let sub_name = format!("{idx:04}");
            let Ok(sub) = display_root.open_subkey_with_flags(&sub_name, KEY_READ) else {
                continue;
            };
            let Some(desc) = read_reg_str(&sub, "DriverDesc") else {
                continue;
            };
            let driver_ver = read_reg_str(&sub, "DriverVersion");
            let provider = read_reg_str(&sub, "ProviderName");
            let vram_bytes = read_reg_u64(&sub, "HardwareInformation.qwMemorySize")
                .or_else(|| read_reg_u64(&sub, "HardwareInformation.MemorySize"))
                .filter(|&v| v > 0);

            if let Some(ver) = &driver_ver {
                gpu_driver_versions.insert(desc.to_ascii_lowercase(), ver.clone());
            }
            fallback_gpus.push(HardwareGpuEntry {
                name: desc,
                vendor: provider,
                pci_address: None,
                vram_bytes,
                driver_version: driver_ver,
            });
        }
    }

    collect_common_hardware_inventory(OsHardwareEnrichment {
        board_override,
        fallback_gpus,
        gpu_driver_versions,
        disk_models_by_name: HashMap::new(),
        ram_slots_unavailable_reason: "requires_elevation_smbios",
        extra_notes: Vec::new(),
    })
}

pub(crate) fn collect_windows_hardware_sensors() -> Result<HardwareSensorsReport, CoreError> {
    Ok(collect_common_hardware_sensors(
        Vec::new(),
        "unprivileged_user_space_sensors_unavailable_no_ring0_driver",
    ))
}

pub(crate) fn collect_windows_power_state() -> Result<HardwarePowerStateReport, CoreError> {
    let (batteries, mut power_source, bat_note) = collect_common_batteries();
    let mut availability_notes = Vec::new();
    if let Some(note) = bat_note {
        availability_notes.push(note);
    }
    if batteries.is_empty() && power_source == PowerSource::Unknown {
        availability_notes.push(AvailabilityNote {
            field: "power_source".to_string(),
            reason: "no_battery_telemetry_desktop_or_vm".to_string(),
        });
    } else if !batteries.is_empty() && power_source == PowerSource::Unknown {
        power_source = PowerSource::Ac;
    }

    let active_power_plan = read_active_windows_power_plan();
    if active_power_plan.is_none() {
        availability_notes.push(AvailabilityNote {
            field: "active_power_plan".to_string(),
            reason: "unavailable_from_os".to_string(),
        });
    }

    let recent_wake_events = query_windows_lastwake();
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

fn resolve_powercfg_path() -> PathBuf {
    let sys_root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    sys_root.join("System32").join("powercfg.exe")
}

fn read_active_windows_power_plan() -> Option<String> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(schemes) = hklm.open_subkey_with_flags(POWER_SCHEMES_SUBKEY, KEY_READ) {
        if let Some(guid) = read_reg_str(&schemes, "ActivePowerScheme") {
            let guid_lower = guid.trim().trim_matches(['{', '}']).to_ascii_lowercase();
            if let Some(known) = map_known_power_scheme_guid(&guid_lower) {
                return Some(known.to_string());
            }
            if let Ok(sub) = schemes.open_subkey_with_flags(&guid, KEY_READ) {
                if let Some(friendly) = read_reg_str(&sub, "FriendlyName") {
                    if !friendly.starts_with('@') {
                        return Some(friendly);
                    }
                }
            }
            if let Some(from_cli) = query_powercfg_active_scheme_name() {
                return Some(from_cli);
            }
            return Some(guid_lower);
        }
    }
    query_powercfg_active_scheme_name()
}

fn map_known_power_scheme_guid(guid_lower: &str) -> Option<&'static str> {
    match guid_lower {
        "381b4222-f694-41f0-9685-ff5bb260df2e" => Some("Balanced"),
        "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c" => Some("High performance"),
        "a1841308-3541-4fab-bc81-f71556f20b4a" => Some("Power saver"),
        "e9a42b02-d5df-448d-aa00-03f14749eb61" => Some("Ultimate Performance"),
        _ => None,
    }
}

fn query_powercfg_active_scheme_name() -> Option<String> {
    let bin = resolve_powercfg_path();
    if !bin.is_file() {
        return None;
    }
    let output = Command::new(&bin)
        .arg("/getactivescheme")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() && output.stdout.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    // Format: "Power Scheme GUID: <guid>  (Balanced)"
    if let (Some(l), Some(r)) = (text.rfind('('), text.rfind(')')) {
        if r > l + 1 {
            let inside = text[l + 1..r].trim();
            if !inside.is_empty() {
                return Some(inside.to_string());
            }
        }
    }
    None
}

fn query_windows_lastwake() -> Vec<sysdoc_core::WakeEventEntry> {
    let bin = resolve_powercfg_path();
    if !bin.is_file() {
        return Vec::new();
    }
    let Ok(output) = Command::new(&bin)
        .arg("/lastwake")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if output.stdout.is_empty() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_windows_powercfg_lastwake(&text)
}

fn read_reg_str(key: &RegKey, name: &str) -> Option<String> {
    if let Ok(s) = key.get_value::<String, _>(name) {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Ok(multi) = key.get_value::<Vec<String>, _>(name) {
        let joined: Vec<&str> = multi
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !joined.is_empty() {
            return Some(joined.join(" "));
        }
    }
    None
}

fn read_reg_u64(key: &RegKey, name: &str) -> Option<u64> {
    let raw = key.get_raw_value(name).ok()?;
    match raw.vtype {
        REG_QWORD | REG_BINARY if raw.bytes.len() >= 8 => {
            let mut arr = [0u8; 8];
            arr.copy_from_slice(&raw.bytes[..8]);
            Some(u64::from_le_bytes(arr))
        }
        REG_DWORD | REG_BINARY if raw.bytes.len() == 4 => {
            let mut arr = [0u8; 4];
            arr.copy_from_slice(&raw.bytes[..4]);
            Some(u64::from(u32::from_le_bytes(arr)))
        }
        _ => None,
    }
}

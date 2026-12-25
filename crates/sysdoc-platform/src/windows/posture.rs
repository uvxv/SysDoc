//! Unprivileged Windows Tier 1 OS security posture & binary hygiene collector (`security.posture`).

use std::collections::BTreeMap;

use sysdoc_core::{
    AntivirusPosture, AvailabilityNote, CoreError, DiskEncryptionPosture, FirewallPosture,
    HygieneSummary, MacEnforcementPosture, RebootPendingPosture, SecurityPostureQuery,
    SecurityPostureReport, StartupInspectionProvider, StartupListQuery, TasksListQuery,
};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

use crate::posture_common::{
    compute_signature_age_hours, evaluate_hygiene_candidates, posture_now_epoch_ms,
    try_collect_sandbox_posture, windows_filetime_bytes_to_epoch_ms, PlatformPostureFsOps,
};
use crate::windows::inventory::collect_windows_tasks;
use crate::windows::WindowsPlatformProvider;

impl PlatformPostureFsOps for WindowsPlatformProvider {}

pub(crate) fn collect_windows_security_posture(
    provider: &WindowsPlatformProvider,
    query: &SecurityPostureQuery,
) -> Result<SecurityPostureReport, CoreError> {
    let (startup_entries, task_entries) = if query.include_hygiene {
        let st = provider
            .list_startup_entries(&StartupListQuery::default())
            .map(|r| r.entries)
            .unwrap_or_default();
        let tk = collect_windows_tasks(
            provider,
            &TasksListQuery {
                limit: 1000,
                ..TasksListQuery::default()
            },
        )
        .map(|r| r.tasks)
        .unwrap_or_default();
        (st, tk)
    } else {
        (Vec::new(), Vec::new())
    };

    if let Some(sandbox_rep) =
        try_collect_sandbox_posture(provider, &startup_entries, &task_entries, query)?
    {
        return Ok(sandbox_rep);
    }

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut notes = Vec::new();
    let now_ms = posture_now_epoch_ms();

    let antivirus = read_windows_defender_posture(&hklm, now_ms, &mut notes);
    let firewall = read_windows_firewall_posture(&hklm, &mut notes);
    let disk_encryption = read_windows_bitlocker_posture(&hklm, &mut notes);
    let reboot_pending = read_windows_reboot_pending(&hklm);
    let mac_enforcement = MacEnforcementPosture::default();

    let (hygiene_summary, hygiene_candidates) = if query.include_hygiene {
        evaluate_hygiene_candidates(provider, &startup_entries, &task_entries)
    } else {
        (HygieneSummary::default(), Vec::new())
    };

    Ok(SecurityPostureReport {
        sandbox_active: false,
        antivirus,
        mac_enforcement,
        disk_encryption,
        firewall,
        reboot_pending,
        hygiene_summary,
        hygiene_candidates,
        availability_notes: notes,
    })
}

fn read_windows_defender_posture(
    hklm: &RegKey,
    now_epoch_ms: u64,
    notes: &mut Vec<AvailabilityNote>,
) -> AntivirusPosture {
    let Ok(def_root) =
        hklm.open_subkey_with_flags(r"SOFTWARE\Microsoft\Windows Defender", KEY_READ)
    else {
        notes.push(AvailabilityNote {
            field: "antivirus".to_string(),
            reason: "windows_defender_registry_unavailable".to_string(),
        });
        return AntivirusPosture::default();
    };

    let disabled_root = def_root
        .get_value::<u32, _>("DisableAntiSpyware")
        .ok()
        .is_some_and(|v| v == 1)
        || def_root
            .get_value::<u32, _>("DisableAntiVirus")
            .ok()
            .is_some_and(|v| v == 1);

    let rtp_disabled = def_root
        .open_subkey_with_flags("Real-Time Protection", KEY_READ)
        .ok()
        .and_then(|k| k.get_value::<u32, _>("DisableRealtimeMonitoring").ok())
        .or_else(|| {
            hklm.open_subkey_with_flags(
                r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
                KEY_READ,
            )
            .ok()
            .and_then(|k| k.get_value::<u32, _>("DisableRealtimeMonitoring").ok())
        });

    let realtime_protection_enabled = if disabled_root {
        Some(false)
    } else {
        match rtp_disabled {
            Some(1) => Some(false),
            Some(0) | None => Some(true),
            _ => None,
        }
    };

    let tamper_protection_enabled = def_root
        .open_subkey_with_flags("Features", KEY_READ)
        .ok()
        .and_then(|k| k.get_value::<u32, _>("TamperProtection").ok())
        .and_then(|val| match val {
            1 | 5 => Some(true),
            0 | 4 => Some(false),
            _ => None,
        });

    let mut engine_version = None;
    let mut signature_version = None;
    let mut signatures_updated_epoch_ms = None;
    let mut signature_age_hours = None;

    if let Ok(sig_key) = def_root.open_subkey_with_flags("Signature Updates", KEY_READ) {
        engine_version = sig_key
            .get_value::<String, _>("EngineVersion")
            .ok()
            .filter(|s| !s.trim().is_empty());
        signature_version = sig_key
            .get_value::<String, _>("AVSignatureVersion")
            .ok()
            .or_else(|| sig_key.get_value::<String, _>("ASSignatureVersion").ok())
            .filter(|s| !s.trim().is_empty());

        if let Ok(raw_ft) = sig_key.get_raw_value("SignaturesLastUpdated") {
            if let Some(ms) = windows_filetime_bytes_to_epoch_ms(&raw_ft.bytes) {
                signatures_updated_epoch_ms = Some(ms);
                signature_age_hours = Some(compute_signature_age_hours(ms, now_epoch_ms));
            }
        }
    }

    AntivirusPosture {
        provider: Some("Microsoft Defender Antivirus".to_string()),
        installed: Some(true),
        realtime_protection_enabled,
        tamper_protection_enabled,
        engine_version,
        signature_version,
        signatures_updated_epoch_ms,
        signature_age_hours,
    }
}

fn read_windows_firewall_posture(
    hklm: &RegKey,
    notes: &mut Vec<AvailabilityNote>,
) -> FirewallPosture {
    let base = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
    let Ok(fw_root) = hklm.open_subkey_with_flags(base, KEY_READ) else {
        notes.push(AvailabilityNote {
            field: "firewall".to_string(),
            reason: "windows_firewall_registry_unavailable".to_string(),
        });
        return FirewallPosture::default();
    };

    let mut profiles = BTreeMap::new();
    for (subkey, label) in [
        ("DomainProfile", "domain"),
        ("StandardProfile", "private"),
        ("PublicProfile", "public"),
    ] {
        if let Ok(pk) = fw_root.open_subkey_with_flags(subkey, KEY_READ) {
            if let Ok(val) = pk.get_value::<u32, _>("EnableFirewall") {
                profiles.insert(label.to_string(), val != 0);
            }
        }
    }

    if profiles.is_empty() {
        return FirewallPosture::default();
    }

    let enabled_count = profiles.values().filter(|&&b| b).count();
    let status = if enabled_count == profiles.len() {
        "enabled"
    } else if enabled_count == 0 {
        "disabled"
    } else {
        "partial"
    }
    .to_string();

    FirewallPosture {
        provider: Some("Windows Defender Firewall".to_string()),
        status,
        profiles,
    }
}

fn read_windows_bitlocker_posture(
    hklm: &RegKey,
    notes: &mut Vec<AvailabilityNote>,
) -> DiskEncryptionPosture {
    if let Ok(bl_key) = hklm.open_subkey_with_flags(
        r"SYSTEM\CurrentControlSet\Control\BitLockerStatus",
        KEY_READ,
    ) {
        if let Ok(boot_status) = bl_key.get_value::<u32, _>("BootStatus") {
            if boot_status == 1 {
                let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
                return DiskEncryptionPosture {
                    provider: Some("BitLocker".to_string()),
                    status: "enabled".to_string(),
                    protected_volumes: vec![sys_drive],
                };
            }
        }
    }

    notes.push(AvailabilityNote {
        field: "disk_encryption".to_string(),
        reason: "os_permission_boundary_unprivileged".to_string(),
    });
    DiskEncryptionPosture::default()
}

fn read_windows_reboot_pending(hklm: &RegKey) -> RebootPendingPosture {
    let mut reasons = Vec::new();

    if hklm
        .open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
            KEY_READ,
        )
        .is_ok()
    {
        reasons.push("cbs_reboot_pending".to_string());
    }
    if hklm
        .open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
            KEY_READ,
        )
        .is_ok()
    {
        reasons.push("windows_update_reboot_required".to_string());
    }
    if let Ok(sm) = hklm.open_subkey_with_flags(
        r"SYSTEM\CurrentControlSet\Control\Session Manager",
        KEY_READ,
    ) {
        if let Ok(raw) = sm.get_raw_value("PendingFileRenameOperations") {
            if raw.bytes.iter().any(|&b| b != 0) {
                reasons.push("pending_file_rename_operations".to_string());
            }
        }
    }

    RebootPendingPosture {
        reboot_required: Some(!reasons.is_empty()),
        reasons,
    }
}

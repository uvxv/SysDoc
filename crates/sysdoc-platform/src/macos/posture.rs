//! Unprivileged macOS Tier 1 OS security posture & binary hygiene collector (`security.posture`).

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use sysdoc_core::{
    AntivirusPosture, AvailabilityNote, CoreError, FirewallPosture, HygieneSummary,
    MacEnforcementPosture, RebootPendingPosture, SecurityPostureQuery, SecurityPostureReport,
    StartupInspectionProvider, StartupListQuery, TasksListQuery,
};

use crate::inventory_common::run_fixed_command_bounded;
use crate::logs_common::metadata_modified_epoch_ms;
use crate::macos::inventory::{collect_macos_tasks, read_bounded_bytes};
use crate::macos::MacosPlatformProvider;
use crate::posture_common::{
    evaluate_hygiene_candidates, parse_macos_alf_plist, parse_macos_csrutil_status,
    parse_macos_fdesetup_status, parse_macos_spctl_status, parse_macos_xprotect_plist,
    posture_now_epoch_ms, try_collect_sandbox_posture, PlatformPostureFsOps,
};

impl PlatformPostureFsOps for MacosPlatformProvider {
    fn is_world_writable(&self, path: &Path) -> bool {
        fs::symlink_metadata(path)
            .ok()
            .is_some_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o002) != 0)
    }
}

pub(crate) fn collect_macos_security_posture(
    provider: &MacosPlatformProvider,
    query: &SecurityPostureQuery,
) -> Result<SecurityPostureReport, CoreError> {
    let (startup_entries, task_entries) = if query.include_hygiene {
        let st = provider
            .list_startup_entries(&StartupListQuery::default())
            .map(|r| r.entries)
            .unwrap_or_default();
        let tk = collect_macos_tasks(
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

    let mut notes = Vec::new();
    let now_ms = posture_now_epoch_ms();

    // 1. XProtect bundle inspection
    let antivirus = inspect_macos_xprotect(now_ms, &mut notes);

    // 2. SIP (`csrutil status`) + Gatekeeper (`spctl --status`)
    let sip_enabled =
        run_fixed_command_bounded(Path::new("/usr/bin/csrutil"), &["status"], 3000, 16_384)
            .and_then(|(_, out, err)| parse_macos_csrutil_status(&format!("{out}\n{err}")));
    let gatekeeper_enabled =
        run_fixed_command_bounded(Path::new("/usr/sbin/spctl"), &["--status"], 3000, 16_384)
            .and_then(|(_, out, err)| parse_macos_spctl_status(&format!("{out}\n{err}")));

    let mac_enforcement = MacEnforcementPosture {
        framework: Some("macos_sip_gatekeeper".to_string()),
        mode: match (sip_enabled, gatekeeper_enabled) {
            (Some(true), Some(true)) => Some("enforcing".to_string()),
            (Some(false), _) | (_, Some(false)) => Some("partially_disabled".to_string()),
            _ => None,
        },
        sip_enabled,
        gatekeeper_enabled,
    };

    // 3. FileVault (`fdesetup status`)
    let disk_encryption =
        match run_fixed_command_bounded(Path::new("/usr/bin/fdesetup"), &["status"], 3000, 16_384) {
            Some((_, out, err)) => {
                let parsed = parse_macos_fdesetup_status(&format!("{out}\n{err}"));
                if parsed.status == "unknown" {
                    notes.push(AvailabilityNote {
                        field: "disk_encryption".to_string(),
                        reason: "fdesetup_status_restricted".to_string(),
                    });
                }
                parsed
            }
            None => {
                notes.push(AvailabilityNote {
                    field: "disk_encryption".to_string(),
                    reason: "fdesetup_unavailable".to_string(),
                });
                Default::default()
            }
        };

    // 4. Application Firewall (`com.apple.alf.plist` / `socketfilterfw`)
    let firewall = inspect_macos_firewall(&mut notes);

    let reboot_pending = RebootPendingPosture {
        reboot_required: None,
        reasons: Vec::new(),
    };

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

fn inspect_macos_xprotect(
    now_epoch_ms: u64,
    notes: &mut Vec<AvailabilityNote>,
) -> AntivirusPosture {
    for candidate in [
        "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist",
        "/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist",
    ] {
        let p = Path::new(candidate);
        if let Some(bytes) = read_bounded_bytes(p, 262_144) {
            let mtime = fs::metadata(p)
                .ok()
                .and_then(|m| metadata_modified_epoch_ms(&m));
            if let Some(av) = parse_macos_xprotect_plist(&bytes, mtime, now_epoch_ms) {
                return av;
            }
        }
    }

    notes.push(AvailabilityNote {
        field: "antivirus".to_string(),
        reason: "xprotect_bundle_not_readable".to_string(),
    });
    AntivirusPosture::default()
}

fn inspect_macos_firewall(notes: &mut Vec<AvailabilityNote>) -> FirewallPosture {
    let alf_path = Path::new("/Library/Preferences/com.apple.alf.plist");
    if let Some(bytes) = read_bounded_bytes(alf_path, 262_144) {
        if let Some(fw) = parse_macos_alf_plist(&bytes) {
            return fw;
        }
    }

    let fw_bin = Path::new("/usr/libexec/ApplicationFirewall/socketfilterfw");
    if let Some((_, out, _)) = run_fixed_command_bounded(fw_bin, &["--getglobalstate"], 3000, 16_384)
    {
        let lower = out.to_ascii_lowercase();
        if lower.contains("enabled") || lower.contains("disabled") {
            let enabled = lower.contains("enabled") && !lower.contains("disabled");
            let mut profiles = BTreeMap::new();
            profiles.insert("application_firewall".to_string(), enabled);
            return FirewallPosture {
                provider: Some("macOS Application Firewall".to_string()),
                status: if enabled { "enabled" } else { "disabled" }.to_string(),
                profiles,
            };
        }
    }

    notes.push(AvailabilityNote {
        field: "firewall".to_string(),
        reason: "macos_alf_status_unavailable".to_string(),
    });
    FirewallPosture::default()
}

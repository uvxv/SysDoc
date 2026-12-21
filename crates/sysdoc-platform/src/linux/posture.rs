//! Unprivileged Linux Tier 1 OS security posture & binary hygiene collector (`security.posture`).
//!
//! Honest reporting with zero scareware when optional ClamAV or netfilter visibility is unavailable.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use sysdoc_core::{
    AntivirusPosture, AvailabilityNote, CoreError, DiskEncryptionPosture, FirewallPosture,
    HygieneSummary, RebootPendingPosture, SecurityPostureQuery, SecurityPostureReport,
    StartupInspectionProvider, StartupListQuery, TasksListQuery,
};

use crate::linux::inventory::collect_linux_tasks;
use crate::linux::LinuxPlatformProvider;
use crate::posture_common::{
    evaluate_hygiene_candidates, inspect_clamav_db_dir, parse_linux_lsm_posture,
    parse_linux_luks_posture, posture_now_epoch_ms, try_collect_sandbox_posture,
    PlatformPostureFsOps,
};

impl PlatformPostureFsOps for LinuxPlatformProvider {
    fn is_world_writable(&self, path: &Path) -> bool {
        fs::symlink_metadata(path)
            .ok()
            .is_some_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o002) != 0)
    }
}

pub(crate) fn collect_linux_security_posture(
    provider: &LinuxPlatformProvider,
    query: &SecurityPostureQuery,
) -> Result<SecurityPostureReport, CoreError> {
    let (startup_entries, task_entries) = if query.include_hygiene {
        let st = provider
            .list_startup_entries(&StartupListQuery::default())
            .map(|r| r.entries)
            .unwrap_or_default();
        let tk = collect_linux_tasks(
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

    // 1. Optional ClamAV DB freshness (honest non-scareware note when absent on Linux)
    let antivirus = match inspect_clamav_db_dir(Path::new("/var/lib/clamav"), now_ms) {
        Some(av) => av,
        None => {
            notes.push(AvailabilityNote {
                field: "antivirus".to_string(),
                reason: "optional_clamav_not_installed_on_linux".to_string(),
            });
            AntivirusPosture {
                provider: None,
                installed: Some(false),
                ..AntivirusPosture::default()
            }
        }
    };

    // 2. AppArmor / SELinux Mandatory Access Control
    let apparmor = fs::read_to_string("/sys/module/apparmor/parameters/enabled").ok();
    let selinux = fs::read_to_string("/sys/fs/selinux/enforce").ok();
    let mac_enforcement = parse_linux_lsm_posture(apparmor.as_deref(), selinux.as_deref());
    if mac_enforcement.framework.is_none() {
        notes.push(AvailabilityNote {
            field: "mac_enforcement".to_string(),
            reason: "no_apparmor_or_selinux_sysfs_detected".to_string(),
        });
    }

    // 3. LUKS / dm-crypt disk encryption
    let disk_encryption = inspect_linux_disk_encryption(&mut notes);

    // 4. Unprivileged firewall indicators (ufw.conf / firewalld runtime)
    let firewall = inspect_linux_firewall(&mut notes);

    // 5. Reboot required markers
    let reboot_pending = inspect_linux_reboot_pending();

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

fn inspect_linux_disk_encryption(notes: &mut Vec<AvailabilityNote>) -> DiskEncryptionPosture {
    let mut dm_entries = Vec::new();
    if let Ok(rd) = fs::read_dir("/sys/block") {
        for item in rd.flatten() {
            let bname = item.file_name().to_string_lossy().into_owned();
            if !bname.starts_with("dm-") {
                continue;
            }
            let dm_dir = item.path().join("dm");
            let name = fs::read_to_string(dm_dir.join("name"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or(bname);
            if let Ok(uuid) = fs::read_to_string(dm_dir.join("uuid")) {
                dm_entries.push((name, uuid));
            }
        }
    }
    let crypttab = fs::read_to_string("/etc/crypttab").ok();
    let posture = parse_linux_luks_posture(&dm_entries, crypttab.as_deref());
    if posture.status == "unknown" {
        notes.push(AvailabilityNote {
            field: "disk_encryption".to_string(),
            reason: "no_luks_dm_crypt_detected_unprivileged".to_string(),
        });
    }
    posture
}

fn inspect_linux_firewall(notes: &mut Vec<AvailabilityNote>) -> FirewallPosture {
    if Path::new("/run/firewalld").is_dir() || Path::new("/var/run/firewalld").is_dir() {
        let mut profiles = BTreeMap::new();
        profiles.insert("firewalld".to_string(), true);
        return FirewallPosture {
            provider: Some("firewalld".to_string()),
            status: "enabled".to_string(),
            profiles,
        };
    }

    if let Ok(ufw_conf) = fs::read_to_string("/etc/ufw/ufw.conf") {
        for line in ufw_conf.lines() {
            let trimmed = line.trim();
            if let Some(val) = trimmed.strip_prefix("ENABLED=") {
                let enabled = val.trim().eq_ignore_ascii_case("yes");
                let mut profiles = BTreeMap::new();
                profiles.insert("ufw".to_string(), enabled);
                return FirewallPosture {
                    provider: Some("ufw".to_string()),
                    status: if enabled { "enabled" } else { "disabled" }.to_string(),
                    profiles,
                };
            }
        }
    }

    notes.push(AvailabilityNote {
        field: "firewall".to_string(),
        reason: "os_permission_boundary_unprivileged".to_string(),
    });
    FirewallPosture::default()
}

fn inspect_linux_reboot_pending() -> RebootPendingPosture {
    for marker in ["/run/reboot-required", "/var/run/reboot-required"] {
        if Path::new(marker).exists() {
            return RebootPendingPosture {
                reboot_required: Some(true),
                reasons: vec!["reboot_required_file_present".to_string()],
            };
        }
    }
    RebootPendingPosture {
        reboot_required: Some(false),
        reasons: Vec::new(),
    }
}

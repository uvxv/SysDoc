//! Unprivileged Linux reversible power profile adapter via fixed `/usr/bin/powerprofilesctl`.
//!
//! Degrades cleanly with `modifiable: false` and `AvailabilityNote("power_profiles_daemon_unavailable")`
//! on headless VMs, containers, and WSL instances without D-Bus / `power-profiles-daemon`.

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use sysdoc_core::{
    AvailabilityNote, TuningAction, TuningBackend, TuningLeverEntry, TuningLeverKind,
    TuningListReport, TuningOptionEntry,
};
use sysdoc_guard::{
    GuardEngine, GuardError, NewTuningBackup, SafeTuningMutator, TuningBackupReceipt,
    TuningMutationExecution, VerifiedExecutionToken, VerifiedTuningBackupSnapshot,
};

use crate::tuning_common::{
    compute_tuning_state_sha256, ensure_known_option, format_power_profile_label,
    is_safe_power_profile_id, parse_linux_powerprofilesctl_list, LivePowerInspection,
    POWER_ACTIVE_PLAN_LEVER_ID,
};

const BIN_POWERPROFILESCTL: &str = "/usr/bin/powerprofilesctl";

fn run_powerprofilesctl(args: &[&str]) -> Option<(bool, String)> {
    let bin = Path::new(BIN_POWERPROFILESCTL);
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
    Some((
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    ))
}

fn read_passive_sysfs_profile() -> Option<String> {
    for candidate in [
        "/sys/firmware/acpi/platform_profile",
        "/sys/devices/system/cpu/cpu0/cpufreq/energy_performance_preference",
        "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor",
    ] {
        if let Ok(raw) = fs::read_to_string(candidate) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn inspect_live_linux_power_profiles() -> LivePowerInspection {
    let mut notes = Vec::new();
    let Some((ok_list, list_stdout)) = run_powerprofilesctl(&["list"]) else {
        let passive = read_passive_sysfs_profile();
        let passive_lbl = passive.as_deref().map(format_power_profile_label);
        notes.push(AvailabilityNote {
            field: format!("levers[{POWER_ACTIVE_PLAN_LEVER_ID}]"),
            reason: "power_profiles_daemon_unavailable".to_string(),
        });
        return LivePowerInspection {
            options: Vec::new(),
            current_value_id: passive,
            current_label: passive_lbl,
            modifiable: false,
            unmodifiable_reason: Some("power_profiles_daemon_unavailable".to_string()),
            notes,
        };
    };

    if !ok_list {
        let passive = read_passive_sysfs_profile();
        let passive_lbl = passive.as_deref().map(format_power_profile_label);
        notes.push(AvailabilityNote {
            field: format!("levers[{POWER_ACTIVE_PLAN_LEVER_ID}]"),
            reason: "power_profiles_daemon_unavailable".to_string(),
        });
        return LivePowerInspection {
            options: Vec::new(),
            current_value_id: passive,
            current_label: passive_lbl,
            modifiable: false,
            unmodifiable_reason: Some("power_profiles_daemon_unavailable".to_string()),
            notes,
        };
    }

    let mut options = parse_linux_powerprofilesctl_list(&list_stdout);
    let get_active = run_powerprofilesctl(&["get"])
        .filter(|(ok, _)| *ok)
        .map(|(_, out)| out.trim().to_string())
        .filter(|s| is_safe_power_profile_id(s));

    if let Some(active_id) = &get_active {
        for opt in &mut options {
            opt.is_active = opt.value_id == *active_id;
        }
    }

    let current = options
        .iter()
        .find(|o| o.is_active)
        .map(|o| (o.value_id.clone(), o.label.clone()))
        .or_else(|| {
            get_active.map(|id| {
                let lbl = format_power_profile_label(&id);
                (id, lbl)
            })
        });

    if options.is_empty() || current.is_none() {
        notes.push(AvailabilityNote {
            field: format!("levers[{POWER_ACTIVE_PLAN_LEVER_ID}]"),
            reason: "power_profiles_daemon_unavailable".to_string(),
        });
        return LivePowerInspection {
            options,
            current_value_id: current.as_ref().map(|c| c.0.clone()),
            current_label: current.as_ref().map(|c| c.1.clone()),
            modifiable: false,
            unmodifiable_reason: Some("power_profiles_daemon_unavailable".to_string()),
            notes,
        };
    }

    LivePowerInspection {
        options,
        current_value_id: current.as_ref().map(|c| c.0.clone()),
        current_label: current.as_ref().map(|c| c.1.clone()),
        modifiable: true,
        unmodifiable_reason: None,
        notes,
    }
}

pub(crate) fn discover_linux_tuning_levers(
    lock_mode: &str,
    lock_mode_allows_apply: bool,
) -> TuningListReport {
    let insp = inspect_live_linux_power_profiles();
    let state_sha256 = compute_tuning_state_sha256(
        POWER_ACTIVE_PLAN_LEVER_ID,
        TuningBackend::LinuxPowerProfilesCtl,
        insp.current_value_id.as_deref(),
    );

    let modifiable = insp.modifiable;
    let lever = TuningLeverEntry {
        lever_id: POWER_ACTIVE_PLAN_LEVER_ID.to_string(),
        kind: TuningLeverKind::PowerPlan,
        backend: TuningBackend::LinuxPowerProfilesCtl,
        title: "Linux Power Profile (power-profiles-daemon)".to_string(),
        current_value_id: insp.current_value_id,
        current_label: insp.current_label,
        options: insp.options,
        modifiable,
        unmodifiable_reason: insp.unmodifiable_reason,
        requires_lock_mode: "elevated_maintenance".to_string(),
        state_sha256,
    };

    TuningListReport {
        sandbox_active: false,
        lock_mode: lock_mode.to_string(),
        lock_mode_allows_apply,
        total_count: 1,
        modifiable_count: u32::from(modifiable),
        levers: vec![lever],
        availability_notes: insp.notes,
    }
}

pub(crate) fn prepare_linux_tuning_backup(
    engine: &GuardEngine<'_>,
    token: &VerifiedExecutionToken,
) -> Result<TuningBackupReceipt, GuardError> {
    let manifest = token.tuning_manifest()?;
    let _policy = engine.deny_zone_policy_strict()?;

    let insp = inspect_live_linux_power_profiles();
    if !insp.modifiable {
        return Err(GuardError::PolicyDenied(format!(
            "Linux power profile is not modifiable ({})",
            insp.unmodifiable_reason
                .unwrap_or_else(|| "power_profiles_daemon_unavailable".to_string())
        )));
    }
    let Some(cur_id) = insp.current_value_id else {
        return Err(GuardError::PolicyDenied(
            "unable to determine active Linux power profile before apply".to_string(),
        ));
    };

    let actual_sha = compute_tuning_state_sha256(
        &manifest.lever_id,
        TuningBackend::LinuxPowerProfilesCtl,
        Some(cur_id.as_str()),
    );
    if Some(actual_sha.as_str()) != manifest.expected_state_sha256.as_deref() {
        return Err(GuardError::PolicyDenied(format!(
            "TOCTOU mismatch on Linux power profile: active profile changed since tuning.preview (currently '{cur_id}')"
        )));
    }

    let orig_label = insp
        .current_label
        .unwrap_or_else(|| format_power_profile_label(&cur_id));
    engine
        .tuning_backup_manager()
        .create_and_verify_backup(NewTuningBackup {
            lever_id: manifest.lever_id.clone(),
            kind: manifest.kind,
            backend: TuningBackend::LinuxPowerProfilesCtl,
            original_value_id: cur_id.clone(),
            original_label: orig_label,
            raw_payload: cur_id.into_bytes(),
        })
}

pub(crate) struct LinuxTuningMutator;

impl SafeTuningMutator for LinuxTuningMutator {
    fn apply_tuning_change(
        &self,
        token: VerifiedExecutionToken,
        backup_receipt: TuningBackupReceipt,
    ) -> Result<TuningMutationExecution, GuardError> {
        let manifest = token.tuning_manifest()?;
        if manifest.action != TuningAction::Apply {
            return Err(GuardError::PolicyDenied(
                "apply_tuning_change requires an Apply manifest".to_string(),
            ));
        }
        let target_id = manifest.target_value_id.trim();
        if !is_safe_power_profile_id(target_id) {
            return Err(GuardError::PolicyDenied(format!(
                "rejected invalid Linux power profile identifier '{target_id}'"
            )));
        }

        let insp = inspect_live_linux_power_profiles();
        if !insp.modifiable {
            return Err(GuardError::PolicyDenied(
                "Linux powerprofilesctl is unavailable".to_string(),
            ));
        }
        let actual_sha = compute_tuning_state_sha256(
            &manifest.lever_id,
            TuningBackend::LinuxPowerProfilesCtl,
            insp.current_value_id.as_deref(),
        );
        if Some(actual_sha.as_str()) != manifest.expected_state_sha256.as_deref() {
            return Err(GuardError::PolicyDenied(
                "TOCTOU mismatch on Linux power profile right before powerprofilesctl set"
                    .to_string(),
            ));
        }
        let target_opt = ensure_known_option(&insp.options, target_id, &manifest.lever_id)?;
        let target_label = target_opt.label.clone();

        let Some((ok_set, _)) = run_powerprofilesctl(&["set", target_id]) else {
            return Err(GuardError::UnsafeTarget(
                "failed to invoke /usr/bin/powerprofilesctl set".to_string(),
            ));
        };
        if !ok_set {
            return Err(GuardError::PolicyDenied(format!(
                "powerprofilesctl set '{target_id}' was denied by D-Bus / polkit policy"
            )));
        }

        let post_active = inspect_live_linux_power_profiles().current_value_id;
        let post_check_verified = post_active.as_deref() == Some(target_id);
        if !post_check_verified {
            return Err(GuardError::UnsafeTarget(format!(
                "post-check failed after powerprofilesctl set: expected '{target_id}', got '{:?}'",
                post_active
            )));
        }

        Ok(TuningMutationExecution {
            lever_id: manifest.lever_id.clone(),
            kind: manifest.kind,
            backend: TuningBackend::LinuxPowerProfilesCtl,
            previous_value_id: insp.current_value_id,
            resulting_value_id: target_id.to_string(),
            resulting_label: target_label,
            backup_id: backup_receipt.backup_id().to_string(),
            backup_path: backup_receipt.backup_path().to_string_lossy().into_owned(),
            post_check_verified,
        })
    }

    fn apply_tuning_restore(
        &self,
        token: VerifiedExecutionToken,
        verified_backup: VerifiedTuningBackupSnapshot,
    ) -> Result<TuningMutationExecution, GuardError> {
        let manifest = token.tuning_manifest()?;
        if manifest.action != TuningAction::Restore {
            return Err(GuardError::PolicyDenied(
                "apply_tuning_restore requires a Restore manifest".to_string(),
            ));
        }
        let snap = verified_backup.snapshot();
        if snap.backend != TuningBackend::LinuxPowerProfilesCtl {
            return Err(GuardError::PolicyDenied(format!(
                "backup '{}' targets backend '{}', not linux_powerprofilesctl",
                snap.backup_id,
                snap.backend.as_str()
            )));
        }
        let restore_id = snap.original_value_id.trim();
        if !is_safe_power_profile_id(restore_id) {
            return Err(GuardError::PolicyDenied(format!(
                "backup '{}' contains invalid Linux power profile identifier",
                snap.backup_id
            )));
        }

        let insp = inspect_live_linux_power_profiles();
        if !insp.modifiable {
            return Err(GuardError::PolicyDenied(
                "Linux powerprofilesctl is unavailable for restoration".to_string(),
            ));
        }
        ensure_known_option(&insp.options, restore_id, &snap.lever_id)?;

        let Some((ok_set, _)) = run_powerprofilesctl(&["set", restore_id]) else {
            return Err(GuardError::UnsafeTarget(
                "failed to invoke /usr/bin/powerprofilesctl set during restore".to_string(),
            ));
        };
        if !ok_set {
            return Err(GuardError::PolicyDenied(format!(
                "powerprofilesctl set '{restore_id}' failed during restore"
            )));
        }

        let post_active = inspect_live_linux_power_profiles().current_value_id;
        let post_check_verified = post_active.as_deref() == Some(restore_id);
        if !post_check_verified {
            return Err(GuardError::UnsafeTarget(format!(
                "post-restore check failed: expected '{restore_id}', got '{:?}'",
                post_active
            )));
        }

        Ok(TuningMutationExecution {
            lever_id: snap.lever_id.clone(),
            kind: snap.kind,
            backend: TuningBackend::LinuxPowerProfilesCtl,
            previous_value_id: insp.current_value_id,
            resulting_value_id: restore_id.to_string(),
            resulting_label: snap.original_label.clone(),
            backup_id: snap.backup_id.clone(),
            backup_path: verified_backup.backup_path().to_string_lossy().into_owned(),
            post_check_verified,
        })
    }
}

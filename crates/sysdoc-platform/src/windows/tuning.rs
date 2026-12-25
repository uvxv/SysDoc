//! Unprivileged Windows reversible power scheme adapter via fixed `%SystemRoot%\System32\powercfg.exe`.

use std::path::PathBuf;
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
    compute_tuning_state_sha256, ensure_known_option, is_canonical_guid,
    parse_windows_powercfg_active_scheme, parse_windows_powercfg_list, LivePowerInspection,
    POWER_ACTIVE_PLAN_LEVER_ID,
};

fn resolve_powercfg_binary() -> PathBuf {
    let sys_root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    sys_root.join("System32").join("powercfg.exe")
}

fn run_powercfg(args: &[&str]) -> Option<(bool, String)> {
    let bin = resolve_powercfg_binary();
    if !bin.is_file() {
        return None;
    }
    let output = Command::new(&bin)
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

fn inspect_live_windows_power_schemes() -> LivePowerInspection {
    let mut notes = Vec::new();
    let Some((ok_list, list_stdout)) = run_powercfg(&["/list"]) else {
        notes.push(AvailabilityNote {
            field: format!("levers[{POWER_ACTIVE_PLAN_LEVER_ID}]"),
            reason: "powercfg_binary_unavailable".to_string(),
        });
        return LivePowerInspection {
            options: Vec::new(),
            current_value_id: None,
            current_label: None,
            modifiable: false,
            unmodifiable_reason: Some("powercfg_binary_unavailable".to_string()),
            notes,
        };
    };

    let mut options = parse_windows_powercfg_list(&list_stdout);
    let active_fallback = run_powercfg(&["/getactivescheme"])
        .filter(|(ok, out)| *ok || !out.is_empty())
        .and_then(|(_, out)| parse_windows_powercfg_active_scheme(&out));

    if let Some((active_guid, active_lbl)) = &active_fallback {
        let mut any_marked = false;
        for opt in &mut options {
            if opt.value_id == *active_guid {
                opt.is_active = true;
                any_marked = true;
            } else {
                opt.is_active = false;
            }
        }
        if !any_marked {
            options.push(TuningOptionEntry {
                value_id: active_guid.clone(),
                label: active_lbl.clone(),
                is_active: true,
            });
        }
    }

    let current = options
        .iter()
        .find(|o| o.is_active)
        .map(|o| (o.value_id.clone(), o.label.clone()))
        .or(active_fallback);

    if !ok_list || options.is_empty() || current.is_none() {
        notes.push(AvailabilityNote {
            field: format!("levers[{POWER_ACTIVE_PLAN_LEVER_ID}]"),
            reason: "power_schemes_unavailable_or_restricted".to_string(),
        });
        return LivePowerInspection {
            options,
            current_value_id: current.as_ref().map(|c| c.0.clone()),
            current_label: current.as_ref().map(|c| c.1.clone()),
            modifiable: false,
            unmodifiable_reason: Some("power_schemes_unavailable_or_restricted".to_string()),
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

pub(crate) fn discover_windows_tuning_levers(
    lock_mode: &str,
    lock_mode_allows_apply: bool,
) -> TuningListReport {
    let insp = inspect_live_windows_power_schemes();
    let state_sha256 = compute_tuning_state_sha256(
        POWER_ACTIVE_PLAN_LEVER_ID,
        TuningBackend::WindowsPowercfg,
        insp.current_value_id.as_deref(),
    );

    let modifiable = insp.modifiable;
    let lever = TuningLeverEntry {
        lever_id: POWER_ACTIVE_PLAN_LEVER_ID.to_string(),
        kind: TuningLeverKind::PowerPlan,
        backend: TuningBackend::WindowsPowercfg,
        title: "Windows Active Power Scheme".to_string(),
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

pub(crate) fn prepare_windows_tuning_backup(
    engine: &GuardEngine<'_>,
    token: &VerifiedExecutionToken,
) -> Result<TuningBackupReceipt, GuardError> {
    let manifest = token.tuning_manifest()?;
    let _policy = engine.deny_zone_policy_strict()?;

    let insp = inspect_live_windows_power_schemes();
    if !insp.modifiable {
        return Err(GuardError::PolicyDenied(format!(
            "Windows power scheme is not modifiable ({})",
            insp.unmodifiable_reason
                .unwrap_or_else(|| "restricted".to_string())
        )));
    }
    let Some(cur_guid) = insp.current_value_id else {
        return Err(GuardError::PolicyDenied(
            "unable to determine active Windows power scheme GUID before apply".to_string(),
        ));
    };
    let actual_sha = compute_tuning_state_sha256(
        &manifest.lever_id,
        TuningBackend::WindowsPowercfg,
        Some(cur_guid.as_str()),
    );
    if Some(actual_sha.as_str()) != manifest.expected_state_sha256.as_deref() {
        return Err(GuardError::PolicyDenied(format!(
            "TOCTOU mismatch on Windows power scheme: active scheme changed since tuning.preview (currently '{cur_guid}')"
        )));
    }

    let orig_label = insp.current_label.unwrap_or_else(|| cur_guid.clone());
    engine
        .tuning_backup_manager()
        .create_and_verify_backup(NewTuningBackup {
            lever_id: manifest.lever_id.clone(),
            kind: manifest.kind,
            backend: TuningBackend::WindowsPowercfg,
            original_value_id: cur_guid.clone(),
            original_label: orig_label,
            raw_payload: cur_guid.into_bytes(),
        })
}

pub(crate) struct WindowsTuningMutator;

impl SafeTuningMutator for WindowsTuningMutator {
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
        let target_guid = manifest.target_value_id.trim().to_ascii_lowercase();
        if !is_canonical_guid(&target_guid) {
            return Err(GuardError::PolicyDenied(format!(
                "rejected non-UUID Windows power scheme identifier '{}'",
                manifest.target_value_id
            )));
        }

        let insp = inspect_live_windows_power_schemes();
        if !insp.modifiable {
            return Err(GuardError::PolicyDenied(
                "Windows power scheme is not modifiable".to_string(),
            ));
        }
        let actual_sha = compute_tuning_state_sha256(
            &manifest.lever_id,
            TuningBackend::WindowsPowercfg,
            insp.current_value_id.as_deref(),
        );
        if Some(actual_sha.as_str()) != manifest.expected_state_sha256.as_deref() {
            return Err(GuardError::PolicyDenied(
                "TOCTOU mismatch on Windows power scheme right before powercfg /setactive"
                    .to_string(),
            ));
        }
        let target_opt = ensure_known_option(&insp.options, &target_guid, &manifest.lever_id)?;
        let target_label = target_opt.label.clone();

        let Some((ok_set, _)) = run_powercfg(&["/setactive", &target_guid]) else {
            return Err(GuardError::UnsafeTarget(
                "failed to invoke powercfg.exe /setactive".to_string(),
            ));
        };
        if !ok_set {
            return Err(GuardError::PolicyDenied(format!(
                "powercfg.exe /setactive '{target_guid}' was denied by Windows policy"
            )));
        }

        let post_active = inspect_live_windows_power_schemes().current_value_id;
        let post_check_verified = post_active.as_deref() == Some(target_guid.as_str());
        if !post_check_verified {
            return Err(GuardError::UnsafeTarget(format!(
                "post-check failed after powercfg.exe /setactive: expected '{target_guid}', got '{:?}'",
                post_active
            )));
        }

        Ok(TuningMutationExecution {
            lever_id: manifest.lever_id.clone(),
            kind: manifest.kind,
            backend: TuningBackend::WindowsPowercfg,
            previous_value_id: insp.current_value_id,
            resulting_value_id: target_guid,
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
        if snap.backend != TuningBackend::WindowsPowercfg {
            return Err(GuardError::PolicyDenied(format!(
                "backup '{}' targets backend '{}', not windows_powercfg",
                snap.backup_id,
                snap.backend.as_str()
            )));
        }
        let restore_guid = snap.original_value_id.trim().to_ascii_lowercase();
        if !is_canonical_guid(&restore_guid) {
            return Err(GuardError::PolicyDenied(format!(
                "backup '{}' contains invalid Windows power scheme UUID",
                snap.backup_id
            )));
        }

        let insp = inspect_live_windows_power_schemes();
        if !insp.modifiable {
            return Err(GuardError::PolicyDenied(
                "Windows power scheme is currently restricted from restoration".to_string(),
            ));
        }
        ensure_known_option(&insp.options, &restore_guid, &snap.lever_id)?;

        let Some((ok_set, _)) = run_powercfg(&["/setactive", &restore_guid]) else {
            return Err(GuardError::UnsafeTarget(
                "failed to invoke powercfg.exe /setactive during restore".to_string(),
            ));
        };
        if !ok_set {
            return Err(GuardError::PolicyDenied(format!(
                "powercfg.exe /setactive '{restore_guid}' failed during restore"
            )));
        }

        let post_active = inspect_live_windows_power_schemes().current_value_id;
        let post_check_verified = post_active.as_deref() == Some(restore_guid.as_str());
        if !post_check_verified {
            return Err(GuardError::UnsafeTarget(format!(
                "post-restore check failed: expected '{restore_guid}', got '{:?}'",
                post_active
            )));
        }

        Ok(TuningMutationExecution {
            lever_id: snap.lever_id.clone(),
            kind: snap.kind,
            backend: TuningBackend::WindowsPowercfg,
            previous_value_id: insp.current_value_id,
            resulting_value_id: restore_guid,
            resulting_label: snap.original_label.clone(),
            backup_id: snap.backup_id.clone(),
            backup_path: verified_backup.backup_path().to_string_lossy().into_owned(),
            post_check_verified,
        })
    }
}

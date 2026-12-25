//! Deterministic cross-OS reversible tuning sandbox (`SYSDOC_CUSTOM_TUNING_DIR`).
//!
//! Enables full `tuning.list -> tuning.preview -> tuning.apply -> tuning.backups -> restore`
//! testing identically on `ubuntu-latest`, `windows-latest`, and `macos-latest` without
//! mutating host OS power settings.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sysdoc_core::{
    TuningAction, TuningBackend, TuningLeverEntry, TuningLeverKind, TuningListReport,
    TuningOptionEntry,
};
use sysdoc_guard::{
    current_epoch_ms, DenyZonePolicy, GuardEngine, GuardError, NewTuningBackup, SafeTuningMutator,
    TuningBackupReceipt, TuningMutationExecution, VerifiedExecutionToken,
    VerifiedTuningBackupSnapshot,
};

use crate::keystore_fs::PlatformFsOps;
use crate::tuning_common::{
    compute_tuning_state_sha256, ensure_known_option, is_safe_power_profile_id,
    POWER_ACTIVE_PLAN_LEVER_ID,
};

const SANDBOX_POWER_FILE: &str = "power_plan.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SandboxPowerPlanFile {
    active_value_id: String,
    #[serde(default = "default_sandbox_options")]
    options: Vec<SandboxOptionDef>,
    #[serde(default = "default_true")]
    modifiable: bool,
    #[serde(default)]
    unmodifiable_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SandboxOptionDef {
    value_id: String,
    label: String,
}

const fn default_true() -> bool {
    true
}

fn default_sandbox_options() -> Vec<SandboxOptionDef> {
    vec![
        SandboxOptionDef {
            value_id: "power-saver".to_string(),
            label: "Power Saver".to_string(),
        },
        SandboxOptionDef {
            value_id: "balanced".to_string(),
            label: "Balanced".to_string(),
        },
        SandboxOptionDef {
            value_id: "performance".to_string(),
            label: "High Performance".to_string(),
        },
    ]
}

fn default_sandbox_state() -> SandboxPowerPlanFile {
    SandboxPowerPlanFile {
        active_value_id: "balanced".to_string(),
        options: default_sandbox_options(),
        modifiable: true,
        unmodifiable_reason: None,
    }
}

fn read_sandbox_power_state(
    fs_ops: &dyn PlatformFsOps,
    sandbox_root: &Path,
) -> Result<(SandboxPowerPlanFile, Vec<u8>), GuardError> {
    let file_path = sandbox_root.join(SANDBOX_POWER_FILE);
    if !file_path.exists() {
        let state = default_sandbox_state();
        let raw_bytes = serde_json::to_vec_pretty(&state).map_err(|err| {
            GuardError::PolicyDenied(format!("failed to serialize sandbox state: {err}"))
        })?;
        return Ok((state, raw_bytes));
    }

    if fs_ops
        .is_symlink_or_reparse_point(&file_path)
        .unwrap_or(true)
    {
        return Err(GuardError::UnsafeTarget(format!(
            "sandbox tuning file '{}' must not be a symlink or reparse point",
            file_path.display()
        )));
    }
    let meta = fs::symlink_metadata(&file_path).map_err(|err| {
        GuardError::UnsafeTarget(format!(
            "failed to stat sandbox tuning file '{}': {err}",
            file_path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(GuardError::UnsafeTarget(format!(
            "sandbox tuning path '{}' must be a regular file",
            file_path.display()
        )));
    }

    let raw_bytes = fs::read(&file_path).map_err(|err| {
        GuardError::PolicyDenied(format!(
            "failed to read sandbox tuning file '{}': {err}",
            file_path.display()
        ))
    })?;
    let parsed: SandboxPowerPlanFile = serde_json::from_slice(&raw_bytes).map_err(|err| {
        GuardError::PolicyDenied(format!(
            "malformed sandbox tuning file '{}': {err}",
            file_path.display()
        ))
    })?;
    Ok((parsed, raw_bytes))
}

fn atomic_write_sandbox_power_state(
    fs_ops: &dyn PlatformFsOps,
    policy: &DenyZonePolicy,
    sandbox_root: &Path,
    bytes: &[u8],
) -> Result<PathBuf, GuardError> {
    let canonical_root = policy.validate_allowlist_root(sandbox_root, fs_ops)?;
    fs::create_dir_all(&canonical_root).map_err(|err| {
        GuardError::UnsafeTarget(format!(
            "failed to create tuning sandbox directory '{}': {err}",
            canonical_root.display()
        ))
    })?;
    if fs_ops
        .is_symlink_or_reparse_point(&canonical_root)
        .unwrap_or(true)
    {
        return Err(GuardError::UnsafeTarget(format!(
            "tuning sandbox root '{}' must not be a symlink or reparse point",
            canonical_root.display()
        )));
    }

    let final_path = canonical_root.join(SANDBOX_POWER_FILE);
    policy.validate_target_within_root(&final_path, &canonical_root)?;
    if final_path.exists()
        && fs_ops
            .is_symlink_or_reparse_point(&final_path)
            .unwrap_or(true)
    {
        return Err(GuardError::UnsafeTarget(format!(
            "refusing to overwrite symlink/reparse target '{}'",
            final_path.display()
        )));
    }

    let tmp_path = canonical_root.join(format!(".tmp-tuning-{}.json", current_epoch_ms()));
    {
        let mut tmp = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|err| {
                GuardError::UnsafeTarget(format!(
                    "failed to create temporary tuning file '{}': {err}",
                    tmp_path.display()
                ))
            })?;
        if let Err(err) = tmp
            .write_all(bytes)
            .and_then(|()| tmp.flush())
            .and_then(|()| tmp.sync_data())
        {
            let _ = fs::remove_file(&tmp_path);
            return Err(GuardError::UnsafeTarget(format!(
                "failed to sync temporary tuning file '{}': {err}",
                tmp_path.display()
            )));
        }
    }

    if let Err(err) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(GuardError::UnsafeTarget(format!(
            "failed to commit tuning sandbox file '{}': {err}",
            final_path.display()
        )));
    }

    Ok(final_path)
}

/// Lists deterministic sandbox tuning levers without writing any files to disk.
pub fn list_sandbox_tuning_levers(
    fs_ops: &dyn PlatformFsOps,
    sandbox_root: &Path,
    lock_mode: &str,
    lock_mode_allows_apply: bool,
) -> Result<TuningListReport, GuardError> {
    let (state, _raw_bytes) = read_sandbox_power_state(fs_ops, sandbox_root)?;
    let options: Vec<TuningOptionEntry> = state
        .options
        .iter()
        .map(|opt| TuningOptionEntry {
            value_id: opt.value_id.clone(),
            label: opt.label.clone(),
            is_active: opt.value_id == state.active_value_id,
        })
        .collect();

    let current_opt = options.iter().find(|o| o.is_active);
    let current_value_id = current_opt
        .map(|o| o.value_id.clone())
        .or_else(|| Some(state.active_value_id.clone()));
    let current_label = current_opt.map(|o| o.label.clone());
    let state_sha256 = compute_tuning_state_sha256(
        POWER_ACTIVE_PLAN_LEVER_ID,
        TuningBackend::Sandbox,
        current_value_id.as_deref(),
    );

    let modifiable = state.modifiable;
    let lever = TuningLeverEntry {
        lever_id: POWER_ACTIVE_PLAN_LEVER_ID.to_string(),
        kind: TuningLeverKind::PowerPlan,
        backend: TuningBackend::Sandbox,
        title: "Active OS Power Plan (Sandbox)".to_string(),
        current_value_id,
        current_label,
        options,
        modifiable,
        unmodifiable_reason: if modifiable {
            None
        } else {
            Some(
                state
                    .unmodifiable_reason
                    .unwrap_or_else(|| "sandbox_marked_read_only".to_string()),
            )
        },
        requires_lock_mode: "elevated_maintenance".to_string(),
        state_sha256,
    };

    Ok(TuningListReport {
        sandbox_active: true,
        lock_mode: lock_mode.to_string(),
        lock_mode_allows_apply,
        total_count: 1,
        modifiable_count: u32::from(modifiable),
        levers: vec![lever],
        availability_notes: Vec::new(),
    })
}

/// Verifies TOCTOU pre-state and creates an HMAC-authenticated `TuningBackupReceipt` for a sandbox mutation.
pub fn prepare_sandbox_tuning_backup(
    fs_ops: &dyn PlatformFsOps,
    engine: &GuardEngine<'_>,
    sandbox_root: &Path,
    token: &VerifiedExecutionToken,
) -> Result<TuningBackupReceipt, GuardError> {
    let manifest = token.tuning_manifest()?;
    let _policy = engine.deny_zone_policy_strict()?;

    let (state, raw_bytes) = read_sandbox_power_state(fs_ops, sandbox_root)?;
    if !state.modifiable {
        return Err(GuardError::PolicyDenied(
            "sandbox tuning lever became read-only before apply".to_string(),
        ));
    }

    let actual_sha = compute_tuning_state_sha256(
        &manifest.lever_id,
        TuningBackend::Sandbox,
        Some(state.active_value_id.as_str()),
    );
    if Some(actual_sha.as_str()) != manifest.expected_state_sha256.as_deref() {
        return Err(GuardError::PolicyDenied(format!(
            "TOCTOU mismatch on tuning lever '{}': active plan changed since tuning.preview",
            manifest.lever_id
        )));
    }

    let orig_label = state
        .options
        .iter()
        .find(|o| o.value_id == state.active_value_id)
        .map(|o| o.label.clone())
        .unwrap_or_else(|| state.active_value_id.clone());

    engine
        .tuning_backup_manager()
        .create_and_verify_backup(NewTuningBackup {
            lever_id: manifest.lever_id.clone(),
            kind: manifest.kind,
            backend: TuningBackend::Sandbox,
            original_value_id: state.active_value_id,
            original_label: orig_label,
            raw_payload: raw_bytes,
        })
}

/// Token- and backup-consuming sandbox `SafeTuningMutator`.
pub struct SandboxTuningMutator<'a> {
    fs_ops: &'a dyn PlatformFsOps,
    sandbox_root: PathBuf,
}

impl<'a> SandboxTuningMutator<'a> {
    pub fn new(fs_ops: &'a dyn PlatformFsOps, sandbox_root: PathBuf) -> Self {
        Self {
            fs_ops,
            sandbox_root,
        }
    }
}

impl SafeTuningMutator for SandboxTuningMutator<'_> {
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
        if !is_safe_power_profile_id(&manifest.target_value_id) {
            return Err(GuardError::PolicyDenied(format!(
                "invalid sandbox power plan identifier '{}'",
                manifest.target_value_id
            )));
        }

        let policy = DenyZonePolicy::from_context_strict(self.fs_ops)?;
        let (mut state, _raw) = read_sandbox_power_state(self.fs_ops, &self.sandbox_root)?;
        let actual_sha = compute_tuning_state_sha256(
            &manifest.lever_id,
            TuningBackend::Sandbox,
            Some(state.active_value_id.as_str()),
        );
        if Some(actual_sha.as_str()) != manifest.expected_state_sha256.as_deref() {
            return Err(GuardError::PolicyDenied(format!(
                "TOCTOU mismatch on tuning lever '{}' right before sandbox write",
                manifest.lever_id
            )));
        }

        let options: Vec<TuningOptionEntry> = state
            .options
            .iter()
            .map(|o| TuningOptionEntry {
                value_id: o.value_id.clone(),
                label: o.label.clone(),
                is_active: o.value_id == state.active_value_id,
            })
            .collect();
        let target_opt =
            ensure_known_option(&options, &manifest.target_value_id, &manifest.lever_id)?;
        let target_label = target_opt.label.clone();

        let previous_value_id = Some(state.active_value_id.clone());
        state.active_value_id = manifest.target_value_id.clone();

        let updated_bytes = serde_json::to_vec_pretty(&state).map_err(|err| {
            GuardError::UnsafeTarget(format!("failed to serialize updated sandbox state: {err}"))
        })?;
        atomic_write_sandbox_power_state(self.fs_ops, &policy, &self.sandbox_root, &updated_bytes)?;

        // Post-verify resulting state on disk.
        let (post_state, _) = read_sandbox_power_state(self.fs_ops, &self.sandbox_root)?;
        let post_check_verified = post_state.active_value_id == manifest.target_value_id;
        if !post_check_verified {
            return Err(GuardError::UnsafeTarget(format!(
                "post-check failed for sandbox tuning lever '{}': expected '{}', got '{}'",
                manifest.lever_id, manifest.target_value_id, post_state.active_value_id
            )));
        }

        Ok(TuningMutationExecution {
            lever_id: manifest.lever_id.clone(),
            kind: manifest.kind,
            backend: TuningBackend::Sandbox,
            previous_value_id,
            resulting_value_id: post_state.active_value_id,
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
        if Some(snap.backup_id.as_str()) != manifest.backup_id.as_deref()
            || Some(snap.payload_sha256.as_str())
                != manifest.expected_backup_payload_sha256.as_deref()
        {
            return Err(GuardError::ManifestMismatch(
                "verified tuning backup does not match signed restore manifest".to_string(),
            ));
        }
        if snap.backend != TuningBackend::Sandbox {
            return Err(GuardError::PolicyDenied(format!(
                "cannot restore non-sandbox backup '{}' (backend '{}') inside tuning sandbox",
                snap.backup_id,
                snap.backend.as_str()
            )));
        }

        let policy = DenyZonePolicy::from_context_strict(self.fs_ops)?;
        let previous_value_id = read_sandbox_power_state(self.fs_ops, &self.sandbox_root)
            .ok()
            .map(|(st, _)| st.active_value_id);

        atomic_write_sandbox_power_state(
            self.fs_ops,
            &policy,
            &self.sandbox_root,
            verified_backup.raw_payload_bytes(),
        )?;

        let (post_state, post_bytes) = read_sandbox_power_state(self.fs_ops, &self.sandbox_root)?;
        let post_check_verified = post_bytes == verified_backup.raw_payload_bytes()
            && post_state.active_value_id == snap.original_value_id;
        if !post_check_verified {
            return Err(GuardError::UnsafeTarget(format!(
                "post-restore verification failed for sandbox tuning backup '{}'",
                snap.backup_id
            )));
        }

        Ok(TuningMutationExecution {
            lever_id: snap.lever_id.clone(),
            kind: snap.kind,
            backend: TuningBackend::Sandbox,
            previous_value_id,
            resulting_value_id: post_state.active_value_id,
            resulting_label: snap.original_label.clone(),
            backup_id: snap.backup_id.clone(),
            backup_path: verified_backup.backup_path().to_string_lossy().into_owned(),
            post_check_verified,
        })
    }
}

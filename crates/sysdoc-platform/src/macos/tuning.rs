//! Unprivileged macOS read-only power plan inspection via `/usr/bin/pmset -g`.
//!
//! Modifying `pmset` power settings on macOS requires root privileges (`sudo`), so SysDoc
//! reports `modifiable: false` with `AvailabilityNote("requires_elevation_unprivileged")`
//! and never prompts for elevation.

use sysdoc_core::{
    AvailabilityNote, TuningBackend, TuningLeverEntry, TuningLeverKind, TuningListReport,
};
use sysdoc_guard::{
    GuardEngine, GuardError, SafeTuningMutator, TuningBackupReceipt, TuningMutationExecution,
    VerifiedExecutionToken, VerifiedTuningBackupSnapshot,
};

use crate::macos::hardware::run_fixed_macos_binary;
use crate::telemetry_parsers::parse_macos_pmset_active_plan;
use crate::tuning_common::{compute_tuning_state_sha256, POWER_ACTIVE_PLAN_LEVER_ID};

const BIN_PMSET: &str = "/usr/bin/pmset";

pub(crate) fn discover_macos_tuning_levers(
    lock_mode: &str,
    lock_mode_allows_apply: bool,
) -> TuningListReport {
    let active_plan = run_fixed_macos_binary(BIN_PMSET, &["-g"], true)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .and_then(|s| parse_macos_pmset_active_plan(&s));

    let current_value_id = active_plan
        .as_ref()
        .map(|s| s.to_ascii_lowercase().replace(' ', "-"));
    let state_sha256 = compute_tuning_state_sha256(
        POWER_ACTIVE_PLAN_LEVER_ID,
        TuningBackend::MacosPmsetReadOnly,
        current_value_id.as_deref(),
    );

    let notes = vec![AvailabilityNote {
        field: format!("levers[{POWER_ACTIVE_PLAN_LEVER_ID}]"),
        reason: "requires_elevation_unprivileged".to_string(),
    }];

    let lever = TuningLeverEntry {
        lever_id: POWER_ACTIVE_PLAN_LEVER_ID.to_string(),
        kind: TuningLeverKind::PowerPlan,
        backend: TuningBackend::MacosPmsetReadOnly,
        title: "macOS Power Management Profile (pmset)".to_string(),
        current_value_id,
        current_label: active_plan,
        options: Vec::new(),
        modifiable: false,
        unmodifiable_reason: Some("requires_elevation_unprivileged".to_string()),
        requires_lock_mode: "elevated_maintenance".to_string(),
        state_sha256,
    };

    TuningListReport {
        sandbox_active: false,
        lock_mode: lock_mode.to_string(),
        lock_mode_allows_apply,
        total_count: 1,
        modifiable_count: 0,
        levers: vec![lever],
        availability_notes: notes,
    }
}

pub(crate) fn prepare_macos_tuning_backup(
    _engine: &GuardEngine<'_>,
    _token: &VerifiedExecutionToken,
) -> Result<TuningBackupReceipt, GuardError> {
    Err(GuardError::PolicyDenied(
        "macOS pmset power settings require root elevation and cannot be modified unprivileged"
            .to_string(),
    ))
}

pub(crate) struct MacosTuningMutator;

impl SafeTuningMutator for MacosTuningMutator {
    fn apply_tuning_change(
        &self,
        _token: VerifiedExecutionToken,
        _backup_receipt: TuningBackupReceipt,
    ) -> Result<TuningMutationExecution, GuardError> {
        Err(GuardError::PolicyDenied(
            "macOS pmset power settings require root elevation and cannot be modified unprivileged"
                .to_string(),
        ))
    }

    fn apply_tuning_restore(
        &self,
        _token: VerifiedExecutionToken,
        _verified_backup: VerifiedTuningBackupSnapshot,
    ) -> Result<TuningMutationExecution, GuardError> {
        Err(GuardError::PolicyDenied(
            "macOS pmset power settings require root elevation and cannot be modified unprivileged"
                .to_string(),
        ))
    }
}

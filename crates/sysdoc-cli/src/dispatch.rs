//! Protocol v1 request dispatcher (shared across one-shot execution and `serve` mode).

use std::time::Instant;

use sysdoc_core::{
    CoreError, QuarantineAction, QuarantineApplyReport, RulesVerifyQuery, SecurityScanQuery,
    SkippedApplyItem, StartupApplyReport, StorageApplyReport, TuningApplyReport,
};
use sysdoc_guard::{
    current_epoch_ms, resolve_active_clean_roots, resolve_custom_startup_dir,
    resolve_custom_tuning_dir, AuditOutcomeStatus, GuardError, NewAuditRecord, UserDenyZonesStatus,
    ENV_CUSTOM_CLEAN_ROOTS,
};
use sysdoc_platform::{
    analyze_bloat_profile, build_guard_engine, default_keystore,
    run_quarantine_apply_with_verified_token, run_quarantine_list, run_quarantine_preview,
    run_startup_apply_with_verified_token, run_startup_backups, run_startup_list,
    run_startup_preview, run_storage_preview, run_tuning_apply_with_verified_token,
    run_tuning_backups, run_tuning_list, run_tuning_preview, storage_mutator, PlatformRuntime,
    QuarantineOperationError, StartupOperationError, StoragePreviewError, TuningOperationError,
};
use sysdoc_protocol::{
    parse_and_validate_bytes, ExitCode, ProtocolErrorCode, QuarantineApplyArgs, ResponseEnvelope,
    StartupApplyArgs, StorageApplyArgs, TuningApplyArgs, ValidatedCommand, ValidatedRequest,
    ALL_SUPPORTED_COMMANDS, PROTOCOL_VERSION,
};
use tracing::{debug, warn};

/// Session-scoped state retaining compiled YARA-X rules (`WarmRuleCache`) across `serve` requests.
#[derive(Debug, Default)]
pub struct ScannerSession {
    #[cfg(feature = "yara-scan")]
    warm_cache: sysdoc_scanner::WarmRuleCache,
}

/// Executes a single raw JSON request payload against `runtime`.
pub fn handle_raw_bytes(
    runtime: &dyn PlatformRuntime,
    raw_bytes: &[u8],
) -> (ResponseEnvelope, ExitCode) {
    let (resp, code, _shutdown) = handle_raw_bytes_with_session_control(runtime, raw_bytes);
    (resp, code)
}

/// Executes a single raw JSON request payload and indicates whether `session.shutdown` was requested.
pub fn handle_raw_bytes_with_session_control(
    runtime: &dyn PlatformRuntime,
    raw_bytes: &[u8],
) -> (ResponseEnvelope, ExitCode, bool) {
    handle_raw_bytes_with_session_and_scanner(runtime, raw_bytes, None)
}

/// Executes a single raw JSON request payload with optional warm `ScannerSession` caching.
pub fn handle_raw_bytes_with_session_and_scanner(
    runtime: &dyn PlatformRuntime,
    raw_bytes: &[u8],
    scanner_session: Option<&ScannerSession>,
) -> (ResponseEnvelope, ExitCode, bool) {
    let started = Instant::now();

    let validated = match parse_and_validate_bytes(raw_bytes) {
        Ok(req) => req,
        Err(err) => {
            let duration_ms = started.elapsed().as_millis() as u64;
            let exit_code = err.code.exit_code();
            warn!(code = ?err.code, "request validation failed: {}", err.message);
            let resp = ResponseEnvelope::error(
                err.request_id,
                duration_ms,
                err.code,
                err.message,
                err.details,
                false,
            );
            return (resp, exit_code, false);
        }
    };

    let is_shutdown = matches!(validated.command, ValidatedCommand::SessionShutdown(_));
    let (resp, code) =
        handle_validated_request_with_scanner(runtime, validated, started, scanner_session);
    (resp, code, is_shutdown)
}

fn handle_validated_request_with_scanner(
    runtime: &dyn PlatformRuntime,
    request: ValidatedRequest,
    started: Instant,
    scanner_session: Option<&ScannerSession>,
) -> (ResponseEnvelope, ExitCode) {
    let request_id = request.request_id;
    debug!(request_id = %request_id, "dispatching protocol request");

    match request.command {
        ValidatedCommand::Capabilities(_) => {
            let result = runtime
                .capabilities(
                    env!("CARGO_PKG_NAME"),
                    env!("CARGO_PKG_VERSION"),
                    PROTOCOL_VERSION,
                )
                .map(|mut caps| {
                    caps.execution_modes = vec!["oneshot".to_string(), "serve".to_string()];
                    caps.supported_commands = ALL_SUPPORTED_COMMANDS
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect();
                    caps.feature_flags.serve_mode = true;
                    caps.feature_flags.guard_foundation = true;
                    caps.feature_flags.storage_analyze = true;
                    caps.feature_flags.storage_clean = true;
                    caps.feature_flags.audit_chain = true;
                    caps.feature_flags.startup_inspection = true;
                    caps.feature_flags.startup_management = true;
                    caps.feature_flags.hardware_telemetry = true;
                    caps.feature_flags.storage_tree = true;
                    caps.feature_flags.network_visibility = true;
                    caps.feature_flags.logs_inspection = true;
                    caps.feature_flags.user_deny_zones = true;
                    caps.feature_flags.dev_bloat_cleanup = true;
                    caps.feature_flags.tuning_management = true;
                    caps.feature_flags.inventory_inspection = true;
                    caps.feature_flags.security_posture = true;
                    caps.feature_flags.yara_scan = cfg!(feature = "yara-scan");
                    caps.feature_flags.quarantine_management = true;
                    caps
                })
                .and_then(|data| serde_json::to_value(data).map_err(serialization_err));
            wrap_core_result(request_id, started, result)
        }
        ValidatedCommand::SystemInfo(query) => {
            let result = runtime
                .system_info(&query)
                .and_then(|data| serde_json::to_value(data).map_err(serialization_err));
            wrap_core_result(request_id, started, result)
        }
        ValidatedCommand::SystemProcesses(query) => {
            let result = runtime
                .system_processes(&query)
                .and_then(|data| serde_json::to_value(data).map_err(serialization_err));
            wrap_core_result(request_id, started, result)
        }
        ValidatedCommand::SessionShutdown(_) => {
            let duration_ms = started.elapsed().as_millis() as u64;
            (
                ResponseEnvelope::success(
                    request_id,
                    duration_ms,
                    serde_json::json!({ "shutting_down": true }),
                ),
                ExitCode::Ok,
            )
        }
        ValidatedCommand::StorageAnalyze(query) => {
            if query.profile.is_some() {
                match analyze_bloat_profile(runtime, &query) {
                    Ok(report) => {
                        let result = serde_json::to_value(report).map_err(serialization_err);
                        wrap_core_result(request_id, started, result)
                    }
                    Err(StoragePreviewError::Core(err)) => {
                        wrap_core_result(request_id, started, Err(err))
                    }
                    Err(StoragePreviewError::Guard(err)) => {
                        wrap_guard_error(request_id, started, err)
                    }
                }
            } else {
                let result = runtime
                    .analyze_storage(&query)
                    .and_then(|data| serde_json::to_value(data).map_err(serialization_err));
                wrap_core_result(request_id, started, result)
            }
        }
        ValidatedCommand::GuardStatus(_) => handle_guard_status(runtime, request_id, started),
        ValidatedCommand::AuditVerify(_) => handle_audit_verify(runtime, request_id, started),
        ValidatedCommand::AuditList(args) => {
            handle_audit_list(runtime, request_id, args.limit, started)
        }
        ValidatedCommand::StoragePreview(query) => {
            let keystore = default_keystore(runtime);
            let engine = build_guard_engine(runtime, &keystore);
            match run_storage_preview(runtime, &engine, &query) {
                Ok(report) => {
                    let result = serde_json::to_value(report).map_err(serialization_err);
                    wrap_core_result(request_id, started, result)
                }
                Err(StoragePreviewError::Core(err)) => {
                    wrap_core_result(request_id, started, Err(err))
                }
                Err(StoragePreviewError::Guard(err)) => wrap_guard_error(request_id, started, err),
            }
        }
        ValidatedCommand::StorageApply(args) => {
            handle_storage_apply(runtime, request_id, args, started)
        }
        ValidatedCommand::StartupList(query) => match run_startup_list(runtime, &query) {
            Ok(report) => {
                let result = serde_json::to_value(report).map_err(serialization_err);
                wrap_core_result(request_id, started, result)
            }
            Err(StartupOperationError::Core(err)) => {
                wrap_core_result(request_id, started, Err(err))
            }
            Err(StartupOperationError::Guard(err)) => wrap_guard_error(request_id, started, err),
        },
        ValidatedCommand::StartupPreview(query) => {
            let keystore = default_keystore(runtime);
            let engine = build_guard_engine(runtime, &keystore);
            match run_startup_preview(runtime, &engine, &query) {
                Ok(report) => {
                    let result = serde_json::to_value(report).map_err(serialization_err);
                    wrap_core_result(request_id, started, result)
                }
                Err(StartupOperationError::Core(err)) => {
                    wrap_core_result(request_id, started, Err(err))
                }
                Err(StartupOperationError::Guard(err)) => {
                    wrap_guard_error(request_id, started, err)
                }
            }
        }
        ValidatedCommand::StartupApply(args) => {
            handle_startup_apply(runtime, request_id, args, started)
        }
        ValidatedCommand::StartupBackups(query) => {
            let keystore = default_keystore(runtime);
            let engine = build_guard_engine(runtime, &keystore);
            match run_startup_backups(&engine, &query) {
                Ok(report) => {
                    let result = serde_json::to_value(report).map_err(serialization_err);
                    wrap_core_result(request_id, started, result)
                }
                Err(StartupOperationError::Core(err)) => {
                    wrap_core_result(request_id, started, Err(err))
                }
                Err(StartupOperationError::Guard(err)) => {
                    wrap_guard_error(request_id, started, err)
                }
            }
        }
        ValidatedCommand::StorageTree(query) => {
            let result = runtime
                .storage_tree(&query)
                .and_then(|data| serde_json::to_value(data).map_err(serialization_err));
            wrap_core_result(request_id, started, result)
        }
        ValidatedCommand::HardwareInventory(_) => {
            let result = runtime
                .hardware_inventory()
                .and_then(|data| serde_json::to_value(data).map_err(serialization_err));
            wrap_core_result(request_id, started, result)
        }
        ValidatedCommand::HardwareSensors(_) => {
            let result = runtime
                .hardware_sensors()
                .and_then(|data| serde_json::to_value(data).map_err(serialization_err));
            wrap_core_result(request_id, started, result)
        }
        ValidatedCommand::HardwarePowerState(_) => {
            let result = runtime
                .hardware_power_state()
                .and_then(|data| serde_json::to_value(data).map_err(serialization_err));
            wrap_core_result(request_id, started, result)
        }
        ValidatedCommand::NetworkInterfaces(_) => {
            let result = runtime
                .network_interfaces()
                .and_then(|data| serde_json::to_value(data).map_err(serialization_err));
            wrap_core_result(request_id, started, result)
        }
        ValidatedCommand::NetworkConnections(query) => {
            let result = runtime
                .network_connections(&query)
                .and_then(|data| serde_json::to_value(data).map_err(serialization_err));
            wrap_core_result(request_id, started, result)
        }
        ValidatedCommand::LogsRecent(query) => {
            let result = runtime
                .logs_recent(&query)
                .and_then(|data| serde_json::to_value(data).map_err(serialization_err));
            wrap_core_result(request_id, started, result)
        }
        ValidatedCommand::TuningList(_) => match run_tuning_list(runtime) {
            Ok(report) => {
                let result = serde_json::to_value(report).map_err(serialization_err);
                wrap_core_result(request_id, started, result)
            }
            Err(TuningOperationError::Core(err)) => wrap_core_result(request_id, started, Err(err)),
            Err(TuningOperationError::Guard(err)) => wrap_guard_error(request_id, started, err),
        },
        ValidatedCommand::TuningPreview(query) => {
            let keystore = default_keystore(runtime);
            let engine = build_guard_engine(runtime, &keystore);
            match run_tuning_preview(runtime, &engine, &query) {
                Ok(report) => {
                    let result = serde_json::to_value(report).map_err(serialization_err);
                    wrap_core_result(request_id, started, result)
                }
                Err(TuningOperationError::Core(err)) => {
                    wrap_core_result(request_id, started, Err(err))
                }
                Err(TuningOperationError::Guard(err)) => wrap_guard_error(request_id, started, err),
            }
        }
        ValidatedCommand::TuningApply(args) => {
            handle_tuning_apply(runtime, request_id, args, started)
        }
        ValidatedCommand::TuningBackups(query) => {
            let keystore = default_keystore(runtime);
            let engine = build_guard_engine(runtime, &keystore);
            match run_tuning_backups(&engine, &query) {
                Ok(report) => {
                    let result = serde_json::to_value(report).map_err(serialization_err);
                    wrap_core_result(request_id, started, result)
                }
                Err(TuningOperationError::Core(err)) => {
                    wrap_core_result(request_id, started, Err(err))
                }
                Err(TuningOperationError::Guard(err)) => wrap_guard_error(request_id, started, err),
            }
        }
        ValidatedCommand::ServicesList(query) => {
            let result = runtime
                .list_services(&query)
                .and_then(|data| serde_json::to_value(data).map_err(serialization_err));
            wrap_core_result(request_id, started, result)
        }
        ValidatedCommand::TasksList(query) => {
            let result = runtime
                .list_tasks(&query)
                .and_then(|data| serde_json::to_value(data).map_err(serialization_err));
            wrap_core_result(request_id, started, result)
        }
        ValidatedCommand::PackagesList(query) => {
            let result = runtime
                .list_packages(&query)
                .and_then(|data| serde_json::to_value(data).map_err(serialization_err));
            wrap_core_result(request_id, started, result)
        }
        ValidatedCommand::SecurityPosture(query) => {
            let result = runtime
                .security_posture(&query)
                .and_then(|data| serde_json::to_value(data).map_err(serialization_err));
            wrap_core_result(request_id, started, result)
        }
        ValidatedCommand::SecurityRulesVerify(query) => {
            handle_security_rules_verify(runtime, request_id, query, started)
        }
        ValidatedCommand::SecurityScan(query) => {
            handle_security_scan(runtime, request_id, query, started, scanner_session)
        }
        ValidatedCommand::QuarantineList(query) => {
            let keystore = default_keystore(runtime);
            let engine = build_guard_engine(runtime, &keystore);
            match run_quarantine_list(&engine, &query) {
                Ok(report) => {
                    let result = serde_json::to_value(report).map_err(serialization_err);
                    wrap_core_result(request_id, started, result)
                }
                Err(QuarantineOperationError::Core(err)) => {
                    wrap_core_result(request_id, started, Err(err))
                }
                Err(QuarantineOperationError::Guard(err)) => {
                    wrap_guard_error(request_id, started, err)
                }
            }
        }
        ValidatedCommand::QuarantinePreview(query) => {
            let keystore = default_keystore(runtime);
            let engine = build_guard_engine(runtime, &keystore);
            match run_quarantine_preview(&engine, &query) {
                Ok(report) => {
                    let result = serde_json::to_value(report).map_err(serialization_err);
                    wrap_core_result(request_id, started, result)
                }
                Err(QuarantineOperationError::Core(err)) => {
                    wrap_core_result(request_id, started, Err(err))
                }
                Err(QuarantineOperationError::Guard(err)) => {
                    wrap_guard_error(request_id, started, err)
                }
            }
        }
        ValidatedCommand::QuarantineApply(args) => {
            handle_quarantine_apply(runtime, request_id, args, started)
        }
    }
}

fn handle_guard_status(
    runtime: &dyn PlatformRuntime,
    request_id: String,
    started: Instant,
) -> (ResponseEnvelope, ExitCode) {
    let keystore = default_keystore(runtime);
    let engine = build_guard_engine(runtime, &keystore);
    let lock_res = engine.inspect_lock_mode();
    let ks_status = engine.inspect_keystore();
    let (policy, user_deny_report) = engine.inspect_deny_zone_policy();
    let deny_summary = policy.summary();
    let audit_report = engine.audit().verify_chain();

    let (clean_roots_val, custom_active, custom_error) =
        match resolve_active_clean_roots(runtime, &policy) {
            Ok((roots, active)) => {
                let items: Vec<serde_json::Value> = roots
                    .into_iter()
                    .map(|r| {
                        serde_json::json!({
                            "category": r.category,
                            "path": r.path.to_string_lossy().into_owned(),
                            "exists": r.path.exists(),
                        })
                    })
                    .collect();
                (items, active, None)
            }
            Err(err) => {
                let active =
                    std::env::var_os(ENV_CUSTOM_CLEAN_ROOTS).is_some_and(|v| !v.is_empty());
                (Vec::new(), active, Some(err.to_string()))
            }
        };

    let audit_summary = match audit_report {
        Ok(rep) => serde_json::json!({
            "path": rep.audit_path,
            "exists": rep.file_exists,
            "chain_valid": rep.valid,
            "entry_count": rep.entries_checked,
            "last_sequence": rep.last_sequence,
            "failure_reason": rep.failure_reason,
        }),
        Err(err) => serde_json::json!({
            "path": engine.audit().audit_path().to_string_lossy().into_owned(),
            "exists": engine.audit().audit_path().exists(),
            "chain_valid": false,
            "entry_count": 0,
            "last_sequence": null,
            "failure_reason": err.to_string(),
        }),
    };

    let user_deny_ok = user_deny_report.status != UserDenyZonesStatus::Error;
    let data = serde_json::json!({
        "lock_mode": lock_res.effective_mode.as_str(),
        "lock_mode_source": lock_res.source,
        "config_valid": lock_res.config_valid,
        "config_error": lock_res.config_error,
        "mutations_permitted": lock_res.config_valid
            && user_deny_ok
            && lock_res.effective_mode.allows_storage_apply(),
        "custom_clean_roots_active": custom_active,
        "custom_clean_roots_error": custom_error,
        "data_dir": engine.guard_dir().to_string_lossy().into_owned(),
        "keystore": ks_status,
        "audit_log": audit_summary,
        "deny_zones": deny_summary,
        "user_deny_zones": user_deny_report.paths,
        "user_deny_zones_file": user_deny_report.file_path,
        "user_deny_zones_status": user_deny_report.status.as_str(),
        "user_deny_zones_error": user_deny_report.error,
        "allowlisted_clean_roots": clean_roots_val,
    });

    let duration_ms = started.elapsed().as_millis() as u64;
    (
        ResponseEnvelope::success(request_id, duration_ms, data),
        ExitCode::Ok,
    )
}

fn handle_audit_verify(
    runtime: &dyn PlatformRuntime,
    request_id: String,
    started: Instant,
) -> (ResponseEnvelope, ExitCode) {
    let keystore = default_keystore(runtime);
    let engine = build_guard_engine(runtime, &keystore);
    match engine.audit().verify_chain() {
        Ok(report) => {
            let result = serde_json::to_value(report).map_err(serialization_err);
            wrap_core_result(request_id, started, result)
        }
        Err(guard_err) => wrap_guard_error(request_id, started, guard_err),
    }
}

fn handle_audit_list(
    runtime: &dyn PlatformRuntime,
    request_id: String,
    limit: u32,
    started: Instant,
) -> (ResponseEnvelope, ExitCode) {
    let keystore = default_keystore(runtime);
    let engine = build_guard_engine(runtime, &keystore);
    match engine.audit().list_recent(limit) {
        Ok((total_entries, entries)) => {
            let data = serde_json::json!({
                "audit_path": engine.audit().audit_path().to_string_lossy().into_owned(),
                "total_entries": total_entries,
                "returned_entries": entries.len(),
                "entries": entries,
            });
            let duration_ms = started.elapsed().as_millis() as u64;
            (
                ResponseEnvelope::success(request_id, duration_ms, data),
                ExitCode::Ok,
            )
        }
        Err(guard_err) => wrap_guard_error(request_id, started, guard_err),
    }
}

fn handle_storage_apply(
    runtime: &dyn PlatformRuntime,
    request_id: String,
    args: StorageApplyArgs,
    started: Instant,
) -> (ResponseEnvelope, ExitCode) {
    let keystore = default_keystore(runtime);
    let engine = build_guard_engine(runtime, &keystore);

    let verified_token = match engine.verify_and_mint_execution_token(
        &args.approval_token,
        &args.manifest_sha256,
        "storage.clean",
        args.confirm,
        args.targets,
    ) {
        Ok(tok) => tok,
        Err(guard_err) => {
            let code = ProtocolErrorCode::from(&guard_err);
            if !matches!(
                code,
                ProtocolErrorCode::AuditChainCorrupted | ProtocolErrorCode::AuditWriteFailed
            ) {
                engine.record_denied_attempt(
                    &request_id,
                    "storage.clean",
                    None,
                    Some(args.manifest_sha256),
                );
            }
            return wrap_guard_error(request_id, started, guard_err);
        }
    };

    let token_id = verified_token.token_id().to_string();
    let manifest_sha256 = verified_token.manifest_sha256().to_string();
    let lock_mode = verified_token.lock_mode();
    let custom_active = verified_token.custom_clean_roots_active();
    let profile_target_id = verified_token.manifest().profile.clone();

    let mutator = storage_mutator(runtime);
    let exec = match mutator.apply_storage_cleanup(verified_token) {
        Ok(res) => res,
        Err(guard_err) => {
            let _ = engine.audit().append_entry(NewAuditRecord {
                timestamp_epoch_ms: current_epoch_ms(),
                request_id: request_id.clone(),
                operation: "storage.clean".to_string(),
                lock_mode,
                custom_clean_roots_active: custom_active,
                token_id: Some(token_id),
                manifest_sha256: Some(manifest_sha256),
                target_id: profile_target_id,
                backup_id: None,
                targets_attempted: 0,
                targets_deleted: 0,
                targets_skipped: 0,
                bytes_reclaimed: 0,
                status: AuditOutcomeStatus::Failed,
            });
            return wrap_guard_error(request_id, started, guard_err);
        }
    };

    let outcome_status = if exec.targets_skipped > 0 {
        AuditOutcomeStatus::Partial
    } else {
        AuditOutcomeStatus::Applied
    };
    let status_str = match outcome_status {
        AuditOutcomeStatus::Partial => "partial",
        AuditOutcomeStatus::Applied => "applied",
        AuditOutcomeStatus::Denied => "denied",
        AuditOutcomeStatus::Failed => "failed",
    };

    let audit_entry = match engine.audit().append_entry(NewAuditRecord {
        timestamp_epoch_ms: current_epoch_ms(),
        request_id: request_id.clone(),
        operation: "storage.clean".to_string(),
        lock_mode,
        custom_clean_roots_active: custom_active,
        token_id: Some(token_id.clone()),
        manifest_sha256: Some(manifest_sha256.clone()),
        target_id: profile_target_id,
        backup_id: None,
        targets_attempted: exec.targets_attempted,
        targets_deleted: exec.targets_deleted,
        targets_skipped: exec.targets_skipped,
        bytes_reclaimed: exec.bytes_reclaimed,
        status: outcome_status,
    }) {
        Ok(entry) => entry,
        Err(audit_err) => return wrap_guard_error(request_id, started, audit_err),
    };

    let report = StorageApplyReport {
        lock_mode: lock_mode.as_str().to_string(),
        custom_clean_roots_active: custom_active,
        token_id,
        manifest_sha256,
        status: status_str.to_string(),
        targets_attempted: exec.targets_attempted,
        targets_deleted: exec.targets_deleted,
        targets_skipped: exec.targets_skipped,
        bytes_reclaimed: exec.bytes_reclaimed,
        post_check_verified: exec.post_check_verified,
        skipped_items: exec
            .skipped_items
            .into_iter()
            .map(|s| SkippedApplyItem {
                path: s.path,
                reason: s.reason,
            })
            .collect(),
        audit_sequence: audit_entry.sequence,
        audit_entry_hash: audit_entry.entry_hash,
    };

    let result = serde_json::to_value(report).map_err(serialization_err);
    wrap_core_result(request_id, started, result)
}

fn handle_startup_apply(
    runtime: &dyn PlatformRuntime,
    request_id: String,
    args: StartupApplyArgs,
    started: Instant,
) -> (ResponseEnvelope, ExitCode) {
    let keystore = default_keystore(runtime);
    let engine = build_guard_engine(runtime, &keystore);
    let policy = match engine.deny_zone_policy_strict() {
        Ok(pol) => pol,
        Err(guard_err) => {
            engine.record_denied_attempt(
                &request_id,
                "startup.apply",
                None,
                Some(args.manifest_sha256),
            );
            return wrap_guard_error(request_id, started, guard_err);
        }
    };

    let sandbox_active = match resolve_custom_startup_dir(runtime, &policy) {
        Ok(opt) => opt.is_some(),
        Err(guard_err) => return wrap_guard_error(request_id, started, guard_err),
    };

    let verified_token = match engine.verify_and_mint_startup_execution_token(
        &args.approval_token,
        &args.manifest_sha256,
        args.confirm,
        sandbox_active,
    ) {
        Ok(tok) => tok,
        Err(guard_err) => {
            let code = ProtocolErrorCode::from(&guard_err);
            if !matches!(
                code,
                ProtocolErrorCode::AuditChainCorrupted | ProtocolErrorCode::AuditWriteFailed
            ) {
                engine.record_denied_attempt(
                    &request_id,
                    "startup.apply",
                    None,
                    Some(args.manifest_sha256),
                );
            }
            return wrap_guard_error(request_id, started, guard_err);
        }
    };

    let token_id = verified_token.token_id().to_string();
    let manifest_sha256 = verified_token.manifest_sha256().to_string();
    let lock_mode = verified_token.lock_mode();
    let operation = verified_token.operation().to_string();
    let (action, target_entry_id) = match verified_token.startup_manifest() {
        Ok(m) => (m.action, m.entry_id.clone()),
        Err(guard_err) => return wrap_guard_error(request_id, started, guard_err),
    };

    let (exec, resolved_sandbox_active) =
        match run_startup_apply_with_verified_token(runtime, &engine, verified_token) {
            Ok(pair) => pair,
            Err(guard_err) => {
                let _ = engine.audit().append_entry(NewAuditRecord {
                    timestamp_epoch_ms: current_epoch_ms(),
                    request_id: request_id.clone(),
                    operation,
                    lock_mode,
                    custom_clean_roots_active: sandbox_active,
                    token_id: Some(token_id),
                    manifest_sha256: Some(manifest_sha256),
                    target_id: Some(target_entry_id),
                    backup_id: None,
                    targets_attempted: 1,
                    targets_deleted: 0,
                    targets_skipped: 0,
                    bytes_reclaimed: 0,
                    status: AuditOutcomeStatus::Failed,
                });
                return wrap_guard_error(request_id, started, guard_err);
            }
        };

    let audit_entry = match engine.audit().append_entry(NewAuditRecord {
        timestamp_epoch_ms: current_epoch_ms(),
        request_id: request_id.clone(),
        operation,
        lock_mode,
        custom_clean_roots_active: resolved_sandbox_active,
        token_id: Some(token_id.clone()),
        manifest_sha256: Some(manifest_sha256.clone()),
        target_id: Some(exec.entry_id.clone()),
        backup_id: Some(exec.backup_id.clone()),
        targets_attempted: 1,
        targets_deleted: 1,
        targets_skipped: 0,
        bytes_reclaimed: 0,
        status: AuditOutcomeStatus::Applied,
    }) {
        Ok(entry) => entry,
        Err(audit_err) => return wrap_guard_error(request_id, started, audit_err),
    };

    let report = StartupApplyReport {
        action,
        lock_mode: lock_mode.as_str().to_string(),
        sandbox_active: resolved_sandbox_active,
        token_id,
        manifest_sha256,
        entry_id: exec.entry_id,
        name: exec.name,
        location: exec.location,
        previous_state: exec.previous_state,
        resulting_state: exec.resulting_state,
        backup_id: exec.backup_id,
        backup_path: exec.backup_path,
        backup_verified: true,
        post_check_verified: exec.post_check_verified,
        status: "applied".to_string(),
        audit_sequence: audit_entry.sequence,
        audit_entry_hash: audit_entry.entry_hash,
    };

    let result = serde_json::to_value(report).map_err(serialization_err);
    wrap_core_result(request_id, started, result)
}

fn handle_tuning_apply(
    runtime: &dyn PlatformRuntime,
    request_id: String,
    args: TuningApplyArgs,
    started: Instant,
) -> (ResponseEnvelope, ExitCode) {
    let keystore = default_keystore(runtime);
    let engine = build_guard_engine(runtime, &keystore);
    let policy = match engine.deny_zone_policy_strict() {
        Ok(pol) => pol,
        Err(guard_err) => {
            engine.record_denied_attempt(
                &request_id,
                "tuning.apply",
                None,
                Some(args.manifest_sha256),
            );
            return wrap_guard_error(request_id, started, guard_err);
        }
    };

    let sandbox_active = match resolve_custom_tuning_dir(runtime, &policy) {
        Ok(opt) => opt.is_some(),
        Err(guard_err) => return wrap_guard_error(request_id, started, guard_err),
    };

    let verified_token = match engine.verify_and_mint_tuning_execution_token(
        &args.approval_token,
        &args.manifest_sha256,
        args.confirm,
        sandbox_active,
    ) {
        Ok(tok) => tok,
        Err(guard_err) => {
            let code = ProtocolErrorCode::from(&guard_err);
            if !matches!(
                code,
                ProtocolErrorCode::AuditChainCorrupted | ProtocolErrorCode::AuditWriteFailed
            ) {
                engine.record_denied_attempt(
                    &request_id,
                    "tuning.apply",
                    None,
                    Some(args.manifest_sha256),
                );
            }
            return wrap_guard_error(request_id, started, guard_err);
        }
    };

    let token_id = verified_token.token_id().to_string();
    let manifest_sha256 = verified_token.manifest_sha256().to_string();
    let lock_mode = verified_token.lock_mode();
    let operation = verified_token.operation().to_string();
    let (action, target_lever_id) = match verified_token.tuning_manifest() {
        Ok(m) => (m.action, m.lever_id.clone()),
        Err(guard_err) => return wrap_guard_error(request_id, started, guard_err),
    };

    let (exec, resolved_sandbox_active) =
        match run_tuning_apply_with_verified_token(runtime, &engine, verified_token) {
            Ok(pair) => pair,
            Err(guard_err) => {
                let _ = engine.audit().append_entry(NewAuditRecord {
                    timestamp_epoch_ms: current_epoch_ms(),
                    request_id: request_id.clone(),
                    operation,
                    lock_mode,
                    custom_clean_roots_active: sandbox_active,
                    token_id: Some(token_id),
                    manifest_sha256: Some(manifest_sha256),
                    target_id: Some(target_lever_id),
                    backup_id: None,
                    targets_attempted: 1,
                    targets_deleted: 0,
                    targets_skipped: 0,
                    bytes_reclaimed: 0,
                    status: AuditOutcomeStatus::Failed,
                });
                return wrap_guard_error(request_id, started, guard_err);
            }
        };

    let audit_entry = match engine.audit().append_entry(NewAuditRecord {
        timestamp_epoch_ms: current_epoch_ms(),
        request_id: request_id.clone(),
        operation,
        lock_mode,
        custom_clean_roots_active: resolved_sandbox_active,
        token_id: Some(token_id.clone()),
        manifest_sha256: Some(manifest_sha256.clone()),
        target_id: Some(exec.lever_id.clone()),
        backup_id: Some(exec.backup_id.clone()),
        targets_attempted: 1,
        targets_deleted: 1,
        targets_skipped: 0,
        bytes_reclaimed: 0,
        status: AuditOutcomeStatus::Applied,
    }) {
        Ok(entry) => entry,
        Err(audit_err) => return wrap_guard_error(request_id, started, audit_err),
    };

    let report = TuningApplyReport {
        action,
        lock_mode: lock_mode.as_str().to_string(),
        sandbox_active: resolved_sandbox_active,
        token_id,
        manifest_sha256,
        lever_id: exec.lever_id,
        kind: exec.kind,
        backend: exec.backend,
        previous_value_id: exec.previous_value_id,
        resulting_value_id: exec.resulting_value_id,
        resulting_label: exec.resulting_label,
        backup_id: exec.backup_id,
        backup_path: exec.backup_path,
        backup_verified: true,
        post_check_verified: exec.post_check_verified,
        status: "applied".to_string(),
        audit_sequence: audit_entry.sequence,
        audit_entry_hash: audit_entry.entry_hash,
    };

    let result = serde_json::to_value(report).map_err(serialization_err);
    wrap_core_result(request_id, started, result)
}

#[cfg(feature = "yara-scan")]
fn handle_security_rules_verify(
    runtime: &dyn PlatformRuntime,
    request_id: String,
    query: RulesVerifyQuery,
    started: Instant,
) -> (ResponseEnvelope, ExitCode) {
    let rules_path = query
        .rules_dir
        .as_deref()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| runtime.guard_data_dir().join("rules"));
    let result = sysdoc_scanner::verify_and_compile_rule_pack(&rules_path, runtime)
        .and_then(|(rep, _pack)| serde_json::to_value(rep).map_err(serialization_err));
    wrap_core_result(request_id, started, result)
}

#[cfg(not(feature = "yara-scan"))]
fn handle_security_rules_verify(
    _runtime: &dyn PlatformRuntime,
    request_id: String,
    _query: RulesVerifyQuery,
    started: Instant,
) -> (ResponseEnvelope, ExitCode) {
    let duration_ms = started.elapsed().as_millis() as u64;
    (
        ResponseEnvelope::error(
            Some(request_id),
            duration_ms,
            ProtocolErrorCode::UnsupportedFeature,
            "sysdoc-cli was compiled without the 'yara-scan' feature; security.rules.verify is unavailable",
            None,
            false,
        ),
        ExitCode::ExecutionError,
    )
}

#[cfg(feature = "yara-scan")]
fn handle_security_scan(
    runtime: &dyn PlatformRuntime,
    request_id: String,
    query: SecurityScanQuery,
    started: Instant,
    scanner_session: Option<&ScannerSession>,
) -> (ResponseEnvelope, ExitCode) {
    let rules_path = query
        .rules_dir
        .as_deref()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| runtime.guard_data_dir().join("rules"));

    let result = sysdoc_platform::resolve_scan_scope_targets(runtime, &query).and_then(
        |(target_paths, scope_notes)| {
            sysdoc_scanner::execute_bounded_scan(
                &rules_path,
                &target_paths,
                scope_notes,
                runtime,
                &query,
                scanner_session.map(|s| &s.warm_cache),
            )
        },
    )
    .and_then(|rep| serde_json::to_value(rep).map_err(serialization_err));
    wrap_core_result(request_id, started, result)
}

#[cfg(not(feature = "yara-scan"))]
fn handle_security_scan(
    _runtime: &dyn PlatformRuntime,
    request_id: String,
    _query: SecurityScanQuery,
    started: Instant,
    _scanner_session: Option<&ScannerSession>,
) -> (ResponseEnvelope, ExitCode) {
    let duration_ms = started.elapsed().as_millis() as u64;
    (
        ResponseEnvelope::error(
            Some(request_id),
            duration_ms,
            ProtocolErrorCode::UnsupportedFeature,
            "sysdoc-cli was compiled without the 'yara-scan' feature; security.scan is unavailable",
            None,
            false,
        ),
        ExitCode::ExecutionError,
    )
}

fn handle_quarantine_apply(
    runtime: &dyn PlatformRuntime,
    request_id: String,
    args: QuarantineApplyArgs,
    started: Instant,
) -> (ResponseEnvelope, ExitCode) {
    let keystore = default_keystore(runtime);
    let engine = build_guard_engine(runtime, &keystore);

    let verified_token = match engine.verify_and_mint_quarantine_execution_token(
        &args.approval_token,
        &args.manifest_sha256,
        args.confirm,
    ) {
        Ok(tok) => tok,
        Err(guard_err) => {
            let code = ProtocolErrorCode::from(&guard_err);
            if !matches!(
                code,
                ProtocolErrorCode::AuditChainCorrupted | ProtocolErrorCode::AuditWriteFailed
            ) {
                engine.record_denied_attempt(
                    &request_id,
                    "quarantine.apply",
                    None,
                    Some(args.manifest_sha256),
                );
            }
            return wrap_guard_error(request_id, started, guard_err);
        }
    };

    let token_id = verified_token.token_id().to_string();
    let manifest_sha256 = verified_token.manifest_sha256().to_string();
    let lock_mode = verified_token.lock_mode();
    let operation = verified_token.operation().to_string();
    let (action, target_path_hint, qid_hint) = match verified_token.quarantine_manifest() {
        Ok(m) => (m.action, m.target_path.clone(), m.quarantine_id.clone()),
        Err(guard_err) => return wrap_guard_error(request_id, started, guard_err),
    };

    let exec = match run_quarantine_apply_with_verified_token(runtime, &keystore, verified_token) {
        Ok(res) => res,
        Err(guard_err) => {
            let _ = engine.audit().append_entry(NewAuditRecord {
                timestamp_epoch_ms: current_epoch_ms(),
                request_id: request_id.clone(),
                operation,
                lock_mode,
                custom_clean_roots_active: false,
                token_id: Some(token_id),
                manifest_sha256: Some(manifest_sha256),
                target_id: Some(target_path_hint),
                backup_id: qid_hint,
                targets_attempted: 1,
                targets_deleted: 0,
                targets_skipped: 0,
                bytes_reclaimed: 0,
                status: AuditOutcomeStatus::Failed,
            });
            return wrap_guard_error(request_id, started, guard_err);
        }
    };

    let (targets_deleted, bytes_reclaimed) = if action == QuarantineAction::Purge {
        (1, exec.file_size_bytes)
    } else {
        (0, 0)
    };

    let audit_entry = match engine.audit().append_entry(NewAuditRecord {
        timestamp_epoch_ms: current_epoch_ms(),
        request_id: request_id.clone(),
        operation,
        lock_mode,
        custom_clean_roots_active: false,
        token_id: Some(token_id.clone()),
        manifest_sha256: Some(manifest_sha256.clone()),
        target_id: Some(exec.original_path.clone()),
        backup_id: Some(exec.quarantine_id.clone()),
        targets_attempted: 1,
        targets_deleted,
        targets_skipped: 0,
        bytes_reclaimed,
        status: AuditOutcomeStatus::Applied,
    }) {
        Ok(entry) => entry,
        Err(audit_err) => return wrap_guard_error(request_id, started, audit_err),
    };

    let report = QuarantineApplyReport {
        action,
        lock_mode: lock_mode.as_str().to_string(),
        token_id,
        manifest_sha256,
        quarantine_id: exec.quarantine_id,
        original_path: exec.original_path,
        vault_path: exec.vault_path,
        content_sha256: exec.content_sha256,
        file_size_bytes: exec.file_size_bytes,
        finding_id: exec.finding_id,
        vault_verified: exec.vault_verified,
        post_check_verified: exec.post_check_verified,
        status: "applied".to_string(),
        audit_sequence: audit_entry.sequence,
        audit_entry_hash: audit_entry.entry_hash,
    };

    let result = serde_json::to_value(report).map_err(serialization_err);
    wrap_core_result(request_id, started, result)
}

fn wrap_core_result(
    request_id: String,
    started: Instant,
    result: Result<serde_json::Value, CoreError>,
) -> (ResponseEnvelope, ExitCode) {
    let duration_ms = started.elapsed().as_millis() as u64;
    match result {
        Ok(data) => (
            ResponseEnvelope::success(request_id, duration_ms, data),
            ExitCode::Ok,
        ),
        Err(CoreError::InvalidQuery(msg)) => (
            ResponseEnvelope::error(
                Some(request_id),
                duration_ms,
                ProtocolErrorCode::InvalidArguments,
                msg,
                None,
                false,
            ),
            ExitCode::InvalidArguments,
        ),
        Err(CoreError::UnsafePath(msg)) => (
            ResponseEnvelope::error(
                Some(request_id),
                duration_ms,
                ProtocolErrorCode::UnsafeTarget,
                msg,
                None,
                false,
            ),
            ExitCode::PolicyDenied,
        ),
        Err(CoreError::ProviderFailure(msg)) => (
            ResponseEnvelope::error(
                Some(request_id),
                duration_ms,
                ProtocolErrorCode::ProviderError,
                msg,
                None,
                true,
            ),
            ExitCode::ExecutionError,
        ),
    }
}

fn wrap_guard_error(
    request_id: String,
    started: Instant,
    err: GuardError,
) -> (ResponseEnvelope, ExitCode) {
    let duration_ms = started.elapsed().as_millis() as u64;
    let code = ProtocolErrorCode::from(&err);
    let exit_code = code.exit_code();
    (
        ResponseEnvelope::error(
            Some(request_id),
            duration_ms,
            code,
            err.to_string(),
            None,
            false,
        ),
        exit_code,
    )
}

fn serialization_err(err: serde_json::Error) -> CoreError {
    CoreError::ProviderFailure(format!("failed to serialize response data: {err}"))
}

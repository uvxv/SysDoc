//! Strict Protocol v1 request parsing and validation.
#![allow(clippy::result_large_err)]

use std::collections::BTreeSet;

use serde_json::Value;
use thiserror::Error;

use crate::commands::{
    AuditListArgs, AuditVerifyArgs, CapabilitiesArgs, GuardStatusArgs, HardwareInventoryArgs,
    HardwarePowerStateArgs, HardwareSensorsArgs, LogsRecentArgs, NetworkConnectionsArgs,
    NetworkInterfacesArgs, PackagesListArgs, QuarantineApplyArgs, QuarantineListArgs,
    QuarantinePreviewArgs, SecurityPostureArgs, SecurityRulesVerifyArgs, SecurityScanArgs,
    ServicesListArgs, SessionShutdownArgs, StartupApplyArgs, StartupBackupsArgs, StartupListArgs,
    StartupPreviewArgs, StorageAnalyzeArgs, StorageApplyArgs, StoragePreviewArgs, StorageTreeArgs,
    SystemInfoArgs, SystemProcessesArgs, TasksListArgs, TuningApplyArgs, TuningBackupsArgs,
    TuningListArgs, TuningPreviewArgs, ValidatedCommand, ValidatedRequest, ALL_SUPPORTED_COMMANDS,
};
use crate::envelope::{MAX_REQUEST_BYTES, MAX_REQUEST_ID_CHARS, PROTOCOL_VERSION};
use crate::exit_codes::ProtocolErrorCode;
use sysdoc_core::{
    validate_audit_list_limit, validate_logs_recent_query, validate_network_connections_query,
    validate_packages_list_query, validate_process_query, validate_quarantine_list_query,
    validate_quarantine_preview_query, validate_rules_verify_query, validate_security_scan_query,
    validate_services_list_query, validate_startup_backups_query, validate_startup_preview_query,
    validate_storage_analyze_query, validate_storage_preview_query, validate_storage_tree_query,
    validate_tasks_list_query, validate_tuning_backups_query, validate_tuning_preview_query,
    LogSeverityFilter, LogsRecentQuery, NetworkConnectionsQuery, PackagesListQuery, ProcessQuery,
    QuarantineListQuery, QuarantinePreviewQuery, RulesVerifyQuery, SecurityPostureQuery,
    SecurityScanQuery, ServicesListQuery, SocketProtocol, StartupBackupsQuery, StartupListQuery,
    StartupPreviewQuery, StartupScope, StartupState, StorageAnalyzeQuery, StoragePreviewQuery,
    StorageTreeQuery, TasksListQuery, TuningBackupsQuery, TuningPreviewQuery,
};

/// Structured validation failure preserving best-effort `request_id` correlation.
#[derive(Debug, Error, Clone, PartialEq)]
#[error("{message}")]
pub struct ValidationError {
    pub code: ProtocolErrorCode,
    pub message: String,
    pub request_id: Option<String>,
    pub details: Option<Value>,
}

impl ValidationError {
    fn new(
        code: ProtocolErrorCode,
        message: impl Into<String>,
        request_id: Option<String>,
        details: Option<Value>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            request_id,
            details,
        }
    }
}

/// Parses and strictly validates raw request bytes into a `ValidatedRequest`.
pub fn parse_and_validate_bytes(raw_bytes: &[u8]) -> Result<ValidatedRequest, ValidationError> {
    if raw_bytes.len() > MAX_REQUEST_BYTES {
        return Err(ValidationError::new(
            ProtocolErrorCode::PayloadTooLarge,
            format!(
                "Request payload exceeds maximum size of {MAX_REQUEST_BYTES} bytes (received {} bytes)",
                raw_bytes.len()
            ),
            None,
            Some(serde_json::json!({
                "max_bytes": MAX_REQUEST_BYTES,
                "received_bytes": raw_bytes.len()
            })),
        ));
    }

    let raw_str = std::str::from_utf8(raw_bytes).map_err(|err| {
        ValidationError::new(
            ProtocolErrorCode::MalformedJson,
            format!("Request payload is not valid UTF-8: {err}"),
            None,
            None,
        )
    })?;

    parse_and_validate_str(raw_str)
}

/// Parses and strictly validates a UTF-8 request string into a `ValidatedRequest`.
pub fn parse_and_validate_str(raw: &str) -> Result<ValidatedRequest, ValidationError> {
    if raw.len() > MAX_REQUEST_BYTES {
        return Err(ValidationError::new(
            ProtocolErrorCode::PayloadTooLarge,
            format!(
                "Request payload exceeds maximum size of {MAX_REQUEST_BYTES} bytes (received {} bytes)",
                raw.len()
            ),
            None,
            Some(serde_json::json!({
                "max_bytes": MAX_REQUEST_BYTES,
                "received_bytes": raw.len()
            })),
        ));
    }

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ValidationError::new(
            ProtocolErrorCode::InvalidRequest,
            "Request payload is empty; expected a Protocol v1 JSON object",
            None,
            None,
        ));
    }

    let root: Value = serde_json::from_str(trimmed).map_err(|err| {
        ValidationError::new(
            ProtocolErrorCode::MalformedJson,
            format!("Malformed JSON request: {err}"),
            None,
            None,
        )
    })?;

    let obj = root.as_object().ok_or_else(|| {
        ValidationError::new(
            ProtocolErrorCode::InvalidRequest,
            "Request envelope must be a JSON object",
            None,
            None,
        )
    })?;

    let best_effort_id = extract_valid_request_id(obj.get("request_id"));

    let allowed_keys: BTreeSet<&str> = ["protocol_version", "request_id", "command", "arguments"]
        .into_iter()
        .collect();
    for key in obj.keys() {
        if !allowed_keys.contains(key.as_str()) {
            return Err(ValidationError::new(
                ProtocolErrorCode::InvalidRequest,
                format!("Unknown request envelope field '{key}'"),
                best_effort_id,
                Some(serde_json::json!({ "unknown_field": key })),
            ));
        }
    }

    validate_protocol_version(obj.get("protocol_version"), &best_effort_id)?;

    let request_id = best_effort_id.ok_or_else(|| {
        ValidationError::new(
            ProtocolErrorCode::InvalidRequest,
            format!(
                "Field 'request_id' is required and must be a non-empty string (max {MAX_REQUEST_ID_CHARS} characters)"
            ),
            None,
            None,
        )
    })?;

    let command_name = obj
        .get("command")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ValidationError::new(
                ProtocolErrorCode::InvalidRequest,
                "Field 'command' is required and must be a non-empty string",
                Some(request_id.clone()),
                None,
            )
        })?;

    let args_value = match obj.get("arguments") {
        None => Value::Object(serde_json::Map::new()),
        Some(v) if v.is_object() => v.clone(),
        Some(_) => {
            return Err(ValidationError::new(
                ProtocolErrorCode::InvalidArguments,
                "Field 'arguments' must be a JSON object when provided",
                Some(request_id),
                Some(serde_json::json!({ "command": command_name })),
            ));
        }
    };

    let command = validate_command_and_args(command_name, args_value, &request_id)?;

    Ok(ValidatedRequest {
        request_id,
        command,
    })
}

fn validate_protocol_version(
    version_value: Option<&Value>,
    best_effort_id: &Option<String>,
) -> Result<(), ValidationError> {
    let version = match version_value {
        None => {
            return Err(ValidationError::new(
                ProtocolErrorCode::InvalidRequest,
                "Field 'protocol_version' is required",
                best_effort_id.clone(),
                None,
            ));
        }
        Some(v) => v.as_u64().ok_or_else(|| {
            ValidationError::new(
                ProtocolErrorCode::InvalidRequest,
                "Field 'protocol_version' must be a positive integer",
                best_effort_id.clone(),
                None,
            )
        })?,
    };

    if version != u64::from(PROTOCOL_VERSION) {
        return Err(ValidationError::new(
            ProtocolErrorCode::UnsupportedProtocolVersion,
            format!(
                "Unsupported protocol_version {version}; only protocol_version {PROTOCOL_VERSION} is supported"
            ),
            best_effort_id.clone(),
            Some(serde_json::json!({
                "requested_version": version,
                "supported_versions": [PROTOCOL_VERSION]
            })),
        ));
    }

    Ok(())
}

fn validate_command_and_args(
    command_name: &str,
    args_value: Value,
    request_id: &str,
) -> Result<ValidatedCommand, ValidationError> {
    match command_name {
        "capabilities" => {
            let parsed: CapabilitiesArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::Capabilities(parsed))
        }
        "system.info" => {
            let parsed: SystemInfoArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::SystemInfo(parsed.into()))
        }
        "system.processes" => {
            let parsed: SystemProcessesArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            let query: ProcessQuery = parsed.into();
            validate_process_query(&query)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::SystemProcesses(query))
        }
        "guard.status" => {
            let parsed: GuardStatusArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::GuardStatus(parsed))
        }
        "audit.verify" => {
            let parsed: AuditVerifyArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::AuditVerify(parsed))
        }
        "audit.list" => {
            let parsed: AuditListArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            validate_audit_list_limit(parsed.limit)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::AuditList(parsed))
        }
        "storage.analyze" => {
            let parsed: StorageAnalyzeArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            let query: StorageAnalyzeQuery = parsed.into();
            validate_storage_analyze_query(&query)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::StorageAnalyze(query))
        }
        "storage.preview" => {
            let parsed: StoragePreviewArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            let query: StoragePreviewQuery = parsed.into();
            validate_storage_preview_query(&query)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::StoragePreview(query))
        }
        "storage.apply" => {
            let parsed: StorageApplyArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            if parsed.approval_token.trim().is_empty() {
                return Err(invalid_args_err(
                    command_name,
                    request_id,
                    "approval_token must be non-empty".to_string(),
                ));
            }
            if parsed.manifest_sha256.trim().is_empty() {
                return Err(invalid_args_err(
                    command_name,
                    request_id,
                    "manifest_sha256 must be non-empty".to_string(),
                ));
            }
            Ok(ValidatedCommand::StorageApply(parsed))
        }
        "session.shutdown" => {
            let parsed: SessionShutdownArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::SessionShutdown(parsed))
        }
        "startup.list" => {
            let parsed: StartupListArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            let scope = match parsed
                .scope
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
            {
                None => None,
                Some(s) if s == "all" => None,
                Some(s) if s == "user" => Some(StartupScope::User),
                Some(s) if s == "system" => Some(StartupScope::System),
                Some(other) => {
                    return Err(invalid_args_err(
                        command_name,
                        request_id,
                        format!("scope must be 'user', 'system', or 'all', got '{other}'"),
                    ));
                }
            };
            let state = match parsed
                .state
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
            {
                None => None,
                Some(s) if s == "all" => None,
                Some(s) if s == "enabled" => Some(StartupState::Enabled),
                Some(s) if s == "disabled" => Some(StartupState::Disabled),
                Some(s) if s == "unknown" => Some(StartupState::Unknown),
                Some(other) => {
                    return Err(invalid_args_err(
                        command_name,
                        request_id,
                        format!(
                            "state must be 'enabled', 'disabled', 'unknown', or 'all', got '{other}'"
                        ),
                    ));
                }
            };
            Ok(ValidatedCommand::StartupList(StartupListQuery {
                scope,
                state,
                modifiable_only: parsed.modifiable_only,
            }))
        }
        "startup.preview" => {
            let parsed: StartupPreviewArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            let query: StartupPreviewQuery = parsed.into();
            validate_startup_preview_query(&query)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::StartupPreview(query))
        }
        "startup.apply" => {
            let parsed: StartupApplyArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            if parsed.approval_token.trim().is_empty() {
                return Err(invalid_args_err(
                    command_name,
                    request_id,
                    "approval_token must be non-empty".to_string(),
                ));
            }
            if parsed.manifest_sha256.trim().is_empty() {
                return Err(invalid_args_err(
                    command_name,
                    request_id,
                    "manifest_sha256 must be non-empty".to_string(),
                ));
            }
            Ok(ValidatedCommand::StartupApply(parsed))
        }
        "startup.backups" => {
            let parsed: StartupBackupsArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            let query: StartupBackupsQuery = parsed.into();
            validate_startup_backups_query(&query)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::StartupBackups(query))
        }
        "storage.tree" => {
            let parsed: StorageTreeArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            let query: StorageTreeQuery = parsed.into();
            validate_storage_tree_query(&query)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::StorageTree(query))
        }
        "hardware.inventory" => {
            let parsed: HardwareInventoryArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::HardwareInventory(parsed))
        }
        "hardware.sensors" => {
            let parsed: HardwareSensorsArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::HardwareSensors(parsed))
        }
        "hardware.power_state" => {
            let parsed: HardwarePowerStateArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::HardwarePowerState(parsed))
        }
        "network.interfaces" => {
            let parsed: NetworkInterfacesArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::NetworkInterfaces(parsed))
        }
        "network.connections" => {
            let parsed: NetworkConnectionsArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            let protocol = match parsed
                .protocol
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
            {
                None => None,
                Some(s) if s == "all" => None,
                Some(s) if s == "tcp" => Some(SocketProtocol::Tcp),
                Some(s) if s == "udp" => Some(SocketProtocol::Udp),
                Some(other) => {
                    return Err(invalid_args_err(
                        command_name,
                        request_id,
                        format!("protocol must be 'tcp', 'udp', or 'all', got '{other}'"),
                    ));
                }
            };
            let query = NetworkConnectionsQuery {
                protocol,
                listening_only: parsed.listening_only,
                port: parsed.port,
                pid: parsed.pid,
                limit: parsed.limit,
            };
            validate_network_connections_query(&query)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::NetworkConnections(query))
        }
        "logs.recent" => {
            let parsed: LogsRecentArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            let severity = match parsed.severity.as_deref() {
                None => LogSeverityFilter::Error,
                Some(raw) => LogSeverityFilter::from_filter_str(raw).ok_or_else(|| {
                    invalid_args_err(
                        command_name,
                        request_id,
                        format!(
                            "severity must be 'critical', 'error', 'warning', or 'all', got '{raw}'"
                        ),
                    )
                })?,
            };
            let query = LogsRecentQuery {
                limit: parsed.limit,
                since_hours: parsed.since_hours,
                severity,
                include_crash_dumps: parsed.include_crash_dumps,
            };
            validate_logs_recent_query(&query)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::LogsRecent(query))
        }
        "tuning.list" => {
            let parsed: TuningListArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::TuningList(parsed))
        }
        "tuning.preview" => {
            let parsed: TuningPreviewArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            let query: TuningPreviewQuery = parsed.into();
            validate_tuning_preview_query(&query)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::TuningPreview(query))
        }
        "tuning.apply" => {
            let parsed: TuningApplyArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            if parsed.approval_token.trim().is_empty() {
                return Err(invalid_args_err(
                    command_name,
                    request_id,
                    "approval_token must be non-empty".to_string(),
                ));
            }
            if parsed.manifest_sha256.trim().is_empty() {
                return Err(invalid_args_err(
                    command_name,
                    request_id,
                    "manifest_sha256 must be non-empty".to_string(),
                ));
            }
            Ok(ValidatedCommand::TuningApply(parsed))
        }
        "tuning.backups" => {
            let parsed: TuningBackupsArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            let query: TuningBackupsQuery = parsed.into();
            validate_tuning_backups_query(&query)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::TuningBackups(query))
        }
        "services.list" => {
            let parsed: ServicesListArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            let query: ServicesListQuery = parsed.into();
            validate_services_list_query(&query)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::ServicesList(query))
        }
        "tasks.list" => {
            let parsed: TasksListArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            let query: TasksListQuery = parsed.into();
            validate_tasks_list_query(&query)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::TasksList(query))
        }
        "packages.list" => {
            let parsed: PackagesListArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            let query: PackagesListQuery = parsed.into();
            validate_packages_list_query(&query)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::PackagesList(query))
        }
        "security.posture" => {
            let parsed: SecurityPostureArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            let query: SecurityPostureQuery = parsed.into();
            Ok(ValidatedCommand::SecurityPosture(query))
        }
        "security.rules.verify" => {
            let parsed: SecurityRulesVerifyArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            let query: RulesVerifyQuery = parsed.into();
            validate_rules_verify_query(&query)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::SecurityRulesVerify(query))
        }
        "security.scan" => {
            let parsed: SecurityScanArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            let query: SecurityScanQuery = parsed.into();
            validate_security_scan_query(&query)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::SecurityScan(query))
        }
        "quarantine.list" => {
            let parsed: QuarantineListArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            let query: QuarantineListQuery = parsed.into();
            validate_quarantine_list_query(&query)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::QuarantineList(query))
        }
        "quarantine.preview" => {
            let parsed: QuarantinePreviewArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            let query: QuarantinePreviewQuery = parsed.into();
            validate_quarantine_preview_query(&query)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            Ok(ValidatedCommand::QuarantinePreview(query))
        }
        "quarantine.apply" => {
            let parsed: QuarantineApplyArgs = serde_json::from_value(args_value)
                .map_err(|err| invalid_args_err(command_name, request_id, err.to_string()))?;
            if parsed.approval_token.trim().is_empty() {
                return Err(invalid_args_err(
                    command_name,
                    request_id,
                    "approval_token must be non-empty".to_string(),
                ));
            }
            if parsed.manifest_sha256.trim().is_empty() {
                return Err(invalid_args_err(
                    command_name,
                    request_id,
                    "manifest_sha256 must be non-empty".to_string(),
                ));
            }
            Ok(ValidatedCommand::QuarantineApply(parsed))
        }
        unknown => Err(ValidationError::new(
            ProtocolErrorCode::UnknownCommand,
            format!("Unknown protocol command '{unknown}'"),
            Some(request_id.to_string()),
            Some(serde_json::json!({
                "command": unknown,
                "supported_commands": ALL_SUPPORTED_COMMANDS
            })),
        )),
    }
}

fn invalid_args_err(command_name: &str, request_id: &str, detail: String) -> ValidationError {
    ValidationError::new(
        ProtocolErrorCode::InvalidArguments,
        format!("Invalid arguments for command '{command_name}': {detail}"),
        Some(request_id.to_string()),
        Some(serde_json::json!({ "command": command_name })),
    )
}

fn extract_valid_request_id(val: Option<&Value>) -> Option<String> {
    let raw = val?.as_str()?.trim();
    if raw.is_empty() || raw.chars().count() > MAX_REQUEST_ID_CHARS {
        return None;
    }
    Some(raw.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{ResponseEnvelope, ResponseStatus};
    use crate::exit_codes::ExitCode;

    #[test]
    fn validates_canonical_request_and_defaults() {
        let raw = r#"{"protocol_version":1,"request_id":"req-1","command":"system.info"}"#;
        let req = parse_and_validate_str(raw).expect("valid request");
        assert_eq!(req.request_id, "req-1");
        assert!(matches!(req.command, ValidatedCommand::SystemInfo(_)));
    }

    #[test]
    fn rejects_oversized_payload_explicitly() {
        let oversized = vec![b'a'; MAX_REQUEST_BYTES + 1];
        let err = parse_and_validate_bytes(&oversized).expect_err("must reject > 1 MiB");
        assert_eq!(err.code, ProtocolErrorCode::PayloadTooLarge);
        assert_eq!(err.code.exit_code(), ExitCode::ProtocolParseError);
    }

    #[test]
    fn rejects_unsupported_version_with_exit_code_4_and_preserves_request_id() {
        let raw = r#"{"protocol_version":2,"request_id":"req-v2","command":"system.info","arguments":{}}"#;
        let err = parse_and_validate_str(raw).expect_err("v2 must be rejected");
        assert_eq!(err.code, ProtocolErrorCode::UnsupportedProtocolVersion);
        assert_eq!(err.code.exit_code(), ExitCode::UnsupportedVersion);
        assert_eq!(err.request_id.as_deref(), Some("req-v2"));
    }

    #[test]
    fn rejects_unknown_command_with_exit_code_5() {
        let raw = r#"{"protocol_version":1,"request_id":"req-3","command":"cleanup.temp","arguments":{}}"#;
        let err = parse_and_validate_str(raw).expect_err("unknown command must be rejected");
        assert_eq!(err.code, ProtocolErrorCode::UnknownCommand);
        assert_eq!(err.code.exit_code(), ExitCode::UnknownCommand);
    }

    #[test]
    fn rejects_unknown_arguments_and_out_of_bounds_limit_with_exit_code_6() {
        let unknown_arg = r#"{"protocol_version":1,"request_id":"req-4","command":"capabilities","arguments":{"extra":true}}"#;
        let err1 = parse_and_validate_str(unknown_arg).expect_err("unknown arg rejected");
        assert_eq!(err1.code, ProtocolErrorCode::InvalidArguments);
        assert_eq!(err1.code.exit_code(), ExitCode::InvalidArguments);

        let bad_limit = r#"{"protocol_version":1,"request_id":"req-5","command":"system.processes","arguments":{"limit":1001}}"#;
        let err2 = parse_and_validate_str(bad_limit).expect_err("limit > 1000 rejected");
        assert_eq!(err2.code, ProtocolErrorCode::InvalidArguments);
        assert_eq!(err2.code.exit_code(), ExitCode::InvalidArguments);
    }

    #[test]
    fn response_envelope_uses_status_string_and_never_ok_field() {
        let success =
            ResponseEnvelope::success("req-ok".to_string(), 12, serde_json::json!({"disks": []}));
        let serialized = serde_json::to_value(&success).expect("serialize success");
        assert_eq!(
            serialized.get("status").and_then(Value::as_str),
            Some("success")
        );
        assert!(serialized.get("ok").is_none());
        assert_eq!(success.status, ResponseStatus::Success);

        let failure = ResponseEnvelope::error(
            Some("req-err".to_string()),
            1,
            ProtocolErrorCode::InvalidArguments,
            "bad arg",
            None,
            false,
        );
        let err_val = serde_json::to_value(&failure).expect("serialize error");
        assert_eq!(err_val.get("status").and_then(Value::as_str), Some("error"));
        assert!(err_val.get("ok").is_none());
    }

    #[test]
    fn preserves_unicode_in_process_name_filter() {
        let raw = r#"{"protocol_version":1,"request_id":"req-u","command":"system.processes","arguments":{"name_contains":"日本語プロセス"}}"#;
        let req = parse_and_validate_str(raw).expect("unicode name filter should parse");
        match req.command {
            ValidatedCommand::SystemProcesses(q) => {
                assert_eq!(q.name_contains.as_deref(), Some("日本語プロセス"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn validates_phase2_commands_and_guard_exit_codes() {
        let analyze = r#"{"protocol_version":1,"request_id":"sa-1","command":"storage.analyze","arguments":{"max_depth":2,"top_n":5}}"#;
        let parsed = parse_and_validate_str(analyze).expect("storage.analyze valid");
        assert!(matches!(
            parsed.command,
            ValidatedCommand::StorageAnalyze(_)
        ));

        let bad_preview = r#"{"protocol_version":1,"request_id":"sp-1","command":"storage.preview","arguments":{"categories":["invalid_cat"]}}"#;
        let err = parse_and_validate_str(bad_preview).expect_err("bad category must fail");
        assert_eq!(err.code, ProtocolErrorCode::InvalidArguments);
        assert_eq!(err.code.exit_code(), ExitCode::InvalidArguments);

        assert_eq!(
            ProtocolErrorCode::LockModeBlocked.exit_code(),
            ExitCode::PolicyDenied
        );
        assert_eq!(
            ProtocolErrorCode::TokenSignatureInvalid.exit_code(),
            ExitCode::TokenInvalid
        );
        assert_eq!(
            ProtocolErrorCode::AuditChainCorrupted.exit_code(),
            ExitCode::AuditError
        );
    }

    #[test]
    fn validates_phase3_session_process_filters_and_startup_commands() {
        let shutdown = r#"{"protocol_version":1,"request_id":"sh-1","command":"session.shutdown"}"#;
        let parsed_sh = parse_and_validate_str(shutdown).expect("session.shutdown valid");
        assert!(matches!(
            parsed_sh.command,
            ValidatedCommand::SessionShutdown(_)
        ));

        let proc_filters = r#"{"protocol_version":1,"request_id":"pf-1","command":"system.processes","arguments":{"limit":10,"status":"running","min_cpu_percent":2.5,"min_memory_bytes":4096}}"#;
        let parsed_pf = parse_and_validate_str(proc_filters).expect("phase3 process filters valid");
        match parsed_pf.command {
            ValidatedCommand::SystemProcesses(q) => {
                assert_eq!(q.status.as_deref(), Some("running"));
                assert_eq!(q.min_cpu_percent, Some(2.5));
                assert_eq!(q.min_memory_bytes, Some(4096));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let st_list = r#"{"protocol_version":1,"request_id":"sl-1","command":"startup.list","arguments":{"scope":"user","state":"enabled","modifiable_only":true}}"#;
        assert!(matches!(
            parse_and_validate_str(st_list)
                .expect("startup.list valid")
                .command,
            ValidatedCommand::StartupList(_)
        ));

        // startup.preview restore requires backup_id and forbids entry_id -> exit 6
        let bad_restore = r#"{"protocol_version":1,"request_id":"sr-bad","command":"startup.preview","arguments":{"action":"restore","entry_id":"st-123"}}"#;
        let err = parse_and_validate_str(bad_restore).expect_err("restore with entry_id must fail");
        assert_eq!(err.code, ProtocolErrorCode::InvalidArguments);
        assert_eq!(err.code.exit_code(), ExitCode::InvalidArguments);

        assert_eq!(
            ProtocolErrorCode::PolicyDenied.exit_code(),
            ExitCode::PolicyDenied
        );
    }

    #[test]
    fn validates_phase5a_telemetry_tree_and_network_commands() {
        assert_eq!(ALL_SUPPORTED_COMMANDS.len(), 34);

        for cmd in [
            "hardware.inventory",
            "hardware.sensors",
            "hardware.power_state",
            "network.interfaces",
        ] {
            let raw = format!(
                r#"{{"protocol_version":1,"request_id":"p5a-ok","command":"{cmd}","arguments":{{}}}}"#
            );
            assert!(parse_and_validate_str(&raw).is_ok());

            let bad_extra = format!(
                r#"{{"protocol_version":1,"request_id":"p5a-bad","command":"{cmd}","arguments":{{"bogus":1}}}}"#
            );
            let err = parse_and_validate_str(&bad_extra).expect_err("unknown arg must fail");
            assert_eq!(err.code, ProtocolErrorCode::InvalidArguments);
            assert_eq!(err.code.exit_code(), ExitCode::InvalidArguments);
        }

        let tree_ok = r#"{"protocol_version":1,"request_id":"st-1","command":"storage.tree","arguments":{"max_depth":3,"top_dirs":5,"top_files":5,"find_duplicates":true,"min_duplicate_bytes":128}}"#;
        match parse_and_validate_str(tree_ok)
            .expect("valid storage.tree")
            .command
        {
            ValidatedCommand::StorageTree(q) => {
                assert_eq!(q.max_depth, 3);
                assert!(q.find_duplicates);
                assert_eq!(q.min_duplicate_bytes, 128);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let tree_bad = r#"{"protocol_version":1,"request_id":"st-bad","command":"storage.tree","arguments":{"max_depth":99}}"#;
        assert_eq!(
            parse_and_validate_str(tree_bad)
                .expect_err("max_depth > 16")
                .code
                .exit_code(),
            ExitCode::InvalidArguments
        );

        let conn_ok = r#"{"protocol_version":1,"request_id":"nc-1","command":"network.connections","arguments":{"protocol":"tcp","listening_only":true,"port":8080,"limit":25}}"#;
        match parse_and_validate_str(conn_ok)
            .expect("valid network.connections")
            .command
        {
            ValidatedCommand::NetworkConnections(q) => {
                assert_eq!(q.protocol, Some(SocketProtocol::Tcp));
                assert!(q.listening_only);
                assert_eq!(q.port, Some(8080));
                assert_eq!(q.limit, 25);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        for conn_bad in [
            r#"{"protocol_version":1,"request_id":"nc-b1","command":"network.connections","arguments":{"protocol":"icmp"}}"#,
            r#"{"protocol_version":1,"request_id":"nc-b2","command":"network.connections","arguments":{"port":0}}"#,
            r#"{"protocol_version":1,"request_id":"nc-b3","command":"network.connections","arguments":{"limit":0}}"#,
        ] {
            let err = parse_and_validate_str(conn_bad).expect_err("invalid connection filter");
            assert_eq!(err.code, ProtocolErrorCode::InvalidArguments);
            assert_eq!(err.code.exit_code(), ExitCode::InvalidArguments);
        }

        let logs_ok = r#"{"protocol_version":1,"request_id":"lr-1","command":"logs.recent","arguments":{"limit":25,"since_hours":48,"severity":"warning","include_crash_dumps":false}}"#;
        match parse_and_validate_str(logs_ok)
            .expect("valid logs.recent")
            .command
        {
            ValidatedCommand::LogsRecent(q) => {
                assert_eq!(q.limit, 25);
                assert_eq!(q.since_hours, 48);
                assert_eq!(q.severity, LogSeverityFilter::Warning);
                assert!(!q.include_crash_dumps);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        for logs_bad in [
            r#"{"protocol_version":1,"request_id":"lr-b1","command":"logs.recent","arguments":{"limit":0}}"#,
            r#"{"protocol_version":1,"request_id":"lr-b2","command":"logs.recent","arguments":{"since_hours":721}}"#,
            r#"{"protocol_version":1,"request_id":"lr-b3","command":"logs.recent","arguments":{"severity":"trace"}}"#,
            r#"{"protocol_version":1,"request_id":"lr-b4","command":"logs.recent","arguments":{"extra":1}}"#,
        ] {
            let err = parse_and_validate_str(logs_bad).expect_err("invalid logs.recent filter");
            assert_eq!(err.code, ProtocolErrorCode::InvalidArguments);
            assert_eq!(err.code.exit_code(), ExitCode::InvalidArguments);
        }
    }

    #[test]
    fn validates_bloat_profiles_and_tuning_commands() {
        // 1. Bloat profiles in storage.analyze & storage.preview (Adjustment #1: dev-caches forbids root_path/path!)
        let bloat_ok = r#"{"protocol_version":1,"request_id":"bp-1","command":"storage.preview","arguments":{"profile":"dev-rust","root_path":"/tmp/ws"}}"#;
        assert!(matches!(
            parse_and_validate_str(bloat_ok)
                .expect("valid bloat preview")
                .command,
            ValidatedCommand::StoragePreview(_)
        ));

        let caches_ok = r#"{"protocol_version":1,"request_id":"bp-2","command":"storage.preview","arguments":{"profile":"dev-caches"}}"#;
        assert!(parse_and_validate_str(caches_ok).is_ok());

        for bad_bloat in [
            r#"{"protocol_version":1,"request_id":"bp-b1","command":"storage.preview","arguments":{"profile":"dev-caches","root_path":"/tmp/ws"}}"#,
            r#"{"protocol_version":1,"request_id":"bp-b2","command":"storage.analyze","arguments":{"profile":"dev-caches","path":"/tmp/ws"}}"#,
            r#"{"protocol_version":1,"request_id":"bp-b3","command":"storage.preview","arguments":{"profile":"dev-rust"}}"#,
            r#"{"protocol_version":1,"request_id":"bp-b4","command":"storage.preview","arguments":{"profile":"dev-node","root_path":"/tmp/ws","categories":["user_temp"]}}"#,
            r#"{"protocol_version":1,"request_id":"bp-b5","command":"storage.preview","arguments":{"profile":"dev-unknown","root_path":"/tmp/ws"}}"#,
        ] {
            let err = parse_and_validate_str(bad_bloat).expect_err("invalid bloat args");
            assert_eq!(err.code, ProtocolErrorCode::InvalidArguments);
            assert_eq!(err.code.exit_code(), ExitCode::InvalidArguments);
        }

        // 2. tuning.list, tuning.preview, tuning.apply, tuning.backups
        let tl =
            r#"{"protocol_version":1,"request_id":"tl-1","command":"tuning.list","arguments":{}}"#;
        assert!(matches!(
            parse_and_validate_str(tl).expect("tuning.list").command,
            ValidatedCommand::TuningList(_)
        ));

        let tp_apply = r#"{"protocol_version":1,"request_id":"tp-1","command":"tuning.preview","arguments":{"action":"apply","lever_id":"power.active_plan","target_value_id":"performance"}}"#;
        assert!(matches!(
            parse_and_validate_str(tp_apply)
                .expect("tuning.preview apply")
                .command,
            ValidatedCommand::TuningPreview(_)
        ));

        let tp_restore = r#"{"protocol_version":1,"request_id":"tp-2","command":"tuning.preview","arguments":{"action":"restore","backup_id":"tbk-123-abcdef01"}}"#;
        assert!(matches!(
            parse_and_validate_str(tp_restore)
                .expect("tuning.preview restore")
                .command,
            ValidatedCommand::TuningPreview(_)
        ));

        for bad_tuning in [
            r#"{"protocol_version":1,"request_id":"tb-1","command":"tuning.preview","arguments":{"action":"apply","lever_id":"power.active_plan","target_value_id":"performance","backup_id":"tbk-1"}}"#,
            r#"{"protocol_version":1,"request_id":"tb-2","command":"tuning.preview","arguments":{"action":"restore","lever_id":"power.active_plan","backup_id":"tbk-1"}}"#,
            r#"{"protocol_version":1,"request_id":"tb-3","command":"tuning.apply","arguments":{"approval_token":"","manifest_sha256":"abc"}}"#,
            r#"{"protocol_version":1,"request_id":"tb-4","command":"tuning.backups","arguments":{"limit":0}}"#,
        ] {
            let err = parse_and_validate_str(bad_tuning).expect_err("invalid tuning args");
            assert_eq!(err.code, ProtocolErrorCode::InvalidArguments);
            assert_eq!(err.code.exit_code(), ExitCode::InvalidArguments);
        }
    }

    #[test]
    fn validates_frozen_34_command_inventory_security_and_quarantine_contracts() {
        for ok_req in [
            r#"{"protocol_version":1,"request_id":"d-1","command":"services.list","arguments":{"state":"running","limit":50}}"#,
            r#"{"protocol_version":1,"request_id":"d-2","command":"tasks.list","arguments":{"scope":"user","state":"enabled"}}"#,
            r#"{"protocol_version":1,"request_id":"d-3","command":"packages.list","arguments":{"source":"dpkg","name_contains":"curl"}}"#,
            r#"{"protocol_version":1,"request_id":"d-4","command":"security.posture","arguments":{"include_hygiene":false}}"#,
            r#"{"protocol_version":1,"request_id":"d-5","command":"security.rules.verify","arguments":{"rules_dir":"/tmp/rules"}}"#,
            r#"{"protocol_version":1,"request_id":"d-6","command":"security.scan","arguments":{"scope":"explicit_paths","paths":["/tmp/a.bin"]}}"#,
            r#"{"protocol_version":1,"request_id":"d-7","command":"security.scan","arguments":{"scope":"startup_targets"}}"#,
            r#"{"protocol_version":1,"request_id":"d-8","command":"quarantine.list","arguments":{"limit":20}}"#,
            r#"{"protocol_version":1,"request_id":"d-9","command":"quarantine.preview","arguments":{"action":"quarantine","path":"/tmp/a.bin"}}"#,
            r#"{"protocol_version":1,"request_id":"d-10","command":"quarantine.preview","arguments":{"action":"restore","quarantine_id":"qrn-1-0123456789abcdef"}}"#,
            r#"{"protocol_version":1,"request_id":"d-11","command":"quarantine.apply","arguments":{"approval_token":"sd2.aa.bb","manifest_sha256":"cc"}}"#,
        ] {
            assert!(
                parse_and_validate_str(ok_req).is_ok(),
                "expected valid request: {ok_req}"
            );
        }

        for bad_req in [
            r#"{"protocol_version":1,"request_id":"b-1","command":"services.list","arguments":{"state":"bogus"}}"#,
            r#"{"protocol_version":1,"request_id":"b-2","command":"packages.list","arguments":{"source":"pip"}}"#,
            r#"{"protocol_version":1,"request_id":"b-3","command":"security.scan","arguments":{"scope":"explicit_paths"}}"#,
            r#"{"protocol_version":1,"request_id":"b-4","command":"security.scan","arguments":{"scope":"user_downloads","paths":["/tmp/x"]}}"#,
            r#"{"protocol_version":1,"request_id":"b-5","command":"quarantine.preview","arguments":{"action":"quarantine","quarantine_id":"qrn-1"}}"#,
            r#"{"protocol_version":1,"request_id":"b-6","command":"quarantine.preview","arguments":{"action":"purge","path":"/tmp/x"}}"#,
        ] {
            let err = parse_and_validate_str(bad_req).expect_err("must reject invalid args");
            assert_eq!(err.code, ProtocolErrorCode::InvalidArguments);
        }
    }
}

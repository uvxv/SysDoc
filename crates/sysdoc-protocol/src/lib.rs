//! Versioned Protocol v1 envelopes, commands, validation, and exit codes.

pub mod commands;
pub mod envelope;
pub mod exit_codes;
pub mod validation;

pub use commands::{
    AuditListArgs, AuditVerifyArgs, CapabilitiesArgs, GuardStatusArgs, HardwareInventoryArgs,
    HardwarePowerStateArgs, HardwareSensorsArgs, LogsRecentArgs, NetworkConnectionsArgs,
    NetworkInterfacesArgs, PackagesListArgs, QuarantineApplyArgs, QuarantineListArgs,
    QuarantinePreviewArgs, SecurityPostureArgs, SecurityRulesVerifyArgs, SecurityScanArgs,
    ServicesListArgs, SessionShutdownArgs, StartupApplyArgs, StartupBackupsArgs, StartupListArgs,
    StartupPreviewArgs, StorageAnalyzeArgs, StorageApplyArgs, StoragePreviewArgs, StorageTreeArgs,
    SystemInfoArgs, SystemProcessesArgs, TasksListArgs, TuningApplyArgs, TuningBackupsArgs,
    TuningListArgs, TuningPreviewArgs, ValidatedCommand, ValidatedRequest, ALL_SUPPORTED_COMMANDS,
};
pub use envelope::{
    ProtocolErrorPayload, RequestEnvelope, ResponseEnvelope, ResponseStatus, MAX_REQUEST_BYTES,
    MAX_REQUEST_ID_CHARS, PROTOCOL_VERSION,
};
pub use exit_codes::{ExitCode, ProtocolErrorCode};
pub use validation::{parse_and_validate_bytes, parse_and_validate_str, ValidationError};

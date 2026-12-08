//! Hash-chained append-only JSONL audit log writer and tamper-detection verifier.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::GuardError;
use crate::hex_util::encode_hex;
use crate::lock_mode::LockMode;

/// Audit log format schema version.
pub const AUDIT_SCHEMA_VERSION: u32 = 1;

/// Sentinel `prev_hash` value for sequence `0`.
pub const GENESIS_HASH: &str = "GENESIS";

/// Outcome recorded for a guarded execution or denied attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcomeStatus {
    Applied,
    Partial,
    Denied,
    Failed,
}

/// Complete audit record persisted as one compact JSON line in `audit.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    pub schema_version: u32,
    pub sequence: u64,
    pub entry_id: String,
    pub timestamp_epoch_ms: u64,
    pub request_id: String,
    pub operation: String,
    pub lock_mode: LockMode,
    pub custom_clean_roots_active: bool,
    pub token_id: Option<String>,
    pub manifest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_id: Option<String>,
    pub targets_attempted: u32,
    pub targets_deleted: u32,
    pub targets_skipped: u32,
    pub bytes_reclaimed: u64,
    pub status: AuditOutcomeStatus,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Dedicated fixed-field preimage hashed into `AuditEntry::entry_hash` (deterministic field order).
#[derive(Serialize)]
struct AuditEntryHashPreimage<'a> {
    schema_version: u32,
    sequence: u64,
    entry_id: &'a str,
    timestamp_epoch_ms: u64,
    request_id: &'a str,
    operation: &'a str,
    lock_mode: LockMode,
    custom_clean_roots_active: bool,
    token_id: Option<&'a str>,
    manifest_sha256: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backup_id: Option<&'a str>,
    targets_attempted: u32,
    targets_deleted: u32,
    targets_skipped: u32,
    bytes_reclaimed: u64,
    status: AuditOutcomeStatus,
    prev_hash: &'a str,
}

/// Unhashed fields supplied when appending a new entry to the audit chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAuditRecord {
    pub timestamp_epoch_ms: u64,
    pub request_id: String,
    pub operation: String,
    pub lock_mode: LockMode,
    pub custom_clean_roots_active: bool,
    pub token_id: Option<String>,
    pub manifest_sha256: Option<String>,
    pub target_id: Option<String>,
    pub backup_id: Option<String>,
    pub targets_attempted: u32,
    pub targets_deleted: u32,
    pub targets_skipped: u32,
    pub bytes_reclaimed: u64,
    pub status: AuditOutcomeStatus,
}

/// Result returned by `audit.verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerifyReport {
    pub audit_path: String,
    pub file_exists: bool,
    pub valid: bool,
    pub entries_checked: u64,
    pub last_sequence: Option<u64>,
    pub last_hash: Option<String>,
    pub first_invalid_sequence: Option<u64>,
    pub failure_reason: Option<String>,
}

/// Manages locked append-only writes and verification of `<guard_dir>/audit.jsonl`.
#[derive(Debug, Clone)]
pub struct AuditLogger {
    guard_dir: PathBuf,
    audit_path: PathBuf,
    lock_path: PathBuf,
}

impl AuditLogger {
    /// Creates an `AuditLogger` scoped to `guard_dir`.
    pub fn new(guard_dir: impl Into<PathBuf>) -> Self {
        let guard_dir = guard_dir.into();
        let audit_path = guard_dir.join("audit.jsonl");
        let lock_path = guard_dir.join("audit.lock");
        Self {
            guard_dir,
            audit_path,
            lock_path,
        }
    }

    /// Returns the `audit.jsonl` path.
    pub fn audit_path(&self) -> &Path {
        &self.audit_path
    }

    /// Verifies the full hash chain under file lock. Missing `audit.jsonl` is valid (`file_exists: false`).
    pub fn verify_chain(&self) -> Result<AuditVerifyReport, GuardError> {
        if !self.audit_path.exists() {
            return Ok(AuditVerifyReport {
                audit_path: self.audit_path.to_string_lossy().into_owned(),
                file_exists: false,
                valid: true,
                entries_checked: 0,
                last_sequence: None,
                last_hash: None,
                first_invalid_sequence: None,
                failure_reason: None,
            });
        }

        let _lock = self.acquire_lock()?;
        verify_audit_chain(&self.audit_path)
    }

    /// Lists up to `limit` most recent entries (newest first) after verifying file readability.
    pub fn list_recent(&self, limit: u32) -> Result<(usize, Vec<AuditEntry>), GuardError> {
        if !self.audit_path.exists() {
            return Ok((0, Vec::new()));
        }
        let _lock = self.acquire_lock()?;
        let entries = read_raw_entries(&self.audit_path)?;
        let total = entries.len();
        let recent = entries.into_iter().rev().take(limit as usize).collect();
        Ok((total, recent))
    }

    /// Atomically verifies the existing chain, computes the next sequence/hash, and appends one line.
    ///
    /// Never appends to a corrupted chain (`Err(GuardError::AuditChainCorrupted)`).
    pub fn append_entry(&self, record: NewAuditRecord) -> Result<AuditEntry, GuardError> {
        fs::create_dir_all(&self.guard_dir).map_err(|err| {
            GuardError::AuditWriteFailed(format!(
                "failed to create guard directory '{}': {err}",
                self.guard_dir.display()
            ))
        })?;

        let _lock = self.acquire_lock()?;

        let (next_sequence, prev_hash) = if self.audit_path.exists() {
            let report = verify_audit_chain(&self.audit_path)?;
            if !report.valid {
                return Err(GuardError::AuditChainCorrupted(
                    report
                        .failure_reason
                        .unwrap_or_else(|| "existing audit chain is corrupted".to_string()),
                ));
            }
            match (report.last_sequence, report.last_hash) {
                (Some(last_seq), Some(last_hash)) => (last_seq + 1, last_hash),
                _ => {
                    return Err(GuardError::AuditChainCorrupted(
                        "existing audit log is empty or missing terminal hash".to_string(),
                    ));
                }
            }
        } else {
            (0, GENESIS_HASH.to_string())
        };

        let entry_id = generate_entry_id()?;
        let entry_hash = compute_entry_hash(
            AUDIT_SCHEMA_VERSION,
            next_sequence,
            &entry_id,
            &record,
            &prev_hash,
        )?;

        let entry = AuditEntry {
            schema_version: AUDIT_SCHEMA_VERSION,
            sequence: next_sequence,
            entry_id,
            timestamp_epoch_ms: record.timestamp_epoch_ms,
            request_id: record.request_id,
            operation: record.operation,
            lock_mode: record.lock_mode,
            custom_clean_roots_active: record.custom_clean_roots_active,
            token_id: record.token_id,
            manifest_sha256: record.manifest_sha256,
            target_id: record.target_id,
            backup_id: record.backup_id,
            targets_attempted: record.targets_attempted,
            targets_deleted: record.targets_deleted,
            targets_skipped: record.targets_skipped,
            bytes_reclaimed: record.bytes_reclaimed,
            status: record.status,
            prev_hash,
            entry_hash,
        };

        let serialized = serde_json::to_string(&entry).map_err(|err| {
            GuardError::AuditWriteFailed(format!("failed to serialize audit entry: {err}"))
        })?;

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.audit_path)
            .map_err(|err| {
                GuardError::AuditWriteFailed(format!(
                    "failed to open audit log '{}': {err}",
                    self.audit_path.display()
                ))
            })?;

        writeln!(file, "{serialized}").map_err(|err| {
            GuardError::AuditWriteFailed(format!("failed to write audit log line: {err}"))
        })?;
        file.flush().map_err(|err| {
            GuardError::AuditWriteFailed(format!("failed to flush audit log: {err}"))
        })?;
        file.sync_data().map_err(|err| {
            GuardError::AuditWriteFailed(format!("failed to sync audit log: {err}"))
        })?;

        Ok(entry)
    }

    fn acquire_lock(&self) -> Result<File, GuardError> {
        fs::create_dir_all(&self.guard_dir).map_err(|err| {
            GuardError::AuditWriteFailed(format!(
                "failed to create guard directory '{}': {err}",
                self.guard_dir.display()
            ))
        })?;
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.lock_path)
            .map_err(|err| {
                GuardError::AuditWriteFailed(format!(
                    "failed to open audit lock '{}': {err}",
                    self.lock_path.display()
                ))
            })?;
        lock_file.lock().map_err(|err| {
            GuardError::AuditWriteFailed(format!(
                "failed to lock audit file '{}': {err}",
                self.lock_path.display()
            ))
        })?;
        Ok(lock_file)
    }
}

/// Verifies every line, sequence number, `prev_hash` linkage, and `entry_hash` of `audit_path`.
pub fn verify_audit_chain(audit_path: &Path) -> Result<AuditVerifyReport, GuardError> {
    let path_str = audit_path.to_string_lossy().into_owned();
    if !audit_path.exists() {
        return Ok(AuditVerifyReport {
            audit_path: path_str,
            file_exists: false,
            valid: true,
            entries_checked: 0,
            last_sequence: None,
            last_hash: None,
            first_invalid_sequence: None,
            failure_reason: None,
        });
    }

    let file = File::open(audit_path).map_err(|err| {
        GuardError::AuditWriteFailed(format!("failed to open audit log '{path_str}': {err}"))
    })?;
    let reader = BufReader::new(file);

    let mut expected_seq: u64 = 0;
    let mut expected_prev_hash = GENESIS_HASH.to_string();
    let mut last_seq: Option<u64> = None;
    let mut last_hash: Option<String> = None;

    for (line_idx, line_res) in reader.lines().enumerate() {
        let line = line_res.map_err(|err| {
            GuardError::AuditWriteFailed(format!(
                "failed to read audit log line {}: {err}",
                line_idx + 1
            ))
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Ok(AuditVerifyReport {
                audit_path: path_str,
                file_exists: true,
                valid: false,
                entries_checked: expected_seq,
                last_sequence: last_seq,
                last_hash,
                first_invalid_sequence: Some(expected_seq),
                failure_reason: Some(format!(
                    "unexpected blank line at line {} (expected sequence {expected_seq})",
                    line_idx + 1
                )),
            });
        }

        let entry: AuditEntry = match serde_json::from_str(trimmed) {
            Ok(parsed) => parsed,
            Err(err) => {
                return Ok(AuditVerifyReport {
                    audit_path: path_str,
                    file_exists: true,
                    valid: false,
                    entries_checked: expected_seq,
                    last_sequence: last_seq,
                    last_hash,
                    first_invalid_sequence: Some(expected_seq),
                    failure_reason: Some(format!(
                        "malformed JSON at line {} (expected sequence {expected_seq}): {err}",
                        line_idx + 1
                    )),
                });
            }
        };

        if entry.schema_version != AUDIT_SCHEMA_VERSION {
            return Ok(invalid_report(
                path_str,
                expected_seq,
                last_seq,
                last_hash,
                expected_seq,
                format!("unsupported audit schema_version {}", entry.schema_version),
            ));
        }

        if entry.sequence != expected_seq {
            return Ok(invalid_report(
                path_str,
                expected_seq,
                last_seq,
                last_hash,
                expected_seq,
                format!(
                    "sequence mismatch at line {}: expected {expected_seq}, got {}",
                    line_idx + 1,
                    entry.sequence
                ),
            ));
        }

        if entry.prev_hash != expected_prev_hash {
            return Ok(invalid_report(
                path_str,
                expected_seq,
                last_seq,
                last_hash,
                expected_seq,
                format!(
                    "prev_hash mismatch at sequence {expected_seq}: expected '{expected_prev_hash}', got '{}'",
                    entry.prev_hash
                ),
            ));
        }

        let recomputed = compute_entry_hash_from_entry(&entry)?;
        if entry.entry_hash != recomputed {
            return Ok(invalid_report(
                path_str,
                expected_seq,
                last_seq,
                last_hash,
                expected_seq,
                format!("entry_hash mismatch at sequence {expected_seq}: content was modified"),
            ));
        }

        last_seq = Some(entry.sequence);
        last_hash = Some(entry.entry_hash.clone());
        expected_prev_hash = entry.entry_hash;
        expected_seq += 1;
    }

    if expected_seq == 0 {
        return Ok(invalid_report(
            path_str,
            0,
            None,
            None,
            0,
            "audit log file exists but contains zero entries (truncated)".to_string(),
        ));
    }

    Ok(AuditVerifyReport {
        audit_path: path_str,
        file_exists: true,
        valid: true,
        entries_checked: expected_seq,
        last_sequence: last_seq,
        last_hash,
        first_invalid_sequence: None,
        failure_reason: None,
    })
}

fn invalid_report(
    audit_path: String,
    entries_checked: u64,
    last_sequence: Option<u64>,
    last_hash: Option<String>,
    first_invalid_sequence: u64,
    failure_reason: String,
) -> AuditVerifyReport {
    AuditVerifyReport {
        audit_path,
        file_exists: true,
        valid: false,
        entries_checked,
        last_sequence,
        last_hash,
        first_invalid_sequence: Some(first_invalid_sequence),
        failure_reason: Some(failure_reason),
    }
}

fn read_raw_entries(audit_path: &Path) -> Result<Vec<AuditEntry>, GuardError> {
    let file = File::open(audit_path).map_err(|err| {
        GuardError::AuditWriteFailed(format!(
            "failed to open audit log '{}': {err}",
            audit_path.display()
        ))
    })?;
    let reader = BufReader::new(file);
    let mut out = Vec::new();
    for (idx, line_res) in reader.lines().enumerate() {
        let line = line_res.map_err(|err| {
            GuardError::AuditWriteFailed(format!("failed to read audit line {}: {err}", idx + 1))
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: AuditEntry = serde_json::from_str(trimmed).map_err(|err| {
            GuardError::AuditChainCorrupted(format!(
                "corrupted JSON at audit line {}: {err}",
                idx + 1
            ))
        })?;
        out.push(parsed);
    }
    Ok(out)
}

fn compute_entry_hash(
    schema_version: u32,
    sequence: u64,
    entry_id: &str,
    record: &NewAuditRecord,
    prev_hash: &str,
) -> Result<String, GuardError> {
    let preimage = AuditEntryHashPreimage {
        schema_version,
        sequence,
        entry_id,
        timestamp_epoch_ms: record.timestamp_epoch_ms,
        request_id: &record.request_id,
        operation: &record.operation,
        lock_mode: record.lock_mode,
        custom_clean_roots_active: record.custom_clean_roots_active,
        token_id: record.token_id.as_deref(),
        manifest_sha256: record.manifest_sha256.as_deref(),
        target_id: record.target_id.as_deref(),
        backup_id: record.backup_id.as_deref(),
        targets_attempted: record.targets_attempted,
        targets_deleted: record.targets_deleted,
        targets_skipped: record.targets_skipped,
        bytes_reclaimed: record.bytes_reclaimed,
        status: record.status,
        prev_hash,
    };
    hash_preimage(&preimage)
}

fn compute_entry_hash_from_entry(entry: &AuditEntry) -> Result<String, GuardError> {
    let preimage = AuditEntryHashPreimage {
        schema_version: entry.schema_version,
        sequence: entry.sequence,
        entry_id: &entry.entry_id,
        timestamp_epoch_ms: entry.timestamp_epoch_ms,
        request_id: &entry.request_id,
        operation: &entry.operation,
        lock_mode: entry.lock_mode,
        custom_clean_roots_active: entry.custom_clean_roots_active,
        token_id: entry.token_id.as_deref(),
        manifest_sha256: entry.manifest_sha256.as_deref(),
        target_id: entry.target_id.as_deref(),
        backup_id: entry.backup_id.as_deref(),
        targets_attempted: entry.targets_attempted,
        targets_deleted: entry.targets_deleted,
        targets_skipped: entry.targets_skipped,
        bytes_reclaimed: entry.bytes_reclaimed,
        status: entry.status,
        prev_hash: &entry.prev_hash,
    };
    hash_preimage(&preimage)
}

fn hash_preimage(preimage: &AuditEntryHashPreimage<'_>) -> Result<String, GuardError> {
    let bytes = serde_json::to_vec(preimage).map_err(|err| {
        GuardError::AuditWriteFailed(format!("failed to serialize audit hash preimage: {err}"))
    })?;
    let digest = Sha256::digest(&bytes);
    Ok(encode_hex(&digest))
}

fn generate_entry_id() -> Result<String, GuardError> {
    let mut raw = [0u8; 8];
    getrandom::fill(&mut raw).map_err(|err| {
        GuardError::AuditWriteFailed(format!("failed to generate audit entry_id: {err}"))
    })?;
    Ok(format!("aud-{}", encode_hex(&raw)))
}

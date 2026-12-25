//! Canonical reversible tuning mutation manifests and HMAC-authenticated backup snapshots.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use sysdoc_core::{TuningAction, TuningBackend, TuningBackupItem, TuningLeverKind};

use crate::error::GuardError;
use crate::hex_util::{decode_hex, encode_hex};
use crate::keystore::{SecretSigningKey, SigningKeyProvider};
use crate::startup::sha256_hex_bytes;
use crate::token::current_epoch_ms;

type HmacSha256 = Hmac<Sha256>;

/// Schema version for canonical tuning mutation manifests.
pub const TUNING_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Schema version for persisted tuning backup snapshots.
pub const TUNING_BACKUP_SCHEMA_VERSION: u32 = 1;

const TUNING_BACKUP_HMAC_DOMAIN: &str = "sysdoc.tuning.backup.v1";

/// Canonical manifest bound by SHA-256 into `sd2.` approval tokens and `VerifiedExecutionToken` for `tuning.*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TuningMutationManifest {
    pub schema_version: u32,
    pub operation: String,
    pub action: TuningAction,
    pub lever_id: String,
    pub kind: TuningLeverKind,
    pub backend: TuningBackend,
    pub expected_pre_value_id: Option<String>,
    pub expected_state_sha256: Option<String>,
    pub target_value_id: String,
    pub target_label: String,
    pub backup_id: Option<String>,
    pub expected_backup_payload_sha256: Option<String>,
}

impl TuningMutationManifest {
    /// Constructs and policy-validates a canonical `Apply` tuning manifest.
    #[allow(clippy::too_many_arguments)]
    pub fn build_apply(
        lever_id: String,
        kind: TuningLeverKind,
        backend: TuningBackend,
        modifiable: bool,
        unmodifiable_reason: Option<&str>,
        current_value_id: Option<String>,
        state_sha256: String,
        target_value_id: String,
        target_label: String,
    ) -> Result<Self, GuardError> {
        if !modifiable {
            let reason = unmodifiable_reason.unwrap_or("non_modifiable_tuning_lever");
            return Err(GuardError::PolicyDenied(format!(
                "tuning lever '{}' is not modifiable on this host ({reason})",
                lever_id
            )));
        }
        let Some(cur_id) = current_value_id.filter(|s| !s.trim().is_empty()) else {
            return Err(GuardError::PolicyDenied(format!(
                "tuning lever '{}' has no readable current active state to back up before applying changes",
                lever_id
            )));
        };
        if lever_id.trim().is_empty()
            || state_sha256.trim().is_empty()
            || target_value_id.trim().is_empty()
            || target_label.trim().is_empty()
        {
            return Err(GuardError::ManifestMismatch(
                "tuning apply manifest requires non-empty lever_id, state_sha256, target_value_id, and target_label"
                    .to_string(),
            ));
        }

        Ok(Self {
            schema_version: TUNING_MANIFEST_SCHEMA_VERSION,
            operation: TuningAction::Apply.operation_name().to_string(),
            action: TuningAction::Apply,
            lever_id,
            kind,
            backend,
            expected_pre_value_id: Some(cur_id),
            expected_state_sha256: Some(state_sha256),
            target_value_id,
            target_label,
            backup_id: None,
            expected_backup_payload_sha256: None,
        })
    }

    /// Constructs and policy-validates a canonical `Restore` manifest from a cryptographically verified backup.
    pub fn build_restore(
        verified: &VerifiedTuningBackupSnapshot,
        modifiable: bool,
        unmodifiable_reason: Option<&str>,
    ) -> Result<Self, GuardError> {
        let snap = verified.snapshot();
        if !modifiable {
            let reason = unmodifiable_reason.unwrap_or("non_modifiable_tuning_lever");
            return Err(GuardError::PolicyDenied(format!(
                "tuning lever '{}' from backup '{}' is not modifiable on this host ({reason})",
                snap.lever_id, snap.backup_id
            )));
        }

        Ok(Self {
            schema_version: TUNING_MANIFEST_SCHEMA_VERSION,
            operation: TuningAction::Restore.operation_name().to_string(),
            action: TuningAction::Restore,
            lever_id: snap.lever_id.clone(),
            kind: snap.kind,
            backend: snap.backend,
            expected_pre_value_id: None,
            expected_state_sha256: None,
            target_value_id: snap.original_value_id.clone(),
            target_label: snap.original_label.clone(),
            backup_id: Some(snap.backup_id.clone()),
            expected_backup_payload_sha256: Some(snap.payload_sha256.clone()),
        })
    }

    /// Re-validates manifest invariants after deserialization.
    pub fn validate_invariants(&self) -> Result<(), GuardError> {
        if self.schema_version != TUNING_MANIFEST_SCHEMA_VERSION {
            return Err(GuardError::ManifestMismatch(format!(
                "unsupported tuning manifest schema_version {}",
                self.schema_version
            )));
        }
        if self.operation != self.action.operation_name() {
            return Err(GuardError::ManifestMismatch(format!(
                "tuning manifest operation '{}' does not match action '{}'",
                self.operation,
                self.action.as_str()
            )));
        }
        if self.lever_id.trim().is_empty()
            || self.target_value_id.trim().is_empty()
            || self.target_label.trim().is_empty()
        {
            return Err(GuardError::ManifestMismatch(
                "tuning manifest requires non-empty lever_id, target_value_id, and target_label"
                    .to_string(),
            ));
        }
        match self.action {
            TuningAction::Apply => {
                if self
                    .expected_pre_value_id
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .is_empty()
                    || self
                        .expected_state_sha256
                        .as_deref()
                        .unwrap_or("")
                        .trim()
                        .is_empty()
                {
                    return Err(GuardError::ManifestMismatch(
                        "tuning apply manifest is missing expected_pre_value_id or expected_state_sha256"
                            .to_string(),
                    ));
                }
            }
            TuningAction::Restore => {
                if self.backup_id.as_deref().unwrap_or("").trim().is_empty()
                    || self
                        .expected_backup_payload_sha256
                        .as_deref()
                        .unwrap_or("")
                        .trim()
                        .is_empty()
                {
                    return Err(GuardError::ManifestMismatch(
                        "tuning restore manifest is missing backup_id or expected_backup_payload_sha256"
                            .to_string(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Computes canonical lowercase SHA-256 hex digest of this manifest.
    pub fn sha256_hex(&self) -> Result<String, GuardError> {
        self.validate_invariants()?;
        let bytes = serde_json::to_vec(self).map_err(|err| {
            GuardError::ManifestMismatch(format!("failed to serialize tuning manifest: {err}"))
        })?;
        Ok(sha256_hex_bytes(&bytes))
    }
}

/// Immutable JSON snapshot stored at `<guard_data_dir>/backups/tuning/<backup_id>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TuningBackupSnapshot {
    pub schema_version: u32,
    pub backup_id: String,
    pub created_epoch_ms: u64,
    pub lever_id: String,
    pub kind: TuningLeverKind,
    pub backend: TuningBackend,
    pub original_value_id: String,
    pub original_label: String,
    pub payload_hex: String,
    pub payload_sha256: String,
    pub snapshot_hmac_sha256: String,
}

#[derive(Serialize)]
struct TuningSnapshotHmacPreimage<'a> {
    domain: &'static str,
    schema_version: u32,
    backup_id: &'a str,
    created_epoch_ms: u64,
    lever_id: &'a str,
    kind: TuningLeverKind,
    backend: TuningBackend,
    original_value_id: &'a str,
    original_label: &'a str,
    payload_sha256: &'a str,
}

/// Input parameters for creating a new verified backup snapshot before mutating a tuning lever.
#[derive(Debug, Clone)]
pub struct NewTuningBackup {
    pub lever_id: String,
    pub kind: TuningLeverKind,
    pub backend: TuningBackend,
    pub original_value_id: String,
    pub original_label: String,
    pub raw_payload: Vec<u8>,
}

/// Sealed, move-only proof that a pre-mutation tuning backup was written, synced, and verified on disk.
#[derive(Debug)]
pub struct TuningBackupReceipt {
    backup_path: PathBuf,
    snapshot: TuningBackupSnapshot,
}

impl TuningBackupReceipt {
    pub fn backup_id(&self) -> &str {
        &self.snapshot.backup_id
    }

    pub fn backup_path(&self) -> &Path {
        &self.backup_path
    }

    pub fn payload_sha256(&self) -> &str {
        &self.snapshot.payload_sha256
    }

    pub fn snapshot(&self) -> &TuningBackupSnapshot {
        &self.snapshot
    }
}

/// Sealed, move-only proof that a persisted tuning backup passed both HMAC-SHA256 metadata authentication
/// and raw `payload_sha256` integrity verification.
#[derive(Debug)]
pub struct VerifiedTuningBackupSnapshot {
    backup_path: PathBuf,
    snapshot: TuningBackupSnapshot,
    raw_payload: Vec<u8>,
}

impl VerifiedTuningBackupSnapshot {
    pub fn backup_path(&self) -> &Path {
        &self.backup_path
    }

    pub fn snapshot(&self) -> &TuningBackupSnapshot {
        &self.snapshot
    }

    pub fn raw_payload_bytes(&self) -> &[u8] {
        &self.raw_payload
    }
}

/// Manages HMAC-authenticated tuning backups under `<guard_data_dir>/backups/tuning/`.
pub struct TuningBackupManager<'a> {
    guard_dir: PathBuf,
    keystore: &'a dyn SigningKeyProvider,
}

impl<'a> TuningBackupManager<'a> {
    pub fn new(guard_dir: impl Into<PathBuf>, keystore: &'a dyn SigningKeyProvider) -> Self {
        Self {
            guard_dir: guard_dir.into(),
            keystore,
        }
    }

    /// Returns `<guard_data_dir>/backups/tuning`.
    pub fn backups_dir(&self) -> PathBuf {
        self.guard_dir.join("backups").join("tuning")
    }

    /// Atomically writes, syncs, reads back, and verifies a tuning backup before any OS or sandbox mutation.
    pub fn create_and_verify_backup(
        &self,
        input: NewTuningBackup,
    ) -> Result<TuningBackupReceipt, GuardError> {
        if input.lever_id.trim().is_empty() || input.original_value_id.trim().is_empty() {
            return Err(GuardError::PolicyDenied(
                "refusing to create tuning backup with empty lever_id or original_value_id"
                    .to_string(),
            ));
        }

        let (signing_key, _status) = self.keystore.load_or_create_signing_key()?;
        let backups_dir = self.backups_dir();
        fs::create_dir_all(&backups_dir).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to create tuning backups directory '{}': {err}",
                backups_dir.display()
            ))
        })?;

        let now_ms = current_epoch_ms();
        let mut rand_bytes = [0u8; 8];
        getrandom::fill(&mut rand_bytes).map_err(|err| {
            GuardError::KeyStoreFailure(format!("failed to generate tuning backup_id: {err}"))
        })?;
        let rand_hex = encode_hex(&rand_bytes);
        let backup_id = format!("tbk-{now_ms}-{rand_hex}");

        let payload_hex = encode_hex(&input.raw_payload);
        let payload_sha256 = sha256_hex_bytes(&input.raw_payload);

        let preimage = TuningSnapshotHmacPreimage {
            domain: TUNING_BACKUP_HMAC_DOMAIN,
            schema_version: TUNING_BACKUP_SCHEMA_VERSION,
            backup_id: &backup_id,
            created_epoch_ms: now_ms,
            lever_id: &input.lever_id,
            kind: input.kind,
            backend: input.backend,
            original_value_id: &input.original_value_id,
            original_label: &input.original_label,
            payload_sha256: &payload_sha256,
        };
        let snapshot_hmac_sha256 = compute_tuning_hmac_hex(&preimage, &signing_key)?;

        let snapshot = TuningBackupSnapshot {
            schema_version: TUNING_BACKUP_SCHEMA_VERSION,
            backup_id: backup_id.clone(),
            created_epoch_ms: now_ms,
            lever_id: input.lever_id,
            kind: input.kind,
            backend: input.backend,
            original_value_id: input.original_value_id,
            original_label: input.original_label,
            payload_hex,
            payload_sha256,
            snapshot_hmac_sha256,
        };

        let serialized = serde_json::to_vec_pretty(&snapshot).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to serialize tuning backup snapshot: {err}"
            ))
        })?;

        let tmp_path = backups_dir.join(format!(".tmp-{backup_id}.json"));
        let final_path = backups_dir.join(format!("{backup_id}.json"));

        {
            let mut tmp_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|err| {
                    GuardError::KeyStoreFailure(format!(
                        "failed to open temporary tuning backup '{}': {err}",
                        tmp_path.display()
                    ))
                })?;
            if let Err(err) = tmp_file
                .write_all(&serialized)
                .and_then(|()| tmp_file.flush())
                .and_then(|()| tmp_file.sync_data())
            {
                let _ = fs::remove_file(&tmp_path);
                return Err(GuardError::KeyStoreFailure(format!(
                    "failed to write and sync tuning backup '{}': {err}",
                    tmp_path.display()
                )));
            }
        }

        if final_path.exists() {
            let _ = fs::remove_file(&tmp_path);
            return Err(GuardError::KeyStoreFailure(format!(
                "tuning backup '{}' unexpectedly already exists",
                final_path.display()
            )));
        }

        if let Err(err) = fs::rename(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(GuardError::KeyStoreFailure(format!(
                "failed to finalize tuning backup '{}': {err}",
                final_path.display()
            )));
        }

        // Immediate read-back verification before minting TuningBackupReceipt.
        let verified = self.verify_backup_file(&final_path, &backup_id, &signing_key)?;
        Ok(TuningBackupReceipt {
            backup_path: verified.backup_path,
            snapshot: verified.snapshot,
        })
    }

    /// Loads and cryptographically verifies a tuning backup snapshot by `backup_id` (`HMAC-SHA256` + `SHA-256`).
    pub fn load_and_verify_backup(
        &self,
        backup_id: &str,
    ) -> Result<VerifiedTuningBackupSnapshot, GuardError> {
        let trimmed = backup_id.trim();
        if !is_safe_tuning_backup_id(trimmed) {
            return Err(GuardError::PolicyDenied(format!(
                "invalid backup_id '{backup_id}'; must match safe tuning backup identifier format ('tbk-...')"
            )));
        }

        let path = self.backups_dir().join(format!("{trimmed}.json"));
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(GuardError::PolicyDenied(format!(
                    "tuning backup '{trimmed}' does not exist"
                )));
            }
            Err(err) => {
                return Err(GuardError::UnsafeTarget(format!(
                    "failed to stat tuning backup '{}': {err}",
                    path.display()
                )));
            }
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(GuardError::UnsafeTarget(format!(
                "tuning backup '{}' must be a regular non-symlink file",
                path.display()
            )));
        }

        let (signing_key, _status) = self.keystore.load_or_create_signing_key()?;
        self.verify_backup_file(&path, trimmed, &signing_key)
    }

    /// Lists up to `limit` tuning backups (newest first), verifying both HMAC and payload SHA-256 on each.
    pub fn list_backups(
        &self,
        limit: u32,
        lever_id_filter: Option<&str>,
    ) -> Result<(u32, Vec<TuningBackupItem>), GuardError> {
        let dir = self.backups_dir();
        if !dir.exists() {
            return Ok((0, Vec::new()));
        }

        let entries = fs::read_dir(&dir).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to read tuning backups directory '{}': {err}",
                dir.display()
            ))
        })?;

        let mut json_files: Vec<PathBuf> = Vec::new();
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let file_name = entry.file_name();
            let name_str = file_name.to_string_lossy();
            if name_str.starts_with(".tmp-") || !name_str.ends_with(".json") {
                continue;
            }
            json_files.push(entry.path());
        }

        if json_files.is_empty() {
            return Ok((0, Vec::new()));
        }

        let (signing_key, _status) = self.keystore.load_or_create_signing_key()?;
        let filter_trimmed = lever_id_filter.map(str::trim).filter(|s| !s.is_empty());

        let mut items: Vec<TuningBackupItem> = Vec::new();
        for path in json_files {
            let stem = path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();

            let raw_bytes = match fs::read(&path) {
                Ok(b) => b,
                Err(err) => {
                    if filter_trimmed.is_none() {
                        items.push(corrupt_tuning_placeholder_item(
                            stem,
                            format!("failed to read backup file: {err}"),
                        ));
                    }
                    continue;
                }
            };

            let snap: TuningBackupSnapshot = match serde_json::from_slice(&raw_bytes) {
                Ok(s) => s,
                Err(err) => {
                    if filter_trimmed.is_none() {
                        items.push(corrupt_tuning_placeholder_item(
                            stem,
                            format!("malformed backup JSON: {err}"),
                        ));
                    }
                    continue;
                }
            };

            if let Some(wanted_id) = filter_trimmed {
                if snap.lever_id != wanted_id {
                    continue;
                }
            }

            let verification = verify_loaded_tuning_snapshot(&snap, &stem, &signing_key);
            let (checksum_valid, corrupt_reason) = match verification {
                Ok(_) => (true, None),
                Err(err) => (false, Some(err.to_string())),
            };

            items.push(TuningBackupItem {
                backup_id: snap.backup_id,
                created_epoch_ms: snap.created_epoch_ms,
                lever_id: snap.lever_id,
                kind: snap.kind,
                backend: snap.backend,
                original_value_id: snap.original_value_id,
                original_label: snap.original_label,
                payload_sha256: snap.payload_sha256,
                snapshot_hmac_sha256: snap.snapshot_hmac_sha256,
                checksum_valid,
                corrupt_reason,
            });
        }

        items.sort_by(|a, b| {
            b.created_epoch_ms
                .cmp(&a.created_epoch_ms)
                .then_with(|| b.backup_id.cmp(&a.backup_id))
        });

        let total = items.len() as u32;
        items.truncate(limit as usize);
        Ok((total, items))
    }

    fn verify_backup_file(
        &self,
        path: &Path,
        expected_backup_id: &str,
        signing_key: &SecretSigningKey,
    ) -> Result<VerifiedTuningBackupSnapshot, GuardError> {
        let bytes = fs::read(path).map_err(|err| {
            GuardError::PolicyDenied(format!(
                "failed to read tuning backup '{}': {err}",
                path.display()
            ))
        })?;
        let snapshot: TuningBackupSnapshot = serde_json::from_slice(&bytes).map_err(|err| {
            GuardError::PolicyDenied(format!(
                "tuning backup '{}' contains corrupted JSON: {err}",
                expected_backup_id
            ))
        })?;

        let raw_payload =
            verify_loaded_tuning_snapshot(&snapshot, expected_backup_id, signing_key)?;
        Ok(VerifiedTuningBackupSnapshot {
            backup_path: path.to_path_buf(),
            snapshot,
            raw_payload,
        })
    }
}

fn verify_loaded_tuning_snapshot(
    snapshot: &TuningBackupSnapshot,
    expected_backup_id: &str,
    signing_key: &SecretSigningKey,
) -> Result<Vec<u8>, GuardError> {
    if snapshot.schema_version != TUNING_BACKUP_SCHEMA_VERSION {
        return Err(GuardError::PolicyDenied(format!(
            "unsupported tuning backup schema_version {} in '{}'",
            snapshot.schema_version, expected_backup_id
        )));
    }
    if snapshot.backup_id != expected_backup_id {
        return Err(GuardError::PolicyDenied(format!(
            "backup_id mismatch: file '{}' contained '{}'",
            expected_backup_id, snapshot.backup_id
        )));
    }

    let provided_hmac = decode_hex(&snapshot.snapshot_hmac_sha256).map_err(|_| {
        GuardError::PolicyDenied(format!(
            "tuning backup '{}' has non-hex snapshot_hmac_sha256",
            snapshot.backup_id
        ))
    })?;
    if provided_hmac.len() != 32 {
        return Err(GuardError::PolicyDenied(format!(
            "tuning backup '{}' snapshot_hmac_sha256 must be 32 bytes",
            snapshot.backup_id
        )));
    }

    let preimage = TuningSnapshotHmacPreimage {
        domain: TUNING_BACKUP_HMAC_DOMAIN,
        schema_version: snapshot.schema_version,
        backup_id: &snapshot.backup_id,
        created_epoch_ms: snapshot.created_epoch_ms,
        lever_id: &snapshot.lever_id,
        kind: snapshot.kind,
        backend: snapshot.backend,
        original_value_id: &snapshot.original_value_id,
        original_label: &snapshot.original_label,
        payload_sha256: &snapshot.payload_sha256,
    };
    let expected_hmac = compute_tuning_hmac_bytes(&preimage, signing_key)?;
    if !bool::from(expected_hmac.as_slice().ct_eq(&provided_hmac)) {
        return Err(GuardError::PolicyDenied(format!(
            "tuning backup '{}' failed HMAC-SHA256 metadata authentication (tampered or wrong signing key)",
            snapshot.backup_id
        )));
    }

    let raw_payload = decode_hex(&snapshot.payload_hex).map_err(|_| {
        GuardError::PolicyDenied(format!(
            "tuning backup '{}' payload_hex is not valid hex",
            snapshot.backup_id
        ))
    })?;
    let recomputed_sha = sha256_hex_bytes(&raw_payload);
    if !bool::from(
        recomputed_sha
            .as_bytes()
            .ct_eq(snapshot.payload_sha256.as_bytes()),
    ) {
        return Err(GuardError::PolicyDenied(format!(
            "tuning backup '{}' failed payload_sha256 integrity check (expected '{}', got '{recomputed_sha}')",
            snapshot.backup_id, snapshot.payload_sha256
        )));
    }

    Ok(raw_payload)
}

fn compute_tuning_hmac_bytes(
    preimage: &TuningSnapshotHmacPreimage<'_>,
    signing_key: &SecretSigningKey,
) -> Result<[u8; 32], GuardError> {
    let bytes = serde_json::to_vec(preimage).map_err(|err| {
        GuardError::KeyStoreFailure(format!(
            "failed to serialize tuning backup HMAC preimage: {err}"
        ))
    })?;
    let mut mac = HmacSha256::new_from_slice(signing_key.as_bytes()).map_err(|err| {
        GuardError::KeyStoreFailure(format!("failed to initialize tuning backup HMAC: {err}"))
    })?;
    mac.update(&bytes);
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&tag);
    Ok(out)
}

fn compute_tuning_hmac_hex(
    preimage: &TuningSnapshotHmacPreimage<'_>,
    signing_key: &SecretSigningKey,
) -> Result<String, GuardError> {
    let tag = compute_tuning_hmac_bytes(preimage, signing_key)?;
    Ok(encode_hex(&tag))
}

fn is_safe_tuning_backup_id(id: &str) -> bool {
    (8..=96).contains(&id.len())
        && id.starts_with("tbk-")
        && id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'z' | b'-'))
}

fn corrupt_tuning_placeholder_item(backup_id: String, reason: String) -> TuningBackupItem {
    TuningBackupItem {
        backup_id,
        created_epoch_ms: 0,
        lever_id: String::new(),
        kind: TuningLeverKind::PowerPlan,
        backend: TuningBackend::Sandbox,
        original_value_id: "<corrupted>".to_string(),
        original_label: "<corrupted>".to_string(),
        payload_sha256: String::new(),
        snapshot_hmac_sha256: String::new(),
        checksum_valid: false,
        corrupt_reason: Some(reason),
    }
}

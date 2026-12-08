//! Canonical startup mutation manifests and HMAC-authenticated backup snapshots.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use sysdoc_core::{StartupAction, StartupBackupItem, StartupKind, StartupScope, StartupState};

use crate::error::GuardError;
use crate::hex_util::{decode_hex, encode_hex};
use crate::keystore::{SecretSigningKey, SigningKeyProvider};
use crate::token::current_epoch_ms;

type HmacSha256 = Hmac<Sha256>;

/// Schema version for canonical startup mutation manifests.
pub const STARTUP_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Schema version for persisted startup backup snapshots.
pub const STARTUP_BACKUP_SCHEMA_VERSION: u32 = 1;

const BACKUP_HMAC_DOMAIN: &str = "sysdoc.startup.backup.v1";

/// Computes lowercase SHA-256 hex digest of raw bytes.
pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    encode_hex(&digest)
}

/// Payload storage representation inside a reversible startup backup snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupBackupFormat {
    /// Verbatim raw file bytes of an in-place startup config file (`.desktop`, `.plist`).
    RawFile,
    /// Verbatim raw file bytes of a startup-folder file moved to disabled quarantine when disabled.
    QuarantinedFile,
    /// Verbatim raw Win32 registry value bytes paired with `reg_value_type`.
    WindowsRegistryValue,
}

/// Canonical manifest bound by SHA-256 into `sd2.` approval tokens and `VerifiedExecutionToken`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartupMutationManifest {
    pub schema_version: u32,
    pub operation: String,
    pub action: StartupAction,
    pub entry_id: String,
    pub name: String,
    pub scope: StartupScope,
    pub kind: StartupKind,
    pub location: String,
    pub expected_pre_state: Option<StartupState>,
    pub target_post_state: StartupState,
    pub expected_content_sha256: Option<String>,
    pub backup_id: Option<String>,
    pub expected_backup_payload_sha256: Option<String>,
}

impl StartupMutationManifest {
    /// Constructs and policy-validates a canonical `Disable` or `Enable` manifest.
    #[allow(clippy::too_many_arguments)]
    pub fn build_toggle(
        action: StartupAction,
        entry_id: String,
        name: String,
        scope: StartupScope,
        modifiable: bool,
        unmodifiable_reason: Option<&str>,
        kind: StartupKind,
        location: String,
        current_state: StartupState,
        content_sha256: String,
    ) -> Result<Self, GuardError> {
        if !matches!(action, StartupAction::Disable | StartupAction::Enable) {
            return Err(GuardError::PolicyDenied(format!(
                "expected disable or enable action for toggle manifest, got '{}'",
                action.as_str()
            )));
        }
        if scope != StartupScope::User {
            return Err(GuardError::PolicyDenied(format!(
                "startup entry '{}' has scope '{}' and is read-only; only user-scoped startup entries may be modified",
                entry_id,
                scope.as_str()
            )));
        }
        if !modifiable {
            let reason = unmodifiable_reason.unwrap_or("non_modifiable_entry");
            return Err(GuardError::PolicyDenied(format!(
                "startup entry '{}' is not modifiable ({reason})",
                entry_id
            )));
        }
        if entry_id.trim().is_empty()
            || location.trim().is_empty()
            || content_sha256.trim().is_empty()
        {
            return Err(GuardError::ManifestMismatch(
                "startup toggle manifest requires non-empty entry_id, location, and content_sha256"
                    .to_string(),
            ));
        }

        let target_post_state = match action {
            StartupAction::Disable => StartupState::Disabled,
            StartupAction::Enable => StartupState::Enabled,
            StartupAction::Restore => unreachable!(),
        };

        Ok(Self {
            schema_version: STARTUP_MANIFEST_SCHEMA_VERSION,
            operation: action.operation_name().to_string(),
            action,
            entry_id,
            name,
            scope,
            kind,
            location,
            expected_pre_state: Some(current_state),
            target_post_state,
            expected_content_sha256: Some(content_sha256),
            backup_id: None,
            expected_backup_payload_sha256: None,
        })
    }

    /// Constructs and policy-validates a canonical `Restore` manifest from a verified backup snapshot.
    pub fn build_restore(verified: &VerifiedBackupSnapshot) -> Result<Self, GuardError> {
        let snap = verified.snapshot();
        if snap.scope != StartupScope::User {
            return Err(GuardError::PolicyDenied(format!(
                "backup '{}' targets non-user scope '{}' and cannot be restored",
                snap.backup_id,
                snap.scope.as_str()
            )));
        }
        Ok(Self {
            schema_version: STARTUP_MANIFEST_SCHEMA_VERSION,
            operation: StartupAction::Restore.operation_name().to_string(),
            action: StartupAction::Restore,
            entry_id: snap.entry_id.clone(),
            name: snap.name.clone(),
            scope: snap.scope,
            kind: snap.kind,
            location: snap.location.clone(),
            expected_pre_state: None,
            target_post_state: snap.original_state,
            expected_content_sha256: None,
            backup_id: Some(snap.backup_id.clone()),
            expected_backup_payload_sha256: Some(snap.payload_sha256.clone()),
        })
    }

    /// Re-validates manifest invariants after deserialization.
    pub fn validate_invariants(&self) -> Result<(), GuardError> {
        if self.schema_version != STARTUP_MANIFEST_SCHEMA_VERSION {
            return Err(GuardError::ManifestMismatch(format!(
                "unsupported startup manifest schema_version {}",
                self.schema_version
            )));
        }
        if self.operation != self.action.operation_name() {
            return Err(GuardError::ManifestMismatch(format!(
                "startup manifest operation '{}' does not match action '{}'",
                self.operation,
                self.action.as_str()
            )));
        }
        if self.scope != StartupScope::User {
            return Err(GuardError::PolicyDenied(format!(
                "startup manifest targets disallowed scope '{}'",
                self.scope.as_str()
            )));
        }
        match self.action {
            StartupAction::Disable | StartupAction::Enable => {
                if self
                    .expected_content_sha256
                    .as_deref()
                    .unwrap_or("")
                    .is_empty()
                {
                    return Err(GuardError::ManifestMismatch(
                        "toggle manifest is missing expected_content_sha256".to_string(),
                    ));
                }
            }
            StartupAction::Restore => {
                if self.backup_id.as_deref().unwrap_or("").is_empty()
                    || self
                        .expected_backup_payload_sha256
                        .as_deref()
                        .unwrap_or("")
                        .is_empty()
                {
                    return Err(GuardError::ManifestMismatch(
                        "restore manifest is missing backup_id or expected_backup_payload_sha256"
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
            GuardError::ManifestMismatch(format!("failed to serialize startup manifest: {err}"))
        })?;
        Ok(sha256_hex_bytes(&bytes))
    }
}

/// Immutable JSON snapshot stored at `<guard_data_dir>/backups/startup/<backup_id>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartupBackupSnapshot {
    pub schema_version: u32,
    pub backup_id: String,
    pub created_epoch_ms: u64,
    pub entry_id: String,
    pub name: String,
    pub scope: StartupScope,
    pub kind: StartupKind,
    pub location: String,
    pub original_state: StartupState,
    pub format: StartupBackupFormat,
    pub reg_value_type: Option<u32>,
    pub payload_hex: String,
    pub payload_sha256: String,
    pub snapshot_hmac_sha256: String,
}

#[derive(Serialize)]
struct BackupSnapshotHmacPreimage<'a> {
    domain: &'static str,
    schema_version: u32,
    backup_id: &'a str,
    created_epoch_ms: u64,
    entry_id: &'a str,
    name: &'a str,
    scope: StartupScope,
    kind: StartupKind,
    location: &'a str,
    original_state: StartupState,
    format: StartupBackupFormat,
    reg_value_type: Option<u32>,
    payload_sha256: &'a str,
}

/// Input parameters for creating a new verified backup snapshot before mutating a startup entry.
#[derive(Debug, Clone)]
pub struct NewStartupBackup {
    pub entry_id: String,
    pub name: String,
    pub scope: StartupScope,
    pub kind: StartupKind,
    pub location: String,
    pub original_state: StartupState,
    pub format: StartupBackupFormat,
    pub reg_value_type: Option<u32>,
    pub raw_payload: Vec<u8>,
}

/// Sealed, move-only proof that a pre-mutation startup backup was written, synced, and verified on disk.
#[derive(Debug)]
pub struct BackupReceipt {
    backup_path: PathBuf,
    snapshot: StartupBackupSnapshot,
}

impl BackupReceipt {
    pub fn backup_id(&self) -> &str {
        &self.snapshot.backup_id
    }

    pub fn backup_path(&self) -> &Path {
        &self.backup_path
    }

    pub fn payload_sha256(&self) -> &str {
        &self.snapshot.payload_sha256
    }

    pub fn snapshot(&self) -> &StartupBackupSnapshot {
        &self.snapshot
    }
}

/// Sealed, move-only proof that a persisted backup passed both HMAC-SHA256 metadata authentication
/// and raw `payload_sha256` integrity verification.
#[derive(Debug)]
pub struct VerifiedBackupSnapshot {
    backup_path: PathBuf,
    snapshot: StartupBackupSnapshot,
    raw_payload: Vec<u8>,
}

impl VerifiedBackupSnapshot {
    pub fn backup_path(&self) -> &Path {
        &self.backup_path
    }

    pub fn snapshot(&self) -> &StartupBackupSnapshot {
        &self.snapshot
    }

    pub fn raw_payload_bytes(&self) -> &[u8] {
        &self.raw_payload
    }
}

/// Manages HMAC-authenticated startup backups under `<guard_data_dir>/backups/startup/`.
pub struct StartupBackupManager<'a> {
    guard_dir: PathBuf,
    keystore: &'a dyn SigningKeyProvider,
}

impl<'a> StartupBackupManager<'a> {
    pub fn new(guard_dir: impl Into<PathBuf>, keystore: &'a dyn SigningKeyProvider) -> Self {
        Self {
            guard_dir: guard_dir.into(),
            keystore,
        }
    }

    /// Returns `<guard_data_dir>/backups/startup`.
    pub fn backups_dir(&self) -> PathBuf {
        self.guard_dir.join("backups").join("startup")
    }

    /// Atomically writes, syncs, reads back, and verifies a startup backup before any OS mutation.
    pub fn create_and_verify_backup(
        &self,
        input: NewStartupBackup,
    ) -> Result<BackupReceipt, GuardError> {
        if input.scope != StartupScope::User {
            return Err(GuardError::PolicyDenied(format!(
                "refusing to create startup backup for non-user scope '{}'",
                input.scope.as_str()
            )));
        }

        let (signing_key, _status) = self.keystore.load_or_create_signing_key()?;
        let backups_dir = self.backups_dir();
        fs::create_dir_all(&backups_dir).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to create startup backups directory '{}': {err}",
                backups_dir.display()
            ))
        })?;

        let now_ms = current_epoch_ms();
        let mut rand_bytes = [0u8; 8];
        getrandom::fill(&mut rand_bytes).map_err(|err| {
            GuardError::KeyStoreFailure(format!("failed to generate backup_id: {err}"))
        })?;
        let rand_hex = encode_hex(&rand_bytes);
        let backup_id = format!("sbk-{now_ms}-{rand_hex}");

        let payload_hex = encode_hex(&input.raw_payload);
        let payload_sha256 = sha256_hex_bytes(&input.raw_payload);

        let preimage = BackupSnapshotHmacPreimage {
            domain: BACKUP_HMAC_DOMAIN,
            schema_version: STARTUP_BACKUP_SCHEMA_VERSION,
            backup_id: &backup_id,
            created_epoch_ms: now_ms,
            entry_id: &input.entry_id,
            name: &input.name,
            scope: input.scope,
            kind: input.kind,
            location: &input.location,
            original_state: input.original_state,
            format: input.format,
            reg_value_type: input.reg_value_type,
            payload_sha256: &payload_sha256,
        };
        let snapshot_hmac_sha256 = compute_snapshot_hmac_hex(&preimage, &signing_key)?;

        let snapshot = StartupBackupSnapshot {
            schema_version: STARTUP_BACKUP_SCHEMA_VERSION,
            backup_id: backup_id.clone(),
            created_epoch_ms: now_ms,
            entry_id: input.entry_id,
            name: input.name,
            scope: input.scope,
            kind: input.kind,
            location: input.location,
            original_state: input.original_state,
            format: input.format,
            reg_value_type: input.reg_value_type,
            payload_hex,
            payload_sha256,
            snapshot_hmac_sha256,
        };

        let serialized = serde_json::to_vec_pretty(&snapshot).map_err(|err| {
            GuardError::KeyStoreFailure(format!("failed to serialize backup snapshot: {err}"))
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
                        "failed to open temporary backup file '{}': {err}",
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
                    "failed to write and sync startup backup '{}': {err}",
                    tmp_path.display()
                )));
            }
        }

        if final_path.exists() {
            let _ = fs::remove_file(&tmp_path);
            return Err(GuardError::KeyStoreFailure(format!(
                "startup backup '{}' unexpectedly already exists",
                final_path.display()
            )));
        }

        if let Err(err) = fs::rename(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(GuardError::KeyStoreFailure(format!(
                "failed to finalize startup backup '{}': {err}",
                final_path.display()
            )));
        }

        // Immediate read-back verification before minting BackupReceipt.
        let verified = self.verify_backup_file(&final_path, &backup_id, &signing_key)?;
        Ok(BackupReceipt {
            backup_path: verified.backup_path,
            snapshot: verified.snapshot,
        })
    }

    /// Loads and cryptographically verifies a backup snapshot by `backup_id` (`HMAC-SHA256` + `SHA-256`).
    pub fn load_and_verify_backup(
        &self,
        backup_id: &str,
    ) -> Result<VerifiedBackupSnapshot, GuardError> {
        let trimmed = backup_id.trim();
        if !is_safe_backup_id(trimmed) {
            return Err(GuardError::PolicyDenied(format!(
                "invalid backup_id '{backup_id}'; must match safe backup identifier format"
            )));
        }

        let path = self.backups_dir().join(format!("{trimmed}.json"));
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(GuardError::PolicyDenied(format!(
                    "startup backup '{trimmed}' does not exist"
                )));
            }
            Err(err) => {
                return Err(GuardError::UnsafeTarget(format!(
                    "failed to stat startup backup '{}': {err}",
                    path.display()
                )));
            }
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(GuardError::UnsafeTarget(format!(
                "startup backup '{}' must be a regular non-symlink file",
                path.display()
            )));
        }

        let (signing_key, _status) = self.keystore.load_or_create_signing_key()?;
        self.verify_backup_file(&path, trimmed, &signing_key)
    }

    /// Lists up to `limit` startup backups (newest first), verifying both HMAC and payload SHA-256 on each.
    pub fn list_backups(
        &self,
        limit: u32,
        entry_id_filter: Option<&str>,
    ) -> Result<(u32, Vec<StartupBackupItem>), GuardError> {
        let dir = self.backups_dir();
        if !dir.exists() {
            return Ok((0, Vec::new()));
        }

        let entries = fs::read_dir(&dir).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to read startup backups directory '{}': {err}",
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
        let filter_trimmed = entry_id_filter.map(str::trim).filter(|s| !s.is_empty());

        let mut items: Vec<StartupBackupItem> = Vec::new();
        for path in json_files {
            let stem = path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();

            let raw_bytes = match fs::read(&path) {
                Ok(b) => b,
                Err(err) => {
                    if filter_trimmed.is_none() {
                        items.push(corrupt_placeholder_item(
                            stem,
                            format!("failed to read backup file: {err}"),
                        ));
                    }
                    continue;
                }
            };

            let snap: StartupBackupSnapshot = match serde_json::from_slice(&raw_bytes) {
                Ok(s) => s,
                Err(err) => {
                    if filter_trimmed.is_none() {
                        items.push(corrupt_placeholder_item(
                            stem,
                            format!("malformed backup JSON: {err}"),
                        ));
                    }
                    continue;
                }
            };

            if let Some(wanted_id) = filter_trimmed {
                if snap.entry_id != wanted_id {
                    continue;
                }
            }

            let verification = verify_loaded_snapshot(&snap, &stem, &signing_key);
            let (checksum_valid, corrupt_reason) = match verification {
                Ok(_) => (true, None),
                Err(err) => (false, Some(err.to_string())),
            };

            items.push(StartupBackupItem {
                backup_id: snap.backup_id,
                created_epoch_ms: snap.created_epoch_ms,
                entry_id: snap.entry_id,
                name: snap.name,
                scope: snap.scope,
                kind: snap.kind,
                location: snap.location,
                original_state: snap.original_state,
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
    ) -> Result<VerifiedBackupSnapshot, GuardError> {
        let bytes = fs::read(path).map_err(|err| {
            GuardError::PolicyDenied(format!(
                "failed to read startup backup '{}': {err}",
                path.display()
            ))
        })?;
        let snapshot: StartupBackupSnapshot = serde_json::from_slice(&bytes).map_err(|err| {
            GuardError::PolicyDenied(format!(
                "startup backup '{}' contains corrupted JSON: {err}",
                expected_backup_id
            ))
        })?;

        let raw_payload = verify_loaded_snapshot(&snapshot, expected_backup_id, signing_key)?;
        Ok(VerifiedBackupSnapshot {
            backup_path: path.to_path_buf(),
            snapshot,
            raw_payload,
        })
    }
}

fn verify_loaded_snapshot(
    snapshot: &StartupBackupSnapshot,
    expected_backup_id: &str,
    signing_key: &SecretSigningKey,
) -> Result<Vec<u8>, GuardError> {
    if snapshot.schema_version != STARTUP_BACKUP_SCHEMA_VERSION {
        return Err(GuardError::PolicyDenied(format!(
            "unsupported backup schema_version {} in '{}'",
            snapshot.schema_version, expected_backup_id
        )));
    }
    if snapshot.backup_id != expected_backup_id {
        return Err(GuardError::PolicyDenied(format!(
            "backup_id mismatch: file '{}' contained '{}'",
            expected_backup_id, snapshot.backup_id
        )));
    }
    if snapshot.scope != StartupScope::User {
        return Err(GuardError::PolicyDenied(format!(
            "backup '{}' targets non-user scope '{}'",
            snapshot.backup_id,
            snapshot.scope.as_str()
        )));
    }

    let provided_hmac = decode_hex(&snapshot.snapshot_hmac_sha256).map_err(|_| {
        GuardError::PolicyDenied(format!(
            "backup '{}' has non-hex snapshot_hmac_sha256",
            snapshot.backup_id
        ))
    })?;
    if provided_hmac.len() != 32 {
        return Err(GuardError::PolicyDenied(format!(
            "backup '{}' snapshot_hmac_sha256 must be 32 bytes",
            snapshot.backup_id
        )));
    }

    let preimage = BackupSnapshotHmacPreimage {
        domain: BACKUP_HMAC_DOMAIN,
        schema_version: snapshot.schema_version,
        backup_id: &snapshot.backup_id,
        created_epoch_ms: snapshot.created_epoch_ms,
        entry_id: &snapshot.entry_id,
        name: &snapshot.name,
        scope: snapshot.scope,
        kind: snapshot.kind,
        location: &snapshot.location,
        original_state: snapshot.original_state,
        format: snapshot.format,
        reg_value_type: snapshot.reg_value_type,
        payload_sha256: &snapshot.payload_sha256,
    };
    let expected_hmac = compute_snapshot_hmac_bytes(&preimage, signing_key)?;
    if !bool::from(expected_hmac.as_slice().ct_eq(&provided_hmac)) {
        return Err(GuardError::PolicyDenied(format!(
            "backup '{}' failed HMAC-SHA256 metadata authentication (tampered or wrong signing key)",
            snapshot.backup_id
        )));
    }

    let raw_payload = decode_hex(&snapshot.payload_hex).map_err(|_| {
        GuardError::PolicyDenied(format!(
            "backup '{}' payload_hex is not valid hex",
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
            "backup '{}' failed payload_sha256 integrity check (expected '{}', got '{recomputed_sha}')",
            snapshot.backup_id, snapshot.payload_sha256
        )));
    }

    if snapshot.format == StartupBackupFormat::WindowsRegistryValue
        && snapshot.reg_value_type.is_none()
    {
        return Err(GuardError::PolicyDenied(format!(
            "backup '{}' has format windows_registry_value without reg_value_type",
            snapshot.backup_id
        )));
    }

    Ok(raw_payload)
}

fn compute_snapshot_hmac_bytes(
    preimage: &BackupSnapshotHmacPreimage<'_>,
    signing_key: &SecretSigningKey,
) -> Result<[u8; 32], GuardError> {
    let bytes = serde_json::to_vec(preimage).map_err(|err| {
        GuardError::KeyStoreFailure(format!("failed to serialize backup HMAC preimage: {err}"))
    })?;
    let mut mac = HmacSha256::new_from_slice(signing_key.as_bytes()).map_err(|err| {
        GuardError::KeyStoreFailure(format!("failed to initialize backup HMAC: {err}"))
    })?;
    mac.update(&bytes);
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&tag);
    Ok(out)
}

fn compute_snapshot_hmac_hex(
    preimage: &BackupSnapshotHmacPreimage<'_>,
    signing_key: &SecretSigningKey,
) -> Result<String, GuardError> {
    let tag = compute_snapshot_hmac_bytes(preimage, signing_key)?;
    Ok(encode_hex(&tag))
}

fn is_safe_backup_id(id: &str) -> bool {
    (8..=96).contains(&id.len())
        && id.starts_with("sbk-")
        && id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'z' | b'-'))
}

fn corrupt_placeholder_item(backup_id: String, reason: String) -> StartupBackupItem {
    StartupBackupItem {
        backup_id,
        created_epoch_ms: 0,
        entry_id: String::new(),
        name: "<corrupted>".to_string(),
        scope: StartupScope::User,
        kind: StartupKind::LinuxXdgAutostart,
        location: String::new(),
        original_state: StartupState::Unknown,
        payload_sha256: String::new(),
        snapshot_hmac_sha256: String::new(),
        checksum_valid: false,
        corrupt_reason: Some(reason),
    }
}

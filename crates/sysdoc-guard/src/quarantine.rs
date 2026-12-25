//! Guarded `.sdq` quarantine vault container, SHA-256-CTR payload neutralization, and HMAC metadata verification.

use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use sysdoc_core::{QuarantineAction, QuarantineVaultItem};

use crate::deny_zone::{DenyZonePolicy, PlatformGuardContext};
use crate::error::GuardError;
use crate::hex_util::{decode_hex, encode_hex};
use crate::keystore::{SecretSigningKey, SigningKeyProvider};
use crate::startup::sha256_hex_bytes;
use crate::token::current_epoch_ms;
use crate::traits::QuarantineMutationExecution;

type HmacSha256 = Hmac<Sha256>;

/// Schema version for canonical quarantine mutation manifests.
pub const QUARANTINE_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Schema version for `.sdq` neutralized quarantine vault envelopes.
pub const QUARANTINE_VAULT_SCHEMA_VERSION: u32 = 1;

/// Non-executable 8-byte magic header prefixing every `.sdq` container (`SDQVLT01`).
pub const QUARANTINE_MAGIC: &[u8; 8] = b"SDQVLT01";

/// Hard upper bound (`128 MiB`) on a single quarantined file.
pub const MAX_QUARANTINE_FILE_BYTES: u64 = 134_217_728;

const MAX_QUARANTINE_HEADER_BYTES: usize = 65_536;
const STREAM_CHUNK_BYTES: usize = 65_536;
const QUARANTINE_VAULT_HMAC_DOMAIN: &str = "sysdoc.quarantine.vault.v1";
const QUARANTINE_CTR_DOMAIN_PREFIX: &[u8] = b"sysdoc.sdq.ctr.v1|";
const QUARANTINE_MASK_ALG: &str = "sha256_ctr_v1";

/// Canonical manifest bound by SHA-256 into `sd2.` approval tokens and `VerifiedExecutionToken` for `quarantine.*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineMutationManifest {
    pub schema_version: u32,
    pub operation: String,
    pub action: QuarantineAction,
    pub target_path: String,
    pub expected_sha256: String,
    pub file_size_bytes: u64,
    pub finding_id: Option<String>,
    pub quarantine_id: Option<String>,
}

impl QuarantineMutationManifest {
    /// Constructs and validates a canonical `Quarantine` action manifest.
    pub fn build_quarantine(
        target_path: String,
        expected_sha256: String,
        file_size_bytes: u64,
        finding_id: Option<String>,
    ) -> Result<Self, GuardError> {
        if target_path.trim().is_empty() {
            return Err(GuardError::ManifestMismatch(
                "quarantine manifest requires non-empty target_path".to_string(),
            ));
        }
        let normalized_sha = expected_sha256.trim().to_ascii_lowercase();
        if !is_lower_hex_64(&normalized_sha) {
            return Err(GuardError::ManifestMismatch(
                "quarantine manifest expected_sha256 must be a 64-character hex SHA-256 digest"
                    .to_string(),
            ));
        }
        if file_size_bytes > MAX_QUARANTINE_FILE_BYTES {
            return Err(GuardError::PolicyDenied(format!(
                "quarantine target '{}' ({} bytes) exceeds maximum vault size cap ({} bytes)",
                target_path, file_size_bytes, MAX_QUARANTINE_FILE_BYTES
            )));
        }
        let clean_finding = finding_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let manifest = Self {
            schema_version: QUARANTINE_MANIFEST_SCHEMA_VERSION,
            operation: QuarantineAction::Quarantine.operation_name().to_string(),
            action: QuarantineAction::Quarantine,
            target_path,
            expected_sha256: normalized_sha,
            file_size_bytes,
            finding_id: clean_finding,
            quarantine_id: None,
        };
        manifest.validate_invariants()?;
        Ok(manifest)
    }

    /// Constructs and validates a canonical `Restore` action manifest from a verified `.sdq` vault item.
    pub fn build_restore(verified: &VerifiedQuarantineItem) -> Result<Self, GuardError> {
        let hdr = verified.header();
        let manifest = Self {
            schema_version: QUARANTINE_MANIFEST_SCHEMA_VERSION,
            operation: QuarantineAction::Restore.operation_name().to_string(),
            action: QuarantineAction::Restore,
            target_path: hdr.original_path.clone(),
            expected_sha256: hdr.content_sha256.clone(),
            file_size_bytes: hdr.file_size_bytes,
            finding_id: hdr.finding_id.clone(),
            quarantine_id: Some(hdr.quarantine_id.clone()),
        };
        manifest.validate_invariants()?;
        Ok(manifest)
    }

    /// Constructs and validates a canonical `Purge` action manifest from an HMAC-verified `.sdq` vault item.
    pub fn build_purge(verified: &VerifiedQuarantineHeader) -> Result<Self, GuardError> {
        let hdr = verified.header();
        let manifest = Self {
            schema_version: QUARANTINE_MANIFEST_SCHEMA_VERSION,
            operation: QuarantineAction::Purge.operation_name().to_string(),
            action: QuarantineAction::Purge,
            target_path: hdr.original_path.clone(),
            expected_sha256: hdr.content_sha256.clone(),
            file_size_bytes: hdr.file_size_bytes,
            finding_id: hdr.finding_id.clone(),
            quarantine_id: Some(hdr.quarantine_id.clone()),
        };
        manifest.validate_invariants()?;
        Ok(manifest)
    }

    /// Re-validates manifest invariants after deserialization.
    pub fn validate_invariants(&self) -> Result<(), GuardError> {
        if self.schema_version != QUARANTINE_MANIFEST_SCHEMA_VERSION {
            return Err(GuardError::ManifestMismatch(format!(
                "unsupported quarantine manifest schema_version {}",
                self.schema_version
            )));
        }
        if self.operation != self.action.operation_name() {
            return Err(GuardError::ManifestMismatch(format!(
                "quarantine manifest operation '{}' does not match action '{}'",
                self.operation,
                self.action.as_str()
            )));
        }
        if self.target_path.trim().is_empty() {
            return Err(GuardError::ManifestMismatch(
                "quarantine manifest target_path must not be empty".to_string(),
            ));
        }
        if !is_lower_hex_64(&self.expected_sha256) {
            return Err(GuardError::ManifestMismatch(
                "quarantine manifest expected_sha256 is not a valid 64-char lowercase hex SHA-256"
                    .to_string(),
            ));
        }
        if self.file_size_bytes > MAX_QUARANTINE_FILE_BYTES {
            return Err(GuardError::PolicyDenied(format!(
                "quarantine manifest file_size_bytes ({}) exceeds cap ({})",
                self.file_size_bytes, MAX_QUARANTINE_FILE_BYTES
            )));
        }
        match self.action {
            QuarantineAction::Quarantine => {
                if self.quarantine_id.is_some() {
                    return Err(GuardError::ManifestMismatch(
                        "quarantine.quarantine manifest must not specify pre-existing quarantine_id"
                            .to_string(),
                    ));
                }
            }
            QuarantineAction::Restore | QuarantineAction::Purge => {
                let Some(qid) = self.quarantine_id.as_deref() else {
                    return Err(GuardError::ManifestMismatch(format!(
                        "{} manifest requires quarantine_id",
                        self.operation
                    )));
                };
                if !is_safe_quarantine_id(qid) {
                    return Err(GuardError::PolicyDenied(format!(
                        "invalid quarantine_id '{qid}' in manifest"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Computes canonical lowercase SHA-256 hex digest of this manifest.
    pub fn sha256_hex(&self) -> Result<String, GuardError> {
        self.validate_invariants()?;
        let bytes = serde_json::to_vec(self).map_err(|err| {
            GuardError::ManifestMismatch(format!("failed to serialize quarantine manifest: {err}"))
        })?;
        Ok(sha256_hex_bytes(&bytes))
    }
}

/// JSON metadata header embedded after `SDQVLT01` + 4-byte length inside `<quarantine_id>.sdq`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineEnvelopeHeader {
    pub schema_version: u32,
    pub quarantine_id: String,
    pub quarantined_epoch_ms: u64,
    pub original_path: String,
    pub file_size_bytes: u64,
    pub content_sha256: String,
    pub neutralized_sha256: String,
    pub finding_id: Option<String>,
    pub mask_alg: String,
    pub envelope_hmac_sha256: String,
}

#[derive(Serialize)]
struct QuarantineEnvelopeHmacPreimage<'a> {
    domain: &'static str,
    schema_version: u32,
    quarantine_id: &'a str,
    quarantined_epoch_ms: u64,
    original_path: &'a str,
    file_size_bytes: u64,
    content_sha256: &'a str,
    neutralized_sha256: &'a str,
    finding_id: Option<&'a str>,
    mask_alg: &'a str,
}

/// Proof that an `.sdq` container passed magic, header schema, and constant-time HMAC-SHA256 verification.
#[derive(Debug, Clone)]
pub struct VerifiedQuarantineHeader {
    vault_path: PathBuf,
    payload_offset: u64,
    header: QuarantineEnvelopeHeader,
}

impl VerifiedQuarantineHeader {
    pub fn vault_path(&self) -> &Path {
        &self.vault_path
    }

    pub fn header(&self) -> &QuarantineEnvelopeHeader {
        &self.header
    }
}

/// Proof that an `.sdq` container passed both HMAC-SHA256 header authentication AND full CTR-unmasked SHA-256 verification.
#[derive(Debug, Clone)]
pub struct VerifiedQuarantineItem {
    vault_path: PathBuf,
    payload_offset: u64,
    header: QuarantineEnvelopeHeader,
}

impl VerifiedQuarantineItem {
    pub fn vault_path(&self) -> &Path {
        &self.vault_path
    }

    pub fn payload_offset(&self) -> u64 {
        self.payload_offset
    }

    pub fn header(&self) -> &QuarantineEnvelopeHeader {
        &self.header
    }
}

/// Manages neutralized `.sdq` containers under `<guard_data_dir>/quarantine/`.
pub struct QuarantineVaultManager<'a> {
    ctx: &'a dyn PlatformGuardContext,
    keystore: &'a dyn SigningKeyProvider,
}

impl<'a> QuarantineVaultManager<'a> {
    pub fn new(ctx: &'a dyn PlatformGuardContext, keystore: &'a dyn SigningKeyProvider) -> Self {
        Self { ctx, keystore }
    }

    /// Returns `<guard_data_dir>/quarantine`.
    pub fn quarantine_dir(&self) -> PathBuf {
        self.ctx.guard_data_dir().join("quarantine")
    }

    /// Computes SHA-256 and byte length of a candidate file in a single bounded read without following symlinks.
    pub fn inspect_candidate_file_for_preview(
        &self,
        policy: &DenyZonePolicy,
        raw_path: &Path,
        expected_sha256: Option<&str>,
    ) -> Result<(PathBuf, u64, String), GuardError> {
        let validated_path = policy.validate_quarantine_target(raw_path)?;
        self.ensure_regular_non_symlink_target(raw_path, &validated_path)?;

        let file = File::open(&validated_path).map_err(|err| match err.kind() {
            ErrorKind::NotFound => GuardError::PolicyDenied(format!(
                "quarantine target '{}' does not exist",
                validated_path.display()
            )),
            ErrorKind::PermissionDenied => GuardError::PolicyDenied(format!(
                "permission denied reading quarantine target '{}': {err}",
                validated_path.display()
            )),
            _ => GuardError::UnsafeTarget(format!(
                "failed to open quarantine target '{}': {err}",
                validated_path.display()
            )),
        })?;
        let meta = file.metadata().map_err(|err| {
            GuardError::UnsafeTarget(format!(
                "failed to read metadata for '{}': {err}",
                validated_path.display()
            ))
        })?;
        if !meta.is_file() {
            return Err(GuardError::PolicyDenied(format!(
                "quarantine target '{}' must be a regular file",
                validated_path.display()
            )));
        }
        if meta.len() > MAX_QUARANTINE_FILE_BYTES {
            return Err(GuardError::PolicyDenied(format!(
                "quarantine target '{}' ({} bytes) exceeds maximum vault size cap ({} bytes)",
                validated_path.display(),
                meta.len(),
                MAX_QUARANTINE_FILE_BYTES
            )));
        }

        let (size_bytes, content_sha256) = hash_bounded_reader(file, MAX_QUARANTINE_FILE_BYTES)?;
        if let Some(exp) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
            let exp_lower = exp.to_ascii_lowercase();
            if !bool::from(content_sha256.as_bytes().ct_eq(exp_lower.as_bytes())) {
                return Err(GuardError::PolicyDenied(format!(
                    "quarantine preview expected_sha256 mismatch for '{}' (expected '{}', got '{}')",
                    validated_path.display(),
                    exp_lower,
                    content_sha256
                )));
            }
        }

        Ok((validated_path, size_bytes, content_sha256))
    }

    /// Lists up to `limit` `.sdq` items (newest first), verifying HMAC and payload SHA-256 without exposing raw bytes.
    pub fn list_items(&self, limit: u32) -> Result<(u32, Vec<QuarantineVaultItem>), GuardError> {
        let dir = self.quarantine_dir();
        if !dir.exists() {
            return Ok((0, Vec::new()));
        }
        if self.ctx.is_symlink_or_reparse_point(&dir).unwrap_or(true) {
            return Err(GuardError::UnsafeTarget(format!(
                "quarantine vault directory '{}' must not be a symlink or reparse point",
                dir.display()
            )));
        }

        let entries = fs::read_dir(&dir).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to read quarantine directory '{}': {err}",
                dir.display()
            ))
        })?;

        let mut sdq_files: Vec<PathBuf> = Vec::new();
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let file_name = entry.file_name();
            let name_str = file_name.to_string_lossy();
            if name_str.starts_with(".tmp-") || !name_str.ends_with(".sdq") {
                continue;
            }
            sdq_files.push(entry.path());
        }

        if sdq_files.is_empty() {
            return Ok((0, Vec::new()));
        }

        let (signing_key, _status) = self.keystore.load_or_create_signing_key()?;
        let mut items: Vec<QuarantineVaultItem> = Vec::with_capacity(sdq_files.len());

        for path in sdq_files {
            let stem = path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let vault_path_str = path.to_string_lossy().into_owned();

            match self.inspect_sdq_file(&path, &stem, &signing_key) {
                Ok(item) => items.push(item),
                Err(reason) => items.push(QuarantineVaultItem {
                    quarantine_id: stem,
                    quarantined_epoch_ms: 0,
                    original_path: "<corrupted>".to_string(),
                    file_size_bytes: 0,
                    content_sha256: String::new(),
                    finding_id: None,
                    vault_path: vault_path_str,
                    hmac_valid: false,
                    payload_valid: false,
                    corrupt_reason: Some(reason),
                }),
            }
        }

        items.sort_by(|a, b| {
            b.quarantined_epoch_ms
                .cmp(&a.quarantined_epoch_ms)
                .then_with(|| b.quarantine_id.cmp(&a.quarantine_id))
        });

        let total = items.len() as u32;
        items.truncate(limit as usize);
        Ok((total, items))
    }

    /// Loads and verifies `.sdq` magic, header schema, and constant-time HMAC-SHA256 signature (used for `purge` preview/apply).
    pub fn load_and_verify_header(
        &self,
        quarantine_id: &str,
    ) -> Result<VerifiedQuarantineHeader, GuardError> {
        let trimmed = quarantine_id.trim();
        if !is_safe_quarantine_id(trimmed) {
            return Err(GuardError::PolicyDenied(format!(
                "invalid quarantine_id '{quarantine_id}'; expected 'qrn-<epoch>-<16hex>'"
            )));
        }
        let vault_dir = self.quarantine_dir();
        if vault_dir.exists()
            && self
                .ctx
                .is_symlink_or_reparse_point(&vault_dir)
                .map_err(|err| {
                    GuardError::UnsafeTarget(format!(
                        "failed to inspect quarantine directory '{}': {err}",
                        vault_dir.display()
                    ))
                })?
        {
            return Err(GuardError::UnsafeTarget(format!(
                "quarantine directory '{}' must not be a symlink or reparse point",
                vault_dir.display()
            )));
        }

        let path = vault_dir.join(format!("{trimmed}.sdq"));
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(GuardError::PolicyDenied(format!(
                    "quarantine item '{trimmed}' does not exist"
                )));
            }
            Err(err) => {
                return Err(GuardError::UnsafeTarget(format!(
                    "failed to stat quarantine item '{}': {err}",
                    path.display()
                )));
            }
        };
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || self.ctx.is_symlink_or_reparse_point(&path).unwrap_or(true)
        {
            return Err(GuardError::UnsafeTarget(format!(
                "quarantine container '{}' must be a regular non-symlink file",
                path.display()
            )));
        }

        let (signing_key, _status) = self.keystore.load_or_create_signing_key()?;
        let mut file = File::open(&path).map_err(|err| {
            GuardError::PolicyDenied(format!(
                "failed to open quarantine container '{}': {err}",
                path.display()
            ))
        })?;
        let (header, payload_offset) = read_and_verify_header(&mut file, trimmed, &signing_key)?;
        Ok(VerifiedQuarantineHeader {
            vault_path: path,
            payload_offset,
            header,
        })
    }

    /// Loads and verifies BOTH `.sdq` HMAC-SHA256 header authentication AND full CTR-unmasked payload SHA-256.
    pub fn load_and_verify_item(
        &self,
        quarantine_id: &str,
    ) -> Result<VerifiedQuarantineItem, GuardError> {
        let verified_hdr = self.load_and_verify_header(quarantine_id)?;
        let (signing_key, _status) = self.keystore.load_or_create_signing_key()?;
        let mut file = File::open(&verified_hdr.vault_path).map_err(|err| {
            GuardError::PolicyDenied(format!(
                "failed to open quarantine container '{}': {err}",
                verified_hdr.vault_path.display()
            ))
        })?;
        verify_sdq_payload_stream(
            &mut file,
            verified_hdr.payload_offset,
            &verified_hdr.header,
            &signing_key,
        )?;
        Ok(VerifiedQuarantineItem {
            vault_path: verified_hdr.vault_path,
            payload_offset: verified_hdr.payload_offset,
            header: verified_hdr.header,
        })
    }

    /// Executes a verified `Quarantine` mutation (**Vault-First -> Read-Back Verify -> Unlink with Rollback**).
    pub fn execute_quarantine(
        &self,
        manifest: &QuarantineMutationManifest,
    ) -> Result<QuarantineMutationExecution, GuardError> {
        let policy = DenyZonePolicy::from_context_strict(self.ctx)?;
        let raw_target = Path::new(&manifest.target_path);
        let validated_target = policy.validate_quarantine_target(raw_target)?;
        self.ensure_regular_non_symlink_target(raw_target, &validated_target)?;

        let vault_dir = self.ensure_safe_vault_dir()?;
        let (signing_key, _status) = self.keystore.load_or_create_signing_key()?;

        let now_ms = current_epoch_ms();
        let mut rand_bytes = [0u8; 8];
        getrandom::fill(&mut rand_bytes).map_err(|err| {
            GuardError::KeyStoreFailure(format!("failed to generate quarantine_id: {err}"))
        })?;
        let quarantine_id = format!("qrn-{now_ms}-{}", encode_hex(&rand_bytes));

        // Open source file ONCE and verify metadata + bounded streaming TOCTOU SHA-256 while writing CTR-masked temp body.
        let mut src_file = File::open(&validated_target).map_err(|err| match err.kind() {
            ErrorKind::NotFound => GuardError::PolicyDenied(format!(
                "TOCTOU check failed: quarantine target '{}' disappeared before vaulting",
                validated_target.display()
            )),
            _ => GuardError::UnsafeTarget(format!(
                "failed to open quarantine target '{}': {err}",
                validated_target.display()
            )),
        })?;
        let src_meta = src_file.metadata().map_err(|err| {
            GuardError::UnsafeTarget(format!(
                "failed to stat open quarantine target '{}': {err}",
                validated_target.display()
            ))
        })?;
        if !src_meta.is_file() {
            return Err(GuardError::PolicyDenied(format!(
                "TOCTOU check failed: '{}' is not a regular file",
                validated_target.display()
            )));
        }
        if src_meta.len() > MAX_QUARANTINE_FILE_BYTES {
            return Err(GuardError::PolicyDenied(format!(
                "quarantine target '{}' ({} bytes) exceeds maximum vault size cap ({} bytes)",
                validated_target.display(),
                src_meta.len(),
                MAX_QUARANTINE_FILE_BYTES
            )));
        }

        let tmp_body_path = vault_dir.join(format!(".tmp-body-{quarantine_id}.bin"));
        let tmp_sdq_path = vault_dir.join(format!(".tmp-{quarantine_id}.sdq"));
        let final_sdq_path = vault_dir.join(format!("{quarantine_id}.sdq"));

        let stream_res = (|| -> Result<(u64, String, String), GuardError> {
            let mut body_out =
                self.ctx
                    .create_private_vault_file(&tmp_body_path)
                    .map_err(|err| {
                        GuardError::KeyStoreFailure(format!(
                            "failed to create temporary vault payload '{}': {err}",
                            tmp_body_path.display()
                        ))
                    })?;

            let mut plain_hasher = Sha256::new();
            let mut masked_hasher = Sha256::new();
            let mut total_bytes: u64 = 0;
            let mut buf = vec![0u8; STREAM_CHUNK_BYTES];

            loop {
                let n = src_file.read(&mut buf).map_err(|err| {
                    GuardError::UnsafeTarget(format!(
                        "failed while reading quarantine target '{}': {err}",
                        validated_target.display()
                    ))
                })?;
                if n == 0 {
                    break;
                }
                let next_total = total_bytes.saturating_add(n as u64);
                if next_total > MAX_QUARANTINE_FILE_BYTES {
                    return Err(GuardError::PolicyDenied(format!(
                        "quarantine target '{}' grew beyond vault size cap ({} bytes) during read",
                        validated_target.display(),
                        MAX_QUARANTINE_FILE_BYTES
                    )));
                }
                let chunk = &mut buf[..n];
                plain_hasher.update(&*chunk);
                apply_sdq_ctr_keystream(&signing_key, &quarantine_id, total_bytes, chunk);
                masked_hasher.update(&*chunk);
                body_out.write_all(chunk).map_err(|err| {
                    GuardError::KeyStoreFailure(format!(
                        "failed writing neutralized vault payload: {err}"
                    ))
                })?;
                total_bytes = next_total;
            }
            body_out.flush().map_err(|err| {
                GuardError::KeyStoreFailure(format!(
                    "failed flushing temporary vault payload: {err}"
                ))
            })?;

            let content_sha256 = encode_hex(&plain_hasher.finalize());
            let neutralized_sha256 = encode_hex(&masked_hasher.finalize());
            Ok((total_bytes, content_sha256, neutralized_sha256))
        })();
        // Release the Windows source file handle before unlinking later!
        drop(src_file);

        let (actual_size, actual_sha256, neutralized_sha256) = match stream_res {
            Ok(v) => v,
            Err(err) => {
                let _ = fs::remove_file(&tmp_body_path);
                return Err(err);
            }
        };

        if actual_size != manifest.file_size_bytes
            || !bool::from(
                actual_sha256
                    .as_bytes()
                    .ct_eq(manifest.expected_sha256.as_bytes()),
            )
        {
            let _ = fs::remove_file(&tmp_body_path);
            return Err(GuardError::PolicyDenied(format!(
                "TOCTOU verification failed for '{}': expected ({} bytes, sha256={}), observed ({} bytes, sha256={})",
                validated_target.display(),
                manifest.file_size_bytes,
                manifest.expected_sha256,
                actual_size,
                actual_sha256
            )));
        }

        let original_path_str = validated_target.to_string_lossy().into_owned();
        let preimage = QuarantineEnvelopeHmacPreimage {
            domain: QUARANTINE_VAULT_HMAC_DOMAIN,
            schema_version: QUARANTINE_VAULT_SCHEMA_VERSION,
            quarantine_id: &quarantine_id,
            quarantined_epoch_ms: now_ms,
            original_path: &original_path_str,
            file_size_bytes: actual_size,
            content_sha256: &actual_sha256,
            neutralized_sha256: &neutralized_sha256,
            finding_id: manifest.finding_id.as_deref(),
            mask_alg: QUARANTINE_MASK_ALG,
        };
        let envelope_hmac_sha256 = compute_envelope_hmac_hex(&preimage, &signing_key)?;

        let header = QuarantineEnvelopeHeader {
            schema_version: QUARANTINE_VAULT_SCHEMA_VERSION,
            quarantine_id: quarantine_id.clone(),
            quarantined_epoch_ms: now_ms,
            original_path: original_path_str.clone(),
            file_size_bytes: actual_size,
            content_sha256: actual_sha256.clone(),
            neutralized_sha256,
            finding_id: manifest.finding_id.clone(),
            mask_alg: QUARANTINE_MASK_ALG.to_string(),
            envelope_hmac_sha256,
        };

        let header_bytes = match serde_json::to_vec(&header) {
            Ok(b) if b.len() <= MAX_QUARANTINE_HEADER_BYTES => b,
            Ok(b) => {
                let _ = fs::remove_file(&tmp_body_path);
                return Err(GuardError::PolicyDenied(format!(
                    "quarantine header size ({} bytes) exceeds maximum ({} bytes)",
                    b.len(),
                    MAX_QUARANTINE_HEADER_BYTES
                )));
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp_body_path);
                return Err(GuardError::KeyStoreFailure(format!(
                    "failed to serialize quarantine envelope header: {err}"
                )));
            }
        };

        let assemble_res = (|| -> Result<(), GuardError> {
            let mut sdq_out = self
                .ctx
                .create_private_vault_file(&tmp_sdq_path)
                .map_err(|err| {
                    GuardError::KeyStoreFailure(format!(
                        "failed to open temporary .sdq container '{}': {err}",
                        tmp_sdq_path.display()
                    ))
                })?;
            sdq_out.write_all(QUARANTINE_MAGIC).map_err(|err| {
                GuardError::KeyStoreFailure(format!("failed writing .sdq magic: {err}"))
            })?;
            let hdr_len_be = (header_bytes.len() as u32).to_be_bytes();
            sdq_out.write_all(&hdr_len_be).map_err(|err| {
                GuardError::KeyStoreFailure(format!("failed writing .sdq header len: {err}"))
            })?;
            sdq_out.write_all(&header_bytes).map_err(|err| {
                GuardError::KeyStoreFailure(format!("failed writing .sdq header JSON: {err}"))
            })?;

            let mut body_in = File::open(&tmp_body_path).map_err(|err| {
                GuardError::KeyStoreFailure(format!(
                    "failed reopening temporary vault payload: {err}"
                ))
            })?;
            std::io::copy(&mut body_in, &mut sdq_out).map_err(|err| {
                GuardError::KeyStoreFailure(format!("failed assembling .sdq container: {err}"))
            })?;
            sdq_out
                .flush()
                .and_then(|()| sdq_out.sync_all())
                .map_err(|err| {
                    GuardError::KeyStoreFailure(format!("failed syncing .sdq container: {err}"))
                })?;
            Ok(())
        })();

        let _ = fs::remove_file(&tmp_body_path);
        if let Err(err) = assemble_res {
            let _ = fs::remove_file(&tmp_sdq_path);
            return Err(err);
        }

        if final_sdq_path.exists() {
            let _ = fs::remove_file(&tmp_sdq_path);
            return Err(GuardError::KeyStoreFailure(format!(
                "quarantine container '{}' unexpectedly already exists",
                final_sdq_path.display()
            )));
        }

        if let Err(err) = fs::rename(&tmp_sdq_path, &final_sdq_path) {
            let _ = fs::remove_file(&tmp_sdq_path);
            return Err(GuardError::KeyStoreFailure(format!(
                "failed finalizing quarantine container '{}': {err}",
                final_sdq_path.display()
            )));
        }

        // Read-back verification of the finalized .sdq container BEFORE unlinking the original file!
        if let Err(err) = self.load_and_verify_item(&quarantine_id) {
            let _ = fs::remove_file(&final_sdq_path);
            return Err(err);
        }

        // Unlink original file; if removal fails (e.g., locked file on Windows), immediately roll back the .sdq container!
        if let Err(err) = fs::remove_file(&validated_target) {
            let _ = fs::remove_file(&final_sdq_path);
            return Err(GuardError::UnsafeTarget(format!(
                "failed to remove original target '{}' after vault verification (rolled back '{}'): {err}",
                validated_target.display(),
                quarantine_id
            )));
        }

        let post_check_verified =
            fs::symlink_metadata(&validated_target).is_err() && final_sdq_path.is_file();

        Ok(QuarantineMutationExecution {
            action: QuarantineAction::Quarantine,
            quarantine_id,
            original_path: original_path_str,
            vault_path: final_sdq_path.to_string_lossy().into_owned(),
            content_sha256: actual_sha256,
            file_size_bytes: actual_size,
            finding_id: manifest.finding_id.clone(),
            vault_verified: true,
            post_check_verified,
        })
    }

    /// Executes a verified `Restore` mutation (verifies `.sdq` HMAC + SHA-256, refuses overwrite, restores verbatim bytes).
    pub fn execute_restore(
        &self,
        manifest: &QuarantineMutationManifest,
    ) -> Result<QuarantineMutationExecution, GuardError> {
        let policy = DenyZonePolicy::from_context_strict(self.ctx)?;
        let Some(quarantine_id) = manifest.quarantine_id.as_deref() else {
            return Err(GuardError::ManifestMismatch(
                "quarantine.restore manifest is missing quarantine_id".to_string(),
            ));
        };

        let verified = self.load_and_verify_item(quarantine_id)?;
        let hdr = verified.header();
        if !bool::from(
            hdr.content_sha256
                .as_bytes()
                .ct_eq(manifest.expected_sha256.as_bytes()),
        ) {
            return Err(GuardError::ManifestMismatch(format!(
                "quarantine item '{}' content_sha256 does not match signed restore manifest",
                quarantine_id
            )));
        }

        let raw_dest = Path::new(&hdr.original_path);
        let validated_dest = policy.validate_quarantine_target(raw_dest)?;

        let Some(parent) = validated_dest.parent() else {
            return Err(GuardError::DenyZoneViolation(format!(
                "restore destination '{}' has no valid parent directory",
                validated_dest.display()
            )));
        };
        let parent_meta = fs::symlink_metadata(parent).map_err(|err| {
            GuardError::PolicyDenied(format!(
                "restore destination parent directory '{}' does not exist or is inaccessible: {err}",
                parent.display()
            ))
        })?;
        if !parent_meta.is_dir()
            || parent_meta.file_type().is_symlink()
            || self.ctx.is_symlink_or_reparse_point(parent).unwrap_or(true)
        {
            return Err(GuardError::PolicyDenied(format!(
                "restore destination parent '{}' must be a real non-symlink directory",
                parent.display()
            )));
        }

        match fs::symlink_metadata(&validated_dest) {
            Ok(_) => {
                return Err(GuardError::PolicyDenied(format!(
                    "refusing to restore '{}': destination '{}' already exists",
                    quarantine_id,
                    validated_dest.display()
                )));
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(GuardError::UnsafeTarget(format!(
                    "failed to inspect restore destination '{}': {err}",
                    validated_dest.display()
                )));
            }
        }

        let (signing_key, _status) = self.keystore.load_or_create_signing_key()?;
        let tmp_restore = parent.join(format!(".sysdoc-restore-{quarantine_id}.tmp"));
        let _ = fs::remove_file(&tmp_restore);

        let unmask_res = (|| -> Result<(), GuardError> {
            let mut sdq_file = File::open(verified.vault_path()).map_err(|err| {
                GuardError::PolicyDenied(format!(
                    "failed opening quarantine container '{}': {err}",
                    verified.vault_path().display()
                ))
            })?;
            sdq_file
                .seek(SeekFrom::Start(verified.payload_offset()))
                .map_err(|err| {
                    GuardError::PolicyDenied(format!("failed seeking .sdq payload: {err}"))
                })?;

            let mut out = self
                .ctx
                .create_private_vault_file(&tmp_restore)
                .map_err(|err| {
                    GuardError::UnsafeTarget(format!(
                        "failed creating staging restore file '{}': {err}",
                        tmp_restore.display()
                    ))
                })?;

            let mut plain_hasher = Sha256::new();
            let mut offset: u64 = 0;
            let mut buf = vec![0u8; STREAM_CHUNK_BYTES];

            loop {
                let n = sdq_file.read(&mut buf).map_err(|err| {
                    GuardError::UnsafeTarget(format!("failed reading .sdq payload: {err}"))
                })?;
                if n == 0 {
                    break;
                }
                let chunk = &mut buf[..n];
                apply_sdq_ctr_keystream(&signing_key, quarantine_id, offset, chunk);
                plain_hasher.update(&*chunk);
                out.write_all(chunk).map_err(|err| {
                    GuardError::UnsafeTarget(format!("failed writing staging restore file: {err}"))
                })?;
                offset = offset.saturating_add(n as u64);
            }

            if offset != hdr.file_size_bytes {
                return Err(GuardError::PolicyDenied(format!(
                    "quarantine item '{}' truncated during restore (expected {} bytes, got {})",
                    quarantine_id, hdr.file_size_bytes, offset
                )));
            }
            let restored_sha = encode_hex(&plain_hasher.finalize());
            if !bool::from(restored_sha.as_bytes().ct_eq(hdr.content_sha256.as_bytes())) {
                return Err(GuardError::PolicyDenied(format!(
                    "quarantine item '{}' unmasked SHA-256 mismatch during restore",
                    quarantine_id
                )));
            }

            out.flush().and_then(|()| out.sync_all()).map_err(|err| {
                GuardError::UnsafeTarget(format!("failed syncing restored file: {err}"))
            })?;
            Ok(())
        })();

        if let Err(err) = unmask_res {
            let _ = fs::remove_file(&tmp_restore);
            return Err(err);
        }

        // Kernel-atomic no-overwrite placement via hard_link (+ fallback to NotFound check + rename on filesystems without hard links).
        match fs::hard_link(&tmp_restore, &validated_dest) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_restore);
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp_restore);
                return Err(GuardError::PolicyDenied(format!(
                    "refusing to restore '{}': destination '{}' already exists",
                    quarantine_id,
                    validated_dest.display()
                )));
            }
            Err(_) => {
                if fs::symlink_metadata(&validated_dest).is_ok() {
                    let _ = fs::remove_file(&tmp_restore);
                    return Err(GuardError::PolicyDenied(format!(
                        "refusing to restore '{}': destination '{}' already exists",
                        quarantine_id,
                        validated_dest.display()
                    )));
                }
                if let Err(rename_err) = fs::rename(&tmp_restore, &validated_dest) {
                    let _ = fs::remove_file(&tmp_restore);
                    return Err(GuardError::UnsafeTarget(format!(
                        "failed finalizing restored file '{}': {rename_err}",
                        validated_dest.display()
                    )));
                }
            }
        }

        // Post-verify restored file SHA-256 before removing .sdq container from vault.
        let post_file = File::open(&validated_dest).map_err(|err| {
            GuardError::UnsafeTarget(format!(
                "failed opening restored file '{}' for post-verification: {err}",
                validated_dest.display()
            ))
        })?;
        let (post_size, post_sha) = hash_bounded_reader(post_file, MAX_QUARANTINE_FILE_BYTES)?;
        let post_ok = post_size == hdr.file_size_bytes
            && bool::from(post_sha.as_bytes().ct_eq(hdr.content_sha256.as_bytes()));
        if !post_ok {
            return Err(GuardError::UnsafeTarget(format!(
                "post-restore integrity check failed for '{}'",
                validated_dest.display()
            )));
        }

        let _ = fs::remove_file(verified.vault_path());
        let post_check_verified = post_ok && fs::symlink_metadata(verified.vault_path()).is_err();

        Ok(QuarantineMutationExecution {
            action: QuarantineAction::Restore,
            quarantine_id: hdr.quarantine_id.clone(),
            original_path: validated_dest.to_string_lossy().into_owned(),
            vault_path: verified.vault_path().to_string_lossy().into_owned(),
            content_sha256: hdr.content_sha256.clone(),
            file_size_bytes: hdr.file_size_bytes,
            finding_id: hdr.finding_id.clone(),
            vault_verified: true,
            post_check_verified,
        })
    }

    /// Executes a verified `Purge` mutation (verifies `.sdq` HMAC and permanently removes the container).
    pub fn execute_purge(
        &self,
        manifest: &QuarantineMutationManifest,
    ) -> Result<QuarantineMutationExecution, GuardError> {
        let _policy = DenyZonePolicy::from_context_strict(self.ctx)?;
        let Some(quarantine_id) = manifest.quarantine_id.as_deref() else {
            return Err(GuardError::ManifestMismatch(
                "quarantine.purge manifest is missing quarantine_id".to_string(),
            ));
        };

        let verified = self.load_and_verify_header(quarantine_id)?;
        let hdr = verified.header();
        fs::remove_file(verified.vault_path()).map_err(|err| {
            GuardError::UnsafeTarget(format!(
                "failed to purge quarantine container '{}': {err}",
                verified.vault_path().display()
            ))
        })?;
        let post_check_verified = fs::symlink_metadata(verified.vault_path()).is_err();

        Ok(QuarantineMutationExecution {
            action: QuarantineAction::Purge,
            quarantine_id: hdr.quarantine_id.clone(),
            original_path: hdr.original_path.clone(),
            vault_path: verified.vault_path().to_string_lossy().into_owned(),
            content_sha256: hdr.content_sha256.clone(),
            file_size_bytes: hdr.file_size_bytes,
            finding_id: hdr.finding_id.clone(),
            vault_verified: true,
            post_check_verified,
        })
    }

    fn ensure_safe_vault_dir(&self) -> Result<PathBuf, GuardError> {
        let guard_dir = self.ctx.guard_data_dir();
        self.ctx
            .ensure_private_vault_dir(&guard_dir)
            .map_err(|err| {
                GuardError::KeyStoreFailure(format!(
                    "failed creating guard directory '{}': {err}",
                    guard_dir.display()
                ))
            })?;
        if self
            .ctx
            .is_symlink_or_reparse_point(&guard_dir)
            .unwrap_or(true)
        {
            return Err(GuardError::UnsafeTarget(format!(
                "guard data directory '{}' must not be a symlink or reparse point",
                guard_dir.display()
            )));
        }
        let vault_dir = guard_dir.join("quarantine");
        self.ctx
            .ensure_private_vault_dir(&vault_dir)
            .map_err(|err| {
                GuardError::KeyStoreFailure(format!(
                    "failed creating quarantine directory '{}': {err}",
                    vault_dir.display()
                ))
            })?;
        if self
            .ctx
            .is_symlink_or_reparse_point(&vault_dir)
            .unwrap_or(true)
        {
            return Err(GuardError::UnsafeTarget(format!(
                "quarantine directory '{}' must not be a symlink or reparse point",
                vault_dir.display()
            )));
        }
        Ok(vault_dir)
    }

    fn ensure_regular_non_symlink_target(
        &self,
        raw_path: &Path,
        validated_path: &Path,
    ) -> Result<(), GuardError> {
        for candidate in [raw_path, validated_path] {
            let meta = match fs::symlink_metadata(candidate) {
                Ok(m) => m,
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    return Err(GuardError::PolicyDenied(format!(
                        "quarantine target '{}' does not exist",
                        candidate.display()
                    )));
                }
                Err(err) => {
                    return Err(GuardError::UnsafeTarget(format!(
                        "failed to stat quarantine target '{}': {err}",
                        candidate.display()
                    )));
                }
            };
            let is_link = meta.file_type().is_symlink()
                || self
                    .ctx
                    .is_symlink_or_reparse_point(candidate)
                    .map_err(|err| {
                        GuardError::UnsafeTarget(format!(
                            "failed checking symlink/reparse status of '{}': {err}",
                            candidate.display()
                        ))
                    })?;
            if is_link {
                return Err(GuardError::PolicyDenied(format!(
                    "quarantine target '{}' must not be a symlink or reparse point",
                    candidate.display()
                )));
            }
            if !meta.is_file() {
                return Err(GuardError::PolicyDenied(format!(
                    "quarantine target '{}' must be a regular file",
                    candidate.display()
                )));
            }
        }
        if let Some(parent) = raw_path.parent() {
            if !parent.as_os_str().is_empty()
                && self
                    .ctx
                    .is_symlink_or_reparse_point(parent)
                    .unwrap_or(false)
            {
                return Err(GuardError::PolicyDenied(format!(
                    "quarantine target parent '{}' must not be a symlink or reparse point",
                    parent.display()
                )));
            }
        }
        Ok(())
    }

    fn inspect_sdq_file(
        &self,
        path: &Path,
        expected_id: &str,
        signing_key: &SecretSigningKey,
    ) -> Result<QuarantineVaultItem, String> {
        let meta = fs::symlink_metadata(path).map_err(|e| format!("failed to stat .sdq: {e}"))?;
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || self.ctx.is_symlink_or_reparse_point(path).unwrap_or(true)
        {
            return Err("vault entry is a symlink, reparse point, or non-regular file".to_string());
        }

        let mut file = File::open(path).map_err(|e| format!("failed to open .sdq: {e}"))?;
        let vault_path_str = path.to_string_lossy().into_owned();

        let (header, payload_offset) =
            match read_and_verify_header(&mut file, expected_id, signing_key) {
                Ok(v) => v,
                Err(err) => {
                    return Ok(QuarantineVaultItem {
                        quarantine_id: expected_id.to_string(),
                        quarantined_epoch_ms: 0,
                        original_path: "<unverified>".to_string(),
                        file_size_bytes: 0,
                        content_sha256: String::new(),
                        finding_id: None,
                        vault_path: vault_path_str,
                        hmac_valid: false,
                        payload_valid: false,
                        corrupt_reason: Some(err.to_string()),
                    });
                }
            };

        let (payload_valid, corrupt_reason) =
            match verify_sdq_payload_stream(&mut file, payload_offset, &header, signing_key) {
                Ok(()) => (true, None),
                Err(err) => (false, Some(err.to_string())),
            };

        Ok(QuarantineVaultItem {
            quarantine_id: header.quarantine_id,
            quarantined_epoch_ms: header.quarantined_epoch_ms,
            original_path: header.original_path,
            file_size_bytes: header.file_size_bytes,
            content_sha256: header.content_sha256,
            finding_id: header.finding_id,
            vault_path: vault_path_str,
            hmac_valid: true,
            payload_valid,
            corrupt_reason,
        })
    }
}

/// Applies the deterministic SHA-256-CTR keystream in-place over `buf` starting at `byte_offset`:
/// `block_k = SHA256("sysdoc.sdq.ctr.v1|" || signing_key || "|" || quarantine_id || k_u64_be)`.
pub(crate) fn apply_sdq_ctr_keystream(
    signing_key: &SecretSigningKey,
    quarantine_id: &str,
    byte_offset: u64,
    buf: &mut [u8],
) {
    let mut pos = 0usize;
    while pos < buf.len() {
        let global_offset = byte_offset.saturating_add(pos as u64);
        let block_index = global_offset / 32;
        let block_offset = (global_offset % 32) as usize;
        let keystream = derive_ctr_block(signing_key, quarantine_id, block_index);
        let take = (32 - block_offset).min(buf.len() - pos);
        for i in 0..take {
            buf[pos + i] ^= keystream[block_offset + i];
        }
        pos += take;
    }
}

fn derive_ctr_block(
    signing_key: &SecretSigningKey,
    quarantine_id: &str,
    block_index: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(QUARANTINE_CTR_DOMAIN_PREFIX);
    hasher.update(signing_key.as_bytes());
    hasher.update(b"|");
    hasher.update(quarantine_id.as_bytes());
    hasher.update(block_index.to_be_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn read_and_verify_header(
    file: &mut File,
    expected_quarantine_id: &str,
    signing_key: &SecretSigningKey,
) -> Result<(QuarantineEnvelopeHeader, u64), GuardError> {
    file.seek(SeekFrom::Start(0)).map_err(|err| {
        GuardError::PolicyDenied(format!("failed seeking quarantine header: {err}"))
    })?;

    let mut magic = [0u8; 8];
    file.read_exact(&mut magic).map_err(|err| {
        GuardError::PolicyDenied(format!(
            "quarantine item '{expected_quarantine_id}' is truncated or unreadable: {err}"
        ))
    })?;
    if &magic != QUARANTINE_MAGIC {
        return Err(GuardError::PolicyDenied(format!(
            "quarantine item '{expected_quarantine_id}' has invalid .sdq magic header"
        )));
    }

    let mut len_bytes = [0u8; 4];
    file.read_exact(&mut len_bytes).map_err(|err| {
        GuardError::PolicyDenied(format!(
            "quarantine item '{expected_quarantine_id}' header length is truncated: {err}"
        ))
    })?;
    let header_len = u32::from_be_bytes(len_bytes) as usize;
    if header_len == 0 || header_len > MAX_QUARANTINE_HEADER_BYTES {
        return Err(GuardError::PolicyDenied(format!(
            "quarantine item '{expected_quarantine_id}' has out-of-bounds header length {header_len}"
        )));
    }

    let mut header_buf = vec![0u8; header_len];
    file.read_exact(&mut header_buf).map_err(|err| {
        GuardError::PolicyDenied(format!(
            "quarantine item '{expected_quarantine_id}' header JSON is truncated: {err}"
        ))
    })?;
    let header: QuarantineEnvelopeHeader = serde_json::from_slice(&header_buf).map_err(|err| {
        GuardError::PolicyDenied(format!(
            "quarantine item '{expected_quarantine_id}' contains malformed header JSON: {err}"
        ))
    })?;

    if header.schema_version != QUARANTINE_VAULT_SCHEMA_VERSION {
        return Err(GuardError::PolicyDenied(format!(
            "unsupported quarantine schema_version {} in '{expected_quarantine_id}'",
            header.schema_version
        )));
    }
    if header.quarantine_id != expected_quarantine_id {
        return Err(GuardError::PolicyDenied(format!(
            "quarantine_id mismatch: file '{expected_quarantine_id}' contained '{}'",
            header.quarantine_id
        )));
    }
    if header.mask_alg != QUARANTINE_MASK_ALG {
        return Err(GuardError::PolicyDenied(format!(
            "unsupported quarantine mask_alg '{}' in '{expected_quarantine_id}'",
            header.mask_alg
        )));
    }
    if header.file_size_bytes > MAX_QUARANTINE_FILE_BYTES {
        return Err(GuardError::PolicyDenied(format!(
            "quarantine item '{expected_quarantine_id}' exceeds size cap ({})",
            header.file_size_bytes
        )));
    }

    let provided_hmac = decode_hex(&header.envelope_hmac_sha256).map_err(|_| {
        GuardError::PolicyDenied(format!(
            "quarantine item '{expected_quarantine_id}' has non-hex envelope_hmac_sha256"
        ))
    })?;
    if provided_hmac.len() != 32 {
        return Err(GuardError::PolicyDenied(format!(
            "quarantine item '{expected_quarantine_id}' envelope_hmac_sha256 must be 32 bytes"
        )));
    }

    let preimage = QuarantineEnvelopeHmacPreimage {
        domain: QUARANTINE_VAULT_HMAC_DOMAIN,
        schema_version: header.schema_version,
        quarantine_id: &header.quarantine_id,
        quarantined_epoch_ms: header.quarantined_epoch_ms,
        original_path: &header.original_path,
        file_size_bytes: header.file_size_bytes,
        content_sha256: &header.content_sha256,
        neutralized_sha256: &header.neutralized_sha256,
        finding_id: header.finding_id.as_deref(),
        mask_alg: &header.mask_alg,
    };
    let expected_hmac = compute_envelope_hmac_bytes(&preimage, signing_key)?;
    if !bool::from(expected_hmac.as_slice().ct_eq(&provided_hmac)) {
        return Err(GuardError::PolicyDenied(format!(
            "quarantine item '{expected_quarantine_id}' failed HMAC-SHA256 authentication (tampered or wrong signing key)"
        )));
    }

    let payload_offset = 12u64 + (header_len as u64);
    Ok((header, payload_offset))
}

fn verify_sdq_payload_stream(
    file: &mut File,
    payload_offset: u64,
    header: &QuarantineEnvelopeHeader,
    signing_key: &SecretSigningKey,
) -> Result<(), GuardError> {
    file.seek(SeekFrom::Start(payload_offset)).map_err(|err| {
        GuardError::PolicyDenied(format!("failed seeking .sdq payload stream: {err}"))
    })?;

    let mut masked_hasher = Sha256::new();
    let mut plain_hasher = Sha256::new();
    let mut total_bytes: u64 = 0;
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];

    loop {
        let n = file.read(&mut buf).map_err(|err| {
            GuardError::PolicyDenied(format!("failed reading .sdq payload stream: {err}"))
        })?;
        if n == 0 {
            break;
        }
        let next_total = total_bytes.saturating_add(n as u64);
        if next_total > MAX_QUARANTINE_FILE_BYTES {
            return Err(GuardError::PolicyDenied(format!(
                "quarantine item '{}' payload exceeds maximum vault size cap",
                header.quarantine_id
            )));
        }
        let chunk = &mut buf[..n];
        masked_hasher.update(&*chunk);
        apply_sdq_ctr_keystream(signing_key, &header.quarantine_id, total_bytes, chunk);
        plain_hasher.update(&*chunk);
        total_bytes = next_total;
    }

    if total_bytes != header.file_size_bytes {
        return Err(GuardError::PolicyDenied(format!(
            "quarantine item '{}' payload size mismatch (expected {} bytes, got {})",
            header.quarantine_id, header.file_size_bytes, total_bytes
        )));
    }

    let actual_masked = encode_hex(&masked_hasher.finalize());
    if !bool::from(
        actual_masked
            .as_bytes()
            .ct_eq(header.neutralized_sha256.as_bytes()),
    ) {
        return Err(GuardError::PolicyDenied(format!(
            "quarantine item '{}' failed neutralized_sha256 integrity check",
            header.quarantine_id
        )));
    }

    let actual_plain = encode_hex(&plain_hasher.finalize());
    if !bool::from(
        actual_plain
            .as_bytes()
            .ct_eq(header.content_sha256.as_bytes()),
    ) {
        return Err(GuardError::PolicyDenied(format!(
            "quarantine item '{}' failed unmasked content_sha256 integrity check",
            header.quarantine_id
        )));
    }

    Ok(())
}

fn hash_bounded_reader(mut reader: impl Read, max_bytes: u64) -> Result<(u64, String), GuardError> {
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = [0u8; 16_384];
    loop {
        let n = reader.read(&mut buf).map_err(|err| {
            GuardError::UnsafeTarget(format!("failed reading target bytes for SHA-256: {err}"))
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(GuardError::PolicyDenied(format!(
                "file exceeds maximum supported vault size ({max_bytes} bytes)"
            )));
        }
        hasher.update(&buf[..n]);
    }
    Ok((total, encode_hex(&hasher.finalize())))
}

fn compute_envelope_hmac_bytes(
    preimage: &QuarantineEnvelopeHmacPreimage<'_>,
    signing_key: &SecretSigningKey,
) -> Result<[u8; 32], GuardError> {
    let bytes = serde_json::to_vec(preimage).map_err(|err| {
        GuardError::KeyStoreFailure(format!(
            "failed serializing quarantine HMAC preimage: {err}"
        ))
    })?;
    let mut mac = HmacSha256::new_from_slice(signing_key.as_bytes()).map_err(|err| {
        GuardError::KeyStoreFailure(format!("failed initializing quarantine HMAC: {err}"))
    })?;
    mac.update(&bytes);
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&tag);
    Ok(out)
}

fn compute_envelope_hmac_hex(
    preimage: &QuarantineEnvelopeHmacPreimage<'_>,
    signing_key: &SecretSigningKey,
) -> Result<String, GuardError> {
    let tag = compute_envelope_hmac_bytes(preimage, signing_key)?;
    Ok(encode_hex(&tag))
}

/// Validates safe `qrn-<epoch>-<16hex>` quarantine identifiers.
pub fn is_safe_quarantine_id(id: &str) -> bool {
    (8..=96).contains(&id.len())
        && id.starts_with("qrn-")
        && id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'z' | b'-'))
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

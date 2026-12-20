//! Canonical cleanup manifest construction and SHA-256 digest verification.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::GuardError;
use crate::hex_util::encode_hex;

/// Schema version for persisted and hashed cleanup manifests.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Supported entry types inside an approved cleanup manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupTargetKind {
    RegularFile,
    EmptyDirectory,
}

/// Single candidate target bound into a signed Preview -> Apply manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestTarget {
    pub path: String,
    pub allowlist_root: String,
    pub category: String,
    pub kind: CleanupTargetKind,
    pub size_bytes: u64,
    pub modified_epoch_ms: u64,
}

/// Canonical manifest bound by SHA-256 into `VerifiedExecutionToken`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanupManifest {
    pub schema_version: u32,
    pub operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<String>,
    pub targets: Vec<ManifestTarget>,
}

impl CleanupManifest {
    /// Builds a canonically sorted manifest and rejects duplicate target paths.
    pub fn build(operation: &str, targets: Vec<ManifestTarget>) -> Result<Self, GuardError> {
        Self::build_scoped(operation, None, None, targets)
    }

    /// Builds a canonically sorted manifest with optional developer bloat profile & workspace root binding.
    pub fn build_scoped(
        operation: &str,
        profile: Option<String>,
        workspace_root: Option<String>,
        mut targets: Vec<ManifestTarget>,
    ) -> Result<Self, GuardError> {
        targets.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.kind.cmp(&b.kind)));

        let mut seen = BTreeSet::new();
        for target in &targets {
            if !seen.insert(&target.path) {
                return Err(GuardError::ManifestMismatch(format!(
                    "duplicate target path '{}' in manifest",
                    target.path
                )));
            }
        }

        Ok(Self {
            schema_version: MANIFEST_SCHEMA_VERSION,
            operation: operation.to_string(),
            profile,
            workspace_root,
            targets,
        })
    }

    /// Computes the canonical lowercase SHA-256 hex digest of this manifest.
    pub fn sha256_hex(&self) -> Result<String, GuardError> {
        let canonical = Self::build_scoped(
            &self.operation,
            self.profile.clone(),
            self.workspace_root.clone(),
            self.targets.clone(),
        )?;
        let bytes = serde_json::to_vec(&canonical).map_err(|err| {
            GuardError::ManifestMismatch(format!("failed to serialize manifest: {err}"))
        })?;
        let digest = Sha256::digest(&bytes);
        Ok(encode_hex(&digest))
    }
}

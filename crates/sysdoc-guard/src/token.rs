//! HMAC-SHA256 Preview -> Apply tokens, atomic replay ledger, and sealed `VerifiedExecutionToken`.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use sysdoc_core::BloatProfile;

use crate::audit::{AuditLogger, AuditOutcomeStatus, NewAuditRecord};
use crate::deny_zone::{
    paths_equal, resolve_active_clean_roots, resolve_dev_cache_roots, DenyZonePolicy,
    PlatformGuardContext, UserDenyZonesReport, ENV_CUSTOM_CLEAN_ROOTS, ENV_CUSTOM_STARTUP_DIR,
    ENV_CUSTOM_TUNING_DIR,
};
use crate::error::GuardError;
use crate::hex_util::{decode_hex, encode_hex};
use crate::keystore::{KeyStoreStatus, SigningKeyProvider};
use crate::lock_mode::{inspect_lock_mode, resolve_lock_mode_strict, LockMode, LockModeResolution};
use crate::manifest::{CleanupManifest, ManifestTarget};
use crate::quarantine::{QuarantineMutationManifest, QuarantineVaultManager};
use crate::startup::{StartupBackupManager, StartupMutationManifest};
use crate::tuning::{TuningBackupManager, TuningMutationManifest};

type HmacSha256 = Hmac<Sha256>;

/// Default Preview -> Apply token lifetime (5 minutes).
pub const DEFAULT_TOKEN_TTL_SECONDS: u64 = 300;
/// Minimum configurable TTL (1 second, supporting fast deterministic tests).
pub const MIN_TOKEN_TTL_SECONDS: u64 = 1;
/// Maximum configurable TTL (15 minutes).
pub const MAX_TOKEN_TTL_SECONDS: u64 = 900;

const TOKEN_PREFIX: &str = "sd2";
const TOKEN_CLAIMS_VERSION: u32 = 1;
const TOKEN_ID_BYTES: usize = 16;

/// Signed claims embedded inside an approval token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenClaims {
    pub v: u32,
    pub token_id: String,
    pub op: String,
    pub lock_mode: LockMode,
    pub manifest_sha256: String,
    pub issued_at_epoch_ms: u64,
    pub expires_at_epoch_ms: u64,
}

/// Output produced when minting a Preview approval token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintedPreviewToken {
    pub approval_token: String,
    pub token_id: String,
    pub manifest_sha256: String,
    pub issued_at_epoch_ms: u64,
    pub expires_at_epoch_ms: u64,
    pub lock_mode: LockMode,
    pub custom_clean_roots_active: bool,
}

#[derive(Debug)]
enum VerifiedTokenPayload {
    StorageCleanup(CleanupManifest),
    StartupMutation(StartupMutationManifest),
    TuningMutation(TuningMutationManifest),
    QuarantineMutation(QuarantineMutationManifest),
}

/// Sealed, unforgeable, move-only capability token required by `SafeStorageMutator`, `SafeStartupMutator`, and `SafeTuningMutator`.
///
/// Only `GuardEngine` verification methods can construct this type.
#[derive(Debug)]
pub struct VerifiedExecutionToken {
    token_id: String,
    operation: String,
    lock_mode: LockMode,
    payload: VerifiedTokenPayload,
    manifest_sha256: String,
    custom_clean_roots_active: bool,
}

impl VerifiedExecutionToken {
    fn new_storage(
        token_id: String,
        operation: String,
        lock_mode: LockMode,
        manifest: CleanupManifest,
        manifest_sha256: String,
        custom_clean_roots_active: bool,
    ) -> Self {
        Self {
            token_id,
            operation,
            lock_mode,
            payload: VerifiedTokenPayload::StorageCleanup(manifest),
            manifest_sha256,
            custom_clean_roots_active,
        }
    }

    fn new_startup(
        token_id: String,
        operation: String,
        lock_mode: LockMode,
        manifest: StartupMutationManifest,
        manifest_sha256: String,
        sandbox_active: bool,
    ) -> Self {
        Self {
            token_id,
            operation,
            lock_mode,
            payload: VerifiedTokenPayload::StartupMutation(manifest),
            manifest_sha256,
            custom_clean_roots_active: sandbox_active,
        }
    }

    fn new_tuning(
        token_id: String,
        operation: String,
        lock_mode: LockMode,
        manifest: TuningMutationManifest,
        manifest_sha256: String,
        sandbox_active: bool,
    ) -> Self {
        Self {
            token_id,
            operation,
            lock_mode,
            payload: VerifiedTokenPayload::TuningMutation(manifest),
            manifest_sha256,
            custom_clean_roots_active: sandbox_active,
        }
    }

    fn new_quarantine(
        token_id: String,
        operation: String,
        lock_mode: LockMode,
        manifest: QuarantineMutationManifest,
        manifest_sha256: String,
    ) -> Self {
        Self {
            token_id,
            operation,
            lock_mode,
            payload: VerifiedTokenPayload::QuarantineMutation(manifest),
            manifest_sha256,
            custom_clean_roots_active: false,
        }
    }

    pub fn token_id(&self) -> &str {
        &self.token_id
    }

    pub fn operation(&self) -> &str {
        &self.operation
    }

    pub fn lock_mode(&self) -> LockMode {
        self.lock_mode
    }

    pub fn manifest(&self) -> &CleanupManifest {
        match &self.payload {
            VerifiedTokenPayload::StorageCleanup(m) => m,
            VerifiedTokenPayload::StartupMutation(_)
            | VerifiedTokenPayload::TuningMutation(_)
            | VerifiedTokenPayload::QuarantineMutation(_) => {
                panic!("VerifiedExecutionToken::manifest() called on a non-storage mutation token")
            }
        }
    }

    pub fn startup_manifest(&self) -> Result<&StartupMutationManifest, GuardError> {
        match &self.payload {
            VerifiedTokenPayload::StartupMutation(m) => Ok(m),
            _ => Err(GuardError::TokenMalformed(
                "expected startup mutation token payload".to_string(),
            )),
        }
    }

    pub fn tuning_manifest(&self) -> Result<&TuningMutationManifest, GuardError> {
        match &self.payload {
            VerifiedTokenPayload::TuningMutation(m) => Ok(m),
            _ => Err(GuardError::TokenMalformed(
                "expected tuning mutation token payload".to_string(),
            )),
        }
    }

    pub fn quarantine_manifest(&self) -> Result<&QuarantineMutationManifest, GuardError> {
        match &self.payload {
            VerifiedTokenPayload::QuarantineMutation(m) => Ok(m),
            _ => Err(GuardError::TokenMalformed(
                "expected quarantine mutation token payload".to_string(),
            )),
        }
    }

    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }

    pub fn custom_clean_roots_active(&self) -> bool {
        self.custom_clean_roots_active
    }
}

/// Central security gate coordinating lock modes, deny-zones, HMAC tokens, replay ledger, and audit logging.
pub struct GuardEngine<'a> {
    ctx: &'a dyn PlatformGuardContext,
    keystore: &'a dyn SigningKeyProvider,
    guard_dir: PathBuf,
    audit: AuditLogger,
}

impl<'a> GuardEngine<'a> {
    /// Constructs a `GuardEngine` bound to a platform guard context and keystore.
    pub fn new(ctx: &'a dyn PlatformGuardContext, keystore: &'a dyn SigningKeyProvider) -> Self {
        let guard_dir = ctx.guard_data_dir();
        let audit = AuditLogger::new(&guard_dir);
        Self {
            ctx,
            keystore,
            guard_dir,
            audit,
        }
    }

    /// Returns the active guard directory.
    pub fn guard_dir(&self) -> &Path {
        &self.guard_dir
    }

    /// Returns the audit logger handle.
    pub fn audit(&self) -> &AuditLogger {
        &self.audit
    }

    /// Inspects lock mode cleanly without mutating state.
    pub fn inspect_lock_mode(&self) -> LockModeResolution {
        inspect_lock_mode(&self.guard_dir)
    }

    /// Inspects keystore status cleanly without mutating state.
    pub fn inspect_keystore(&self) -> KeyStoreStatus {
        self.keystore.inspect_status()
    }

    /// Builds the active `DenyZonePolicy` for this platform context.
    pub fn deny_zone_policy(&self) -> DenyZonePolicy {
        DenyZonePolicy::from_context(self.ctx)
    }

    /// Builds the active `DenyZonePolicy` strictly, failing closed (`POLICY_DENIED`, exit `8`) on invalid `deny_zones.toml` or `SYSDOC_USER_DENY_ZONES`.
    pub fn deny_zone_policy_strict(&self) -> Result<DenyZonePolicy, GuardError> {
        DenyZonePolicy::from_context_strict(self.ctx)
    }

    /// Inspects both the effective `DenyZonePolicy` and diagnostic `UserDenyZonesReport` for read-only `guard.status`.
    pub fn inspect_deny_zone_policy(&self) -> (DenyZonePolicy, UserDenyZonesReport) {
        DenyZonePolicy::inspect_with_status(self.ctx)
    }

    /// Returns the HMAC-authenticated startup backup manager bound to this guard directory & keystore.
    pub fn backup_manager(&self) -> StartupBackupManager<'a> {
        StartupBackupManager::new(&self.guard_dir, self.keystore)
    }

    /// Returns the HMAC-authenticated reversible tuning backup manager bound to this guard directory & keystore.
    pub fn tuning_backup_manager(&self) -> TuningBackupManager<'a> {
        TuningBackupManager::new(&self.guard_dir, self.keystore)
    }

    /// Returns the HMAC-authenticated `.sdq` quarantine vault manager bound to this guard context & keystore.
    pub fn quarantine_manager(&self) -> QuarantineVaultManager<'a> {
        QuarantineVaultManager::new(self.ctx, self.keystore)
    }

    /// Mints a signed HMAC-SHA256 Preview approval token and persists its canonical manifest.
    pub fn mint_preview_token(
        &self,
        operation: &str,
        targets: Vec<ManifestTarget>,
        ttl_seconds: u64,
        custom_clean_roots_active: bool,
    ) -> Result<MintedPreviewToken, GuardError> {
        self.mint_scoped_preview_token(
            operation,
            None,
            None,
            targets,
            ttl_seconds,
            custom_clean_roots_active,
        )
    }

    /// Mints a signed HMAC-SHA256 Preview approval token with optional developer bloat profile & workspace root binding.
    pub fn mint_scoped_preview_token(
        &self,
        operation: &str,
        profile: Option<String>,
        workspace_root: Option<String>,
        targets: Vec<ManifestTarget>,
        ttl_seconds: u64,
        custom_clean_roots_active: bool,
    ) -> Result<MintedPreviewToken, GuardError> {
        let _policy = self.deny_zone_policy_strict()?;

        if !(MIN_TOKEN_TTL_SECONDS..=MAX_TOKEN_TTL_SECONDS).contains(&ttl_seconds) {
            return Err(GuardError::TokenMalformed(format!(
                "ttl_seconds must be between {MIN_TOKEN_TTL_SECONDS} and {MAX_TOKEN_TTL_SECONDS}, got {ttl_seconds}"
            )));
        }

        let lock_res = inspect_lock_mode(&self.guard_dir);
        let manifest = CleanupManifest::build_scoped(operation, profile, workspace_root, targets)?;
        let manifest_sha256 = manifest.sha256_hex()?;

        let (key, _status) = self.keystore.load_or_create_signing_key()?;
        let mut id_bytes = [0u8; TOKEN_ID_BYTES];
        getrandom::fill(&mut id_bytes).map_err(|err| {
            GuardError::KeyStoreFailure(format!("failed to generate token_id: {err}"))
        })?;
        let token_id = encode_hex(&id_bytes);

        let now_ms = current_epoch_ms();
        let expires_ms = now_ms.saturating_add(ttl_seconds.saturating_mul(1000));

        let claims = TokenClaims {
            v: TOKEN_CLAIMS_VERSION,
            token_id: token_id.clone(),
            op: operation.to_string(),
            lock_mode: lock_res.effective_mode,
            manifest_sha256: manifest_sha256.clone(),
            issued_at_epoch_ms: now_ms,
            expires_at_epoch_ms: expires_ms,
        };

        let claims_json = serde_json::to_vec(&claims).map_err(|err| {
            GuardError::TokenMalformed(format!("failed to serialize token claims: {err}"))
        })?;
        let payload_hex = encode_hex(&claims_json);
        let signing_input = format!("{TOKEN_PREFIX}.{payload_hex}");

        let mut mac = HmacSha256::new_from_slice(key.as_bytes()).map_err(|err| {
            GuardError::KeyStoreFailure(format!("failed to initialize HMAC: {err}"))
        })?;
        mac.update(signing_input.as_bytes());
        let tag_hex = encode_hex(&mac.finalize().into_bytes());
        let approval_token = format!("{signing_input}.{tag_hex}");

        self.persist_pending_manifest(&token_id, &manifest)?;

        Ok(MintedPreviewToken {
            approval_token,
            token_id,
            manifest_sha256,
            issued_at_epoch_ms: now_ms,
            expires_at_epoch_ms: expires_ms,
            lock_mode: lock_res.effective_mode,
            custom_clean_roots_active,
        })
    }

    /// Validates lock mode, audit chain, HMAC signature, TTL, manifest binding, deny-zones,
    /// and consumes the token atomically before returning a sealed `VerifiedExecutionToken`.
    pub fn verify_and_mint_execution_token(
        &self,
        approval_token: &str,
        expected_manifest_sha256: &str,
        expected_operation: &str,
        confirm: bool,
        explicit_targets: Option<Vec<ManifestTarget>>,
    ) -> Result<VerifiedExecutionToken, GuardError> {
        self.verify_and_mint_execution_token_at(
            approval_token,
            expected_manifest_sha256,
            expected_operation,
            confirm,
            explicit_targets,
            current_epoch_ms(),
        )
    }

    /// Deterministic clock-injected variant enabling zero-sleep expiry tests.
    pub fn verify_and_mint_execution_token_at(
        &self,
        approval_token: &str,
        expected_manifest_sha256: &str,
        expected_operation: &str,
        confirm: bool,
        explicit_targets: Option<Vec<ManifestTarget>>,
        now_epoch_ms: u64,
    ) -> Result<VerifiedExecutionToken, GuardError> {
        if !confirm {
            return Err(GuardError::ConfirmationRequired(
                "apply requests must include confirm=true".to_string(),
            ));
        }

        // 0. Strict fail-closed user deny-zone configuration check.
        let policy = self.deny_zone_policy_strict()?;

        // 1. Strict fail-closed lock mode check.
        let lock_res = resolve_lock_mode_strict(&self.guard_dir)?;
        if !lock_res.effective_mode.allows_storage_apply() {
            return Err(GuardError::LockModeBlocked(format!(
                "lock mode '{}' blocks mutating apply operations",
                lock_res.effective_mode.as_str()
            )));
        }

        // 2. Verify existing audit chain before consuming any token or mutating any files.
        let audit_check = self.audit.verify_chain()?;
        if !audit_check.valid {
            return Err(GuardError::AuditChainCorrupted(
                audit_check
                    .failure_reason
                    .unwrap_or_else(|| "audit log integrity check failed".to_string()),
            ));
        }

        // 3. Parse token structure and verify constant-time HMAC-SHA256 signature.
        let parts: Vec<&str> = approval_token.trim().split('.').collect();
        if parts.len() != 3 || parts[0] != TOKEN_PREFIX {
            return Err(GuardError::TokenMalformed(
                "token must follow format 'sd2.<payload_hex>.<signature_hex>'".to_string(),
            ));
        }
        let payload_hex = parts[1];
        let sig_hex = parts[2];

        let provided_sig = decode_hex(sig_hex).map_err(|_| {
            GuardError::TokenMalformed("token signature is not valid hex".to_string())
        })?;
        if provided_sig.len() != 32 {
            return Err(GuardError::TokenSignatureInvalid(
                "token signature must be 32 bytes (HMAC-SHA256)".to_string(),
            ));
        }

        let (key, _status) = self.keystore.load_or_create_signing_key()?;
        let signing_input = format!("{TOKEN_PREFIX}.{payload_hex}");
        let mut mac = HmacSha256::new_from_slice(key.as_bytes()).map_err(|err| {
            GuardError::KeyStoreFailure(format!("failed to initialize HMAC: {err}"))
        })?;
        mac.update(signing_input.as_bytes());
        let expected_sig = mac.finalize().into_bytes();

        if !bool::from(expected_sig.as_slice().ct_eq(&provided_sig)) {
            return Err(GuardError::TokenSignatureInvalid(
                "HMAC-SHA256 signature verification failed".to_string(),
            ));
        }

        // 4. Decode and validate claims.
        let payload_bytes = decode_hex(payload_hex).map_err(|_| {
            GuardError::TokenMalformed("token payload is not valid hex".to_string())
        })?;
        let claims: TokenClaims = serde_json::from_slice(&payload_bytes).map_err(|err| {
            GuardError::TokenMalformed(format!("malformed token claims JSON: {err}"))
        })?;

        if claims.v != TOKEN_CLAIMS_VERSION {
            return Err(GuardError::TokenMalformed(format!(
                "unsupported token claims version {}",
                claims.v
            )));
        }
        if !is_valid_token_id(&claims.token_id) {
            return Err(GuardError::TokenMalformed(
                "token_id is not a valid 32-char lowercase hex identifier".to_string(),
            ));
        }
        if claims.op != expected_operation {
            return Err(GuardError::TokenMalformed(format!(
                "token operation '{}' does not match '{expected_operation}'",
                claims.op
            )));
        }

        // 5. Expiry check (including sanity upper bound on TTL).
        if claims.expires_at_epoch_ms
            > claims
                .issued_at_epoch_ms
                .saturating_add(MAX_TOKEN_TTL_SECONDS * 1000)
        {
            return Err(GuardError::TokenMalformed(
                "token expires_at exceeds maximum allowed TTL".to_string(),
            ));
        }
        if now_epoch_ms > claims.expires_at_epoch_ms {
            return Err(GuardError::TokenExpired(format!(
                "token '{}' expired at {} ms (now {} ms)",
                claims.token_id, claims.expires_at_epoch_ms, now_epoch_ms
            )));
        }

        // 6. Check if already replayed before resolving persisted manifest.
        let consumed_path = self.consumed_marker_path(&claims.token_id);
        if consumed_path.exists() {
            return Err(GuardError::TokenReplayed(format!(
                "token '{}' has already been consumed",
                claims.token_id
            )));
        }

        // 7. Verify caller manifest_sha256 matches signed claims & canonical manifest digest.
        if !expected_manifest_sha256
            .trim()
            .eq_ignore_ascii_case(&claims.manifest_sha256)
        {
            return Err(GuardError::ManifestMismatch(
                "provided manifest_sha256 does not match signed approval token".to_string(),
            ));
        }

        let manifest = match explicit_targets {
            Some(targets) => {
                let (persisted_profile, persisted_ws) = self
                    .load_pending_manifest(&claims.token_id)
                    .map(|m| (m.profile, m.workspace_root))
                    .unwrap_or((None, None));
                CleanupManifest::build_scoped(
                    expected_operation,
                    persisted_profile,
                    persisted_ws,
                    targets,
                )?
            }
            None => self.load_pending_manifest(&claims.token_id)?,
        };

        let recomputed_sha = manifest.sha256_hex()?;
        if recomputed_sha != claims.manifest_sha256 {
            return Err(GuardError::ManifestMismatch(format!(
                "computed manifest digest '{recomputed_sha}' does not match signed digest '{}'",
                claims.manifest_sha256
            )));
        }

        // 8. Validate active clean roots / workspace root and every target against DenyZonePolicy.
        let case_insensitive = self.ctx.case_insensitive_paths();
        let custom_clean_roots_active = match &manifest.profile {
            None => {
                if manifest.workspace_root.is_some() {
                    return Err(GuardError::ManifestMismatch(
                        "workspace_root is not permitted in a non-profile storage cleanup manifest"
                            .to_string(),
                    ));
                }
                let (active_roots, custom_active) = resolve_active_clean_roots(self.ctx, &policy)?;
                for target in &manifest.targets {
                    let root_path = Path::new(&target.allowlist_root);
                    let target_path = Path::new(&target.path);

                    let matching_root = active_roots.iter().find(|r| {
                        paths_equal(&r.path, root_path, case_insensitive)
                            && r.category == target.category
                    });
                    let canonical_root = match matching_root {
                        Some(r) => &r.path,
                        None => {
                            return Err(GuardError::DenyZoneViolation(format!(
                                "target '{}' allowlist root '{}' is not active",
                                target.path, target.allowlist_root
                            )));
                        }
                    };
                    policy.validate_target_within_root(target_path, canonical_root)?;
                }
                custom_active
            }
            Some(raw_profile) => {
                let Some(prof) = BloatProfile::parse(raw_profile) else {
                    return Err(GuardError::PolicyDenied(format!(
                        "manifest specifies unsupported developer bloat profile '{raw_profile}'"
                    )));
                };
                if prof.requires_workspace_root() {
                    let Some(ws_raw) = manifest.workspace_root.as_deref() else {
                        return Err(GuardError::PolicyDenied(format!(
                            "workspace_root is required for developer bloat profile '{}'",
                            prof.as_str()
                        )));
                    };
                    let canonical_ws =
                        policy.validate_allowlist_root(Path::new(ws_raw), self.ctx)?;
                    for target in &manifest.targets {
                        if !prof.allows_category(&target.category) {
                            return Err(GuardError::PolicyDenied(format!(
                                "target '{}' category '{}' is not allowed by profile '{}'",
                                target.path,
                                target.category,
                                prof.as_str()
                            )));
                        }
                        let root_path = Path::new(&target.allowlist_root);
                        if !paths_equal(root_path, &canonical_ws, case_insensitive) {
                            return Err(GuardError::DenyZoneViolation(format!(
                                "target '{}' allowlist_root '{}' does not match signed workspace_root '{}'",
                                target.path,
                                target.allowlist_root,
                                canonical_ws.display()
                            )));
                        }
                        policy
                            .validate_target_within_root(Path::new(&target.path), &canonical_ws)?;
                    }
                    std::env::var_os(ENV_CUSTOM_CLEAN_ROOTS).is_some_and(|v| !v.is_empty())
                } else {
                    if manifest.workspace_root.is_some() {
                        return Err(GuardError::PolicyDenied(
                            "workspace_root must not be set for profile 'dev-caches'".to_string(),
                        ));
                    }
                    let (cache_roots, custom_active) = resolve_dev_cache_roots(self.ctx, &policy)?;
                    for target in &manifest.targets {
                        if !prof.allows_category(&target.category) {
                            return Err(GuardError::PolicyDenied(format!(
                                "target '{}' category '{}' is not allowed by profile 'dev-caches'",
                                target.path, target.category
                            )));
                        }
                        let root_path = Path::new(&target.allowlist_root);
                        let matching_root = cache_roots.iter().find(|r| {
                            paths_equal(&r.path, root_path, case_insensitive)
                                && r.category == target.category
                        });
                        let canonical_root = match matching_root {
                            Some(r) => &r.path,
                            None => {
                                return Err(GuardError::DenyZoneViolation(format!(
                                    "target '{}' dev-cache allowlist root '{}' is not active",
                                    target.path, target.allowlist_root
                                )));
                            }
                        };
                        policy
                            .validate_target_within_root(Path::new(&target.path), canonical_root)?;
                    }
                    custom_active
                }
            }
        };

        // 9. Kernel-atomic single-use replay protection BEFORE returning VerifiedExecutionToken.
        let consumed_dir = self.guard_dir.join("consumed");
        fs::create_dir_all(&consumed_dir).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to create consumed token ledger '{}': {err}",
                consumed_dir.display()
            ))
        })?;

        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&consumed_path)
        {
            Ok(mut marker) => {
                let _ = writeln!(marker, "{now_epoch_ms}");
                let _ = marker.sync_data();
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                return Err(GuardError::TokenReplayed(format!(
                    "token '{}' has already been consumed",
                    claims.token_id
                )));
            }
            Err(err) => {
                return Err(GuardError::KeyStoreFailure(format!(
                    "failed to persist consumed token marker '{}': {err}",
                    consumed_path.display()
                )));
            }
        }

        Ok(VerifiedExecutionToken::new_storage(
            claims.token_id,
            claims.op,
            lock_res.effective_mode,
            manifest,
            claims.manifest_sha256,
            custom_clean_roots_active,
        ))
    }

    /// Mints a signed `sd2.` HMAC-SHA256 Preview token for a user-scoped startup mutation.
    pub fn mint_startup_preview_token(
        &self,
        manifest: StartupMutationManifest,
        ttl_seconds: u64,
        sandbox_active: bool,
    ) -> Result<MintedPreviewToken, GuardError> {
        let _policy = self.deny_zone_policy_strict()?;

        if !(MIN_TOKEN_TTL_SECONDS..=MAX_TOKEN_TTL_SECONDS).contains(&ttl_seconds) {
            return Err(GuardError::TokenMalformed(format!(
                "ttl_seconds must be between {MIN_TOKEN_TTL_SECONDS} and {MAX_TOKEN_TTL_SECONDS}, got {ttl_seconds}"
            )));
        }

        manifest.validate_invariants()?;
        let manifest_sha256 = manifest.sha256_hex()?;
        let lock_res = inspect_lock_mode(&self.guard_dir);

        let (key, _status) = self.keystore.load_or_create_signing_key()?;
        let mut id_bytes = [0u8; TOKEN_ID_BYTES];
        getrandom::fill(&mut id_bytes).map_err(|err| {
            GuardError::KeyStoreFailure(format!("failed to generate token_id: {err}"))
        })?;
        let token_id = encode_hex(&id_bytes);

        let now_ms = current_epoch_ms();
        let expires_ms = now_ms.saturating_add(ttl_seconds.saturating_mul(1000));

        let claims = TokenClaims {
            v: TOKEN_CLAIMS_VERSION,
            token_id: token_id.clone(),
            op: manifest.operation.clone(),
            lock_mode: lock_res.effective_mode,
            manifest_sha256: manifest_sha256.clone(),
            issued_at_epoch_ms: now_ms,
            expires_at_epoch_ms: expires_ms,
        };

        let claims_json = serde_json::to_vec(&claims).map_err(|err| {
            GuardError::TokenMalformed(format!("failed to serialize token claims: {err}"))
        })?;
        let payload_hex = encode_hex(&claims_json);
        let signing_input = format!("{TOKEN_PREFIX}.{payload_hex}");

        let mut mac = HmacSha256::new_from_slice(key.as_bytes()).map_err(|err| {
            GuardError::KeyStoreFailure(format!("failed to initialize HMAC: {err}"))
        })?;
        mac.update(signing_input.as_bytes());
        let tag_hex = encode_hex(&mac.finalize().into_bytes());
        let approval_token = format!("{signing_input}.{tag_hex}");

        self.persist_pending_startup_manifest(&token_id, &manifest)?;

        Ok(MintedPreviewToken {
            approval_token,
            token_id,
            manifest_sha256,
            issued_at_epoch_ms: now_ms,
            expires_at_epoch_ms: expires_ms,
            lock_mode: lock_res.effective_mode,
            custom_clean_roots_active: sandbox_active,
        })
    }

    /// Validates `LockMode::ElevatedMaintenance`, pre-mutation `audit.jsonl` integrity,
    /// `sd2.` HMAC-SHA256 signature, TTL, `StartupMutationManifest` SHA-256, and `StartupScope::User`,
    /// consuming the token atomically before returning a sealed `VerifiedExecutionToken`.
    pub fn verify_and_mint_startup_execution_token(
        &self,
        approval_token: &str,
        expected_manifest_sha256: &str,
        confirm: bool,
        sandbox_active: bool,
    ) -> Result<VerifiedExecutionToken, GuardError> {
        self.verify_and_mint_startup_execution_token_at(
            approval_token,
            expected_manifest_sha256,
            confirm,
            sandbox_active,
            current_epoch_ms(),
        )
    }

    /// Deterministic clock-injected variant of `verify_and_mint_startup_execution_token`.
    pub fn verify_and_mint_startup_execution_token_at(
        &self,
        approval_token: &str,
        expected_manifest_sha256: &str,
        confirm: bool,
        sandbox_active: bool,
        now_epoch_ms: u64,
    ) -> Result<VerifiedExecutionToken, GuardError> {
        if !confirm {
            return Err(GuardError::ConfirmationRequired(
                "startup apply requests must include confirm=true".to_string(),
            ));
        }

        // 0. Strict fail-closed user deny-zone configuration check.
        let _policy = self.deny_zone_policy_strict()?;

        // 1. Strict fail-closed lock mode check: MUST be ElevatedMaintenance.
        let lock_res = resolve_lock_mode_strict(&self.guard_dir)?;
        if !lock_res.effective_mode.allows_startup_apply() {
            return Err(GuardError::LockModeBlocked(format!(
                "lock mode '{}' blocks startup mutations; ElevatedMaintenance is required",
                lock_res.effective_mode.as_str()
            )));
        }

        // 2. Pre-mutation audit log integrity gate (exit code 10 before any mutation).
        let audit_check = self.audit.verify_chain()?;
        if !audit_check.valid {
            return Err(GuardError::AuditChainCorrupted(
                audit_check
                    .failure_reason
                    .unwrap_or_else(|| "audit log integrity check failed".to_string()),
            ));
        }

        // 3. Parse token structure and verify constant-time HMAC-SHA256 signature.
        let parts: Vec<&str> = approval_token.trim().split('.').collect();
        if parts.len() != 3 || parts[0] != TOKEN_PREFIX {
            return Err(GuardError::TokenMalformed(
                "token must follow format 'sd2.<payload_hex>.<signature_hex>'".to_string(),
            ));
        }
        let payload_hex = parts[1];
        let sig_hex = parts[2];

        let provided_sig = decode_hex(sig_hex).map_err(|_| {
            GuardError::TokenMalformed("token signature is not valid hex".to_string())
        })?;
        if provided_sig.len() != 32 {
            return Err(GuardError::TokenSignatureInvalid(
                "token signature must be 32 bytes (HMAC-SHA256)".to_string(),
            ));
        }

        let (key, _status) = self.keystore.load_or_create_signing_key()?;
        let signing_input = format!("{TOKEN_PREFIX}.{payload_hex}");
        let mut mac = HmacSha256::new_from_slice(key.as_bytes()).map_err(|err| {
            GuardError::KeyStoreFailure(format!("failed to initialize HMAC: {err}"))
        })?;
        mac.update(signing_input.as_bytes());
        let expected_sig = mac.finalize().into_bytes();

        if !bool::from(expected_sig.as_slice().ct_eq(&provided_sig)) {
            return Err(GuardError::TokenSignatureInvalid(
                "HMAC-SHA256 signature verification failed".to_string(),
            ));
        }

        // 4. Decode and validate claims.
        let payload_bytes = decode_hex(payload_hex).map_err(|_| {
            GuardError::TokenMalformed("token payload is not valid hex".to_string())
        })?;
        let claims: TokenClaims = serde_json::from_slice(&payload_bytes).map_err(|err| {
            GuardError::TokenMalformed(format!("malformed token claims JSON: {err}"))
        })?;

        if claims.v != TOKEN_CLAIMS_VERSION {
            return Err(GuardError::TokenMalformed(format!(
                "unsupported token claims version {}",
                claims.v
            )));
        }
        if !is_valid_token_id(&claims.token_id) {
            return Err(GuardError::TokenMalformed(
                "token_id is not a valid 32-char lowercase hex identifier".to_string(),
            ));
        }
        if !matches!(
            claims.op.as_str(),
            "startup.disable" | "startup.enable" | "startup.restore"
        ) {
            return Err(GuardError::TokenMalformed(format!(
                "token operation '{}' is not a valid startup mutation command",
                claims.op
            )));
        }

        // 5. Expiry check.
        if claims.expires_at_epoch_ms
            > claims
                .issued_at_epoch_ms
                .saturating_add(MAX_TOKEN_TTL_SECONDS * 1000)
        {
            return Err(GuardError::TokenMalformed(
                "token expires_at exceeds maximum allowed TTL".to_string(),
            ));
        }
        if now_epoch_ms > claims.expires_at_epoch_ms {
            return Err(GuardError::TokenExpired(format!(
                "token '{}' expired at {} ms (now {} ms)",
                claims.token_id, claims.expires_at_epoch_ms, now_epoch_ms
            )));
        }

        // 6. Replay check prior to loading manifest.
        let consumed_path = self.consumed_marker_path(&claims.token_id);
        if consumed_path.exists() {
            return Err(GuardError::TokenReplayed(format!(
                "token '{}' has already been consumed",
                claims.token_id
            )));
        }

        // 7. Verify manifest_sha256 binding and startup invariants.
        if !expected_manifest_sha256
            .trim()
            .eq_ignore_ascii_case(&claims.manifest_sha256)
        {
            return Err(GuardError::ManifestMismatch(
                "provided manifest_sha256 does not match signed approval token".to_string(),
            ));
        }

        let manifest = self.load_pending_startup_manifest(&claims.token_id)?;
        let recomputed_sha = manifest.sha256_hex()?;
        if recomputed_sha != claims.manifest_sha256 {
            return Err(GuardError::ManifestMismatch(format!(
                "computed startup manifest digest '{recomputed_sha}' does not match signed digest '{}'",
                claims.manifest_sha256
            )));
        }
        if manifest.operation != claims.op {
            return Err(GuardError::ManifestMismatch(format!(
                "startup manifest operation '{}' does not match token claims '{}'",
                manifest.operation, claims.op
            )));
        }

        // 8. Kernel-atomic single-use replay marker creation.
        let consumed_dir = self.guard_dir.join("consumed");
        fs::create_dir_all(&consumed_dir).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to create consumed token ledger '{}': {err}",
                consumed_dir.display()
            ))
        })?;

        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&consumed_path)
        {
            Ok(mut marker) => {
                let _ = writeln!(marker, "{now_epoch_ms}");
                let _ = marker.sync_data();
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                return Err(GuardError::TokenReplayed(format!(
                    "token '{}' has already been consumed",
                    claims.token_id
                )));
            }
            Err(err) => {
                return Err(GuardError::KeyStoreFailure(format!(
                    "failed to persist consumed token marker '{}': {err}",
                    consumed_path.display()
                )));
            }
        }

        Ok(VerifiedExecutionToken::new_startup(
            claims.token_id,
            claims.op,
            lock_res.effective_mode,
            manifest,
            claims.manifest_sha256,
            sandbox_active,
        ))
    }

    /// Mints a signed `sd2.` HMAC-SHA256 Preview token for a reversible tuning mutation.
    pub fn mint_tuning_preview_token(
        &self,
        manifest: TuningMutationManifest,
        ttl_seconds: u64,
        sandbox_active: bool,
    ) -> Result<MintedPreviewToken, GuardError> {
        let _policy = self.deny_zone_policy_strict()?;

        if !(MIN_TOKEN_TTL_SECONDS..=MAX_TOKEN_TTL_SECONDS).contains(&ttl_seconds) {
            return Err(GuardError::TokenMalformed(format!(
                "ttl_seconds must be between {MIN_TOKEN_TTL_SECONDS} and {MAX_TOKEN_TTL_SECONDS}, got {ttl_seconds}"
            )));
        }

        manifest.validate_invariants()?;
        let manifest_sha256 = manifest.sha256_hex()?;
        let lock_res = inspect_lock_mode(&self.guard_dir);

        let (key, _status) = self.keystore.load_or_create_signing_key()?;
        let mut id_bytes = [0u8; TOKEN_ID_BYTES];
        getrandom::fill(&mut id_bytes).map_err(|err| {
            GuardError::KeyStoreFailure(format!("failed to generate token_id: {err}"))
        })?;
        let token_id = encode_hex(&id_bytes);

        let now_ms = current_epoch_ms();
        let expires_ms = now_ms.saturating_add(ttl_seconds.saturating_mul(1000));

        let claims = TokenClaims {
            v: TOKEN_CLAIMS_VERSION,
            token_id: token_id.clone(),
            op: manifest.operation.clone(),
            lock_mode: lock_res.effective_mode,
            manifest_sha256: manifest_sha256.clone(),
            issued_at_epoch_ms: now_ms,
            expires_at_epoch_ms: expires_ms,
        };

        let claims_json = serde_json::to_vec(&claims).map_err(|err| {
            GuardError::TokenMalformed(format!("failed to serialize token claims: {err}"))
        })?;
        let payload_hex = encode_hex(&claims_json);
        let signing_input = format!("{TOKEN_PREFIX}.{payload_hex}");

        let mut mac = HmacSha256::new_from_slice(key.as_bytes()).map_err(|err| {
            GuardError::KeyStoreFailure(format!("failed to initialize HMAC: {err}"))
        })?;
        mac.update(signing_input.as_bytes());
        let tag_hex = encode_hex(&mac.finalize().into_bytes());
        let approval_token = format!("{signing_input}.{tag_hex}");

        self.persist_pending_tuning_manifest(&token_id, &manifest)?;

        Ok(MintedPreviewToken {
            approval_token,
            token_id,
            manifest_sha256,
            issued_at_epoch_ms: now_ms,
            expires_at_epoch_ms: expires_ms,
            lock_mode: lock_res.effective_mode,
            custom_clean_roots_active: sandbox_active,
        })
    }

    /// Validates `deny_zones.toml`, `LockMode::ElevatedMaintenance`, pre-mutation `audit.jsonl` integrity (exit `10`),
    /// `sd2.` HMAC-SHA256 signature, TTL, and `TuningMutationManifest` SHA-256, consuming the token atomically
    /// before returning a sealed `VerifiedExecutionToken`.
    pub fn verify_and_mint_tuning_execution_token(
        &self,
        approval_token: &str,
        expected_manifest_sha256: &str,
        confirm: bool,
        sandbox_active: bool,
    ) -> Result<VerifiedExecutionToken, GuardError> {
        self.verify_and_mint_tuning_execution_token_at(
            approval_token,
            expected_manifest_sha256,
            confirm,
            sandbox_active,
            current_epoch_ms(),
        )
    }

    /// Deterministic clock-injected variant of `verify_and_mint_tuning_execution_token`.
    pub fn verify_and_mint_tuning_execution_token_at(
        &self,
        approval_token: &str,
        expected_manifest_sha256: &str,
        confirm: bool,
        sandbox_active: bool,
        now_epoch_ms: u64,
    ) -> Result<VerifiedExecutionToken, GuardError> {
        if !confirm {
            return Err(GuardError::ConfirmationRequired(
                "tuning apply requests must include confirm=true".to_string(),
            ));
        }

        // 0. Strict fail-closed user deny-zone configuration check.
        let _policy = self.deny_zone_policy_strict()?;

        // 1. Strict fail-closed lock mode check: MUST be ElevatedMaintenance.
        let lock_res = resolve_lock_mode_strict(&self.guard_dir)?;
        if !lock_res.effective_mode.allows_tuning_apply() {
            return Err(GuardError::LockModeBlocked(format!(
                "lock mode '{}' blocks tuning mutations; ElevatedMaintenance is required",
                lock_res.effective_mode.as_str()
            )));
        }

        // 2. Pre-mutation audit log integrity gate (exit code 10 before any backup or mutation).
        let audit_check = self.audit.verify_chain()?;
        if !audit_check.valid {
            return Err(GuardError::AuditChainCorrupted(
                audit_check
                    .failure_reason
                    .unwrap_or_else(|| "audit log integrity check failed".to_string()),
            ));
        }

        // 3. Parse token structure and verify constant-time HMAC-SHA256 signature.
        let parts: Vec<&str> = approval_token.trim().split('.').collect();
        if parts.len() != 3 || parts[0] != TOKEN_PREFIX {
            return Err(GuardError::TokenMalformed(
                "token must follow format 'sd2.<payload_hex>.<signature_hex>'".to_string(),
            ));
        }
        let payload_hex = parts[1];
        let sig_hex = parts[2];

        let provided_sig = decode_hex(sig_hex).map_err(|_| {
            GuardError::TokenMalformed("token signature is not valid hex".to_string())
        })?;
        if provided_sig.len() != 32 {
            return Err(GuardError::TokenSignatureInvalid(
                "token signature must be 32 bytes (HMAC-SHA256)".to_string(),
            ));
        }

        let (key, _status) = self.keystore.load_or_create_signing_key()?;
        let signing_input = format!("{TOKEN_PREFIX}.{payload_hex}");
        let mut mac = HmacSha256::new_from_slice(key.as_bytes()).map_err(|err| {
            GuardError::KeyStoreFailure(format!("failed to initialize HMAC: {err}"))
        })?;
        mac.update(signing_input.as_bytes());
        let expected_sig = mac.finalize().into_bytes();

        if !bool::from(expected_sig.as_slice().ct_eq(&provided_sig)) {
            return Err(GuardError::TokenSignatureInvalid(
                "HMAC-SHA256 signature verification failed".to_string(),
            ));
        }

        // 4. Decode and validate claims.
        let payload_bytes = decode_hex(payload_hex).map_err(|_| {
            GuardError::TokenMalformed("token payload is not valid hex".to_string())
        })?;
        let claims: TokenClaims = serde_json::from_slice(&payload_bytes).map_err(|err| {
            GuardError::TokenMalformed(format!("malformed token claims JSON: {err}"))
        })?;

        if claims.v != TOKEN_CLAIMS_VERSION {
            return Err(GuardError::TokenMalformed(format!(
                "unsupported token claims version {}",
                claims.v
            )));
        }
        if !is_valid_token_id(&claims.token_id) {
            return Err(GuardError::TokenMalformed(
                "token_id is not a valid 32-char lowercase hex identifier".to_string(),
            ));
        }
        if !matches!(claims.op.as_str(), "tuning.apply" | "tuning.restore") {
            return Err(GuardError::TokenMalformed(format!(
                "token operation '{}' is not a valid tuning mutation command",
                claims.op
            )));
        }

        // 5. Expiry check.
        if claims.expires_at_epoch_ms
            > claims
                .issued_at_epoch_ms
                .saturating_add(MAX_TOKEN_TTL_SECONDS * 1000)
        {
            return Err(GuardError::TokenMalformed(
                "token expires_at exceeds maximum allowed TTL".to_string(),
            ));
        }
        if now_epoch_ms > claims.expires_at_epoch_ms {
            return Err(GuardError::TokenExpired(format!(
                "token '{}' expired at {} ms (now {} ms)",
                claims.token_id, claims.expires_at_epoch_ms, now_epoch_ms
            )));
        }

        // 6. Replay check prior to loading manifest.
        let consumed_path = self.consumed_marker_path(&claims.token_id);
        if consumed_path.exists() {
            return Err(GuardError::TokenReplayed(format!(
                "token '{}' has already been consumed",
                claims.token_id
            )));
        }

        // 7. Verify manifest_sha256 binding and tuning invariants.
        if !expected_manifest_sha256
            .trim()
            .eq_ignore_ascii_case(&claims.manifest_sha256)
        {
            return Err(GuardError::ManifestMismatch(
                "provided manifest_sha256 does not match signed approval token".to_string(),
            ));
        }

        let manifest = self.load_pending_tuning_manifest(&claims.token_id)?;
        let recomputed_sha = manifest.sha256_hex()?;
        if recomputed_sha != claims.manifest_sha256 {
            return Err(GuardError::ManifestMismatch(format!(
                "computed tuning manifest digest '{recomputed_sha}' does not match signed digest '{}'",
                claims.manifest_sha256
            )));
        }
        if manifest.operation != claims.op {
            return Err(GuardError::ManifestMismatch(format!(
                "tuning manifest operation '{}' does not match token claims '{}'",
                manifest.operation, claims.op
            )));
        }

        // 8. Kernel-atomic single-use replay marker creation.
        let consumed_dir = self.guard_dir.join("consumed");
        fs::create_dir_all(&consumed_dir).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to create consumed token ledger '{}': {err}",
                consumed_dir.display()
            ))
        })?;

        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&consumed_path)
        {
            Ok(mut marker) => {
                let _ = writeln!(marker, "{now_epoch_ms}");
                let _ = marker.sync_data();
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                return Err(GuardError::TokenReplayed(format!(
                    "token '{}' has already been consumed",
                    claims.token_id
                )));
            }
            Err(err) => {
                return Err(GuardError::KeyStoreFailure(format!(
                    "failed to persist consumed token marker '{}': {err}",
                    consumed_path.display()
                )));
            }
        }

        Ok(VerifiedExecutionToken::new_tuning(
            claims.token_id,
            claims.op,
            lock_res.effective_mode,
            manifest,
            claims.manifest_sha256,
            sandbox_active,
        ))
    }

    /// Mints a signed `sd2.` HMAC-SHA256 Preview token for a `.sdq` quarantine vault operation.
    pub fn mint_quarantine_preview_token(
        &self,
        manifest: QuarantineMutationManifest,
        ttl_seconds: u64,
    ) -> Result<MintedPreviewToken, GuardError> {
        let _policy = self.deny_zone_policy_strict()?;

        if !(MIN_TOKEN_TTL_SECONDS..=MAX_TOKEN_TTL_SECONDS).contains(&ttl_seconds) {
            return Err(GuardError::TokenMalformed(format!(
                "ttl_seconds must be between {MIN_TOKEN_TTL_SECONDS} and {MAX_TOKEN_TTL_SECONDS}, got {ttl_seconds}"
            )));
        }

        manifest.validate_invariants()?;
        let manifest_sha256 = manifest.sha256_hex()?;
        let lock_res = inspect_lock_mode(&self.guard_dir);

        let (key, _status) = self.keystore.load_or_create_signing_key()?;
        let mut id_bytes = [0u8; TOKEN_ID_BYTES];
        getrandom::fill(&mut id_bytes).map_err(|err| {
            GuardError::KeyStoreFailure(format!("failed to generate token_id: {err}"))
        })?;
        let token_id = encode_hex(&id_bytes);

        let now_ms = current_epoch_ms();
        let expires_ms = now_ms.saturating_add(ttl_seconds.saturating_mul(1000));

        let claims = TokenClaims {
            v: TOKEN_CLAIMS_VERSION,
            token_id: token_id.clone(),
            op: manifest.operation.clone(),
            lock_mode: lock_res.effective_mode,
            manifest_sha256: manifest_sha256.clone(),
            issued_at_epoch_ms: now_ms,
            expires_at_epoch_ms: expires_ms,
        };

        let claims_json = serde_json::to_vec(&claims).map_err(|err| {
            GuardError::TokenMalformed(format!("failed to serialize token claims: {err}"))
        })?;
        let payload_hex = encode_hex(&claims_json);
        let signing_input = format!("{TOKEN_PREFIX}.{payload_hex}");

        let mut mac = HmacSha256::new_from_slice(key.as_bytes()).map_err(|err| {
            GuardError::KeyStoreFailure(format!("failed to initialize HMAC: {err}"))
        })?;
        mac.update(signing_input.as_bytes());
        let tag_hex = encode_hex(&mac.finalize().into_bytes());
        let approval_token = format!("{signing_input}.{tag_hex}");

        self.persist_pending_quarantine_manifest(&token_id, &manifest)?;

        Ok(MintedPreviewToken {
            approval_token,
            token_id,
            manifest_sha256,
            issued_at_epoch_ms: now_ms,
            expires_at_epoch_ms: expires_ms,
            lock_mode: lock_res.effective_mode,
            custom_clean_roots_active: false,
        })
    }

    /// Validates `deny_zones.toml`, `LockMode::ElevatedMaintenance`, pre-mutation `audit.jsonl` integrity (exit `10`),
    /// `sd2.` HMAC-SHA256 signature, TTL, and `QuarantineMutationManifest` SHA-256, consuming the token atomically
    /// before returning a sealed `VerifiedExecutionToken`.
    pub fn verify_and_mint_quarantine_execution_token(
        &self,
        approval_token: &str,
        expected_manifest_sha256: &str,
        confirm: bool,
    ) -> Result<VerifiedExecutionToken, GuardError> {
        self.verify_and_mint_quarantine_execution_token_at(
            approval_token,
            expected_manifest_sha256,
            confirm,
            current_epoch_ms(),
        )
    }

    /// Deterministic clock-injected variant of `verify_and_mint_quarantine_execution_token`.
    pub fn verify_and_mint_quarantine_execution_token_at(
        &self,
        approval_token: &str,
        expected_manifest_sha256: &str,
        confirm: bool,
        now_epoch_ms: u64,
    ) -> Result<VerifiedExecutionToken, GuardError> {
        if !confirm {
            return Err(GuardError::ConfirmationRequired(
                "quarantine apply requests must include confirm=true".to_string(),
            ));
        }

        // 0. Strict fail-closed user deny-zone configuration check.
        let policy = self.deny_zone_policy_strict()?;

        // 1. Strict fail-closed lock mode check: MUST be ElevatedMaintenance.
        let lock_res = resolve_lock_mode_strict(&self.guard_dir)?;
        if !lock_res.effective_mode.allows_quarantine_apply() {
            return Err(GuardError::LockModeBlocked(format!(
                "lock mode '{}' blocks quarantine operations; ElevatedMaintenance is required",
                lock_res.effective_mode.as_str()
            )));
        }

        // 2. Pre-mutation audit log integrity gate (exit code 10 before any vault or filesystem mutation).
        let audit_check = self.audit.verify_chain()?;
        if !audit_check.valid {
            return Err(GuardError::AuditChainCorrupted(
                audit_check
                    .failure_reason
                    .unwrap_or_else(|| "audit log integrity check failed".to_string()),
            ));
        }

        // 3. Parse token structure and verify constant-time HMAC-SHA256 signature.
        let parts: Vec<&str> = approval_token.trim().split('.').collect();
        if parts.len() != 3 || parts[0] != TOKEN_PREFIX {
            return Err(GuardError::TokenMalformed(
                "token must follow format 'sd2.<payload_hex>.<signature_hex>'".to_string(),
            ));
        }
        let payload_hex = parts[1];
        let sig_hex = parts[2];

        let provided_sig = decode_hex(sig_hex).map_err(|_| {
            GuardError::TokenMalformed("token signature is not valid hex".to_string())
        })?;
        if provided_sig.len() != 32 {
            return Err(GuardError::TokenSignatureInvalid(
                "token signature must be 32 bytes (HMAC-SHA256)".to_string(),
            ));
        }

        let (key, _status) = self.keystore.load_or_create_signing_key()?;
        let signing_input = format!("{TOKEN_PREFIX}.{payload_hex}");
        let mut mac = HmacSha256::new_from_slice(key.as_bytes()).map_err(|err| {
            GuardError::KeyStoreFailure(format!("failed to initialize HMAC: {err}"))
        })?;
        mac.update(signing_input.as_bytes());
        let expected_sig = mac.finalize().into_bytes();

        if !bool::from(expected_sig.as_slice().ct_eq(&provided_sig)) {
            return Err(GuardError::TokenSignatureInvalid(
                "HMAC-SHA256 signature verification failed".to_string(),
            ));
        }

        // 4. Decode and validate claims.
        let payload_bytes = decode_hex(payload_hex).map_err(|_| {
            GuardError::TokenMalformed("token payload is not valid hex".to_string())
        })?;
        let claims: TokenClaims = serde_json::from_slice(&payload_bytes).map_err(|err| {
            GuardError::TokenMalformed(format!("malformed token claims JSON: {err}"))
        })?;

        if claims.v != TOKEN_CLAIMS_VERSION {
            return Err(GuardError::TokenMalformed(format!(
                "unsupported token claims version {}",
                claims.v
            )));
        }
        if !is_valid_token_id(&claims.token_id) {
            return Err(GuardError::TokenMalformed(
                "token_id is not a valid 32-char lowercase hex identifier".to_string(),
            ));
        }
        if !matches!(
            claims.op.as_str(),
            "quarantine.quarantine" | "quarantine.restore" | "quarantine.purge"
        ) {
            return Err(GuardError::TokenMalformed(format!(
                "token operation '{}' is not a valid quarantine mutation command",
                claims.op
            )));
        }

        // 5. Expiry check.
        if claims.expires_at_epoch_ms
            > claims
                .issued_at_epoch_ms
                .saturating_add(MAX_TOKEN_TTL_SECONDS * 1000)
        {
            return Err(GuardError::TokenMalformed(
                "token expires_at exceeds maximum allowed TTL".to_string(),
            ));
        }
        if now_epoch_ms > claims.expires_at_epoch_ms {
            return Err(GuardError::TokenExpired(format!(
                "token '{}' expired at {} ms (now {} ms)",
                claims.token_id, claims.expires_at_epoch_ms, now_epoch_ms
            )));
        }

        // 6. Replay check prior to loading manifest.
        let consumed_path = self.consumed_marker_path(&claims.token_id);
        if consumed_path.exists() {
            return Err(GuardError::TokenReplayed(format!(
                "token '{}' has already been consumed",
                claims.token_id
            )));
        }

        // 7. Verify manifest_sha256 binding, invariants, and DenyZonePolicy target check.
        if !expected_manifest_sha256
            .trim()
            .eq_ignore_ascii_case(&claims.manifest_sha256)
        {
            return Err(GuardError::ManifestMismatch(
                "provided manifest_sha256 does not match signed approval token".to_string(),
            ));
        }

        let manifest = self.load_pending_quarantine_manifest(&claims.token_id)?;
        let recomputed_sha = manifest.sha256_hex()?;
        if recomputed_sha != claims.manifest_sha256 {
            return Err(GuardError::ManifestMismatch(format!(
                "computed quarantine manifest digest '{recomputed_sha}' does not match signed digest '{}'",
                claims.manifest_sha256
            )));
        }
        if manifest.operation != claims.op {
            return Err(GuardError::ManifestMismatch(format!(
                "quarantine manifest operation '{}' does not match token claims '{}'",
                manifest.operation, claims.op
            )));
        }
        if matches!(
            manifest.action,
            sysdoc_core::QuarantineAction::Quarantine | sysdoc_core::QuarantineAction::Restore
        ) {
            policy.validate_quarantine_target(Path::new(&manifest.target_path))?;
        }

        // 8. Kernel-atomic single-use replay marker creation.
        let consumed_dir = self.guard_dir.join("consumed");
        fs::create_dir_all(&consumed_dir).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to create consumed token ledger '{}': {err}",
                consumed_dir.display()
            ))
        })?;

        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&consumed_path)
        {
            Ok(mut marker) => {
                let _ = writeln!(marker, "{now_epoch_ms}");
                let _ = marker.sync_data();
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                return Err(GuardError::TokenReplayed(format!(
                    "token '{}' has already been consumed",
                    claims.token_id
                )));
            }
            Err(err) => {
                return Err(GuardError::KeyStoreFailure(format!(
                    "failed to persist consumed token marker '{}': {err}",
                    consumed_path.display()
                )));
            }
        }

        Ok(VerifiedExecutionToken::new_quarantine(
            claims.token_id,
            claims.op,
            lock_res.effective_mode,
            manifest,
            claims.manifest_sha256,
        ))
    }

    /// Best-effort audit recording for denied mutation attempts (never overwrites a corrupted chain).
    pub fn record_denied_attempt(
        &self,
        request_id: &str,
        operation: &str,
        token_id: Option<String>,
        manifest_sha256: Option<String>,
    ) {
        let lock_res = inspect_lock_mode(&self.guard_dir);
        let custom_active = std::env::var_os(ENV_CUSTOM_CLEAN_ROOTS).is_some_and(|v| !v.is_empty())
            || std::env::var_os(ENV_CUSTOM_STARTUP_DIR).is_some_and(|v| !v.is_empty())
            || std::env::var_os(ENV_CUSTOM_TUNING_DIR).is_some_and(|v| !v.is_empty());

        let record = NewAuditRecord {
            timestamp_epoch_ms: current_epoch_ms(),
            request_id: request_id.to_string(),
            operation: operation.to_string(),
            lock_mode: lock_res.effective_mode,
            custom_clean_roots_active: custom_active,
            token_id,
            manifest_sha256,
            target_id: None,
            backup_id: None,
            targets_attempted: 0,
            targets_deleted: 0,
            targets_skipped: 0,
            bytes_reclaimed: 0,
            status: AuditOutcomeStatus::Denied,
        };

        if let Err(err) = self.audit.append_entry(record) {
            tracing::warn!("unable to record denied audit entry: {err}");
        }
    }

    fn manifests_dir(&self) -> PathBuf {
        self.guard_dir.join("manifests")
    }

    fn startup_manifests_dir(&self) -> PathBuf {
        self.guard_dir.join("startup_manifests")
    }

    fn tuning_manifests_dir(&self) -> PathBuf {
        self.guard_dir.join("tuning_manifests")
    }

    fn quarantine_manifests_dir(&self) -> PathBuf {
        self.guard_dir.join("quarantine_manifests")
    }

    fn consumed_marker_path(&self, token_id: &str) -> PathBuf {
        self.guard_dir
            .join("consumed")
            .join(format!("{token_id}.used"))
    }

    fn persist_pending_manifest(
        &self,
        token_id: &str,
        manifest: &CleanupManifest,
    ) -> Result<(), GuardError> {
        let dir = self.manifests_dir();
        fs::create_dir_all(&dir).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to create manifests directory '{}': {err}",
                dir.display()
            ))
        })?;
        prune_stale_manifests(&dir);

        let path = dir.join(format!("{token_id}.json"));
        let bytes = serde_json::to_vec(manifest).map_err(|err| {
            GuardError::ManifestMismatch(format!("failed to serialize manifest: {err}"))
        })?;
        fs::write(&path, bytes).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to persist pending manifest '{}': {err}",
                path.display()
            ))
        })?;
        Ok(())
    }

    fn load_pending_manifest(&self, token_id: &str) -> Result<CleanupManifest, GuardError> {
        let path = self.manifests_dir().join(format!("{token_id}.json"));
        let bytes = fs::read(&path).map_err(|err| {
            GuardError::ManifestMismatch(format!(
                "pending manifest for token '{token_id}' is missing or unreadable: {err}"
            ))
        })?;
        serde_json::from_slice(&bytes).map_err(|err| {
            GuardError::ManifestMismatch(format!(
                "pending manifest for token '{token_id}' is corrupted: {err}"
            ))
        })
    }

    fn persist_pending_startup_manifest(
        &self,
        token_id: &str,
        manifest: &StartupMutationManifest,
    ) -> Result<(), GuardError> {
        let dir = self.startup_manifests_dir();
        fs::create_dir_all(&dir).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to create startup manifests directory '{}': {err}",
                dir.display()
            ))
        })?;
        prune_stale_manifests(&dir);

        let path = dir.join(format!("{token_id}.json"));
        let bytes = serde_json::to_vec(manifest).map_err(|err| {
            GuardError::ManifestMismatch(format!("failed to serialize startup manifest: {err}"))
        })?;
        fs::write(&path, bytes).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to persist pending startup manifest '{}': {err}",
                path.display()
            ))
        })?;
        Ok(())
    }

    fn load_pending_startup_manifest(
        &self,
        token_id: &str,
    ) -> Result<StartupMutationManifest, GuardError> {
        let path = self
            .startup_manifests_dir()
            .join(format!("{token_id}.json"));
        let bytes = fs::read(&path).map_err(|err| {
            GuardError::ManifestMismatch(format!(
                "pending startup manifest for token '{token_id}' is missing or unreadable: {err}"
            ))
        })?;
        serde_json::from_slice(&bytes).map_err(|err| {
            GuardError::ManifestMismatch(format!(
                "pending startup manifest for token '{token_id}' is corrupted: {err}"
            ))
        })
    }

    fn persist_pending_tuning_manifest(
        &self,
        token_id: &str,
        manifest: &TuningMutationManifest,
    ) -> Result<(), GuardError> {
        let dir = self.tuning_manifests_dir();
        fs::create_dir_all(&dir).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to create tuning manifests directory '{}': {err}",
                dir.display()
            ))
        })?;
        prune_stale_manifests(&dir);

        let path = dir.join(format!("{token_id}.json"));
        let bytes = serde_json::to_vec(manifest).map_err(|err| {
            GuardError::ManifestMismatch(format!("failed to serialize tuning manifest: {err}"))
        })?;
        fs::write(&path, bytes).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to persist pending tuning manifest '{}': {err}",
                path.display()
            ))
        })?;
        Ok(())
    }

    fn load_pending_tuning_manifest(
        &self,
        token_id: &str,
    ) -> Result<TuningMutationManifest, GuardError> {
        let path = self.tuning_manifests_dir().join(format!("{token_id}.json"));
        let bytes = fs::read(&path).map_err(|err| {
            GuardError::ManifestMismatch(format!(
                "pending tuning manifest for token '{token_id}' is missing or unreadable: {err}"
            ))
        })?;
        serde_json::from_slice(&bytes).map_err(|err| {
            GuardError::ManifestMismatch(format!(
                "pending tuning manifest for token '{token_id}' is corrupted: {err}"
            ))
        })
    }

    fn persist_pending_quarantine_manifest(
        &self,
        token_id: &str,
        manifest: &QuarantineMutationManifest,
    ) -> Result<(), GuardError> {
        let dir = self.quarantine_manifests_dir();
        fs::create_dir_all(&dir).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to create quarantine manifests directory '{}': {err}",
                dir.display()
            ))
        })?;
        prune_stale_manifests(&dir);

        let path = dir.join(format!("{token_id}.json"));
        let bytes = serde_json::to_vec(manifest).map_err(|err| {
            GuardError::ManifestMismatch(format!("failed to serialize quarantine manifest: {err}"))
        })?;
        fs::write(&path, bytes).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to persist pending quarantine manifest '{}': {err}",
                path.display()
            ))
        })?;
        Ok(())
    }

    fn load_pending_quarantine_manifest(
        &self,
        token_id: &str,
    ) -> Result<QuarantineMutationManifest, GuardError> {
        let path = self
            .quarantine_manifests_dir()
            .join(format!("{token_id}.json"));
        let bytes = fs::read(&path).map_err(|err| {
            GuardError::ManifestMismatch(format!(
                "pending quarantine manifest for token '{token_id}' is missing or unreadable: {err}"
            ))
        })?;
        serde_json::from_slice(&bytes).map_err(|err| {
            GuardError::ManifestMismatch(format!(
                "pending quarantine manifest for token '{token_id}' is corrupted: {err}"
            ))
        })
    }
}

fn prune_stale_manifests(dir: &Path) {
    let max_age = std::time::Duration::from_secs(MAX_TOKEN_TTL_SECONDS * 2);
    let now = SystemTime::now();
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if let Ok(modified) = meta.modified() {
                if let Ok(age) = now.duration_since(modified) {
                    if age > max_age {
                        let _ = fs::remove_file(&path);
                    }
                }
            }
        }
    }
}

fn is_valid_token_id(id: &str) -> bool {
    id.len() == TOKEN_ID_BYTES * 2 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Returns current Unix epoch time in milliseconds.
pub fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

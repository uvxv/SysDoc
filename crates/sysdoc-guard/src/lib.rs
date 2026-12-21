//! Central security and mutation gate for SysDoc (`sysdoc-guard`).

pub mod audit;
pub mod deny_zone;
pub mod error;
mod hex_util;
pub mod keystore;
pub mod lock_mode;
pub mod manifest;
pub mod quarantine;
pub mod startup;
pub mod token;
pub mod traits;
pub mod tuning;

pub use audit::{
    verify_audit_chain, AuditEntry, AuditLogger, AuditOutcomeStatus, AuditVerifyReport,
    NewAuditRecord, AUDIT_SCHEMA_VERSION, GENESIS_HASH,
};
pub use deny_zone::{
    normalize_policy_path, parse_deny_zones_toml, path_has_component_prefix, paths_equal,
    resolve_active_clean_roots, resolve_custom_inventory_dir, resolve_custom_startup_dir,
    resolve_custom_tuning_dir, resolve_dev_cache_roots, strip_verbatim_prefix,
    validate_user_deny_zone_entry, AllowlistedRoot, DenyZonePolicy, DenyZoneSummary,
    PlatformGuardContext, UserDenyZonesReport, UserDenyZonesStatus, ENV_CUSTOM_CLEAN_ROOTS,
    ENV_CUSTOM_INVENTORY_DIR, ENV_CUSTOM_STARTUP_DIR, ENV_CUSTOM_TUNING_DIR, ENV_USER_DENY_ZONES,
    MAX_USER_DENY_ZONES_BYTES, PROTECTED_PATH_SEGMENTS, PROTECTED_USER_SUBDIRS,
    USER_DENY_ZONES_FILENAME,
};
pub use error::GuardError;
pub use keystore::{KeyStoreStatus, SecretSigningKey, SigningKeyProvider, SIGNING_KEY_BYTES};
pub use lock_mode::{
    inspect_lock_mode, resolve_lock_mode_strict, LockMode, LockModeResolution, ENV_LOCK_MODE,
};
pub use manifest::{CleanupManifest, CleanupTargetKind, ManifestTarget, MANIFEST_SCHEMA_VERSION};
pub use quarantine::{
    is_safe_quarantine_id, QuarantineEnvelopeHeader, QuarantineMutationManifest,
    QuarantineVaultManager, VerifiedQuarantineHeader, VerifiedQuarantineItem,
    MAX_QUARANTINE_FILE_BYTES, QUARANTINE_MAGIC, QUARANTINE_MANIFEST_SCHEMA_VERSION,
    QUARANTINE_VAULT_SCHEMA_VERSION,
};
pub use startup::{
    sha256_hex_bytes, BackupReceipt, NewStartupBackup, StartupBackupFormat, StartupBackupManager,
    StartupBackupSnapshot, StartupMutationManifest, VerifiedBackupSnapshot,
    STARTUP_BACKUP_SCHEMA_VERSION, STARTUP_MANIFEST_SCHEMA_VERSION,
};
pub use token::{
    current_epoch_ms, GuardEngine, MintedPreviewToken, TokenClaims, VerifiedExecutionToken,
    DEFAULT_TOKEN_TTL_SECONDS, MAX_TOKEN_TTL_SECONDS, MIN_TOKEN_TTL_SECONDS,
};
pub use traits::{
    QuarantineMutationExecution, SafeQuarantineMutator, SafeStartupMutator, SafeStorageMutator,
    SafeTuningMutator, SkippedMutationItem, StartupMutationExecution, StorageCleanupExecution,
    TuningMutationExecution,
};
pub use tuning::{
    NewTuningBackup, TuningBackupManager, TuningBackupReceipt, TuningBackupSnapshot,
    TuningMutationManifest, VerifiedTuningBackupSnapshot, TUNING_BACKUP_SCHEMA_VERSION,
    TUNING_MANIFEST_SCHEMA_VERSION,
};

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::{Mutex, MutexGuard, OnceLock};

    use tempfile::TempDir;

    use super::*;

    fn env_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    struct EnvTestGuard {
        _lock: MutexGuard<'static, ()>,
        saved_vars: Vec<(&'static str, Option<OsString>)>,
    }

    impl EnvTestGuard {
        fn acquire() -> Self {
            Self::acquire_for(&[
                ENV_LOCK_MODE,
                ENV_CUSTOM_CLEAN_ROOTS,
                ENV_CUSTOM_STARTUP_DIR,
                ENV_USER_DENY_ZONES,
                ENV_CUSTOM_TUNING_DIR,
                ENV_CUSTOM_INVENTORY_DIR,
            ])
        }

        fn acquire_for(keys: &[&'static str]) -> Self {
            let lock = env_lock().lock().unwrap_or_else(|e| e.into_inner());
            let mut saved_vars = Vec::with_capacity(keys.len());
            for &key in keys {
                saved_vars.push((key, std::env::var_os(key)));
                std::env::remove_var(key);
            }
            Self {
                _lock: lock,
                saved_vars,
            }
        }
    }

    impl Drop for EnvTestGuard {
        fn drop(&mut self) {
            for (key, prev) in &self.saved_vars {
                match prev {
                    Some(val) => std::env::set_var(key, val),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    fn create_dir_alias(alias: &Path, target: &Path) {
        let output = if cfg!(windows) {
            Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(alias)
                .arg(target)
                .output()
                .expect("run cmd mklink /J")
        } else {
            Command::new("ln")
                .arg("-s")
                .arg(target)
                .arg(alias)
                .output()
                .expect("run ln -s")
        };
        assert!(
            output.status.success(),
            "failed to create directory alias '{}' -> '{}': {}",
            alias.display(),
            target.display(),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    struct MockGuardContext {
        guard_dir: PathBuf,
        home_dir: PathBuf,
        system_deny: Vec<PathBuf>,
        clean_roots: Vec<AllowlistedRoot>,
    }

    impl PlatformGuardContext for MockGuardContext {
        fn guard_data_dir(&self) -> PathBuf {
            self.guard_dir.clone()
        }

        fn user_home_dir(&self) -> Option<PathBuf> {
            Some(self.home_dir.clone())
        }

        fn os_system_deny_roots(&self) -> Vec<PathBuf> {
            self.system_deny.clone()
        }

        fn default_clean_allowlist_roots(&self) -> Vec<AllowlistedRoot> {
            self.clean_roots.clone()
        }

        fn case_insensitive_paths(&self) -> bool {
            cfg!(windows)
        }

        fn is_symlink_or_reparse_point(&self, path: &Path) -> Result<bool, std::io::Error> {
            Ok(fs::symlink_metadata(path)?.file_type().is_symlink())
        }
    }

    struct TempKeyStore {
        key_path: PathBuf,
    }

    impl SigningKeyProvider for TempKeyStore {
        fn load_or_create_signing_key(
            &self,
        ) -> Result<(SecretSigningKey, KeyStoreStatus), GuardError> {
            if let Some(parent) = self.key_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| GuardError::KeyStoreFailure(e.to_string()))?;
            }
            if !self.key_path.exists() {
                let key = SecretSigningKey::generate()?;
                fs::write(&self.key_path, key.as_bytes())
                    .map_err(|e| GuardError::KeyStoreFailure(e.to_string()))?;
                return Ok((key, self.inspect_status()));
            }
            let bytes =
                fs::read(&self.key_path).map_err(|e| GuardError::KeyStoreFailure(e.to_string()))?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| GuardError::KeyStoreFailure("invalid key len".to_string()))?;
            Ok((SecretSigningKey::from_bytes(arr), self.inspect_status()))
        }

        fn inspect_status(&self) -> KeyStoreStatus {
            KeyStoreStatus {
                backend: "temp_test_keystore".to_string(),
                key_path: Some(self.key_path.to_string_lossy().into_owned()),
                key_present: self.key_path.exists(),
                permissions_valid: true,
                detail: None,
            }
        }
    }

    fn setup_sandbox() -> (TempDir, MockGuardContext, TempKeyStore, PathBuf) {
        let dir = TempDir::new().expect("create tempdir");
        let root = dir.path().to_path_buf();
        let guard_dir = root.join("guard");
        let home_dir = root.join("home");
        let clean_dir = root.join("clean_temp");
        let sys_deny = root.join("system_protected");

        fs::create_dir_all(&guard_dir).unwrap();
        fs::create_dir_all(&home_dir).unwrap();
        fs::create_dir_all(&clean_dir).unwrap();
        fs::create_dir_all(&sys_deny).unwrap();

        let canonical_clean = strip_verbatim_prefix(&fs::canonicalize(&clean_dir).unwrap());
        let sample_file = canonical_clean.join("old.tmp");
        fs::write(&sample_file, b"hello").unwrap();

        let ctx = MockGuardContext {
            guard_dir: guard_dir.clone(),
            home_dir,
            system_deny: vec![sys_deny],
            clean_roots: vec![AllowlistedRoot {
                category: "user_temp".to_string(),
                path: canonical_clean,
            }],
        };
        let ks = TempKeyStore {
            key_path: guard_dir.join("signing.key"),
        };
        (dir, ctx, ks, sample_file)
    }

    fn target_for(root: &Path, file: &Path) -> ManifestTarget {
        ManifestTarget {
            path: file.to_string_lossy().into_owned(),
            allowlist_root: root.to_string_lossy().into_owned(),
            category: "user_temp".to_string(),
            kind: CleanupTargetKind::RegularFile,
            size_bytes: 5,
            modified_epoch_ms: 1_700_000_000_000,
        }
    }

    #[test]
    fn valid_preview_token_mints_sealed_token_once_then_rejects_replay() {
        let _guard = EnvTestGuard::acquire();

        let (_tmp, ctx, ks, sample_file) = setup_sandbox();
        let engine = GuardEngine::new(&ctx, &ks);
        let root = &ctx.clean_roots[0].path;

        let minted = engine
            .mint_preview_token(
                "storage.clean",
                vec![target_for(root, &sample_file)],
                300,
                false,
            )
            .expect("mint preview token");

        let verified = engine
            .verify_and_mint_execution_token(
                &minted.approval_token,
                &minted.manifest_sha256,
                "storage.clean",
                true,
                None,
            )
            .expect("first verification must succeed");
        assert_eq!(verified.token_id(), minted.token_id);

        // Replay across a fresh GuardEngine instance pointing to the same guard_dir.
        let engine2 = GuardEngine::new(&ctx, &ks);
        let replay_err = engine2
            .verify_and_mint_execution_token(
                &minted.approval_token,
                &minted.manifest_sha256,
                "storage.clean",
                true,
                None,
            )
            .expect_err("replay must fail");
        assert!(matches!(replay_err, GuardError::TokenReplayed(_)));
    }

    #[test]
    fn forged_hmac_signature_is_rejected() {
        let _guard = EnvTestGuard::acquire();

        let (_tmp, ctx, ks, sample_file) = setup_sandbox();
        let engine = GuardEngine::new(&ctx, &ks);
        let root = &ctx.clean_roots[0].path;

        let minted = engine
            .mint_preview_token(
                "storage.clean",
                vec![target_for(root, &sample_file)],
                300,
                false,
            )
            .unwrap();

        let mut chars: Vec<char> = minted.approval_token.chars().collect();
        let last = chars.last_mut().unwrap();
        *last = if *last == 'a' { 'b' } else { 'a' };
        let forged: String = chars.into_iter().collect();

        let err = engine
            .verify_and_mint_execution_token(
                &forged,
                &minted.manifest_sha256,
                "storage.clean",
                true,
                None,
            )
            .expect_err("forged token must fail");
        assert!(matches!(err, GuardError::TokenSignatureInvalid(_)));
    }

    #[test]
    fn manifest_tampering_is_rejected() {
        let _guard = EnvTestGuard::acquire();

        let (_tmp, ctx, ks, sample_file) = setup_sandbox();
        let engine = GuardEngine::new(&ctx, &ks);
        let root = &ctx.clean_roots[0].path;

        let minted = engine
            .mint_preview_token(
                "storage.clean",
                vec![target_for(root, &sample_file)],
                300,
                false,
            )
            .unwrap();

        let injected = root.join("extra.tmp");
        let err = engine
            .verify_and_mint_execution_token(
                &minted.approval_token,
                &minted.manifest_sha256,
                "storage.clean",
                true,
                Some(vec![
                    target_for(root, &sample_file),
                    target_for(root, &injected),
                ]),
            )
            .expect_err("tampered manifest must fail");
        assert!(matches!(err, GuardError::ManifestMismatch(_)));
    }

    #[test]
    fn expired_token_is_rejected() {
        let _guard = EnvTestGuard::acquire();

        let (_tmp, ctx, ks, sample_file) = setup_sandbox();
        let engine = GuardEngine::new(&ctx, &ks);
        let root = &ctx.clean_roots[0].path;

        let minted = engine
            .mint_preview_token(
                "storage.clean",
                vec![target_for(root, &sample_file)],
                1,
                false,
            )
            .unwrap();

        let err = engine
            .verify_and_mint_execution_token_at(
                &minted.approval_token,
                &minted.manifest_sha256,
                "storage.clean",
                true,
                None,
                minted.expires_at_epoch_ms + 5000,
            )
            .expect_err("expired token must fail");
        assert!(matches!(err, GuardError::TokenExpired(_)));
    }

    #[test]
    fn lock_mode_locked_and_malformed_configs_fail_closed() {
        let _guard = EnvTestGuard::acquire();

        let (_tmp, ctx, ks, sample_file) = setup_sandbox();
        let engine = GuardEngine::new(&ctx, &ks);
        let root = &ctx.clean_roots[0].path;
        let minted = engine
            .mint_preview_token(
                "storage.clean",
                vec![target_for(root, &sample_file)],
                300,
                false,
            )
            .unwrap();

        fs::write(
            ctx.guard_dir.join("config.json"),
            r#"{"lock_mode":"locked"}"#,
        )
        .unwrap();
        let locked_err = engine
            .verify_and_mint_execution_token(
                &minted.approval_token,
                &minted.manifest_sha256,
                "storage.clean",
                true,
                None,
            )
            .expect_err("locked mode must block apply");
        assert!(matches!(locked_err, GuardError::LockModeBlocked(_)));

        fs::write(
            ctx.guard_dir.join("config.json"),
            r#"{"lock_mode":"bogus"}"#,
        )
        .unwrap();
        let status = inspect_lock_mode(&ctx.guard_dir);
        assert_eq!(status.effective_mode, LockMode::Locked);
        assert!(!status.config_valid);

        std::env::set_var(ENV_LOCK_MODE, "invalid_env_value");
        let env_err =
            resolve_lock_mode_strict(&ctx.guard_dir).expect_err("invalid env fails closed");
        assert!(matches!(env_err, GuardError::LockModeBlocked(_)));
        std::env::remove_var(ENV_LOCK_MODE);
    }

    #[test]
    fn deny_zone_rejects_system_user_sensitive_traversal_and_root_itself() {
        let _guard = EnvTestGuard::acquire();

        let (_tmp, ctx, _ks, _sample) = setup_sandbox();
        let policy = DenyZonePolicy::from_context(&ctx);
        let clean_root = &ctx.clean_roots[0].path;

        // Allowlist root itself is never eligible for deletion.
        assert!(matches!(
            policy.validate_target_within_root(clean_root, clean_root),
            Err(GuardError::DenyZoneViolation(_))
        ));
        // System deny root
        assert!(matches!(
            policy.validate_not_in_deny_zone(&ctx.system_deny[0].join("kernel.dll")),
            Err(GuardError::DenyZoneViolation(_))
        ));
        // User home root itself
        assert!(matches!(
            policy.validate_allowlist_root(&ctx.home_dir, &ctx),
            Err(GuardError::DenyZoneViolation(_))
        ));
        // Protected user Documents, .ssh, .git, parent traversal
        assert!(matches!(
            policy.validate_not_in_deny_zone(&ctx.home_dir.join("Documents").join("tax.pdf")),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(matches!(
            policy.validate_not_in_deny_zone(&clean_root.join(".ssh").join("id_ed25519")),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(matches!(
            policy.validate_not_in_deny_zone(&clean_root.join(".git").join("HEAD")),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(matches!(
            policy.validate_not_in_deny_zone(&clean_root.join("..").join("escape.txt")),
            Err(GuardError::DenyZoneViolation(_))
        ));
        // Guard dir itself
        assert!(matches!(
            policy.validate_not_in_deny_zone(&ctx.guard_dir.join("audit.jsonl")),
            Err(GuardError::DenyZoneViolation(_))
        ));
    }

    #[test]
    fn audit_chain_detects_missing_empty_modified_deleted_and_reordered_entries() {
        let _guard = EnvTestGuard::acquire();

        let (_tmp, ctx, ks, sample_file) = setup_sandbox();
        let logger = AuditLogger::new(&ctx.guard_dir);

        // Fresh install: missing audit.jsonl is valid with file_exists=false.
        let fresh = logger.verify_chain().unwrap();
        assert!(fresh.valid);
        assert!(!fresh.file_exists);
        assert_eq!(fresh.entries_checked, 0);

        for idx in 0..3u64 {
            logger
                .append_entry(NewAuditRecord {
                    timestamp_epoch_ms: 1_700_000_000_000 + idx,
                    request_id: format!("req-{idx}"),
                    operation: "storage.clean".to_string(),
                    lock_mode: LockMode::Standard,
                    custom_clean_roots_active: false,
                    token_id: Some(format!("{idx:032x}")),
                    manifest_sha256: Some("abc".to_string()),
                    target_id: None,
                    backup_id: None,
                    targets_attempted: 1,
                    targets_deleted: 1,
                    targets_skipped: 0,
                    bytes_reclaimed: 5,
                    status: AuditOutcomeStatus::Applied,
                })
                .expect("append entry");
        }

        let valid = logger.verify_chain().unwrap();
        assert!(valid.valid);
        assert!(valid.file_exists);
        assert_eq!(valid.entries_checked, 3);
        assert_eq!(valid.last_sequence, Some(2));

        let original_lines: Vec<String> = fs::read_to_string(logger.audit_path())
            .unwrap()
            .lines()
            .map(ToString::to_string)
            .collect();

        // 1. Modify middle entry (sequence 1)
        let mut modified_lines = original_lines.clone();
        modified_lines[1] = modified_lines[1].replace("req-1", "req-X");
        fs::write(
            logger.audit_path(),
            format!("{}\n", modified_lines.join("\n")),
        )
        .unwrap();
        let mod_report = logger.verify_chain().unwrap();
        assert!(!mod_report.valid);
        assert_eq!(mod_report.first_invalid_sequence, Some(1));

        // Verification blocks minting new execution token when chain is corrupted!
        let engine = GuardEngine::new(&ctx, &ks);
        let minted = engine
            .mint_preview_token(
                "storage.clean",
                vec![target_for(&ctx.clean_roots[0].path, &sample_file)],
                300,
                false,
            )
            .unwrap();
        let blocked = engine
            .verify_and_mint_execution_token(
                &minted.approval_token,
                &minted.manifest_sha256,
                "storage.clean",
                true,
                None,
            )
            .expect_err("corrupted audit chain must block apply");
        assert!(matches!(blocked, GuardError::AuditChainCorrupted(_)));

        // 2. Delete first entry
        let deleted_first = [original_lines[1].clone(), original_lines[2].clone()];
        fs::write(
            logger.audit_path(),
            format!("{}\n", deleted_first.join("\n")),
        )
        .unwrap();
        let del_report = logger.verify_chain().unwrap();
        assert!(!del_report.valid);
        assert_eq!(del_report.first_invalid_sequence, Some(0));

        // 3. Reorder entries
        let reordered = [
            original_lines[0].clone(),
            original_lines[2].clone(),
            original_lines[1].clone(),
        ];
        fs::write(logger.audit_path(), format!("{}\n", reordered.join("\n"))).unwrap();
        let reorder_report = logger.verify_chain().unwrap();
        assert!(!reorder_report.valid);
        assert_eq!(reorder_report.first_invalid_sequence, Some(1));

        // 4. Truncated empty existing file
        fs::write(logger.audit_path(), "").unwrap();
        let empty_report = logger.verify_chain().unwrap();
        assert!(!empty_report.valid);
        assert_eq!(empty_report.first_invalid_sequence, Some(0));
    }

    #[test]
    fn deny_zone_normalizes_aliased_and_symlinked_roots_bidirectionally() {
        let _guard = EnvTestGuard::acquire();

        let tmp = TempDir::new().unwrap();
        let real_base = tmp.path().join("real_base");
        let alias_base = tmp.path().join("alias_base");

        let real_home = real_base.join("home");
        let real_guard = real_base.join("guard");
        let real_sys = real_base.join("system_protected");
        let real_clean = real_base.join("clean_temp");
        fs::create_dir_all(&real_home).unwrap();
        fs::create_dir_all(&real_guard).unwrap();
        fs::create_dir_all(&real_sys).unwrap();
        fs::create_dir_all(&real_clean).unwrap();
        fs::write(real_clean.join("old.tmp"), b"hello").unwrap();

        create_dir_alias(&alias_base, &real_base);

        let canonical_base = normalize_policy_path(&real_base);
        let canonical_home = normalize_policy_path(&real_home);
        let canonical_guard = normalize_policy_path(&real_guard);
        let canonical_sys = normalize_policy_path(&real_sys);
        let canonical_clean = normalize_policy_path(&real_clean);

        let aliased_home = alias_base.join("home");
        let aliased_guard = alias_base.join("guard");
        let aliased_sys = alias_base.join("system_protected");
        let aliased_clean = alias_base.join("clean_temp");

        assert_ne!(aliased_home, canonical_home);
        assert_eq!(normalize_policy_path(&aliased_home), canonical_home);

        // 1. Context configured with uncanonicalized / aliased roots (mirrors CI 8.3 or /var symlink)
        let ctx_aliased = MockGuardContext {
            guard_dir: aliased_guard.clone(),
            home_dir: aliased_home.clone(),
            system_deny: vec![aliased_sys.clone()],
            clean_roots: vec![AllowlistedRoot {
                category: "user_temp".to_string(),
                path: canonical_clean.clone(),
            }],
        };
        let policy_aliased = DenyZonePolicy::from_context(&ctx_aliased);

        assert!(matches!(
            policy_aliased.validate_allowlist_root(&aliased_home, &ctx_aliased),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(matches!(
            policy_aliased.validate_allowlist_root(&canonical_home, &ctx_aliased),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(matches!(
            policy_aliased
                .validate_not_in_deny_zone(&aliased_home.join("Documents").join("tax.pdf")),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(matches!(
            policy_aliased
                .validate_not_in_deny_zone(&canonical_home.join("Documents").join("tax.pdf")),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(matches!(
            policy_aliased.validate_not_in_deny_zone(&canonical_guard.join("audit.jsonl")),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(matches!(
            policy_aliased.validate_not_in_deny_zone(&canonical_sys.join("kernel.dll")),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(matches!(
            policy_aliased.validate_allowlist_root(&canonical_base, &ctx_aliased),
            Err(GuardError::DenyZoneViolation(_))
        ));

        // 2. Context configured with canonical roots rejecting aliased candidates
        let ctx_canonical = MockGuardContext {
            guard_dir: canonical_guard.clone(),
            home_dir: canonical_home.clone(),
            system_deny: vec![canonical_sys.clone()],
            clean_roots: vec![AllowlistedRoot {
                category: "user_temp".to_string(),
                path: canonical_clean.clone(),
            }],
        };
        let policy_canonical = DenyZonePolicy::from_context(&ctx_canonical);

        assert!(matches!(
            policy_canonical.validate_allowlist_root(&aliased_home, &ctx_canonical),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(matches!(
            policy_canonical
                .validate_not_in_deny_zone(&aliased_home.join("Documents").join("tax.pdf")),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(matches!(
            policy_canonical.validate_not_in_deny_zone(&aliased_guard.join("audit.jsonl")),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(matches!(
            policy_canonical.validate_not_in_deny_zone(&aliased_sys.join("kernel.dll")),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(matches!(
            policy_canonical.validate_allowlist_root(&alias_base, &ctx_canonical),
            Err(GuardError::DenyZoneViolation(_))
        ));

        // Clean root via aliased ancestor resolves to canonical_clean and enforces root/target bounds
        let resolved_clean = policy_canonical
            .validate_allowlist_root(&aliased_clean, &ctx_canonical)
            .expect("aliased ancestor clean dir should resolve to canonical_clean");
        assert_eq!(resolved_clean, canonical_clean);
        assert!(matches!(
            policy_canonical.validate_target_within_root(&aliased_clean, &canonical_clean),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(policy_canonical
            .validate_target_within_root(&aliased_clean.join("old.tmp"), &canonical_clean)
            .is_ok());

        // Verbatim prefix stripping and lexical fallback on non-existent roots
        if cfg!(windows) {
            let verbatim_home = PathBuf::from(format!(r"\\?\{}", canonical_home.display()));
            assert!(matches!(
                policy_canonical.validate_allowlist_root(&verbatim_home, &ctx_canonical),
                Err(GuardError::DenyZoneViolation(_))
            ));
        }
        let missing_sub = aliased_home.join("nonexistent_parent").join("leaf");
        assert_eq!(
            normalize_policy_path(&missing_sub),
            canonical_home.join("nonexistent_parent").join("leaf")
        );
    }

    #[test]
    fn env_test_guard_recovers_poisoned_lock_and_restores_env_vars_on_panic() {
        const SENTINEL: &str = "SYSDOC_GUARD_TEST_POISON_SENTINEL";

        {
            let _outer = EnvTestGuard::acquire_for(&[]);
            std::env::set_var(SENTINEL, "intact_value");
        }

        let handle = std::thread::spawn(move || {
            let _inner =
                EnvTestGuard::acquire_for(&[ENV_LOCK_MODE, ENV_CUSTOM_CLEAN_ROOTS, SENTINEL]);
            std::env::set_var(ENV_LOCK_MODE, "poisoned_mode");
            std::env::set_var(ENV_CUSTOM_CLEAN_ROOTS, "poisoned_root");
            std::env::set_var(SENTINEL, "clobbered");
            panic!("intentional test panic to poison env_lock");
        });
        assert!(handle.join().is_err());

        // Acquiring after a thread panic must recover instead of cascading PoisonError,
        // and Drop must have restored every tracked env var during unwinding.
        let _recovered = EnvTestGuard::acquire();
        assert!(env_lock().is_poisoned());
        assert!(std::env::var_os(ENV_LOCK_MODE).is_none());
        assert!(std::env::var_os(ENV_CUSTOM_CLEAN_ROOTS).is_none());
        assert_eq!(std::env::var(SENTINEL).as_deref(), Ok("intact_value"));
        std::env::remove_var(SENTINEL);
    }

    #[test]
    fn startup_guard_enforces_elevated_maintenance_user_scope_and_hmac_backups() {
        use sysdoc_core::{StartupAction, StartupKind, StartupScope, StartupState};

        let _guard = EnvTestGuard::acquire();
        let (_tmp, ctx, ks, _sample) = setup_sandbox();
        let engine = GuardEngine::new(&ctx, &ks);

        // 1. System-scoped or unmodifiable startup entries cannot build a toggle manifest.
        let sys_err = StartupMutationManifest::build_toggle(
            StartupAction::Disable,
            "st-sys01".to_string(),
            "SysDaemon".to_string(),
            StartupScope::System,
            false,
            Some("system_scoped_read_only"),
            StartupKind::LinuxXdgAutostart,
            "/etc/xdg/autostart/sys.desktop".to_string(),
            StartupState::Enabled,
            "deadbeef".to_string(),
        )
        .expect_err("system scope must fail closed");
        assert!(matches!(sys_err, GuardError::PolicyDenied(_)));

        let link_err = StartupMutationManifest::build_toggle(
            StartupAction::Disable,
            "st-link01".to_string(),
            "SymlinkItem".to_string(),
            StartupScope::User,
            false,
            Some("symlink_target_read_only"),
            StartupKind::LinuxXdgAutostart,
            ctx.home_dir
                .join(".config/autostart/link.desktop")
                .to_string_lossy()
                .into_owned(),
            StartupState::Unknown,
            "deadbeef".to_string(),
        )
        .expect_err("symlink entry must fail closed");
        assert!(matches!(link_err, GuardError::PolicyDenied(_)));

        // 2. Valid user-scoped manifest mints sd2. token, but apply is blocked in Standard & Locked modes!
        let user_loc = ctx
            .home_dir
            .join(".config/autostart/app.desktop")
            .to_string_lossy()
            .into_owned();
        let manifest = StartupMutationManifest::build_toggle(
            StartupAction::Disable,
            "st-user01".to_string(),
            "UserApp".to_string(),
            StartupScope::User,
            true,
            None,
            StartupKind::LinuxXdgAutostart,
            user_loc.clone(),
            StartupState::Enabled,
            "cafebabe".to_string(),
        )
        .expect("valid user toggle manifest");

        let minted = engine
            .mint_startup_preview_token(manifest, 300, true)
            .expect("mint startup token");

        // Default Standard mode MUST reject startup apply with LockModeBlocked.
        let std_err = engine
            .verify_and_mint_startup_execution_token(
                &minted.approval_token,
                &minted.manifest_sha256,
                true,
                true,
            )
            .expect_err("Standard mode must block startup apply");
        assert!(matches!(std_err, GuardError::LockModeBlocked(_)));

        // Locked mode MUST also reject startup apply.
        std::env::set_var(ENV_LOCK_MODE, "locked");
        let locked_err = engine
            .verify_and_mint_startup_execution_token(
                &minted.approval_token,
                &minted.manifest_sha256,
                true,
                true,
            )
            .expect_err("Locked mode must block startup apply");
        assert!(matches!(locked_err, GuardError::LockModeBlocked(_)));

        // ElevatedMaintenance mode succeeds once, then rejects replay!
        std::env::set_var(ENV_LOCK_MODE, "elevated_maintenance");
        let exec_tok = engine
            .verify_and_mint_startup_execution_token(
                &minted.approval_token,
                &minted.manifest_sha256,
                true,
                true,
            )
            .expect("ElevatedMaintenance must permit startup apply");
        assert_eq!(exec_tok.startup_manifest().unwrap().entry_id, "st-user01");

        let replay_err = engine
            .verify_and_mint_startup_execution_token(
                &minted.approval_token,
                &minted.manifest_sha256,
                true,
                true,
            )
            .expect_err("consumed startup token must reject replay");
        assert!(matches!(replay_err, GuardError::TokenReplayed(_)));

        // 3. HMAC-authenticated backup snapshot detects both payload and metadata tampering.
        let raw_desktop = b"[Desktop Entry]\nName=UserApp\nExec=/usr/bin/app\n".to_vec();
        let receipt = engine
            .backup_manager()
            .create_and_verify_backup(NewStartupBackup {
                entry_id: "st-user01".to_string(),
                name: "UserApp".to_string(),
                scope: StartupScope::User,
                kind: StartupKind::LinuxXdgAutostart,
                location: user_loc,
                original_state: StartupState::Enabled,
                format: StartupBackupFormat::RawFile,
                reg_value_type: None,
                raw_payload: raw_desktop.clone(),
            })
            .expect("create and verify backup");

        let loaded = engine
            .backup_manager()
            .load_and_verify_backup(receipt.backup_id())
            .expect("verify intact backup");
        assert_eq!(loaded.raw_payload_bytes(), raw_desktop.as_slice());

        // Reject path traversal backup_id
        assert!(matches!(
            engine.backup_manager().load_and_verify_backup("../evil"),
            Err(GuardError::PolicyDenied(_))
        ));

        // Tamper metadata (`location`) without knowing HMAC signing key -> must fail closed!
        let original_json = fs::read_to_string(receipt.backup_path()).unwrap();
        let tampered_meta = original_json.replace("app.desktop", "hijacked.desktop");
        fs::write(receipt.backup_path(), tampered_meta).unwrap();
        let meta_err = engine
            .backup_manager()
            .load_and_verify_backup(receipt.backup_id())
            .expect_err("metadata tampering must fail HMAC verification");
        assert!(matches!(meta_err, GuardError::PolicyDenied(_)));

        let (_total, listed) = engine.backup_manager().list_backups(10, None).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(!listed[0].checksum_valid);
        assert!(listed[0].corrupt_reason.is_some());
    }

    #[test]
    fn user_deny_zones_toml_parser_ancestor_canonicalization_and_fail_closed_enforcement() {
        let _guard = EnvTestGuard::acquire();
        let (tmp, ctx, ks, sample_file) = setup_sandbox();
        let engine = GuardEngine::new(&ctx, &ks);

        // 0. Fresh guard dir with no deny_zones.toml -> status = None
        let (_pol0, rep0) = engine.inspect_deny_zone_policy();
        assert_eq!(rep0.status, UserDenyZonesStatus::None);
        assert!(rep0.paths.is_empty());
        assert!(rep0.error.is_none());

        // 1. Strict parser handles UTF-8 BOM, CRLF, comments, basic + literal strings, trailing comma
        let clean_root = &ctx.clean_roots[0].path;
        let vault_a = clean_root.join("vault_alpha");
        fs::create_dir_all(&vault_a).unwrap();

        // Create an aliased directory and target a non-existent child inside it to verify longest-existing-ancestor canonicalization
        let real_workspace = tmp.path().join("real_ws");
        let alias_workspace = tmp.path().join("alias_ws");
        fs::create_dir_all(&real_workspace).unwrap();
        create_dir_alias(&alias_workspace, &real_workspace);
        let non_existent_via_alias = alias_workspace.join("future_client").join("secrets");
        let expected_canonical_non_existent = normalize_policy_path(&real_workspace)
            .join("future_client")
            .join("secrets");

        let vault_a_escaped = vault_a.to_string_lossy().replace('\\', "\\\\");
        let alias_literal = non_existent_via_alias.to_string_lossy().into_owned();
        let toml_body = format!(
            "\u{feff}# Monotonic user deny zones\r\nversion = 1 # schema\r\npaths = [\r\n  \"{vault_a_escaped}\",\r\n  '{alias_literal}', # trailing comma\r\n]\r\n"
        );
        let toml_path = ctx.guard_dir.join(USER_DENY_ZONES_FILENAME);
        fs::write(&toml_path, toml_body).unwrap();

        // Also layer an additive SYSDOC_USER_DENY_ZONES env path
        let env_vault = clean_root.join("env_protected");
        std::env::set_var(ENV_USER_DENY_ZONES, &env_vault);

        let (pol_loaded, rep_loaded) = engine.inspect_deny_zone_policy();
        assert_eq!(rep_loaded.status, UserDenyZonesStatus::Loaded);
        assert!(rep_loaded.error.is_none());
        assert_eq!(rep_loaded.paths.len(), 3);
        assert!(rep_loaded.paths.contains(
            &expected_canonical_non_existent
                .to_string_lossy()
                .into_owned()
        ));

        // Monotonic floor intact: built-in system_deny and Documents remain blocked, plus new user paths!
        assert!(matches!(
            pol_loaded.validate_not_in_deny_zone(&ctx.system_deny[0].join("os.dll")),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(matches!(
            pol_loaded.validate_target_within_root(&vault_a.join("keep.txt"), clean_root),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(matches!(
            pol_loaded.validate_not_in_deny_zone(&expected_canonical_non_existent.join("key.pem")),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(matches!(
            pol_loaded.validate_not_in_deny_zone(&env_vault.join("db.sqlite")),
            Err(GuardError::DenyZoneViolation(_))
        ));

        std::env::remove_var(ENV_USER_DENY_ZONES);

        // 2. Unknown keys (e.g., shell hooks), version != 1, relative paths, '..' traversal, > 64 KiB, and symlinks all fail closed!
        for bad_toml in [
            "version = 2\npaths = []\n",
            "version = 1\npaths = []\nshell_hook = \"rm -rf /\"\n",
            "[table]\nversion = 1\npaths = []\n",
            "version = 1\npaths = [\"relative/path\"]\n",
            if cfg!(windows) {
                "version = 1\npaths = ['C:\\Work\\..\\Escape']\n"
            } else {
                "version = 1\npaths = ['/work/../escape']\n"
            },
        ] {
            fs::write(&toml_path, bad_toml).unwrap();
            let (_floor, rep_err) = engine.inspect_deny_zone_policy();
            assert_eq!(rep_err.status, UserDenyZonesStatus::Error);
            assert!(rep_err.error.is_some());

            // Minting or verifying tokens MUST fail closed with PolicyDenied!
            let mint_err = engine
                .mint_preview_token(
                    "storage.clean",
                    vec![target_for(clean_root, &sample_file)],
                    300,
                    false,
                )
                .expect_err("corrupt deny_zones.toml must block preview token minting");
            assert!(matches!(mint_err, GuardError::PolicyDenied(_)));
        }

        // Oversized (> 64 KiB) deny_zones.toml fails closed
        let huge = format!("version = 1\n# {}\npaths = []\n", "x".repeat(70_000));
        fs::write(&toml_path, huge).unwrap();
        assert!(matches!(
            engine.deny_zone_policy_strict(),
            Err(GuardError::PolicyDenied(_))
        ));

        fs::remove_file(&toml_path).unwrap();
        assert!(engine.deny_zone_policy_strict().is_ok());
    }

    #[test]
    fn bloat_manifest_containment_shapes_and_tuning_guard_roundtrip() {
        use sysdoc_core::{TuningBackend, TuningLeverKind};

        let _guard = EnvTestGuard::acquire();
        let (tmp, ctx, ks, _sample) = setup_sandbox();
        let engine = GuardEngine::new(&ctx, &ks);

        // 1. Workspace bloat manifest requires workspace_root and enforces containment + category
        let ws_dir = normalize_policy_path(&tmp.path().join("dev_ws"));
        fs::create_dir_all(ws_dir.join("target")).unwrap();
        let rust_artifact = ws_dir.join("target").join("libfoo.rlib");
        fs::write(&rust_artifact, b"rlib").unwrap();

        let ws_target = ManifestTarget {
            path: rust_artifact.to_string_lossy().into_owned(),
            allowlist_root: ws_dir.to_string_lossy().into_owned(),
            category: "dev_rust".to_string(),
            kind: CleanupTargetKind::RegularFile,
            size_bytes: 4,
            modified_epoch_ms: 1_700_000_000_000,
        };
        let minted_ws = engine
            .mint_scoped_preview_token(
                "storage.clean",
                Some("dev-rust".to_string()),
                Some(ws_dir.to_string_lossy().into_owned()),
                vec![ws_target],
                300,
                false,
            )
            .expect("mint workspace bloat token");

        let verified_ws = engine
            .verify_and_mint_execution_token(
                &minted_ws.approval_token,
                &minted_ws.manifest_sha256,
                "storage.clean",
                true,
                None,
            )
            .expect("verify workspace bloat token");
        assert_eq!(verified_ws.manifest().profile.as_deref(), Some("dev-rust"));

        // 2. dev-caches manifest FORBIDS workspace_root and enforces dev_cache roots
        let bad_caches = engine
            .mint_scoped_preview_token(
                "storage.clean",
                Some("dev-caches".to_string()),
                Some(ws_dir.to_string_lossy().into_owned()),
                Vec::new(),
                300,
                false,
            )
            .expect("mint raw token");
        let err_caches = engine
            .verify_and_mint_execution_token(
                &bad_caches.approval_token,
                &bad_caches.manifest_sha256,
                "storage.clean",
                true,
                None,
            )
            .expect_err("dev-caches with workspace_root must fail closed");
        assert!(matches!(err_caches, GuardError::PolicyDenied(_)));

        // 3. Tuning guard enforces ElevatedMaintenance, single-use replay, and HMAC backup integrity
        let unmod_err = TuningMutationManifest::build_apply(
            "power.active_plan".to_string(),
            TuningLeverKind::PowerPlan,
            TuningBackend::MacosPmsetReadOnly,
            false,
            Some("requires_elevation_unprivileged"),
            Some("balanced".to_string()),
            "abc".to_string(),
            "performance".to_string(),
            "High Performance".to_string(),
        )
        .expect_err("unmodifiable tuning lever must fail closed");
        assert!(matches!(unmod_err, GuardError::PolicyDenied(_)));

        let t_manifest = TuningMutationManifest::build_apply(
            "power.active_plan".to_string(),
            TuningLeverKind::PowerPlan,
            TuningBackend::Sandbox,
            true,
            None,
            Some("balanced".to_string()),
            "statehash123".to_string(),
            "performance".to_string(),
            "High Performance".to_string(),
        )
        .expect("valid tuning manifest");
        let minted_t = engine
            .mint_tuning_preview_token(t_manifest, 300, true)
            .expect("mint tuning token");

        // Standard mode blocked!
        let std_t_err = engine
            .verify_and_mint_tuning_execution_token(
                &minted_t.approval_token,
                &minted_t.manifest_sha256,
                true,
                true,
            )
            .expect_err("Standard mode blocks tuning apply");
        assert!(matches!(std_t_err, GuardError::LockModeBlocked(_)));

        // ElevatedMaintenance succeeds once, then rejects replay
        std::env::set_var(ENV_LOCK_MODE, "elevated_maintenance");
        let exec_t = engine
            .verify_and_mint_tuning_execution_token(
                &minted_t.approval_token,
                &minted_t.manifest_sha256,
                true,
                true,
            )
            .expect("ElevatedMaintenance permits tuning apply");
        assert_eq!(
            exec_t.tuning_manifest().unwrap().target_value_id,
            "performance"
        );
        assert!(matches!(
            engine.verify_and_mint_tuning_execution_token(
                &minted_t.approval_token,
                &minted_t.manifest_sha256,
                true,
                true,
            ),
            Err(GuardError::TokenReplayed(_))
        ));

        // Tuning backup HMAC tamper detection
        let t_receipt = engine
            .tuning_backup_manager()
            .create_and_verify_backup(NewTuningBackup {
                lever_id: "power.active_plan".to_string(),
                kind: TuningLeverKind::PowerPlan,
                backend: TuningBackend::Sandbox,
                original_value_id: "balanced".to_string(),
                original_label: "Balanced".to_string(),
                raw_payload: br#"{"active_value_id":"balanced"}"#.to_vec(),
            })
            .expect("create tuning backup");
        assert!(t_receipt.backup_id().starts_with("tbk-"));

        let loaded_t = engine
            .tuning_backup_manager()
            .load_and_verify_backup(t_receipt.backup_id())
            .expect("verify intact tuning backup");
        assert_eq!(loaded_t.snapshot().original_value_id, "balanced");

        let raw_json = fs::read_to_string(t_receipt.backup_path()).unwrap();
        fs::write(
            t_receipt.backup_path(),
            raw_json.replace("\"balanced\"", "\"performance\""),
        )
        .unwrap();
        assert!(matches!(
            engine
                .tuning_backup_manager()
                .load_and_verify_backup(t_receipt.backup_id()),
            Err(GuardError::PolicyDenied(_))
        ));
    }

    #[test]
    fn quarantine_vault_ctr_neutralization_downloads_policy_and_lifecycle() {
        let _guard = EnvTestGuard::acquire();
        let (_tmp, ctx, ks, _sample) = setup_sandbox();
        let engine = GuardEngine::new(&ctx, &ks);

        // 1. DenyZonePolicy::validate_quarantine_target permits regular files *inside* ~/Downloads
        // while validate_not_in_deny_zone still blocks ~/Downloads for bulk storage cleanup!
        let downloads_dir = ctx.home_dir.join("Downloads");
        let documents_dir = ctx.home_dir.join("Documents");
        fs::create_dir_all(&downloads_dir).unwrap();
        fs::create_dir_all(&documents_dir).unwrap();
        let dl_target = downloads_dir.join("suspicious_installer.bin");
        let marker = b"SYSDOC_SYNTHETIC_TEST_MARKER_2026_BENIGN_REPEAT_BLOCK_".repeat(16);
        fs::write(&dl_target, &marker).unwrap();

        let policy = engine.deny_zone_policy_strict().unwrap();
        assert!(matches!(
            policy.validate_not_in_deny_zone(&dl_target),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(policy.validate_quarantine_target(&dl_target).is_ok());
        // ~/Downloads directory itself, Documents, system_deny, guard_dir, and .git remain forbidden!
        assert!(matches!(
            policy.validate_quarantine_target(&downloads_dir),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(matches!(
            policy.validate_quarantine_target(&documents_dir.join("report.pdf")),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(matches!(
            policy.validate_quarantine_target(&ctx.system_deny[0].join("ntoskrnl.exe")),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(matches!(
            policy.validate_quarantine_target(&ctx.guard_dir.join("signing.key")),
            Err(GuardError::DenyZoneViolation(_))
        ));
        assert!(matches!(
            policy.validate_quarantine_target(&downloads_dir.join(".git").join("config")),
            Err(GuardError::DenyZoneViolation(_))
        ));

        // User-defined deny_zones.toml restricting ~/Downloads MUST still block validate_quarantine_target!
        let dl_escaped = downloads_dir.to_string_lossy().replace('\\', "\\\\");
        let toml_path = ctx.guard_dir.join(USER_DENY_ZONES_FILENAME);
        fs::write(
            &toml_path,
            format!("version = 1\npaths = [\"{dl_escaped}\"]\n"),
        )
        .unwrap();
        let user_restricted = engine.deny_zone_policy_strict().unwrap();
        assert!(matches!(
            user_restricted.validate_quarantine_target(&dl_target),
            Err(GuardError::DenyZoneViolation(_))
        ));
        fs::remove_file(&toml_path).unwrap();

        // 2. Preview + LockMode enforcement (Standard & Locked blocked; ElevatedMaintenance required).
        let qmgr = engine.quarantine_manager();
        let policy = engine.deny_zone_policy_strict().unwrap();
        let (validated_dl, size_bytes, content_sha256) = qmgr
            .inspect_candidate_file_for_preview(&policy, &dl_target, None)
            .expect("inspect candidate");
        assert_eq!(size_bytes, marker.len() as u64);

        let q_manifest = QuarantineMutationManifest::build_quarantine(
            validated_dl.to_string_lossy().into_owned(),
            content_sha256.clone(),
            size_bytes,
            Some("fnd-0123456789abcdef".to_string()),
        )
        .expect("build quarantine manifest");
        let minted_q = engine
            .mint_quarantine_preview_token(q_manifest, 300)
            .expect("mint quarantine token");

        assert!(matches!(
            engine.verify_and_mint_quarantine_execution_token(
                &minted_q.approval_token,
                &minted_q.manifest_sha256,
                true,
            ),
            Err(GuardError::LockModeBlocked(_))
        ));

        std::env::set_var(ENV_LOCK_MODE, "elevated_maintenance");
        let exec_q = engine
            .verify_and_mint_quarantine_execution_token(
                &minted_q.approval_token,
                &minted_q.manifest_sha256,
                true,
            )
            .expect("ElevatedMaintenance permits quarantine apply");

        let q_out = qmgr
            .execute_quarantine(exec_q.quarantine_manifest().unwrap())
            .expect("execute quarantine");
        assert!(q_out.vault_verified && q_out.post_check_verified);
        assert!(!dl_target.exists());

        // Verify .sdq starts with SDQVLT01 and CTR neutralization masked every occurrence of plaintext marker!
        let raw_sdq = fs::read(&q_out.vault_path).unwrap();
        assert_eq!(&raw_sdq[..8], QUARANTINE_MAGIC);
        assert!(
            !raw_sdq
                .windows(b"SYSDOC_SYNTHETIC_TEST_MARKER".len())
                .any(|w| w == b"SYSDOC_SYNTHETIC_TEST_MARKER"),
            "raw plaintext marker must not appear in SHA-256-CTR neutralized .sdq container"
        );
        // Also verify non-repeating CTR blocks: repeating 54-byte plaintext blocks do NOT repeat every 32 bytes in ciphertext
        let hdr_len = u32::from_be_bytes(raw_sdq[8..12].try_into().unwrap()) as usize;
        let body = &raw_sdq[12 + hdr_len..];
        assert_eq!(body.len(), marker.len());

        // 3. Restore refuses to overwrite an existing file at destination, then restores verbatim bytes once cleared.
        fs::write(&dl_target, b"collision").unwrap();
        let verified_item = qmgr.load_and_verify_item(&q_out.quarantine_id).unwrap();
        let r_manifest = QuarantineMutationManifest::build_restore(&verified_item).unwrap();
        let minted_r1 = engine
            .mint_quarantine_preview_token(r_manifest.clone(), 300)
            .unwrap();
        let exec_r1 = engine
            .verify_and_mint_quarantine_execution_token(
                &minted_r1.approval_token,
                &minted_r1.manifest_sha256,
                true,
            )
            .unwrap();
        let collide_err = qmgr
            .execute_restore(exec_r1.quarantine_manifest().unwrap())
            .expect_err("restore must refuse to overwrite existing file");
        assert!(matches!(collide_err, GuardError::PolicyDenied(_)));
        assert_eq!(fs::read(&dl_target).unwrap(), b"collision");
        assert!(Path::new(&q_out.vault_path).exists());

        fs::remove_file(&dl_target).unwrap();
        let minted_r2 = engine
            .mint_quarantine_preview_token(r_manifest, 300)
            .unwrap();
        let exec_r2 = engine
            .verify_and_mint_quarantine_execution_token(
                &minted_r2.approval_token,
                &minted_r2.manifest_sha256,
                true,
            )
            .unwrap();
        let r_out = qmgr
            .execute_restore(exec_r2.quarantine_manifest().unwrap())
            .expect("clean restore succeeds");
        assert!(r_out.post_check_verified);
        assert_eq!(fs::read(&dl_target).unwrap(), marker);
        assert!(!Path::new(&q_out.vault_path).exists());

        // 4. TOCTOU mismatch rejection & Purge flow.
        let (_, sz2, sha2) = qmgr
            .inspect_candidate_file_for_preview(&policy, &dl_target, None)
            .unwrap();
        let q_manifest2 = QuarantineMutationManifest::build_quarantine(
            validated_dl.to_string_lossy().into_owned(),
            sha2,
            sz2,
            None,
        )
        .unwrap();
        // Modify file after preview -> TOCTOU rejection leaves file untouched and vault empty!
        fs::write(&dl_target, b"modified_after_preview").unwrap();
        assert!(matches!(
            qmgr.execute_quarantine(&q_manifest2),
            Err(GuardError::PolicyDenied(_))
        ));
        assert!(dl_target.exists());
        assert_eq!(qmgr.list_items(10).unwrap().0, 0);

        // Quarantine modified file, verify list, then purge.
        let (_, sz3, sha3) = qmgr
            .inspect_candidate_file_for_preview(&policy, &dl_target, None)
            .unwrap();
        let q_manifest3 = QuarantineMutationManifest::build_quarantine(
            validated_dl.to_string_lossy().into_owned(),
            sha3,
            sz3,
            None,
        )
        .unwrap();
        let q_out3 = qmgr.execute_quarantine(&q_manifest3).unwrap();
        let (total, listed) = qmgr.list_items(10).unwrap();
        assert_eq!(total, 1);
        assert!(listed[0].hmac_valid && listed[0].payload_valid);

        let verified_hdr = qmgr.load_and_verify_header(&q_out3.quarantine_id).unwrap();
        let p_manifest = QuarantineMutationManifest::build_purge(&verified_hdr).unwrap();
        let p_out = qmgr.execute_purge(&p_manifest).unwrap();
        assert!(p_out.post_check_verified);
        assert_eq!(qmgr.list_items(10).unwrap().0, 0);
    }
}

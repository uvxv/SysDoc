//! Deterministic cross-platform startup sandbox (`SYSDOC_CUSTOM_STARTUP_DIR`).
//!
//! Enables end-to-end `startup.list -> startup.preview -> startup.apply -> startup.backups -> restore`
//! testing identically across Windows, Linux, and macOS CI runners without touching host startup state.

use std::fs;
use std::path::{Path, PathBuf};

use sysdoc_core::{
    AvailabilityNote, StartupAction, StartupEntry, StartupKind, StartupListQuery,
    StartupListReport, StartupScope, StartupState,
};
use sysdoc_guard::{
    normalize_policy_path, path_has_component_prefix, paths_equal, BackupReceipt, DenyZonePolicy,
    GuardEngine, GuardError, NewStartupBackup, SafeStartupMutator, StartupBackupFormat,
    StartupMutationExecution, VerifiedBackupSnapshot, VerifiedExecutionToken,
};

use crate::keystore_fs::PlatformFsOps;
use crate::startup_common::{
    atomic_write_startup_file, build_startup_list_report, compute_file_content_sha256,
    compute_startup_entry_id, ensure_safe_user_startup_file_target, parse_xdg_desktop_bytes,
    set_xdg_desktop_disabled,
};

/// Resolves the user-scoped startup directory inside `sandbox_root` (`<sandbox>/user` if present, else `<sandbox>`).
pub fn sandbox_user_dir(sandbox_root: &Path) -> PathBuf {
    let explicit_user = sandbox_root.join("user");
    if explicit_user.is_dir() {
        explicit_user
    } else {
        sandbox_root.to_path_buf()
    }
}

/// Discovers all startup entries inside `sandbox_root` without touching host OS startup sources.
pub fn list_sandbox_startup_entries(
    fs_ops: &dyn PlatformFsOps,
    sandbox_root: &Path,
    query: &StartupListQuery,
) -> StartupListReport {
    let mut entries = Vec::new();
    let notes: Vec<AvailabilityNote> = Vec::new();

    let user_dir = sandbox_user_dir(sandbox_root);
    let sys_dir = sandbox_root.join("system");

    if user_dir.is_dir() {
        collect_sandbox_dir_entries(fs_ops, &user_dir, StartupScope::User, &mut entries);
    }
    if sys_dir.is_dir() && sys_dir != user_dir {
        collect_sandbox_dir_entries(fs_ops, &sys_dir, StartupScope::System, &mut entries);
    }

    build_startup_list_report(entries, notes, true, query)
}

fn collect_sandbox_dir_entries(
    fs_ops: &dyn PlatformFsOps,
    dir: &Path,
    scope: StartupScope,
    out: &mut Vec<StartupEntry>,
) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    let case_insensitive = fs_ops.case_insensitive_paths();

    for item in read_dir.flatten() {
        let raw_path = item.path();
        let file_name = item.file_name().to_string_lossy().into_owned();
        if file_name.starts_with('.') || !file_name.ends_with(".desktop") {
            continue;
        }

        let is_link = fs_ops
            .is_symlink_or_reparse_point(&raw_path)
            .unwrap_or(true);
        if !is_link {
            let Ok(meta) = fs::symlink_metadata(&raw_path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
        }

        let norm_path = if is_link {
            raw_path.clone()
        } else {
            normalize_policy_path(&raw_path)
        };
        let location = norm_path.to_string_lossy().into_owned();
        let stem = file_name.trim_end_matches(".desktop");

        let raw_bytes = if is_link {
            Vec::new()
        } else {
            match fs::read(&norm_path) {
                Ok(b) => b,
                Err(_) => continue,
            }
        };

        let parsed = if is_link {
            crate::startup_common::ParsedDesktopEntry {
                name: stem.to_string(),
                exec: None,
                comment: None,
                state: StartupState::Unknown,
            }
        } else {
            parse_xdg_desktop_bytes(&raw_bytes, stem)
        };

        let (modifiable, unmodifiable_reason) = if is_link {
            (false, Some("symlink_target_read_only".to_string()))
        } else if scope == StartupScope::System {
            (false, Some("system_scoped_read_only".to_string()))
        } else if file_name.ends_with(".readonly.desktop") {
            (false, Some("sandbox_marked_read_only".to_string()))
        } else if parsed.state == StartupState::Unknown {
            (false, Some("unrecognized_desktop_entry_format".to_string()))
        } else {
            (true, None)
        };

        let entry_id = compute_startup_entry_id(
            scope,
            StartupKind::LinuxXdgAutostart,
            &location,
            case_insensitive,
        );
        let content_sha256 = compute_file_content_sha256(parsed.state, &raw_bytes);

        let source_description = match scope {
            StartupScope::User => {
                format!("Sandbox user autostart entry ({})", dir.to_string_lossy())
            }
            StartupScope::System => format!(
                "Sandbox system-wide autostart entry ({}, read-only)",
                dir.to_string_lossy()
            ),
        };
        let cmd_desc = parsed.exec.as_deref().unwrap_or("<unspecified command>");
        let effect_summary = match parsed.state {
            StartupState::Enabled => {
                format!("Launches '{cmd_desc}' automatically when the user session starts.")
            }
            StartupState::Disabled => {
                format!("Entry for '{cmd_desc}' is currently disabled (Hidden=true).")
            }
            StartupState::Unknown => "Startup state could not be determined.".to_string(),
        };

        out.push(StartupEntry {
            entry_id,
            name: parsed.name,
            scope,
            kind: StartupKind::LinuxXdgAutostart,
            state: parsed.state,
            command: parsed.exec,
            location,
            modifiable,
            unmodifiable_reason,
            source_description,
            effect_summary,
            content_sha256,
        });
    }
}

/// Validates that `location` is a user-scoped `.desktop` file inside `sandbox_root` (never `system/`).
pub fn validate_sandbox_restore_location(
    fs_ops: &dyn PlatformFsOps,
    policy: &DenyZonePolicy,
    sandbox_root: &Path,
    location: &str,
) -> Result<PathBuf, GuardError> {
    let target_path = PathBuf::from(location);
    if target_path.extension().and_then(|e| e.to_str()) != Some("desktop") {
        return Err(GuardError::PolicyDenied(format!(
            "sandbox startup target '{}' must have a .desktop extension",
            target_path.display()
        )));
    }
    let user_dir = sandbox_user_dir(sandbox_root);
    let sys_dir = normalize_policy_path(&sandbox_root.join("system"));
    let norm_target = normalize_policy_path(&target_path);
    if path_has_component_prefix(&norm_target, &sys_dir, fs_ops.case_insensitive_paths())
        && !paths_equal(&user_dir, &sys_dir, fs_ops.case_insensitive_paths())
    {
        return Err(GuardError::PolicyDenied(format!(
            "sandbox system startup path '{}' is read-only and cannot be modified",
            target_path.display()
        )));
    }
    ensure_safe_user_startup_file_target(fs_ops, policy, &user_dir, &target_path)?;
    Ok(target_path)
}

/// Prepares the pre-mutation backup snapshot for a sandbox toggle after TOCTOU verification.
pub fn prepare_sandbox_toggle_backup(
    fs_ops: &dyn PlatformFsOps,
    engine: &GuardEngine<'_>,
    sandbox_root: &Path,
    token: &VerifiedExecutionToken,
) -> Result<BackupReceipt, GuardError> {
    let manifest = token.startup_manifest()?;
    let policy = engine.deny_zone_policy_strict()?;
    let target_path =
        validate_sandbox_restore_location(fs_ops, &policy, sandbox_root, &manifest.location)?;

    let raw_bytes = fs::read(&target_path).map_err(|err| {
        GuardError::PolicyDenied(format!(
            "startup target '{}' disappeared or became unreadable before apply: {err}",
            target_path.display()
        ))
    })?;
    let stem = target_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| manifest.name.clone());
    let parsed = parse_xdg_desktop_bytes(&raw_bytes, &stem);
    let actual_sha = compute_file_content_sha256(parsed.state, &raw_bytes);

    if Some(actual_sha.as_str()) != manifest.expected_content_sha256.as_deref() {
        return Err(GuardError::PolicyDenied(format!(
            "TOCTOU mismatch on startup entry '{}': file content changed since startup.preview",
            manifest.entry_id
        )));
    }

    engine
        .backup_manager()
        .create_and_verify_backup(NewStartupBackup {
            entry_id: manifest.entry_id.clone(),
            name: manifest.name.clone(),
            scope: StartupScope::User,
            kind: manifest.kind,
            location: manifest.location.clone(),
            original_state: parsed.state,
            format: StartupBackupFormat::RawFile,
            reg_value_type: None,
            raw_payload: raw_bytes,
        })
}

/// Token- and backup-consuming sandbox `SafeStartupMutator`.
pub struct SandboxStartupMutator<'a> {
    fs_ops: &'a dyn PlatformFsOps,
    sandbox_root: PathBuf,
}

impl<'a> SandboxStartupMutator<'a> {
    pub fn new(fs_ops: &'a dyn PlatformFsOps, sandbox_root: PathBuf) -> Self {
        Self {
            fs_ops,
            sandbox_root,
        }
    }
}

impl SafeStartupMutator for SandboxStartupMutator<'_> {
    fn apply_startup_toggle(
        &self,
        token: VerifiedExecutionToken,
        backup_receipt: BackupReceipt,
    ) -> Result<StartupMutationExecution, GuardError> {
        let manifest = token.startup_manifest()?;
        let policy = DenyZonePolicy::from_context_strict(self.fs_ops)?;
        let target_path = validate_sandbox_restore_location(
            self.fs_ops,
            &policy,
            &self.sandbox_root,
            &manifest.location,
        )?;
        let user_dir = sandbox_user_dir(&self.sandbox_root);

        let raw_bytes = fs::read(&target_path).map_err(|err| {
            GuardError::UnsafeTarget(format!(
                "failed to read startup target '{}' during apply: {err}",
                target_path.display()
            ))
        })?;
        let stem = target_path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| manifest.name.clone());
        let parsed_before = parse_xdg_desktop_bytes(&raw_bytes, &stem);
        let actual_sha = compute_file_content_sha256(parsed_before.state, &raw_bytes);
        if Some(actual_sha.as_str()) != manifest.expected_content_sha256.as_deref() {
            return Err(GuardError::PolicyDenied(format!(
                "TOCTOU mismatch on startup entry '{}' right before file write",
                manifest.entry_id
            )));
        }

        let disabled = match manifest.action {
            StartupAction::Disable => true,
            StartupAction::Enable => false,
            StartupAction::Restore => {
                return Err(GuardError::PolicyDenied(
                    "apply_startup_toggle called with Restore action".to_string(),
                ));
            }
        };

        let updated_bytes = set_xdg_desktop_disabled(&raw_bytes, disabled)?;
        atomic_write_startup_file(
            self.fs_ops,
            &policy,
            &user_dir,
            &target_path,
            &updated_bytes,
        )?;

        // Post-verify resulting file state on disk.
        let post_bytes = fs::read(&target_path).map_err(|err| {
            GuardError::UnsafeTarget(format!(
                "post-check read failed for '{}': {err}",
                target_path.display()
            ))
        })?;
        let parsed_after = parse_xdg_desktop_bytes(&post_bytes, &stem);
        let post_check_verified = parsed_after.state == manifest.target_post_state;
        if !post_check_verified {
            return Err(GuardError::UnsafeTarget(format!(
                "post-check failed for '{}': expected state '{}', got '{}'",
                target_path.display(),
                manifest.target_post_state.as_str(),
                parsed_after.state.as_str()
            )));
        }

        Ok(StartupMutationExecution {
            entry_id: manifest.entry_id.clone(),
            name: manifest.name.clone(),
            location: manifest.location.clone(),
            previous_state: Some(parsed_before.state),
            resulting_state: parsed_after.state,
            backup_id: backup_receipt.backup_id().to_string(),
            backup_path: backup_receipt.backup_path().to_string_lossy().into_owned(),
            post_check_verified,
        })
    }

    fn apply_startup_restore(
        &self,
        token: VerifiedExecutionToken,
        verified_backup: VerifiedBackupSnapshot,
    ) -> Result<StartupMutationExecution, GuardError> {
        let manifest = token.startup_manifest()?;
        if manifest.action != StartupAction::Restore {
            return Err(GuardError::PolicyDenied(
                "apply_startup_restore requires a Restore manifest".to_string(),
            ));
        }

        let snap = verified_backup.snapshot();
        if Some(snap.backup_id.as_str()) != manifest.backup_id.as_deref()
            || Some(snap.payload_sha256.as_str())
                != manifest.expected_backup_payload_sha256.as_deref()
        {
            return Err(GuardError::ManifestMismatch(
                "verified backup snapshot does not match signed restore manifest".to_string(),
            ));
        }

        let policy = DenyZonePolicy::from_context_strict(self.fs_ops)?;
        let target_path = validate_sandbox_restore_location(
            self.fs_ops,
            &policy,
            &self.sandbox_root,
            &snap.location,
        )?;
        let user_dir = sandbox_user_dir(&self.sandbox_root);

        let previous_state = fs::read(&target_path)
            .ok()
            .map(|b| parse_xdg_desktop_bytes(&b, &snap.name).state);

        // Write back exact verbatim raw bytes from verified backup payload.
        atomic_write_startup_file(
            self.fs_ops,
            &policy,
            &user_dir,
            &target_path,
            verified_backup.raw_payload_bytes(),
        )?;

        // Post-verify exact byte restoration and state.
        let restored_bytes = fs::read(&target_path).map_err(|err| {
            GuardError::UnsafeTarget(format!(
                "post-restore read failed for '{}': {err}",
                target_path.display()
            ))
        })?;
        let post_check_verified = restored_bytes == verified_backup.raw_payload_bytes();
        if !post_check_verified {
            return Err(GuardError::UnsafeTarget(format!(
                "post-restore byte verification failed for '{}'",
                target_path.display()
            )));
        }
        let parsed_after = parse_xdg_desktop_bytes(&restored_bytes, &snap.name);

        Ok(StartupMutationExecution {
            entry_id: snap.entry_id.clone(),
            name: snap.name.clone(),
            location: snap.location.clone(),
            previous_state,
            resulting_state: parsed_after.state,
            backup_id: snap.backup_id.clone(),
            backup_path: verified_backup.backup_path().to_string_lossy().into_owned(),
            post_check_verified,
        })
    }
}

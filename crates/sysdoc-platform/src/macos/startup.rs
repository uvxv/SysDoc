//! macOS startup discovery (`LaunchAgents` & `LaunchDaemons`) and reversible user LaunchAgent edits.

use std::fs;
use std::path::{Path, PathBuf};

use sysdoc_core::{
    AvailabilityNote, CoreError, StartupAction, StartupEntry, StartupKind, StartupListQuery,
    StartupListReport, StartupScope, StartupState,
};
use sysdoc_guard::{
    normalize_policy_path, BackupReceipt, DenyZonePolicy, GuardEngine, GuardError,
    NewStartupBackup, PlatformGuardContext, SafeStartupMutator, StartupBackupFormat,
    StartupMutationExecution, VerifiedBackupSnapshot, VerifiedExecutionToken,
};

use crate::macos::MacosPlatformProvider;
use crate::startup_common::{
    atomic_write_startup_file, build_startup_list_report, compute_file_content_sha256,
    compute_startup_entry_id, ensure_safe_user_startup_file_target, parse_launchd_plist_bytes,
    set_launchd_plist_disabled,
};

pub(crate) fn discover_macos_startup(
    provider: &MacosPlatformProvider,
    query: &StartupListQuery,
) -> Result<StartupListReport, CoreError> {
    let mut entries: Vec<StartupEntry> = Vec::new();
    let notes = vec![AvailabilityNote {
        field: "macos.login_items".to_string(),
        reason: "smappservice_background_items_restricted_unprivileged".to_string(),
    }];

    // 1. User LaunchAgents (~/Library/LaunchAgents/*.plist) -> modifiable when regular file
    if let Some(user_agents_dir) = user_launch_agents_dir(provider) {
        collect_launchd_dir(
            provider,
            &user_agents_dir,
            StartupScope::User,
            StartupKind::MacosLaunchAgent,
            &mut entries,
        );
    }

    // 2. System LaunchAgents (/Library/LaunchAgents/*.plist) -> read-only
    collect_launchd_dir(
        provider,
        Path::new("/Library/LaunchAgents"),
        StartupScope::System,
        StartupKind::MacosLaunchAgent,
        &mut entries,
    );

    // 3. System LaunchDaemons (/Library/LaunchDaemons/*.plist) -> read-only
    collect_launchd_dir(
        provider,
        Path::new("/Library/LaunchDaemons"),
        StartupScope::System,
        StartupKind::MacosLaunchDaemon,
        &mut entries,
    );

    Ok(build_startup_list_report(entries, notes, false, query))
}

fn user_launch_agents_dir(provider: &MacosPlatformProvider) -> Option<PathBuf> {
    provider
        .user_home_dir()
        .map(|home| home.join("Library").join("LaunchAgents"))
}

fn collect_launchd_dir(
    provider: &MacosPlatformProvider,
    dir: &Path,
    scope: StartupScope,
    kind: StartupKind,
    out: &mut Vec<StartupEntry>,
) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };

    for item in read_dir.flatten() {
        let file_name = item.file_name().to_string_lossy().into_owned();
        if file_name.starts_with('.') || !file_name.ends_with(".plist") {
            continue;
        }
        let raw_path = item.path();
        let is_link = provider
            .is_symlink_or_reparse_point(&raw_path)
            .unwrap_or(true);
        if !is_link {
            let Ok(meta) = fs::symlink_metadata(&raw_path) else {
                continue;
            };
            if !meta.is_file() || meta.len() > 1_048_576 {
                continue;
            }
        }

        let norm_path = if is_link {
            raw_path.clone()
        } else {
            normalize_policy_path(&raw_path)
        };
        let location = norm_path.to_string_lossy().into_owned();
        let stem = file_name.trim_end_matches(".plist");

        let raw_bytes = if is_link {
            Vec::new()
        } else {
            match fs::read(&norm_path) {
                Ok(b) => b,
                Err(_) => continue,
            }
        };

        let parsed_res = if is_link {
            Err("symlink".to_string())
        } else {
            parse_launchd_plist_bytes(&raw_bytes, stem)
        };

        let (label, command, state, parse_failed) = match parsed_res {
            Ok(p) => (p.label, p.command, p.state, false),
            Err(_) => (stem.to_string(), None, StartupState::Unknown, true),
        };

        let (modifiable, unmodifiable_reason) = if is_link {
            (false, Some("symlink_target_read_only".to_string()))
        } else if scope == StartupScope::System {
            (false, Some("system_scoped_read_only".to_string()))
        } else if parse_failed {
            (false, Some("unparseable_plist_read_only".to_string()))
        } else {
            (true, None)
        };

        let entry_id = compute_startup_entry_id(scope, kind, &location, true);
        let content_sha256 = compute_file_content_sha256(state, &raw_bytes);

        let source_description = match (scope, kind) {
            (StartupScope::User, _) => format!("User LaunchAgents directory ({})", dir.display()),
            (StartupScope::System, StartupKind::MacosLaunchAgent) => {
                format!(
                    "System-wide LaunchAgents directory ({}, read-only)",
                    dir.display()
                )
            }
            (StartupScope::System, _) => {
                format!(
                    "System-wide LaunchDaemons directory ({}, read-only)",
                    dir.display()
                )
            }
        };
        let cmd_desc = command.as_deref().unwrap_or("<launchd plist job>");
        let effect_summary = match state {
            StartupState::Enabled => {
                format!("Loaded by launchd to run '{cmd_desc}' automatically.")
            }
            StartupState::Disabled => {
                format!("LaunchAgent '{label}' is disabled in plist configuration.")
            }
            StartupState::Unknown => {
                format!("launchd property list '{file_name}' state is unknown.")
            }
        };

        out.push(StartupEntry {
            entry_id,
            name: label,
            scope,
            kind,
            state,
            command,
            location,
            modifiable,
            unmodifiable_reason,
            source_description,
            effect_summary,
            content_sha256,
        });
    }
}

pub(crate) fn validate_macos_restore_target(
    provider: &MacosPlatformProvider,
    policy: &DenyZonePolicy,
    kind: StartupKind,
    location: &str,
) -> Result<PathBuf, GuardError> {
    if kind != StartupKind::MacosLaunchAgent {
        return Err(GuardError::PolicyDenied(format!(
            "macOS startup kind '{}' is read-only and cannot be modified or restored",
            kind.as_str()
        )));
    }
    let user_dir = user_launch_agents_dir(provider).ok_or_else(|| {
        GuardError::PolicyDenied("macOS user LaunchAgents directory is unavailable".to_string())
    })?;
    let target_path = PathBuf::from(location);
    if target_path.extension().and_then(|e| e.to_str()) != Some("plist") {
        return Err(GuardError::PolicyDenied(format!(
            "macOS LaunchAgent target '{}' must end with .plist",
            target_path.display()
        )));
    }
    ensure_safe_user_startup_file_target(provider, policy, &user_dir, &target_path)?;
    Ok(target_path)
}

pub(crate) fn prepare_macos_toggle_backup(
    provider: &MacosPlatformProvider,
    engine: &GuardEngine<'_>,
    token: &VerifiedExecutionToken,
) -> Result<BackupReceipt, GuardError> {
    let manifest = token.startup_manifest()?;
    let policy = engine.deny_zone_policy_strict()?;
    let target_path =
        validate_macos_restore_target(provider, &policy, manifest.kind, &manifest.location)?;

    let raw_bytes = fs::read(&target_path).map_err(|err| {
        GuardError::PolicyDenied(format!(
            "failed to read macOS LaunchAgent '{}': {err}",
            target_path.display()
        ))
    })?;
    let stem = target_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| manifest.name.clone());
    let parsed = parse_launchd_plist_bytes(&raw_bytes, &stem)
        .map_err(|err| GuardError::PolicyDenied(format!("unparseable LaunchAgent plist: {err}")))?;
    let actual_sha = compute_file_content_sha256(parsed.state, &raw_bytes);
    if Some(actual_sha.as_str()) != manifest.expected_content_sha256.as_deref() {
        return Err(GuardError::PolicyDenied(format!(
            "TOCTOU mismatch on macOS LaunchAgent '{}': modified since startup.preview",
            manifest.entry_id
        )));
    }

    engine
        .backup_manager()
        .create_and_verify_backup(NewStartupBackup {
            entry_id: manifest.entry_id.clone(),
            name: manifest.name.clone(),
            scope: StartupScope::User,
            kind: StartupKind::MacosLaunchAgent,
            location: manifest.location.clone(),
            original_state: parsed.state,
            format: StartupBackupFormat::RawFile,
            reg_value_type: None,
            raw_payload: raw_bytes,
        })
}

pub(crate) struct MacosStartupMutator<'a> {
    provider: &'a MacosPlatformProvider,
}

impl<'a> MacosStartupMutator<'a> {
    pub(crate) fn new(provider: &'a MacosPlatformProvider) -> Self {
        Self { provider }
    }
}

impl SafeStartupMutator for MacosStartupMutator<'_> {
    fn apply_startup_toggle(
        &self,
        token: VerifiedExecutionToken,
        backup_receipt: BackupReceipt,
    ) -> Result<StartupMutationExecution, GuardError> {
        let manifest = token.startup_manifest()?;
        let policy = DenyZonePolicy::from_context_strict(self.provider)?;
        let target_path = validate_macos_restore_target(
            self.provider,
            &policy,
            manifest.kind,
            &manifest.location,
        )?;
        let user_dir = user_launch_agents_dir(self.provider).ok_or_else(|| {
            GuardError::PolicyDenied("macOS user LaunchAgents directory is unavailable".to_string())
        })?;

        let raw_bytes = fs::read(&target_path).map_err(|err| {
            GuardError::UnsafeTarget(format!(
                "failed to read '{}' during apply: {err}",
                target_path.display()
            ))
        })?;
        let stem = target_path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| manifest.name.clone());
        let parsed_before = parse_launchd_plist_bytes(&raw_bytes, &stem).map_err(|err| {
            GuardError::PolicyDenied(format!("unparseable LaunchAgent plist: {err}"))
        })?;
        let actual_sha = compute_file_content_sha256(parsed_before.state, &raw_bytes);
        if Some(actual_sha.as_str()) != manifest.expected_content_sha256.as_deref() {
            return Err(GuardError::PolicyDenied(format!(
                "TOCTOU mismatch on macOS LaunchAgent '{}'",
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

        let updated_bytes = set_launchd_plist_disabled(&raw_bytes, disabled)?;
        atomic_write_startup_file(
            self.provider,
            &policy,
            &user_dir,
            &target_path,
            &updated_bytes,
        )?;

        let post_bytes = fs::read(&target_path).map_err(|err| {
            GuardError::UnsafeTarget(format!(
                "post-check read failed for '{}': {err}",
                target_path.display()
            ))
        })?;
        let parsed_after = parse_launchd_plist_bytes(&post_bytes, &stem).map_err(|err| {
            GuardError::UnsafeTarget(format!("post-check plist parse failed: {err}"))
        })?;
        let post_check_verified = parsed_after.state == manifest.target_post_state;
        if !post_check_verified {
            return Err(GuardError::UnsafeTarget(format!(
                "post-check failed for '{}': expected '{}', got '{}'",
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
        let snap = verified_backup.snapshot();
        if Some(snap.backup_id.as_str()) != manifest.backup_id.as_deref()
            || Some(snap.payload_sha256.as_str())
                != manifest.expected_backup_payload_sha256.as_deref()
        {
            return Err(GuardError::ManifestMismatch(
                "verified backup does not match signed restore manifest".to_string(),
            ));
        }

        let policy = DenyZonePolicy::from_context_strict(self.provider)?;
        let target_path =
            validate_macos_restore_target(self.provider, &policy, snap.kind, &snap.location)?;
        let user_dir = user_launch_agents_dir(self.provider).ok_or_else(|| {
            GuardError::PolicyDenied("macOS user LaunchAgents directory is unavailable".to_string())
        })?;

        let previous_state = fs::read(&target_path)
            .ok()
            .and_then(|b| parse_launchd_plist_bytes(&b, &snap.name).ok())
            .map(|p| p.state);

        // Write back exact raw bytes from verified backup payload verbatim (preserves XML or bplist00).
        atomic_write_startup_file(
            self.provider,
            &policy,
            &user_dir,
            &target_path,
            verified_backup.raw_payload_bytes(),
        )?;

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
        let resulting_state = parse_launchd_plist_bytes(&restored_bytes, &snap.name)
            .map(|p| p.state)
            .unwrap_or(snap.original_state);

        Ok(StartupMutationExecution {
            entry_id: snap.entry_id.clone(),
            name: snap.name.clone(),
            location: snap.location.clone(),
            previous_state,
            resulting_state,
            backup_id: snap.backup_id.clone(),
            backup_path: verified_backup.backup_path().to_string_lossy().into_owned(),
            post_check_verified,
        })
    }
}

//! Linux startup discovery and reversible user-scoped XDG Autostart `.desktop` mutations.

use std::collections::BTreeSet;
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

use crate::linux::LinuxPlatformProvider;
use crate::startup_common::{
    atomic_write_startup_file, build_startup_list_report, compute_file_content_sha256,
    compute_startup_entry_id, ensure_safe_user_startup_file_target, parse_systemd_service_bytes,
    parse_xdg_desktop_bytes, set_xdg_desktop_disabled,
};

pub(crate) fn discover_linux_startup(
    provider: &LinuxPlatformProvider,
    query: &StartupListQuery,
) -> Result<StartupListReport, CoreError> {
    let mut entries: Vec<StartupEntry> = Vec::new();
    let notes: Vec<AvailabilityNote> = Vec::new();

    // 1. User XDG Autostart (~/.config/autostart/*.desktop) -> modifiable when regular file
    if let Some(user_autostart) = user_xdg_autostart_dir(provider) {
        collect_xdg_autostart_dir(provider, &user_autostart, StartupScope::User, &mut entries);
    }

    // 2. System XDG Autostart (/etc/xdg/autostart/*.desktop) -> read-only
    collect_xdg_autostart_dir(
        provider,
        Path::new("/etc/xdg/autostart"),
        StartupScope::System,
        &mut entries,
    );

    // 3. User systemd units (~/.config/systemd/user/*.service) -> read-only
    if let Some(user_systemd) = user_systemd_dir(provider) {
        collect_systemd_dir(
            provider,
            &user_systemd,
            StartupScope::User,
            StartupKind::LinuxSystemdUserUnit,
            "systemd_unit_read_only",
            &mut entries,
        );
    }

    // 4. System systemd units (/etc/systemd/system/*.service) -> read-only
    collect_systemd_dir(
        provider,
        Path::new("/etc/systemd/system"),
        StartupScope::System,
        StartupKind::LinuxSystemdSystemUnit,
        "system_scoped_read_only",
        &mut entries,
    );

    Ok(build_startup_list_report(entries, notes, false, query))
}

fn user_xdg_autostart_dir(provider: &LinuxPlatformProvider) -> Option<PathBuf> {
    if let Some(xdg_cfg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg_cfg).join("autostart"));
    }
    provider
        .user_home_dir()
        .map(|home| home.join(".config").join("autostart"))
}

fn user_systemd_dir(provider: &LinuxPlatformProvider) -> Option<PathBuf> {
    if let Some(xdg_cfg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg_cfg).join("systemd").join("user"));
    }
    provider
        .user_home_dir()
        .map(|home| home.join(".config").join("systemd").join("user"))
}

fn collect_xdg_autostart_dir(
    provider: &LinuxPlatformProvider,
    dir: &Path,
    scope: StartupScope,
    out: &mut Vec<StartupEntry>,
) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };

    for item in read_dir.flatten() {
        let file_name = item.file_name().to_string_lossy().into_owned();
        if file_name.starts_with('.') || !file_name.ends_with(".desktop") {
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
        } else if parsed.state == StartupState::Unknown {
            (false, Some("unrecognized_desktop_entry_format".to_string()))
        } else {
            (true, None)
        };

        let entry_id =
            compute_startup_entry_id(scope, StartupKind::LinuxXdgAutostart, &location, false);
        let content_sha256 = compute_file_content_sha256(parsed.state, &raw_bytes);

        let source_description = match scope {
            StartupScope::User => format!("User XDG Autostart directory ({})", dir.display()),
            StartupScope::System => {
                format!(
                    "System-wide XDG Autostart directory ({}, read-only)",
                    dir.display()
                )
            }
        };
        let cmd_desc = parsed.exec.as_deref().unwrap_or("<unspecified command>");
        let effect_summary = match parsed.state {
            StartupState::Enabled => {
                format!("Starts '{cmd_desc}' automatically when the desktop session logs in.")
            }
            StartupState::Disabled => {
                format!("Desktop autostart entry for '{cmd_desc}' is currently disabled.")
            }
            StartupState::Unknown => "Desktop autostart state could not be determined.".to_string(),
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

fn collect_systemd_dir(
    provider: &LinuxPlatformProvider,
    dir: &Path,
    scope: StartupScope,
    kind: StartupKind,
    reason: &str,
    out: &mut Vec<StartupEntry>,
) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };

    // Collect unit filenames referenced inside `*.wants/` subdirectories to determine enabled state.
    let mut wanted_units: BTreeSet<String> = BTreeSet::new();
    if let Ok(scan_wants) = fs::read_dir(dir) {
        for sub in scan_wants.flatten() {
            let sub_name = sub.file_name().to_string_lossy().into_owned();
            if !sub_name.ends_with(".wants") {
                continue;
            }
            if let Ok(wants_entries) = fs::read_dir(sub.path()) {
                for w in wants_entries.flatten() {
                    wanted_units.insert(w.file_name().to_string_lossy().into_owned());
                }
            }
        }
    }

    for item in read_dir.flatten() {
        let file_name = item.file_name().to_string_lossy().into_owned();
        if file_name.starts_with('.') || !file_name.ends_with(".service") {
            continue;
        }
        let raw_path = item.path();
        let is_link = provider
            .is_symlink_or_reparse_point(&raw_path)
            .unwrap_or(false);
        let Ok(meta) = fs::metadata(&raw_path) else {
            continue;
        };
        if !meta.is_file() || meta.len() > 262_144 {
            continue;
        }
        let Ok(raw_bytes) = fs::read(&raw_path) else {
            continue;
        };

        let parsed = parse_systemd_service_bytes(&raw_bytes);
        let state = if wanted_units.contains(&file_name) {
            StartupState::Enabled
        } else {
            StartupState::Disabled
        };

        let location = raw_path.to_string_lossy().into_owned();
        let entry_id = compute_startup_entry_id(scope, kind, &location, false);
        let content_sha256 = compute_file_content_sha256(state, &raw_bytes);
        let display_name = parsed
            .description
            .clone()
            .unwrap_or_else(|| file_name.clone());
        let unmod_reason = if is_link {
            "symlink_target_read_only"
        } else {
            reason
        };

        let source_description = match scope {
            StartupScope::User => format!("User systemd unit ({})", dir.display()),
            StartupScope::System => {
                format!("System systemd unit ({}, read-only)", dir.display())
            }
        };
        let cmd_desc = parsed
            .exec_start
            .as_deref()
            .unwrap_or("<systemd service unit>");
        let effect_summary = match state {
            StartupState::Enabled => {
                format!("Enabled systemd service ({file_name}) running '{cmd_desc}'.")
            }
            StartupState::Disabled => format!(
                "Installed systemd service ({file_name}) not currently linked in a .wants target."
            ),
            StartupState::Unknown => format!("systemd service unit ({file_name})."),
        };

        out.push(StartupEntry {
            entry_id,
            name: display_name,
            scope,
            kind,
            state,
            command: parsed.exec_start,
            location,
            modifiable: false,
            unmodifiable_reason: Some(unmod_reason.to_string()),
            source_description,
            effect_summary,
            content_sha256,
        });
    }
}

pub(crate) fn validate_linux_restore_target(
    provider: &LinuxPlatformProvider,
    policy: &DenyZonePolicy,
    kind: StartupKind,
    location: &str,
) -> Result<PathBuf, GuardError> {
    if kind != StartupKind::LinuxXdgAutostart {
        return Err(GuardError::PolicyDenied(format!(
            "Linux startup kind '{}' is read-only and cannot be modified or restored",
            kind.as_str()
        )));
    }
    let user_dir = user_xdg_autostart_dir(provider).ok_or_else(|| {
        GuardError::PolicyDenied("Linux user XDG autostart directory is unavailable".to_string())
    })?;
    let target_path = PathBuf::from(location);
    if target_path.extension().and_then(|e| e.to_str()) != Some("desktop") {
        return Err(GuardError::PolicyDenied(format!(
            "Linux XDG autostart target '{}' must end with .desktop",
            target_path.display()
        )));
    }
    ensure_safe_user_startup_file_target(provider, policy, &user_dir, &target_path)?;
    Ok(target_path)
}

pub(crate) fn prepare_linux_toggle_backup(
    provider: &LinuxPlatformProvider,
    engine: &GuardEngine<'_>,
    token: &VerifiedExecutionToken,
) -> Result<BackupReceipt, GuardError> {
    let manifest = token.startup_manifest()?;
    let policy = engine.deny_zone_policy_strict()?;
    let target_path =
        validate_linux_restore_target(provider, &policy, manifest.kind, &manifest.location)?;

    let raw_bytes = fs::read(&target_path).map_err(|err| {
        GuardError::PolicyDenied(format!(
            "failed to read Linux autostart file '{}': {err}",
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
            "TOCTOU mismatch on Linux autostart entry '{}': modified since startup.preview",
            manifest.entry_id
        )));
    }

    engine
        .backup_manager()
        .create_and_verify_backup(NewStartupBackup {
            entry_id: manifest.entry_id.clone(),
            name: manifest.name.clone(),
            scope: StartupScope::User,
            kind: StartupKind::LinuxXdgAutostart,
            location: manifest.location.clone(),
            original_state: parsed.state,
            format: StartupBackupFormat::RawFile,
            reg_value_type: None,
            raw_payload: raw_bytes,
        })
}

pub(crate) struct LinuxStartupMutator<'a> {
    provider: &'a LinuxPlatformProvider,
}

impl<'a> LinuxStartupMutator<'a> {
    pub(crate) fn new(provider: &'a LinuxPlatformProvider) -> Self {
        Self { provider }
    }
}

impl SafeStartupMutator for LinuxStartupMutator<'_> {
    fn apply_startup_toggle(
        &self,
        token: VerifiedExecutionToken,
        backup_receipt: BackupReceipt,
    ) -> Result<StartupMutationExecution, GuardError> {
        let manifest = token.startup_manifest()?;
        let policy = DenyZonePolicy::from_context_strict(self.provider)?;
        let target_path = validate_linux_restore_target(
            self.provider,
            &policy,
            manifest.kind,
            &manifest.location,
        )?;
        let user_dir = user_xdg_autostart_dir(self.provider).ok_or_else(|| {
            GuardError::PolicyDenied(
                "Linux user XDG autostart directory is unavailable".to_string(),
            )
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
        let parsed_before = parse_xdg_desktop_bytes(&raw_bytes, &stem);
        let actual_sha = compute_file_content_sha256(parsed_before.state, &raw_bytes);
        if Some(actual_sha.as_str()) != manifest.expected_content_sha256.as_deref() {
            return Err(GuardError::PolicyDenied(format!(
                "TOCTOU mismatch on Linux autostart entry '{}'",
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
        let parsed_after = parse_xdg_desktop_bytes(&post_bytes, &stem);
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
            validate_linux_restore_target(self.provider, &policy, snap.kind, &snap.location)?;
        let user_dir = user_xdg_autostart_dir(self.provider).ok_or_else(|| {
            GuardError::PolicyDenied(
                "Linux user XDG autostart directory is unavailable".to_string(),
            )
        })?;

        let previous_state = fs::read(&target_path)
            .ok()
            .map(|b| parse_xdg_desktop_bytes(&b, &snap.name).state);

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

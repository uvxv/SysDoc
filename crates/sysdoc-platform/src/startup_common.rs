//! Cross-platform startup entry parsers, atomic file writer, symlink boundary guards, and hashes.
//!
//! Shared across `linux/`, `macos/`, `windows/`, and `startup_sandbox` with zero `#[cfg(target_os)]`
//! so every parser and lossless file mutator compiles and runs unit tests on all platforms.

use std::fs::{self, OpenOptions};
use std::io::{Cursor, ErrorKind, Write};
use std::path::{Component, Path};

use sysdoc_core::{
    AvailabilityNote, CoreError, StartupEntry, StartupKind, StartupListQuery, StartupListReport,
    StartupScope, StartupState,
};
use sysdoc_guard::{
    normalize_policy_path, path_has_component_prefix, paths_equal, sha256_hex_bytes,
    DenyZonePolicy, GuardError,
};

use crate::keystore_fs::PlatformFsOps;

/// Error returned by `startup.preview`, preserving `CoreError` vs `GuardError` exit-code semantics.
#[derive(Debug)]
pub enum StartupOperationError {
    Core(CoreError),
    Guard(GuardError),
}

impl From<CoreError> for StartupOperationError {
    fn from(err: CoreError) -> Self {
        Self::Core(err)
    }
}

impl From<GuardError> for StartupOperationError {
    fn from(err: GuardError) -> Self {
        Self::Guard(err)
    }
}

/// Computes a deterministic 16-hex-char (`st-...`) `entry_id` stable across `Enabled <-> Disabled` toggles.
pub fn compute_startup_entry_id(
    scope: StartupScope,
    kind: StartupKind,
    logical_key: &str,
    case_insensitive: bool,
) -> String {
    let normalized_key = if case_insensitive {
        logical_key.to_lowercase()
    } else {
        logical_key.to_string()
    };
    let preimage = format!("{}:{}:{normalized_key}", scope.as_str(), kind.as_str());
    let hex = sha256_hex_bytes(preimage.as_bytes());
    format!("st-{}", &hex[..16])
}

/// Computes a TOCTOU state+content SHA-256 fingerprint for a file-backed startup entry.
pub fn compute_file_content_sha256(state: StartupState, raw_bytes: &[u8]) -> String {
    let mut buf = format!("file:{}:", state.as_str()).into_bytes();
    buf.extend_from_slice(raw_bytes);
    sha256_hex_bytes(&buf)
}

/// Computes a TOCTOU state+content SHA-256 fingerprint for a registry-backed startup entry.
pub fn compute_registry_content_sha256(
    scope: StartupScope,
    state: StartupState,
    value_name: &str,
    reg_type: u32,
    raw_bytes: &[u8],
) -> String {
    let mut buf = format!(
        "reg:{}:{}:{}:{reg_type}:",
        scope.as_str(),
        state.as_str(),
        value_name.to_lowercase()
    )
    .into_bytes();
    buf.extend_from_slice(raw_bytes);
    sha256_hex_bytes(&buf)
}

/// Sorts and filters discovered startup entries deterministically into a `StartupListReport`.
pub fn build_startup_list_report(
    mut all_entries: Vec<StartupEntry>,
    availability_notes: Vec<AvailabilityNote>,
    sandbox_active: bool,
    query: &StartupListQuery,
) -> StartupListReport {
    all_entries.sort_by(|a, b| {
        a.scope
            .cmp(&b.scope)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.location.cmp(&b.location))
            .then_with(|| a.entry_id.cmp(&b.entry_id))
    });

    let total_count = all_entries.len() as u32;
    let modifiable_count = all_entries.iter().filter(|e| e.modifiable).count() as u32;

    let filtered: Vec<StartupEntry> = all_entries
        .into_iter()
        .filter(|entry| {
            if let Some(wanted_scope) = query.scope {
                if entry.scope != wanted_scope {
                    return false;
                }
            }
            if let Some(wanted_state) = query.state {
                if entry.state != wanted_state {
                    return false;
                }
            }
            !query.modifiable_only || entry.modifiable
        })
        .collect();

    let returned_count = filtered.len() as u32;

    StartupListReport {
        sandbox_active,
        total_count,
        returned_count,
        modifiable_count,
        entries: filtered,
        availability_notes,
    }
}

/// Verifies that `target_path` lies strictly inside `allowed_base_dir`, passes `DenyZonePolicy`,
/// and has zero symlinks or OS reparse points on `allowed_base_dir` or any component down to `target_path`.
pub fn ensure_safe_user_startup_file_target(
    fs_ops: &dyn PlatformFsOps,
    policy: &DenyZonePolicy,
    allowed_base_dir: &Path,
    target_path: &Path,
) -> Result<(), GuardError> {
    policy.validate_not_in_deny_zone(target_path)?;

    let case_insensitive = fs_ops.case_insensitive_paths();
    let norm_base = normalize_policy_path(allowed_base_dir);
    let norm_target = normalize_policy_path(target_path);

    if paths_equal(&norm_target, &norm_base, case_insensitive) {
        return Err(GuardError::PolicyDenied(format!(
            "startup directory '{}' itself cannot be targeted as a file",
            norm_base.display()
        )));
    }
    if !path_has_component_prefix(&norm_target, &norm_base, case_insensitive) {
        return Err(GuardError::PolicyDenied(format!(
            "startup target '{}' lies outside user startup directory '{}'",
            target_path.display(),
            norm_base.display()
        )));
    }

    match fs_ops.is_symlink_or_reparse_point(allowed_base_dir) {
        Ok(true) => {
            return Err(GuardError::UnsafeTarget(format!(
                "user startup directory '{}' must not be a symlink or reparse point",
                allowed_base_dir.display()
            )));
        }
        Ok(false) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(GuardError::UnsafeTarget(format!(
                "failed to inspect user startup directory '{}': {err}",
                allowed_base_dir.display()
            )));
        }
    }

    // Walk every relative component from `norm_base` to `norm_target` checking symlink/reparse status.
    if let Ok(rel) = norm_target.strip_prefix(&norm_base) {
        let mut cursor = norm_base;
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => cursor.push(seg),
                _ => {
                    return Err(GuardError::UnsafeTarget(format!(
                        "unsafe path component in startup target '{}'",
                        target_path.display()
                    )));
                }
            }
            match fs_ops.is_symlink_or_reparse_point(&cursor) {
                Ok(true) => {
                    return Err(GuardError::UnsafeTarget(format!(
                        "startup path component '{}' is a symlink or reparse point",
                        cursor.display()
                    )));
                }
                Ok(false) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(GuardError::UnsafeTarget(format!(
                        "failed to inspect startup path component '{}': {err}",
                        cursor.display()
                    )));
                }
            }
        }
    } else {
        // Fallback direct target check on case-differing prefix representations.
        match fs_ops.is_symlink_or_reparse_point(target_path) {
            Ok(true) => {
                return Err(GuardError::UnsafeTarget(format!(
                    "startup target '{}' is a symlink or reparse point",
                    target_path.display()
                )));
            }
            Ok(false) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(GuardError::UnsafeTarget(format!(
                    "failed to inspect startup target '{}': {err}",
                    target_path.display()
                )));
            }
        }
    }

    Ok(())
}

/// Atomically writes `new_bytes` to `target_path` inside `allowed_base_dir` via a sibling temp file,
/// `flush()` + `sync_data()`, and atomic `fs::rename`, preventing truncated writes or symlink attacks.
pub fn atomic_write_startup_file(
    fs_ops: &dyn PlatformFsOps,
    policy: &DenyZonePolicy,
    allowed_base_dir: &Path,
    target_path: &Path,
    new_bytes: &[u8],
) -> Result<(), GuardError> {
    ensure_safe_user_startup_file_target(fs_ops, policy, allowed_base_dir, target_path)?;

    let parent = target_path.parent().ok_or_else(|| {
        GuardError::UnsafeTarget(format!(
            "startup target '{}' has no parent directory",
            target_path.display()
        ))
    })?;

    if !parent.exists() {
        fs::create_dir_all(parent).map_err(|err| {
            GuardError::UnsafeTarget(format!(
                "failed to create user startup directory '{}': {err}",
                parent.display()
            ))
        })?;
    }

    // Re-check immediately after ensuring parent exists to prevent directory-creation races.
    ensure_safe_user_startup_file_target(fs_ops, policy, allowed_base_dir, target_path)?;

    let existing_perms = fs::symlink_metadata(target_path)
        .ok()
        .map(|meta| meta.permissions());

    let mut rand_buf = [0u8; 8];
    getrandom::fill(&mut rand_buf).map_err(|err| {
        GuardError::KeyStoreFailure(format!("failed to generate temp file suffix: {err}"))
    })?;
    let suffix: String = rand_buf.iter().map(|b| format!("{b:02x}")).collect();
    let tmp_path = parent.join(format!(".sysdoc-tmp-{suffix}"));

    {
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|err| {
                GuardError::UnsafeTarget(format!(
                    "failed to create temporary startup file '{}': {err}",
                    tmp_path.display()
                ))
            })?;

        if let Err(err) = tmp_file
            .write_all(new_bytes)
            .and_then(|()| tmp_file.flush())
            .and_then(|()| tmp_file.sync_data())
        {
            let _ = fs::remove_file(&tmp_path);
            return Err(GuardError::UnsafeTarget(format!(
                "failed to write and sync startup file '{}': {err}",
                tmp_path.display()
            )));
        }

        if let Some(perms) = existing_perms {
            let _ = tmp_file.set_permissions(perms);
        }
    }

    // Final TOCTOU check on destination right before atomic rename.
    ensure_safe_user_startup_file_target(fs_ops, policy, allowed_base_dir, target_path)?;

    if let Err(err) = fs::rename(&tmp_path, target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(GuardError::UnsafeTarget(format!(
            "failed to atomically replace startup file '{}': {err}",
            target_path.display()
        )));
    }

    Ok(())
}

// --- XDG Autostart `.desktop` Parser & Lossless Editor ---

/// Parsed metadata from a Linux / Sandbox XDG `[Desktop Entry]` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDesktopEntry {
    pub name: String,
    pub exec: Option<String>,
    pub comment: Option<String>,
    pub state: StartupState,
}

/// Parses an XDG `.desktop` file from raw bytes without modifying it.
pub fn parse_xdg_desktop_bytes(raw_bytes: &[u8], fallback_name: &str) -> ParsedDesktopEntry {
    let text = String::from_utf8_lossy(raw_bytes);
    let mut in_desktop_entry = false;
    let mut saw_desktop_entry = false;
    let mut name: Option<String> = None;
    let mut exec: Option<String> = None;
    let mut comment: Option<String> = None;
    let mut hidden: Option<bool> = None;
    let mut gnome_enabled: Option<bool> = None;

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_desktop_entry = trimmed == "[Desktop Entry]";
            if in_desktop_entry {
                saw_desktop_entry = true;
            }
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "Name" if name.is_none() && !val.is_empty() => name = Some(val.to_string()),
                "Exec" if !val.is_empty() => exec = Some(val.to_string()),
                "Comment" if comment.is_none() && !val.is_empty() => {
                    comment = Some(val.to_string());
                }
                "Hidden" => hidden = parse_ini_bool(val),
                "X-GNOME-Autostart-enabled" => gnome_enabled = parse_ini_bool(val),
                _ => {}
            }
        }
    }

    let state = if !saw_desktop_entry {
        StartupState::Unknown
    } else if hidden == Some(true) || gnome_enabled == Some(false) {
        StartupState::Disabled
    } else {
        StartupState::Enabled
    };

    ParsedDesktopEntry {
        name: name.unwrap_or_else(|| fallback_name.to_string()),
        exec,
        comment,
        state,
    }
}

/// Updates `Hidden=true` or `Hidden=false` inside `[Desktop Entry]` while preserving comments,
/// line endings, key ordering, and other sections verbatim.
pub fn set_xdg_desktop_disabled(raw_bytes: &[u8], disabled: bool) -> Result<Vec<u8>, GuardError> {
    let text = std::str::from_utf8(raw_bytes).map_err(|err| {
        GuardError::PolicyDenied(format!(
            "cannot safely edit non-UTF-8 .desktop startup file: {err}"
        ))
    })?;

    let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let had_trailing_newline = text.ends_with('\n');
    let hidden_val = if disabled { "true" } else { "false" };

    let raw_lines: Vec<&str> = text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    // If file ended with `\n`, `split('\n')` yields an empty trailing element we handle via `had_trailing_newline`.
    let slice_len = if had_trailing_newline && raw_lines.last() == Some(&"") {
        raw_lines.len().saturating_sub(1)
    } else {
        raw_lines.len()
    };

    let mut out_lines: Vec<String> = Vec::with_capacity(slice_len + 2);
    let mut in_desktop_entry = false;
    let mut saw_desktop_entry = false;
    let mut updated_hidden = false;

    for &line in &raw_lines[..slice_len] {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_desktop_entry && !updated_hidden {
                out_lines.push(format!("Hidden={hidden_val}"));
                updated_hidden = true;
            }
            in_desktop_entry = trimmed == "[Desktop Entry]";
            if in_desktop_entry {
                saw_desktop_entry = true;
            }
            out_lines.push(line.to_string());
            continue;
        }

        if in_desktop_entry && !trimmed.starts_with('#') {
            if let Some((k, _)) = trimmed.split_once('=') {
                let key = k.trim();
                if key == "Hidden" {
                    if !updated_hidden {
                        out_lines.push(format!("Hidden={hidden_val}"));
                        updated_hidden = true;
                    }
                    continue;
                }
                if key == "X-GNOME-Autostart-enabled" && !disabled {
                    out_lines.push("X-GNOME-Autostart-enabled=true".to_string());
                    continue;
                }
            }
        }

        out_lines.push(line.to_string());
    }

    if !saw_desktop_entry {
        return Err(GuardError::PolicyDenied(
            "malformed .desktop startup entry: missing [Desktop Entry] header".to_string(),
        ));
    }

    if in_desktop_entry && !updated_hidden {
        out_lines.push(format!("Hidden={hidden_val}"));
    }

    let mut joined = out_lines.join(newline);
    if had_trailing_newline || !joined.is_empty() {
        joined.push_str(newline);
    }
    Ok(joined.into_bytes())
}

fn parse_ini_bool(val: &str) -> Option<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

// --- Linux `systemd` `.service` Unit Parser ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSystemdUnit {
    pub description: Option<String>,
    pub exec_start: Option<String>,
    pub wanted_by: Option<String>,
}

pub fn parse_systemd_service_bytes(raw_bytes: &[u8]) -> ParsedSystemdUnit {
    let text = String::from_utf8_lossy(raw_bytes);
    let mut section = "";
    let mut description = None;
    let mut exec_start = None;
    let mut wanted_by = None;

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed;
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            match (section, key) {
                ("[Unit]", "Description") if description.is_none() => {
                    description = Some(val.to_string());
                }
                ("[Service]", "ExecStart") if exec_start.is_none() => {
                    exec_start = Some(val.to_string());
                }
                ("[Install]", "WantedBy") if wanted_by.is_none() => {
                    wanted_by = Some(val.to_string());
                }
                _ => {}
            }
        }
    }

    ParsedSystemdUnit {
        description,
        exec_start,
        wanted_by,
    }
}

// --- macOS `launchd` `.plist` Parser & Lossless Binary/XML Editor ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLaunchdPlist {
    pub label: String,
    pub command: Option<String>,
    pub run_at_load: Option<bool>,
    pub keep_alive: bool,
    pub state: StartupState,
}

/// Parses an XML, `bplist00` binary, or ASCII launchd `.plist` from raw bytes.
pub fn parse_launchd_plist_bytes(
    raw_bytes: &[u8],
    fallback_label: &str,
) -> Result<ParsedLaunchdPlist, String> {
    let val = plist::Value::from_reader(Cursor::new(raw_bytes))
        .map_err(|err| format!("invalid plist: {err}"))?;
    let dict = val
        .as_dictionary()
        .ok_or_else(|| "launchd plist root must be a Dictionary".to_string())?;

    let label = dict
        .get("Label")
        .and_then(plist::Value::as_string)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(fallback_label)
        .to_string();

    let program = dict
        .get("Program")
        .and_then(plist::Value::as_string)
        .map(str::to_string);
    let prog_args = dict
        .get("ProgramArguments")
        .and_then(plist::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(plist::Value::as_string)
                .collect::<Vec<&str>>()
                .join(" ")
        })
        .filter(|s| !s.is_empty());

    let command = prog_args.or(program);
    let disabled = dict.get("Disabled").and_then(plist::Value::as_boolean);
    let run_at_load = dict.get("RunAtLoad").and_then(plist::Value::as_boolean);
    let keep_alive = match dict.get("KeepAlive") {
        Some(plist::Value::Boolean(b)) => *b,
        Some(plist::Value::Dictionary(d)) => !d.is_empty(),
        _ => false,
    };

    let state = match disabled {
        Some(true) => StartupState::Disabled,
        Some(false) => StartupState::Enabled,
        None => {
            if run_at_load == Some(false) && !keep_alive {
                StartupState::Disabled
            } else {
                StartupState::Enabled
            }
        }
    };

    Ok(ParsedLaunchdPlist {
        label,
        command,
        run_at_load,
        keep_alive,
        state,
    })
}

/// Updates the `Disabled` key in a launchd `.plist` while preserving all other dictionary keys
/// and preserving binary (`bplist00`) vs XML encoding.
pub fn set_launchd_plist_disabled(raw_bytes: &[u8], disabled: bool) -> Result<Vec<u8>, GuardError> {
    let is_binary = raw_bytes.starts_with(b"bplist00");
    let val = plist::Value::from_reader(Cursor::new(raw_bytes))
        .map_err(|err| GuardError::PolicyDenied(format!("failed to parse launchd plist: {err}")))?;
    let mut dict = val.into_dictionary().ok_or_else(|| {
        GuardError::PolicyDenied("launchd plist root must be a Dictionary".to_string())
    })?;

    dict.insert("Disabled".to_string(), plist::Value::Boolean(disabled));
    let updated = plist::Value::Dictionary(dict);

    let mut out = Vec::new();
    if is_binary {
        updated.to_writer_binary(&mut out).map_err(|err| {
            GuardError::UnsafeTarget(format!("failed to serialize binary launchd plist: {err}"))
        })?;
    } else {
        updated.to_writer_xml(&mut out).map_err(|err| {
            GuardError::UnsafeTarget(format!("failed to serialize XML launchd plist: {err}"))
        })?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xdg_desktop_parser_and_editor_preserve_comments_and_toggle_cleanly() {
        let sample = b"# Header comment\n[Desktop Entry]\nType=Application\nName=Sync Helper\nExec=/usr/bin/sync-helper --daemon\nComment=Keeps workspace synced\n";
        let parsed = parse_xdg_desktop_bytes(sample, "fallback");
        assert_eq!(parsed.name, "Sync Helper");
        assert_eq!(
            parsed.exec.as_deref(),
            Some("/usr/bin/sync-helper --daemon")
        );
        assert_eq!(parsed.state, StartupState::Enabled);

        let disabled_bytes = set_xdg_desktop_disabled(sample, true).expect("disable desktop");
        let disabled_text = String::from_utf8(disabled_bytes.clone()).unwrap();
        assert!(disabled_text.contains("# Header comment"));
        assert!(disabled_text.contains("Hidden=true"));
        assert_eq!(
            parse_xdg_desktop_bytes(&disabled_bytes, "fallback").state,
            StartupState::Disabled
        );

        let reenabled_bytes =
            set_xdg_desktop_disabled(&disabled_bytes, false).expect("re-enable desktop");
        assert_eq!(
            parse_xdg_desktop_bytes(&reenabled_bytes, "fallback").state,
            StartupState::Enabled
        );
    }

    #[test]
    fn launchd_plist_parser_and_editor_handle_xml_and_binary_plists() {
        let xml_plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.example.helper</string>
    <key>ProgramArguments</key>
    <array>
        <string>/Applications/Helper.app/Contents/MacOS/Helper</string>
        <string>--background</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>"#;

        let parsed = parse_launchd_plist_bytes(xml_plist, "fallback").expect("parse xml plist");
        assert_eq!(parsed.label, "com.example.helper");
        assert_eq!(parsed.state, StartupState::Enabled);

        let disabled_xml = set_launchd_plist_disabled(xml_plist, true).expect("disable xml plist");
        assert_eq!(
            parse_launchd_plist_bytes(&disabled_xml, "fallback")
                .unwrap()
                .state,
            StartupState::Disabled
        );

        // Also verify binary `bplist00` round-trip preservation
        let val = plist::Value::from_reader(Cursor::new(xml_plist)).unwrap();
        let mut binary_plist = Vec::new();
        val.to_writer_binary(&mut binary_plist).unwrap();
        assert!(binary_plist.starts_with(b"bplist00"));

        let disabled_bin =
            set_launchd_plist_disabled(&binary_plist, true).expect("disable binary plist");
        assert!(disabled_bin.starts_with(b"bplist00"));
        assert_eq!(
            parse_launchd_plist_bytes(&disabled_bin, "fallback")
                .unwrap()
                .state,
            StartupState::Disabled
        );
    }

    #[test]
    fn systemd_service_parser_extracts_metadata() {
        let unit = b"[Unit]\nDescription=Local Dev Cache\n[Service]\nExecStart=/usr/local/bin/dev-cache\n[Install]\nWantedBy=default.target\n";
        let parsed = parse_systemd_service_bytes(unit);
        assert_eq!(parsed.description.as_deref(), Some("Local Dev Cache"));
        assert_eq!(
            parsed.exec_start.as_deref(),
            Some("/usr/local/bin/dev-cache")
        );
        assert_eq!(parsed.wanted_by.as_deref(), Some("default.target"));
    }

    #[test]
    fn startup_id_and_content_hashes_are_deterministic_across_platforms() {
        let id_a = compute_startup_entry_id(
            StartupScope::User,
            StartupKind::WindowsRegistryRun,
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run::DevAgent",
            true,
        );
        let id_b = compute_startup_entry_id(
            StartupScope::User,
            StartupKind::WindowsRegistryRun,
            r"hkcu\software\microsoft\windows\currentversion\run::devagent",
            true,
        );
        assert_eq!(id_a, id_b);
        assert!(id_a.starts_with("st-"));

        let file_sha = compute_file_content_sha256(StartupState::Enabled, b"payload");
        let reg_sha_enabled = compute_registry_content_sha256(
            StartupScope::User,
            StartupState::Enabled,
            "DevAgent",
            1,
            b"payload",
        );
        let reg_sha_disabled = compute_registry_content_sha256(
            StartupScope::User,
            StartupState::Disabled,
            "DevAgent",
            1,
            b"payload",
        );
        assert_eq!(file_sha.len(), 64);
        assert_ne!(reg_sha_enabled, reg_sha_disabled);
    }
}

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Cursor, ErrorKind, Read};
use std::path::{Component, Path, PathBuf};

use plist::Value as PlistValue;
use serde::Deserialize;
use sysdoc_core::{
    AntivirusPosture, AvailabilityNote, CoreError, DiskEncryptionPosture, FirewallPosture,
    HygieneCandidateEntry, HygieneSummary, MacEnforcementPosture, RebootPendingPosture,
    ScheduledTaskEntry, SecurityPostureQuery, SecurityPostureReport, StartupEntry, StartupState,
};
use sysdoc_guard::{
    normalize_policy_path, path_has_component_prefix, resolve_custom_inventory_dir,
    sha256_hex_bytes, DenyZonePolicy,
};

use crate::inventory_common::{extract_executable_path_from_command, load_sandbox_json_file};
use crate::keystore_fs::PlatformFsOps;
use crate::logs_common::current_unix_epoch_ms;

/// OS-agnostic posture filesystem probe extending `PlatformFsOps` with world-writable permission detection.
pub trait PlatformPostureFsOps: PlatformFsOps {
    /// Returns true if `path` has world-writable filesystem permissions (`(mode & 0o002) != 0` on Unix).
    fn is_world_writable(&self, path: &Path) -> bool {
        let _ = path;
        false
    }
}

#[derive(Debug, Default, Deserialize)]
struct SandboxPostureFixture {
    #[serde(default)]
    antivirus: AntivirusPosture,
    #[serde(default)]
    mac_enforcement: MacEnforcementPosture,
    #[serde(default)]
    disk_encryption: DiskEncryptionPosture,
    #[serde(default)]
    firewall: FirewallPosture,
    #[serde(default)]
    reboot_pending: RebootPendingPosture,
    #[serde(default)]
    availability_notes: Vec<AvailabilityNote>,
}

/// Checks `SYSDOC_CUSTOM_INVENTORY_DIR` and returns a deterministic sandboxed `SecurityPostureReport`
/// combined with live filesystem `hygiene_candidates` inspection over `startup_entries` + `task_entries`.
pub fn try_collect_sandbox_posture(
    fs_ops: &dyn PlatformPostureFsOps,
    startup_entries: &[StartupEntry],
    task_entries: &[ScheduledTaskEntry],
    query: &SecurityPostureQuery,
) -> Result<Option<SecurityPostureReport>, CoreError> {
    let policy = DenyZonePolicy::from_context(fs_ops);
    let Some(sandbox_dir) = resolve_custom_inventory_dir(fs_ops, &policy)? else {
        return Ok(None);
    };

    let fixture: SandboxPostureFixture =
        load_sandbox_json_file(fs_ops, &sandbox_dir, "posture.json")?.unwrap_or_default();

    let (hygiene_summary, hygiene_candidates) = if query.include_hygiene {
        evaluate_hygiene_candidates(fs_ops, startup_entries, task_entries)
    } else {
        (HygieneSummary::default(), Vec::new())
    };

    Ok(Some(SecurityPostureReport {
        sandbox_active: true,
        antivirus: fixture.antivirus,
        mac_enforcement: fixture.mac_enforcement,
        disk_encryption: fixture.disk_encryption,
        firewall: fixture.firewall,
        reboot_pending: fixture.reboot_pending,
        hygiene_summary,
        hygiene_candidates,
        availability_notes: fixture.availability_notes,
    }))
}

/// Evaluates objective binary hygiene anomalies across enabled startup entries and scheduled tasks.
///
/// Anomaly codes:
/// - `"runs_from_temp"`
/// - `"runs_from_downloads"`
/// - `"dangling_target_path"`
/// - `"symlink_or_reparse_binary"`
/// - `"world_writable_binary"`
pub fn evaluate_hygiene_candidates(
    fs_ops: &dyn PlatformPostureFsOps,
    startup_entries: &[StartupEntry],
    task_entries: &[ScheduledTaskEntry],
) -> (HygieneSummary, Vec<HygieneCandidateEntry>) {
    let case_insensitive = fs_ops.case_insensitive_paths();
    let temp_roots = build_temp_roots(fs_ops);
    let downloads_roots = build_downloads_roots(fs_ops);

    let mut inspected_targets: u32 = 0;
    let mut candidates: Vec<HygieneCandidateEntry> = Vec::new();

    for entry in startup_entries {
        if entry.state == StartupState::Disabled {
            continue;
        }
        let Some(cmd) = entry.command.as_deref() else {
            continue;
        };
        let Some(target_str) = extract_executable_path_from_command(cmd) else {
            continue;
        };
        let target_path = Path::new(&target_str);
        if !looks_like_filesystem_path(&target_str, target_path) {
            continue;
        }
        inspected_targets = inspected_targets.saturating_add(1);
        if let Some(cand) = inspect_single_binary_target(
            fs_ops,
            "startup_entry",
            &entry.entry_id,
            &entry.name,
            target_path,
            &temp_roots,
            &downloads_roots,
            case_insensitive,
        ) {
            candidates.push(cand);
        }
    }

    for task in task_entries {
        if task.state.eq_ignore_ascii_case("disabled") {
            continue;
        }
        let resolved_bin = task.target_binary_path.clone().or_else(|| {
            task.command
                .as_deref()
                .and_then(extract_executable_path_from_command)
        });
        let Some(target_str) = resolved_bin else {
            continue;
        };
        let target_path = Path::new(&target_str);
        if !looks_like_filesystem_path(&target_str, target_path) {
            continue;
        }
        inspected_targets = inspected_targets.saturating_add(1);
        if let Some(cand) = inspect_single_binary_target(
            fs_ops,
            "scheduled_task",
            &task.task_id,
            &task.name,
            target_path,
            &temp_roots,
            &downloads_roots,
            case_insensitive,
        ) {
            candidates.push(cand);
        }
    }

    candidates.sort_by(|a, b| {
        a.target_path
            .cmp(&b.target_path)
            .then_with(|| a.origin_kind.cmp(&b.origin_kind))
            .then_with(|| a.origin_id.cmp(&b.origin_id))
    });
    candidates.dedup_by(|a, b| a.origin_kind == b.origin_kind && a.origin_id == b.origin_id);

    let summary = HygieneSummary {
        inspected_targets,
        anomaly_count: candidates.len() as u32,
    };
    (summary, candidates)
}

fn looks_like_filesystem_path(raw: &str, path: &Path) -> bool {
    if raw.starts_with("COMHandler:") {
        return false;
    }
    path.is_absolute() || raw.contains('/') || raw.contains('\\')
}

#[allow(clippy::too_many_arguments)]
fn inspect_single_binary_target(
    fs_ops: &dyn PlatformPostureFsOps,
    origin_kind: &str,
    origin_id: &str,
    origin_name: &str,
    target_path: &Path,
    temp_roots: &[PathBuf],
    downloads_roots: &[PathBuf],
    case_insensitive: bool,
) -> Option<HygieneCandidateEntry> {
    let mut anomalies: Vec<String> = Vec::new();
    let norm_target = normalize_policy_path(target_path);

    let in_temp = temp_roots.iter().any(|root| {
        path_has_component_prefix(target_path, root, case_insensitive)
            || path_has_component_prefix(&norm_target, root, case_insensitive)
    }) || has_temp_path_pattern(target_path);
    if in_temp {
        anomalies.push("runs_from_temp".to_string());
    }

    let in_downloads = downloads_roots.iter().any(|root| {
        path_has_component_prefix(target_path, root, case_insensitive)
            || path_has_component_prefix(&norm_target, root, case_insensitive)
    });
    if in_downloads {
        anomalies.push("runs_from_downloads".to_string());
    }

    let mut target_exists = false;
    let mut is_symlink_or_reparse = false;
    let mut is_world_writable = false;

    match fs::symlink_metadata(target_path) {
        Ok(meta) => {
            target_exists = true;
            is_symlink_or_reparse = meta.file_type().is_symlink()
                || fs_ops
                    .is_symlink_or_reparse_point(target_path)
                    .unwrap_or(false);
            if is_symlink_or_reparse {
                anomalies.push("symlink_or_reparse_binary".to_string());
                // Also detect dangling symlink target!
                if fs::metadata(target_path).is_err() {
                    anomalies.push("dangling_target_path".to_string());
                }
            }
            if fs_ops.is_world_writable(target_path) {
                is_world_writable = true;
                anomalies.push("world_writable_binary".to_string());
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            anomalies.push("dangling_target_path".to_string());
        }
        Err(_) => {
            // Permission denied on system directory is NOT flagged as dangling!
            target_exists = true;
        }
    }

    if anomalies.is_empty() {
        return None;
    }

    let target_display = target_path.to_string_lossy().into_owned();
    let preimage = format!("sysdoc.hyg.v1|{origin_kind}|{origin_id}|{target_display}");
    let hex = sha256_hex_bytes(preimage.as_bytes());
    let candidate_id = format!("hyg-{}", &hex[..16]);

    Some(HygieneCandidateEntry {
        candidate_id,
        origin_kind: origin_kind.to_string(),
        origin_id: origin_id.to_string(),
        origin_name: origin_name.to_string(),
        target_path: target_display,
        anomalies,
        target_exists,
        is_symlink_or_reparse,
        is_world_writable,
    })
}

fn build_temp_roots(fs_ops: &dyn PlatformPostureFsOps) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let env_tmp = std::env::temp_dir();
    roots.push(normalize_policy_path(&env_tmp));
    roots.push(env_tmp);
    for fixed in ["/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp"] {
        roots.push(PathBuf::from(fixed));
    }
    if let Some(home) = fs_ops.user_home_dir() {
        let win_tmp = home.join("AppData").join("Local").join("Temp");
        roots.push(normalize_policy_path(&win_tmp));
        roots.push(win_tmp);
    }
    roots
}

fn build_downloads_roots(fs_ops: &dyn PlatformPostureFsOps) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(home) = fs_ops.user_home_dir() {
        let dl = home.join("Downloads");
        roots.push(normalize_policy_path(&dl));
        roots.push(dl);
    }
    roots
}

fn has_temp_path_pattern(path: &Path) -> bool {
    let comps: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    comps
        .windows(3)
        .any(|w| w[0] == "appdata" && w[1] == "local" && w[2] == "temp")
}

// --- Windows FILETIME Helper ---

/// Converts an 8-byte little-endian Windows FILETIME (`100-ns` ticks since `1601-01-01`) into Unix epoch milliseconds.
pub fn windows_filetime_bytes_to_epoch_ms(bytes: &[u8]) -> Option<u64> {
    if bytes.len() != 8 {
        return None;
    }
    let ticks = u64::from_le_bytes(bytes.try_into().ok()?);
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    if ticks <= EPOCH_DIFF_100NS {
        return None;
    }
    Some((ticks - EPOCH_DIFF_100NS) / 10_000)
}

/// Computes age in whole hours given a signature timestamp in epoch ms and `now_epoch_ms`.
pub fn compute_signature_age_hours(updated_epoch_ms: u64, now_epoch_ms: u64) -> u64 {
    now_epoch_ms.saturating_sub(updated_epoch_ms) / 3_600_000
}

// --- Linux ClamAV `.cvd`/`.cld`, AppArmor/SELinux, and LUKS Parsers ---

/// Parses a ClamAV `.cvd` or `.cld` 512-byte colon-delimited ASCII header:
/// `ClamAV-VDB:<build_time>:<version>:<num_sigs>:<fl>:<md5>:<dsig>:<builder>:<stime_epoch>`.
pub fn parse_clamav_cvd_header(header_bytes: &[u8]) -> Option<(String, u64)> {
    let slice = &header_bytes[..header_bytes.len().min(512)];
    let text = String::from_utf8_lossy(slice);
    let trimmed = text.trim_end_matches(['\0', ' ', '\n', '\r']);
    if !trimmed.starts_with("ClamAV-VDB:") {
        return None;
    }
    let cols: Vec<&str> = trimmed.split(':').collect();
    if cols.len() < 9 {
        return None;
    }
    let version = cols[2].trim();
    if version.is_empty() {
        return None;
    }
    let stime_secs = cols[8].trim().parse::<u64>().ok()?;
    Some((version.to_string(), stime_secs.saturating_mul(1000)))
}

/// Inspects a directory (e.g. `/var/lib/clamav`) for `main.{cvd,cld}` or `daily.{cvd,cld}` headers.
pub fn inspect_clamav_db_dir(db_dir: &Path, now_epoch_ms: u64) -> Option<AntivirusPosture> {
    let mut best_ver: Option<String> = None;
    let mut newest_ms: Option<u64> = None;

    for fname in ["daily.cld", "daily.cvd", "main.cld", "main.cvd"] {
        let p = db_dir.join(fname);
        let Ok(mut f) = File::open(&p) else {
            continue;
        };
        let mut buf = [0u8; 512];
        let Ok(n) = f.read(&mut buf) else {
            continue;
        };
        if let Some((ver, epoch_ms)) = parse_clamav_cvd_header(&buf[..n]) {
            if newest_ms.is_none_or(|prev| epoch_ms > prev) {
                newest_ms = Some(epoch_ms);
                best_ver = Some(ver);
            }
        }
    }

    let updated_ms = newest_ms?;
    Some(AntivirusPosture {
        provider: Some("ClamAV".to_string()),
        installed: Some(true),
        realtime_protection_enabled: None,
        tamper_protection_enabled: None,
        engine_version: None,
        signature_version: best_ver,
        signatures_updated_epoch_ms: Some(updated_ms),
        signature_age_hours: Some(compute_signature_age_hours(updated_ms, now_epoch_ms)),
    })
}

/// Parses Linux LSM state from `/sys/module/apparmor/parameters/enabled` and `/sys/fs/selinux/enforce`.
pub fn parse_linux_lsm_posture(
    apparmor_enabled: Option<&str>,
    selinux_enforce: Option<&str>,
) -> MacEnforcementPosture {
    if let Some(selinux) = selinux_enforce.map(str::trim) {
        if selinux == "1" || selinux == "0" {
            return MacEnforcementPosture {
                framework: Some("selinux".to_string()),
                mode: Some(if selinux == "1" {
                    "enforcing".to_string()
                } else {
                    "permissive".to_string()
                }),
                sip_enabled: None,
                gatekeeper_enabled: None,
            };
        }
    }
    if let Some(aa) = apparmor_enabled.map(str::trim) {
        if aa.eq_ignore_ascii_case("Y") {
            return MacEnforcementPosture {
                framework: Some("apparmor".to_string()),
                mode: Some("enabled".to_string()),
                sip_enabled: None,
                gatekeeper_enabled: None,
            };
        } else if aa.eq_ignore_ascii_case("N") {
            return MacEnforcementPosture {
                framework: Some("apparmor".to_string()),
                mode: Some("disabled".to_string()),
                sip_enabled: None,
                gatekeeper_enabled: None,
            };
        }
    }
    MacEnforcementPosture::default()
}

/// Parses Linux LUKS full-disk encryption indicators from `/sys/block/dm-*/dm/uuid` (`CRYPT-LUKS*`) and `/etc/crypttab`.
pub fn parse_linux_luks_posture(
    dm_names_and_uuids: &[(String, String)],
    crypttab_content: Option<&str>,
) -> DiskEncryptionPosture {
    let mut volumes = Vec::new();
    for (name, uuid) in dm_names_and_uuids {
        if uuid.trim().to_ascii_uppercase().starts_with("CRYPT-LUKS") {
            volumes.push(name.trim().to_string());
        }
    }
    if volumes.is_empty() {
        if let Some(ct) = crypttab_content {
            for line in ct.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if let Some(target_name) = trimmed.split_whitespace().next() {
                    volumes.push(target_name.to_string());
                }
            }
        }
    }

    if !volumes.is_empty() {
        volumes.sort();
        volumes.dedup();
        DiskEncryptionPosture {
            provider: Some("LUKS/dm-crypt".to_string()),
            status: "enabled".to_string(),
            protected_volumes: volumes,
        }
    } else {
        DiskEncryptionPosture::default()
    }
}

// --- macOS XProtect, SIP (`csrutil`), Gatekeeper (`spctl`), FileVault (`fdesetup`), and ALF Firewall Parsers ---

/// Parses macOS `XProtect.bundle/Contents/Info.plist` into an `AntivirusPosture`.
pub fn parse_macos_xprotect_plist(
    plist_bytes: &[u8],
    mtime_epoch_ms: Option<u64>,
    now_epoch_ms: u64,
) -> Option<AntivirusPosture> {
    let val = PlistValue::from_reader(Cursor::new(plist_bytes)).ok()?;
    let dict = val.as_dictionary()?;
    let ver = dict
        .get("CFBundleShortVersionString")
        .and_then(PlistValue::as_string)
        .or_else(|| dict.get("CFBundleVersion").and_then(PlistValue::as_string))
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();

    let age_hours = mtime_epoch_ms.map(|ms| compute_signature_age_hours(ms, now_epoch_ms));
    Some(AntivirusPosture {
        provider: Some("macOS XProtect".to_string()),
        installed: Some(true),
        realtime_protection_enabled: Some(true),
        tamper_protection_enabled: None,
        engine_version: Some(ver.clone()),
        signature_version: Some(ver),
        signatures_updated_epoch_ms: mtime_epoch_ms,
        signature_age_hours: age_hours,
    })
}

/// Parses `/usr/bin/csrutil status` stdout for System Integrity Protection state.
pub fn parse_macos_csrutil_status(output: &str) -> Option<bool> {
    let lower = output.to_ascii_lowercase();
    if lower.contains("system integrity protection status: enabled") {
        Some(true)
    } else if lower.contains("system integrity protection status: disabled") {
        Some(false)
    } else {
        None
    }
}

/// Parses `/usr/sbin/spctl --status` stdout/stderr for Gatekeeper state.
pub fn parse_macos_spctl_status(output: &str) -> Option<bool> {
    let lower = output.to_ascii_lowercase();
    if lower.contains("assessments enabled") {
        Some(true)
    } else if lower.contains("assessments disabled") {
        Some(false)
    } else {
        None
    }
}

/// Parses `/usr/bin/fdesetup status` stdout for FileVault encryption state.
pub fn parse_macos_fdesetup_status(output: &str) -> DiskEncryptionPosture {
    let lower = output.to_ascii_lowercase();
    if lower.contains("filevault is on") {
        DiskEncryptionPosture {
            provider: Some("FileVault".to_string()),
            status: "enabled".to_string(),
            protected_volumes: vec!["/".to_string()],
        }
    } else if lower.contains("filevault is off") {
        DiskEncryptionPosture {
            provider: Some("FileVault".to_string()),
            status: "disabled".to_string(),
            protected_volumes: Vec::new(),
        }
    } else {
        DiskEncryptionPosture::default()
    }
}

/// Parses `/Library/Preferences/com.apple.alf.plist` (`globalstate`) into a `FirewallPosture`.
pub fn parse_macos_alf_plist(plist_bytes: &[u8]) -> Option<FirewallPosture> {
    let val = PlistValue::from_reader(Cursor::new(plist_bytes)).ok()?;
    let dict = val.as_dictionary()?;
    let state_int = dict
        .get("globalstate")
        .and_then(PlistValue::as_unsigned_integer)
        .or_else(|| {
            dict.get("globalstate")
                .and_then(PlistValue::as_signed_integer)
                .and_then(|v| u64::try_from(v).ok())
        })?;
    let enabled = state_int >= 1;
    let mut profiles = BTreeMap::new();
    profiles.insert("application_firewall".to_string(), enabled);
    Some(FirewallPosture {
        provider: Some("macOS Application Firewall".to_string()),
        status: if enabled { "enabled" } else { "disabled" }.to_string(),
        profiles,
    })
}

/// Helper returning current epoch milliseconds for signature age calculations.
pub fn posture_now_epoch_ms() -> u64 {
    current_unix_epoch_ms()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_clamav_cvd_header_lsm_luks_and_windows_filetime() {
        let cvd = b"ClamAV-VDB:20 Dec 2026 08-12 -0000:27495:2068123:90:deadbeef:sig:builder:1734682320\0\0\0";
        let (ver, ms) = parse_clamav_cvd_header(cvd).expect("parse cvd header");
        assert_eq!(ver, "27495");
        assert_eq!(ms, 1_734_682_320_000);

        let lsm_aa = parse_linux_lsm_posture(Some("Y\n"), None);
        assert_eq!(lsm_aa.framework.as_deref(), Some("apparmor"));
        assert_eq!(lsm_aa.mode.as_deref(), Some("enabled"));

        let lsm_se = parse_linux_lsm_posture(Some("Y"), Some("1\n"));
        assert_eq!(lsm_se.framework.as_deref(), Some("selinux"));
        assert_eq!(lsm_se.mode.as_deref(), Some("enforcing"));

        let luks = parse_linux_luks_posture(
            &[(
                "dm-0".to_string(),
                "CRYPT-LUKS2-abcdef123456-root".to_string(),
            )],
            None,
        );
        assert_eq!(luks.status, "enabled");
        assert_eq!(luks.protected_volumes, vec!["dm-0"]);

        // 2023-11-14T22:13:20Z (1_700_000_000_000 ms) -> FILETIME = 133444736000000000
        let ft_bytes = 133_444_736_000_000_000u64.to_le_bytes();
        assert_eq!(
            windows_filetime_bytes_to_epoch_ms(&ft_bytes),
            Some(1_700_000_000_000)
        );
    }

    #[test]
    fn parses_macos_xprotect_sip_gatekeeper_filevault_and_alf() {
        let xp_plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>CFBundleShortVersionString</key><string>5284</string>
</dict></plist>"#;
        let av = parse_macos_xprotect_plist(
            xp_plist,
            Some(1_700_000_000_000),
            1_700_000_000_000 + 7_200_000,
        )
        .expect("parse xprotect");
        assert_eq!(av.provider.as_deref(), Some("macOS XProtect"));
        assert_eq!(av.signature_version.as_deref(), Some("5284"));
        assert_eq!(av.signature_age_hours, Some(2));

        assert_eq!(
            parse_macos_csrutil_status("System Integrity Protection status: enabled."),
            Some(true)
        );
        assert_eq!(parse_macos_spctl_status("assessments enabled"), Some(true));
        assert_eq!(
            parse_macos_fdesetup_status("FileVault is On.").status,
            "enabled"
        );

        let alf = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>globalstate</key><integer>1</integer></dict></plist>"#;
        let fw = parse_macos_alf_plist(alf).expect("parse alf");
        assert_eq!(fw.status, "enabled");
    }
}

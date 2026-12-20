//! Shared cross-platform parsers, validators, and state hashing for reversible tuning levers.

use sysdoc_core::{AvailabilityNote, TuningBackend, TuningOptionEntry};
use sysdoc_guard::{sha256_hex_bytes, GuardError};

use crate::startup_common::StartupOperationError;

/// Canonical identifier for the reversible OS active power plan lever.
pub const POWER_ACTIVE_PLAN_LEVER_ID: &str = "power.active_plan";

/// Error type shared by tuning list, preview, apply, and backups operations.
pub type TuningOperationError = StartupOperationError;

/// Structured live OS power-plan / profile inspection snapshot shared across OS tuning adapters.
#[derive(Debug, Clone)]
pub struct LivePowerInspection {
    pub options: Vec<TuningOptionEntry>,
    pub current_value_id: Option<String>,
    pub current_label: Option<String>,
    pub modifiable: bool,
    pub unmodifiable_reason: Option<String>,
    pub notes: Vec<AvailabilityNote>,
}

/// Computes deterministic TOCTOU state hash over `(lever_id, backend, current_value_id)`.
pub fn compute_tuning_state_sha256(
    lever_id: &str,
    backend: TuningBackend,
    current_value_id: Option<&str>,
) -> String {
    let cur = current_value_id.unwrap_or("<none>");
    let preimage = format!(
        "sysdoc.tuning.state.v1|{lever_id}|{}|{cur}",
        backend.as_str()
    );
    sha256_hex_bytes(preimage.as_bytes())
}

/// Validates a canonical `8-4-4-4-12` hex GUID (case-insensitive input, 36 ASCII chars).
pub fn is_canonical_guid(raw: &str) -> bool {
    if raw.len() != 36 {
        return false;
    }
    for (idx, b) in raw.bytes().enumerate() {
        match idx {
            8 | 13 | 18 | 23 => {
                if b != b'-' {
                    return false;
                }
            }
            _ => {
                if !b.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

/// Maps well-known Windows power scheme GUIDs to friendly English fallback names when parenthesized labels are absent.
pub fn map_known_windows_power_guid(guid_lower: &str) -> Option<&'static str> {
    match guid_lower {
        "381b4222-f694-41f0-9685-ff5bb260df2e" => Some("Balanced"),
        "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c" => Some("High performance"),
        "a1841308-3541-4fab-bc81-f71556f20b4a" => Some("Power saver"),
        "e9a42b02-d5df-448d-aa00-03f14749eb61" => Some("Ultimate Performance"),
        _ => None,
    }
}

/// Locale-independent parser for Windows `powercfg /list` and `powercfg /getactivescheme` output.
///
/// Extracts canonical `8-4-4-4-12` hex GUIDs, parenthesized display names `( ... )`, and trailing `*` active markers
/// without relying on English prefixes (`"Power Scheme GUID:"`).
pub fn parse_windows_powercfg_list(output: &str) -> Vec<TuningOptionEntry> {
    let mut entries: Vec<TuningOptionEntry> = Vec::new();
    for raw_line in output.lines() {
        let Some((guid_lower, after_guid)) = find_guid_on_line(raw_line) else {
            continue;
        };
        if entries.iter().any(|e| e.value_id == guid_lower) {
            continue;
        }

        let trimmed_tail = after_guid.trim();
        let is_active = trimmed_tail.ends_with('*');
        let without_star = trimmed_tail.trim_end_matches('*').trim();

        let label = extract_parenthesized_label(without_star)
            .or_else(|| map_known_windows_power_guid(&guid_lower).map(ToString::to_string))
            .unwrap_or_else(|| guid_lower.clone());

        entries.push(TuningOptionEntry {
            value_id: guid_lower,
            label,
            is_active,
        });
    }
    entries
}

/// Extracts `(active_guid_lower, label)` from `powercfg /getactivescheme` output across any Windows locale.
pub fn parse_windows_powercfg_active_scheme(output: &str) -> Option<(String, String)> {
    for line in output.lines() {
        if let Some((guid_lower, after_guid)) = find_guid_on_line(line) {
            let without_star = after_guid.trim().trim_end_matches('*').trim();
            let label = extract_parenthesized_label(without_star)
                .or_else(|| map_known_windows_power_guid(&guid_lower).map(ToString::to_string))
                .unwrap_or_else(|| guid_lower.clone());
            return Some((guid_lower, label));
        }
    }
    None
}

fn find_guid_on_line(line: &str) -> Option<(String, &str)> {
    let bytes = line.as_bytes();
    if bytes.len() < 36 {
        return None;
    }
    for start in 0..=(bytes.len() - 36) {
        if start > 0 && bytes[start - 1].is_ascii_hexdigit() {
            continue;
        }
        let end = start + 36;
        if end < bytes.len() && bytes[end].is_ascii_hexdigit() {
            continue;
        }
        let Some(candidate) = line.get(start..end) else {
            continue;
        };
        if is_canonical_guid(candidate) {
            return Some((candidate.to_ascii_lowercase(), &line[end..]));
        }
    }
    None
}

fn extract_parenthesized_label(text: &str) -> Option<String> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    if close <= open + 1 {
        return None;
    }
    let inside = text[open + 1..close].trim();
    if inside.is_empty() {
        None
    } else {
        Some(inside.to_string())
    }
}

/// Validates a Linux `power-profiles-daemon` or sandbox power profile identifier (`[a-z][a-z0-9-]{0,31}`).
pub fn is_safe_power_profile_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Friendly human-readable label for a Linux / sandbox power profile identifier.
pub fn format_power_profile_label(profile_id: &str) -> String {
    match profile_id {
        "performance" => "Performance".to_string(),
        "balanced" => "Balanced".to_string(),
        "power-saver" => "Power Saver".to_string(),
        other => {
            let mut chars = other.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            }
        }
    }
}

/// Parses `powerprofilesctl list` stdout into top-level profile options, ignoring indented metadata lines
/// (`CpuDriver:`, `PlatformDriver:`, `Degraded:`, `Actions:`, etc.) across both compact and verbose formats.
pub fn parse_linux_powerprofilesctl_list(output: &str) -> Vec<TuningOptionEntry> {
    let mut entries: Vec<TuningOptionEntry> = Vec::new();
    for raw_line in output.lines() {
        let rtrimmed = raw_line.trim_end_matches([' ', '\t', '\r']);
        if !rtrimmed.ends_with(':') || rtrimmed.starts_with('\t') {
            continue;
        }

        let (is_active, id_candidate) = if let Some(after_star) = rtrimmed.strip_prefix('*') {
            let id = after_star[..after_star.len() - 1].trim();
            (true, id)
        } else {
            let leading_spaces = rtrimmed.bytes().take_while(|b| *b == b' ').count();
            // Top-level inactive headers in powerprofilesctl have 0..=2 leading spaces;
            // nested metadata blocks under a profile use >= 4 spaces or tabs.
            if leading_spaces > 2 {
                continue;
            }
            let id = rtrimmed[..rtrimmed.len() - 1].trim();
            (false, id)
        };

        if !is_safe_power_profile_id(id_candidate) {
            continue;
        }
        if entries.iter().any(|e| e.value_id == id_candidate) {
            continue;
        }

        entries.push(TuningOptionEntry {
            value_id: id_candidate.to_string(),
            label: format_power_profile_label(id_candidate),
            is_active,
        });
    }
    entries
}

/// Helper converting an unexpected missing tuning backup target into a `GuardError::PolicyDenied`.
pub fn ensure_known_option<'a>(
    options: &'a [TuningOptionEntry],
    wanted_id: &str,
    lever_id: &str,
) -> Result<&'a TuningOptionEntry, GuardError> {
    options
        .iter()
        .find(|o| o.value_id == wanted_id)
        .ok_or_else(|| {
            GuardError::PolicyDenied(format!(
                "target value '{wanted_id}' is not an available option for tuning lever '{lever_id}'"
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_powercfg_list_across_english_german_and_japanese_locales() {
        let english_and_localized = "\
Existing Power Schemes (* Active)\r\n\
-----------------------------------\r\n\
Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced)\r\n\
Energieschema-GUID: 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c  (Höchstleistung) *\r\n\
電源設定の GUID: A1841308-3541-4FAB-BC81-F71556F20B4A  (省電力)\r\n";

        let parsed = parse_windows_powercfg_list(english_and_localized);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].value_id, "381b4222-f694-41f0-9685-ff5bb260df2e");
        assert_eq!(parsed[0].label, "Balanced");
        assert!(!parsed[0].is_active);

        assert_eq!(parsed[1].value_id, "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c");
        assert_eq!(parsed[1].label, "Höchstleistung");
        assert!(parsed[1].is_active);

        assert_eq!(parsed[2].value_id, "a1841308-3541-4fab-bc81-f71556f20b4a");
        assert_eq!(parsed[2].label, "省電力");
        assert!(!parsed[2].is_active);

        let active = parse_windows_powercfg_active_scheme(
            "GUID du mode : 8C5E7FDA-E8BF-4A96-9A85-A6E23A8C635C  (Performances élevées)",
        )
        .expect("parse localized active scheme");
        assert_eq!(active.0, "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c");
        assert_eq!(active.1, "Performances élevées");
    }

    #[test]
    fn parses_linux_powerprofilesctl_list_compact_and_verbose_ignoring_metadata() {
        let verbose = "\
* performance:\n\
    CpuDriver:\tintel_pstate\n\
    PlatformDriver:\tplaceholder\n\
    Degraded:   no\n\
    Actions:\n\
\n\
  balanced:\n\
    CpuDriver:\tintel_pstate\n\
    PlatformDriver:\tplaceholder\n\
\n\
  power-saver:\n\
    CpuDriver:\tamd_pstate\n\
    PlatformDriver:\tacpi\n";

        let parsed_verbose = parse_linux_powerprofilesctl_list(verbose);
        assert_eq!(parsed_verbose.len(), 3);
        assert_eq!(parsed_verbose[0].value_id, "performance");
        assert_eq!(parsed_verbose[0].label, "Performance");
        assert!(parsed_verbose[0].is_active);

        assert_eq!(parsed_verbose[1].value_id, "balanced");
        assert_eq!(parsed_verbose[1].label, "Balanced");
        assert!(!parsed_verbose[1].is_active);

        assert_eq!(parsed_verbose[2].value_id, "power-saver");
        assert_eq!(parsed_verbose[2].label, "Power Saver");
        assert!(!parsed_verbose[2].is_active);

        let compact = "  performance:\n* balanced:\n  power-saver:\n";
        let parsed_compact = parse_linux_powerprofilesctl_list(compact);
        assert_eq!(parsed_compact.len(), 3);
        assert!(!parsed_compact[0].is_active);
        assert!(parsed_compact[1].is_active);
        assert_eq!(parsed_compact[1].value_id, "balanced");
    }
}

//! Rule pack verification, deterministic `rule_pack_sha256` hashing


use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest, Sha256};
use sysdoc_core::{AvailabilityNote, CoreError, PathSafetyProbe, RulesVerifyReport};
use walkdir::WalkDir;

/// Pinned `yara-x` engine version compatible with `uvxv/SysDoc-Rules`.
pub const YARA_X_ENGINE_VERSION: &str = "1.25.0";

/// Hard upper bound (`32 MiB`) on combined YARA rule source + hash list bytes loaded into memory.
pub const MAX_TOTAL_RULE_PACK_BYTES: u64 = 32 * 1024 * 1024;

/// Compiled, immutable rule pack ready for single-shot or warm-cached `serve` scanning.
pub struct CompiledRulePack {
    pub rules_dir: String,
    pub directory_exists: bool,
    pub target_kind: String,
    pub rule_files_checked: u32,
    pub rules_loaded: u32,
    pub ioc_hashes: BTreeMap<[u8; 32], Option<String>>,
    pub allowlist_hashes: BTreeSet<[u8; 32]>,
    pub rule_pack_sha256: Option<String>,
    pub compiled_rules: Option<yara_x::Rules>,
    pub availability_notes: Vec<AvailabilityNote>,
}

impl std::fmt::Debug for CompiledRulePack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledRulePack")
            .field("rules_dir", &self.rules_dir)
            .field("target_kind", &self.target_kind)
            .field("rules_loaded", &self.rules_loaded)
            .field("ioc_hashes_loaded", &self.ioc_hashes.len())
            .field("allowlist_hashes_loaded", &self.allowlist_hashes.len())
            .field("rule_pack_sha256", &self.rule_pack_sha256)
            .finish()
    }
}

struct RawLoadedPackFiles {
    normalized_path: PathBuf,
    display_path: String,
    exists: bool,
    target_kind: String,
    yar_sources: Vec<(String, Vec<u8>)>,
    hashes_txt: Option<Vec<u8>>,
    allowlist_txt: Option<Vec<u8>>,
    rule_pack_sha256: Option<String>,
}

/// Computes deterministic `rule_pack_sha256` matching `uvxv/SysDoc-Rules/scripts/build_pack.py`:
/// `<posix_rel_path>\0<byte_length_ascii>\0<raw_file_bytes>` over sorted POSIX relative paths.
pub fn compute_rule_pack_sha256(sorted_pack_files: &[(String, Vec<u8>)]) -> String {
    let mut hasher = Sha256::new();
    for (rel_posix, raw_bytes) in sorted_pack_files {
        hasher.update(rel_posix.as_bytes());
        hasher.update(b"\0");
        hasher.update(raw_bytes.len().to_string().as_bytes());
        hasher.update(b"\0");
        hasher.update(raw_bytes);
    }
    encode_hex_32(&hasher.finalize().into())
}

/// Fast streaming disk inspection returning `(normalized_rules_path, rule_pack_sha256_opt)` so
/// `WarmRuleCache` can validate freshness without recompiling YARA rules on warm hits.
pub(crate) fn inspect_pack_digest_only(
    rules_path: &Path,
    probe: &dyn PathSafetyProbe,
) -> Result<(PathBuf, Option<String>), CoreError> {
    let raw = load_raw_pack_files(rules_path, probe)?;
    Ok((raw.normalized_path, raw.rule_pack_sha256))
}

/// Validates, hashes, and compiles a rules directory OR standalone `.yar`/`.yara` file.
pub fn verify_and_compile_rule_pack(
    rules_path: &Path,
    probe: &dyn PathSafetyProbe,
) -> Result<(RulesVerifyReport, Option<Arc<CompiledRulePack>>), CoreError> {
    let raw = load_raw_pack_files(rules_path, probe)?;

    if !raw.exists {
        let notes = vec![AvailabilityNote {
            field: "rules".to_string(),
            reason: "no_rules_configured".to_string(),
        }];
        let pack = Arc::new(CompiledRulePack {
            rules_dir: raw.display_path.clone(),
            directory_exists: false,
            target_kind: raw.target_kind.clone(),
            rule_files_checked: 0,
            rules_loaded: 0,
            ioc_hashes: BTreeMap::new(),
            allowlist_hashes: BTreeSet::new(),
            rule_pack_sha256: None,
            compiled_rules: None,
            availability_notes: notes.clone(),
        });
        let report = RulesVerifyReport {
            rules_dir: raw.display_path,
            directory_exists: false,
            target_kind: raw.target_kind,
            valid: true,
            yara_x_version: YARA_X_ENGINE_VERSION.to_string(),
            rule_files_checked: 0,
            rules_loaded: 0,
            ioc_hashes_loaded: 0,
            allowlist_hashes_loaded: 0,
            rule_pack_sha256: None,
            compile_errors: Vec::new(),
            availability_notes: notes,
        };
        return Ok((report, Some(pack)));
    }

    let mut compile_errors: Vec<String> = Vec::new();

    let allowlist_hashes = match raw.allowlist_txt.as_deref() {
        Some(bytes) => match parse_allowlist_sha256_txt(bytes) {
            Ok(set) => set,
            Err(err) => {
                compile_errors.push(format!("allowlist_sha256.txt: {err}"));
                BTreeSet::new()
            }
        },
        None => BTreeSet::new(),
    };

    let mut ioc_hashes = match raw.hashes_txt.as_deref() {
        Some(bytes) => match parse_ioc_hashes_txt(bytes) {
            Ok(map) => map,
            Err(err) => {
                compile_errors.push(format!("hashes.txt: {err}"));
                BTreeMap::new()
            }
        },
        None => BTreeMap::new(),
    };

    for allowed in &allowlist_hashes {
        ioc_hashes.remove(allowed);
    }

    let rule_files_checked = raw.yar_sources.len() as u32;
    let mut compiled_rules: Option<yara_x::Rules> = None;
    let mut rules_loaded: u32 = 0;

    if !raw.yar_sources.is_empty() {
        let mut compiler = yara_x::Compiler::new();
        for (rel_name, src_bytes) in &raw.yar_sources {
            if let Err(err) = compiler.add_source(src_bytes.as_slice()) {
                compile_errors.push(format!("{rel_name}: {err}"));
            }
        }
        if compile_errors.is_empty() {
            let built = compiler.build();
            rules_loaded = built.iter().count() as u32;
            compiled_rules = Some(built);
        }
    }

    if !compile_errors.is_empty() {
        let report = RulesVerifyReport {
            rules_dir: raw.display_path,
            directory_exists: true,
            target_kind: raw.target_kind,
            valid: false,
            yara_x_version: YARA_X_ENGINE_VERSION.to_string(),
            rule_files_checked,
            rules_loaded: 0,
            ioc_hashes_loaded: 0,
            allowlist_hashes_loaded: 0,
            rule_pack_sha256: None,
            compile_errors,
            availability_notes: Vec::new(),
        };
        return Ok((report, None));
    }

    let mut notes = Vec::new();
    let effective_pack_sha = if rules_loaded == 0 && ioc_hashes.is_empty() {
        notes.push(AvailabilityNote {
            field: "rules".to_string(),
            reason: "no_rules_configured".to_string(),
        });
        None
    } else {
        raw.rule_pack_sha256
    };

    let ioc_count = ioc_hashes.len() as u32;
    let allowlist_count = allowlist_hashes.len() as u32;

    let pack = Arc::new(CompiledRulePack {
        rules_dir: raw.display_path.clone(),
        directory_exists: true,
        target_kind: raw.target_kind.clone(),
        rule_files_checked,
        rules_loaded,
        ioc_hashes,
        allowlist_hashes,
        rule_pack_sha256: effective_pack_sha.clone(),
        compiled_rules,
        availability_notes: notes.clone(),
    });

    let report = RulesVerifyReport {
        rules_dir: raw.display_path,
        directory_exists: true,
        target_kind: raw.target_kind,
        valid: true,
        yara_x_version: YARA_X_ENGINE_VERSION.to_string(),
        rule_files_checked,
        rules_loaded,
        ioc_hashes_loaded: ioc_count,
        allowlist_hashes_loaded: allowlist_count,
        rule_pack_sha256: effective_pack_sha,
        compile_errors: Vec::new(),
        availability_notes: notes,
    };

    Ok((report, Some(pack)))
}

fn load_raw_pack_files(
    rules_path: &Path,
    probe: &dyn PathSafetyProbe,
) -> Result<RawLoadedPackFiles, CoreError> {
    let normalized_path = probe.validate_safe_input_path(rules_path)?;
    let display_path = normalized_path.to_string_lossy().into_owned();

    let root_meta = match fs::symlink_metadata(&normalized_path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Ok(RawLoadedPackFiles {
                normalized_path,
                display_path,
                exists: false,
                target_kind: "missing".to_string(),
                yar_sources: Vec::new(),
                hashes_txt: None,
                allowlist_txt: None,
                rule_pack_sha256: None,
            });
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            return Err(CoreError::UnsafePath(format!(
                "permission denied inspecting rules path '{}': {err}",
                normalized_path.display()
            )));
        }
        Err(err) => {
            return Err(CoreError::ProviderFailure(format!(
                "failed inspecting rules path '{}': {err}",
                normalized_path.display()
            )));
        }
    };

    let root_is_link = root_meta.file_type().is_symlink()
        || probe
            .is_symlink_or_reparse_point(&normalized_path)
            .map_err(|err| {
                CoreError::UnsafePath(format!(
                    "failed checking symlink/reparse status of '{}': {err}",
                    normalized_path.display()
                ))
            })?;
    if root_is_link {
        return Err(CoreError::UnsafePath(format!(
            "rules path '{}' must not be a symlink or reparse point",
            normalized_path.display()
        )));
    }

    // Standalone `.yar` / `.yara` regular file support (`--byor ./my_rule.yar`).
    if root_meta.is_file() {
        if !has_yara_extension(&normalized_path) {
            return Err(CoreError::InvalidQuery(format!(
                "single-file rules target '{}' must have a '.yar' or '.yara' extension",
                normalized_path.display()
            )));
        }
        let mut total_bytes: u64 = 0;
        let bytes = read_bounded_pack_file(&normalized_path, &mut total_bytes)?;
        let basename = normalized_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "rule.yar".to_string());
        let sorted_for_hash = vec![(basename.clone(), bytes.clone())];
        let digest = compute_rule_pack_sha256(&sorted_for_hash);
        return Ok(RawLoadedPackFiles {
            normalized_path,
            display_path,
            exists: true,
            target_kind: "single_file".to_string(),
            yar_sources: vec![(basename, bytes)],
            hashes_txt: None,
            allowlist_txt: None,
            rule_pack_sha256: Some(digest),
        });
    }

    if !root_meta.is_dir() {
        return Err(CoreError::InvalidQuery(format!(
            "rules path '{}' must be a directory or a '.yar'/'.yara' regular file",
            normalized_path.display()
        )));
    }

    let mut total_bytes: u64 = 0;
    let mut yar_sources: Vec<(String, Vec<u8>)> = Vec::new();
    let mut hashes_txt: Option<Vec<u8>> = None;
    let mut allowlist_txt: Option<Vec<u8>> = None;

    for entry_res in WalkDir::new(&normalized_path)
        .follow_links(false)
        .max_depth(6)
    {
        let entry = entry_res.map_err(|err| {
            CoreError::ProviderFailure(format!(
                "failed walking rules directory '{}': {err}",
                normalized_path.display()
            ))
        })?;
        let p = entry.path();
        let is_link = entry.path_is_symlink()
            || probe.is_symlink_or_reparse_point(p).map_err(|err| {
                CoreError::UnsafePath(format!(
                    "failed checking symlink/reparse status inside rules pack '{}': {err}",
                    p.display()
                ))
            })?;
        if is_link {
            return Err(CoreError::UnsafePath(format!(
                "symlink or reparse point '{}' inside rules directory '{}' is forbidden",
                p.display(),
                normalized_path.display()
            )));
        }
        if !entry.file_type().is_file() {
            continue;
        }

        let rel = p.strip_prefix(&normalized_path).map_err(|err| {
            CoreError::ProviderFailure(format!("failed computing relative pack path: {err}"))
        })?;
        let rel_posix = to_posix_rel_path(rel);

        if has_yara_extension(p) {
            let bytes = read_bounded_pack_file(p, &mut total_bytes)?;
            yar_sources.push((rel_posix, bytes));
        } else if rel_posix == "hashes.txt" {
            let bytes = read_bounded_pack_file(p, &mut total_bytes)?;
            hashes_txt = Some(bytes);
        } else if rel_posix == "allowlist_sha256.txt" {
            let bytes = read_bounded_pack_file(p, &mut total_bytes)?;
            allowlist_txt = Some(bytes);
        }
    }

    yar_sources.sort_by(|a, b| a.0.cmp(&b.0));

    let mut all_pack_files: Vec<(String, Vec<u8>)> = yar_sources.clone();
    if let Some(h) = &hashes_txt {
        all_pack_files.push(("hashes.txt".to_string(), h.clone()));
    }
    if let Some(a) = &allowlist_txt {
        all_pack_files.push(("allowlist_sha256.txt".to_string(), a.clone()));
    }
    all_pack_files.sort_by(|a, b| a.0.cmp(&b.0));

    let rule_pack_sha256 = (!all_pack_files.is_empty()).then(|| compute_rule_pack_sha256(&all_pack_files));

    Ok(RawLoadedPackFiles {
        normalized_path,
        display_path,
        exists: true,
        target_kind: "directory".to_string(),
        yar_sources,
        hashes_txt,
        allowlist_txt,
        rule_pack_sha256,
    })
}

fn read_bounded_pack_file(path: &Path, running_total: &mut u64) -> Result<Vec<u8>, CoreError> {
    let file = File::open(path).map_err(|err| {
        CoreError::ProviderFailure(format!(
            "failed opening rule pack file '{}': {err}",
            path.display()
        ))
    })?;
    let remaining = MAX_TOTAL_RULE_PACK_BYTES.saturating_sub(*running_total);
    let mut bytes = Vec::new();
    file.take(remaining + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| {
            CoreError::ProviderFailure(format!(
                "failed reading rule pack file '{}': {err}",
                path.display()
            ))
        })?;
    *running_total = running_total.saturating_add(bytes.len() as u64);
    if *running_total > MAX_TOTAL_RULE_PACK_BYTES {
        return Err(CoreError::InvalidQuery(format!(
            "rule pack exceeds maximum total size of {} bytes",
            MAX_TOTAL_RULE_PACK_BYTES
        )));
    }
    Ok(bytes)
}

fn has_yara_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara")
        })
}

fn to_posix_rel_path(rel: &Path) -> String {
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// Parses `hashes.txt` lines accepting both `<64-hex>` and `<64-hex> <optional_label>` (ignoring `#` comments and blank lines).
pub fn parse_ioc_hashes_txt(bytes: &[u8]) -> Result<BTreeMap<[u8; 32], Option<String>>, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|err| format!("hashes.txt is not valid UTF-8: {err}"))?;
    let stripped = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut out = BTreeMap::new();

    for (line_no, raw_line) in stripped.lines().enumerate() {
        let without_comment = raw_line.split('#').next().unwrap_or("").trim();
        if without_comment.is_empty() {
            continue;
        }
        let mut parts = without_comment.splitn(2, char::is_whitespace);
        let hex_tok = parts.next().unwrap_or("").trim();
        let digest = decode_hex_32(hex_tok).ok_or_else(|| {
            format!(
                "line {}: expected 64-character hex SHA-256 digest, got '{}'",
                line_no + 1,
                hex_tok
            )
        })?;
        let label = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.chars()
                    .filter(|c| !c.is_control())
                    .take(256)
                    .collect::<String>()
            })
            .filter(|s| !s.is_empty());

        out.entry(digest).or_insert(label);
    }

    Ok(out)
}

/// Parses `allowlist_sha256.txt` 64-hex SHA-256 lines (ignoring `#` comments, blank lines, and optional labels).
pub fn parse_allowlist_sha256_txt(bytes: &[u8]) -> Result<BTreeSet<[u8; 32]>, String> {
    let map = parse_ioc_hashes_txt(bytes)?;
    Ok(map.into_keys().collect())
}

pub(crate) fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

pub(crate) fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

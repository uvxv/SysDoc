//! Bounded, strictly read-only single-pass YARA-X & SHA-256 IOC scanning engine.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use sysdoc_core::{
    validate_security_scan_query, AvailabilityNote, CoreError, MatchedIocEntry, MatchedYaraRule,
    PathSafetyProbe, ScanFinding, SecurityScanQuery, SecurityScanReport,
};
use walkdir::WalkDir;

use crate::cache::WarmRuleCache;
use crate::pack::{encode_hex_32, verify_and_compile_rule_pack};

const MAX_MATCH_OFFSETS_PER_RULE: usize = 16;

/// Executes a bounded,read-only YARA-X + SHA-256 IOC scan over resolved `target_paths`
/// (each entry may be an individual regular file or a directory).
pub fn execute_bounded_scan(
    rules_path: &Path,
    target_paths: &[PathBuf],
    mut notes: Vec<AvailabilityNote>,
    probe: &dyn PathSafetyProbe,
    query: &SecurityScanQuery,
    warm_cache: Option<&WarmRuleCache>,
) -> Result<SecurityScanReport, CoreError> {
    validate_security_scan_query(query)?;

    let (pack, warm_cache_hit) = match warm_cache {
        Some(cache) => cache.load_or_compile(rules_path, probe)?,
        None => {
            let (verify_rep, pack_opt) = verify_and_compile_rule_pack(rules_path, probe)?;
            let Some(compiled) = pack_opt else {
                return Err(CoreError::InvalidQuery(format!(
                    "YARA rule pack compilation failed: {}",
                    verify_rep.compile_errors.join("; ")
                )));
            };
            (compiled, false)
        }
    };

    for note in &pack.availability_notes {
        if !notes
            .iter()
            .any(|existing| existing.field == note.field && existing.reason == note.reason)
        {
            notes.push(note.clone());
        }
    }

    let ioc_hashes_loaded = pack.ioc_hashes.len() as u32;
    let allowlist_hashes_loaded = pack.allowlist_hashes.len() as u32;

    if pack.rule_pack_sha256.is_none() || (pack.rules_loaded == 0 && ioc_hashes_loaded == 0) {
        return Ok(SecurityScanReport {
            scope: query.scope,
            rules_dir: pack.rules_dir.clone(),
            rule_pack_sha256: None,
            rules_loaded: 0,
            ioc_hashes_loaded: 0,
            allowlist_hashes_loaded,
            warm_cache_hit: false,
            scan_status: "no_rules_configured".to_string(),
            files_discovered: 0,
            files_scanned: 0,
            files_allowlisted: 0,
            files_skipped_oversized: 0,
            files_skipped_symlink: 0,
            files_skipped_permission_denied: 0,
            files_timed_out: 0,
            truncated: false,
            total_bytes_scanned: 0,
            finding_count: 0,
            findings: Vec::new(),
            availability_notes: notes,
        });
    }

    let pack_sha_str = pack
        .rule_pack_sha256
        .as_deref()
        .unwrap_or("unversioned")
        .to_string();

    let mut files_discovered: u32 = 0;
    let mut files_scanned: u32 = 0;
    let mut files_allowlisted: u32 = 0;
    let mut files_skipped_oversized: u32 = 0;
    let mut files_skipped_symlink: u32 = 0;
    let mut files_skipped_permission_denied: u32 = 0;
    let mut files_timed_out: u32 = 0;
    let mut truncated = false;
    let mut total_bytes_scanned: u64 = 0;
    let mut findings: Vec<ScanFinding> = Vec::new();
    let mut visited_files: BTreeSet<PathBuf> = BTreeSet::new();
    let mut timeout_note_recorded = false;

    'target_loop: for root in target_paths {
        let root_meta = match fs::symlink_metadata(root) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                files_skipped_permission_denied = files_skipped_permission_denied.saturating_add(1);
                continue;
            }
            Err(_) => continue,
        };
        let root_is_link = root_meta.file_type().is_symlink()
            || probe.is_symlink_or_reparse_point(root).unwrap_or(true);
        if root_is_link {
            files_skipped_symlink = files_skipped_symlink.saturating_add(1);
            continue;
        }

        if root_meta.is_file() {
            if !visited_files.insert(root.clone()) {
                continue;
            }
            if files_discovered >= query.max_files {
                truncated = true;
                break 'target_loop;
            }
            files_discovered = files_discovered.saturating_add(1);
            scan_single_regular_file(
                root,
                &root_meta,
                &pack,
                &pack_sha_str,
                query,
                &mut files_scanned,
                &mut files_allowlisted,
                &mut files_skipped_oversized,
                &mut files_skipped_permission_denied,
                &mut files_timed_out,
                &mut total_bytes_scanned,
                &mut timeout_note_recorded,
                &mut notes,
                &mut findings,
            );
            continue;
        }

        if !root_meta.is_dir() {
            continue;
        }

        for entry_res in WalkDir::new(root).follow_links(false) {
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    if err
                        .io_error()
                        .is_some_and(|ioe| ioe.kind() == ErrorKind::PermissionDenied)
                    {
                        files_skipped_permission_denied =
                            files_skipped_permission_denied.saturating_add(1);
                    }
                    continue;
                }
            };

            let p = entry.path();
            let is_link = entry.path_is_symlink()
                || probe.is_symlink_or_reparse_point(p).unwrap_or(true);
            if is_link {
                files_skipped_symlink = files_skipped_symlink.saturating_add(1);
                continue;
            }

            if !entry.file_type().is_file() {
                continue;
            }

            if !visited_files.insert(p.to_path_buf()) {
                continue;
            }
            if files_discovered >= query.max_files {
                truncated = true;
                break 'target_loop;
            }
            files_discovered = files_discovered.saturating_add(1);

            let meta = match fs::symlink_metadata(p) {
                Ok(m) => m,
                Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                    files_skipped_permission_denied =
                        files_skipped_permission_denied.saturating_add(1);
                    continue;
                }
                Err(_) => continue,
            };

            scan_single_regular_file(
                p,
                &meta,
                &pack,
                &pack_sha_str,
                query,
                &mut files_scanned,
                &mut files_allowlisted,
                &mut files_skipped_oversized,
                &mut files_skipped_permission_denied,
                &mut files_timed_out,
                &mut total_bytes_scanned,
                &mut timeout_note_recorded,
                &mut notes,
                &mut findings,
            );
        }
    }

    findings.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.finding_id.cmp(&b.finding_id))
    });
    let finding_count = findings.len() as u32;

    Ok(SecurityScanReport {
        scope: query.scope,
        rules_dir: pack.rules_dir.clone(),
        rule_pack_sha256: pack.rule_pack_sha256.clone(),
        rules_loaded: pack.rules_loaded,
        ioc_hashes_loaded,
        allowlist_hashes_loaded,
        warm_cache_hit,
        scan_status: "completed".to_string(),
        files_discovered,
        files_scanned,
        files_allowlisted,
        files_skipped_oversized,
        files_skipped_symlink,
        files_skipped_permission_denied,
        files_timed_out,
        truncated,
        total_bytes_scanned,
        finding_count,
        findings,
        availability_notes: notes,
    })
}

#[allow(clippy::too_many_arguments)]
fn scan_single_regular_file(
    path: &Path,
    meta: &fs::Metadata,
    pack: &crate::pack::CompiledRulePack,
    pack_sha_str: &str,
    query: &SecurityScanQuery,
    files_scanned: &mut u32,
    files_allowlisted: &mut u32,
    files_skipped_oversized: &mut u32,
    files_skipped_permission_denied: &mut u32,
    files_timed_out: &mut u32,
    total_bytes_scanned: &mut u64,
    timeout_note_recorded: &mut bool,
    notes: &mut Vec<AvailabilityNote>,
    findings: &mut Vec<ScanFinding>,
) {
    if meta.len() > query.max_file_bytes {
        *files_skipped_oversized = files_skipped_oversized.saturating_add(1);
        return;
    }

    let file = match File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            *files_skipped_permission_denied = files_skipped_permission_denied.saturating_add(1);
            return;
        }
        Err(_) => return,
    };

    let mut data = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
    if file
        .take(query.max_file_bytes.saturating_add(1))
        .read_to_end(&mut data)
        .is_err()
    {
        return;
    }
    if data.len() as u64 > query.max_file_bytes {
        *files_skipped_oversized = files_skipped_oversized.saturating_add(1);
        return;
    }

    *files_scanned = files_scanned.saturating_add(1);
    *total_bytes_scanned = total_bytes_scanned.saturating_add(data.len() as u64);

    let digest: [u8; 32] = Sha256::digest(&data).into();
    if pack.allowlist_hashes.contains(&digest) {
        *files_allowlisted = files_allowlisted.saturating_add(1);
        return;
    }

    let content_sha256 = encode_hex_32(&digest);
    let mut matched_iocs: Vec<MatchedIocEntry> = Vec::new();
    if let Some(label_opt) = pack.ioc_hashes.get(&digest) {
        matched_iocs.push(MatchedIocEntry {
            sha256: content_sha256.clone(),
            label: label_opt.clone(),
        });
    }

    let mut matched_rules: Vec<MatchedYaraRule> = Vec::new();
    if let Some(ref yara_rules) = pack.compiled_rules {
        let mut scanner = yara_x::Scanner::new(yara_rules);
        scanner.set_timeout(Duration::from_millis(query.per_file_timeout_ms));
        match scanner.scan(&data) {
            Ok(results) => {
                for rule in results.matching_rules() {
                    let tags: Vec<String> =
                        rule.tags().map(|t| t.identifier().to_string()).collect();
                    let mut match_count: u32 = 0;
                    let mut match_offsets: Vec<u64> = Vec::new();
                    for pat in rule.patterns() {
                        for m in pat.matches() {
                            match_count = match_count.saturating_add(1);
                            if match_offsets.len() < MAX_MATCH_OFFSETS_PER_RULE {
                                match_offsets.push(m.range().start as u64);
                            }
                        }
                    }
                    match_offsets.sort_unstable();
                    match_offsets.dedup();
                    matched_rules.push(MatchedYaraRule {
                        identifier: rule.identifier().to_string(),
                        namespace: rule.namespace().to_string(),
                        tags,
                        match_count,
                        match_offsets,
                    });
                }
            }
            Err(yara_x::errors::ScanError::Timeout) => {
                *files_timed_out = files_timed_out.saturating_add(1);
                if !*timeout_note_recorded {
                    *timeout_note_recorded = true;
                    notes.push(AvailabilityNote {
                        field: "scan.timeout".to_string(),
                        reason: "yara_per_file_timeout_exceeded".to_string(),
                    });
                }
            }
            Err(_) => {}
        }
    }

    if matched_rules.is_empty() && matched_iocs.is_empty() {
        return;
    }

    matched_rules.sort_by(|a, b| {
        a.namespace
            .cmp(&b.namespace)
            .then_with(|| a.identifier.cmp(&b.identifier))
    });

    let modified_epoch_ms = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let path_str = path.to_string_lossy().into_owned();
    let finding_preimage = format!(
        "sysdoc.finding.v1|{path_str}|{content_sha256}|{pack_sha_str}"
    );
    let finding_digest: [u8; 32] = Sha256::digest(finding_preimage.as_bytes()).into();
    let finding_hex = encode_hex_32(&finding_digest);
    let finding_id = format!("fnd-{}", &finding_hex[..16]);

    findings.push(ScanFinding {
        finding_id,
        path: path_str,
        file_size_bytes: data.len() as u64,
        modified_epoch_ms,
        content_sha256,
        matched_rules,
        matched_iocs,
    });
}

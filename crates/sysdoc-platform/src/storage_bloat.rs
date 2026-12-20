//! Pre-scoped, marker-verified developer bloat discovery for `storage.analyze` and `storage.preview`.
//!
//! Enforces `DenyZonePolicy::from_context_strict` (embedded floor + `deny_zones.toml` + `SYSDOC_USER_DENY_ZONES`),
//! `follow_links(false)`, symlink/NTFS reparse skipping, `.git` preservation, and structural marker verification
//! (`Cargo.toml` for Rust `target/`, `pyvenv.cfg` for Python `.venv`/`venv`).

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use sysdoc_core::{
    validate_storage_analyze_query, validate_storage_preview_query, BloatArtifactEntry,
    BloatProfile, CategoryPreviewSummary, CoreError, DirectoryUsageEntry, FileUsageEntry,
    PreviewCandidateEntry, SkippedPreviewCounts, StorageAnalyzeQuery, StorageAnalyzeReport,
    StoragePreviewQuery, StoragePreviewReport,
};
use sysdoc_guard::{
    current_epoch_ms, paths_equal, resolve_dev_cache_roots, strip_verbatim_prefix, AllowlistedRoot,
    CleanupTargetKind, DenyZonePolicy, GuardEngine, GuardError, ManifestTarget,
};
use walkdir::WalkDir;

use crate::keystore_fs::{system_time_to_epoch_ms, PlatformFsOps};
use crate::storage_clean::StoragePreviewError;

struct MatchedBloatSpec {
    category: &'static str,
    artifact_kind: &'static str,
    verification_marker: Option<String>,
}

/// Read-only developer bloat profile scan backing `storage.analyze` when `query.profile` is set.
pub fn analyze_bloat_profile(
    fs_ops: &dyn PlatformFsOps,
    query: &StorageAnalyzeQuery,
) -> Result<StorageAnalyzeReport, StoragePreviewError> {
    validate_storage_analyze_query(query)?;
    let raw_profile = query.profile.as_deref().unwrap_or_default();
    let profile = BloatProfile::parse(raw_profile).ok_or_else(|| {
        CoreError::InvalidQuery(format!(
            "unsupported developer bloat profile '{raw_profile}'"
        ))
    })?;

    let policy = DenyZonePolicy::from_context_strict(fs_ops)?;

    if profile.requires_workspace_root() {
        let raw_root_str = query.path.as_deref().ok_or_else(|| {
            CoreError::InvalidQuery(format!(
                "path is required when profile is '{}'",
                profile.as_str()
            ))
        })?;
        let canonical_ws =
            validate_workspace_root_exists(fs_ops, &policy, Path::new(raw_root_str))?;
        analyze_workspace_bloat(fs_ops, &policy, profile, &canonical_ws, query)
    } else {
        if query.path.is_some() {
            return Err(CoreError::InvalidQuery(
                "path must not be specified when profile is 'dev-caches'".to_string(),
            )
            .into());
        }
        let (cache_roots, _custom_active) = resolve_dev_cache_roots(fs_ops, &policy)?;
        analyze_dev_caches_bloat(fs_ops, &policy, &cache_roots, query)
    }
}

/// Dry-run developer bloat cleanup preview minting an `sd2.` HMAC approval token.
pub fn preview_bloat_cleanup(
    fs_ops: &dyn PlatformFsOps,
    engine: &GuardEngine<'_>,
    query: &StoragePreviewQuery,
) -> Result<StoragePreviewReport, StoragePreviewError> {
    validate_storage_preview_query(query)?;
    let raw_profile = query.profile.as_deref().unwrap_or_default();
    let profile = BloatProfile::parse(raw_profile).ok_or_else(|| {
        CoreError::InvalidQuery(format!(
            "unsupported developer bloat profile '{raw_profile}'"
        ))
    })?;

    let policy = engine.deny_zone_policy_strict()?;
    let lock_res = engine.inspect_lock_mode();
    let now_epoch_ms = current_epoch_ms();
    let min_age_ms = query.min_age_seconds.saturating_mul(1000);

    let mut manifest_targets: Vec<ManifestTarget> = Vec::new();
    let mut candidates: Vec<PreviewCandidateEntry> = Vec::new();
    let mut matched_artifacts: Vec<BloatArtifactEntry> = Vec::new();
    let mut skipped = SkippedPreviewCounts::default();
    let mut category_rollups: BTreeMap<String, (u32, u64)> = BTreeMap::new();
    let mut truncated = false;

    let (workspace_root_opt, custom_clean_roots_active) = if profile.requires_workspace_root() {
        let raw_root_str = query.root_path.as_deref().ok_or_else(|| {
            CoreError::InvalidQuery(format!(
                "root_path is required when profile is '{}'",
                profile.as_str()
            ))
        })?;
        let canonical_ws =
            validate_workspace_root_exists(fs_ops, &policy, Path::new(raw_root_str))?;
        let ws_str = canonical_ws.to_string_lossy().into_owned();
        let ws_allow_root = AllowlistedRoot {
            category: profile.as_str().to_string(),
            path: canonical_ws.clone(),
        };

        let mut outer = WalkDir::new(&canonical_ws)
            .min_depth(1)
            .follow_links(false)
            .follow_root_links(false)
            .into_iter();

        while let Some(next_item) = outer.next() {
            if manifest_targets.len() >= query.max_candidates as usize {
                truncated = true;
                break;
            }
            let entry = match next_item {
                Ok(e) => e,
                Err(err) => {
                    if err
                        .io_error()
                        .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied)
                    {
                        skipped.permission_denied += 1;
                    }
                    continue;
                }
            };
            let entry_path = strip_verbatim_prefix(entry.path());
            if paths_equal(&entry_path, &canonical_ws, fs_ops.case_insensitive_paths()) {
                continue;
            }

            let is_link = entry.file_type().is_symlink()
                || fs_ops
                    .is_symlink_or_reparse_point(&entry_path)
                    .unwrap_or(true);
            if is_link {
                skipped.symlink_skipped += 1;
                if entry.file_type().is_dir() {
                    outer.skip_current_dir();
                }
                continue;
            }

            if policy
                .validate_target_within_root(&entry_path, &canonical_ws)
                .is_err()
            {
                skipped.deny_zone += 1;
                if entry.file_type().is_dir() {
                    outer.skip_current_dir();
                }
                continue;
            }

            if !entry.file_type().is_dir() {
                continue;
            }

            if let Some(spec) = match_bloat_directory(fs_ops, profile, &entry_path) {
                outer.skip_current_dir();
                let mut art_bytes: u64 = 0;
                let mut art_files: u64 = 0;

                collect_artifact_subtree_preview(
                    fs_ops,
                    &policy,
                    &ws_allow_root,
                    &canonical_ws,
                    &entry_path,
                    &spec,
                    now_epoch_ms,
                    min_age_ms,
                    query.max_candidates as usize,
                    &mut manifest_targets,
                    &mut candidates,
                    &mut category_rollups,
                    &mut skipped,
                    &mut art_bytes,
                    &mut art_files,
                    &mut truncated,
                );

                matched_artifacts.push(BloatArtifactEntry {
                    path: entry_path.to_string_lossy().into_owned(),
                    category: spec.category.to_string(),
                    artifact_kind: spec.artifact_kind.to_string(),
                    verification_marker: spec.verification_marker,
                    size_bytes: art_bytes,
                    file_count: art_files,
                });
            }
        }

        (Some(ws_str), false)
    } else {
        if query.root_path.is_some() {
            return Err(CoreError::InvalidQuery(
                "root_path must not be specified when profile is 'dev-caches'".to_string(),
            )
            .into());
        }
        let (cache_roots, custom_active) = resolve_dev_cache_roots(fs_ops, &policy)?;
        category_rollups.entry("dev_cache".to_string()).or_default();

        for root in &cache_roots {
            if !root.path.exists() {
                continue;
            }
            let canonical_root = match fs::canonicalize(&root.path) {
                Ok(p) => strip_verbatim_prefix(&p),
                Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                    skipped.permission_denied += 1;
                    continue;
                }
                Err(_) => continue,
            };

            let spec = MatchedBloatSpec {
                category: "dev_cache",
                artifact_kind: "allowlisted_dev_cache",
                verification_marker: None,
            };
            let mut art_bytes: u64 = 0;
            let mut art_files: u64 = 0;

            collect_cache_root_interior_preview(
                fs_ops,
                &policy,
                root,
                &canonical_root,
                &spec,
                now_epoch_ms,
                min_age_ms,
                query.max_candidates as usize,
                &mut manifest_targets,
                &mut candidates,
                &mut category_rollups,
                &mut skipped,
                &mut art_bytes,
                &mut art_files,
                &mut truncated,
            );

            if art_files > 0 || art_bytes > 0 {
                matched_artifacts.push(BloatArtifactEntry {
                    path: canonical_root.to_string_lossy().into_owned(),
                    category: "dev_cache".to_string(),
                    artifact_kind: "allowlisted_dev_cache".to_string(),
                    verification_marker: None,
                    size_bytes: art_bytes,
                    file_count: art_files,
                });
            }

            if truncated {
                break;
            }
        }

        (None, custom_active)
    };

    skipped.total_skipped = skipped.permission_denied
        + skipped.symlink_skipped
        + skipped.in_use_or_recent
        + skipped.deny_zone;

    let minted = engine.mint_scoped_preview_token(
        "storage.clean",
        Some(profile.as_str().to_string()),
        workspace_root_opt.clone(),
        manifest_targets,
        query.ttl_seconds,
        custom_clean_roots_active,
    )?;

    let estimated_reclaimable_bytes: u64 = candidates.iter().map(|c| c.size_bytes).sum();
    let total_candidates = candidates.len() as u32;
    let categories = category_rollups
        .into_iter()
        .map(
            |(category, (candidate_count, bytes))| CategoryPreviewSummary {
                category,
                candidate_count,
                estimated_reclaimable_bytes: bytes,
            },
        )
        .collect();

    Ok(StoragePreviewReport {
        lock_mode: lock_res.effective_mode.as_str().to_string(),
        lock_mode_allows_apply: lock_res.effective_mode.allows_storage_apply(),
        custom_clean_roots_active,
        total_candidates,
        estimated_reclaimable_bytes,
        truncated,
        categories,
        candidates,
        skipped,
        approval_token: minted.approval_token,
        token_id: minted.token_id,
        manifest_sha256: minted.manifest_sha256,
        issued_at_epoch_ms: minted.issued_at_epoch_ms,
        expires_at_epoch_ms: minted.expires_at_epoch_ms,
        profile: Some(profile.as_str().to_string()),
        workspace_root: workspace_root_opt,
        matched_artifacts,
    })
}

fn validate_workspace_root_exists(
    fs_ops: &dyn PlatformFsOps,
    policy: &DenyZonePolicy,
    raw_root: &Path,
) -> Result<PathBuf, StoragePreviewError> {
    // Validate against DenyZonePolicy first so protected roots ($HOME, /, Documents, user deny zones, symlinks)
    // always return DenyZoneViolation (exit 8) rather than InvalidQuery (exit 6).
    let canonical = policy.validate_allowlist_root(raw_root, fs_ops)?;
    if !canonical.exists() {
        return Err(CoreError::InvalidQuery(format!(
            "workspace root '{}' does not exist",
            raw_root.display()
        ))
        .into());
    }
    if !canonical.is_dir() {
        return Err(CoreError::InvalidQuery(format!(
            "workspace root '{}' is not a directory",
            canonical.display()
        ))
        .into());
    }
    Ok(canonical)
}

fn match_bloat_directory(
    fs_ops: &dyn PlatformFsOps,
    profile: BloatProfile,
    dir_path: &Path,
) -> Option<MatchedBloatSpec> {
    let name = dir_path.file_name()?.to_str()?;

    let check_node = matches!(profile, BloatProfile::DevNode | BloatProfile::DevAll);
    let check_rust = matches!(profile, BloatProfile::DevRust | BloatProfile::DevAll);
    let check_python = matches!(profile, BloatProfile::DevPython | BloatProfile::DevAll);

    if check_node && name == "node_modules" {
        return Some(MatchedBloatSpec {
            category: "dev_node",
            artifact_kind: "node_modules",
            verification_marker: None,
        });
    }

    if check_rust && name == "target" {
        let cargo_toml = dir_path.parent()?.join("Cargo.toml");
        if is_verified_regular_file(fs_ops, &cargo_toml) {
            return Some(MatchedBloatSpec {
                category: "dev_rust",
                artifact_kind: "rust_target",
                verification_marker: Some(cargo_toml.to_string_lossy().into_owned()),
            });
        }
    }

    if check_python {
        if name == ".venv" || name == "venv" {
            let pyvenv_cfg = dir_path.join("pyvenv.cfg");
            if is_verified_regular_file(fs_ops, &pyvenv_cfg) {
                return Some(MatchedBloatSpec {
                    category: "dev_python",
                    artifact_kind: "python_virtualenv",
                    verification_marker: Some(pyvenv_cfg.to_string_lossy().into_owned()),
                });
            }
        }
        let kind_opt = match name {
            "__pycache__" => Some("__pycache__"),
            ".pytest_cache" => Some(".pytest_cache"),
            ".mypy_cache" => Some(".mypy_cache"),
            ".ruff_cache" => Some(".ruff_cache"),
            _ => None,
        };
        if let Some(kind) = kind_opt {
            return Some(MatchedBloatSpec {
                category: "dev_python",
                artifact_kind: kind,
                verification_marker: None,
            });
        }
    }

    None
}

fn is_verified_regular_file(fs_ops: &dyn PlatformFsOps, path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    !fs_ops.is_symlink_or_reparse_point(path).unwrap_or(true)
}

#[allow(clippy::too_many_arguments)]
fn collect_artifact_subtree_preview(
    fs_ops: &dyn PlatformFsOps,
    policy: &DenyZonePolicy,
    ws_allow_root: &AllowlistedRoot,
    canonical_ws: &Path,
    artifact_dir: &Path,
    spec: &MatchedBloatSpec,
    now_epoch_ms: u64,
    min_age_ms: u64,
    max_candidates: usize,
    manifest_targets: &mut Vec<ManifestTarget>,
    candidates: &mut Vec<PreviewCandidateEntry>,
    category_rollups: &mut BTreeMap<String, (u32, u64)>,
    skipped: &mut SkippedPreviewCounts,
    art_bytes: &mut u64,
    art_files: &mut u64,
    truncated: &mut bool,
) {
    let root_str = canonical_ws.to_string_lossy().into_owned();
    let mut sub_walker = WalkDir::new(artifact_dir)
        .min_depth(0)
        .follow_links(false)
        .follow_root_links(false)
        .into_iter();

    while let Some(next_item) = sub_walker.next() {
        if manifest_targets.len() >= max_candidates {
            *truncated = true;
            break;
        }
        let entry = match next_item {
            Ok(e) => e,
            Err(err) => {
                if err
                    .io_error()
                    .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied)
                {
                    skipped.permission_denied += 1;
                }
                continue;
            }
        };
        let entry_path = strip_verbatim_prefix(entry.path());
        let is_link = entry.file_type().is_symlink()
            || fs_ops
                .is_symlink_or_reparse_point(&entry_path)
                .unwrap_or(true);
        if is_link {
            skipped.symlink_skipped += 1;
            if entry.file_type().is_dir() {
                sub_walker.skip_current_dir();
            }
            continue;
        }

        if policy
            .validate_target_within_root(&entry_path, canonical_ws)
            .is_err()
        {
            skipped.deny_zone += 1;
            if entry.file_type().is_dir() {
                sub_walker.skip_current_dir();
            }
            continue;
        }

        let meta = match fs::symlink_metadata(&entry_path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                skipped.permission_denied += 1;
                continue;
            }
            Err(_) => continue,
        };

        if !fs_ops.is_candidate_owned_and_eligible(ws_allow_root, &entry_path, &meta) {
            skipped.permission_denied += 1;
            if meta.is_dir() {
                sub_walker.skip_current_dir();
            }
            continue;
        }

        let modified_epoch_ms = meta
            .modified()
            .map(system_time_to_epoch_ms)
            .unwrap_or(now_epoch_ms);

        if meta.is_file() {
            if now_epoch_ms.saturating_sub(modified_epoch_ms) < min_age_ms {
                skipped.in_use_or_recent += 1;
                continue;
            }
            let size_bytes = meta.len();
            *art_bytes = art_bytes.saturating_add(size_bytes);
            *art_files = art_files.saturating_add(1);

            let path_str = entry_path.to_string_lossy().into_owned();
            let reason = format!("verified_{}_file", spec.artifact_kind);

            manifest_targets.push(ManifestTarget {
                path: path_str.clone(),
                allowlist_root: root_str.clone(),
                category: spec.category.to_string(),
                kind: CleanupTargetKind::RegularFile,
                size_bytes,
                modified_epoch_ms,
            });
            candidates.push(PreviewCandidateEntry {
                path: path_str,
                allowlist_root: root_str.clone(),
                category: spec.category.to_string(),
                kind: "regular_file".to_string(),
                size_bytes,
                modified_epoch_ms,
                reason,
            });

            let rollup = category_rollups
                .entry(spec.category.to_string())
                .or_default();
            rollup.0 += 1;
            rollup.1 = rollup.1.saturating_add(size_bytes);
        } else if meta.is_dir() {
            // Directories inside matched bloat artifacts are scheduled as EmptyDirectory;
            // PlatformStorageCleaner deletes RegularFiles first and removes directories deepest-first via fs::remove_dir,
            // gracefully skipping any directory that still holds skipped/recent/truncated children.
            let path_str = entry_path.to_string_lossy().into_owned();
            let reason = format!("verified_{}_dir", spec.artifact_kind);

            manifest_targets.push(ManifestTarget {
                path: path_str.clone(),
                allowlist_root: root_str.clone(),
                category: spec.category.to_string(),
                kind: CleanupTargetKind::EmptyDirectory,
                size_bytes: 0,
                modified_epoch_ms,
            });
            candidates.push(PreviewCandidateEntry {
                path: path_str,
                allowlist_root: root_str.clone(),
                category: spec.category.to_string(),
                kind: "empty_directory".to_string(),
                size_bytes: 0,
                modified_epoch_ms,
                reason,
            });

            let rollup = category_rollups
                .entry(spec.category.to_string())
                .or_default();
            rollup.0 += 1;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_cache_root_interior_preview(
    fs_ops: &dyn PlatformFsOps,
    policy: &DenyZonePolicy,
    allow_root: &AllowlistedRoot,
    canonical_root: &Path,
    spec: &MatchedBloatSpec,
    now_epoch_ms: u64,
    min_age_ms: u64,
    max_candidates: usize,
    manifest_targets: &mut Vec<ManifestTarget>,
    candidates: &mut Vec<PreviewCandidateEntry>,
    category_rollups: &mut BTreeMap<String, (u32, u64)>,
    skipped: &mut SkippedPreviewCounts,
    art_bytes: &mut u64,
    art_files: &mut u64,
    truncated: &mut bool,
) {
    let root_str = canonical_root.to_string_lossy().into_owned();
    let mut sub_walker = WalkDir::new(canonical_root)
        .min_depth(1)
        .follow_links(false)
        .follow_root_links(false)
        .into_iter();

    while let Some(next_item) = sub_walker.next() {
        if manifest_targets.len() >= max_candidates {
            *truncated = true;
            break;
        }
        let entry = match next_item {
            Ok(e) => e,
            Err(err) => {
                if err
                    .io_error()
                    .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied)
                {
                    skipped.permission_denied += 1;
                }
                continue;
            }
        };
        let entry_path = strip_verbatim_prefix(entry.path());
        if paths_equal(&entry_path, canonical_root, fs_ops.case_insensitive_paths()) {
            continue;
        }
        let is_link = entry.file_type().is_symlink()
            || fs_ops
                .is_symlink_or_reparse_point(&entry_path)
                .unwrap_or(true);
        if is_link {
            skipped.symlink_skipped += 1;
            if entry.file_type().is_dir() {
                sub_walker.skip_current_dir();
            }
            continue;
        }
        if policy
            .validate_target_within_root(&entry_path, canonical_root)
            .is_err()
        {
            skipped.deny_zone += 1;
            if entry.file_type().is_dir() {
                sub_walker.skip_current_dir();
            }
            continue;
        }

        let meta = match fs::symlink_metadata(&entry_path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                skipped.permission_denied += 1;
                continue;
            }
            Err(_) => continue,
        };
        if !fs_ops.is_candidate_owned_and_eligible(allow_root, &entry_path, &meta) {
            skipped.permission_denied += 1;
            if meta.is_dir() {
                sub_walker.skip_current_dir();
            }
            continue;
        }

        let modified_epoch_ms = meta
            .modified()
            .map(system_time_to_epoch_ms)
            .unwrap_or(now_epoch_ms);

        if meta.is_file() {
            if now_epoch_ms.saturating_sub(modified_epoch_ms) < min_age_ms {
                skipped.in_use_or_recent += 1;
                continue;
            }
            let size_bytes = meta.len();
            *art_bytes = art_bytes.saturating_add(size_bytes);
            *art_files = art_files.saturating_add(1);

            let path_str = entry_path.to_string_lossy().into_owned();
            manifest_targets.push(ManifestTarget {
                path: path_str.clone(),
                allowlist_root: root_str.clone(),
                category: spec.category.to_string(),
                kind: CleanupTargetKind::RegularFile,
                size_bytes,
                modified_epoch_ms,
            });
            candidates.push(PreviewCandidateEntry {
                path: path_str,
                allowlist_root: root_str.clone(),
                category: spec.category.to_string(),
                kind: "regular_file".to_string(),
                size_bytes,
                modified_epoch_ms,
                reason: "allowlisted_dev_cache_file".to_string(),
            });

            let rollup = category_rollups
                .entry(spec.category.to_string())
                .or_default();
            rollup.0 += 1;
            rollup.1 = rollup.1.saturating_add(size_bytes);
        } else if meta.is_dir() {
            let path_str = entry_path.to_string_lossy().into_owned();
            manifest_targets.push(ManifestTarget {
                path: path_str.clone(),
                allowlist_root: root_str.clone(),
                category: spec.category.to_string(),
                kind: CleanupTargetKind::EmptyDirectory,
                size_bytes: 0,
                modified_epoch_ms,
            });
            candidates.push(PreviewCandidateEntry {
                path: path_str,
                allowlist_root: root_str.clone(),
                category: spec.category.to_string(),
                kind: "empty_directory".to_string(),
                size_bytes: 0,
                modified_epoch_ms,
                reason: "allowlisted_dev_cache_dir".to_string(),
            });

            let rollup = category_rollups
                .entry(spec.category.to_string())
                .or_default();
            rollup.0 += 1;
        }
    }
}

fn analyze_workspace_bloat(
    fs_ops: &dyn PlatformFsOps,
    policy: &DenyZonePolicy,
    profile: BloatProfile,
    canonical_ws: &Path,
    query: &StorageAnalyzeQuery,
) -> Result<StorageAnalyzeReport, StoragePreviewError> {
    let mut total_bytes: u64 = 0;
    let mut total_files: u64 = 0;
    let mut total_directories: u64 = 0;
    let mut total_symlinks_skipped: u64 = 0;
    let mut permission_denied_count: u64 = 0;
    let mut other_error_count: u64 = 0;
    let mut visited_entries: u32 = 0;
    let mut hit_max_entries = false;
    let mut hit_max_depth = false;

    let mut matched_artifacts: Vec<BloatArtifactEntry> = Vec::new();
    let mut largest_directories: Vec<DirectoryUsageEntry> = Vec::new();
    let mut file_entries: Vec<(u64, String)> = Vec::new();

    let mut outer = WalkDir::new(canonical_ws)
        .min_depth(1)
        .max_depth(query.max_depth as usize)
        .follow_links(false)
        .follow_root_links(false)
        .into_iter();

    while let Some(next_item) = outer.next() {
        if visited_entries >= query.max_entries {
            hit_max_entries = true;
            break;
        }
        let entry = match next_item {
            Ok(e) => e,
            Err(err) => {
                if err
                    .io_error()
                    .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied)
                {
                    permission_denied_count += 1;
                } else {
                    other_error_count += 1;
                }
                continue;
            }
        };
        visited_entries += 1;
        let entry_path = strip_verbatim_prefix(entry.path());

        let is_link = entry.file_type().is_symlink()
            || fs_ops
                .is_symlink_or_reparse_point(&entry_path)
                .unwrap_or(true);
        if is_link {
            total_symlinks_skipped += 1;
            if entry.file_type().is_dir() {
                outer.skip_current_dir();
            }
            continue;
        }

        if policy
            .validate_target_within_root(&entry_path, canonical_ws)
            .is_err()
        {
            if entry.file_type().is_dir() {
                outer.skip_current_dir();
            }
            continue;
        }

        if !entry.file_type().is_dir() {
            continue;
        }

        if let Some(spec) = match_bloat_directory(fs_ops, profile, &entry_path) {
            outer.skip_current_dir();
            let (art_bytes, art_files, art_dirs) = sum_artifact_tree_readonly(
                fs_ops,
                policy,
                canonical_ws,
                &entry_path,
                query.max_entries,
                &mut visited_entries,
                &mut total_symlinks_skipped,
                &mut permission_denied_count,
                &mut other_error_count,
                &mut file_entries,
                &mut hit_max_entries,
            );
            total_bytes = total_bytes.saturating_add(art_bytes);
            total_files = total_files.saturating_add(art_files);
            total_directories = total_directories.saturating_add(art_dirs);

            let path_str = entry_path.to_string_lossy().into_owned();
            matched_artifacts.push(BloatArtifactEntry {
                path: path_str.clone(),
                category: spec.category.to_string(),
                artifact_kind: spec.artifact_kind.to_string(),
                verification_marker: spec.verification_marker,
                size_bytes: art_bytes,
                file_count: art_files,
            });
            largest_directories.push(DirectoryUsageEntry {
                path: path_str,
                size_bytes: art_bytes,
                file_count: art_files,
            });
        } else if entry.depth() == query.max_depth as usize
            && fs::read_dir(&entry_path)
                .ok()
                .and_then(|mut it| it.next())
                .is_some()
        {
            hit_max_depth = true;
        }
    }

    finish_bloat_analyze_report(
        canonical_ws.to_string_lossy().into_owned(),
        profile,
        total_bytes,
        total_files,
        total_directories,
        total_symlinks_skipped,
        permission_denied_count,
        other_error_count,
        hit_max_entries,
        hit_max_depth,
        query.top_n,
        matched_artifacts,
        largest_directories,
        file_entries,
    )
}

fn analyze_dev_caches_bloat(
    fs_ops: &dyn PlatformFsOps,
    policy: &DenyZonePolicy,
    cache_roots: &[AllowlistedRoot],
    query: &StorageAnalyzeQuery,
) -> Result<StorageAnalyzeReport, StoragePreviewError> {
    let mut total_bytes: u64 = 0;
    let mut total_files: u64 = 0;
    let mut total_directories: u64 = 0;
    let mut total_symlinks_skipped: u64 = 0;
    let mut permission_denied_count: u64 = 0;
    let mut other_error_count: u64 = 0;
    let mut visited_entries: u32 = 0;
    let mut hit_max_entries = false;

    let mut matched_artifacts: Vec<BloatArtifactEntry> = Vec::new();
    let mut largest_directories: Vec<DirectoryUsageEntry> = Vec::new();
    let mut file_entries: Vec<(u64, String)> = Vec::new();

    for root in cache_roots {
        if visited_entries >= query.max_entries {
            hit_max_entries = true;
            break;
        }
        if !root.path.exists() {
            continue;
        }
        let canonical_root = match fs::canonicalize(&root.path) {
            Ok(p) => strip_verbatim_prefix(&p),
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                permission_denied_count += 1;
                continue;
            }
            Err(_) => {
                other_error_count += 1;
                continue;
            }
        };

        let (art_bytes, art_files, art_dirs) = sum_cache_root_readonly(
            fs_ops,
            policy,
            &canonical_root,
            query.max_entries,
            &mut visited_entries,
            &mut total_symlinks_skipped,
            &mut permission_denied_count,
            &mut other_error_count,
            &mut file_entries,
            &mut hit_max_entries,
        );
        if art_files > 0 || art_bytes > 0 {
            total_bytes = total_bytes.saturating_add(art_bytes);
            total_files = total_files.saturating_add(art_files);
            total_directories = total_directories.saturating_add(art_dirs);

            let path_str = canonical_root.to_string_lossy().into_owned();
            matched_artifacts.push(BloatArtifactEntry {
                path: path_str.clone(),
                category: "dev_cache".to_string(),
                artifact_kind: "allowlisted_dev_cache".to_string(),
                verification_marker: None,
                size_bytes: art_bytes,
                file_count: art_files,
            });
            largest_directories.push(DirectoryUsageEntry {
                path: path_str,
                size_bytes: art_bytes,
                file_count: art_files,
            });
        }
    }

    let root_label = if cache_roots.len() == 1 {
        cache_roots[0].path.to_string_lossy().into_owned()
    } else {
        "<allowlisted_dev_caches>".to_string()
    };

    finish_bloat_analyze_report(
        root_label,
        BloatProfile::DevCaches,
        total_bytes,
        total_files,
        total_directories,
        total_symlinks_skipped,
        permission_denied_count,
        other_error_count,
        hit_max_entries,
        false,
        query.top_n,
        matched_artifacts,
        largest_directories,
        file_entries,
    )
}

#[allow(clippy::too_many_arguments)]
fn sum_artifact_tree_readonly(
    fs_ops: &dyn PlatformFsOps,
    policy: &DenyZonePolicy,
    canonical_ws: &Path,
    artifact_dir: &Path,
    max_entries: u32,
    visited_entries: &mut u32,
    total_symlinks_skipped: &mut u64,
    permission_denied_count: &mut u64,
    other_error_count: &mut u64,
    file_entries: &mut Vec<(u64, String)>,
    hit_max_entries: &mut bool,
) -> (u64, u64, u64) {
    let mut bytes: u64 = 0;
    let mut files: u64 = 0;
    let mut dirs: u64 = 0;

    let mut sub = WalkDir::new(artifact_dir)
        .min_depth(0)
        .follow_links(false)
        .follow_root_links(false)
        .into_iter();

    while let Some(next_item) = sub.next() {
        if *visited_entries >= max_entries {
            *hit_max_entries = true;
            break;
        }
        let entry = match next_item {
            Ok(e) => e,
            Err(err) => {
                if err
                    .io_error()
                    .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied)
                {
                    *permission_denied_count += 1;
                } else {
                    *other_error_count += 1;
                }
                continue;
            }
        };
        *visited_entries += 1;
        let path = strip_verbatim_prefix(entry.path());
        let is_link = entry.file_type().is_symlink()
            || fs_ops.is_symlink_or_reparse_point(&path).unwrap_or(true);
        if is_link {
            *total_symlinks_skipped += 1;
            if entry.file_type().is_dir() {
                sub.skip_current_dir();
            }
            continue;
        }
        if policy
            .validate_target_within_root(&path, canonical_ws)
            .is_err()
        {
            if entry.file_type().is_dir() {
                sub.skip_current_dir();
            }
            continue;
        }
        if entry.file_type().is_dir() {
            dirs += 1;
        } else if entry.file_type().is_file() {
            match fs::symlink_metadata(&path) {
                Ok(meta) => {
                    let sz = meta.len();
                    bytes = bytes.saturating_add(sz);
                    files += 1;
                    file_entries.push((sz, path.to_string_lossy().into_owned()));
                }
                Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                    *permission_denied_count += 1;
                }
                Err(_) => {
                    *other_error_count += 1;
                }
            }
        }
    }

    (bytes, files, dirs)
}

#[allow(clippy::too_many_arguments)]
fn sum_cache_root_readonly(
    fs_ops: &dyn PlatformFsOps,
    policy: &DenyZonePolicy,
    canonical_root: &Path,
    max_entries: u32,
    visited_entries: &mut u32,
    total_symlinks_skipped: &mut u64,
    permission_denied_count: &mut u64,
    other_error_count: &mut u64,
    file_entries: &mut Vec<(u64, String)>,
    hit_max_entries: &mut bool,
) -> (u64, u64, u64) {
    let mut bytes: u64 = 0;
    let mut files: u64 = 0;
    let mut dirs: u64 = 0;

    let mut sub = WalkDir::new(canonical_root)
        .min_depth(1)
        .follow_links(false)
        .follow_root_links(false)
        .into_iter();

    while let Some(next_item) = sub.next() {
        if *visited_entries >= max_entries {
            *hit_max_entries = true;
            break;
        }
        let entry = match next_item {
            Ok(e) => e,
            Err(err) => {
                if err
                    .io_error()
                    .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied)
                {
                    *permission_denied_count += 1;
                } else {
                    *other_error_count += 1;
                }
                continue;
            }
        };
        *visited_entries += 1;
        let path = strip_verbatim_prefix(entry.path());
        let is_link = entry.file_type().is_symlink()
            || fs_ops.is_symlink_or_reparse_point(&path).unwrap_or(true);
        if is_link {
            *total_symlinks_skipped += 1;
            if entry.file_type().is_dir() {
                sub.skip_current_dir();
            }
            continue;
        }
        if policy
            .validate_target_within_root(&path, canonical_root)
            .is_err()
        {
            if entry.file_type().is_dir() {
                sub.skip_current_dir();
            }
            continue;
        }
        if entry.file_type().is_dir() {
            dirs += 1;
        } else if entry.file_type().is_file() {
            match fs::symlink_metadata(&path) {
                Ok(meta) => {
                    let sz = meta.len();
                    bytes = bytes.saturating_add(sz);
                    files += 1;
                    file_entries.push((sz, path.to_string_lossy().into_owned()));
                }
                Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                    *permission_denied_count += 1;
                }
                Err(_) => {
                    *other_error_count += 1;
                }
            }
        }
    }

    (bytes, files, dirs)
}

#[allow(clippy::too_many_arguments)]
fn finish_bloat_analyze_report(
    root_path: String,
    profile: BloatProfile,
    total_bytes: u64,
    total_files: u64,
    total_directories: u64,
    total_symlinks_skipped: u64,
    permission_denied_count: u64,
    other_error_count: u64,
    hit_max_entries: bool,
    hit_max_depth: bool,
    top_n: u32,
    mut matched_artifacts: Vec<BloatArtifactEntry>,
    mut largest_directories: Vec<DirectoryUsageEntry>,
    mut file_entries: Vec<(u64, String)>,
) -> Result<StorageAnalyzeReport, StoragePreviewError> {
    matched_artifacts.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    largest_directories.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    largest_directories.truncate(top_n as usize);

    file_entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    file_entries.truncate(top_n as usize);
    let largest_files = file_entries
        .into_iter()
        .map(|(size_bytes, path)| FileUsageEntry { path, size_bytes })
        .collect();

    let mut truncation_reasons = Vec::new();
    if hit_max_entries {
        truncation_reasons.push("max_entries_reached".to_string());
    }
    if hit_max_depth {
        truncation_reasons.push("max_depth_reached".to_string());
    }
    let truncated = !truncation_reasons.is_empty();

    Ok(StorageAnalyzeReport {
        root_path,
        total_bytes,
        total_files,
        total_directories,
        total_symlinks_skipped,
        permission_denied_count,
        other_error_count,
        truncated,
        truncation_reasons,
        largest_directories,
        largest_files,
        profile: Some(profile.as_str().to_string()),
        matched_artifacts,
    })
}

impl From<StoragePreviewError> for CoreError {
    fn from(err: StoragePreviewError) -> Self {
        match err {
            StoragePreviewError::Core(c) => c,
            StoragePreviewError::Guard(GuardError::DenyZoneViolation(m))
            | StoragePreviewError::Guard(GuardError::PolicyDenied(m)) => Self::ProviderFailure(m),
            StoragePreviewError::Guard(g) => Self::from(g),
        }
    }
}

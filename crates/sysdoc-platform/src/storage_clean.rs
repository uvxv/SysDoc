//! Allowlisted storage cleanup preview discovery and TOCTOU-safe deletion mutator.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path};

use sysdoc_core::{
    validate_storage_preview_query, CategoryPreviewSummary, CoreError, PreviewCandidateEntry,
    SkippedPreviewCounts, StoragePreviewQuery, StoragePreviewReport,
};
use sysdoc_guard::{
    current_epoch_ms, path_has_component_prefix, paths_equal, resolve_active_clean_roots,
    strip_verbatim_prefix, CleanupTargetKind, DenyZonePolicy, GuardEngine, GuardError,
    ManifestTarget, SafeStorageMutator, SkippedMutationItem, StorageCleanupExecution,
    VerifiedExecutionToken,
};
use walkdir::WalkDir;

use crate::keystore_fs::{system_time_to_epoch_ms, PlatformFsOps};

/// Error returned by `preview_storage_cleanup`, preserving guard vs. core error codes.
#[derive(Debug)]
pub enum StoragePreviewError {
    Core(CoreError),
    Guard(GuardError),
}

impl From<CoreError> for StoragePreviewError {
    fn from(err: CoreError) -> Self {
        Self::Core(err)
    }
}

impl From<GuardError> for StoragePreviewError {
    fn from(err: GuardError) -> Self {
        Self::Guard(err)
    }
}

/// Discovers eligible allowlisted temporary/cache targets and mints a signed preview token.
pub fn preview_storage_cleanup(
    fs_ops: &dyn PlatformFsOps,
    engine: &GuardEngine<'_>,
    query: &StoragePreviewQuery,
) -> Result<StoragePreviewReport, StoragePreviewError> {
    if query.profile.is_some() {
        return crate::storage_bloat::preview_bloat_cleanup(fs_ops, engine, query);
    }
    validate_storage_preview_query(query)?;

    let policy = engine.deny_zone_policy_strict()?;
    let (active_roots, custom_clean_roots_active) = resolve_active_clean_roots(fs_ops, &policy)?;
    let lock_res = engine.inspect_lock_mode();
    let now_epoch_ms = current_epoch_ms();
    let min_age_ms = query.min_age_seconds.saturating_mul(1000);

    let mut manifest_targets: Vec<ManifestTarget> = Vec::new();
    let mut candidates: Vec<PreviewCandidateEntry> = Vec::new();
    let mut skipped = SkippedPreviewCounts::default();
    let mut category_rollups: BTreeMap<String, (u32, u64)> = BTreeMap::new();
    let mut truncated = false;

    for root in &active_roots {
        if let Some(filter_cats) = &query.categories {
            if !filter_cats.iter().any(|c| c == &root.category) {
                continue;
            }
        }
        category_rollups.entry(root.category.clone()).or_default();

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

        let mut walker = WalkDir::new(&canonical_root)
            .min_depth(1)
            .follow_links(false)
            .follow_root_links(false)
            .into_iter();

        while let Some(next_item) = walker.next() {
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

            if paths_equal(
                &entry_path,
                &canonical_root,
                fs_ops.case_insensitive_paths(),
            ) {
                continue;
            }

            let is_link = entry.file_type().is_symlink()
                || fs_ops
                    .is_symlink_or_reparse_point(&entry_path)
                    .unwrap_or(true);
            if is_link {
                skipped.symlink_skipped += 1;
                if entry.file_type().is_dir() {
                    walker.skip_current_dir();
                }
                continue;
            }

            if policy
                .validate_target_within_root(&entry_path, &canonical_root)
                .is_err()
            {
                skipped.deny_zone += 1;
                if entry.file_type().is_dir() {
                    walker.skip_current_dir();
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

            if !fs_ops.is_candidate_owned_and_eligible(root, &entry_path, &meta) {
                skipped.permission_denied += 1;
                if meta.is_dir() {
                    walker.skip_current_dir();
                }
                continue;
            }

            let modified_epoch_ms = meta
                .modified()
                .map(system_time_to_epoch_ms)
                .unwrap_or(now_epoch_ms);

            if now_epoch_ms.saturating_sub(modified_epoch_ms) < min_age_ms {
                skipped.in_use_or_recent += 1;
                continue;
            }

            if meta.is_file() {
                let size_bytes = meta.len();
                let path_str = entry_path.to_string_lossy().into_owned();
                let root_str = canonical_root.to_string_lossy().into_owned();
                let reason = format!("eligible_allowlisted_{}_file", root.category);

                manifest_targets.push(ManifestTarget {
                    path: path_str.clone(),
                    allowlist_root: root_str.clone(),
                    category: root.category.clone(),
                    kind: CleanupTargetKind::RegularFile,
                    size_bytes,
                    modified_epoch_ms,
                });
                candidates.push(PreviewCandidateEntry {
                    path: path_str,
                    allowlist_root: root_str,
                    category: root.category.clone(),
                    kind: "regular_file".to_string(),
                    size_bytes,
                    modified_epoch_ms,
                    reason,
                });

                let rollup = category_rollups.entry(root.category.clone()).or_default();
                rollup.0 += 1;
                rollup.1 = rollup.1.saturating_add(size_bytes);
            } else if meta.is_dir() && is_directory_empty(&entry_path) {
                let path_str = entry_path.to_string_lossy().into_owned();
                let root_str = canonical_root.to_string_lossy().into_owned();
                let reason = format!("eligible_allowlisted_{}_empty_dir", root.category);

                manifest_targets.push(ManifestTarget {
                    path: path_str.clone(),
                    allowlist_root: root_str.clone(),
                    category: root.category.clone(),
                    kind: CleanupTargetKind::EmptyDirectory,
                    size_bytes: 0,
                    modified_epoch_ms,
                });
                candidates.push(PreviewCandidateEntry {
                    path: path_str,
                    allowlist_root: root_str,
                    category: root.category.clone(),
                    kind: "empty_directory".to_string(),
                    size_bytes: 0,
                    modified_epoch_ms,
                    reason,
                });

                let rollup = category_rollups.entry(root.category.clone()).or_default();
                rollup.0 += 1;
            }
        }

        if truncated {
            break;
        }
    }

    skipped.total_skipped = skipped.permission_denied
        + skipped.symlink_skipped
        + skipped.in_use_or_recent
        + skipped.deny_zone;

    let minted = engine.mint_preview_token(
        "storage.clean",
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
        profile: None,
        workspace_root: None,
        matched_artifacts: Vec::new(),
    })
}

/// Token-consuming `SafeStorageMutator` executing pre-delete TOCTOU checks and post-check verification.
pub struct PlatformStorageCleaner<'a> {
    fs_ops: &'a dyn PlatformFsOps,
}

impl<'a> PlatformStorageCleaner<'a> {
    pub fn new(fs_ops: &'a dyn PlatformFsOps) -> Self {
        Self { fs_ops }
    }
}

impl SafeStorageMutator for PlatformStorageCleaner<'_> {
    fn apply_storage_cleanup(
        &self,
        token: VerifiedExecutionToken,
    ) -> Result<StorageCleanupExecution, GuardError> {
        let policy = DenyZonePolicy::from_context_strict(self.fs_ops)?;
        let case_insensitive = self.fs_ops.case_insensitive_paths();

        let mut files: Vec<&ManifestTarget> = Vec::new();
        let mut dirs: Vec<&ManifestTarget> = Vec::new();
        for target in &token.manifest().targets {
            match target.kind {
                CleanupTargetKind::RegularFile => files.push(target),
                CleanupTargetKind::EmptyDirectory => dirs.push(target),
            }
        }

        // Delete regular files first, then empty directories deepest-first.
        dirs.sort_by(|a, b| {
            let depth_a = Path::new(&a.path).components().count();
            let depth_b = Path::new(&b.path).components().count();
            depth_b
                .cmp(&depth_a)
                .then_with(|| b.path.len().cmp(&a.path.len()))
                .then_with(|| a.path.cmp(&b.path))
        });

        let mut targets_attempted: u32 = 0;
        let mut targets_deleted: u32 = 0;
        let mut skipped_items: Vec<SkippedMutationItem> = Vec::new();
        let mut bytes_reclaimed: u64 = 0;
        let mut post_check_verified = true;

        for target in files.into_iter().chain(dirs) {
            targets_attempted += 1;
            match self.revalidate_and_delete_target(target, &policy, case_insensitive) {
                Ok(reclaimed) => {
                    targets_deleted += 1;
                    bytes_reclaimed = bytes_reclaimed.saturating_add(reclaimed);
                }
                Err(skip_reason) => {
                    if skip_reason == "post_check_still_exists" {
                        post_check_verified = false;
                    }
                    skipped_items.push(SkippedMutationItem {
                        path: target.path.clone(),
                        reason: skip_reason,
                    });
                }
            }
        }

        let targets_skipped = skipped_items.len() as u32;
        Ok(StorageCleanupExecution {
            targets_attempted,
            targets_deleted,
            targets_skipped,
            bytes_reclaimed,
            post_check_verified,
            skipped_items,
        })
    }
}

impl PlatformStorageCleaner<'_> {
    fn revalidate_and_delete_target(
        &self,
        target: &ManifestTarget,
        policy: &DenyZonePolicy,
        case_insensitive: bool,
    ) -> Result<u64, String> {
        let root_path = strip_verbatim_prefix(Path::new(&target.allowlist_root));
        let target_path = strip_verbatim_prefix(Path::new(&target.path));

        if paths_equal(&target_path, &root_path, case_insensitive) {
            return Err("allowlist_root_protected".to_string());
        }

        if policy
            .validate_target_within_root(&target_path, &root_path)
            .is_err()
        {
            return Err("deny_zone_violation".to_string());
        }

        // Verify allowlist_root itself is intact and not swapped into a symlink/junction.
        match self.fs_ops.is_symlink_or_reparse_point(&root_path) {
            Ok(true) => return Err("allowlist_root_is_symlink_or_reparse".to_string()),
            Ok(false) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err("already_absent".to_string())
            }
            Err(_) => return Err("root_revalidation_failed".to_string()),
        }

        // Walk every path component from root_path -> target_path to defeat intermediate symlink/junction swaps.
        let relative = target_path
            .strip_prefix(&root_path)
            .map_err(|_| "escaped_allowlist_root".to_string())?;
        let mut cursor = root_path.clone();
        for comp in relative.components() {
            match comp {
                Component::Normal(seg) => cursor.push(seg),
                _ => return Err("unsafe_path_component".to_string()),
            }
            match self.fs_ops.is_symlink_or_reparse_point(&cursor) {
                Ok(true) => return Err("symlink_or_reparse_point_detected".to_string()),
                Ok(false) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    return Err("already_absent".to_string());
                }
                Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                    return Err("permission_denied".to_string());
                }
                Err(_) => return Err("toctou_revalidation_failed".to_string()),
            }
        }

        let canonical_root = fs::canonicalize(&root_path)
            .map(|p| strip_verbatim_prefix(&p))
            .map_err(|_| "root_canonicalize_failed".to_string())?;
        let parent_dir = target_path
            .parent()
            .ok_or_else(|| "missing_parent_dir".to_string())?;
        let canonical_parent = fs::canonicalize(parent_dir)
            .map(|p| strip_verbatim_prefix(&p))
            .map_err(|_| "parent_canonicalize_failed".to_string())?;

        if !path_has_component_prefix(&canonical_parent, &canonical_root, case_insensitive) {
            return Err("escaped_allowlist_root".to_string());
        }
        if policy.validate_not_in_deny_zone(&canonical_parent).is_err() {
            return Err("deny_zone_violation".to_string());
        }

        let meta = match fs::symlink_metadata(&target_path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err("already_absent".to_string());
            }
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                return Err("permission_denied".to_string());
            }
            Err(_) => return Err("metadata_read_failed".to_string()),
        };

        let reclaimed = match target.kind {
            CleanupTargetKind::RegularFile => {
                if !meta.file_type().is_file() {
                    return Err("target_type_changed".to_string());
                }
                let actual_modified = meta.modified().map(system_time_to_epoch_ms).unwrap_or(0);
                if meta.len() != target.size_bytes || actual_modified != target.modified_epoch_ms {
                    return Err("file_modified_since_preview".to_string());
                }
                match fs::remove_file(&target_path) {
                    Ok(()) => target.size_bytes,
                    Err(err) if err.kind() == ErrorKind::NotFound => {
                        return Err("already_absent".to_string());
                    }
                    Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                        return Err("locked_or_permission_denied".to_string());
                    }
                    Err(_) => return Err("delete_failed_in_use".to_string()),
                }
            }
            CleanupTargetKind::EmptyDirectory => {
                if !meta.file_type().is_dir() {
                    return Err("target_type_changed".to_string());
                }
                match fs::remove_dir(&target_path) {
                    Ok(()) => 0,
                    Err(err) if err.kind() == ErrorKind::NotFound => {
                        return Err("already_absent".to_string());
                    }
                    Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                        return Err("locked_or_permission_denied".to_string());
                    }
                    Err(_) => return Err("directory_not_empty_or_in_use".to_string()),
                }
            }
        };

        // Post-check verification: deleted path must no longer exist.
        match fs::symlink_metadata(&target_path) {
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(reclaimed),
            _ => Err("post_check_still_exists".to_string()),
        }
    }
}

fn is_directory_empty(dir: &Path) -> bool {
    fs::read_dir(dir)
        .ok()
        .and_then(|mut it| it.next())
        .is_none()
}

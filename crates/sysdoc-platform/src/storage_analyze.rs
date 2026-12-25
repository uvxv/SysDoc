//! Read-only bounded storage analyzer using `walkdir` with `follow_links(false)`.

use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use sysdoc_core::{
    validate_storage_analyze_query, CoreError, DirectoryUsageEntry, FileUsageEntry,
    StorageAnalyzeQuery, StorageAnalyzeReport,
};
use sysdoc_guard::strip_verbatim_prefix;
use walkdir::WalkDir;

use crate::keystore_fs::PlatformFsOps;

#[derive(Default)]
struct DirAccumulator {
    size_bytes: u64,
    file_count: u64,
}

/// Performs a bounded, strictly read-only disk usage scan under `query.path` (or user home).
pub fn analyze_storage_with_ops(
    fs_ops: &dyn PlatformFsOps,
    query: &StorageAnalyzeQuery,
) -> Result<StorageAnalyzeReport, CoreError> {
    if query.profile.is_some() {
        return crate::storage_bloat::analyze_bloat_profile(fs_ops, query).map_err(CoreError::from);
    }
    validate_storage_analyze_query(query)?;

    let target_raw = match &query.path {
        Some(p) => PathBuf::from(p),
        None => fs_ops.user_home_dir().ok_or_else(|| {
            CoreError::ProviderFailure("unable to determine user home directory".to_string())
        })?,
    };

    if !target_raw.exists() {
        return Err(CoreError::InvalidQuery(format!(
            "target path '{}' does not exist",
            target_raw.display()
        )));
    }

    let is_root_link = fs_ops
        .is_symlink_or_reparse_point(&target_raw)
        .map_err(|err| {
            CoreError::InvalidQuery(format!(
                "failed to inspect target path '{}': {err}",
                target_raw.display()
            ))
        })?;
    if is_root_link {
        return Err(CoreError::InvalidQuery(format!(
            "target path '{}' is a symlink or reparse point",
            target_raw.display()
        )));
    }

    let root_canonical = fs::canonicalize(&target_raw)
        .map(|p| strip_verbatim_prefix(&p))
        .map_err(|err| {
            CoreError::InvalidQuery(format!(
                "failed to resolve target path '{}': {err}",
                target_raw.display()
            ))
        })?;

    if !root_canonical.is_dir() {
        return Err(CoreError::InvalidQuery(format!(
            "target path '{}' is not a directory",
            root_canonical.display()
        )));
    }

    let mut total_bytes: u64 = 0;
    let mut total_files: u64 = 0;
    let mut total_directories: u64 = 0;
    let mut total_symlinks_skipped: u64 = 0;
    let mut permission_denied_count: u64 = 0;
    let mut other_error_count: u64 = 0;
    let mut truncated = false;
    let mut hit_max_entries = false;
    let mut hit_max_depth = false;
    let mut visited_entries: u32 = 0;

    let mut dir_totals: HashMap<PathBuf, DirAccumulator> = HashMap::new();
    let mut file_entries: Vec<(u64, String)> = Vec::new();

    let mut walker = WalkDir::new(&root_canonical)
        .follow_links(false)
        .follow_root_links(false)
        .max_depth(query.max_depth as usize)
        .into_iter();

    while let Some(next_item) = walker.next() {
        if visited_entries >= query.max_entries {
            truncated = true;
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
        let path = strip_verbatim_prefix(entry.path());

        if entry.depth() > 0 {
            let is_link = entry.file_type().is_symlink()
                || fs_ops.is_symlink_or_reparse_point(&path).unwrap_or(false);
            if is_link {
                total_symlinks_skipped += 1;
                if entry.file_type().is_dir() {
                    walker.skip_current_dir();
                }
                continue;
            }
        }

        if entry.file_type().is_dir() {
            if entry.depth() > 0 {
                total_directories += 1;
                dir_totals.entry(path.clone()).or_default();
                if entry.depth() == query.max_depth as usize && dir_has_children(&path) {
                    truncated = true;
                    hit_max_depth = true;
                }
            }
            continue;
        }

        if entry.file_type().is_file() {
            let size = match fs::symlink_metadata(&path) {
                Ok(meta) => meta.len(),
                Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                    permission_denied_count += 1;
                    continue;
                }
                Err(_) => {
                    other_error_count += 1;
                    continue;
                }
            };

            total_files += 1;
            total_bytes = total_bytes.saturating_add(size);

            file_entries.push((size, path.to_string_lossy().into_owned()));

            let mut cur = path.parent();
            while let Some(ancestor) = cur {
                if ancestor == root_canonical {
                    break;
                }
                if !ancestor.starts_with(&root_canonical) {
                    break;
                }
                let acc = dir_totals.entry(ancestor.to_path_buf()).or_default();
                acc.size_bytes = acc.size_bytes.saturating_add(size);
                acc.file_count = acc.file_count.saturating_add(1);
                cur = ancestor.parent();
            }
        }
    }

    let mut largest_directories: Vec<DirectoryUsageEntry> = dir_totals
        .into_iter()
        .map(|(p, acc)| DirectoryUsageEntry {
            path: p.to_string_lossy().into_owned(),
            size_bytes: acc.size_bytes,
            file_count: acc.file_count,
        })
        .collect();
    largest_directories.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    largest_directories.truncate(query.top_n as usize);

    file_entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    file_entries.truncate(query.top_n as usize);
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

    Ok(StorageAnalyzeReport {
        root_path: root_canonical.to_string_lossy().into_owned(),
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
        profile: None,
        matched_artifacts: Vec::new(),
    })
}

fn dir_has_children(dir: &Path) -> bool {
    fs::read_dir(dir)
        .ok()
        .and_then(|mut it| it.next())
        .is_some()
}

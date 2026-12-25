//! Read-only bounded directory tree analyzer (`storage.tree`) with opt-in 3-stage SHA-256 duplicate finder.
//!
//! Enforces `follow_links(false)`, skips symlinks and Windows NTFS reparse points/junctions,
//! tolerates permission-denied subdirectories, sets `truncated = true` (`"max_depth_reached"` /
//! `"max_entries_reached"`), and never mutates, deletes, or moves any file.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use sysdoc_core::{
    validate_storage_tree_query, CoreError, DirectoryUsageEntry, DuplicateFileGroup,
    FileUsageEntry, StorageTreeNode, StorageTreeQuery, StorageTreeReport,
};
use sysdoc_guard::strip_verbatim_prefix;
use walkdir::WalkDir;

use crate::keystore_fs::PlatformFsOps;

/// Partial hash window size (`4 KiB` header + `4 KiB` tail).
const PARTIAL_HASH_CHUNK_BYTES: usize = 4096;

/// Files `<= 8 KiB` are hashed completely in Stage 2 without opening them a second time.
const FULL_IN_STAGE2_THRESHOLD_BYTES: u64 = (PARTIAL_HASH_CHUNK_BYTES as u64) * 2;

/// Streaming buffer size (`64 KiB`) for Stage 3 full SHA-256 hashing.
const STREAM_HASH_BUFFER_BYTES: usize = 65_536;

/// Hard cap on duplicate candidate files tracked in memory during a single tree walk.
const MAX_DUPLICATE_CANDIDATE_FILES: usize = 50_000;

/// Hard cap (`2 GiB`) on total streaming bytes read during duplicate hashing in a single request.
const MAX_DUPLICATE_HASH_BYTES_BUDGET: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Default)]
struct DirNodeStats {
    depth: u32,
    size_bytes: u64,
    file_count: u64,
    dir_count: u64,
    child_dirs: Vec<PathBuf>,
}

/// Executes a bounded, strictly read-only `storage.tree` analysis over `query.path` (or user home).
pub fn analyze_storage_tree_with_ops(
    fs_ops: &dyn PlatformFsOps,
    query: &StorageTreeQuery,
) -> Result<StorageTreeReport, CoreError> {
    validate_storage_tree_query(query)?;

    let target_raw = match &query.path {
        Some(p) => trim_trailing_non_root_separators(Path::new(p.trim())),
        None => fs_ops.user_home_dir().ok_or_else(|| {
            CoreError::ProviderFailure("unable to determine user home directory".to_string())
        })?,
    };

    // Inspect the leaf target via `symlink_metadata` BEFORE `canonicalize` so a leaf symlink/junction
    // is rejected, while OS-level ancestor symlinks (such as macOS `/var -> /private/var`) remain valid.
    let leaf_meta = fs::symlink_metadata(&target_raw).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            CoreError::InvalidQuery(format!(
                "target path '{}' does not exist",
                target_raw.display()
            ))
        } else {
            CoreError::InvalidQuery(format!(
                "failed to inspect target path '{}': {err}",
                target_raw.display()
            ))
        }
    })?;

    let is_root_link = leaf_meta.file_type().is_symlink()
        || fs_ops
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

    if !leaf_meta.is_dir() {
        return Err(CoreError::InvalidQuery(format!(
            "target path '{}' is not a directory",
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

    let mut walked_entries: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut total_files: u64 = 0;
    let mut total_directories: u64 = 0;
    let mut skipped_symlinks: u64 = 0;
    let mut skipped_permission_denied: u64 = 0;
    let mut other_error_count: u64 = 0;
    let mut truncated = false;
    let mut max_entries_reached = false;
    let mut hit_max_depth = false;
    let mut hit_dup_candidate_cap = false;

    let mut dir_nodes: HashMap<PathBuf, DirNodeStats> = HashMap::new();
    dir_nodes.insert(
        root_canonical.clone(),
        DirNodeStats {
            depth: 0,
            ..DirNodeStats::default()
        },
    );

    let mut file_entries: Vec<(u64, String)> = Vec::new();
    let mut dup_size_buckets: BTreeMap<u64, Vec<PathBuf>> = BTreeMap::new();
    let mut dup_candidate_count: usize = 0;

    let mut walker = WalkDir::new(&root_canonical)
        .follow_links(false)
        .follow_root_links(false)
        .max_depth(query.max_depth as usize)
        .into_iter();

    while let Some(next_item) = walker.next() {
        if walked_entries >= u64::from(query.max_entries) {
            truncated = true;
            max_entries_reached = true;
            break;
        }

        let entry = match next_item {
            Ok(e) => e,
            Err(err) => {
                if err
                    .io_error()
                    .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied)
                {
                    skipped_permission_denied += 1;
                } else {
                    other_error_count += 1;
                }
                continue;
            }
        };

        walked_entries += 1;
        let path = strip_verbatim_prefix(entry.path());

        if entry.depth() > 0 {
            let is_link = entry.file_type().is_symlink()
                || fs_ops.is_symlink_or_reparse_point(&path).unwrap_or(false);
            if is_link {
                skipped_symlinks += 1;
                if entry.file_type().is_dir() {
                    walker.skip_current_dir();
                }
                continue;
            }
        }

        if entry.file_type().is_dir() {
            if entry.depth() > 0 {
                total_directories += 1;
                let depth_u32 = entry.depth() as u32;
                dir_nodes
                    .entry(path.clone())
                    .or_insert_with(|| DirNodeStats {
                        depth: depth_u32,
                        ..DirNodeStats::default()
                    });

                if let Some(parent) = path.parent() {
                    if let Some(parent_stats) = dir_nodes.get_mut(parent) {
                        parent_stats.child_dirs.push(path.clone());
                    }
                }

                let mut cur = path.parent();
                while let Some(ancestor) = cur {
                    if !ancestor.starts_with(&root_canonical) {
                        break;
                    }
                    if let Some(acc) = dir_nodes.get_mut(ancestor) {
                        acc.dir_count = acc.dir_count.saturating_add(1);
                    }
                    if ancestor == root_canonical {
                        break;
                    }
                    cur = ancestor.parent();
                }

                if entry.depth() == query.max_depth as usize
                    && dir_has_unexplored_entries(&path, &mut skipped_permission_denied)
                {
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
                    skipped_permission_denied += 1;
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

            if query.find_duplicates && size >= query.min_duplicate_bytes {
                if dup_candidate_count < MAX_DUPLICATE_CANDIDATE_FILES {
                    dup_size_buckets.entry(size).or_default().push(path.clone());
                    dup_candidate_count += 1;
                } else {
                    truncated = true;
                    hit_dup_candidate_cap = true;
                }
            }

            let mut cur = path.parent();
            while let Some(ancestor) = cur {
                if !ancestor.starts_with(&root_canonical) {
                    break;
                }
                if let Some(acc) = dir_nodes.get_mut(ancestor) {
                    acc.size_bytes = acc.size_bytes.saturating_add(size);
                    acc.file_count = acc.file_count.saturating_add(1);
                }
                if ancestor == root_canonical {
                    break;
                }
                cur = ancestor.parent();
            }
        }
    }

    let tree = build_tree_node(
        &root_canonical,
        &root_canonical,
        &dir_nodes,
        query.top_dirs as usize,
    );

    let mut top_directories: Vec<DirectoryUsageEntry> = dir_nodes
        .into_iter()
        .filter(|(p, _)| p != &root_canonical)
        .map(|(p, stats)| DirectoryUsageEntry {
            path: p.to_string_lossy().into_owned(),
            size_bytes: stats.size_bytes,
            file_count: stats.file_count,
        })
        .collect();
    top_directories.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    top_directories.truncate(query.top_dirs as usize);

    file_entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    file_entries.truncate(query.top_files as usize);
    let top_files = file_entries
        .into_iter()
        .map(|(size_bytes, path)| FileUsageEntry { path, size_bytes })
        .collect();

    let (
        duplicate_groups,
        total_duplicate_reclaimable_bytes,
        duplicate_hash_errors,
        hit_dup_budget,
    ) = if query.find_duplicates {
        find_duplicates_three_stage(fs_ops, dup_size_buckets, query.max_duplicate_groups)
    } else {
        (Vec::new(), 0, 0, false)
    };
    if hit_dup_budget {
        truncated = true;
    }

    let mut truncation_reasons = Vec::new();
    if max_entries_reached {
        truncation_reasons.push("max_entries_reached".to_string());
    }
    if hit_max_depth {
        truncation_reasons.push("max_depth_reached".to_string());
    }
    if hit_dup_candidate_cap {
        truncation_reasons.push("duplicate_candidate_cap_reached".to_string());
    }
    if hit_dup_budget {
        truncation_reasons.push("duplicate_hash_budget_reached".to_string());
    }

    Ok(StorageTreeReport {
        root_path: root_canonical.to_string_lossy().into_owned(),
        max_depth: query.max_depth,
        walked_entries,
        total_bytes,
        total_files,
        total_directories,
        skipped_symlinks,
        skipped_permission_denied,
        other_error_count,
        truncated,
        max_entries_reached,
        truncation_reasons,
        tree,
        top_directories,
        top_files,
        duplicate_scan_enabled: query.find_duplicates,
        total_duplicate_reclaimable_bytes,
        duplicate_hash_errors,
        duplicate_groups,
    })
}

fn trim_trailing_non_root_separators(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return path.to_path_buf();
    }
    // Preserve Windows drive root `C:\` instead of turning it into drive-relative `C:`.
    if trimmed.len() == 2 && trimmed.as_bytes()[1] == b':' {
        return PathBuf::from(format!("{trimmed}\\"));
    }
    PathBuf::from(trimmed)
}

fn dir_has_unexplored_entries(dir: &Path, permission_denied_count: &mut u64) -> bool {
    match fs::read_dir(dir) {
        Ok(mut it) => it.next().is_some(),
        Err(err) => {
            if err.kind() == ErrorKind::PermissionDenied {
                *permission_denied_count += 1;
            }
            false
        }
    }
}

fn build_tree_node(
    dir_path: &Path,
    root_canonical: &Path,
    dir_nodes: &HashMap<PathBuf, DirNodeStats>,
    max_children_per_node: usize,
) -> StorageTreeNode {
    let stats = dir_nodes.get(dir_path);
    let depth = stats.map_or(0, |s| s.depth);
    let size_bytes = stats.map_or(0, |s| s.size_bytes);
    let file_count = stats.map_or(0, |s| s.file_count);
    let dir_count = stats.map_or(0, |s| s.dir_count);

    let name = if dir_path == root_canonical {
        dir_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| dir_path.to_string_lossy().into_owned())
    } else {
        dir_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    };

    let mut children: Vec<StorageTreeNode> = stats
        .map(|s| {
            s.child_dirs
                .iter()
                .map(|child| {
                    build_tree_node(child, root_canonical, dir_nodes, max_children_per_node)
                })
                .collect()
        })
        .unwrap_or_default();

    children.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.name.cmp(&b.name))
    });
    children.truncate(max_children_per_node);

    StorageTreeNode {
        name,
        path: dir_path.to_string_lossy().into_owned(),
        depth,
        size_bytes,
        file_count,
        dir_count,
        children,
    }
}

/// 3-stage read-only duplicate detection:
/// Stage 1: Exact file byte-size grouping (iterated largest-first).
/// Stage 2: Partial 4 KiB header + 4 KiB tail SHA-256 (or single-pass full SHA-256 if `<= 8 KiB`).
/// Stage 3: Full streaming 64 KiB SHA-256 only for colliding partial hashes.
fn find_duplicates_three_stage(
    fs_ops: &dyn PlatformFsOps,
    size_buckets: BTreeMap<u64, Vec<PathBuf>>,
    max_groups: u32,
) -> (Vec<DuplicateFileGroup>, u64, u64, bool) {
    let mut groups: Vec<DuplicateFileGroup> = Vec::new();
    let mut hash_errors: u64 = 0;
    let mut bytes_read_total: u64 = 0;
    let mut budget_exceeded = false;

    // Stage 1: Iterate colliding size buckets from largest file size to smallest.
    for (file_size, paths) in size_buckets.into_iter().rev() {
        if paths.len() < 2 {
            continue;
        }
        if bytes_read_total >= MAX_DUPLICATE_HASH_BYTES_BUDGET {
            budget_exceeded = true;
            break;
        }

        if file_size <= FULL_IN_STAGE2_THRESHOLD_BYTES {
            // Single-pass full hash for small files `<= 8 KiB`.
            let mut full_buckets: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for path in paths {
                if bytes_read_total >= MAX_DUPLICATE_HASH_BYTES_BUDGET {
                    budget_exceeded = true;
                    break;
                }
                match compute_full_streaming_sha256(fs_ops, &path, file_size) {
                    Ok((digest, read_bytes)) => {
                        bytes_read_total = bytes_read_total.saturating_add(read_bytes);
                        full_buckets
                            .entry(digest)
                            .or_default()
                            .push(path.to_string_lossy().into_owned());
                    }
                    Err(()) => {
                        hash_errors += 1;
                    }
                }
            }
            collect_verified_groups(file_size, full_buckets, &mut groups);
            continue;
        }

        // Stage 2: Partial header (4 KiB) + tail (4 KiB) SHA-256.
        let mut partial_buckets: BTreeMap<[u8; 32], Vec<PathBuf>> = BTreeMap::new();
        for path in paths {
            if bytes_read_total >= MAX_DUPLICATE_HASH_BYTES_BUDGET {
                budget_exceeded = true;
                break;
            }
            match compute_partial_head_tail_sha256(fs_ops, &path, file_size) {
                Ok((partial_digest, read_bytes)) => {
                    bytes_read_total = bytes_read_total.saturating_add(read_bytes);
                    partial_buckets
                        .entry(partial_digest)
                        .or_default()
                        .push(path);
                }
                Err(()) => {
                    hash_errors += 1;
                }
            }
        }

        // Stage 3: Full streaming SHA-256 only for partial-hash collisions.
        let mut full_buckets: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (_partial, colliding_paths) in partial_buckets {
            if colliding_paths.len() < 2 {
                continue;
            }
            for path in colliding_paths {
                if bytes_read_total >= MAX_DUPLICATE_HASH_BYTES_BUDGET {
                    budget_exceeded = true;
                    break;
                }
                match compute_full_streaming_sha256(fs_ops, &path, file_size) {
                    Ok((digest, read_bytes)) => {
                        bytes_read_total = bytes_read_total.saturating_add(read_bytes);
                        full_buckets
                            .entry(digest)
                            .or_default()
                            .push(path.to_string_lossy().into_owned());
                    }
                    Err(()) => {
                        hash_errors += 1;
                    }
                }
            }
        }

        collect_verified_groups(file_size, full_buckets, &mut groups);
    }

    groups.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| b.file_size_bytes.cmp(&a.file_size_bytes))
            .then_with(|| a.sha256.cmp(&b.sha256))
    });
    groups.truncate(max_groups as usize);

    let total_reclaimable = groups
        .iter()
        .fold(0u64, |acc, g| acc.saturating_add(g.reclaimable_bytes));

    (groups, total_reclaimable, hash_errors, budget_exceeded)
}

fn collect_verified_groups(
    file_size: u64,
    full_buckets: BTreeMap<String, Vec<String>>,
    out: &mut Vec<DuplicateFileGroup>,
) {
    for (sha256, mut paths) in full_buckets {
        if paths.len() < 2 {
            continue;
        }
        paths.sort();
        let reclaimable_bytes = file_size.saturating_mul((paths.len() - 1) as u64);
        out.push(DuplicateFileGroup {
            sha256,
            file_size_bytes: file_size,
            reclaimable_bytes,
            paths,
        });
    }
}

fn verify_regular_non_link_file(
    fs_ops: &dyn PlatformFsOps,
    path: &Path,
    expected_size: u64,
) -> Result<(), ()> {
    if fs_ops.is_symlink_or_reparse_point(path).unwrap_or(true) {
        return Err(());
    }
    let meta = fs::symlink_metadata(path).map_err(|_| ())?;
    if !meta.is_file() || meta.len() != expected_size {
        return Err(());
    }
    Ok(())
}

fn compute_partial_head_tail_sha256(
    fs_ops: &dyn PlatformFsOps,
    path: &Path,
    expected_size: u64,
) -> Result<([u8; 32], u64), ()> {
    verify_regular_non_link_file(fs_ops, path, expected_size)?;
    let mut file = File::open(path).map_err(|_| ())?;
    let mut buf = [0u8; PARTIAL_HASH_CHUNK_BYTES];
    file.read_exact(&mut buf).map_err(|_| ())?;

    let mut hasher = Sha256::new();
    hasher.update(expected_size.to_le_bytes());
    hasher.update(buf);

    let tail_offset = expected_size
        .checked_sub(PARTIAL_HASH_CHUNK_BYTES as u64)
        .ok_or(())?;
    file.seek(SeekFrom::Start(tail_offset)).map_err(|_| ())?;
    file.read_exact(&mut buf).map_err(|_| ())?;
    hasher.update(buf);

    let digest: [u8; 32] = hasher.finalize().into();
    Ok((digest, (PARTIAL_HASH_CHUNK_BYTES as u64) * 2))
}

fn compute_full_streaming_sha256(
    fs_ops: &dyn PlatformFsOps,
    path: &Path,
    expected_size: u64,
) -> Result<(String, u64), ()> {
    verify_regular_non_link_file(fs_ops, path, expected_size)?;
    let mut file = File::open(path).map_err(|_| ())?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; STREAM_HASH_BUFFER_BYTES];
    let mut total_read: u64 = 0;

    loop {
        let n = file.read(&mut buf).map_err(|_| ())?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > expected_size {
            return Err(());
        }
        hasher.update(&buf[..n]);
    }

    if total_read != expected_size {
        return Err(());
    }

    let raw: [u8; 32] = hasher.finalize().into();
    Ok((encode_hex(&raw), total_read))
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

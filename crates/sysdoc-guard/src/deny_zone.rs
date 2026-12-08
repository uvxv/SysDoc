//! Immutable deny-zone policy, custom clean root guardrails, and path boundary checks.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::GuardError;

/// Environment variable overriding default OS clean allowlist roots (for isolated testing).
pub const ENV_CUSTOM_CLEAN_ROOTS: &str = "SYSDOC_CUSTOM_CLEAN_ROOTS";

/// Cross-platform sensitive filename/directory segments never eligible for cleanup.
pub const PROTECTED_PATH_SEGMENTS: &[&str] = &[
    ".git",
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    "keyrings",
    "keychains",
    ".netrc",
    ".npmrc",
    ".pypirc",
];

/// Cross-platform protected user home subdirectories never eligible for temp/cache cleanup.
pub const PROTECTED_USER_SUBDIRS: &[&str] = &[
    "Documents",
    "Desktop",
    "Pictures",
    "Music",
    "Videos",
    "Downloads",
];

/// Allowlisted root directory scoped to a cleanup category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowlistedRoot {
    pub category: String,
    pub path: PathBuf,
}

/// Summary of active deny-zones returned by `guard.status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DenyZoneSummary {
    pub system_roots: Vec<String>,
    pub protected_user_dirs: Vec<String>,
    pub protected_patterns: Vec<String>,
}

/// OS-specific paths and symlink/reparse checks injected from `sysdoc-platform`.
pub trait PlatformGuardContext: Send + Sync {
    /// Returns the active guard state directory (`SYSDOC_DATA_DIR` or user-scoped OS path).
    fn guard_data_dir(&self) -> PathBuf;

    /// Returns the active user's home directory, if known.
    fn user_home_dir(&self) -> Option<PathBuf>;

    /// Returns OS-protected system roots (e.g., `C:\Windows`, `/etc`, `/System`).
    fn os_system_deny_roots(&self) -> Vec<PathBuf>;

    /// Returns explicit OS-specific temp/cache allowlist roots.
    fn default_clean_allowlist_roots(&self) -> Vec<AllowlistedRoot>;

    /// Whether component matching should fold ASCII/Unicode case (true on Windows/macOS).
    fn case_insensitive_paths(&self) -> bool;

    /// Returns true if `path` is a symlink or OS reparse point (junction/mount point) without following it.
    fn is_symlink_or_reparse_point(&self, path: &Path) -> Result<bool, std::io::Error>;
}

/// Enforces immutable deny-zones and strict allowlist containment.
#[derive(Debug, Clone)]
pub struct DenyZonePolicy {
    guard_data_dir: PathBuf,
    user_home_dir: Option<PathBuf>,
    system_deny_roots: Vec<PathBuf>,
    protected_user_paths: Vec<PathBuf>,
    case_insensitive: bool,
}

impl DenyZonePolicy {
    /// Builds a `DenyZonePolicy` from the active OS `PlatformGuardContext`.
    pub fn from_context(ctx: &dyn PlatformGuardContext) -> Self {
        let guard_data_dir = strip_verbatim_prefix(&ctx.guard_data_dir());
        let user_home_dir = ctx.user_home_dir().map(|p| strip_verbatim_prefix(&p));
        let system_deny_roots = ctx
            .os_system_deny_roots()
            .into_iter()
            .map(|p| strip_verbatim_prefix(&p))
            .collect();

        let mut protected_user_paths = Vec::new();
        if let Some(home) = &user_home_dir {
            for sub in PROTECTED_USER_SUBDIRS {
                protected_user_paths.push(home.join(sub));
            }
            for nested in [
                &["Library", "Keychains"][..],
                &["AppData", "Roaming", "Microsoft", "Protect"][..],
                &["AppData", "Roaming", "Microsoft", "Credentials"][..],
                &["AppData", "Local", "Microsoft", "Credentials"][..],
                &["AppData", "Local", "Microsoft", "Vault"][..],
            ] {
                let mut p = home.clone();
                for part in nested {
                    p.push(part);
                }
                protected_user_paths.push(p);
            }
        }

        Self {
            guard_data_dir,
            user_home_dir,
            system_deny_roots,
            protected_user_paths,
            case_insensitive: ctx.case_insensitive_paths(),
        }
    }

    /// Returns a summary suitable for `guard.status`.
    pub fn summary(&self) -> DenyZoneSummary {
        DenyZoneSummary {
            system_roots: self
                .system_deny_roots
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect(),
            protected_user_dirs: PROTECTED_USER_SUBDIRS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            protected_patterns: PROTECTED_PATH_SEGMENTS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        }
    }

    /// Validates an allowlist root (default or custom), rejecting roots, `$HOME`, `guard_data_dir`, and deny-zones.
    pub fn validate_allowlist_root(
        &self,
        raw_root: &Path,
        ctx: &dyn PlatformGuardContext,
    ) -> Result<PathBuf, GuardError> {
        self.check_basic_path_safety(raw_root)?;

        if raw_root.exists() {
            let is_link = ctx.is_symlink_or_reparse_point(raw_root).map_err(|err| {
                GuardError::UnsafeTarget(format!(
                    "failed to inspect allowlist root '{}': {err}",
                    raw_root.display()
                ))
            })?;
            if is_link {
                return Err(GuardError::DenyZoneViolation(format!(
                    "allowlist root '{}' must not be a symlink or reparse point",
                    raw_root.display()
                )));
            }
        }

        let canonical = if raw_root.exists() {
            std::fs::canonicalize(raw_root)
                .map(|p| strip_verbatim_prefix(&p))
                .map_err(|err| {
                    GuardError::UnsafeTarget(format!(
                        "failed to canonicalize allowlist root '{}': {err}",
                        raw_root.display()
                    ))
                })?
        } else {
            strip_verbatim_prefix(raw_root)
        };

        self.check_not_root_or_home_or_deny(&canonical)?;

        if path_has_component_prefix(&self.guard_data_dir, &canonical, self.case_insensitive) {
            return Err(GuardError::DenyZoneViolation(format!(
                "allowlist root '{}' cannot enclose guard data directory '{}'",
                canonical.display(),
                self.guard_data_dir.display()
            )));
        }

        Ok(canonical)
    }

    /// Validates a candidate deletion target against deny-zones and strict containment inside `allowlist_root`.
    pub fn validate_target_within_root(
        &self,
        raw_target: &Path,
        canonical_root: &Path,
    ) -> Result<PathBuf, GuardError> {
        self.check_basic_path_safety(raw_target)?;
        let target = strip_verbatim_prefix(raw_target);
        let root = strip_verbatim_prefix(canonical_root);

        self.check_not_root_or_home_or_deny(&target)?;

        if paths_equal(&target, &root, self.case_insensitive) {
            return Err(GuardError::DenyZoneViolation(format!(
                "allowlist root '{}' itself is never eligible for deletion",
                root.display()
            )));
        }

        if !path_has_component_prefix(&target, &root, self.case_insensitive) {
            return Err(GuardError::DenyZoneViolation(format!(
                "target '{}' is outside allowlist root '{}'",
                target.display(),
                root.display()
            )));
        }

        Ok(target)
    }

    /// Validates any path (e.g. from custom input) against deny-zones without requiring allowlist containment.
    pub fn validate_not_in_deny_zone(&self, raw_path: &Path) -> Result<PathBuf, GuardError> {
        self.check_basic_path_safety(raw_path)?;
        let normalized = strip_verbatim_prefix(raw_path);
        self.check_not_root_or_home_or_deny(&normalized)?;
        Ok(normalized)
    }

    fn check_basic_path_safety(&self, path: &Path) -> Result<(), GuardError> {
        let lossy = path.to_string_lossy();
        if lossy.is_empty() {
            return Err(GuardError::DenyZoneViolation(
                "empty path is not permitted".to_string(),
            ));
        }
        if lossy.contains('\0') {
            return Err(GuardError::DenyZoneViolation(
                "null byte in path is forbidden".to_string(),
            ));
        }
        if !path.is_absolute() {
            return Err(GuardError::DenyZoneViolation(format!(
                "relative path '{}' is forbidden",
                path.display()
            )));
        }
        for comp in path.components() {
            if matches!(comp, Component::ParentDir) {
                return Err(GuardError::DenyZoneViolation(format!(
                    "parent traversal ('..') in '{}' is forbidden",
                    path.display()
                )));
            }
            if let Component::Normal(seg) = comp {
                let seg_lower = seg.to_string_lossy().to_ascii_lowercase();
                if PROTECTED_PATH_SEGMENTS.contains(&seg_lower.as_str()) {
                    return Err(GuardError::DenyZoneViolation(format!(
                        "protected path segment '{seg_lower}' in '{}' is forbidden",
                        path.display()
                    )));
                }
            }
        }
        Ok(())
    }

    fn check_not_root_or_home_or_deny(&self, path: &Path) -> Result<(), GuardError> {
        if is_filesystem_root(path) {
            return Err(GuardError::DenyZoneViolation(format!(
                "filesystem root '{}' is forbidden",
                path.display()
            )));
        }

        if let Some(home) = &self.user_home_dir {
            if paths_equal(path, home, self.case_insensitive) {
                return Err(GuardError::DenyZoneViolation(format!(
                    "user home directory '{}' cannot be targeted directly",
                    path.display()
                )));
            }
        }

        if path_has_component_prefix(path, &self.guard_data_dir, self.case_insensitive) {
            return Err(GuardError::DenyZoneViolation(format!(
                "SysDoc guard directory '{}' is protected",
                path.display()
            )));
        }

        for deny in &self.system_deny_roots {
            if path_has_component_prefix(path, deny, self.case_insensitive) {
                return Err(GuardError::DenyZoneViolation(format!(
                    "path '{}' falls inside protected system deny-zone '{}'",
                    path.display(),
                    deny.display()
                )));
            }
        }

        for user_deny in &self.protected_user_paths {
            if path_has_component_prefix(path, user_deny, self.case_insensitive) {
                return Err(GuardError::DenyZoneViolation(format!(
                    "path '{}' falls inside protected user directory '{}'",
                    path.display(),
                    user_deny.display()
                )));
            }
        }

        Ok(())
    }
}

/// Resolves active clean roots.
///
/// When `SYSDOC_CUSTOM_CLEAN_ROOTS` is set, it **replaces** default OS roots completely
/// and enforces `DenyZonePolicy` on every custom root, returning `(roots, true)`.
pub fn resolve_active_clean_roots(
    ctx: &dyn PlatformGuardContext,
    policy: &DenyZonePolicy,
) -> Result<(Vec<AllowlistedRoot>, bool), GuardError> {
    if let Some(raw_env) = std::env::var_os(ENV_CUSTOM_CLEAN_ROOTS) {
        let parsed_paths: Vec<PathBuf> = std::env::split_paths(&raw_env)
            .filter(|p| !p.as_os_str().is_empty())
            .collect();
        if parsed_paths.is_empty() {
            return Err(GuardError::DenyZoneViolation(format!(
                "{ENV_CUSTOM_CLEAN_ROOTS} is set but contains no valid paths"
            )));
        }
        let mut validated = Vec::with_capacity(parsed_paths.len());
        for raw_root in parsed_paths {
            let canonical = policy.validate_allowlist_root(&raw_root, ctx)?;
            validated.push(AllowlistedRoot {
                category: "user_temp".to_string(),
                path: canonical,
            });
        }
        return Ok((validated, true));
    }

    let mut validated = Vec::new();
    for root in ctx.default_clean_allowlist_roots() {
        if root.path.exists() {
            match policy.validate_allowlist_root(&root.path, ctx) {
                Ok(canonical) => validated.push(AllowlistedRoot {
                    category: root.category,
                    path: canonical,
                }),
                Err(err) => {
                    tracing::warn!(
                        root = %root.path.display(),
                        "skipping default clean root that failed policy validation: {err}"
                    );
                }
            }
        } else {
            validated.push(AllowlistedRoot {
                category: root.category,
                path: strip_verbatim_prefix(&root.path),
            });
        }
    }
    Ok((validated, false))
}

/// Strips Windows `\\?\` / `\\?\UNC\` verbatim path prefixes for reliable component comparisons.
pub fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    path.to_path_buf()
}

/// Returns true if `candidate` equals or is nested under `prefix` by full path components.
pub fn path_has_component_prefix(candidate: &Path, prefix: &Path, case_insensitive: bool) -> bool {
    let cand_parts: Vec<OsString> = normalized_components(candidate, case_insensitive);
    let pref_parts: Vec<OsString> = normalized_components(prefix, case_insensitive);

    if pref_parts.is_empty() || cand_parts.len() < pref_parts.len() {
        return false;
    }
    cand_parts[..pref_parts.len()] == pref_parts[..]
}

/// Returns true if two paths have identical normalized components.
pub fn paths_equal(a: &Path, b: &Path, case_insensitive: bool) -> bool {
    normalized_components(a, case_insensitive) == normalized_components(b, case_insensitive)
}

fn is_filesystem_root(path: &Path) -> bool {
    let has_normal = path.components().any(|c| matches!(c, Component::Normal(_)));
    !has_normal || path.parent().is_none()
}

fn normalized_components(path: &Path, case_insensitive: bool) -> Vec<OsString> {
    let clean = strip_verbatim_prefix(path);
    clean
        .components()
        .filter_map(|comp| match comp {
            Component::CurDir => None,
            Component::Prefix(p) => {
                let s = p.as_os_str().to_string_lossy();
                Some(OsString::from(if case_insensitive {
                    s.to_ascii_lowercase()
                } else {
                    s.into_owned()
                }))
            }
            Component::RootDir => Some(OsString::from("/")),
            Component::ParentDir => Some(OsString::from("..")),
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                Some(OsString::from(if case_insensitive {
                    s.to_lowercase()
                } else {
                    s.into_owned()
                }))
            }
        })
        .collect()
}

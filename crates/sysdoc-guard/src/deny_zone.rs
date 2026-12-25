//! Immutable deny-zone policy, custom clean root guardrails, and path boundary checks.

use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::GuardError;

/// Environment variable overriding default OS clean allowlist roots (for isolated testing).
pub const ENV_CUSTOM_CLEAN_ROOTS: &str = "SYSDOC_CUSTOM_CLEAN_ROOTS";

/// Environment variable isolating Phase 3 startup discovery and user-scoped mutations to a sandbox directory.
pub const ENV_CUSTOM_STARTUP_DIR: &str = "SYSDOC_CUSTOM_STARTUP_DIR";

/// Additive environment variable appending user-defined deny-zone paths on top of embedded rules and `deny_zones.toml`.
pub const ENV_USER_DENY_ZONES: &str = "SYSDOC_USER_DENY_ZONES";

/// Environment variable isolating reversible tuning discovery and mutations to a deterministic sandbox directory.
pub const ENV_CUSTOM_TUNING_DIR: &str = "SYSDOC_CUSTOM_TUNING_DIR";

/// Environment variable isolating cross-OS read-only inventory & posture discovery to a deterministic sandbox directory.
pub const ENV_CUSTOM_INVENTORY_DIR: &str = "SYSDOC_CUSTOM_INVENTORY_DIR";

/// Filename for declarative user-defined deny zones inside `<guard_data_dir>`.
pub const USER_DENY_ZONES_FILENAME: &str = "deny_zones.toml";

/// Hard upper bound (`64 KiB`) on `<guard_data_dir>/deny_zones.toml`.
pub const MAX_USER_DENY_ZONES_BYTES: u64 = 65_536;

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

/// Evaluation status for user-defined deny zones (`deny_zones.toml` + `SYSDOC_USER_DENY_ZONES`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserDenyZonesStatus {
    None,
    Loaded,
    Error,
}

impl UserDenyZonesStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Loaded => "loaded",
            Self::Error => "error",
        }
    }
}

/// Diagnostic summary of user-defined deny zones returned additively by `guard.status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserDenyZonesReport {
    pub file_path: String,
    pub status: UserDenyZonesStatus,
    pub paths: Vec<String>,
    pub error: Option<String>,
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

    /// Returns explicit OS-specific user developer package/IDE cache allowlist roots (`dev-caches`).
    fn default_dev_cache_allowlist_roots(&self) -> Vec<AllowlistedRoot> {
        Vec::new()
    }

    /// Whether component matching should fold ASCII/Unicode case (true on Windows/macOS).
    fn case_insensitive_paths(&self) -> bool;

    /// Returns true if `path` is a symlink or OS reparse point (junction/mount point) without following it.
    fn is_symlink_or_reparse_point(&self, path: &Path) -> Result<bool, std::io::Error>;

    /// Creates `dir` with owner-private permissions (`0700` on Unix).
    fn ensure_private_vault_dir(&self, dir: &Path) -> Result<(), std::io::Error> {
        fs::create_dir_all(dir)
    }

    /// Exclusively opens a new file (`create_new(true)`) with owner-private `0600` permissions on Unix.
    fn create_private_vault_file(&self, path: &Path) -> Result<fs::File, std::io::Error> {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
    }
}

/// Enforces immutable deny-zones, monotonic user-defined extensions, and strict allowlist containment.
#[derive(Debug, Clone)]
pub struct DenyZonePolicy {
    guard_data_dir: PathBuf,
    user_home_dir: Option<PathBuf>,
    system_deny_roots: Vec<PathBuf>,
    protected_user_paths: Vec<PathBuf>,
    quarantine_protected_user_paths: Vec<PathBuf>,
    user_downloads_dirs: Vec<PathBuf>,
    user_deny_paths: Vec<PathBuf>,
    user_deny_display: Vec<String>,
    case_insensitive: bool,
}

impl DenyZonePolicy {
    /// Builds the immutable embedded `DenyZonePolicy` floor (before layering user extensions).
    fn embedded_floor(ctx: &dyn PlatformGuardContext) -> Self {
        let case_insensitive = ctx.case_insensitive_paths();
        let guard_data_dir = normalize_policy_path(&ctx.guard_data_dir());
        let user_home_dir = ctx.user_home_dir().map(|p| normalize_policy_path(&p));

        let mut system_deny_roots: Vec<PathBuf> = Vec::new();
        for raw in ctx.os_system_deny_roots() {
            let norm = normalize_policy_path(&raw);
            if !system_deny_roots
                .iter()
                .any(|existing| paths_equal(existing, &norm, case_insensitive))
            {
                system_deny_roots.push(norm);
            }
        }

        let mut protected_user_paths = Vec::new();
        let mut quarantine_protected_user_paths = Vec::new();
        let mut user_downloads_dirs = Vec::new();
        if let Some(home) = &user_home_dir {
            for sub in PROTECTED_USER_SUBDIRS {
                let sub_path = home.join(sub);
                push_normalized_pair(&mut protected_user_paths, &sub_path, case_insensitive);
                if sub.eq_ignore_ascii_case("Downloads") {
                    push_normalized_pair(&mut user_downloads_dirs, &sub_path, case_insensitive);
                } else {
                    push_normalized_pair(
                        &mut quarantine_protected_user_paths,
                        &sub_path,
                        case_insensitive,
                    );
                }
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
                push_normalized_pair(&mut protected_user_paths, &p, case_insensitive);
                push_normalized_pair(&mut quarantine_protected_user_paths, &p, case_insensitive);
            }
        }

        Self {
            guard_data_dir,
            user_home_dir,
            system_deny_roots,
            protected_user_paths,
            quarantine_protected_user_paths,
            user_downloads_dirs,
            user_deny_paths: Vec::new(),
            user_deny_display: Vec::new(),
            case_insensitive,
        }
    }

    /// Builds a `DenyZonePolicy` from the active OS `PlatformGuardContext` (including valid user deny zones).
    ///
    /// For mutating paths, prefer [`DenyZonePolicy::from_context_strict`] so invalid user deny-zone files fail closed.
    pub fn from_context(ctx: &dyn PlatformGuardContext) -> Self {
        Self::inspect_with_status(ctx).0
    }

    /// Builds a `DenyZonePolicy` strictly for mutating operations, failing closed (`GuardError::PolicyDenied`, exit `8`)
    /// whenever `<guard_data_dir>/deny_zones.toml` or `SYSDOC_USER_DENY_ZONES` is corrupted, symlinked, or invalid.
    pub fn from_context_strict(ctx: &dyn PlatformGuardContext) -> Result<Self, GuardError> {
        let mut policy = Self::embedded_floor(ctx);
        let loaded = load_user_deny_zones_strict(ctx)?;
        policy.apply_validated_user_paths(&loaded.raw_paths);
        Ok(policy)
    }

    /// Inspects both the effective `DenyZonePolicy` and diagnostic `UserDenyZonesReport` for read-only `guard.status`.
    ///
    /// Never weakens the embedded `DenyZonePolicy` floor even if `deny_zones.toml` has an error.
    pub fn inspect_with_status(ctx: &dyn PlatformGuardContext) -> (Self, UserDenyZonesReport) {
        let mut policy = Self::embedded_floor(ctx);
        let file_path = ctx
            .guard_data_dir()
            .join(USER_DENY_ZONES_FILENAME)
            .to_string_lossy()
            .into_owned();

        match load_user_deny_zones_strict(ctx) {
            Ok(loaded) => {
                if !loaded.any_source_active {
                    let report = UserDenyZonesReport {
                        file_path,
                        status: UserDenyZonesStatus::None,
                        paths: Vec::new(),
                        error: None,
                    };
                    (policy, report)
                } else {
                    policy.apply_validated_user_paths(&loaded.raw_paths);
                    let report = UserDenyZonesReport {
                        file_path,
                        status: UserDenyZonesStatus::Loaded,
                        paths: policy.user_deny_display.clone(),
                        error: None,
                    };
                    (policy, report)
                }
            }
            Err(err) => {
                let report = UserDenyZonesReport {
                    file_path,
                    status: UserDenyZonesStatus::Error,
                    paths: Vec::new(),
                    error: Some(err.to_string()),
                };
                (policy, report)
            }
        }
    }

    fn apply_validated_user_paths(&mut self, raw_paths: &[PathBuf]) {
        for raw in raw_paths {
            let norm = normalize_policy_path(raw);
            let already_displayed = self
                .user_deny_display
                .iter()
                .any(|existing| paths_equal(Path::new(existing), &norm, self.case_insensitive));
            if !already_displayed {
                self.user_deny_display
                    .push(norm.to_string_lossy().into_owned());
            }
            push_normalized_pair(&mut self.user_deny_paths, raw, self.case_insensitive);
        }
    }

    /// Returns normalized user-defined deny zones active in this policy.
    pub fn user_deny_zones(&self) -> &[String] {
        &self.user_deny_display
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

        let lexical_raw = lexical_normalize(raw_root);
        let normalized = normalize_policy_path(&lexical_raw);

        // Enforce deny-zones before metadata/canonicalize calls so protected roots
        // always fail with DenyZoneViolation rather than an earlier I/O error.
        self.check_not_root_or_home_or_deny(&normalized)?;
        self.check_not_enclosing_guard_dir(&normalized)?;

        match ctx.is_symlink_or_reparse_point(&lexical_raw) {
            Ok(true) => Err(GuardError::DenyZoneViolation(format!(
                "allowlist root '{}' must not be a symlink or reparse point",
                raw_root.display()
            ))),
            Ok(false) => {
                let canonical = std::fs::canonicalize(&lexical_raw)
                    .map(|p| lexical_normalize(&p))
                    .map_err(|err| {
                        GuardError::UnsafeTarget(format!(
                            "failed to canonicalize allowlist root '{}': {err}",
                            raw_root.display()
                        ))
                    })?;
                self.check_not_root_or_home_or_deny(&canonical)?;
                self.check_not_enclosing_guard_dir(&canonical)?;
                Ok(canonical)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(normalized),
            Err(err) => Err(GuardError::UnsafeTarget(format!(
                "failed to inspect allowlist root '{}': {err}",
                raw_root.display()
            ))),
        }
    }

    /// Validates a candidate deletion target against deny-zones and strict containment inside `allowlist_root`.
    pub fn validate_target_within_root(
        &self,
        raw_target: &Path,
        canonical_root: &Path,
    ) -> Result<PathBuf, GuardError> {
        self.check_basic_path_safety(raw_target)?;
        let root = normalize_policy_path(canonical_root);
        let lexical_target = lexical_normalize(raw_target);

        let target = if path_has_component_prefix(&lexical_target, &root, self.case_insensitive) {
            // Keep leaf components un-dereferenced so TOCTOU symlink swaps inside the
            // allowlist root are caught and skipped by the mutator rather than followed.
            lexical_target
        } else {
            if std::fs::symlink_metadata(&lexical_target)
                .is_ok_and(|meta| meta.file_type().is_symlink())
            {
                return Err(GuardError::DenyZoneViolation(format!(
                    "target '{}' is a symlink outside allowlist root '{}'",
                    raw_target.display(),
                    root.display()
                )));
            }
            normalize_policy_path(&lexical_target)
        };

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
        let lexical = lexical_normalize(raw_path);
        self.check_not_root_or_home_or_deny(&lexical)?;
        let normalized = normalize_policy_path(&lexical);
        self.check_not_root_or_home_or_deny(&normalized)?;
        Ok(normalized)
    }

    /// Validates a single-file `.sdq` quarantine or restore target under `LockMode::ElevatedMaintenance`.
    ///
    /// Enforces every system root, `$HOME`, `<guard_data_dir>`, Keychains/Credentials, `PROTECTED_PATH_SEGMENTS`,
    /// `Documents`/`Desktop`/`Pictures`/`Music`/`Videos`, and all user-defined `deny_zones.toml` /
    /// `SYSDOC_USER_DENY_ZONES` rules, while permitting individual regular files *inside* `~/Downloads`
    /// (never the `~/Downloads` directory itself).
    pub fn validate_quarantine_target(&self, raw_path: &Path) -> Result<PathBuf, GuardError> {
        self.check_basic_path_safety(raw_path)?;
        let lexical = lexical_normalize(raw_path);
        self.check_not_root_or_home_or_quarantine_deny(&lexical)?;
        let normalized = normalize_policy_path(&lexical);
        self.check_not_root_or_home_or_quarantine_deny(&normalized)?;
        Ok(normalized)
    }

    fn check_not_enclosing_guard_dir(&self, root: &Path) -> Result<(), GuardError> {
        if path_has_component_prefix(&self.guard_data_dir, root, self.case_insensitive) {
            return Err(GuardError::DenyZoneViolation(format!(
                "allowlist root '{}' cannot enclose guard data directory '{}'",
                root.display(),
                self.guard_data_dir.display()
            )));
        }
        Ok(())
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

        for custom_deny in &self.user_deny_paths {
            if path_has_component_prefix(path, custom_deny, self.case_insensitive) {
                return Err(GuardError::DenyZoneViolation(format!(
                    "path '{}' falls inside user-defined deny-zone '{}'",
                    path.display(),
                    custom_deny.display()
                )));
            }
        }

        Ok(())
    }

    fn check_not_root_or_home_or_quarantine_deny(&self, path: &Path) -> Result<(), GuardError> {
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

        for dl_dir in &self.user_downloads_dirs {
            if paths_equal(path, dl_dir, self.case_insensitive) {
                return Err(GuardError::DenyZoneViolation(format!(
                    "user Downloads directory '{}' itself cannot be targeted for quarantine",
                    path.display()
                )));
            }
        }

        for user_deny in &self.quarantine_protected_user_paths {
            if path_has_component_prefix(path, user_deny, self.case_insensitive) {
                return Err(GuardError::DenyZoneViolation(format!(
                    "path '{}' falls inside protected user directory '{}'",
                    path.display(),
                    user_deny.display()
                )));
            }
        }

        for custom_deny in &self.user_deny_paths {
            if path_has_component_prefix(path, custom_deny, self.case_insensitive) {
                return Err(GuardError::DenyZoneViolation(format!(
                    "path '{}' falls inside user-defined deny-zone '{}'",
                    path.display(),
                    custom_deny.display()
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
    }
    Ok((validated, false))
}

/// Resolves active developer tooling/package cache roots for the `dev-caches` profile.
///
/// When `SYSDOC_CUSTOM_CLEAN_ROOTS` is set, it **replaces** default OS dev-cache roots completely
/// and enforces `DenyZonePolicy` on every custom root with category `"dev_cache"`, returning `(roots, true)`.
pub fn resolve_dev_cache_roots(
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
                category: "dev_cache".to_string(),
                path: canonical,
            });
        }
        return Ok((validated, true));
    }

    let mut validated = Vec::new();
    for root in ctx.default_dev_cache_allowlist_roots() {
        match policy.validate_allowlist_root(&root.path, ctx) {
            Ok(canonical) => validated.push(AllowlistedRoot {
                category: "dev_cache".to_string(),
                path: canonical,
            }),
            Err(err) => {
                tracing::warn!(
                    root = %root.path.display(),
                    "skipping default dev-cache root that failed policy validation: {err}"
                );
            }
        }
    }
    Ok((validated, false))
}

/// Resolves and validates `SYSDOC_CUSTOM_STARTUP_DIR` against `DenyZonePolicy`, if set.
pub fn resolve_custom_startup_dir(
    ctx: &dyn PlatformGuardContext,
    policy: &DenyZonePolicy,
) -> Result<Option<PathBuf>, GuardError> {
    let Some(raw_env) = std::env::var_os(ENV_CUSTOM_STARTUP_DIR) else {
        return Ok(None);
    };
    if raw_env.is_empty() || raw_env.to_string_lossy().trim().is_empty() {
        return Err(GuardError::DenyZoneViolation(format!(
            "{ENV_CUSTOM_STARTUP_DIR} is set but contains an empty path"
        )));
    }
    let validated = policy.validate_allowlist_root(Path::new(&raw_env), ctx)?;
    Ok(Some(validated))
}

/// Resolves and validates `SYSDOC_CUSTOM_TUNING_DIR` against `DenyZonePolicy`, if set.
pub fn resolve_custom_tuning_dir(
    ctx: &dyn PlatformGuardContext,
    policy: &DenyZonePolicy,
) -> Result<Option<PathBuf>, GuardError> {
    let Some(raw_env) = std::env::var_os(ENV_CUSTOM_TUNING_DIR) else {
        return Ok(None);
    };
    if raw_env.is_empty() || raw_env.to_string_lossy().trim().is_empty() {
        return Err(GuardError::DenyZoneViolation(format!(
            "{ENV_CUSTOM_TUNING_DIR} is set but contains an empty path"
        )));
    }
    let validated = policy.validate_allowlist_root(Path::new(&raw_env), ctx)?;
    Ok(Some(validated))
}

/// Resolves and validates `SYSDOC_CUSTOM_INVENTORY_DIR` against `DenyZonePolicy`, if set.
pub fn resolve_custom_inventory_dir(
    ctx: &dyn PlatformGuardContext,
    policy: &DenyZonePolicy,
) -> Result<Option<PathBuf>, GuardError> {
    let Some(raw_env) = std::env::var_os(ENV_CUSTOM_INVENTORY_DIR) else {
        return Ok(None);
    };
    if raw_env.is_empty() || raw_env.to_string_lossy().trim().is_empty() {
        return Err(GuardError::DenyZoneViolation(format!(
            "{ENV_CUSTOM_INVENTORY_DIR} is set but contains an empty path"
        )));
    }
    let validated = policy.validate_allowlist_root(Path::new(&raw_env), ctx)?;
    Ok(Some(validated))
}

struct LoadedUserDenyZones {
    any_source_active: bool,
    raw_paths: Vec<PathBuf>,
}

fn load_user_deny_zones_strict(
    ctx: &dyn PlatformGuardContext,
) -> Result<LoadedUserDenyZones, GuardError> {
    let raw_guard_dir = ctx.guard_data_dir();
    if fs::symlink_metadata(&raw_guard_dir).is_ok() {
        match ctx.is_symlink_or_reparse_point(&raw_guard_dir) {
            Ok(true) => {
                return Err(GuardError::PolicyDenied(format!(
                    "guard data directory '{}' must not be a symlink or reparse point",
                    raw_guard_dir.display()
                )));
            }
            Ok(false) => {}
            Err(err) => {
                return Err(GuardError::PolicyDenied(format!(
                    "failed to inspect guard data directory '{}': {err}",
                    raw_guard_dir.display()
                )));
            }
        }
    }

    let toml_path = raw_guard_dir.join(USER_DENY_ZONES_FILENAME);
    let mut any_source_active = false;
    let mut raw_paths: Vec<PathBuf> = Vec::new();

    match fs::symlink_metadata(&toml_path) {
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(GuardError::PolicyDenied(format!(
                "failed to stat user deny-zones file '{}': {err}",
                toml_path.display()
            )));
        }
        Ok(meta) => {
            any_source_active = true;
            let is_link = meta.file_type().is_symlink()
                || ctx.is_symlink_or_reparse_point(&toml_path).map_err(|err| {
                    GuardError::PolicyDenied(format!(
                        "failed to verify symlink/reparse status of '{}': {err}",
                        toml_path.display()
                    ))
                })?;
            if is_link {
                return Err(GuardError::PolicyDenied(format!(
                    "user deny-zones file '{}' must not be a symlink or reparse point",
                    toml_path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(GuardError::PolicyDenied(format!(
                    "user deny-zones path '{}' must be a regular file",
                    toml_path.display()
                )));
            }
            if meta.len() > MAX_USER_DENY_ZONES_BYTES {
                return Err(GuardError::PolicyDenied(format!(
                    "user deny-zones file '{}' exceeds {} bytes (got {} bytes)",
                    toml_path.display(),
                    MAX_USER_DENY_ZONES_BYTES,
                    meta.len()
                )));
            }
            let bytes = fs::read(&toml_path).map_err(|err| {
                GuardError::PolicyDenied(format!(
                    "failed to read user deny-zones file '{}': {err}",
                    toml_path.display()
                ))
            })?;
            if bytes.len() as u64 > MAX_USER_DENY_ZONES_BYTES {
                return Err(GuardError::PolicyDenied(format!(
                    "user deny-zones file '{}' exceeds {} bytes (got {} bytes)",
                    toml_path.display(),
                    MAX_USER_DENY_ZONES_BYTES,
                    bytes.len()
                )));
            }
            let content = std::str::from_utf8(&bytes).map_err(|err| {
                GuardError::PolicyDenied(format!(
                    "user deny-zones file '{}' is not valid UTF-8: {err}",
                    toml_path.display()
                ))
            })?;
            let parsed_strings = parse_deny_zones_toml(content)?;
            for entry in parsed_strings {
                raw_paths.push(validate_user_deny_zone_entry(&entry, "deny_zones.toml")?);
            }
        }
    }

    if let Some(raw_env) = std::env::var_os(ENV_USER_DENY_ZONES) {
        any_source_active = true;
        let env_str = raw_env.to_str().ok_or_else(|| {
            GuardError::PolicyDenied(format!(
                "{ENV_USER_DENY_ZONES} contains non-UTF-8 characters; failing closed"
            ))
        })?;
        if env_str.trim().is_empty() {
            return Err(GuardError::PolicyDenied(format!(
                "{ENV_USER_DENY_ZONES} is set but empty; failing closed"
            )));
        }
        if env_str.chars().any(|c| (c as u32) < 0x20 || c == '\x7f') {
            return Err(GuardError::PolicyDenied(format!(
                "{ENV_USER_DENY_ZONES} contains forbidden control characters"
            )));
        }
        let split_entries: Vec<PathBuf> = std::env::split_paths(&raw_env)
            .filter(|p| !p.as_os_str().is_empty())
            .collect();
        if split_entries.is_empty() {
            return Err(GuardError::PolicyDenied(format!(
                "{ENV_USER_DENY_ZONES} is set but contains no valid paths"
            )));
        }
        for entry_buf in split_entries {
            let entry_str = entry_buf.to_str().ok_or_else(|| {
                GuardError::PolicyDenied(format!(
                    "{ENV_USER_DENY_ZONES} path contains non-UTF-8 characters"
                ))
            })?;
            raw_paths.push(validate_user_deny_zone_entry(
                entry_str,
                ENV_USER_DENY_ZONES,
            )?);
        }
    }

    Ok(LoadedUserDenyZones {
        any_source_active,
        raw_paths,
    })
}

/// Validates a single user-defined deny-zone path string (rejecting empty, control chars, relative, or `..` traversal).
pub fn validate_user_deny_zone_entry(raw_entry: &str, source: &str) -> Result<PathBuf, GuardError> {
    if raw_entry.trim().is_empty() {
        return Err(GuardError::PolicyDenied(format!(
            "empty path entry in {source} is forbidden"
        )));
    }
    if raw_entry.chars().any(|c| (c as u32) < 0x20 || c == '\x7f') {
        return Err(GuardError::PolicyDenied(format!(
            "control characters or null bytes in {source} path are forbidden"
        )));
    }

    let path = Path::new(raw_entry);
    if !path.is_absolute() {
        return Err(GuardError::PolicyDenied(format!(
            "relative path '{raw_entry}' in {source} is forbidden; user deny zones must be absolute paths"
        )));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(GuardError::PolicyDenied(format!(
                "parent traversal ('..') in {source} path '{raw_entry}' is forbidden"
            )));
        }
    }
    Ok(path.to_path_buf())
}

/// Strict pure-Rust TOML v1.0 subset parser for `<guard_data_dir>/deny_zones.toml`.
///
/// Permitted schema (zero shell hooks, zero unknown keys):
/// ```toml
/// version = 1
/// paths = [
///   "C:\\Work\\CriticalVault",
///   '/home/dev/secrets-repo',
/// ]
/// ```
pub fn parse_deny_zones_toml(raw: &str) -> Result<Vec<String>, GuardError> {
    let stripped = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let mut parser = DenyZonesTomlParser {
        src: stripped,
        pos: 0,
    };
    parser.parse_document()
}

struct DenyZonesTomlParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> DenyZonesTomlParser<'a> {
    fn peek(&self) -> Option<char> {
        self.src[self.pos..].chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn starts_with(&self, pat: &str) -> bool {
        self.src[self.pos..].starts_with(pat)
    }

    fn skip_inline_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.bump();
        }
    }

    fn skip_comment_if_present(&mut self) -> Result<(), GuardError> {
        if self.peek() == Some('#') {
            self.bump();
            while let Some(ch) = self.peek() {
                if ch == '\n' {
                    break;
                }
                if ch == '\r' {
                    if self.src[self.pos..].starts_with("\r\n") {
                        break;
                    }
                    return Err(GuardError::PolicyDenied(
                        "bare carriage return ('\\r') inside deny_zones.toml comment is invalid TOML"
                            .to_string(),
                    ));
                }
                if ((ch as u32) < 0x20 && ch != '\t') || ch == '\x7f' {
                    return Err(GuardError::PolicyDenied(
                        "control character inside deny_zones.toml comment is invalid TOML"
                            .to_string(),
                    ));
                }
                self.bump();
            }
        }
        Ok(())
    }

    fn consume_newline_if_present(&mut self) -> Result<bool, GuardError> {
        if self.starts_with("\r\n") {
            self.pos += 2;
            return Ok(true);
        }
        if self.peek() == Some('\n') {
            self.pos += 1;
            return Ok(true);
        }
        if self.peek() == Some('\r') {
            return Err(GuardError::PolicyDenied(
                "bare carriage return ('\\r') without '\\n' in deny_zones.toml".to_string(),
            ));
        }
        Ok(false)
    }

    fn skip_ws_and_comments_multiline(&mut self) -> Result<(), GuardError> {
        loop {
            self.skip_inline_ws();
            self.skip_comment_if_present()?;
            if !self.consume_newline_if_present()? {
                break;
            }
        }
        Ok(())
    }

    fn parse_document(&mut self) -> Result<Vec<String>, GuardError> {
        let mut seen_version: Option<u64> = None;
        let mut seen_paths: Option<Vec<String>> = None;

        loop {
            self.skip_ws_and_comments_multiline()?;
            let Some(ch) = self.peek() else {
                break;
            };

            if ch == '[' {
                return Err(GuardError::PolicyDenied(
                    "TOML tables ('[...]') are not allowed in deny_zones.toml; expected only top-level 'version' and 'paths'"
                        .to_string(),
                ));
            }

            let key = self.parse_key()?;
            self.skip_inline_ws();
            if self.bump() != Some('=') {
                return Err(GuardError::PolicyDenied(format!(
                    "expected '=' after key '{key}' in deny_zones.toml"
                )));
            }
            self.skip_inline_ws();

            match key.as_str() {
                "version" => {
                    if seen_version.is_some() {
                        return Err(GuardError::PolicyDenied(
                            "duplicate key 'version' in deny_zones.toml".to_string(),
                        ));
                    }
                    let ver = self.parse_unsigned_int()?;
                    if ver != 1 {
                        return Err(GuardError::PolicyDenied(format!(
                            "unsupported deny_zones.toml version {ver}; expected version = 1"
                        )));
                    }
                    seen_version = Some(ver);
                }
                "paths" => {
                    if seen_paths.is_some() {
                        return Err(GuardError::PolicyDenied(
                            "duplicate key 'paths' in deny_zones.toml".to_string(),
                        ));
                    }
                    let arr = self.parse_string_array()?;
                    seen_paths = Some(arr);
                }
                other => {
                    return Err(GuardError::PolicyDenied(format!(
                        "unknown key '{other}' in deny_zones.toml; only 'version' and 'paths' are permitted"
                    )));
                }
            }

            self.skip_inline_ws();
            self.skip_comment_if_present()?;
            if self.peek().is_some() && !self.consume_newline_if_present()? {
                return Err(GuardError::PolicyDenied(format!(
                    "unexpected trailing tokens after '{key}' in deny_zones.toml"
                )));
            }
        }

        if seen_version != Some(1) {
            return Err(GuardError::PolicyDenied(
                "missing required 'version = 1' in deny_zones.toml".to_string(),
            ));
        }
        let Some(paths) = seen_paths else {
            return Err(GuardError::PolicyDenied(
                "missing required 'paths = [...]' in deny_zones.toml".to_string(),
            ));
        };
        Ok(paths)
    }

    fn parse_key(&mut self) -> Result<String, GuardError> {
        match self.peek() {
            Some('"') => self.parse_basic_string(),
            Some('\'') => self.parse_literal_string(),
            Some(c) if c.is_ascii_alphanumeric() || c == '_' || c == '-' => {
                let start = self.pos;
                while let Some(ch) = self.peek() {
                    if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                        self.bump();
                    } else {
                        break;
                    }
                }
                Ok(self.src[start..self.pos].to_string())
            }
            _ => Err(GuardError::PolicyDenied(
                "malformed key in deny_zones.toml".to_string(),
            )),
        }
    }

    fn parse_unsigned_int(&mut self) -> Result<u64, GuardError> {
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch.is_ascii_digit() {
                self.bump();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(GuardError::PolicyDenied(
                "expected integer value for 'version' in deny_zones.toml".to_string(),
            ));
        }
        if matches!(self.peek(), Some('.' | 'e' | 'E' | '_'))
            || self.peek().is_some_and(|c| c.is_ascii_alphabetic())
        {
            return Err(GuardError::PolicyDenied(
                "invalid integer literal for 'version' in deny_zones.toml".to_string(),
            ));
        }
        let slice = &self.src[start..self.pos];
        if slice.len() > 1 && slice.starts_with('0') {
            return Err(GuardError::PolicyDenied(
                "leading zeros are not valid TOML integers in deny_zones.toml".to_string(),
            ));
        }
        slice.parse::<u64>().map_err(|err| {
            GuardError::PolicyDenied(format!(
                "invalid integer for 'version' in deny_zones.toml: {err}"
            ))
        })
    }

    fn parse_string_array(&mut self) -> Result<Vec<String>, GuardError> {
        if self.bump() != Some('[') {
            return Err(GuardError::PolicyDenied(
                "expected '[' for 'paths' array in deny_zones.toml".to_string(),
            ));
        }
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments_multiline()?;
            if self.peek() == Some(']') {
                self.bump();
                break;
            }
            let elem = match self.peek() {
                Some('"') => {
                    if self.starts_with("\"\"\"") {
                        return Err(GuardError::PolicyDenied(
                            "multi-line strings ('\"\"\"') are not permitted in deny_zones.toml"
                                .to_string(),
                        ));
                    }
                    self.parse_basic_string()?
                }
                Some('\'') => {
                    if self.starts_with("'''") {
                        return Err(GuardError::PolicyDenied(
                            "multi-line literal strings (\"'''\") are not permitted in deny_zones.toml"
                                .to_string(),
                        ));
                    }
                    self.parse_literal_string()?
                }
                _ => {
                    return Err(GuardError::PolicyDenied(
                        "'paths' array in deny_zones.toml must contain only quoted string paths"
                            .to_string(),
                    ));
                }
            };
            items.push(elem);

            self.skip_ws_and_comments_multiline()?;
            match self.peek() {
                Some(',') => {
                    self.bump();
                }
                Some(']') => {
                    self.bump();
                    break;
                }
                _ => {
                    return Err(GuardError::PolicyDenied(
                        "expected ',' or ']' after element in deny_zones.toml 'paths' array"
                            .to_string(),
                    ));
                }
            }
        }
        Ok(items)
    }

    fn parse_basic_string(&mut self) -> Result<String, GuardError> {
        if self.bump() != Some('"') {
            return Err(GuardError::PolicyDenied(
                "expected '\"' starting basic string in deny_zones.toml".to_string(),
            ));
        }
        let mut out = String::new();
        while let Some(ch) = self.bump() {
            match ch {
                '"' => return Ok(out),
                '\n' | '\r' => {
                    return Err(GuardError::PolicyDenied(
                        "unclosed basic string literal in deny_zones.toml".to_string(),
                    ));
                }
                '\\' => {
                    let esc = self.bump().ok_or_else(|| {
                        GuardError::PolicyDenied(
                            "unterminated escape sequence in deny_zones.toml".to_string(),
                        )
                    })?;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'b' => out.push('\u{0008}'),
                        't' => out.push('\t'),
                        'n' => out.push('\n'),
                        'f' => out.push('\u{000C}'),
                        'r' => out.push('\r'),
                        'u' => out.push(self.parse_unicode_escape(4)?),
                        'U' => out.push(self.parse_unicode_escape(8)?),
                        other => {
                            return Err(GuardError::PolicyDenied(format!(
                                "invalid TOML escape '\\{other}' in deny_zones.toml (use '\\\\' or single-quoted literal strings 'C:\\path')"
                            )));
                        }
                    }
                }
                c if ((c as u32) < 0x20 && c != '\t') || c == '\x7f' => {
                    return Err(GuardError::PolicyDenied(
                        "control character inside basic string in deny_zones.toml".to_string(),
                    ));
                }
                c => out.push(c),
            }
        }
        Err(GuardError::PolicyDenied(
            "unclosed basic string literal at EOF in deny_zones.toml".to_string(),
        ))
    }

    fn parse_unicode_escape(&mut self, digits: usize) -> Result<char, GuardError> {
        let mut hex = String::with_capacity(digits);
        for _ in 0..digits {
            let ch = self.bump().ok_or_else(|| {
                GuardError::PolicyDenied("incomplete unicode escape in deny_zones.toml".to_string())
            })?;
            if !ch.is_ascii_hexdigit() {
                return Err(GuardError::PolicyDenied(format!(
                    "non-hex digit '{ch}' in unicode escape in deny_zones.toml"
                )));
            }
            hex.push(ch);
        }
        let code = u32::from_str_radix(&hex, 16).map_err(|_| {
            GuardError::PolicyDenied("invalid unicode escape in deny_zones.toml".to_string())
        })?;
        char::from_u32(code).ok_or_else(|| {
            GuardError::PolicyDenied(format!(
                "invalid unicode scalar value U+{code:04X} in deny_zones.toml"
            ))
        })
    }

    fn parse_literal_string(&mut self) -> Result<String, GuardError> {
        if self.bump() != Some('\'') {
            return Err(GuardError::PolicyDenied(
                "expected '\\'' starting literal string in deny_zones.toml".to_string(),
            ));
        }
        let mut out = String::new();
        while let Some(ch) = self.bump() {
            match ch {
                '\'' => return Ok(out),
                '\n' | '\r' => {
                    return Err(GuardError::PolicyDenied(
                        "unclosed literal string in deny_zones.toml".to_string(),
                    ));
                }
                c if ((c as u32) < 0x20 && c != '\t') || c == '\x7f' => {
                    return Err(GuardError::PolicyDenied(
                        "control character inside literal string in deny_zones.toml".to_string(),
                    ));
                }
                c => out.push(c),
            }
        }
        Err(GuardError::PolicyDenied(
            "unclosed literal string at EOF in deny_zones.toml".to_string(),
        ))
    }
}

/// Strips Windows `\\?\` / `\\?\UNC\` verbatim path prefixes for reliable component comparisons.
pub fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        if rest
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"UNC\"))
        {
            return PathBuf::from(format!(r"\\{}", &rest[4..]));
        }
        return PathBuf::from(rest);
    }
    path.to_path_buf()
}

/// Normalizes a policy path using deepest-existing-ancestor canonicalization with lexical fallback.
///
/// Strips `\\?\` / `\\?\UNC\` verbatim prefixes, normalizes separators and `.` / `..` components,
/// and canonicalizes the deepest existing ancestor before re-appending non-existent tail segments.
pub fn normalize_policy_path(path: &Path) -> PathBuf {
    let lexical = lexical_normalize(path);
    if lexical.as_os_str().is_empty() {
        return lexical;
    }

    let mut cursor: &Path = &lexical;
    let mut missing_tail: Vec<OsString> = Vec::new();

    loop {
        if let Ok(canon) = std::fs::canonicalize(cursor) {
            let mut resolved = lexical_normalize(&canon);
            for seg in missing_tail.into_iter().rev() {
                resolved.push(seg);
            }
            return resolved;
        }
        match (cursor.file_name(), cursor.parent()) {
            (Some(name), Some(parent)) if !parent.as_os_str().is_empty() && parent != cursor => {
                missing_tail.push(name.to_os_string());
                cursor = parent;
            }
            _ => return lexical,
        }
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let stripped = strip_verbatim_prefix(path);
    let mut out = PathBuf::new();
    for comp in stripped.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                let can_pop = matches!(out.components().next_back(), Some(Component::Normal(_)));
                if can_pop {
                    out.pop();
                } else if !out.has_root() {
                    out.push(comp.as_os_str());
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

fn push_normalized_pair(target: &mut Vec<PathBuf>, raw: &Path, case_insensitive: bool) {
    let norm = normalize_policy_path(raw);
    target.push(norm.clone());
    let lexical = lexical_normalize(raw);
    if !paths_equal(&lexical, &norm, case_insensitive) {
        target.push(lexical);
    }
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
    let clean = lexical_normalize(path);
    clean
        .components()
        .filter_map(|comp| match comp {
            Component::CurDir => None,
            Component::Prefix(p) => {
                let s = p.as_os_str();
                if case_insensitive {
                    Some(OsString::from(s.to_string_lossy().to_ascii_lowercase()))
                } else {
                    Some(s.to_os_string())
                }
            }
            Component::RootDir => Some(OsString::from("/")),
            Component::ParentDir => Some(OsString::from("..")),
            Component::Normal(seg) => {
                if case_insensitive {
                    Some(OsString::from(seg.to_string_lossy().to_lowercase()))
                } else {
                    Some(seg.to_os_string())
                }
            }
        })
        .collect()
}

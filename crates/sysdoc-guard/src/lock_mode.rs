//! Lock mode model and fail-closed precedence resolution.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::GuardError;

/// Environment variable overriding `<guard_dir>/config.json`.
pub const ENV_LOCK_MODE: &str = "SYSDOC_LOCK_MODE";

/// Guard lock mode governing whether mutating operations may proceed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LockMode {
    /// Blocks all mutating operations fail-closed.
    Locked,
    /// Permits validated user-scoped maintenance with Preview -> Approve -> Apply.
    #[default]
    Standard,
    /// Reserved for elevated maintenance operations (Phase 3+).
    ElevatedMaintenance,
}

impl LockMode {
    /// Canonical snake_case string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Locked => "locked",
            Self::Standard => "standard",
            Self::ElevatedMaintenance => "elevated_maintenance",
        }
    }

    /// Whether Phase 2 user-scoped safe storage cleanup is permitted under this lock mode.
    pub const fn allows_storage_apply(self) -> bool {
        matches!(self, Self::Standard | Self::ElevatedMaintenance)
    }

    /// Whether Phase 3 user-scoped reversible startup mutations are permitted under this lock mode.
    pub const fn allows_startup_apply(self) -> bool {
        matches!(self, Self::ElevatedMaintenance)
    }

    /// Whether reversible OS or sandbox tuning mutations are permitted under this lock mode.
    pub const fn allows_tuning_apply(self) -> bool {
        matches!(self, Self::ElevatedMaintenance)
    }

    /// Whether Tier 3 `.sdq` quarantine, restore, and purge operations are permitted under this lock mode.
    pub const fn allows_quarantine_apply(self) -> bool {
        matches!(self, Self::ElevatedMaintenance)
    }

    /// Parses a lock mode string strictly.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "locked" => Some(Self::Locked),
            "standard" => Some(Self::Standard),
            "elevated_maintenance" => Some(Self::ElevatedMaintenance),
            _ => None,
        }
    }
}

/// Diagnostic view of active lock mode configuration (used by `guard.status`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockModeResolution {
    pub effective_mode: LockMode,
    pub source: String,
    pub config_valid: bool,
    pub config_error: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardConfigFile {
    lock_mode: LockMode,
}

/// Resolves the lock mode strictly for mutating operations.
///
/// Precedence: `SYSDOC_LOCK_MODE` -> `<guard_dir>/config.json` -> `LockMode::Standard`.
/// Fails closed (`Err(GuardError::LockModeBlocked)`) on any invalid/malformed config value.
pub fn resolve_lock_mode_strict(guard_dir: &Path) -> Result<LockModeResolution, GuardError> {
    if let Some(raw_env) = std::env::var_os(ENV_LOCK_MODE) {
        let env_str = raw_env.to_str().ok_or_else(|| {
            GuardError::LockModeBlocked(format!(
                "{ENV_LOCK_MODE} contains non-UTF-8 characters; failing closed"
            ))
        })?;
        let mode = LockMode::parse(env_str).ok_or_else(|| {
            GuardError::LockModeBlocked(format!(
                "invalid {ENV_LOCK_MODE} value '{env_str}'; expected locked, standard, or elevated_maintenance"
            ))
        })?;
        return Ok(LockModeResolution {
            effective_mode: mode,
            source: "env".to_string(),
            config_valid: true,
            config_error: None,
        });
    }

    let config_path = guard_dir.join("config.json");
    if config_path.exists() {
        let contents = fs::read_to_string(&config_path).map_err(|err| {
            GuardError::LockModeBlocked(format!(
                "failed to read guard config '{}': {err}; failing closed",
                config_path.display()
            ))
        })?;
        let parsed: GuardConfigFile = serde_json::from_str(&contents).map_err(|err| {
            GuardError::LockModeBlocked(format!(
                "malformed guard config '{}': {err}; failing closed",
                config_path.display()
            ))
        })?;
        return Ok(LockModeResolution {
            effective_mode: parsed.lock_mode,
            source: "config_file".to_string(),
            config_valid: true,
            config_error: None,
        });
    }

    Ok(LockModeResolution {
        effective_mode: LockMode::Standard,
        source: "default".to_string(),
        config_valid: true,
        config_error: None,
    })
}

/// Inspects lock mode without failing read-only status queries; invalid configs collapse to `Locked`.
pub fn inspect_lock_mode(guard_dir: &Path) -> LockModeResolution {
    match resolve_lock_mode_strict(guard_dir) {
        Ok(res) => res,
        Err(err) => LockModeResolution {
            effective_mode: LockMode::Locked,
            source: "invalid_config_fail_closed".to_string(),
            config_valid: false,
            config_error: Some(err.to_string()),
        },
    }
}

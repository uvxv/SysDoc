//! OS-agnostic platform filesystem trait and user-scoped keystore implementation.

use std::fs::{self, Metadata};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sysdoc_guard::{
    AllowlistedRoot, GuardError, KeyStoreStatus, PlatformGuardContext, SecretSigningKey,
    SigningKeyProvider, SIGNING_KEY_BYTES,
};

/// Environment variable overriding the user-scoped SysDoc guard data directory.
pub const ENV_DATA_DIR: &str = "SYSDOC_DATA_DIR";

/// Extended OS-specific filesystem operations isolated inside `windows/`, `linux/`, and `macos/`.
pub trait PlatformFsOps: PlatformGuardContext {
    /// Creates a directory with owner-private permissions (`0700` on Unix, ACL dir on Windows).
    fn ensure_private_dir(&self, dir: &Path) -> Result<(), GuardError>;

    /// Atomically creates and writes `signing.key` with restrictive permissions (`0600` on Unix).
    /// Returns `Ok(true)` if created, `Ok(false)` if it already existed concurrently.
    fn create_and_write_key_file(&self, path: &Path, bytes: &[u8]) -> Result<bool, GuardError>;

    /// Verifies that an existing `signing.key` has safe permissions (`(mode & 0o077) == 0` on Unix).
    fn check_key_permissions(&self, path: &Path) -> Result<bool, GuardError>;

    /// Returns true if a candidate entry inside `root` passes OS ownership/socket filters.
    fn is_candidate_owned_and_eligible(
        &self,
        root: &AllowlistedRoot,
        entry_path: &Path,
        meta: &Metadata,
    ) -> bool;

    /// Descriptive backend identifier for `guard.status`.
    fn keystore_backend_name(&self) -> &'static str;
}

/// User-scoped filesystem `SigningKeyProvider` backed by `PlatformFsOps`.
pub struct FsSigningKeyStore<'a> {
    guard_dir: PathBuf,
    fs_ops: &'a dyn PlatformFsOps,
}

impl<'a> FsSigningKeyStore<'a> {
    /// Constructs a keystore rooted at `fs_ops.guard_data_dir()`.
    pub fn new(fs_ops: &'a dyn PlatformFsOps) -> Self {
        Self {
            guard_dir: fs_ops.guard_data_dir(),
            fs_ops,
        }
    }

    fn key_path(&self) -> PathBuf {
        self.guard_dir.join("signing.key")
    }

    fn load_existing(&self, path: &Path) -> Result<(SecretSigningKey, KeyStoreStatus), GuardError> {
        if self
            .fs_ops
            .is_symlink_or_reparse_point(path)
            .map_err(|err| {
                GuardError::KeyStoreFailure(format!(
                    "failed to inspect signing key '{}': {err}",
                    path.display()
                ))
            })?
        {
            return Err(GuardError::KeyStoreFailure(format!(
                "signing key '{}' must not be a symlink or reparse point",
                path.display()
            )));
        }

        let perms_ok = self.fs_ops.check_key_permissions(path)?;
        if !perms_ok {
            return Err(GuardError::KeyStoreFailure(format!(
                "signing key '{}' has overly permissive filesystem permissions",
                path.display()
            )));
        }

        let bytes = fs::read(path).map_err(|err| {
            GuardError::KeyStoreFailure(format!(
                "failed to read signing key '{}': {err}",
                path.display()
            ))
        })?;
        let arr: [u8; SIGNING_KEY_BYTES] = bytes.try_into().map_err(|_| {
            GuardError::KeyStoreFailure(format!(
                "signing key '{}' must be exactly {SIGNING_KEY_BYTES} bytes",
                path.display()
            ))
        })?;
        Ok((SecretSigningKey::from_bytes(arr), self.inspect_status()))
    }
}

impl SigningKeyProvider for FsSigningKeyStore<'_> {
    fn load_or_create_signing_key(&self) -> Result<(SecretSigningKey, KeyStoreStatus), GuardError> {
        self.fs_ops.ensure_private_dir(&self.guard_dir)?;
        let path = self.key_path();

        if path.exists() {
            return self.load_existing(&path);
        }

        let mut created = false;
        let generated = SecretSigningKey::generate_with(|bytes| {
            created = self.fs_ops.create_and_write_key_file(&path, bytes)?;
            Ok(())
        })?;

        if created {
            Ok((generated, self.inspect_status()))
        } else {
            self.load_existing(&path)
        }
    }

    fn inspect_status(&self) -> KeyStoreStatus {
        let path = self.key_path();
        let present = path.exists();
        let (permissions_valid, detail) = if !present {
            (
                true,
                Some("key will be initialized on first preview/apply".to_string()),
            )
        } else {
            match self.fs_ops.is_symlink_or_reparse_point(&path) {
                Ok(true) => (
                    false,
                    Some("signing.key is a symlink or reparse point".to_string()),
                ),
                Ok(false) => match self.fs_ops.check_key_permissions(&path) {
                    Ok(true) => (true, None),
                    Ok(false) => (
                        false,
                        Some("signing.key permissions allow group/world access".to_string()),
                    ),
                    Err(e) => (false, Some(e.to_string())),
                },
                Err(e) => (false, Some(e.to_string())),
            }
        };

        KeyStoreStatus {
            backend: self.fs_ops.keystore_backend_name().to_string(),
            key_path: Some(path.to_string_lossy().into_owned()),
            key_present: present,
            permissions_valid,
            detail,
        }
    }
}

/// Converts `SystemTime` modified timestamp into Unix epoch milliseconds.
pub(crate) fn system_time_to_epoch_ms(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Resolves an optional `SYSDOC_DATA_DIR` override cleanly.
pub(crate) fn env_guard_data_dir_override() -> Option<PathBuf> {
    std::env::var_os(ENV_DATA_DIR)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

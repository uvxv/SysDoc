//! Signing key abstraction with explicit zeroize-on-drop memory hygiene.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::GuardError;

/// Length in bytes of the HMAC-SHA256 signing key.
pub const SIGNING_KEY_BYTES: usize = 32;

/// In-memory 256-bit HMAC signing key cleared automatically on drop.
pub struct SecretSigningKey([u8; SIGNING_KEY_BYTES]);

impl SecretSigningKey {
    /// Wraps raw 32-byte key material.
    pub fn from_bytes(bytes: [u8; SIGNING_KEY_BYTES]) -> Self {
        Self(bytes)
    }

    /// Generates a fresh random 256-bit signing key using the OS CSPRNG.
    pub fn generate() -> Result<Self, GuardError> {
        let mut buf = [0u8; SIGNING_KEY_BYTES];
        getrandom::fill(&mut buf).map_err(|err| {
            GuardError::KeyStoreFailure(format!("OS random generator failed: {err}"))
        })?;
        Ok(Self(buf))
    }

    /// Generates a fresh 256-bit signing key and passes its bytes to `persist` for atomic storage.
    pub fn generate_with<F>(persist: F) -> Result<Self, GuardError>
    where
        F: FnOnce(&[u8; SIGNING_KEY_BYTES]) -> Result<(), GuardError>,
    {
        let key = Self::generate()?;
        persist(&key.0)?;
        Ok(key)
    }

    /// Exposes the key bytes strictly within `sysdoc-guard`.
    pub(crate) fn as_bytes(&self) -> &[u8; SIGNING_KEY_BYTES] {
        &self.0
    }
}

impl Drop for SecretSigningKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretSigningKey([REDACTED])")
    }
}

/// Diagnostic status of the guard signing key store (without exposing key material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyStoreStatus {
    pub backend: String,
    pub key_path: Option<String>,
    pub key_present: bool,
    pub permissions_valid: bool,
    pub detail: Option<String>,
}

/// Platform-backed user-scoped signing key store boundary.
pub trait SigningKeyProvider: Send + Sync {
    /// Loads the user's signing key, creating one with restrictive permissions if absent.
    fn load_or_create_signing_key(&self) -> Result<(SecretSigningKey, KeyStoreStatus), GuardError>;

    /// Reports non-destructive status of the key store for `guard.status`.
    fn inspect_status(&self) -> KeyStoreStatus;
}

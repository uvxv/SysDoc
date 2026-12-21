//! Thread-safe `WarmRuleCache` keeping compiled `yara_x::Rules` hot across `serve` requests.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use sysdoc_core::{CoreError, PathSafetyProbe};

use crate::pack::{
    inspect_pack_digest_only, verify_and_compile_rule_pack, CompiledRulePack,
};

struct CachedEntry {
    normalized_path: PathBuf,
    rule_pack_sha256: String,
    pack: Arc<CompiledRulePack>,
}

/// Session-scoped compiled rule cache keyed by `(normalized_rules_path, rule_pack_sha256)`.
#[derive(Default)]
pub struct WarmRuleCache {
    inner: Mutex<Option<CachedEntry>>,
}

impl std::fmt::Debug for WarmRuleCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarmRuleCache").finish()
    }
}

impl WarmRuleCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `(Arc<CompiledRulePack>, warm_cache_hit)`.
    ///
    /// Recomputes `rule_pack_sha256` from disk on every invocation so rule updates or file edits
    /// automatically invalidate stale compiled rules without restarting `serve`.
    pub fn load_or_compile(
        &self,
        rules_path: &Path,
        probe: &dyn PathSafetyProbe,
    ) -> Result<(Arc<CompiledRulePack>, bool), CoreError> {
        let (norm_path, disk_sha_opt) = inspect_pack_digest_only(rules_path, probe)?;

        if let Some(ref disk_sha) = disk_sha_opt {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref entry) = *guard {
                if entry.normalized_path == norm_path && &entry.rule_pack_sha256 == disk_sha {
                    return Ok((Arc::clone(&entry.pack), true));
                }
            }
        }

        let (verify_rep, pack_opt) = verify_and_compile_rule_pack(rules_path, probe)?;
        let Some(pack) = pack_opt else {
            return Err(CoreError::InvalidQuery(format!(
                "YARA rule pack compilation failed: {}",
                verify_rep.compile_errors.join("; ")
            )));
        };

        if let Some(ref pack_sha) = pack.rule_pack_sha256 {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(CachedEntry {
                normalized_path: norm_path,
                rule_pack_sha256: pack_sha.clone(),
                pack: Arc::clone(&pack),
            });
        }

        Ok((pack, false))
    }
}

#![forbid(unsafe_code)]

pub mod cache;
pub mod engine;
pub mod pack;

pub use cache::WarmRuleCache;
pub use engine::execute_bounded_scan;
pub use pack::{
    compute_rule_pack_sha256, parse_allowlist_sha256_txt, parse_ioc_hashes_txt,
    verify_and_compile_rule_pack, CompiledRulePack, MAX_TOTAL_RULE_PACK_BYTES,
    YARA_X_ENGINE_VERSION,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::{Component, Path, PathBuf};

    use sha2::{Digest, Sha256};
    use sysdoc_core::{CoreError, PathSafetyProbe, ScanScope, SecurityScanQuery};
    use tempfile::TempDir;

    use super::*;
    use crate::pack::encode_hex_32;

    #[derive(Default)]
    struct MockSafetyProbe {
        simulated_symlinks: BTreeSet<PathBuf>,
    }

    impl PathSafetyProbe for MockSafetyProbe {
        fn is_symlink_or_reparse_point(&self, path: &Path) -> Result<bool, std::io::Error> {
            if self.simulated_symlinks.contains(path) {
                return Ok(true);
            }
            Ok(fs::symlink_metadata(path)?.file_type().is_symlink())
        }

        fn validate_safe_input_path(&self, path: &Path) -> Result<PathBuf, CoreError> {
            if !path.is_absolute() {
                return Err(CoreError::InvalidQuery("relative path".to_string()));
            }
            for c in path.components() {
                if matches!(c, Component::ParentDir) {
                    return Err(CoreError::UnsafePath("parent traversal".to_string()));
                }
            }
            if self.simulated_symlinks.contains(path) {
                return Err(CoreError::UnsafePath("simulated symlink".to_string()));
            }
            if let Ok(meta) = fs::symlink_metadata(path) {
                if meta.file_type().is_symlink() {
                    return Err(CoreError::UnsafePath("symlink".to_string()));
                }
            }
            Ok(path.to_path_buf())
        }
    }

    #[test]
    fn rule_pack_sha256_matches_sysdoc_rules_framing_and_supports_single_file_byor() {
        let tmp = TempDir::new().unwrap();
        let pack_dir = tmp.path().join("pack");
        fs::create_dir_all(pack_dir.join("rules")).unwrap();

        let yar_bytes = b"rule SysDocSyntheticBenign : test_tag {\n  strings:\n    $m = \"SYSDOC_SYNTHETIC_TEST_MARKER_2026_BENIGN\"\n  condition:\n    $m\n}\n";
        let ioc_target_bytes = b"benign_ioc_fixture_payload_alpha";
        let ioc_sha = encode_hex_32(&Sha256::digest(ioc_target_bytes).into());
        let allow_bytes = b"SYSDOC_SYNTHETIC_TEST_MARKER_2026_BENIGN_ALLOWLISTED";
        let allow_sha = encode_hex_32(&Sha256::digest(allow_bytes).into());

        let hashes_content = format!("# Synthetic test IOC\n{ioc_sha} synthetic_alpha_fixture\n");
        let allow_content = format!("{allow_sha}\n");

        fs::write(pack_dir.join("rules").join("synthetic.yar"), yar_bytes).unwrap();
        fs::write(pack_dir.join("hashes.txt"), hashes_content.as_bytes()).unwrap();
        fs::write(
            pack_dir.join("allowlist_sha256.txt"),
            allow_content.as_bytes(),
        )
        .unwrap();
        // Metadata files ignored in rule_pack_sha256 calculation
        fs::write(pack_dir.join("manifest.json"), b"{\"schema_version\":1}").unwrap();

        // Manually compute exact uvxv/SysDoc-Rules preimage over sorted POSIX relative paths:
        let expected_sha = {
            let mut h = Sha256::new();
            for (rel, b) in [
                ("allowlist_sha256.txt", allow_content.as_bytes()),
                ("hashes.txt", hashes_content.as_bytes()),
                ("rules/synthetic.yar", yar_bytes.as_slice()),
            ] {
                h.update(rel.as_bytes());
                h.update(b"\0");
                h.update(b.len().to_string().as_bytes());
                h.update(b"\0");
                h.update(b);
            }
            encode_hex_32(&h.finalize().into())
        };

        let probe = MockSafetyProbe::default();
        let (verify_rep, _) = verify_and_compile_rule_pack(&pack_dir, &probe).unwrap();
        assert!(verify_rep.valid);
        assert_eq!(verify_rep.target_kind, "directory");
        assert_eq!(verify_rep.rules_loaded, 1);
        assert_eq!(verify_rep.ioc_hashes_loaded, 1);
        assert_eq!(verify_rep.allowlist_hashes_loaded, 1);
        assert_eq!(
            verify_rep.rule_pack_sha256.as_deref(),
            Some(expected_sha.as_str())
        );

        // Standalone single-file `--byor ./standalone.yar` verification & single-file `--path` scan
        let standalone_yar = tmp.path().join("standalone.yar");
        fs::write(&standalone_yar, yar_bytes).unwrap();
        let (single_rep, _) = verify_and_compile_rule_pack(&standalone_yar, &probe).unwrap();
        assert!(single_rep.valid);
        assert_eq!(single_rep.target_kind, "single_file");
        assert_eq!(single_rep.rules_loaded, 1);

        let scan_dir = tmp.path().join("targets");
        fs::create_dir_all(&scan_dir).unwrap();
        let hit_yara = scan_dir.join("hit_yara.bin");
        let hit_ioc = scan_dir.join("hit_ioc.bin");
        let suppressed = scan_dir.join("allowlisted.bin");
        let oversized = scan_dir.join("oversized.bin");

        fs::write(
            &hit_yara,
            b"prefix SYSDOC_SYNTHETIC_TEST_MARKER_2026_BENIGN suffix",
        )
        .unwrap();
        fs::write(&hit_ioc, ioc_target_bytes).unwrap();
        fs::write(&suppressed, allow_bytes).unwrap();
        fs::write(&oversized, vec![b'A'; 4096]).unwrap();

        let cache = WarmRuleCache::new();
        let query = SecurityScanQuery {
            scope: ScanScope::ExplicitPaths,
            paths: Some(vec![scan_dir.to_string_lossy().into_owned()]),
            rules_dir: Some(pack_dir.to_string_lossy().into_owned()),
            max_files: 100,
            max_file_bytes: 2048,
            per_file_timeout_ms: 2000,
        };

        let rep1 = execute_bounded_scan(
            &pack_dir,
            std::slice::from_ref(&scan_dir),
            Vec::new(),
            &probe,
            &query,
            Some(&cache),
        )
        .unwrap();
        assert!(!rep1.warm_cache_hit);
        assert_eq!(rep1.scan_status, "completed");
        assert_eq!(rep1.files_scanned, 3);
        assert_eq!(rep1.files_allowlisted, 1);
        assert_eq!(rep1.files_skipped_oversized, 1);
        assert_eq!(rep1.finding_count, 2);

        // Ensure zero raw matched bytes leak into JSON serialized output!
        let json_out = serde_json::to_string(&rep1).unwrap();
        assert!(!json_out.contains("SYSDOC_SYNTHETIC_TEST_MARKER_2026_BENIGN"));
        assert!(json_out.contains("SysDocSyntheticBenign"));
        assert!(json_out.contains("synthetic_alpha_fixture"));

        // Second scan hits WarmRuleCache!
        let rep2 = execute_bounded_scan(
            &pack_dir,
            std::slice::from_ref(&hit_yara),
            Vec::new(),
            &probe,
            &SecurityScanQuery {
                paths: Some(vec![hit_yara.to_string_lossy().into_owned()]),
                ..query
            },
            Some(&cache),
        )
        .unwrap();
        assert!(rep2.warm_cache_hit);
        assert_eq!(rep2.files_scanned, 1);
        assert_eq!(rep2.finding_count, 1);
        assert_eq!(rep2.findings[0].matched_rules[0].match_offsets, vec![7]);

        // Empty / missing rules directory returns honest "no_rules_configured"
        let missing_dir = tmp.path().join("nonexistent_rules");
        let empty_scan = execute_bounded_scan(
            &missing_dir,
            std::slice::from_ref(&hit_yara),
            Vec::new(),
            &probe,
            &SecurityScanQuery::default(),
            None,
        )
        .unwrap();
        assert_eq!(empty_scan.scan_status, "no_rules_configured");
        assert_eq!(empty_scan.rules_loaded, 0);
        assert!(empty_scan
            .availability_notes
            .iter()
            .any(|n| n.reason == "no_rules_configured"));

        // Symlink trap inside rules pack fails closed with CoreError::UnsafePath
        let mut trap_probe = MockSafetyProbe::default();
        trap_probe
            .simulated_symlinks
            .insert(pack_dir.join("rules").join("synthetic.yar"));
        assert!(matches!(
            verify_and_compile_rule_pack(&pack_dir, &trap_probe),
            Err(CoreError::UnsafePath(_))
        ));
    }
}

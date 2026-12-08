use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;

use assert_cmd::Command;
use serde_json::Value;
use tempfile::TempDir;

#[allow(deprecated)]
fn engine_cmd(guard_dir: &Path, clean_root: &Path) -> Command {
    let mut cmd = Command::cargo_bin("sysdoc-cli").expect("sysdoc-cli binary should exist");
    cmd.env("SYSDOC_DATA_DIR", guard_dir);
    cmd.env("SYSDOC_CUSTOM_CLEAN_ROOTS", clean_root);
    cmd.env_remove("SYSDOC_LOCK_MODE");
    cmd
}

fn run_json(cmd: &mut Command, req: Value) -> (Option<i32>, Value) {
    let output = cmd
        .arg("--stdin")
        .write_stdin(req.to_string())
        .output()
        .expect("execute sysdoc-cli");
    let stdout = String::from_utf8(output.stdout).expect("valid UTF-8 stdout");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "expected 1 NDJSON line, got {lines:?}");
    let json: Value = serde_json::from_str(lines[0]).expect("valid JSON line");
    (output.status.code(), json)
}

#[test]
fn end_to_end_preview_apply_and_replay_rejection_across_fresh_processes() {
    let tmp = TempDir::new().unwrap();
    let guard_dir = tmp.path().join("guard");
    let clean_root = tmp.path().join("clean_sandbox");
    let nested_empty = clean_root.join("empty_sub");
    fs::create_dir_all(&guard_dir).unwrap();
    fs::create_dir_all(&nested_empty).unwrap();

    let unicode_file = clean_root.join("ログ_temp_🚀.tmp");
    fs::write(&unicode_file, b"payload-12345").unwrap();

    // 1. Fresh install audit.verify returns valid=true, file_exists=false (exit 0).
    let (rc_verify_0, j_verify_0) = run_json(
        &mut engine_cmd(&guard_dir, &clean_root),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "av-0",
            "command": "audit.verify",
            "arguments": {}
        }),
    );
    assert_eq!(rc_verify_0, Some(0));
    assert_eq!(j_verify_0["data"]["valid"], true);
    assert_eq!(j_verify_0["data"]["file_exists"], false);

    // 2. guard.status reports custom_clean_roots_active = true
    let (rc_gs, j_gs) = run_json(
        &mut engine_cmd(&guard_dir, &clean_root),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "gs-1",
            "command": "guard.status",
            "arguments": {}
        }),
    );
    assert_eq!(rc_gs, Some(0));
    assert_eq!(j_gs["data"]["custom_clean_roots_active"], true);
    assert_eq!(j_gs["data"]["lock_mode"], "standard");

    // 3. storage.preview discovers file + empty subdir (never clean_root itself)
    let (rc_prev, j_prev) = run_json(
        &mut engine_cmd(&guard_dir, &clean_root),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sp-1",
            "command": "storage.preview",
            "arguments": { "min_age_seconds": 0 }
        }),
    );
    assert_eq!(rc_prev, Some(0));
    assert_eq!(j_prev["data"]["total_candidates"], 2);
    assert_eq!(j_prev["data"]["estimated_reclaimable_bytes"], 13);
    assert_eq!(j_prev["data"]["custom_clean_roots_active"], true);

    let token = j_prev["data"]["approval_token"]
        .as_str()
        .unwrap()
        .to_string();
    let manifest_sha = j_prev["data"]["manifest_sha256"]
        .as_str()
        .unwrap()
        .to_string();

    // 4. storage.apply succeeds, deletes file + empty dir, leaves clean_root intact
    let (rc_apply, j_apply) = run_json(
        &mut engine_cmd(&guard_dir, &clean_root),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sa-1",
            "command": "storage.apply",
            "arguments": {
                "approval_token": token,
                "manifest_sha256": manifest_sha,
                "confirm": true
            }
        }),
    );
    assert_eq!(rc_apply, Some(0));
    assert_eq!(j_apply["data"]["targets_deleted"], 2);
    assert_eq!(j_apply["data"]["bytes_reclaimed"], 13);
    assert_eq!(j_apply["data"]["post_check_verified"], true);
    assert!(!unicode_file.exists());
    assert!(!nested_empty.exists());
    assert!(
        clean_root.exists(),
        "allowlist root itself must never be deleted"
    );

    // 5. Replay attack across a fresh sysdoc-cli process -> exit 9 (TOKEN_REPLAYED)
    let (rc_replay, j_replay) = run_json(
        &mut engine_cmd(&guard_dir, &clean_root),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sa-replay",
            "command": "storage.apply",
            "arguments": {
                "approval_token": token,
                "manifest_sha256": manifest_sha,
                "confirm": true
            }
        }),
    );
    assert_eq!(rc_replay, Some(9));
    assert_eq!(j_replay["error"]["code"], "TOKEN_REPLAYED");

    // 6. audit.verify & audit.list confirm hash chain is valid
    let (rc_verify_1, j_verify_1) = run_json(
        &mut engine_cmd(&guard_dir, &clean_root),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "av-1",
            "command": "audit.verify",
            "arguments": {}
        }),
    );
    assert_eq!(rc_verify_1, Some(0));
    assert_eq!(j_verify_1["data"]["valid"], true);
    assert_eq!(j_verify_1["data"]["entries_checked"], 2);
}

#[test]
fn forged_tampered_expired_locked_and_corrupt_audit_all_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let guard_dir = tmp.path().join("guard");
    let clean_root = tmp.path().join("clean_sandbox");
    fs::create_dir_all(&guard_dir).unwrap();
    fs::create_dir_all(&clean_root).unwrap();

    let victim = clean_root.join("precious.tmp");
    fs::write(&victim, b"do-not-delete").unwrap();

    let (_, j_prev) = run_json(
        &mut engine_cmd(&guard_dir, &clean_root),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "prev-1",
            "command": "storage.preview",
            "arguments": { "min_age_seconds": 0, "ttl_seconds": 1 }
        }),
    );
    let token = j_prev["data"]["approval_token"]
        .as_str()
        .unwrap()
        .to_string();
    let manifest_sha = j_prev["data"]["manifest_sha256"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Forged signature (1-byte flip) -> exit 9 TOKEN_SIGNATURE_INVALID
    let mut forged = token.clone();
    let tail = forged.pop().unwrap();
    forged.push(if tail == '0' { '1' } else { '0' });
    let (rc_forged, j_forged) = run_json(
        &mut engine_cmd(&guard_dir, &clean_root),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "forged",
            "command": "storage.apply",
            "arguments": {
                "approval_token": forged,
                "manifest_sha256": manifest_sha,
                "confirm": true
            }
        }),
    );
    assert_eq!(rc_forged, Some(9));
    assert_eq!(j_forged["error"]["code"], "TOKEN_SIGNATURE_INVALID");
    assert!(victim.exists());

    // 2. Manifest tampering -> exit 9 MANIFEST_MISMATCH
    let (rc_tamper, j_tamper) = run_json(
        &mut engine_cmd(&guard_dir, &clean_root),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "tamper",
            "command": "storage.apply",
            "arguments": {
                "approval_token": token,
                "manifest_sha256": manifest_sha,
                "confirm": true,
                "targets": [{
                    "path": clean_root.join("injected.tmp").to_string_lossy(),
                    "allowlist_root": clean_root.to_string_lossy(),
                    "category": "user_temp",
                    "kind": "regular_file",
                    "size_bytes": 13,
                    "modified_epoch_ms": 1
                }]
            }
        }),
    );
    assert_eq!(rc_tamper, Some(9));
    assert_eq!(j_tamper["error"]["code"], "MANIFEST_MISMATCH");
    assert!(victim.exists());

    // 3. LockMode::Locked -> exit 8 LOCK_MODE_BLOCKED
    let mut locked_cmd = engine_cmd(&guard_dir, &clean_root);
    locked_cmd.env("SYSDOC_LOCK_MODE", "locked");
    let (rc_locked, j_locked) = run_json(
        &mut locked_cmd,
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "locked",
            "command": "storage.apply",
            "arguments": {
                "approval_token": token,
                "manifest_sha256": manifest_sha,
                "confirm": true
            }
        }),
    );
    assert_eq!(rc_locked, Some(8));
    assert_eq!(j_locked["error"]["code"], "LOCK_MODE_BLOCKED");
    assert!(victim.exists());

    // 4. Wait past 1s TTL -> exit 9 TOKEN_EXPIRED
    thread::sleep(Duration::from_millis(1150));
    let (rc_exp, j_exp) = run_json(
        &mut engine_cmd(&guard_dir, &clean_root),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "expired",
            "command": "storage.apply",
            "arguments": {
                "approval_token": token,
                "manifest_sha256": manifest_sha,
                "confirm": true
            }
        }),
    );
    assert_eq!(rc_exp, Some(9));
    assert_eq!(j_exp["error"]["code"], "TOKEN_EXPIRED");
    assert!(victim.exists());

    // 5. Corrupt middle line of audit.jsonl -> audit.verify reports valid=false and storage.apply fails closed (exit 10)
    let audit_path = guard_dir.join("audit.jsonl");
    let mut lines: Vec<String> = fs::read_to_string(&audit_path)
        .unwrap()
        .lines()
        .map(ToString::to_string)
        .collect();
    assert!(lines.len() >= 2);
    lines[1] = lines[1].replace("storage.clean", "tampered.op");
    fs::write(&audit_path, format!("{}\n", lines.join("\n"))).unwrap();

    let (rc_av, j_av) = run_json(
        &mut engine_cmd(&guard_dir, &clean_root),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "av-corrupt",
            "command": "audit.verify",
            "arguments": {}
        }),
    );
    assert_eq!(rc_av, Some(0));
    assert_eq!(j_av["data"]["valid"], false);
    assert_eq!(j_av["data"]["first_invalid_sequence"], 1);

    let (_, j_prev2) = run_json(
        &mut engine_cmd(&guard_dir, &clean_root),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "prev-2",
            "command": "storage.preview",
            "arguments": { "min_age_seconds": 0 }
        }),
    );
    let (rc_corrupt_apply, j_corrupt_apply) = run_json(
        &mut engine_cmd(&guard_dir, &clean_root),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "apply-corrupt",
            "command": "storage.apply",
            "arguments": {
                "approval_token": j_prev2["data"]["approval_token"],
                "manifest_sha256": j_prev2["data"]["manifest_sha256"],
                "confirm": true
            }
        }),
    );
    assert_eq!(rc_corrupt_apply, Some(10));
    assert_eq!(j_corrupt_apply["error"]["code"], "AUDIT_CHAIN_CORRUPTED");
    assert!(victim.exists());
}

#[test]
fn toctou_file_modification_and_reparse_swap_protect_outside_sentinel() {
    let tmp = TempDir::new().unwrap();
    let guard_dir = tmp.path().join("guard");
    let clean_root = tmp.path().join("clean_sandbox");
    let outside_dir = tmp.path().join("outside_protected");
    fs::create_dir_all(&guard_dir).unwrap();
    fs::create_dir_all(&clean_root).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let outside_sentinel = outside_dir.join("sentinel.txt");
    fs::write(&outside_sentinel, b"must-survive").unwrap();

    let mut_file = clean_root.join("mutated_after_preview.tmp");
    fs::write(&mut_file, b"v1").unwrap();

    let swap_dir = clean_root.join("swap_target");
    fs::create_dir_all(&swap_dir).unwrap();

    let (_, j_prev) = run_json(
        &mut engine_cmd(&guard_dir, &clean_root),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "prev-toctou",
            "command": "storage.preview",
            "arguments": { "min_age_seconds": 0 }
        }),
    );

    // 1. Mutate regular file size/mtime after preview -> must be skipped!
    fs::write(&mut_file, b"v2-modified-larger").unwrap();

    // 2. Replace swap_dir with an OS symlink (Unix) or unprivileged NTFS junction (Windows) pointing to outside_dir!
    fs::remove_dir(&swap_dir).unwrap();
    create_dir_reparse_link(&swap_dir, &outside_dir);

    let (rc_apply, j_apply) = run_json(
        &mut engine_cmd(&guard_dir, &clean_root),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "apply-toctou",
            "command": "storage.apply",
            "arguments": {
                "approval_token": j_prev["data"]["approval_token"],
                "manifest_sha256": j_prev["data"]["manifest_sha256"],
                "confirm": true
            }
        }),
    );
    assert_eq!(rc_apply, Some(0));
    assert_eq!(j_apply["data"]["targets_deleted"], 0);
    assert_eq!(j_apply["data"]["targets_skipped"], 2);
    assert!(mut_file.exists(), "modified file must be skipped");
    assert!(
        outside_sentinel.exists(),
        "outside sentinel behind symlink/junction must never be deleted"
    );

    let reasons: Vec<&str> = j_apply["data"]["skipped_items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["reason"].as_str().unwrap())
        .collect();
    assert!(reasons.contains(&"file_modified_since_preview"));
    assert!(reasons.contains(&"symlink_or_reparse_point_detected"));
}

#[test]
fn storage_analyze_is_read_only_and_handles_unicode() {
    let tmp = TempDir::new().unwrap();
    let guard_dir = tmp.path().join("guard");
    let scan_root = tmp.path().join("scan_日本語");
    fs::create_dir_all(&guard_dir).unwrap();
    fs::create_dir_all(scan_root.join("sub_🚀")).unwrap();
    let file_path = scan_root.join("sub_🚀").join("data.bin");
    fs::write(&file_path, vec![7u8; 512]).unwrap();
    let before_mtime = fs::metadata(&file_path).unwrap().modified().unwrap();

    let (rc, json) = run_json(
        &mut engine_cmd(&guard_dir, &scan_root),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "an-1",
            "command": "storage.analyze",
            "arguments": { "path": scan_root.to_string_lossy(), "max_depth": 4, "top_n": 10 }
        }),
    );
    assert_eq!(rc, Some(0));
    assert_eq!(json["data"]["total_bytes"], 512);
    assert_eq!(json["data"]["total_files"], 1);
    assert_eq!(
        before_mtime,
        fs::metadata(&file_path).unwrap().modified().unwrap()
    );
}

#[test]
fn deny_zone_rejects_home_root_custom_clean_roots() {
    let tmp = TempDir::new().unwrap();
    let guard_dir = tmp.path().join("guard");
    fs::create_dir_all(&guard_dir).unwrap();

    // Passing filesystem root as custom clean root must be rejected with exit 8.
    let fs_root = if cfg!(windows) { r"C:\" } else { "/" };
    let mut cmd = Command::cargo_bin("sysdoc-cli").unwrap();
    cmd.env("SYSDOC_DATA_DIR", &guard_dir);
    cmd.env("SYSDOC_CUSTOM_CLEAN_ROOTS", fs_root);

    let (rc, json) = run_json(
        &mut cmd,
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "dz-1",
            "command": "storage.preview",
            "arguments": {}
        }),
    );
    assert_eq!(rc, Some(8));
    assert_eq!(json["error"]["code"], "DENY_ZONE_VIOLATION");
}

#[cfg(windows)]
fn create_dir_reparse_link(link: &Path, target: &Path) {
    let status = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .status()
        .expect("run cmd mklink /J");
    assert!(
        status.success(),
        "mklink /J must succeed unprivileged on Windows"
    );
}

#[cfg(unix)]
fn create_dir_reparse_link(link: &Path, target: &Path) {
    std::os::unix::fs::symlink(target, link).expect("create unix dir symlink");
}

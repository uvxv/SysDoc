use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command as StdCommand, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use assert_cmd::Command;
use serde_json::Value;
use sysdoc_protocol::MAX_REQUEST_BYTES;
use tempfile::TempDir;

#[allow(deprecated)]
fn engine_bin_path() -> std::path::PathBuf {
    assert_cmd::cargo::cargo_bin("sysdoc-cli")
}

#[allow(deprecated)]
fn sandbox_cmd(guard_dir: &Path, startup_dir: &Path, lock_mode: Option<&str>) -> Command {
    let mut cmd = Command::cargo_bin("sysdoc-cli").expect("sysdoc-cli binary should exist");
    cmd.env("SYSDOC_DATA_DIR", guard_dir);
    cmd.env("SYSDOC_CUSTOM_STARTUP_DIR", startup_dir);
    match lock_mode {
        Some(mode) => {
            cmd.env("SYSDOC_LOCK_MODE", mode);
        }
        None => {
            cmd.env_remove("SYSDOC_LOCK_MODE");
        }
    }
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
fn serve_mode_keeps_warm_cpu_state_survives_malformed_and_oversized_lines_and_shuts_down() {
    let bin = engine_bin_path();
    let mut child = StdCommand::new(&bin)
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sysdoc-cli serve");

    let mut stdin = child.stdin.take().expect("child stdin");
    let stdout = child.stdout.take().expect("child stdout");
    let mut reader = BufReader::new(stdout);

    let mut send_and_recv = |raw_frame: &[u8]| -> Value {
        stdin.write_all(raw_frame).expect("write request frame");
        stdin.flush().expect("flush stdin");
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read response line");
        assert!(n > 0, "unexpected EOF from serve stdout");
        serde_json::from_str(line.trim()).expect("parse NDJSON response")
    };

    // 1. capabilities advertises serve mode and all 14 Phase 1-3 commands
    let cap_resp = send_and_recv(
        b"{\"protocol_version\":1,\"request_id\":\"s-cap\",\"command\":\"capabilities\",\"arguments\":{}}\n",
    );
    assert_eq!(cap_resp["status"], "success");
    assert_eq!(cap_resp["request_id"], "s-cap");
    assert_eq!(
        cap_resp["data"]["execution_modes"],
        serde_json::json!(["oneshot", "serve"])
    );
    assert_eq!(cap_resp["data"]["feature_flags"]["serve_mode"], true);
    assert_eq!(
        cap_resp["data"]["feature_flags"]["startup_inspection"],
        true
    );
    assert_eq!(
        cap_resp["data"]["feature_flags"]["startup_management"],
        true
    );

    // 2. First CPU-sampled process snapshot warms the baseline
    let p1 = send_and_recv(
        b"{\"protocol_version\":1,\"request_id\":\"s-p1\",\"command\":\"system.processes\",\"arguments\":{\"limit\":5,\"sort_by\":\"cpu_desc\",\"sample_cpu_usage\":true}}\r\n",
    );
    assert_eq!(p1["status"], "success");
    assert_eq!(p1["request_id"], "s-p1");
    assert!(p1["data"]["total_process_count"].as_u64().unwrap() > 0);
    assert!(
        p1["data"]["matched_process_count"].as_u64().unwrap()
            >= p1["data"]["returned_process_count"].as_u64().unwrap()
    );

    // Wait past MINIMUM_CPU_UPDATE_INTERVAL so the warm session needs zero internal sleep
    thread::sleep(Duration::from_millis(240));
    let warm_started = Instant::now();
    let p2 = send_and_recv(
        b"{\"protocol_version\":1,\"request_id\":\"s-p2\",\"command\":\"system.processes\",\"arguments\":{\"limit\":5,\"status\":\"running\",\"min_memory_bytes\":1024,\"sample_cpu_usage\":true}}\n",
    );
    let warm_elapsed = warm_started.elapsed();
    assert_eq!(p2["status"], "success");
    assert_eq!(p2["request_id"], "s-p2");
    assert!(
        warm_elapsed < Duration::from_secs(2),
        "warm poll must complete responsiveness check, took {warm_elapsed:?}"
    );

    // 3. Malformed JSON line returns MALFORMED_JSON without terminating the session
    let bad_resp = send_and_recv(b"{malformed-ndjson-line\n");
    assert_eq!(bad_resp["status"], "error");
    assert_eq!(bad_resp["error"]["code"], "MALFORMED_JSON");

    // 4. Oversized > 1 MiB line with CRLF returns PAYLOAD_TOO_LARGE and drains cleanly
    let mut oversized = vec![b'a'; MAX_REQUEST_BYTES + 512];
    oversized.extend_from_slice(b"\r\n");
    let big_resp = send_and_recv(&oversized);
    assert_eq!(big_resp["status"], "error");
    assert_eq!(big_resp["error"]["code"], "PAYLOAD_TOO_LARGE");

    // 5. Subsequent valid request still correlates cleanly after malformed + oversized frames!
    let after_err = send_and_recv(
        b"{\"protocol_version\":1,\"request_id\":\"s-after\",\"command\":\"system.info\",\"arguments\":{\"sample_cpu_usage\":false}}\n",
    );
    assert_eq!(after_err["status"], "success");
    assert_eq!(after_err["request_id"], "s-after");

    // 6. Explicit session.shutdown returns success and exits 0
    let shut_resp = send_and_recv(
        b"{\"protocol_version\":1,\"request_id\":\"s-bye\",\"command\":\"session.shutdown\",\"arguments\":{}}\r\n",
    );
    assert_eq!(shut_resp["status"], "success");
    assert_eq!(shut_resp["request_id"], "s-bye");
    assert_eq!(shut_resp["data"]["shutting_down"], true);

    let exit_status = child.wait().expect("wait serve child");
    assert_eq!(exit_status.code(), Some(0));

    // 7. Also verify clean exit 0 on stdin EOF
    let mut eof_child = StdCommand::new(&bin)
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve for EOF test");
    drop(eof_child.stdin.take());
    let eof_status = eof_child.wait().expect("wait EOF serve child");
    assert_eq!(eof_status.code(), Some(0));
}

#[test]
fn full_sandbox_startup_roundtrip_disable_backup_enable_restore_and_audit_verify() {
    let tmp = TempDir::new().unwrap();
    let guard_dir = tmp.path().join("guard");
    let startup_dir = tmp.path().join("startup_sandbox");
    let user_dir = startup_dir.join("user");
    let sys_dir = startup_dir.join("system");
    let outside_dir = tmp.path().join("outside_target");
    fs::create_dir_all(&guard_dir).unwrap();
    fs::create_dir_all(&user_dir).unwrap();
    fs::create_dir_all(&sys_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let original_user_bytes =
        b"# Preserved user comment\n[Desktop Entry]\nType=Application\nName=Workspace Sync\nExec=/usr/local/bin/ws-sync --watch\n";
    let user_file = user_dir.join("ws_sync.desktop");
    fs::write(&user_file, original_user_bytes).unwrap();

    let sys_file = sys_dir.join("global_agent.desktop");
    fs::write(
        &sys_file,
        b"[Desktop Entry]\nType=Application\nName=Global Agent\nExec=/usr/sbin/global-agent\n",
    )
    .unwrap();

    // Symlink / junction entry inside user startup dir must be marked modifiable=false
    let link_entry = user_dir.join("reparse_item.desktop");
    create_reparse_entry(&link_entry, &outside_dir);

    // 1. startup.list discovers user (modifiable), system (read-only), and symlink (read-only)
    let (rc_list, j_list) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, None),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sl-1",
            "command": "startup.list",
            "arguments": {}
        }),
    );
    assert_eq!(rc_list, Some(0));
    assert_eq!(j_list["data"]["sandbox_active"], true);
    assert_eq!(j_list["data"]["total_count"], 3);
    assert_eq!(j_list["data"]["modifiable_count"], 1);

    let entries = j_list["data"]["entries"].as_array().unwrap();
    let user_entry = entries
        .iter()
        .find(|e| e["name"] == "Workspace Sync")
        .expect("Workspace Sync entry");
    assert_eq!(user_entry["scope"], "user");
    assert_eq!(user_entry["state"], "enabled");
    assert_eq!(user_entry["modifiable"], true);
    assert!(!user_entry["source_description"]
        .as_str()
        .unwrap()
        .is_empty());
    assert!(!user_entry["effect_summary"].as_str().unwrap().is_empty());
    let entry_id = user_entry["entry_id"].as_str().unwrap().to_string();

    let sys_entry = entries
        .iter()
        .find(|e| e["name"] == "Global Agent")
        .expect("Global Agent entry");
    assert_eq!(sys_entry["scope"], "system");
    assert_eq!(sys_entry["modifiable"], false);
    assert_eq!(sys_entry["unmodifiable_reason"], "system_scoped_read_only");

    let link_item = entries
        .iter()
        .find(|e| e["name"] == "reparse_item")
        .expect("reparse entry");
    assert_eq!(link_item["modifiable"], false);
    assert_eq!(link_item["unmodifiable_reason"], "symlink_target_read_only");

    // 2. Disable user entry under ElevatedMaintenance
    let (rc_prev_dis, j_prev_dis) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, Some("elevated_maintenance")),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sp-dis",
            "command": "startup.preview",
            "arguments": {
                "action": "disable",
                "entry_id": entry_id
            }
        }),
    );
    assert_eq!(rc_prev_dis, Some(0));
    assert_eq!(j_prev_dis["data"]["lock_mode_allows_apply"], true);

    let (rc_app_dis, j_app_dis) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, Some("elevated_maintenance")),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sa-dis",
            "command": "startup.apply",
            "arguments": {
                "approval_token": j_prev_dis["data"]["approval_token"],
                "manifest_sha256": j_prev_dis["data"]["manifest_sha256"]
            }
        }),
    );
    assert_eq!(rc_app_dis, Some(0));
    assert_eq!(j_app_dis["data"]["resulting_state"], "disabled");
    assert_eq!(j_app_dis["data"]["backup_verified"], true);
    assert_eq!(j_app_dis["data"]["post_check_verified"], true);
    let first_backup_id = j_app_dis["data"]["backup_id"].as_str().unwrap().to_string();

    let disabled_disk = fs::read_to_string(&user_file).unwrap();
    assert!(disabled_disk.contains("Hidden=true"));

    // Confirm entry_id stays stable while disabled
    let (_, j_list_dis) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, None),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sl-2",
            "command": "startup.list",
            "arguments": { "state": "disabled" }
        }),
    );
    assert_eq!(j_list_dis["data"]["returned_count"], 1);
    assert_eq!(j_list_dis["data"]["entries"][0]["entry_id"], entry_id);

    // 3. Re-enable user entry
    let (_, j_prev_en) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, Some("elevated_maintenance")),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sp-en",
            "command": "startup.preview",
            "arguments": {
                "action": "enable",
                "entry_id": entry_id
            }
        }),
    );
    let (rc_app_en, j_app_en) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, Some("elevated_maintenance")),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sa-en",
            "command": "startup.apply",
            "arguments": {
                "approval_token": j_prev_en["data"]["approval_token"],
                "manifest_sha256": j_prev_en["data"]["manifest_sha256"]
            }
        }),
    );
    assert_eq!(rc_app_en, Some(0));
    assert_eq!(j_app_en["data"]["resulting_state"], "enabled");

    // 4. startup.backups lists 2 HMAC-verified snapshots
    let (rc_bk, j_bk) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, None),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sb-1",
            "command": "startup.backups",
            "arguments": { "entry_id": entry_id }
        }),
    );
    assert_eq!(rc_bk, Some(0));
    assert_eq!(j_bk["data"]["total_backups"], 2);
    for b in j_bk["data"]["backups"].as_array().unwrap() {
        assert_eq!(b["checksum_valid"], true);
        assert_eq!(b["snapshot_hmac_sha256"].as_str().unwrap().len(), 64);
    }

    // 5. Restore from first_backup_id -> restores exact original bytes verbatim!
    let (rc_prev_res, j_prev_res) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, Some("elevated_maintenance")),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sp-res",
            "command": "startup.preview",
            "arguments": {
                "action": "restore",
                "backup_id": first_backup_id
            }
        }),
    );
    assert_eq!(rc_prev_res, Some(0));
    let (rc_app_res, j_app_res) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, Some("elevated_maintenance")),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sa-res",
            "command": "startup.apply",
            "arguments": {
                "approval_token": j_prev_res["data"]["approval_token"],
                "manifest_sha256": j_prev_res["data"]["manifest_sha256"]
            }
        }),
    );
    assert_eq!(rc_app_res, Some(0));
    assert_eq!(j_app_res["data"]["resulting_state"], "enabled");
    assert_eq!(
        fs::read(&user_file).unwrap(),
        original_user_bytes,
        "restore must write back exact original raw bytes verbatim"
    );

    // 6. audit.verify confirms 3 hash-chained entries with target_id & backup_id
    let (rc_av, j_av) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, None),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "av-final",
            "command": "audit.verify",
            "arguments": {}
        }),
    );
    assert_eq!(rc_av, Some(0));
    assert_eq!(j_av["data"]["valid"], true);
    assert_eq!(j_av["data"]["entries_checked"], 3);

    let (_, j_al) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, None),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "al-final",
            "command": "audit.list",
            "arguments": { "limit": 10 }
        }),
    );
    assert_eq!(j_al["data"]["entries"][0]["target_id"], entry_id);
    assert_eq!(j_al["data"]["entries"][0]["backup_id"], first_backup_id);
}

#[test]
fn adversarial_startup_security_lock_modes_scopes_tokens_toctou_and_backup_tampering() {
    let tmp = TempDir::new().unwrap();
    let guard_dir = tmp.path().join("guard");
    let startup_dir = tmp.path().join("startup_sandbox");
    let user_dir = startup_dir.join("user");
    let sys_dir = startup_dir.join("system");
    fs::create_dir_all(&guard_dir).unwrap();
    fs::create_dir_all(&user_dir).unwrap();
    fs::create_dir_all(&sys_dir).unwrap();

    let user_file = user_dir.join("victim.desktop");
    let initial_bytes =
        b"[Desktop Entry]\nType=Application\nName=Victim App\nExec=/usr/bin/victim\n";
    fs::write(&user_file, initial_bytes).unwrap();

    let sys_file = sys_dir.join("protected_sys.desktop");
    fs::write(
        &sys_file,
        b"[Desktop Entry]\nType=Application\nName=Protected Sys\nExec=/sbin/sysd\n",
    )
    .unwrap();

    // 1. Deny-zone SYSDOC_CUSTOM_STARTUP_DIR (filesystem root) -> exit 8 DENY_ZONE_VIOLATION
    let fs_root = Path::new(if cfg!(windows) { r"C:\" } else { "/" });
    let (rc_dz, j_dz) = run_json(
        &mut sandbox_cmd(&guard_dir, fs_root, None),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "dz-startup",
            "command": "startup.list",
            "arguments": {}
        }),
    );
    assert_eq!(rc_dz, Some(8));
    assert_eq!(j_dz["error"]["code"], "DENY_ZONE_VIOLATION");

    // Discover IDs
    let (_, j_list) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, None),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sl-adv",
            "command": "startup.list",
            "arguments": {}
        }),
    );
    let entries = j_list["data"]["entries"].as_array().unwrap();
    let user_id = entries.iter().find(|e| e["scope"] == "user").unwrap()["entry_id"]
        .as_str()
        .unwrap()
        .to_string();
    let sys_id = entries.iter().find(|e| e["scope"] == "system").unwrap()["entry_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. System-scoped entry rejected on startup.preview -> exit 8 POLICY_DENIED (no token minted!)
    let (rc_sys, j_sys) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, Some("elevated_maintenance")),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sp-sys",
            "command": "startup.preview",
            "arguments": { "action": "disable", "entry_id": sys_id }
        }),
    );
    assert_eq!(rc_sys, Some(8));
    assert_eq!(j_sys["error"]["code"], "POLICY_DENIED");

    // 3. LockMode::Locked AND LockMode::Standard BOTH block startup.apply (exit 8)!
    let (_, j_prev1) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, None),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sp-1",
            "command": "startup.preview",
            "arguments": { "action": "disable", "entry_id": user_id, "ttl_seconds": 1 }
        }),
    );
    assert_eq!(j_prev1["data"]["lock_mode"], "standard");
    assert_eq!(j_prev1["data"]["lock_mode_allows_apply"], false);
    let tok1 = j_prev1["data"]["approval_token"]
        .as_str()
        .unwrap()
        .to_string();
    let sha1 = j_prev1["data"]["manifest_sha256"]
        .as_str()
        .unwrap()
        .to_string();

    for mode in [Some("locked"), Some("standard"), None] {
        let (rc_mode, j_mode) = run_json(
            &mut sandbox_cmd(&guard_dir, &startup_dir, mode),
            serde_json::json!({
                "protocol_version": 1,
                "request_id": "sa-blocked",
                "command": "startup.apply",
                "arguments": { "approval_token": tok1, "manifest_sha256": sha1 }
            }),
        );
        assert_eq!(rc_mode, Some(8));
        assert_eq!(j_mode["error"]["code"], "LOCK_MODE_BLOCKED");
        assert_eq!(fs::read(&user_file).unwrap(), initial_bytes);
    }

    // 4. Forged HMAC, manifest mismatch, and expired TTL under ElevatedMaintenance -> exit 9
    let mut forged = tok1.clone();
    let last = forged.pop().unwrap();
    forged.push(if last == '0' { '1' } else { '0' });
    let (rc_forged, j_forged) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, Some("elevated_maintenance")),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sa-forged",
            "command": "startup.apply",
            "arguments": { "approval_token": forged, "manifest_sha256": sha1 }
        }),
    );
    assert_eq!(rc_forged, Some(9));
    assert_eq!(j_forged["error"]["code"], "TOKEN_SIGNATURE_INVALID");

    let (rc_mismatch, j_mismatch) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, Some("elevated_maintenance")),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sa-mismatch",
            "command": "startup.apply",
            "arguments": { "approval_token": tok1, "manifest_sha256": "0".repeat(64) }
        }),
    );
    assert_eq!(rc_mismatch, Some(9));
    assert_eq!(j_mismatch["error"]["code"], "MANIFEST_MISMATCH");

    thread::sleep(Duration::from_millis(1150));
    let (rc_exp, j_exp) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, Some("elevated_maintenance")),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sa-expired",
            "command": "startup.apply",
            "arguments": { "approval_token": tok1, "manifest_sha256": sha1 }
        }),
    );
    assert_eq!(rc_exp, Some(9));
    assert_eq!(j_exp["error"]["code"], "TOKEN_EXPIRED");

    // 5. TOCTOU modification between startup.preview and startup.apply -> exit 8, zero mutation!
    let (_, j_prev_toctou) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, Some("elevated_maintenance")),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sp-toctou",
            "command": "startup.preview",
            "arguments": { "action": "disable", "entry_id": user_id }
        }),
    );
    let modified_bytes =
        b"[Desktop Entry]\nType=Application\nName=Victim App\nExec=/usr/bin/victim --modified\n";
    fs::write(&user_file, modified_bytes).unwrap();

    let (rc_toctou, j_toctou) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, Some("elevated_maintenance")),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sa-toctou",
            "command": "startup.apply",
            "arguments": {
                "approval_token": j_prev_toctou["data"]["approval_token"],
                "manifest_sha256": j_prev_toctou["data"]["manifest_sha256"]
            }
        }),
    );
    assert_eq!(rc_toctou, Some(8));
    assert_eq!(j_toctou["error"]["code"], "POLICY_DENIED");
    assert_eq!(
        fs::read(&user_file).unwrap(),
        modified_bytes,
        "TOCTOU rejection must leave modified file completely untouched"
    );

    // 6. Apply a clean disable to produce a real backup, then test replay + backup tampering + audit corruption
    let (_, j_prev_ok) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, Some("elevated_maintenance")),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sp-ok",
            "command": "startup.preview",
            "arguments": { "action": "disable", "entry_id": user_id }
        }),
    );
    let (rc_ok, j_ok) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, Some("elevated_maintenance")),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sa-ok",
            "command": "startup.apply",
            "arguments": {
                "approval_token": j_prev_ok["data"]["approval_token"],
                "manifest_sha256": j_prev_ok["data"]["manifest_sha256"]
            }
        }),
    );
    assert_eq!(rc_ok, Some(0));
    let backup_id = j_ok["data"]["backup_id"].as_str().unwrap().to_string();
    let backup_path = Path::new(j_ok["data"]["backup_path"].as_str().unwrap()).to_path_buf();

    // Replay consumed startup token -> exit 9 TOKEN_REPLAYED
    let (rc_rep, j_rep) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, Some("elevated_maintenance")),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sa-replay",
            "command": "startup.apply",
            "arguments": {
                "approval_token": j_prev_ok["data"]["approval_token"],
                "manifest_sha256": j_prev_ok["data"]["manifest_sha256"]
            }
        }),
    );
    assert_eq!(rc_rep, Some(9));
    assert_eq!(j_rep["error"]["code"], "TOKEN_REPLAYED");

    // Mint a restore token BEFORE tampering the backup snapshot on disk, then corrupt the backup!
    let (_, j_prev_res) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, Some("elevated_maintenance")),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sp-res-tamper",
            "command": "startup.preview",
            "arguments": { "action": "restore", "backup_id": backup_id }
        }),
    );
    let orig_backup_json = fs::read_to_string(&backup_path).unwrap();
    let tampered_backup_json =
        orig_backup_json.replace("victim.desktop", "../system/hijack.desktop");
    fs::write(&backup_path, tampered_backup_json).unwrap();

    // Both startup.preview(restore) AND startup.apply(restore) MUST reject tampered backup with exit 8!
    let (rc_prev_corrupt, j_prev_corrupt) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, Some("elevated_maintenance")),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sp-corrupt-bk",
            "command": "startup.preview",
            "arguments": { "action": "restore", "backup_id": backup_id }
        }),
    );
    assert_eq!(rc_prev_corrupt, Some(8));
    assert_eq!(j_prev_corrupt["error"]["code"], "POLICY_DENIED");

    let (rc_app_corrupt, j_app_corrupt) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, Some("elevated_maintenance")),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sa-corrupt-bk",
            "command": "startup.apply",
            "arguments": {
                "approval_token": j_prev_res["data"]["approval_token"],
                "manifest_sha256": j_prev_res["data"]["manifest_sha256"]
            }
        }),
    );
    assert_eq!(rc_app_corrupt, Some(8));
    assert_eq!(j_app_corrupt["error"]["code"], "POLICY_DENIED");
    assert!(!sys_dir.join("hijack.desktop").exists());

    // Restore original backup JSON, then corrupt audit.jsonl -> startup.apply MUST fail closed with exit 10!
    fs::write(&backup_path, orig_backup_json).unwrap();
    let (_, j_prev_res2) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, Some("elevated_maintenance")),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sp-res-audit",
            "command": "startup.preview",
            "arguments": { "action": "restore", "backup_id": backup_id }
        }),
    );
    let audit_path = guard_dir.join("audit.jsonl");
    let raw_audit = fs::read_to_string(&audit_path).unwrap();
    fs::write(
        &audit_path,
        raw_audit.replace("startup.disable", "tampered.op"),
    )
    .unwrap();

    let (rc_aud, j_aud) = run_json(
        &mut sandbox_cmd(&guard_dir, &startup_dir, Some("elevated_maintenance")),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sa-corrupt-audit",
            "command": "startup.apply",
            "arguments": {
                "approval_token": j_prev_res2["data"]["approval_token"],
                "manifest_sha256": j_prev_res2["data"]["manifest_sha256"]
            }
        }),
    );
    assert_eq!(rc_aud, Some(10));
    assert_eq!(j_aud["error"]["code"], "AUDIT_CHAIN_CORRUPTED");
}

#[cfg(windows)]
fn create_reparse_entry(link: &Path, target_dir: &Path) {
    let out = StdCommand::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(link)
        .arg(target_dir)
        .output()
        .expect("run cmd mklink /J");
    assert!(
        out.status.success(),
        "mklink /J must succeed unprivileged on Windows"
    );
}

#[cfg(unix)]
fn create_reparse_entry(link: &Path, target_dir: &Path) {
    std::os::unix::fs::symlink(target_dir, link).expect("create unix symlink");
}

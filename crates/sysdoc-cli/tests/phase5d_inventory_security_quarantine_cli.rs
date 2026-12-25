use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command as StdCommand, Stdio};

use assert_cmd::Command;
use serde_json::Value;
use sysdoc_guard::sha256_hex_bytes;
use tempfile::TempDir;

const BENIGN_SYNTHETIC_MARKER: &[u8] = b"SYSDOC_RUST_CLI_SYNTHETIC_MARKER_2026_BENIGN";
const BENIGN_SYNTHETIC_YARA: &[u8] = br#"
rule SysDoc_Rust_CLI_Synthetic_Marker : benign synthetic_test
{
    strings:
        $m = "SYSDOC_RUST_CLI_SYNTHETIC_MARKER_2026_BENIGN" ascii
    condition:
        $m
}
"#;

#[allow(deprecated)]
fn engine_bin_path() -> std::path::PathBuf {
    assert_cmd::cargo::cargo_bin("sysdoc-cli")
}

#[allow(deprecated)]
fn base_cmd(guard_dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("sysdoc-cli").expect("sysdoc-cli binary should exist");
    cmd.env("SYSDOC_DATA_DIR", guard_dir);
    cmd.env_remove("SYSDOC_CUSTOM_CLEAN_ROOTS");
    cmd.env_remove("SYSDOC_CUSTOM_STARTUP_DIR");
    cmd.env_remove("SYSDOC_CUSTOM_TUNING_DIR");
    cmd.env_remove("SYSDOC_CUSTOM_INVENTORY_DIR");
    cmd.env_remove("SYSDOC_USER_DENY_ZONES");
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

fn sha256_hex(bytes: &[u8]) -> String {
    sha256_hex_bytes(bytes)
}

#[test]
fn capabilities_freezes_protocol_v1_at_34_commands_and_reports_phase5d_flags() {
    let tmp = TempDir::new().unwrap();
    let guard_dir = tmp.path().join("guard");
    fs::create_dir_all(&guard_dir).unwrap();

    let (rc, resp) = run_json(
        &mut base_cmd(&guard_dir),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "p5d-cap",
            "command": "capabilities",
            "arguments": {}
        }),
    );
    assert_eq!(rc, Some(0));
    assert_eq!(resp["status"], "success");

    let cmds: Vec<&str> = resp["data"]["supported_commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(cmds.len(), 34, "Protocol v1 freeze expects 34 commands");
    for expected in [
        "services.list",
        "tasks.list",
        "packages.list",
        "security.posture",
        "security.rules.verify",
        "security.scan",
        "quarantine.list",
        "quarantine.preview",
        "quarantine.apply",
    ] {
        assert!(cmds.contains(&expected), "missing command {expected}");
    }

    let flags = &resp["data"]["feature_flags"];
    assert_eq!(flags["inventory_inspection"], true);
    assert_eq!(flags["security_posture"], true);
    assert_eq!(flags["yara_scan"], true);
    assert_eq!(flags["quarantine_management"], true);
}

#[test]
fn live_and_sandboxed_inventory_and_security_posture_with_hygiene_anomalies() {
    let tmp = TempDir::new().unwrap();
    let guard_dir = tmp.path().join("guard");
    let inv_dir = tmp.path().join("inv_sandbox");
    let startup_dir = tmp.path().join("startup_sandbox");
    let fake_home = tmp.path().join("fake_home");
    let downloads_dir = fake_home.join("Downloads");

    fs::create_dir_all(&guard_dir).unwrap();
    fs::create_dir_all(&inv_dir).unwrap();
    fs::create_dir_all(startup_dir.join("user")).unwrap();
    fs::create_dir_all(&downloads_dir).unwrap();

    // 1. Live unprivileged host calls succeed cleanly with strict NDJSON envelopes
    for (cmd_name, req_id, args) in [
        (
            "services.list",
            "live-svc",
            serde_json::json!({"limit": 10}),
        ),
        ("tasks.list", "live-tsk", serde_json::json!({"limit": 10})),
        (
            "packages.list",
            "live-pkg",
            serde_json::json!({"limit": 10}),
        ),
        (
            "security.posture",
            "live-pos",
            serde_json::json!({"include_hygiene": false}),
        ),
    ] {
        let (rc, resp) = run_json(
            &mut base_cmd(&guard_dir),
            serde_json::json!({
                "protocol_version": 1,
                "request_id": req_id,
                "command": cmd_name,
                "arguments": args
            }),
        );
        assert_eq!(rc, Some(0), "{cmd_name} failed: {resp}");
        assert_eq!(resp["status"], "success");
    }

    // 2. Deterministic sandboxed inventory + hygiene detection (Downloads & dangling binaries)
    let dl_bin = downloads_dir.join("autorun_helper.exe");
    fs::write(&dl_bin, b"benign-executable-stub").unwrap();
    let missing_bin = tmp.path().join("missing_dir").join("vanished.exe");

    fs::write(
        startup_dir.join("user").join("dl_app.desktop"),
        format!(
            "[Desktop Entry]\nType=Application\nName=DownloadsHelper\nExec=\"{}\"\n",
            dl_bin.display()
        ),
    )
    .unwrap();
    fs::write(
        startup_dir.join("user").join("dangling.desktop"),
        format!(
            "[Desktop Entry]\nType=Application\nName=VanishedHelper\nExec=\"{}\"\n",
            missing_bin.display()
        ),
    )
    .unwrap();

    fs::write(
        inv_dir.join("services.json"),
        serde_json::to_vec(&serde_json::json!([
            {
                "service_id": "svc-a1",
                "name": "cron",
                "display_name": "Regular background program processing daemon",
                "scope": "system",
                "state": "running",
                "start_mode": "auto",
                "binary_path": "/usr/sbin/cron",
                "raw_command": "/usr/sbin/cron -f",
                "account": "root",
                "pid": 412,
                "source": "sandbox"
            },
            {
                "service_id": "svc-b2",
                "name": "bluetooth",
                "display_name": "Bluetooth Service",
                "scope": "system",
                "state": "stopped",
                "start_mode": "manual",
                "binary_path": null,
                "raw_command": null,
                "account": null,
                "pid": null,
                "source": "sandbox"
            }
        ]))
        .unwrap(),
    )
    .unwrap();

    fs::write(
        inv_dir.join("tasks.json"),
        serde_json::to_vec(&serde_json::json!([
            {
                "task_id": "tsk-a1",
                "name": "AptDaily",
                "scope": "system",
                "state": "enabled",
                "schedule_summary": "*-*-* 06:00",
                "command": "/usr/lib/apt/apt.systemd.daily",
                "target_binary_path": null,
                "location": "/lib/systemd/system/apt-daily.timer",
                "run_as": "root",
                "source": "sandbox"
            }
        ]))
        .unwrap(),
    )
    .unwrap();

    fs::write(
        inv_dir.join("packages.json"),
        serde_json::to_vec(&serde_json::json!([
            {
                "package_id": "pkg-a1",
                "name": "git",
                "version": "2.51.0",
                "publisher": "Git Project",
                "architecture": "x86_64",
                "source": "sandbox",
                "scope": "system",
                "install_location": null,
                "install_date": "2026-12-01"
            }
        ]))
        .unwrap(),
    )
    .unwrap();

    fs::write(
        inv_dir.join("posture.json"),
        serde_json::to_vec(&serde_json::json!({
            "antivirus": {
                "provider": "SandboxDefender",
                "installed": true,
                "realtime_protection_enabled": true,
                "tamper_protection_enabled": true,
                "engine_version": "1.1.24000",
                "signature_version": "1.421.55.0",
                "signatures_updated_epoch_ms": 1797800000000u64,
                "signature_age_hours": 3
            },
            "mac_enforcement": {
                "framework": "apparmor",
                "mode": "enforcing",
                "sip_enabled": null,
                "gatekeeper_enabled": null
            },
            "disk_encryption": {
                "provider": "LUKS",
                "status": "enabled",
                "protected_volumes": ["/"]
            },
            "firewall": {
                "provider": "ufw",
                "status": "enabled",
                "profiles": {"default": true}
            },
            "reboot_pending": {
                "reboot_required": false,
                "reasons": []
            },
            "availability_notes": []
        }))
        .unwrap(),
    )
    .unwrap();

    let mut sb_cmd = base_cmd(&guard_dir);
    sb_cmd.env("SYSDOC_CUSTOM_INVENTORY_DIR", &inv_dir);
    sb_cmd.env("SYSDOC_CUSTOM_STARTUP_DIR", &startup_dir);
    sb_cmd.env("HOME", &fake_home);
    sb_cmd.env("USERPROFILE", &fake_home);

    let (rc_svc, svc_resp) = run_json(
        &mut sb_cmd,
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sb-svc",
            "command": "services.list",
            "arguments": {"state": "running"}
        }),
    );
    assert_eq!(rc_svc, Some(0));
    assert_eq!(svc_resp["data"]["sandbox_active"], true);
    assert_eq!(svc_resp["data"]["total_count"], 2);
    assert_eq!(svc_resp["data"]["returned_count"], 1);
    assert_eq!(svc_resp["data"]["services"][0]["name"], "cron");

    let mut sb_pos = base_cmd(&guard_dir);
    sb_pos.env("SYSDOC_CUSTOM_INVENTORY_DIR", &inv_dir);
    sb_pos.env("SYSDOC_CUSTOM_STARTUP_DIR", &startup_dir);
    sb_pos.env("HOME", &fake_home);
    sb_pos.env("USERPROFILE", &fake_home);
    let (rc_pos, pos_resp) = run_json(
        &mut sb_pos,
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sb-pos",
            "command": "security.posture",
            "arguments": {"include_hygiene": true}
        }),
    );
    assert_eq!(rc_pos, Some(0));
    assert_eq!(
        pos_resp["data"]["antivirus"]["realtime_protection_enabled"],
        true
    );
    assert_eq!(pos_resp["data"]["firewall"]["status"], "enabled");
    let candidates = pos_resp["data"]["hygiene_candidates"].as_array().unwrap();
    assert!(
        candidates.len() >= 2,
        "expected >=2 hygiene candidates: {candidates:?}"
    );
    let all_anomalies: Vec<&str> = candidates
        .iter()
        .flat_map(|c| {
            c["anomalies"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| a.as_str().unwrap())
        })
        .collect();
    assert!(all_anomalies.contains(&"runs_from_downloads"));
    assert!(all_anomalies.contains(&"dangling_target_path"));
}

#[test]
fn scanner_supports_dir_and_single_file_rules_and_targets_warm_serve_cache_and_zero_raw_bytes() {
    let tmp = TempDir::new().unwrap();
    let guard_dir = tmp.path().join("guard");
    let rules_dir = tmp.path().join("rules_pack");
    let scan_dir = tmp.path().join("scan_targets");
    fs::create_dir_all(&guard_dir).unwrap();
    fs::create_dir_all(rules_dir.join("rules")).unwrap();
    fs::create_dir_all(&scan_dir).unwrap();

    // 1. Empty managed rules directory reports `rules_loaded: 0` + `"no_rules_configured"`
    let (rc_empty, empty_resp) = run_json(
        &mut base_cmd(&guard_dir),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "scan-empty",
            "command": "security.scan",
            "arguments": {
                "scope": "explicit_paths",
                "paths": [scan_dir.to_string_lossy()]
            }
        }),
    );
    assert_eq!(rc_empty, Some(0));
    assert_eq!(empty_resp["data"]["rules_loaded"], 0);
    assert_eq!(empty_resp["data"]["scan_status"], "no_rules_configured");
    assert!(empty_resp["data"]["availability_notes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n["reason"] == "no_rules_configured"));

    // 2. Write synthetic rule pack (`rules/marker.yar`, `hashes.txt` with `<hex> <label>`, `allowlist_sha256.txt`)
    let yara_hit_file = scan_dir.join("yara_hit.bin");
    let ioc_hit_file = scan_dir.join("ioc_hit.bin");
    let allowlisted_file = scan_dir.join("allowlisted.bin");
    let clean_file = scan_dir.join("clean.txt");

    let mut yara_payload = b"PREFIX-".to_vec();
    yara_payload.extend_from_slice(BENIGN_SYNTHETIC_MARKER);
    fs::write(&yara_hit_file, &yara_payload).unwrap();

    let ioc_payload = b"sysdoc-rust-cli-synthetic-ioc-bytes-v1";
    let ioc_sha = sha256_hex(ioc_payload);
    fs::write(&ioc_hit_file, ioc_payload).unwrap();

    let mut allow_payload = b"ALLOWLISTED-".to_vec();
    allow_payload.extend_from_slice(BENIGN_SYNTHETIC_MARKER);
    let allow_sha = sha256_hex(&allow_payload);
    fs::write(&allowlisted_file, &allow_payload).unwrap();
    fs::write(&clean_file, b"benign documentation text").unwrap();

    fs::write(
        rules_dir.join("rules").join("marker.yar"),
        BENIGN_SYNTHETIC_YARA,
    )
    .unwrap();
    fs::write(
        rules_dir.join("hashes.txt"),
        format!("# IOC table\n{ioc_sha} Synthetic_Test_IOC_2026\n"),
    )
    .unwrap();
    fs::write(
        rules_dir.join("allowlist_sha256.txt"),
        format!("{allow_sha}\n"),
    )
    .unwrap();

    // Verify rules directory
    let (rc_ver_dir, ver_dir) = run_json(
        &mut base_cmd(&guard_dir),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "ver-dir",
            "command": "security.rules.verify",
            "arguments": {"rules_dir": rules_dir.to_string_lossy()}
        }),
    );
    assert_eq!(rc_ver_dir, Some(0));
    assert_eq!(ver_dir["data"]["valid"], true);
    assert_eq!(ver_dir["data"]["target_kind"], "directory");
    assert_eq!(ver_dir["data"]["rules_loaded"], 1);
    assert_eq!(ver_dir["data"]["ioc_hashes_loaded"], 1);
    assert_eq!(ver_dir["data"]["allowlist_hashes_loaded"], 1);

    // Adjustment #2: Standalone single `.yar` file verification & single-file target scan
    let single_yar = tmp.path().join("standalone_single.yar");
    fs::write(&single_yar, BENIGN_SYNTHETIC_YARA).unwrap();
    let (rc_ver_file, ver_file) = run_json(
        &mut base_cmd(&guard_dir),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "ver-file",
            "command": "security.rules.verify",
            "arguments": {"rules_dir": single_yar.to_string_lossy()}
        }),
    );
    assert_eq!(rc_ver_file, Some(0));
    assert_eq!(ver_file["data"]["valid"], true);
    assert_eq!(ver_file["data"]["target_kind"], "single_file");
    assert_eq!(ver_file["data"]["rules_loaded"], 1);

    let (rc_single_scan, single_scan) = run_json(
        &mut base_cmd(&guard_dir),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "scan-single-file",
            "command": "security.scan",
            "arguments": {
                "scope": "explicit_paths",
                "paths": [yara_hit_file.to_string_lossy()],
                "rules_dir": single_yar.to_string_lossy()
            }
        }),
    );
    assert_eq!(rc_single_scan, Some(0));
    let single_raw = serde_json::to_string(&single_scan).unwrap();
    assert!(
        !single_raw.contains(std::str::from_utf8(BENIGN_SYNTHETIC_MARKER).unwrap()),
        "Adjustment #4: stdout JSON must never include raw matched file bytes"
    );
    assert_eq!(single_scan["data"]["files_scanned"], 1);
    assert_eq!(single_scan["data"]["finding_count"], 1);
    assert_eq!(
        single_scan["data"]["findings"][0]["matched_rules"][0]["identifier"],
        "SysDoc_Rust_CLI_Synthetic_Marker"
    );

    // 3. `sysdoc-cli serve` WarmRuleCache verification (`warm_cache_hit`: false -> true)
    let mut child = StdCommand::new(engine_bin_path())
        .arg("serve")
        .env("SYSDOC_DATA_DIR", &guard_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sysdoc-cli serve");

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    let req1 = serde_json::json!({
        "protocol_version": 1,
        "request_id": "srv-scan-1",
        "command": "security.scan",
        "arguments": {
            "scope": "explicit_paths",
            "paths": [scan_dir.to_string_lossy()],
            "rules_dir": rules_dir.to_string_lossy()
        }
    });
    writeln!(stdin, "{req1}").unwrap();
    stdin.flush().unwrap();
    let mut line1 = String::new();
    reader.read_line(&mut line1).unwrap();
    let resp1: Value = serde_json::from_str(&line1).unwrap();
    assert_eq!(resp1["status"], "success");
    assert_eq!(resp1["data"]["warm_cache_hit"], false);
    assert_eq!(resp1["data"]["files_allowlisted"], 1);
    assert_eq!(resp1["data"]["finding_count"], 2);

    let req2 = serde_json::json!({
        "protocol_version": 1,
        "request_id": "srv-scan-2",
        "command": "security.scan",
        "arguments": {
            "scope": "explicit_paths",
            "paths": [scan_dir.to_string_lossy()],
            "rules_dir": rules_dir.to_string_lossy()
        }
    });
    writeln!(stdin, "{req2}").unwrap();
    stdin.flush().unwrap();
    let mut line2 = String::new();
    reader.read_line(&mut line2).unwrap();
    let resp2: Value = serde_json::from_str(&line2).unwrap();
    assert_eq!(resp2["status"], "success");
    assert_eq!(resp2["data"]["warm_cache_hit"], true);
    assert_eq!(resp2["data"]["finding_count"], 2);

    let shutdown = serde_json::json!({
        "protocol_version": 1,
        "request_id": "srv-bye",
        "command": "session.shutdown",
        "arguments": {}
    });
    writeln!(stdin, "{shutdown}").unwrap();
    stdin.flush().unwrap();
    let mut line3 = String::new();
    reader.read_line(&mut line3).unwrap();
    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
}

#[test]
fn quarantine_vault_enforces_lock_modes_downloads_policy_ctr_neutralization_toctou_and_rollback() {
    let tmp = TempDir::new().unwrap();
    let guard_dir = tmp.path().join("guard");
    let fake_home = tmp.path().join("fake_home");
    let downloads_dir = fake_home.join("Downloads");
    let documents_dir = fake_home.join("Documents");

    fs::create_dir_all(&guard_dir).unwrap();
    fs::create_dir_all(&downloads_dir).unwrap();
    fs::create_dir_all(&documents_dir).unwrap();

    let dl_suspect = downloads_dir.join("suspect_installer.bin");
    let doc_protected = documents_dir.join("private_report.pdf");
    let mut orig_bytes = b"EXECUTABLE_HEADER|".to_vec();
    orig_bytes.extend_from_slice(BENIGN_SYNTHETIC_MARKER);
    orig_bytes.extend_from_slice(b"|TAIL");
    let orig_sha = sha256_hex(&orig_bytes);

    fs::write(&dl_suspect, &orig_bytes).unwrap();
    fs::write(&doc_protected, b"user document").unwrap();

    let make_env_cmd = |lock_mode: &str| {
        let mut cmd = base_cmd(&guard_dir);
        cmd.env("HOME", &fake_home);
        cmd.env("USERPROFILE", &fake_home);
        cmd.env("SYSDOC_LOCK_MODE", lock_mode);
        cmd
    };

    // 1. Adjustment #1: `Documents` file and `Downloads` directory itself are strictly denied (exit 8)
    for blocked_target in [&doc_protected, &downloads_dir] {
        let (rc_blk, resp_blk) = run_json(
            &mut make_env_cmd("elevated_maintenance"),
            serde_json::json!({
                "protocol_version": 1,
                "request_id": "q-deny",
                "command": "quarantine.preview",
                "arguments": {
                    "action": "quarantine",
                    "path": blocked_target.to_string_lossy()
                }
            }),
        );
        assert_eq!(
            rc_blk,
            Some(8),
            "expected exit 8 for {blocked_target:?}: {resp_blk}"
        );
    }

    // User-defined `deny_zones.toml` on `Downloads` also blocks quarantine inside `Downloads`!
    let dl_escaped = serde_json::to_string(&downloads_dir.to_string_lossy()).unwrap();
    fs::write(
        guard_dir.join("deny_zones.toml"),
        format!("version = 1\npaths = [{dl_escaped}]\n"),
    )
    .unwrap();
    let (rc_ud, _) = run_json(
        &mut make_env_cmd("elevated_maintenance"),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "q-user-deny",
            "command": "quarantine.preview",
            "arguments": {
                "action": "quarantine",
                "path": dl_suspect.to_string_lossy()
            }
        }),
    );
    assert_eq!(rc_ud, Some(8));
    fs::remove_file(guard_dir.join("deny_zones.toml")).unwrap();

    // 2. Preview succeeds in `standard`, but `quarantine.apply` fails closed in `locked` & `standard` (exit 8)
    let (rc_p_std, p_std) = run_json(
        &mut make_env_cmd("standard"),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "q-prev-std",
            "command": "quarantine.preview",
            "arguments": {
                "action": "quarantine",
                "path": dl_suspect.to_string_lossy()
            }
        }),
    );
    assert_eq!(rc_p_std, Some(0));
    assert_eq!(p_std["data"]["lock_mode_allows_apply"], false);

    for denied_mode in ["locked", "standard"] {
        let (rc_app_blk, _) = run_json(
            &mut make_env_cmd(denied_mode),
            serde_json::json!({
                "protocol_version": 1,
                "request_id": "q-app-blk",
                "command": "quarantine.apply",
                "arguments": {
                    "approval_token": p_std["data"]["approval_token"],
                    "manifest_sha256": p_std["data"]["manifest_sha256"],
                    "confirm": true
                }
            }),
        );
        assert_eq!(rc_app_blk, Some(8));
    }

    // 3. TOCTOU modification between preview and apply fails closed with exit 8
    let (rc_p_toc, p_toc) = run_json(
        &mut make_env_cmd("elevated_maintenance"),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "q-prev-toc",
            "command": "quarantine.preview",
            "arguments": {
                "action": "quarantine",
                "path": dl_suspect.to_string_lossy()
            }
        }),
    );
    assert_eq!(rc_p_toc, Some(0));
    fs::write(&dl_suspect, b"modified-after-preview").unwrap();
    let (rc_toc_fail, _) = run_json(
        &mut make_env_cmd("elevated_maintenance"),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "q-app-toc",
            "command": "quarantine.apply",
            "arguments": {
                "approval_token": p_toc["data"]["approval_token"],
                "manifest_sha256": p_toc["data"]["manifest_sha256"],
                "confirm": true
            }
        }),
    );
    assert_eq!(rc_toc_fail, Some(8));
    fs::write(&dl_suspect, &orig_bytes).unwrap();

    // 4. Adjustment #3 on Windows: locked source file triggers Vault-First rollback (zero split-brain `.sdq`)
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let (rc_p_lck, p_lck) = run_json(
            &mut make_env_cmd("elevated_maintenance"),
            serde_json::json!({
                "protocol_version": 1,
                "request_id": "q-prev-lock",
                "command": "quarantine.preview",
                "arguments": {
                    "action": "quarantine",
                    "path": dl_suspect.to_string_lossy()
                }
            }),
        );
        assert_eq!(rc_p_lck, Some(0));
        assert!(p_lck["data"]["quarantine_id"].is_null());

        // Hold file open allowing reads (0x01 = FILE_SHARE_READ) but denying DELETE (no FILE_SHARE_DELETE)
        let _exclusive_delete_lock = fs::OpenOptions::new()
            .read(true)
            .share_mode(0x0000_0001)
            .open(&dl_suspect)
            .unwrap();

        let (rc_lck_fail, _) = run_json(
            &mut make_env_cmd("elevated_maintenance"),
            serde_json::json!({
                "protocol_version": 1,
                "request_id": "q-app-lock",
                "command": "quarantine.apply",
                "arguments": {
                    "approval_token": p_lck["data"]["approval_token"],
                    "manifest_sha256": p_lck["data"]["manifest_sha256"],
                    "confirm": true
                }
            }),
        );
        assert_ne!(rc_lck_fail, Some(0), "unlink of locked file should fail");
        assert!(dl_suspect.is_file(), "original file still exists");
        let leftover_sdq = guard_dir
            .join("quarantine")
            .read_dir()
            .ok()
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("sdq"))
                    .count()
            })
            .unwrap_or(0);
        assert_eq!(
            leftover_sdq, 0,
            "Adjustment #3: rolled back .sdq container must NOT remain on disk"
        );
    }

    // 5. Full `quarantine` preview -> apply -> CTR verification -> no-overwrite restore -> clean restore -> purge
    let (rc_p_ok, p_ok) = run_json(
        &mut make_env_cmd("elevated_maintenance"),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "q-prev-ok",
            "command": "quarantine.preview",
            "arguments": {
                "action": "quarantine",
                "path": dl_suspect.to_string_lossy(),
                "finding_id": "fnd-1234567890abcdef"
            }
        }),
    );
    assert_eq!(rc_p_ok, Some(0));

    let (rc_q_ok, q_ok) = run_json(
        &mut make_env_cmd("elevated_maintenance"),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "q-app-ok",
            "command": "quarantine.apply",
            "arguments": {
                "approval_token": p_ok["data"]["approval_token"],
                "manifest_sha256": p_ok["data"]["manifest_sha256"],
                "confirm": true
            }
        }),
    );
    assert_eq!(rc_q_ok, Some(0));
    assert_eq!(q_ok["data"]["status"], "applied");
    assert_eq!(q_ok["data"]["vault_verified"], true);
    let qid = q_ok["data"]["quarantine_id"].as_str().unwrap().to_string();
    assert!(!dl_suspect.exists());

    // Replay of consumed token fails with exit 9
    let (rc_replay, _) = run_json(
        &mut make_env_cmd("elevated_maintenance"),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "q-replay",
            "command": "quarantine.apply",
            "arguments": {
                "approval_token": p_ok["data"]["approval_token"],
                "manifest_sha256": p_ok["data"]["manifest_sha256"],
                "confirm": true
            }
        }),
    );
    assert_eq!(rc_replay, Some(9));

    // Verify `.sdq` on disk starts with `SDQVLT01` and contains zero raw marker bytes
    let sdq_path = guard_dir.join("quarantine").join(format!("{qid}.sdq"));
    let sdq_raw = fs::read(&sdq_path).unwrap();
    assert!(sdq_raw.starts_with(b"SDQVLT01"));
    assert!(
        !sdq_raw
            .windows(BENIGN_SYNTHETIC_MARKER.len())
            .any(|w| w == BENIGN_SYNTHETIC_MARKER),
        "SHA-256-CTR neutralization must eliminate raw payload substrings"
    );

    // `quarantine.list` verifies HMAC + payload digest
    let (rc_ql, ql) = run_json(
        &mut make_env_cmd("standard"),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "q-list",
            "command": "quarantine.list",
            "arguments": {}
        }),
    );
    assert_eq!(rc_ql, Some(0));
    assert_eq!(ql["data"]["total_items"], 1);
    assert_eq!(ql["data"]["items"][0]["hmac_valid"], true);
    assert_eq!(ql["data"]["items"][0]["payload_valid"], true);

    // Tampered `audit.jsonl` blocks `quarantine.apply` with exit 10
    let audit_path = guard_dir.join("audit.jsonl");
    let orig_audit = fs::read(&audit_path).unwrap();
    let (rc_pr_res, pr_res) = run_json(
        &mut make_env_cmd("elevated_maintenance"),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "q-prev-res-1",
            "command": "quarantine.preview",
            "arguments": {
                "action": "restore",
                "quarantine_id": qid
            }
        }),
    );
    assert_eq!(rc_pr_res, Some(0));
    fs::write(&audit_path, b"{\"corrupted\":true}\n").unwrap();
    let (rc_aud_tamper, _) = run_json(
        &mut make_env_cmd("elevated_maintenance"),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "q-app-aud-tamper",
            "command": "quarantine.apply",
            "arguments": {
                "approval_token": pr_res["data"]["approval_token"],
                "manifest_sha256": pr_res["data"]["manifest_sha256"],
                "confirm": true
            }
        }),
    );
    assert_eq!(rc_aud_tamper, Some(10));
    fs::write(&audit_path, &orig_audit).unwrap();

    // Restore refuses to overwrite existing file at original destination (exit 8)
    fs::write(&dl_suspect, b"existing-collision").unwrap();
    let (rc_collide, _) = run_json(
        &mut make_env_cmd("elevated_maintenance"),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "q-prev-collide",
            "command": "quarantine.preview",
            "arguments": {
                "action": "restore",
                "quarantine_id": qid
            }
        }),
    );
    assert_eq!(rc_collide, Some(8));
    fs::remove_file(&dl_suspect).unwrap();

    // Clean restore restores verbatim bytes and removes `.sdq`
    let (rc_pr_res2, pr_res2) = run_json(
        &mut make_env_cmd("elevated_maintenance"),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "q-prev-res-2",
            "command": "quarantine.preview",
            "arguments": {
                "action": "restore",
                "quarantine_id": qid
            }
        }),
    );
    assert_eq!(rc_pr_res2, Some(0));
    let (rc_res_ok, _) = run_json(
        &mut make_env_cmd("elevated_maintenance"),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "q-app-res-2",
            "command": "quarantine.apply",
            "arguments": {
                "approval_token": pr_res2["data"]["approval_token"],
                "manifest_sha256": pr_res2["data"]["manifest_sha256"],
                "confirm": true
            }
        }),
    );
    assert_eq!(rc_res_ok, Some(0));
    assert_eq!(fs::read(&dl_suspect).unwrap(), orig_bytes);
    assert_eq!(sha256_hex(&fs::read(&dl_suspect).unwrap()), orig_sha);
    assert!(!sdq_path.exists());

    // Re-quarantine -> purge -> verify complete hash-chained audit ledger
    let (_, p_q2) = run_json(
        &mut make_env_cmd("elevated_maintenance"),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "q-prev-q2",
            "command": "quarantine.preview",
            "arguments": {
                "action": "quarantine",
                "path": dl_suspect.to_string_lossy()
            }
        }),
    );
    let (rc_q2, q2_ok) = run_json(
        &mut make_env_cmd("elevated_maintenance"),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "q-app-q2",
            "command": "quarantine.apply",
            "arguments": {
                "approval_token": p_q2["data"]["approval_token"],
                "manifest_sha256": p_q2["data"]["manifest_sha256"],
                "confirm": true
            }
        }),
    );
    assert_eq!(rc_q2, Some(0));
    let qid2 = q2_ok["data"]["quarantine_id"].as_str().unwrap().to_string();

    let (_, p_prg) = run_json(
        &mut make_env_cmd("elevated_maintenance"),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "q-prev-purge",
            "command": "quarantine.preview",
            "arguments": {
                "action": "purge",
                "quarantine_id": qid2
            }
        }),
    );
    let (rc_prg, _) = run_json(
        &mut make_env_cmd("elevated_maintenance"),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "q-app-purge",
            "command": "quarantine.apply",
            "arguments": {
                "approval_token": p_prg["data"]["approval_token"],
                "manifest_sha256": p_prg["data"]["manifest_sha256"],
                "confirm": true
            }
        }),
    );
    assert_eq!(rc_prg, Some(0));
    assert!(!guard_dir
        .join("quarantine")
        .join(format!("{qid2}.sdq"))
        .exists());

    let (rc_av, av) = run_json(
        &mut make_env_cmd("standard"),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "q-audit-verify",
            "command": "audit.verify",
            "arguments": {}
        }),
    );
    assert_eq!(rc_av, Some(0));
    assert_eq!(av["data"]["valid"], true);
    let expected_entries: u64 = if cfg!(windows) { 9 } else { 8 };
    assert_eq!(av["data"]["entries_checked"], expected_entries);
}

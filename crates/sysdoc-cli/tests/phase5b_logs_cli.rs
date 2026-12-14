use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command as StdCommand, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use assert_cmd::Command;
use serde_json::Value;
use sysdoc_platform::{epoch_ms_to_iso8601_utc, ENV_CUSTOM_LOGS_DIR};
use tempfile::TempDir;

#[allow(deprecated)]
fn engine_bin_path() -> std::path::PathBuf {
    assert_cmd::cargo::cargo_bin("sysdoc-cli")
}

#[allow(deprecated)]
fn engine_cmd() -> Command {
    Command::cargo_bin("sysdoc-cli").expect("sysdoc-cli binary should exist")
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_millis() as u64
}

fn create_file_or_dir_link(link_path: &Path, target_dir: &Path) -> bool {
    #[cfg(windows)]
    {
        let status = StdCommand::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &link_path.to_string_lossy(),
                &target_dir.to_string_lossy(),
            ])
            .status();
        matches!(status, Ok(s) if s.success())
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target_dir, link_path).is_ok()
    }
}

#[test]
fn capabilities_reports_all_21_commands_and_logs_inspection_flag() {
    let output = engine_cmd()
        .arg("--stdin")
        .write_stdin(
            serde_json::json!({
                "protocol_version": 1,
                "request_id": "p5b-cap",
                "command": "capabilities",
                "arguments": {}
            })
            .to_string(),
        )
        .output()
        .expect("execute capabilities");
    assert_eq!(output.status.code(), Some(0));

    let resp: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(resp["status"], "success");
    let cmds: Vec<&str> = resp["data"]["supported_commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(cmds.len(), 21);
    assert!(cmds.contains(&"logs.recent"));
    assert_eq!(resp["data"]["feature_flags"]["logs_inspection"], true);
}

#[test]
fn logs_recent_parses_time_relative_cross_os_sandbox_fixtures_in_oneshot_and_serve() {
    let tmp = TempDir::new().unwrap();
    let logs_dir = tmp.path().join("logs_sandbox");
    let outside_dir = tmp.path().join("outside_trap");
    fs::create_dir_all(&logs_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(outside_dir.join("ignored.dmp"), b"trap").unwrap();

    // Time-relative timestamps (Adjustment #3) so `since_hours: 24` never rots in future CI runs
    let now_ms = current_epoch_ms();
    let ts_boot_warn_iso = epoch_ms_to_iso8601_utc(now_ms - 2 * 3_600_000); // now - 2h
    let ts_win_err_iso = epoch_ms_to_iso8601_utc(now_ms - 90 * 60_000); // now - 90m
    let ts_expired_iso = epoch_ms_to_iso8601_utc(now_ms - 100 * 3_600_000); // now - 100h (excluded)
    let ts_journal_err_usec = (now_ms - 60 * 60_000) * 1000; // now - 60m
    let ts_journal_warn_usec = (now_ms - 45 * 60_000) * 1000; // now - 45m
    let ts_ips_space = epoch_ms_to_iso8601_utc(now_ms - 30 * 60_000)
        .replace('T', " ")
        .replace('Z', " +0000");
    let ts_crash_space = epoch_ms_to_iso8601_utc(now_ms - 20 * 60_000)
        .replace('T', " ")
        .replace('Z', " +0000");

    // 1. Windows wevtutil concatenated XML fixture
    let wevt_xml = format!(
        "<Event><System><Provider Name='Microsoft-Windows-Kernel-Power'/><EventID>41</EventID><Level>3</Level><TimeCreated SystemTime='{ts_boot_warn_iso}'/><Channel>System</Channel></System><RenderingInfo><Message>System rebooted after unexpected power loss.</Message></RenderingInfo></Event>\n\
         <Event><System><Provider Name='Application Error'/><EventID>1000</EventID><Level>2</Level><TimeCreated SystemTime='{ts_win_err_iso}'/><Channel>Application</Channel></System><RenderingInfo><Message>Faulting application worker.exe, exception 0xc0000005.</Message></RenderingInfo></Event>\n\
         <Event><System><Provider Name='Application Error'/><EventID>1000</EventID><Level>1</Level><TimeCreated SystemTime='{ts_expired_iso}'/><Channel>Application</Channel></System><RenderingInfo><Message>Expired old critical fault outside 24h window.</Message></RenderingInfo></Event>"
    );
    fs::write(logs_dir.join("host.wevt.xml"), wevt_xml).unwrap();

    // 2. Linux journalctl -o json fixture
    let journal_jsonl = format!(
        "{{\"__REALTIME_TIMESTAMP\":\"{ts_journal_err_usec}\",\"PRIORITY\":\"3\",\"SYSLOG_IDENTIFIER\":\"postgres\",\"MESSAGE\":\"FATAL: database cluster checksum failure\"}}\n\
         {{\"__REALTIME_TIMESTAMP\":\"{ts_journal_warn_usec}\",\"PRIORITY\":\"4\",\"_TRANSPORT\":\"kernel\",\"SYSLOG_IDENTIFIER\":\"kernel\",\"MESSAGE\":\"ACPI thermal zone trip warning\"}}\n"
    );
    fs::write(logs_dir.join("host.journal.jsonl"), journal_jsonl).unwrap();

    // 3. macOS .ips fixture with > 64 KiB body (Adjustment #2)
    let huge_frames = "frame_symbol_".repeat(6000);
    let ips_content = format!(
        "{{\"app_name\":\"CompilerDaemon\",\"timestamp\":\"{ts_ips_space}\",\"bug_type\":\"309\"}}\n\
         {{\"procPath\":\"/usr/local/bin/CompilerDaemon\",\"exception\":{{\"type\":\"EXC_BAD_ACCESS\",\"signal\":\"SIGSEGV\"}},\"termination\":{{\"indicator\":\"Segmentation fault: 11\"}},\"threads\":[\"{huge_frames}\"]}}"
    );
    fs::write(logs_dir.join("CompilerDaemon.ips"), ips_content).unwrap();

    // 4. macOS legacy .crash fixture
    let crash_content = format!(
        "Process:               SyncAgent [441]\n\
         Path:                  /Applications/SyncAgent.app/Contents/MacOS/SyncAgent\n\
         Date/Time:             {ts_crash_space}\n\
         Exception Type:        EXC_CRASH (SIGABRT)\n"
    );
    fs::write(logs_dir.join("SyncAgent.crash"), crash_content).unwrap();

    // 5. Binary crash dump metadata-only fixture (.dmp)
    fs::write(logs_dir.join("app.9912.dmp"), vec![0xDE_u8; 4096]).unwrap();

    // 6. Symlink / junction inside sandbox must be skipped
    let link_created = create_file_or_dir_link(&logs_dir.join("escape_link"), &outside_dir);

    // Default query (`severity: "error"`, `include_crash_dumps: true`, `since_hours: 24`):
    // Expected matches (5): app.9912.dmp (critical), SyncAgent.crash (error), CompilerDaemon.ips (error),
    // postgres journal error (error), Windows Application Error (error).
    // Excluded: 2 warnings (Kernel-Power Level 3 & kernel PRIORITY 4) and 1 expired 100h event.
    let out_err = engine_cmd()
        .env(ENV_CUSTOM_LOGS_DIR, &logs_dir)
        .args(["logs-recent", "--since-hours", "24", "--severity", "error"])
        .output()
        .expect("run logs-recent subcommand");
    assert_eq!(out_err.status.code(), Some(0));
    let resp_err: Value = serde_json::from_slice(&out_err.stdout).unwrap();
    assert_eq!(resp_err["status"], "success");
    assert_eq!(resp_err["data"]["sandbox_active"], true);
    assert_eq!(resp_err["data"]["total_matched_count"], 5);
    assert_eq!(resp_err["data"]["returned_count"], 5);
    if link_created {
        assert!(resp_err["data"]["availability_notes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["field"] == "sandbox.symlinks_skipped"));
    }

    // Verify `serve` mode with `severity: "warning"` and `include_crash_dumps: false`
    // Expected matches (4): kernel warning, postgres error, Windows Application Error, Windows Kernel-Power warning.
    let mut child = StdCommand::new(engine_bin_path())
        .arg("serve")
        .env(ENV_CUSTOM_LOGS_DIR, &logs_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve worker");
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "srv-logs-1",
            "command": "logs.recent",
            "arguments": {
                "since_hours": 24,
                "severity": "warning",
                "include_crash_dumps": false,
                "limit": 2
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();

    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let srv_resp: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(srv_resp["status"], "success");
    assert_eq!(srv_resp["data"]["total_matched_count"], 4);
    assert_eq!(srv_resp["data"]["returned_count"], 2);
    for ev in srv_resp["data"]["events"].as_array().unwrap() {
        assert_ne!(ev["category"], "crash_dump");
    }

    writeln!(
        stdin,
        r#"{{"protocol_version":1,"request_id":"srv-bye","command":"session.shutdown","arguments":{{}}}}"#
    )
    .unwrap();
    stdin.flush().unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(0));

    // Reject symlinked root directory for SYSDOC_CUSTOM_LOGS_DIR with exit code 6
    let root_link = tmp.path().join("linked_logs_root");
    if create_file_or_dir_link(&root_link, &logs_dir) {
        let bad_out = engine_cmd()
            .env(ENV_CUSTOM_LOGS_DIR, &root_link)
            .args(["logs-recent"])
            .output()
            .unwrap();
        assert_eq!(bad_out.status.code(), Some(6));
    }
}

#[test]
fn logs_recent_live_unprivileged_host_query_and_invalid_bounds() {
    let live_out = engine_cmd()
        .env_remove(ENV_CUSTOM_LOGS_DIR)
        .args(["logs-recent", "--since-hours", "6", "--limit", "10"])
        .output()
        .expect("live unprivileged logs.recent");
    assert_eq!(live_out.status.code(), Some(0));
    let live_json: Value = serde_json::from_slice(&live_out.stdout).unwrap();
    assert_eq!(live_json["status"], "success");
    assert_eq!(live_json["data"]["sandbox_active"], false);
    assert!(live_json["data"]["events"].is_array());
    assert!(live_json["data"]["availability_notes"].is_array());

    // Out-of-bounds query returns exit code 6 (INVALID_ARGUMENTS)
    let bad_out = engine_cmd()
        .arg("--stdin")
        .write_stdin(
            serde_json::json!({
                "protocol_version": 1,
                "request_id": "bad-lr",
                "command": "logs.recent",
                "arguments": {"limit": 0}
            })
            .to_string(),
        )
        .output()
        .unwrap();
    assert_eq!(bad_out.status.code(), Some(6));
}

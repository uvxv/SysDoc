use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, UdpSocket};
use std::path::Path;
use std::process::{Command as StdCommand, Stdio};

use assert_cmd::Command;
use serde_json::Value;
use tempfile::TempDir;

#[allow(deprecated)]
fn engine_bin_path() -> std::path::PathBuf {
    assert_cmd::cargo::cargo_bin("sysdoc-cli")
}

#[allow(deprecated)]
fn engine_cmd() -> Command {
    Command::cargo_bin("sysdoc-cli").expect("sysdoc-cli binary should exist")
}

fn run_stdin_json(req: Value) -> (Option<i32>, Value) {
    let output = engine_cmd()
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
fn capabilities_reports_all_20_commands_and_phase5a_feature_flags() {
    let (rc, resp) = run_stdin_json(serde_json::json!({
        "protocol_version": 1,
        "request_id": "p5a-cap",
        "command": "capabilities",
        "arguments": {}
    }));
    assert_eq!(rc, Some(0));
    assert_eq!(resp["status"], "success");

    let cmds: Vec<&str> = resp["data"]["supported_commands"]
        .as_array()
        .expect("supported_commands array")
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(cmds.len(), 20);
    for expected in [
        "storage.tree",
        "hardware.inventory",
        "hardware.sensors",
        "hardware.power_state",
        "network.interfaces",
        "network.connections",
    ] {
        assert!(cmds.contains(&expected), "missing command {expected}");
    }

    let flags = &resp["data"]["feature_flags"];
    assert_eq!(flags["hardware_telemetry"], true);
    assert_eq!(flags["storage_tree"], true);
    assert_eq!(flags["network_visibility"], true);
}

#[test]
fn hardware_and_network_commands_succeed_unprivileged_in_oneshot_and_subcommands() {
    // 1. hardware.inventory
    let (rc_inv, inv) = run_stdin_json(serde_json::json!({
        "protocol_version": 1,
        "request_id": "hw-inv-1",
        "command": "hardware.inventory",
        "arguments": {}
    }));
    assert_eq!(rc_inv, Some(0));
    assert_eq!(inv["status"], "success");
    assert!(inv["data"]["cpu"]["logical_core_count"].as_u64().unwrap() >= 1);
    assert!(inv["data"]["memory"]["total_bytes"].as_u64().unwrap() > 0);
    assert!(inv["data"]["gpus"].is_array());
    assert!(inv["data"]["storage_devices"].is_array());
    assert!(inv["data"]["availability_notes"].is_array());

    // 2. hardware.sensors (must never fail even on headless CI VMs or unprivileged Windows)
    let (rc_sens, sens) = run_stdin_json(serde_json::json!({
        "protocol_version": 1,
        "request_id": "hw-sens-1",
        "command": "hardware.sensors",
        "arguments": {}
    }));
    assert_eq!(rc_sens, Some(0));
    assert_eq!(sens["status"], "success");
    let readings = sens["data"]["readings"].as_array().expect("readings array");
    if readings.is_empty() {
        assert!(
            !sens["data"]["availability_notes"]
                .as_array()
                .unwrap()
                .is_empty(),
            "empty readings must include an AvailabilityNote"
        );
    }

    // 3. hardware.power_state
    let (rc_pwr, pwr) = run_stdin_json(serde_json::json!({
        "protocol_version": 1,
        "request_id": "hw-pwr-1",
        "command": "hardware.power_state",
        "arguments": {}
    }));
    assert_eq!(rc_pwr, Some(0));
    assert_eq!(pwr["status"], "success");
    let src = pwr["data"]["power_source"].as_str().unwrap();
    assert!(["ac", "battery", "unknown"].contains(&src));
    let batteries = pwr["data"]["batteries"].as_array().unwrap();
    if batteries.is_empty() {
        assert!(!pwr["data"]["availability_notes"]
            .as_array()
            .unwrap()
            .is_empty());
    }

    // 4. network.interfaces (cold oneshot -> warm_throughput_sampled = false, rates = null)
    let (rc_if, net_if) = run_stdin_json(serde_json::json!({
        "protocol_version": 1,
        "request_id": "net-if-1",
        "command": "network.interfaces",
        "arguments": {}
    }));
    assert_eq!(rc_if, Some(0));
    assert_eq!(net_if["status"], "success");
    assert_eq!(net_if["data"]["warm_throughput_sampled"], false);
    for iface in net_if["data"]["interfaces"].as_array().unwrap() {
        assert!(iface["rx_bytes_per_sec"].is_null());
        assert!(iface["tx_bytes_per_sec"].is_null());
    }
    assert!(net_if["data"]["availability_notes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n["reason"] == "throughput_requires_warm_session"));

    // 5. CLI subcommand adapter smoke check (`hardware-inventory`)
    let sub_out = engine_cmd()
        .arg("hardware-inventory")
        .output()
        .expect("run hardware-inventory subcommand");
    assert_eq!(sub_out.status.code(), Some(0));
}

#[test]
fn storage_tree_enforces_symlink_safety_depth_truncation_and_three_stage_duplicates() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("tree_root_日本語");
    let dir_a = root.join("alpha");
    let dir_b = root.join("beta").join("deep_level2");
    let outside = tmp.path().join("outside_secret");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    fs::create_dir_all(&outside).unwrap();

    // Build a 12 KiB (> 8 KiB) payload to exercise all 3 stages:
    // Stage 1 (size == 12_288) -> Stage 2 (4 KiB head + 4 KiB tail) -> Stage 3 (full 12 KiB SHA-256).
    let mut payload_dup = vec![0xAAu8; 12_288];
    for (i, b) in payload_dup[4096..8192].iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }

    // Same size AND identical first 4 KiB + last 4 KiB, but different middle 4 KiB -> Stage 3 must reject!
    let mut payload_same_ends_diff_mid = payload_dup.clone();
    payload_same_ends_diff_mid[5000] ^= 0xFF;

    // Same size, different header -> Stage 2 rejects!
    let mut payload_diff_head = payload_dup.clone();
    payload_diff_head[0] ^= 0xFF;

    let dup_1 = dir_a.join("dup_1.bin");
    let dup_2 = dir_b.join("dup_2.bin");
    let near_miss = dir_a.join("near_miss_mid.bin");
    let diff_head = dir_a.join("diff_head.bin");
    let tiny_1 = dir_a.join("tiny_1.bin");
    let tiny_2 = dir_a.join("tiny_2.bin");

    fs::write(&dup_1, &payload_dup).unwrap();
    fs::write(&dup_2, &payload_dup).unwrap();
    fs::write(&near_miss, &payload_same_ends_diff_mid).unwrap();
    fs::write(&diff_head, &payload_diff_head).unwrap();
    fs::write(&tiny_1, [0x11u8; 256]).unwrap();
    fs::write(&tiny_2, [0x11u8; 256]).unwrap();

    // Outside file behind a symlink / NTFS junction inside `root` must NEVER be counted or hashed!
    fs::write(outside.join("outside_dup.bin"), &payload_dup).unwrap();
    let link_inside = root.join("linked_escape");
    create_dir_reparse_link(&link_inside, &outside);

    let before_mtime = fs::metadata(&dup_1).unwrap().modified().unwrap();

    // 1. Full depth scan with 3-stage duplicates enabled (min_duplicate_bytes = 4096)
    let (rc, resp) = run_stdin_json(serde_json::json!({
        "protocol_version": 1,
        "request_id": "tree-full",
        "command": "storage.tree",
        "arguments": {
            "path": root.to_string_lossy(),
            "max_depth": 4,
            "top_dirs": 10,
            "top_files": 10,
            "find_duplicates": true,
            "min_duplicate_bytes": 4096
        }
    }));
    assert_eq!(rc, Some(0));
    assert_eq!(resp["status"], "success");
    let data = &resp["data"];
    assert_eq!(data["total_files"], 6);
    assert_eq!(data["skipped_symlinks"], 1);
    assert_eq!(data["truncated"], false);
    assert_eq!(data["duplicate_scan_enabled"], true);
    assert_eq!(data["total_duplicate_reclaimable_bytes"], 12_288);

    let groups = data["duplicate_groups"].as_array().unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0]["file_size_bytes"], 12_288);
    assert_eq!(groups[0]["reclaimable_bytes"], 12_288);
    assert_eq!(groups[0]["paths"].as_array().unwrap().len(), 2);

    // Confirm strictly read-only (zero mtime change).
    assert_eq!(
        before_mtime,
        fs::metadata(&dup_1).unwrap().modified().unwrap()
    );

    // 2. Depth truncation (`max_depth = 1`) must flag `truncated = true` + `"max_depth_reached"`
    let (rc_trunc, resp_trunc) = run_stdin_json(serde_json::json!({
        "protocol_version": 1,
        "request_id": "tree-depth1",
        "command": "storage.tree",
        "arguments": {
            "path": root.to_string_lossy(),
            "max_depth": 1
        }
    }));
    assert_eq!(rc_trunc, Some(0));
    assert_eq!(resp_trunc["data"]["truncated"], true);
    let reasons: Vec<&str> = resp_trunc["data"]["truncation_reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(reasons.contains(&"max_depth_reached"));

    // 3. Passing a symlink / NTFS junction directly as root target (even with trailing separator) -> exit 6
    let link_with_slash = format!(
        "{}{}",
        link_inside.to_string_lossy(),
        std::path::MAIN_SEPARATOR
    );
    let (rc_link, resp_link) = run_stdin_json(serde_json::json!({
        "protocol_version": 1,
        "request_id": "tree-bad-root",
        "command": "storage.tree",
        "arguments": {
            "path": link_with_slash
        }
    }));
    assert_eq!(rc_link, Some(6));
    assert_eq!(resp_link["error"]["code"], "INVALID_ARGUMENTS");
}

#[test]
fn network_connections_detects_bound_ephemeral_tcp_listener_and_unbound_udp_socket() {
    let tcp_listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral tcp listener");
    let tcp_port = tcp_listener.local_addr().unwrap().port();

    let udp_socket = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral udp socket");
    let udp_port = udp_socket.local_addr().unwrap().port();
    let my_pid = u64::from(std::process::id());

    // 1. TCP listener lookup
    let (rc_tcp, resp_tcp) = run_stdin_json(serde_json::json!({
        "protocol_version": 1,
        "request_id": "conn-tcp",
        "command": "network.connections",
        "arguments": {
            "protocol": "tcp",
            "listening_only": true,
            "port": tcp_port,
            "limit": 50
        }
    }));
    assert_eq!(rc_tcp, Some(0));
    assert_eq!(resp_tcp["status"], "success");
    let tcp_conns = resp_tcp["data"]["connections"].as_array().unwrap();
    assert!(
        tcp_conns.iter().any(|c| {
            c["protocol"] == "tcp"
                && c["local_port"] == u64::from(tcp_port)
                && c["state"] == "listen"
                && c["pid"] == my_pid
        }),
        "expected TCP listener on port {tcp_port} for pid {my_pid}, got {tcp_conns:?}"
    );

    // 2. UDP listening_only lookup (unbound UDP socket has remote_port == null)
    let (rc_udp, resp_udp) = run_stdin_json(serde_json::json!({
        "protocol_version": 1,
        "request_id": "conn-udp",
        "command": "network.connections",
        "arguments": {
            "protocol": "udp",
            "listening_only": true,
            "port": udp_port,
            "limit": 50
        }
    }));
    assert_eq!(rc_udp, Some(0));
    assert_eq!(resp_udp["status"], "success");
    let udp_conns = resp_udp["data"]["connections"].as_array().unwrap();
    assert!(
        udp_conns.iter().any(|c| {
            c["protocol"] == "udp"
                && c["local_port"] == u64::from(udp_port)
                && c["remote_port"].is_null()
                && c["pid"] == my_pid
        }),
        "expected unbound UDP socket on port {udp_port} for pid {my_pid}, got {udp_conns:?}"
    );

    drop(tcp_listener);
    drop(udp_socket);
}

#[test]
fn serve_mode_tracks_warm_network_throughput_and_handles_repeated_sensors_calls() {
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

    let mut call_serve = |req: Value| -> Value {
        let mut line = req.to_string();
        line.push('\n');
        stdin.write_all(line.as_bytes()).expect("write frame");
        stdin.flush().expect("flush frame");
        let mut resp_line = String::new();
        let n = reader.read_line(&mut resp_line).expect("read frame");
        assert!(n > 0, "unexpected EOF from serve worker");
        serde_json::from_str(resp_line.trim()).expect("parse NDJSON response")
    };

    // 1. Exercise `hardware.sensors` across 3 consecutive calls in the same `serve` worker
    //    (verifies Windows COM/WMI thread-local stability as well as Linux/macOS sensor refreshes).
    for idx in 1..=3 {
        let sens = call_serve(serde_json::json!({
            "protocol_version": 1,
            "request_id": format!("srv-sens-{idx}"),
            "command": "hardware.sensors",
            "arguments": {}
        }));
        assert_eq!(sens["status"], "success");
        assert!(sens["data"]["readings"].is_array());
    }

    // 2. First `network.interfaces` call in session establishes baseline (`warm_throughput_sampled == false`).
    let net_1 = call_serve(serde_json::json!({
        "protocol_version": 1,
        "request_id": "srv-net-1",
        "command": "network.interfaces",
        "arguments": {}
    }));
    assert_eq!(net_1["status"], "success");
    assert_eq!(net_1["data"]["warm_throughput_sampled"], false);

    // 3. Second `network.interfaces` call in session reports warm numeric `>= 0.0` throughput deltas.
    let net_2 = call_serve(serde_json::json!({
        "protocol_version": 1,
        "request_id": "srv-net-2",
        "command": "network.interfaces",
        "arguments": {}
    }));
    assert_eq!(net_2["status"], "success");
    assert_eq!(net_2["data"]["warm_throughput_sampled"], true);
    let ifaces = net_2["data"]["interfaces"].as_array().unwrap();
    if !ifaces.is_empty() {
        assert!(
            ifaces.iter().any(|i| {
                i["rx_bytes_per_sec"].as_f64().is_some_and(|v| v >= 0.0)
                    && i["tx_bytes_per_sec"].as_f64().is_some_and(|v| v >= 0.0)
            }),
            "expected numeric >= 0.0 throughput rates on warm poll, got {ifaces:?}"
        );
    }

    let shut = call_serve(serde_json::json!({
        "protocol_version": 1,
        "request_id": "srv-shut",
        "command": "session.shutdown",
        "arguments": {}
    }));
    assert_eq!(shut["status"], "success");
    let status = child.wait().expect("wait serve exit");
    assert!(status.success());
}

#[cfg(windows)]
fn create_dir_reparse_link(link: &Path, target: &Path) {
    let status = StdCommand::new("cmd")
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

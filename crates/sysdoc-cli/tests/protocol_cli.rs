use assert_cmd::Command;
use serde_json::Value;
use sysdoc_protocol::MAX_REQUEST_BYTES;

#[allow(deprecated)]
fn engine_cmd() -> Command {
    Command::cargo_bin("sysdoc-cli").expect("sysdoc-cli binary should exist")
}

fn parse_single_ndjson_line(stdout_bytes: &[u8]) -> Value {
    let text = String::from_utf8(stdout_bytes.to_vec()).expect("stdout must be valid UTF-8");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "stdout must emit exactly one NDJSON line, got {}: {:?}",
        lines.len(),
        lines
    );
    serde_json::from_str(lines[0]).expect("stdout line must be valid JSON")
}

#[test]
fn capabilities_via_stdin_returns_canonical_status_success() {
    let req =
        r#"{"protocol_version":1,"request_id":"cap-1","command":"capabilities","arguments":{}}"#;
    let output = engine_cmd()
        .arg("--stdin")
        .write_stdin(req)
        .output()
        .expect("run sysdoc-cli");

    assert_eq!(output.status.code(), Some(0));
    let json = parse_single_ndjson_line(&output.stdout);
    assert_eq!(json["protocol_version"], 1);
    assert_eq!(json["request_id"], "cap-1");
    assert_eq!(json["status"], "success");
    assert!(json.get("ok").is_none());
    assert_eq!(json["error"], Value::Null);
    assert_eq!(json["data"]["engine_name"], "sysdoc-cli");
    assert_eq!(json["data"]["requires_elevation"], false);
}

#[test]
fn system_info_via_request_json_succeeds_without_cpu_sample() {
    let req = r#"{"protocol_version":1,"request_id":"info-1","command":"system.info","arguments":{"sample_cpu_usage":false}}"#;
    let output = engine_cmd()
        .args(["--request-json", req])
        .output()
        .expect("run sysdoc-cli");

    assert_eq!(output.status.code(), Some(0));
    let json = parse_single_ndjson_line(&output.stdout);
    assert_eq!(json["status"], "success");
    assert_eq!(json["request_id"], "info-1");
    assert!(
        json["data"]["cpu"]["logical_core_count"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );
    assert!(json["data"]["memory"]["total_bytes"].as_u64().unwrap_or(0) > 0);
    assert_eq!(json["data"]["cpu"]["global_usage_percent"], Value::Null);
}

#[test]
fn system_processes_subcommand_and_debug_logs_do_not_pollute_stdout() {
    let output = engine_cmd()
        .args([
            "--log-level",
            "debug",
            "system-processes",
            "--limit",
            "5",
            "--sort-by",
            "memory_desc",
            "--no-cpu-sample",
        ])
        .output()
        .expect("run sysdoc-cli");

    assert_eq!(output.status.code(), Some(0));
    let json = parse_single_ndjson_line(&output.stdout);
    assert_eq!(json["status"], "success");
    let procs = json["data"]["processes"]
        .as_array()
        .expect("processes array");
    assert!(procs.len() <= 5);
    assert!(!output.stderr.is_empty(), "debug logs must go to stderr");
}

#[test]
fn unicode_filter_in_system_processes_roundtrips_cleanly() {
    let req = serde_json::json!({
        "protocol_version": 1,
        "request_id": "unicode-1",
        "command": "system.processes",
        "arguments": {
            "limit": 10,
            "name_contains": "nonexistent-日本語-процесс-🚀",
            "sample_cpu_usage": false
        }
    })
    .to_string();

    let output = engine_cmd()
        .arg("--stdin")
        .write_stdin(req)
        .output()
        .expect("run sysdoc-cli");

    assert_eq!(output.status.code(), Some(0));
    let json = parse_single_ndjson_line(&output.stdout);
    assert_eq!(json["status"], "success");
    assert_eq!(json["data"]["returned_process_count"], 0);
}

#[test]
fn oversized_stdin_payload_returns_payload_too_large_not_malformed_json() {
    let oversized = vec![b'{'; MAX_REQUEST_BYTES + 128];
    let output = engine_cmd()
        .arg("--stdin")
        .write_stdin(oversized)
        .output()
        .expect("run sysdoc-cli");

    assert_eq!(output.status.code(), Some(3));
    let json = parse_single_ndjson_line(&output.stdout);
    assert_eq!(json["status"], "error");
    assert_eq!(json["error"]["code"], "PAYLOAD_TOO_LARGE");
}

#[test]
fn protocol_error_exit_codes_are_enforced() {
    // Exit 3: malformed JSON
    let bad_json = engine_cmd()
        .arg("--stdin")
        .write_stdin("{not-json")
        .output()
        .expect("malformed json");
    assert_eq!(bad_json.status.code(), Some(3));
    let j3 = parse_single_ndjson_line(&bad_json.stdout);
    assert_eq!(j3["status"], "error");
    assert_eq!(j3["error"]["code"], "MALFORMED_JSON");

    // Exit 4: unsupported protocol_version
    let bad_ver = engine_cmd()
        .arg("--stdin")
        .write_stdin(
            r#"{"protocol_version":2,"request_id":"v2","command":"capabilities","arguments":{}}"#,
        )
        .output()
        .expect("unsupported version");
    assert_eq!(bad_ver.status.code(), Some(4));
    let j4 = parse_single_ndjson_line(&bad_ver.stdout);
    assert_eq!(j4["request_id"], "v2");
    assert_eq!(j4["error"]["code"], "UNSUPPORTED_PROTOCOL_VERSION");

    // Exit 5: unknown command
    let bad_cmd = engine_cmd()
        .arg("--stdin")
        .write_stdin(
            r#"{"protocol_version":1,"request_id":"u1","command":"disk.wipe","arguments":{}}"#,
        )
        .output()
        .expect("unknown command");
    assert_eq!(bad_cmd.status.code(), Some(5));
    let j5 = parse_single_ndjson_line(&bad_cmd.stdout);
    assert_eq!(j5["error"]["code"], "UNKNOWN_COMMAND");

    // Exit 6: invalid arguments
    let bad_args = engine_cmd()
        .arg("--stdin")
        .write_stdin(r#"{"protocol_version":1,"request_id":"a1","command":"system.processes","arguments":{"limit":0}}"#)
        .output()
        .expect("invalid arguments");
    assert_eq!(bad_args.status.code(), Some(6));
    let j6 = parse_single_ndjson_line(&bad_args.stdout);
    assert_eq!(j6["error"]["code"], "INVALID_ARGUMENTS");

    // Exit 2: invalid CLI flag
    let bad_cli = engine_cmd()
        .arg("--unknown-flag")
        .output()
        .expect("invalid cli args");
    assert_eq!(bad_cli.status.code(), Some(2));
    let j2 = parse_single_ndjson_line(&bad_cli.stdout);
    assert_eq!(j2["error"]["code"], "INVALID_CLI_ARGS");
}

use std::fs;
use std::io::{BufRead, BufReader, Write};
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
fn base_cmd(guard_dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("sysdoc-cli").expect("sysdoc-cli binary should exist");
    cmd.env("SYSDOC_DATA_DIR", guard_dir);
    cmd.env_remove("SYSDOC_CUSTOM_CLEAN_ROOTS");
    cmd.env_remove("SYSDOC_CUSTOM_STARTUP_DIR");
    cmd.env_remove("SYSDOC_CUSTOM_TUNING_DIR");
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

fn create_dir_link(link_path: &Path, target_dir: &Path) -> bool {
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

fn create_file_symlink(link_path: &Path, target_file: &Path) -> bool {
    #[cfg(windows)]
    {
        let status = StdCommand::new("cmd")
            .args([
                "/c",
                "mklink",
                &link_path.to_string_lossy(),
                &target_file.to_string_lossy(),
            ])
            .status();
        matches!(status, Ok(s) if s.success())
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target_file, link_path).is_ok()
    }
}

#[test]
fn capabilities_reports_all_25_commands_and_phase5c_feature_flags() {
    let tmp = TempDir::new().unwrap();
    let guard_dir = tmp.path().join("guard");
    fs::create_dir_all(&guard_dir).unwrap();

    let (rc, resp) = run_json(
        &mut base_cmd(&guard_dir),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "p5c-cap",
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
    assert_eq!(cmds.len(), 25);
    for expected in [
        "tuning.list",
        "tuning.preview",
        "tuning.apply",
        "tuning.backups",
    ] {
        assert!(cmds.contains(&expected), "missing command {expected}");
    }

    let flags = &resp["data"]["feature_flags"];
    assert_eq!(flags["user_deny_zones"], true);
    assert_eq!(flags["dev_bloat_cleanup"], true);
    assert_eq!(flags["tuning_management"], true);
}

#[test]
fn monotonic_user_deny_zones_enforce_protection_and_fail_closed_across_all_mutating_commands() {
    let tmp = TempDir::new().unwrap();
    let guard_dir = tmp.path().join("guard");
    let clean_root = tmp.path().join("clean_sandbox");
    let startup_dir = tmp.path().join("startup_sandbox");
    let tuning_dir = tmp.path().join("tuning_sandbox");
    let protected_toml_dir = clean_root.join("vault_toml");
    let protected_env_dir = clean_root.join("vault_env");
    let future_nonexistent_dir = clean_root.join("future_vault").join("nested");

    fs::create_dir_all(&guard_dir).unwrap();
    fs::create_dir_all(&protected_toml_dir).unwrap();
    fs::create_dir_all(&protected_env_dir).unwrap();
    fs::create_dir_all(startup_dir.join("user")).unwrap();
    fs::create_dir_all(&tuning_dir).unwrap();

    let kept_a = protected_toml_dir.join("secret_a.tmp");
    let kept_b = protected_env_dir.join("secret_b.tmp");
    let deletable = clean_root.join("ephemeral.tmp");
    fs::write(&kept_a, b"protected-by-toml").unwrap();
    fs::write(&kept_b, b"protected-by-env").unwrap();
    fs::write(&deletable, b"clean-me").unwrap();
    fs::write(
        startup_dir.join("user").join("app.desktop"),
        b"[Desktop Entry]\nType=Application\nName=App\nExec=/usr/bin/app\n",
    )
    .unwrap();

    // 1. Baseline guard.status reports status="none"
    let (rc_gs0, gs0) = run_json(
        &mut base_cmd(&guard_dir),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "gs-0",
            "command": "guard.status",
            "arguments": {}
        }),
    );
    assert_eq!(rc_gs0, Some(0));
    assert_eq!(gs0["data"]["user_deny_zones_status"], "none");
    assert_eq!(gs0["data"]["user_deny_zones"].as_array().unwrap().len(), 0);

    // 2. Write BOM + CRLF + trailing-comma deny_zones.toml with existing + non-existent paths
    let toml_path = guard_dir.join("deny_zones.toml");
    let p1_escaped = serde_json::to_string(&protected_toml_dir.to_string_lossy()).unwrap();
    let p2_escaped = serde_json::to_string(&future_nonexistent_dir.to_string_lossy()).unwrap();
    let toml_body = format!(
        "\u{feff}# Monotonic user deny zones\r\nversion = 1\r\npaths = [\r\n  {p1_escaped},\r\n  {p2_escaped},\r\n]\r\n"
    );
    fs::write(&toml_path, toml_body).unwrap();

    let mut cmd_loaded = base_cmd(&guard_dir);
    cmd_loaded.env("SYSDOC_CUSTOM_CLEAN_ROOTS", &clean_root);
    cmd_loaded.env("SYSDOC_USER_DENY_ZONES", &protected_env_dir);
    let (rc_gs1, gs1) = run_json(
        &mut cmd_loaded,
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "gs-1",
            "command": "guard.status",
            "arguments": {}
        }),
    );
    assert_eq!(rc_gs1, Some(0));
    assert_eq!(gs1["data"]["user_deny_zones_status"], "loaded");
    assert_eq!(gs1["data"]["mutations_permitted"], true);
    assert_eq!(gs1["data"]["user_deny_zones"].as_array().unwrap().len(), 3);

    // 3. storage.preview -> storage.apply skips files inside both user deny zones while deleting ephemeral.tmp
    let mut cmd_prev = base_cmd(&guard_dir);
    cmd_prev.env("SYSDOC_CUSTOM_CLEAN_ROOTS", &clean_root);
    cmd_prev.env("SYSDOC_USER_DENY_ZONES", &protected_env_dir);
    let (rc_prev, j_prev) = run_json(
        &mut cmd_prev,
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sp-dz",
            "command": "storage.preview",
            "arguments": { "min_age_seconds": 0 }
        }),
    );
    assert_eq!(rc_prev, Some(0));
    assert_eq!(j_prev["data"]["total_candidates"], 1);
    assert!(j_prev["data"]["skipped"]["deny_zone"].as_u64().unwrap() >= 2);

    let tok = j_prev["data"]["approval_token"].as_str().unwrap();
    let sha = j_prev["data"]["manifest_sha256"].as_str().unwrap();
    let mut cmd_app = base_cmd(&guard_dir);
    cmd_app.env("SYSDOC_CUSTOM_CLEAN_ROOTS", &clean_root);
    cmd_app.env("SYSDOC_USER_DENY_ZONES", &protected_env_dir);
    let (rc_app, _) = run_json(
        &mut cmd_app,
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sa-dz",
            "command": "storage.apply",
            "arguments": { "approval_token": tok, "manifest_sha256": sha, "confirm": true }
        }),
    );
    assert_eq!(rc_app, Some(0));
    assert!(!deletable.exists());
    assert!(kept_a.exists());
    assert!(kept_b.exists());

    // 4. Empty deny_zones.toml (`paths = []`) can NEVER weaken built-in DenyZonePolicy (.git)
    fs::write(&toml_path, "version = 1\npaths = []\n").unwrap();
    let git_dir = clean_root.join(".git");
    fs::create_dir_all(&git_dir).unwrap();
    let git_cfg = git_dir.join("config");
    fs::write(&git_cfg, b"[core]").unwrap();

    let mut cmd_git = base_cmd(&guard_dir);
    cmd_git.env("SYSDOC_CUSTOM_CLEAN_ROOTS", &clean_root);
    let (rc_git, j_git) = run_json(
        &mut cmd_git,
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "sp-git",
            "command": "storage.preview",
            "arguments": { "min_age_seconds": 0 }
        }),
    );
    assert_eq!(rc_git, Some(0));
    let cand_paths: Vec<&str> = j_git["data"]["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["path"].as_str().unwrap())
        .collect();
    assert!(!cand_paths.iter().any(|p| p.contains(".git")));
    assert!(git_cfg.exists());

    // 5. Fail-closed exit code 8 across all 6 mutating commands when deny_zones.toml is invalid
    let invalid_cases = [
        "version = 1\npaths = []\nshell_hook = \"echo pwned\"\n".to_string(),
        "version = 1\npaths = [\"relative/path\"]\n".to_string(),
        format!("version = 1\n# {}\npaths = []\n", "x".repeat(70_000)),
    ];

    for bad_toml in invalid_cases {
        fs::write(&toml_path, bad_toml).unwrap();

        // guard.status remains readable (exit 0) and exposes status="error", mutations_permitted=false
        let (rc_bad_gs, bad_gs) = run_json(
            &mut base_cmd(&guard_dir),
            serde_json::json!({
                "protocol_version": 1,
                "request_id": "gs-err",
                "command": "guard.status",
                "arguments": {}
            }),
        );
        assert_eq!(rc_bad_gs, Some(0));
        assert_eq!(bad_gs["data"]["user_deny_zones_status"], "error");
        assert_eq!(bad_gs["data"]["mutations_permitted"], false);
        assert!(bad_gs["data"]["user_deny_zones_error"].as_str().is_some());

        let mutating_requests = [
            (
                "storage.preview",
                serde_json::json!({ "min_age_seconds": 0 }),
            ),
            (
                "storage.apply",
                serde_json::json!({
                    "approval_token": "sd2.aaaa.bbbb",
                    "manifest_sha256": "0".repeat(64),
                    "confirm": true
                }),
            ),
            (
                "startup.preview",
                serde_json::json!({ "action": "disable", "entry_id": "st-00000000" }),
            ),
            (
                "startup.apply",
                serde_json::json!({
                    "approval_token": "sd2.aaaa.bbbb",
                    "manifest_sha256": "0".repeat(64),
                    "confirm": true
                }),
            ),
            (
                "tuning.preview",
                serde_json::json!({
                    "action": "apply",
                    "lever_id": "power.active_plan",
                    "target_value_id": "performance"
                }),
            ),
            (
                "tuning.apply",
                serde_json::json!({
                    "approval_token": "sd2.aaaa.bbbb",
                    "manifest_sha256": "0".repeat(64),
                    "confirm": true
                }),
            ),
        ];

        for (cmd_name, args) in mutating_requests {
            let mut m_cmd = base_cmd(&guard_dir);
            m_cmd.env("SYSDOC_LOCK_MODE", "elevated_maintenance");
            m_cmd.env("SYSDOC_CUSTOM_CLEAN_ROOTS", &clean_root);
            m_cmd.env("SYSDOC_CUSTOM_STARTUP_DIR", &startup_dir);
            m_cmd.env("SYSDOC_CUSTOM_TUNING_DIR", &tuning_dir);
            let (rc_mut, j_mut) = run_json(
                &mut m_cmd,
                serde_json::json!({
                    "protocol_version": 1,
                    "request_id": format!("fail-closed-{cmd_name}"),
                    "command": cmd_name,
                    "arguments": args
                }),
            );
            assert_eq!(
                rc_mut,
                Some(8),
                "expected exit 8 on {cmd_name} with invalid deny_zones.toml, got {rc_mut:?}: {j_mut}"
            );
        }
    }

    // Symlinked deny_zones.toml also fails closed with exit 8 if OS privileges permit creating file symlink
    fs::remove_file(&toml_path).unwrap();
    let real_other_toml = tmp.path().join("external_deny.toml");
    fs::write(&real_other_toml, "version = 1\npaths = []\n").unwrap();
    if create_file_symlink(&toml_path, &real_other_toml) {
        let mut sym_cmd = base_cmd(&guard_dir);
        sym_cmd.env("SYSDOC_CUSTOM_CLEAN_ROOTS", &clean_root);
        let (rc_sym, _) = run_json(
            &mut sym_cmd,
            serde_json::json!({
                "protocol_version": 1,
                "request_id": "sym-dz",
                "command": "storage.preview",
                "arguments": { "min_age_seconds": 0 }
            }),
        );
        assert_eq!(rc_sym, Some(8));
    }
}

#[test]
fn developer_bloat_profiles_verify_markers_preserve_git_and_sources_and_handle_truncation() {
    let tmp = TempDir::new().unwrap();
    let guard_dir = tmp.path().join("guard");
    let ws = tmp.path().join("dev_workspace");
    let outside_dir = tmp.path().join("outside_protected");
    let cache_sandbox = tmp.path().join("dev_cache_sandbox");

    fs::create_dir_all(&guard_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    fs::create_dir_all(&cache_sandbox).unwrap();

    let outside_sentinel = outside_dir.join("sentinel.txt");
    fs::write(&outside_sentinel, b"DO-NOT-DELETE").unwrap();
    fs::write(cache_sandbox.join("wheel.whl"), b"cached-wheel").unwrap();

    // 1. Protected `.git` and real source files
    fs::create_dir_all(ws.join(".git").join("node_modules")).unwrap();
    let git_head = ws.join(".git").join("HEAD");
    let git_fake_nm = ws.join(".git").join("node_modules").join("keep.txt");
    fs::write(&git_head, b"ref: refs/heads/main\n").unwrap();
    fs::write(&git_fake_nm, b"inside-git").unwrap();

    // 2. Node.js `node_modules` with nested `node_modules` + junction escape trap
    let nm_nested = ws
        .join("web")
        .join("node_modules")
        .join("pkg_a")
        .join("node_modules")
        .join("pkg_b");
    fs::create_dir_all(&nm_nested).unwrap();
    let web_src = ws.join("web").join("index.ts");
    fs::write(&web_src, b"export const ok = true;\n").unwrap();
    fs::write(
        ws.join("web")
            .join("node_modules")
            .join("pkg_a")
            .join("index.js"),
        b"module.exports = 1;",
    )
    .unwrap();
    fs::write(nm_nested.join("index.js"), b"module.exports = 2;").unwrap();
    let _ = create_dir_link(
        &ws.join("web").join("node_modules").join("escape_link"),
        &outside_dir,
    );

    // 3. Rust `target/` WITH sibling `Cargo.toml` (eligible) vs plain `target/` WITHOUT `Cargo.toml` (preserved!)
    fs::create_dir_all(ws.join("rust_app").join("src")).unwrap();
    fs::create_dir_all(ws.join("rust_app").join("target").join("debug")).unwrap();
    let cargo_toml = ws.join("rust_app").join("Cargo.toml");
    let rust_src = ws.join("rust_app").join("src").join("main.rs");
    let rust_art = ws
        .join("rust_app")
        .join("target")
        .join("debug")
        .join("app.d");
    fs::write(&cargo_toml, b"[package]\nname = \"app\"\n").unwrap();
    fs::write(&rust_src, b"fn main() {}\n").unwrap();
    fs::write(&rust_art, b"artifact-bytes").unwrap();

    fs::create_dir_all(ws.join("assets").join("target")).unwrap();
    let plain_target_file = ws.join("assets").join("target").join("logo.png");
    fs::write(&plain_target_file, b"NOT-A-RUST-TARGET").unwrap();

    // 4. Python `.venv` WITH `pyvenv.cfg` + caches (eligible) vs `venv` WITHOUT `pyvenv.cfg` (preserved!)
    fs::create_dir_all(ws.join("py_app").join(".venv").join("lib")).unwrap();
    fs::create_dir_all(ws.join("py_app").join("__pycache__")).unwrap();
    fs::create_dir_all(ws.join("py_app").join(".pytest_cache")).unwrap();
    fs::create_dir_all(ws.join("py_app").join(".mypy_cache")).unwrap();
    fs::create_dir_all(ws.join("py_app").join(".ruff_cache")).unwrap();
    let py_src = ws.join("py_app").join("service.py");
    fs::write(&py_src, b"print('ok')\n").unwrap();
    fs::write(
        ws.join("py_app").join(".venv").join("pyvenv.cfg"),
        b"home = /usr/bin\n",
    )
    .unwrap();
    fs::write(
        ws.join("py_app").join(".venv").join("lib").join("pkg.py"),
        b"x = 1",
    )
    .unwrap();
    fs::write(
        ws.join("py_app").join("__pycache__").join("service.pyc"),
        b"pyc",
    )
    .unwrap();
    fs::write(ws.join("py_app").join(".pytest_cache").join("v"), b"1").unwrap();
    fs::write(ws.join("py_app").join(".mypy_cache").join("m"), b"2").unwrap();
    fs::write(ws.join("py_app").join(".ruff_cache").join("r"), b"3").unwrap();

    fs::create_dir_all(ws.join("notes").join("venv")).unwrap();
    let fake_venv_file = ws.join("notes").join("venv").join("keep_me.txt");
    fs::write(&fake_venv_file, b"NOT-A-PYTHON-VENV").unwrap();

    // 5. Adjustment #1: `dev-caches` MUST reject `root_path` / `path` with exit code 6
    let (rc_bad_dc, _) = run_json(
        &mut base_cmd(&guard_dir),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "dc-reject-root",
            "command": "storage.preview",
            "arguments": {
                "profile": "dev-caches",
                "root_path": ws.to_string_lossy()
            }
        }),
    );
    assert_eq!(rc_bad_dc, Some(6));

    // And `dev-caches` succeeds without `root_path` against allowlisted SYSDOC_CUSTOM_CLEAN_ROOTS
    let mut dc_cmd = base_cmd(&guard_dir);
    dc_cmd.env("SYSDOC_CUSTOM_CLEAN_ROOTS", &cache_sandbox);
    let (rc_ok_dc, j_ok_dc) = run_json(
        &mut dc_cmd,
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "dc-ok",
            "command": "storage.preview",
            "arguments": {
                "profile": "dev-caches",
                "min_age_seconds": 0
            }
        }),
    );
    assert_eq!(rc_ok_dc, Some(0));
    assert_eq!(j_ok_dc["data"]["profile"], "dev-caches");
    assert_eq!(j_ok_dc["data"]["total_candidates"], 1);

    // 6. Read-only `storage.analyze` with `dev-all` discovers exact verified artifacts (no nested double-count)
    let (rc_an, j_an) = run_json(
        &mut base_cmd(&guard_dir),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "bloat-an",
            "command": "storage.analyze",
            "arguments": {
                "path": ws.to_string_lossy(),
                "profile": "dev-all"
            }
        }),
    );
    assert_eq!(rc_an, Some(0));
    assert_eq!(j_an["data"]["profile"], "dev-all");
    let matched = j_an["data"]["matched_artifacts"].as_array().unwrap();
    // 1 node_modules (outer only) + 1 rust target + 1 .venv + 4 python tool caches = 7 artifacts
    assert_eq!(
        matched.len(),
        7,
        "unexpected matched_artifacts: {matched:?}"
    );

    // 7. Adjustment #1 truncation check: `max_candidates: 2` on `dev-node` deletes 2 files and skips non-empty dirs gracefully
    let (rc_tr_prev, j_tr_prev) = run_json(
        &mut base_cmd(&guard_dir),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "tr-prev",
            "command": "storage.preview",
            "arguments": {
                "profile": "dev-node",
                "root_path": ws.to_string_lossy(),
                "min_age_seconds": 0,
                "max_candidates": 2
            }
        }),
    );
    assert_eq!(rc_tr_prev, Some(0));
    assert_eq!(j_tr_prev["data"]["truncated"], true);
    assert_eq!(j_tr_prev["data"]["total_candidates"], 2);
    let tr_tok = j_tr_prev["data"]["approval_token"].as_str().unwrap();
    let tr_sha = j_tr_prev["data"]["manifest_sha256"].as_str().unwrap();
    let (rc_tr_app, j_tr_app) = run_json(
        &mut base_cmd(&guard_dir),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "tr-app",
            "command": "storage.apply",
            "arguments": {
                "approval_token": tr_tok,
                "manifest_sha256": tr_sha,
                "confirm": true
            }
        }),
    );
    assert_eq!(rc_tr_app, Some(0));
    assert_eq!(j_tr_app["status"], "success");

    // 8. Full `dev-all` preview -> apply -> audit.verify
    let (rc_all_prev, j_all_prev) = run_json(
        &mut base_cmd(&guard_dir),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "all-prev",
            "command": "storage.preview",
            "arguments": {
                "profile": "dev-all",
                "root_path": ws.to_string_lossy(),
                "min_age_seconds": 0
            }
        }),
    );
    assert_eq!(rc_all_prev, Some(0));
    let all_tok = j_all_prev["data"]["approval_token"].as_str().unwrap();
    let all_sha = j_all_prev["data"]["manifest_sha256"].as_str().unwrap();

    let (rc_all_app, j_all_app) = run_json(
        &mut base_cmd(&guard_dir),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "all-app",
            "command": "storage.apply",
            "arguments": {
                "approval_token": all_tok,
                "manifest_sha256": all_sha,
                "confirm": true
            }
        }),
    );
    assert_eq!(rc_all_app, Some(0));
    assert!(j_all_app["data"]["targets_deleted"].as_u64().unwrap() >= 5);

    // Verified artifacts removed
    assert!(!rust_art.exists());
    assert!(!ws.join("rust_app").join("target").exists());
    assert!(!ws.join("py_app").join(".venv").exists());
    assert!(!ws.join("py_app").join("__pycache__").exists());

    // `.git`, source files, non-Cargo `target/`, non-pyvenv `venv/`, and symlink target 100% preserved!
    assert!(git_head.exists());
    assert!(git_fake_nm.exists());
    assert!(web_src.exists());
    assert!(cargo_toml.exists());
    assert!(rust_src.exists());
    assert!(py_src.exists());
    assert!(plain_target_file.exists());
    assert!(fake_venv_file.exists());
    assert!(outside_sentinel.exists());

    let (rc_av, j_av) = run_json(
        &mut base_cmd(&guard_dir),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "av-bloat",
            "command": "audit.verify",
            "arguments": {}
        }),
    );
    assert_eq!(rc_av, Some(0));
    assert_eq!(j_av["data"]["valid"], true);
}

#[test]
fn guarded_reversible_tuning_lifecycle_lock_modes_toctou_tamper_and_restore_in_oneshot_and_serve() {
    let tmp = TempDir::new().unwrap();
    let guard_dir = tmp.path().join("guard");
    let tuning_dir = tmp.path().join("tuning_sandbox");
    fs::create_dir_all(&guard_dir).unwrap();
    fs::create_dir_all(&tuning_dir).unwrap();

    // 1. Live unprivileged host `tuning.list` succeeds without elevation on every OS
    let (rc_live, j_live) = run_json(
        &mut base_cmd(&guard_dir),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "tl-live",
            "command": "tuning.list",
            "arguments": {}
        }),
    );
    assert_eq!(rc_live, Some(0));
    assert_eq!(j_live["status"], "success");
    assert_eq!(j_live["data"]["sandbox_active"], false);
    assert!(j_live["data"]["levers"].is_array());

    // 2. Sandboxed `tuning.list` starts at "balanced"
    let mut cmd_tl = base_cmd(&guard_dir);
    cmd_tl.env("SYSDOC_CUSTOM_TUNING_DIR", &tuning_dir);
    let (rc_tl, j_tl) = run_json(
        &mut cmd_tl,
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "tl-sbx",
            "command": "tuning.list",
            "arguments": {}
        }),
    );
    assert_eq!(rc_tl, Some(0));
    assert_eq!(j_tl["data"]["sandbox_active"], true);
    assert_eq!(j_tl["data"]["levers"][0]["current_value_id"], "balanced");

    // 3. `Locked` and `Standard` fail closed with exit 8 on `tuning.apply`
    let mut cmd_p0 = base_cmd(&guard_dir);
    cmd_p0.env("SYSDOC_CUSTOM_TUNING_DIR", &tuning_dir);
    let (rc_p0, j_p0) = run_json(
        &mut cmd_p0,
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "tp-std",
            "command": "tuning.preview",
            "arguments": {
                "action": "apply",
                "lever_id": "power.active_plan",
                "target_value_id": "performance"
            }
        }),
    );
    assert_eq!(rc_p0, Some(0));
    assert_eq!(j_p0["data"]["lock_mode_allows_apply"], false);
    let tok_std = j_p0["data"]["approval_token"].as_str().unwrap().to_string();
    let sha_std = j_p0["data"]["manifest_sha256"]
        .as_str()
        .unwrap()
        .to_string();

    for mode in ["locked", "standard"] {
        let mut cmd_blk = base_cmd(&guard_dir);
        cmd_blk.env("SYSDOC_CUSTOM_TUNING_DIR", &tuning_dir);
        cmd_blk.env("SYSDOC_LOCK_MODE", mode);
        let (rc_blk, j_blk) = run_json(
            &mut cmd_blk,
            serde_json::json!({
                "protocol_version": 1,
                "request_id": format!("ta-{mode}"),
                "command": "tuning.apply",
                "arguments": {
                    "approval_token": tok_std,
                    "manifest_sha256": sha_std,
                    "confirm": true
                }
            }),
        );
        assert_eq!(rc_blk, Some(8));
        assert_eq!(j_blk["error"]["code"], "LOCK_MODE_BLOCKED");
    }

    // 4. ElevatedMaintenance preview -> TOCTOU mismatch rejection (exit 8)
    let mut cmd_toc_p = base_cmd(&guard_dir);
    cmd_toc_p.env("SYSDOC_CUSTOM_TUNING_DIR", &tuning_dir);
    cmd_toc_p.env("SYSDOC_LOCK_MODE", "elevated_maintenance");
    let (_, j_toc_p) = run_json(
        &mut cmd_toc_p,
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "tp-toc",
            "command": "tuning.preview",
            "arguments": {
                "action": "apply",
                "lever_id": "power.active_plan",
                "target_value_id": "performance"
            }
        }),
    );
    let tok_toc = j_toc_p["data"]["approval_token"].as_str().unwrap();
    let sha_toc = j_toc_p["data"]["manifest_sha256"].as_str().unwrap();

    // Mutate sandbox state behind SysDoc's back -> TOCTOU check MUST reject with exit 8
    fs::write(
        tuning_dir.join("power_plan.json"),
        r#"{"active_value_id":"power-saver"}"#,
    )
    .unwrap();
    let mut cmd_toc_a = base_cmd(&guard_dir);
    cmd_toc_a.env("SYSDOC_CUSTOM_TUNING_DIR", &tuning_dir);
    cmd_toc_a.env("SYSDOC_LOCK_MODE", "elevated_maintenance");
    let (rc_toc_a, _) = run_json(
        &mut cmd_toc_a,
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "ta-toc",
            "command": "tuning.apply",
            "arguments": {
                "approval_token": tok_toc,
                "manifest_sha256": sha_toc,
                "confirm": true
            }
        }),
    );
    assert_eq!(rc_toc_a, Some(8));

    // Reset sandbox cleanly to default ("balanced")
    fs::remove_file(tuning_dir.join("power_plan.json")).unwrap();

    // 5. Clean preview -> apply ("balanced" -> "performance") + backup receipt + replay rejection
    let mut cmd_p1 = base_cmd(&guard_dir);
    cmd_p1.env("SYSDOC_CUSTOM_TUNING_DIR", &tuning_dir);
    cmd_p1.env("SYSDOC_LOCK_MODE", "elevated_maintenance");
    let (rc_p1, j_p1) = run_json(
        &mut cmd_p1,
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "tp-1",
            "command": "tuning.preview",
            "arguments": {
                "action": "apply",
                "lever_id": "power.active_plan",
                "target_value_id": "performance"
            }
        }),
    );
    assert_eq!(rc_p1, Some(0));
    let tok1 = j_p1["data"]["approval_token"].as_str().unwrap().to_string();
    let sha1 = j_p1["data"]["manifest_sha256"]
        .as_str()
        .unwrap()
        .to_string();

    let mut cmd_a1 = base_cmd(&guard_dir);
    cmd_a1.env("SYSDOC_CUSTOM_TUNING_DIR", &tuning_dir);
    cmd_a1.env("SYSDOC_LOCK_MODE", "elevated_maintenance");
    let (rc_a1, j_a1) = run_json(
        &mut cmd_a1,
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "ta-1",
            "command": "tuning.apply",
            "arguments": {
                "approval_token": tok1,
                "manifest_sha256": sha1,
                "confirm": true
            }
        }),
    );
    assert_eq!(rc_a1, Some(0));
    assert_eq!(j_a1["data"]["previous_value_id"], "balanced");
    assert_eq!(j_a1["data"]["resulting_value_id"], "performance");
    assert_eq!(j_a1["data"]["post_check_verified"], true);
    let backup_id = j_a1["data"]["backup_id"].as_str().unwrap().to_string();
    let backup_path = j_a1["data"]["backup_path"].as_str().unwrap().to_string();
    assert!(backup_id.starts_with("tbk-"));

    // Replay of consumed token -> exit 9
    let mut cmd_rep = base_cmd(&guard_dir);
    cmd_rep.env("SYSDOC_CUSTOM_TUNING_DIR", &tuning_dir);
    cmd_rep.env("SYSDOC_LOCK_MODE", "elevated_maintenance");
    let (rc_rep, j_rep) = run_json(
        &mut cmd_rep,
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "ta-replay",
            "command": "tuning.apply",
            "arguments": {
                "approval_token": tok1,
                "manifest_sha256": sha1,
                "confirm": true
            }
        }),
    );
    assert_eq!(rc_rep, Some(9));
    assert_eq!(j_rep["error"]["code"], "TOKEN_REPLAYED");

    // 6. Adjustment #4: Tampering with backup HMAC/payload is caught in `tuning.backups` AND `tuning.preview`
    let orig_backup_bytes = fs::read(&backup_path).unwrap();
    let tampered_str = String::from_utf8(orig_backup_bytes.clone())
        .unwrap()
        .replace("\"balanced\"", "\"power-saver\"");
    fs::write(&backup_path, tampered_str).unwrap();

    let (rc_bk_bad, j_bk_bad) = run_json(
        &mut base_cmd(&guard_dir),
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "tb-bad",
            "command": "tuning.backups",
            "arguments": {}
        }),
    );
    assert_eq!(rc_bk_bad, Some(0));
    assert_eq!(j_bk_bad["data"]["backups"][0]["checksum_valid"], false);

    let mut cmd_rp_bad = base_cmd(&guard_dir);
    cmd_rp_bad.env("SYSDOC_CUSTOM_TUNING_DIR", &tuning_dir);
    cmd_rp_bad.env("SYSDOC_LOCK_MODE", "elevated_maintenance");
    let (rc_rp_bad, _) = run_json(
        &mut cmd_rp_bad,
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "tp-rest-bad",
            "command": "tuning.preview",
            "arguments": {
                "action": "restore",
                "backup_id": backup_id
            }
        }),
    );
    assert_eq!(rc_rp_bad, Some(8));

    // Restore untampered backup file
    fs::write(&backup_path, &orig_backup_bytes).unwrap();

    // 7. Adjustment #4: Pre-mutation `audit.jsonl` integrity check fails with exit 10 BEFORE mutating state
    let mut cmd_rp_ok = base_cmd(&guard_dir);
    cmd_rp_ok.env("SYSDOC_CUSTOM_TUNING_DIR", &tuning_dir);
    cmd_rp_ok.env("SYSDOC_LOCK_MODE", "elevated_maintenance");
    let (rc_rp_ok, j_rp_ok) = run_json(
        &mut cmd_rp_ok,
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "tp-rest-1",
            "command": "tuning.preview",
            "arguments": {
                "action": "restore",
                "backup_id": backup_id
            }
        }),
    );
    assert_eq!(rc_rp_ok, Some(0));
    let tok_rest_1 = j_rp_ok["data"]["approval_token"].as_str().unwrap();
    let sha_rest_1 = j_rp_ok["data"]["manifest_sha256"].as_str().unwrap();

    let audit_path = guard_dir.join("audit.jsonl");
    let orig_audit_bytes = fs::read(&audit_path).unwrap();
    fs::write(&audit_path, b"{\"corrupted\":true}\n").unwrap();

    let mut cmd_aud_bad = base_cmd(&guard_dir);
    cmd_aud_bad.env("SYSDOC_CUSTOM_TUNING_DIR", &tuning_dir);
    cmd_aud_bad.env("SYSDOC_LOCK_MODE", "elevated_maintenance");
    let (rc_aud_bad, j_aud_bad) = run_json(
        &mut cmd_aud_bad,
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "ta-aud-bad",
            "command": "tuning.apply",
            "arguments": {
                "approval_token": tok_rest_1,
                "manifest_sha256": sha_rest_1,
                "confirm": true
            }
        }),
    );
    assert_eq!(rc_aud_bad, Some(10));
    assert_eq!(j_aud_bad["error"]["code"], "AUDIT_CHAIN_CORRUPTED");
    fs::write(&audit_path, &orig_audit_bytes).unwrap();

    // 8. Verified restore via `serve` session back to "balanced" + `audit.verify`
    let mut child = StdCommand::new(engine_bin_path())
        .arg("serve")
        .env("SYSDOC_DATA_DIR", &guard_dir)
        .env("SYSDOC_CUSTOM_TUNING_DIR", &tuning_dir)
        .env("SYSDOC_LOCK_MODE", "elevated_maintenance")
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
            "request_id": "srv-tp-rest",
            "command": "tuning.preview",
            "arguments": {
                "action": "restore",
                "backup_id": backup_id
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let srv_prev: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(srv_prev["status"], "success");
    let srv_tok = srv_prev["data"]["approval_token"].as_str().unwrap();
    let srv_sha = srv_prev["data"]["manifest_sha256"].as_str().unwrap();

    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "protocol_version": 1,
            "request_id": "srv-ta-rest",
            "command": "tuning.apply",
            "arguments": {
                "approval_token": srv_tok,
                "manifest_sha256": srv_sha,
                "confirm": true
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    let srv_app: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(srv_app["status"], "success");
    assert_eq!(srv_app["data"]["action"], "restore");
    assert_eq!(srv_app["data"]["previous_value_id"], "performance");
    assert_eq!(srv_app["data"]["resulting_value_id"], "balanced");
    assert_eq!(srv_app["data"]["post_check_verified"], true);

    writeln!(
        stdin,
        r#"{{"protocol_version":1,"request_id":"srv-av","command":"audit.verify","arguments":{{}}}}"#
    )
    .unwrap();
    stdin.flush().unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    let srv_av: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(srv_av["data"]["valid"], true);

    writeln!(
        stdin,
        r#"{{"protocol_version":1,"request_id":"srv-bye","command":"session.shutdown","arguments":{{}}}}"#
    )
    .unwrap();
    stdin.flush().unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(0));
}

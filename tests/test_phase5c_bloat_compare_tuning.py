"""Cross-OS end-to-end integration tests for Phase 5C features:
- Monotonic user-defined `deny_zones.toml` (`sysdoc guard deny-zones`)
- Marker-verified developer bloat cleanup profiles (`sysdoc storage bloat`)
- Controlled A/B workload trace benchmarking (`sysdoc diag compare`)
- Guarded reversible tuning levers & startup-set rollback receipts (`sysdoc tuning`)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from sysdoc.engine_client import EngineClient
from sysdoc.main import main as cli_main


def _write_trace_fixture(
    trace_path: Path,
    samples: list[dict[str, Any]],
    *,
    trace_id: str = "trc-ab-001",
    os_name: str = "linux",
    cpu_brand: str = "Synthetic Test CPU",
    logical_cores: int = 8,
    total_duration_ms: int | None = None,
    workload_exit_code: int | None = 0,
    workload_duration_ms: int | None = None,
) -> Path:
    dur_ms = total_duration_ms if total_duration_ms is not None else max(1000, len(samples) * 1000)
    wl_res: dict[str, Any] | None = None
    if workload_exit_code is not None:
        wl_res = {
            "command": ["synthetic-bench", "--run"],
            "exit_code": workload_exit_code,
            "timed_out": False,
            "duration_ms": workload_duration_ms if workload_duration_ms is not None else dur_ms,
        }

    header = {
        "record_type": "trace_header",
        "schema_version": 1,
        "trace_id": trace_id,
        "started_at_epoch_ms": 1797339200000,
        "started_at_iso": "2026-12-14T15:33:20.000Z",
        "interval_seconds": 1.0,
        "max_duration_seconds": 30.0,
        "workload_command": ["synthetic-bench", "--run"] if wl_res is not None else None,
        "platform": {"os": os_name, "arch": "x86_64"},
        "hardware_inventory": {
            "cpu": {
                "brand": cpu_brand,
                "arch": "x86_64",
                "logical_core_count": logical_cores,
                "base_frequency_mhz": 3200,
            },
            "memory": {"total_bytes": 16 * 1024**3, "total_swap_bytes": 8 * 1024**3},
        },
    }
    footer = {
        "record_type": "trace_footer",
        "schema_version": 1,
        "trace_id": trace_id,
        "ended_at_epoch_ms": 1797339200000 + dur_ms,
        "ended_at_iso": "2026-12-14T15:33:25.000Z",
        "sample_count": len(samples),
        "total_duration_ms": dur_ms,
        "stop_reason": "workload_exited" if wl_res is not None else "duration_reached",
        "workload_result": wl_res,
    }
    lines = [json.dumps(header, separators=(",", ":"))]
    for s in samples:
        lines.append(json.dumps(s, separators=(",", ":")))
    lines.append(json.dumps(footer, separators=(",", ":")))
    trace_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return trace_path


def _make_ab_sample(
    idx: int,
    *,
    cpu_pct: float = 20.0,
    avail_ram_gib: float = 10.0,
    used_swap_mib: int = 0,
    temp_c: float | None = 55.0,
    power_source: str = "ac",
) -> dict[str, Any]:
    total_ram = 16 * 1024**3
    avail_ram = int(avail_ram_gib * (1024**3))
    used_ram = total_ram - avail_ram
    readings = (
        [{"label": "CPU Package", "temperature_celsius": temp_c, "critical_celsius": 100.0}]
        if temp_c is not None
        else []
    )
    return {
        "record_type": "sample",
        "sample_index": idx,
        "timestamp_epoch_ms": 1797339200000 + idx * 1000,
        "timestamp_iso": f"2026-12-14T15:33:{20 + idx:02d}.000Z",
        "elapsed_ms": idx * 1000,
        "system_info": {
            "os": {"name": "Linux", "hostname": "BENCH", "arch": "x86_64", "uptime_seconds": 300},
            "cpu": {
                "brand": "Synthetic Test CPU",
                "logical_core_count": 8,
                "frequency_mhz": 3400,
                "global_usage_percent": cpu_pct,
            },
            "memory": {
                "total_bytes": total_ram,
                "available_bytes": avail_ram,
                "used_bytes": used_ram,
                "usage_percent": round((used_ram / total_ram) * 100.0, 2),
                "total_swap_bytes": 8 * 1024**3,
                "used_swap_bytes": used_swap_mib * 1024**2,
            },
        },
        "top_processes": [],
        "sensors": {"readings": readings, "availability_notes": []},
        "power_state": {
            "power_source": power_source,
            "active_power_plan": "Balanced",
            "batteries": [],
        },
        "network": {"warm_sample": True, "interfaces": []},
    }


def _clean_env(monkeypatch: pytest.MonkeyPatch, guard_dir: Path) -> None:
    monkeypatch.setenv("SYSDOC_DATA_DIR", str(guard_dir))
    for var in (
        "SYSDOC_CUSTOM_CLEAN_ROOTS",
        "SYSDOC_CUSTOM_STARTUP_DIR",
        "SYSDOC_CUSTOM_TUNING_DIR",
        "SYSDOC_USER_DENY_ZONES",
        "SYSDOC_LOCK_MODE",
    ):
        monkeypatch.delenv(var, raising=False)


def test_capabilities_25_commands_and_guard_deny_zones_cli(
    compiled_engine_bin: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    guard_dir = tmp_path / "guard"
    guard_dir.mkdir()
    _clean_env(monkeypatch, guard_dir)

    client = EngineClient(engine_bin=compiled_engine_bin)
    caps = client.get_capabilities()
    assert len(caps.supported_commands) >= 25
    assert caps.feature_flags.user_deny_zones is True
    assert caps.feature_flags.dev_bloat_cleanup is True
    assert caps.feature_flags.tuning_management is True

    vault_dir = tmp_path / "my_vault" / "future_child"
    env_vault = tmp_path / "env_vault"
    env_vault.mkdir()
    monkeypatch.setenv("SYSDOC_USER_DENY_ZONES", str(env_vault))

    # 1. Add user deny-zone via Python CLI -> round-trip verified by Rust engine
    rc_add = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "guard",
            "deny-zones",
            "add",
            str(vault_dir),
            "--json",
        ]
    )
    assert rc_add == 0
    add_payload = json.loads(capsys.readouterr().out)
    assert add_payload["status"] == "success"
    assert add_payload["action"] == "added"
    assert len(add_payload["user_deny_zones"]) == 2

    # 2. Human-readable `guard status` and `guard deny-zones list`
    rc_st = cli_main(["--engine-bin", str(compiled_engine_bin), "guard", "status"])
    assert rc_st == 0
    st_out = capsys.readouterr().out
    assert "User Deny Zones   : loaded (2 active)" in st_out

    rc_ls = cli_main(["--engine-bin", str(compiled_engine_bin), "guard", "deny-zones", "list"])
    assert rc_ls == 0
    assert "Active Zones: 2" in capsys.readouterr().out

    # 3. Adjustment #2: Reject relative paths, `..`, env-var removal, and embedded floor removal
    for bad_path in ("relative/sub", str(tmp_path / "a" / ".." / "b")):
        rc_bad = cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "guard",
                "deny-zones",
                "add",
                bad_path,
                "--json",
            ]
        )
        assert rc_bad == 2
        err_obj = json.loads(capsys.readouterr().out)
        assert err_obj["status"] == "error"

    # Attempt to remove SYSDOC_USER_DENY_ZONES entry -> exit 2
    rc_rem_env = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "guard",
            "deny-zones",
            "remove",
            str(env_vault),
            "--json",
        ]
    )
    assert rc_rem_env == 2
    assert (
        json.loads(capsys.readouterr().out)["error"]["code"] == "ENV_DENY_ZONE_IMMUTABLE_VIA_TOML"
    )

    # Attempt to remove embedded built-in home deny zone -> exit 2
    rc_rem_home = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "guard",
            "deny-zones",
            "remove",
            str(Path.home()),
            "--json",
        ]
    )
    assert rc_rem_home == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "EMBEDDED_DENY_ZONE_IMMUTABLE"

    # 4. Remove TOML entry cleanly
    rc_rem_ok = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "guard",
            "deny-zones",
            "remove",
            str(vault_dir),
            "--json",
        ]
    )
    assert rc_rem_ok == 0
    rem_payload = json.loads(capsys.readouterr().out)
    assert rem_payload["action"] == "removed"
    assert len(rem_payload["user_deny_zones"]) == 1  # env_vault remains active


def test_storage_bloat_profiles_analyze_clean_and_user_deny_zone_protection(
    compiled_engine_bin: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    guard_dir = tmp_path / "guard"
    ws = tmp_path / "projects_ws"
    guard_dir.mkdir()
    ws.mkdir()
    _clean_env(monkeypatch, guard_dir)

    # 1. `storage bloat profiles` text & JSON
    assert cli_main(["--engine-bin", str(compiled_engine_bin), "storage", "bloat", "profiles"]) == 0
    assert "dev-rust" in capsys.readouterr().out

    assert (
        cli_main(
            ["--engine-bin", str(compiled_engine_bin), "storage", "bloat", "profiles", "--json"]
        )
        == 0
    )
    prof_json = json.loads(capsys.readouterr().out)
    assert len(prof_json["profiles"]) == 5

    # 2. Populate workspace with verified artifacts, unverified decoys, and a user-denied project
    (ws / "crate_a" / "target" / "debug").mkdir(parents=True)
    (ws / "crate_a" / "Cargo.toml").write_text('[package]\nname = "a"\n', encoding="utf-8")
    (ws / "crate_a" / "target" / "debug" / "out.bin").write_bytes(b"rust-build-output")

    (ws / "decoy_target" / "target").mkdir(parents=True)
    decoy_file = ws / "decoy_target" / "target" / "important.dat"
    decoy_file.write_bytes(b"keep-me")

    (ws / "py_svc" / ".venv" / "lib").mkdir(parents=True)
    (ws / "py_svc" / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    (ws / "py_svc" / ".venv" / "lib" / "dep.py").write_text("x = 1\n", encoding="utf-8")

    protected_proj = ws / "frozen_vendor"
    (protected_proj / "node_modules" / "pkg").mkdir(parents=True)
    protected_nm_file = protected_proj / "node_modules" / "pkg" / "index.js"
    protected_nm_file.write_text("module.exports = 42;\n", encoding="utf-8")

    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "guard",
                "deny-zones",
                "add",
                str(protected_proj),
            ]
        )
        == 0
    )
    capsys.readouterr()

    # 3. Adjustment #1: `dev-caches` rejects workspace path
    rc_dc_err = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "storage",
            "bloat",
            "clean",
            str(ws),
            "--profile",
            "dev-caches",
            "--dry-run",
        ]
    )
    assert rc_dc_err != 0
    capsys.readouterr()

    # 4. `storage bloat analyze` read-only
    rc_an = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "storage",
            "bloat",
            "analyze",
            str(ws),
            "--profile",
            "dev-all",
            "--json",
        ]
    )
    assert rc_an == 0
    an_data = json.loads(capsys.readouterr().out)["data"]
    assert an_data["profile"] == "dev-all"
    assert (
        len(an_data["matched_artifacts"]) == 2
    )  # crate_a/target + py_svc/.venv (frozen_vendor skipped!)

    # 5. `storage bloat clean --dry-run` -> `--apply --approval-token ... --yes`
    rc_prev = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "storage",
            "bloat",
            "clean",
            str(ws),
            "--profile",
            "dev-all",
            "--dry-run",
            "--json",
        ]
    )
    assert rc_prev == 0
    prev_data = json.loads(capsys.readouterr().out)["data"]
    assert prev_data["total_candidates"] > 0

    rc_app = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "storage",
            "bloat",
            "clean",
            str(ws),
            "--profile",
            "dev-all",
            "--apply",
            "--approval-token",
            prev_data["approval_token"],
            "--manifest-sha256",
            prev_data["manifest_sha256"],
            "--yes",
            "--json",
        ]
    )
    assert rc_app == 0
    app_data = json.loads(capsys.readouterr().out)["data"]
    assert app_data["post_check_verified"] is True

    assert not (ws / "crate_a" / "target").exists()
    assert not (ws / "py_svc" / ".venv").exists()
    assert (ws / "crate_a" / "Cargo.toml").exists()
    assert decoy_file.exists()
    assert protected_nm_file.exists()


def test_diag_compare_verdicts_environmental_validity_and_edge_cases(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    base_trace = _write_trace_fixture(
        tmp_path / "base.jsonl",
        [
            _make_ab_sample(0, cpu_pct=18.0, avail_ram_gib=9.0, temp_c=54.0),
            _make_ab_sample(1, cpu_pct=72.0, avail_ram_gib=8.5, temp_c=76.0),
            _make_ab_sample(2, cpu_pct=75.0, avail_ram_gib=8.2, temp_c=79.0),
        ],
        trace_id="trc-base",
        workload_duration_ms=4000,
    )
    cand_improved = _write_trace_fixture(
        tmp_path / "cand_fast.jsonl",
        [
            _make_ab_sample(0, cpu_pct=16.0, avail_ram_gib=11.0, temp_c=53.0),
            _make_ab_sample(1, cpu_pct=45.0, avail_ram_gib=10.6, temp_c=65.0),
            _make_ab_sample(2, cpu_pct=48.0, avail_ram_gib=10.4, temp_c=67.0),
        ],
        trace_id="trc-cand-fast",
        workload_duration_ms=2800,
    )

    # 1. Telemetry + external metric improvement (`--higher-is-better`)
    rc_imp = cli_main(
        [
            "diag",
            "compare",
            str(base_trace),
            str(cand_improved),
            "--metric-name",
            "1% Low FPS",
            "--baseline-metric",
            "88.0",
            "--candidate-metric",
            "109.5",
            "--higher-is-better",
            "--json",
        ]
    )
    assert rc_imp == 0
    imp_json = json.loads(capsys.readouterr().out)
    assert imp_json["environment_valid"] is True
    assert imp_json["verdict"] == "improved"
    assert imp_json["external_metric"]["outcome"] == "improved"

    # Human-readable formatter check
    assert cli_main(["diag", "compare", str(base_trace), str(cand_improved)]) == 0
    assert "Controlled A/B Workload Comparison [IMPROVED]" in capsys.readouterr().out

    # 2. External metric regression (`--lower-is-better` build time got slower)
    rc_reg = cli_main(
        [
            "diag",
            "compare",
            str(base_trace),
            str(base_trace),
            "--metric-name",
            "Cargo Build (s)",
            "--baseline-metric",
            "20.0",
            "--candidate-metric",
            "26.4",
            "--lower-is-better",
            "--json",
        ]
    )
    assert rc_reg == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "regressed"

    # 3. Same trace without external metric -> `no_measurable_difference`
    rc_same = cli_main(["diag", "compare", str(base_trace), str(base_trace), "--json"])
    assert rc_same == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "no_measurable_difference"

    # 4. Missing sensors degrade honestly (`insufficient_sensor_data`) while staying valid
    no_sens_a = _write_trace_fixture(
        tmp_path / "nosens_a.jsonl",
        [
            _make_ab_sample(0, cpu_pct=12.0, temp_c=None),
            _make_ab_sample(1, cpu_pct=40.0, temp_c=None),
        ],
    )
    no_sens_b = _write_trace_fixture(
        tmp_path / "nosens_b.jsonl",
        [
            _make_ab_sample(0, cpu_pct=14.0, temp_c=None),
            _make_ab_sample(1, cpu_pct=20.0, temp_c=None),
        ],
        workload_duration_ms=1500,
    )
    rc_ns = cli_main(["diag", "compare", str(no_sens_a), str(no_sens_b), "--json"])
    assert rc_ns == 0
    ns_json = json.loads(capsys.readouterr().out)
    assert ns_json["environment_valid"] is True
    assert "insufficient_sensor_data" in ns_json["availability_notes"]

    # 5. Environmental mismatches (power source, starting CPU spike, exit code) -> inconclusive
    batt_trace = _write_trace_fixture(
        tmp_path / "battery.jsonl",
        [_make_ab_sample(0, cpu_pct=18.0, power_source="battery")],
    )
    rc_mm = cli_main(["diag", "compare", str(base_trace), str(batt_trace), "--json"])
    assert rc_mm == 0
    mm_json = json.loads(capsys.readouterr().out)
    assert mm_json["environment_valid"] is False
    assert mm_json["verdict"] == "inconclusive_environment_mismatch"

    failed_wl_trace = _write_trace_fixture(
        tmp_path / "failed_wl.jsonl",
        [_make_ab_sample(0, cpu_pct=18.0, temp_c=54.0)],
        workload_exit_code=1,
    )
    assert cli_main(["diag", "compare", str(base_trace), str(failed_wl_trace), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "inconclusive_environment_mismatch"

    # 6. Adjustment #6 edge cases:
    # 6a. All-or-none external metric flags -> exit 2
    rc_inc = cli_main(
        [
            "diag",
            "compare",
            str(base_trace),
            str(cand_improved),
            "--metric-name",
            "FPS",
            "--baseline-metric",
            "60",
            "--candidate-metric",
            "75",
            "--json",
        ]
    )
    assert rc_inc == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "INCOMPLETE_EXTERNAL_METRIC_ARGS"

    # 6b. Non-finite NaN / Inf -> exit 2
    for bad_num in ("nan", "inf", "-inf"):
        rc_nan = cli_main(
            [
                "diag",
                "compare",
                str(base_trace),
                str(cand_improved),
                "--metric-name",
                "FPS",
                f"--baseline-metric={bad_num}",
                "--candidate-metric",
                "75",
                "--higher-is-better",
                "--json",
            ]
        )
        assert rc_nan == 2
        assert json.loads(capsys.readouterr().out)["error"]["code"] == "NON_FINITE_EXTERNAL_METRIC"

    # 6c. Baseline = 0 division-by-zero guard -> delta_percent is null
    rc_zero = cli_main(
        [
            "diag",
            "compare",
            str(base_trace),
            str(cand_improved),
            "--metric-name",
            "Throughput",
            "--baseline-metric",
            "0",
            "--candidate-metric",
            "42.5",
            "--higher-is-better",
            "--json",
        ]
    )
    assert rc_zero == 0
    zero_json = json.loads(capsys.readouterr().out)
    assert zero_json["external_metric"]["delta_percent"] is None
    assert zero_json["verdict"] == "improved"

    # 6d. 0-sample trace handled cleanly without IndexError
    empty_samples_trace = _write_trace_fixture(tmp_path / "zero_samples.jsonl", [])
    rc_empty = cli_main(["diag", "compare", str(empty_samples_trace), str(base_trace), "--json"])
    assert rc_empty == 0
    empty_json = json.loads(capsys.readouterr().out)
    assert empty_json["environment_valid"] is False
    assert empty_json["verdict"] == "inconclusive_environment_mismatch"


def test_tuning_cli_power_set_backups_restore_and_startup_set_with_partial_failure_receipt(
    compiled_engine_bin: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    guard_dir = tmp_path / "guard"
    tuning_dir = tmp_path / "tuning_sandbox"
    startup_dir = tmp_path / "startup_sandbox"
    guard_dir.mkdir()
    tuning_dir.mkdir()
    (startup_dir / "user").mkdir(parents=True)
    _clean_env(monkeypatch, guard_dir)
    monkeypatch.setenv("SYSDOC_CUSTOM_TUNING_DIR", str(tuning_dir))
    monkeypatch.setenv("SYSDOC_CUSTOM_STARTUP_DIR", str(startup_dir))
    monkeypatch.setenv("SYSDOC_LOCK_MODE", "elevated_maintenance")

    # 1. `sysdoc tuning list`
    assert cli_main(["--engine-bin", str(compiled_engine_bin), "tuning", "list"]) == 0
    assert "power.active_plan" in capsys.readouterr().out

    # 2. `sysdoc tuning power set performance` (default dry-run) -> `--apply --yes`
    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "tuning",
                "power",
                "set",
                "performance",
                "--json",
            ]
        )
        == 0
    )
    t_prev = json.loads(capsys.readouterr().out)["data"]
    assert t_prev["proposed_value_id"] == "performance"

    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "tuning",
                "power",
                "set",
                "performance",
                "--apply",
                "--approval-token",
                t_prev["approval_token"],
                "--manifest-sha256",
                t_prev["manifest_sha256"],
                "--yes",
                "--json",
            ]
        )
        == 0
    )
    t_app = json.loads(capsys.readouterr().out)["data"]
    assert t_app["resulting_value_id"] == "performance"
    tbk_id = t_app["backup_id"]

    # 3. `sysdoc tuning backups` & `sysdoc tuning restore <tbk_id>`
    assert cli_main(["--engine-bin", str(compiled_engine_bin), "tuning", "backups"]) == 0
    assert tbk_id in capsys.readouterr().out

    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "tuning",
                "restore",
                tbk_id,
                "--dry-run",
                "--json",
            ]
        )
        == 0
    )
    tr_prev = json.loads(capsys.readouterr().out)["data"]

    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "tuning",
                "restore",
                tbk_id,
                "--apply",
                "--approval-token",
                tr_prev["approval_token"],
                "--manifest-sha256",
                tr_prev["manifest_sha256"],
                "--yes",
                "--json",
            ]
        )
        == 0
    )
    tr_app = json.loads(capsys.readouterr().out)["data"]
    assert tr_app["resulting_value_id"] == "balanced"

    # 4. `sysdoc tuning startup-set` round-trip + tamper rejection + partial-failure rollback!
    (startup_dir / "user" / "alpha.desktop").write_text(
        "[Desktop Entry]\nType=Application\nName=AlphaHelper\nExec=/usr/bin/alpha\n",
        encoding="utf-8",
    )
    (startup_dir / "user" / "beta.desktop").write_text(
        "[Desktop Entry]\nType=Application\nName=BetaSync\nExec=/usr/bin/beta\n",
        encoding="utf-8",
    )
    client = EngineClient(engine_bin=compiled_engine_bin)
    entries = client.list_startup(scope="user").entries
    assert len(entries) == 2
    eid_a, eid_b = entries[0].entry_id, entries[1].entry_id

    # Preview startup-set
    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "tuning",
                "startup-set",
                "preview",
                "--entry",
                eid_a,
                "--entry",
                eid_b,
                "--json",
            ]
        )
        == 0
    )
    ss_prev = json.loads(capsys.readouterr().out)
    assert ss_prev["entry_count"] == 2

    # Full startup-set apply
    full_receipt = tmp_path / "full_startup_receipt.json"
    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "tuning",
                "startup-set",
                "apply",
                "--entry",
                eid_a,
                "--entry",
                eid_b,
                "--output",
                str(full_receipt),
                "--yes",
                "--json",
            ]
        )
        == 0
    )
    ss_app = json.loads(capsys.readouterr().out)
    assert ss_app["status"] == "applied"
    assert ss_app["applied_count"] == 2

    # Tampered receipt fails closed with exit 2
    tampered_receipt = tmp_path / "tampered_receipt.json"
    tampered_obj = json.loads(full_receipt.read_text(encoding="utf-8"))
    tampered_obj["action"] = "enable"
    tampered_receipt.write_text(json.dumps(tampered_obj), encoding="utf-8")
    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "tuning",
                "startup-set",
                "restore",
                str(tampered_receipt),
                "--yes",
                "--json",
            ]
        )
        == 2
    )
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "RECEIPT_INTEGRITY_MISMATCH"

    # Untampered restore re-enables both entries
    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "tuning",
                "startup-set",
                "restore",
                str(full_receipt),
                "--yes",
                "--json",
            ]
        )
        == 0
    )
    ss_res = json.loads(capsys.readouterr().out)
    assert ss_res["restored_count"] == 2
    assert all(e.state == "enabled" for e in client.list_startup(scope="user").entries)

    # Adjustment #5: Partial failure STILL writes SHA-256 rollback receipt & exits non-zero!
    partial_receipt = tmp_path / "partial_startup_receipt.json"
    rc_partial = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "tuning",
            "startup-set",
            "apply",
            "--entry",
            eid_a,
            "--entry",
            "st-missing999999",
            "--output",
            str(partial_receipt),
            "--yes",
            "--json",
        ]
    )
    assert rc_partial != 0
    partial_out = json.loads(capsys.readouterr().out)
    assert partial_out["status"] == "partial_failure"
    assert partial_out["applied_count"] == 1
    assert partial_out["failed_entry_id"] == "st-missing999999"
    assert partial_receipt.is_file()

    # Roll back partial edits in one command from the partial_failure receipt!
    rc_partial_restore = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "tuning",
            "startup-set",
            "restore",
            str(partial_receipt),
            "--yes",
            "--json",
        ]
    )
    assert rc_partial_restore == 0
    restored_partial = json.loads(capsys.readouterr().out)
    assert restored_partial["restored_count"] == 1
    assert restored_partial["source_receipt_status"] == "partial_failure"
    assert all(e.state == "enabled" for e in client.list_startup(scope="user").entries)
    assert client.verify_audit().valid is True

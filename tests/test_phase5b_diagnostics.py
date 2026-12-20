"""End-to-end and deterministic fixture tests for `logs.recent` and `sysdoc.diagnostics`."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from sysdoc.diagnostics import analyze_trace_file, load_trace_file
from sysdoc.engine_client import EngineClient
from sysdoc.main import main as cli_main


def _create_dir_link_or_junction(link_path: Path, target_dir: Path) -> bool:
    if os.name == "nt":
        res = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_path), str(target_dir)],
            capture_output=True,
            check=False,
        )
        return res.returncode == 0
    try:
        os.symlink(target_dir, link_path, target_is_directory=True)
        return True
    except OSError:
        return False


def _iso_utc(dt: datetime) -> str:
    ms = int(dt.timestamp() * 1000) % 1000
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms:03d}Z"


def _write_synthetic_trace(
    trace_path: Path,
    samples: list[dict[str, Any]],
    *,
    base_freq_mhz: int = 3000,
) -> Path:
    header = {
        "record_type": "trace_header",
        "schema_version": 1,
        "trace_id": "trc-synthetic001",
        "started_at_epoch_ms": 1797339200000,
        "started_at_iso": "2026-12-14T15:33:20.000Z",
        "interval_seconds": 1.0,
        "max_duration_seconds": 10.0,
        "workload_command": None,
        "platform": {"os": "linux", "arch": "x86_64"},
        "hardware_inventory": {
            "cpu": {
                "brand": "Synthetic CPU",
                "arch": "x86_64",
                "logical_core_count": 8,
                "base_frequency_mhz": base_freq_mhz,
            },
            "memory": {"total_bytes": 16 * 1024**3, "total_swap_bytes": 8 * 1024**3},
        },
    }
    footer = {
        "record_type": "trace_footer",
        "schema_version": 1,
        "trace_id": "trc-synthetic001",
        "ended_at_epoch_ms": 1797339200000 + len(samples) * 1000,
        "ended_at_iso": "2026-12-14T15:33:25.000Z",
        "sample_count": len(samples),
        "total_duration_ms": len(samples) * 1000,
        "stop_reason": "duration_reached",
        "workload_result": None,
    }
    lines = [json.dumps(header, separators=(",", ":"))]
    for s in samples:
        lines.append(json.dumps(s, separators=(",", ":")))
    lines.append(json.dumps(footer, separators=(",", ":")))
    trace_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return trace_path


def _make_sample(
    idx: int,
    *,
    avail_ram_bytes: int = 8 * 1024**3,
    total_ram_bytes: int = 16 * 1024**3,
    used_swap_bytes: int = 0,
    cpu_pct: float = 15.0,
    freq_mhz: int = 3200,
    sensor_readings: list[dict[str, Any]] | None = None,
    power_source: str = "ac",
    power_plan: str | None = "Balanced",
    batteries: list[dict[str, Any]] | None = None,
    warm_net: bool = False,
    rx_bps: float | None = None,
    tx_bps: float | None = None,
    link_speed_mbps: int | None = 1000,
    top_proc_rss: int = 120 * 1024**2,
    top_proc_cpu: float = 10.0,
) -> dict[str, Any]:
    ts_ms = 1797339200000 + idx * 1000
    ts_iso = f"2026-12-14T15:33:{20 + idx:02d}.000Z"
    return {
        "record_type": "sample",
        "sample_index": idx,
        "timestamp_epoch_ms": ts_ms,
        "timestamp_iso": ts_iso,
        "elapsed_ms": idx * 1000,
        "system_info": {
            "os": {"name": "Linux", "hostname": "SYNTH", "arch": "x86_64", "uptime_seconds": 100},
            "cpu": {
                "brand": "Synthetic CPU",
                "logical_core_count": 8,
                "frequency_mhz": freq_mhz,
                "global_usage_percent": cpu_pct,
            },
            "memory": {
                "total_bytes": total_ram_bytes,
                "available_bytes": avail_ram_bytes,
                "used_bytes": total_ram_bytes - avail_ram_bytes,
                "usage_percent": round(
                    ((total_ram_bytes - avail_ram_bytes) / total_ram_bytes) * 100.0, 2
                ),
                "total_swap_bytes": 8 * 1024**3,
                "used_swap_bytes": used_swap_bytes,
            },
            "disks": [],
            "availability": [],
        },
        "processes": {
            "total_process_count": 50,
            "matched_process_count": 1,
            "returned_process_count": 1,
            "processes": [
                {
                    "pid": 4242,
                    "name": "heavy_worker",
                    "status": "run",
                    "cpu_usage_percent": top_proc_cpu,
                    "memory_rss_bytes": top_proc_rss,
                }
            ],
            "availability": [],
        },
        "sensors": {
            "readings": [] if sensor_readings is None else sensor_readings,
            "availability_notes": (
                [
                    {
                        "field": "readings",
                        "reason": "unprivileged_user_space_sensors_unavailable_no_ring0_driver",
                    }
                ]
                if not sensor_readings
                else []
            ),
        },
        "power_state": {
            "power_source": power_source,
            "active_power_plan": power_plan,
            "batteries": [] if batteries is None else batteries,
            "recent_wake_events": [],
            "availability_notes": [],
        },
        "network_interfaces": {
            "warm_throughput_sampled": warm_net,
            "dns_servers": ["1.1.1.1"],
            "default_gateway": "192.168.1.1",
            "interfaces": [
                {
                    "name": "eth0",
                    "is_up": True,
                    "interface_type": "ethernet",
                    "rx_bytes_total": 100_000,
                    "tx_bytes_total": 100_000,
                    "rx_bytes_per_sec": rx_bps,
                    "tx_bytes_per_sec": tx_bps,
                    "link_speed_mbps": link_speed_mbps,
                }
            ],
            "availability_notes": [],
        },
    }


def test_capabilities_21_commands_and_logs_recent_cli(
    compiled_engine_bin: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    client = EngineClient(engine_bin=compiled_engine_bin)
    caps = client.get_capabilities()
    assert len(caps.supported_commands) >= 21
    assert "logs.recent" in caps.supported_commands
    assert caps.feature_flags.logs_inspection is True

    # Time-relative sandbox fixtures (Adjustment #3)
    now = datetime.now(UTC)
    ts_recent = _iso_utc(now - timedelta(hours=1))
    logs_sandbox = tmp_path / "logs_sandbox"
    logs_sandbox.mkdir()
    (logs_sandbox / "app.wevt.xml").write_text(
        f"<Event><System><Provider Name='Application Error'/><EventID>1000</EventID>"
        f"<Level>2</Level><TimeCreated SystemTime='{ts_recent}'/><Channel>Application</Channel>"
        f"</System><RenderingInfo><Message>Crash in renderer.exe</Message></RenderingInfo></Event>",
        encoding="utf-8",
    )
    (logs_sandbox / "renderer.8811.dmp").write_bytes(b"\x00" * 2048)

    monkeypatch.setenv("SYSDOC_CUSTOM_LOGS_DIR", str(logs_sandbox))

    rc = cli_main(["--engine-bin", str(compiled_engine_bin), "logs", "recent"])
    assert rc == 0
    out_txt = capsys.readouterr().out
    assert "Crash & Boot Timeline [SANDBOX]" in out_txt
    assert "Crash in renderer.exe" in out_txt
    assert "renderer.8811.dmp" in out_txt

    rc_json = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "logs",
            "recent",
            "--no-crash-dumps",
            "--json",
        ]
    )
    assert rc_json == 0
    env = json.loads(capsys.readouterr().out)
    assert env["status"] == "success"
    assert env["data"]["returned_count"] == 1
    assert env["data"]["events"][0]["category"] == "os_error"


def test_diag_record_live_serve_fast_workload_timeout_and_safety_guards(
    compiled_engine_bin: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. Standalone warm serve recording (>= 2 samples)
    standalone_trace = tmp_path / "standalone.jsonl"
    rc = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "diag",
            "record",
            "--output",
            str(standalone_trace),
            "--duration",
            "1.6",
            "--interval",
            "0.25",
            "--process-limit",
            "10",
            "--json",
        ]
    )
    assert rc == 0
    rec_json = json.loads(capsys.readouterr().out)
    assert rec_json["status"] == "success"
    assert rec_json["sample_count"] >= 2
    loaded = load_trace_file(standalone_trace)
    assert len(loaded.samples) >= 2
    assert loaded.samples[1].network_interfaces["warm_throughput_sampled"] is True

    # 2. Adjustment #4: fast instant workload guarantees at least 1 telemetry sample
    fast_trace = tmp_path / "fast_workload.jsonl"
    rc_fast = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "diag",
            "record",
            "--output",
            str(fast_trace),
            "--interval",
            "1.0",
            "--",
            sys.executable,
            "-c",
            "pass",
        ]
    )
    assert rc_fast == 0
    txt_fast = capsys.readouterr().out
    assert "Workload Trace Recorded" in txt_fast
    loaded_fast = load_trace_file(fast_trace)
    assert len(loaded_fast.samples) >= 1
    assert loaded_fast.footer is not None
    assert loaded_fast.footer.workload_result is not None
    assert loaded_fast.footer.workload_result.exit_code == 0
    assert loaded_fast.footer.workload_result.timed_out is False

    # 3. Workload exceeding --duration timeout terminates cleanly
    slow_trace = tmp_path / "slow_timeout.jsonl"
    rc_slow = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "diag",
            "record",
            "--output",
            str(slow_trace),
            "--duration",
            "0.35",
            "--interval",
            "0.2",
            "--json",
            "--",
            sys.executable,
            "-c",
            "import time; time.sleep(15)",
        ]
    )
    assert rc_slow == 0
    slow_receipt = json.loads(capsys.readouterr().out)
    assert slow_receipt["stop_reason"] == "workload_timed_out"
    assert slow_receipt["workload_result"]["timed_out"] is True

    # 4. Adjustment #4: trailing `--` with no workload command fails cleanly with exit code 2
    rc_empty_sep = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "diag",
            "record",
            "--output",
            str(tmp_path / "bad.jsonl"),
            "--json",
            "--",
        ]
    )
    assert rc_empty_sep == 2
    err_env = json.loads(capsys.readouterr().out)
    assert err_env["status"] == "error"
    assert err_env["error"]["code"] == "EMPTY_WORKLOAD_COMMAND"

    # 5. Adjustment #4: NTFS junction / symlink parent directory rejected
    real_dir = tmp_path / "real_target"
    real_dir.mkdir()
    link_dir = tmp_path / "junction_parent"
    if _create_dir_link_or_junction(link_dir, real_dir):
        rc_link = cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "diag",
                "record",
                "--output",
                str(link_dir / "escape.jsonl"),
                "--duration",
                "0.25",
                "--json",
            ]
        )
        assert rc_link == 2
        link_err = json.loads(capsys.readouterr().out)
        assert link_err["error"]["code"] == "SYMLINK_OUTPUT_REJECTED"


def test_analyzers_missing_sensors_honest_degradation_and_evidence_correlations(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Case A: Missing sensors + desktop unknown power -> honest `insufficient_data`
    no_sensor_trace = _write_synthetic_trace(
        tmp_path / "no_sensors.jsonl",
        [
            _make_sample(
                0, sensor_readings=[], power_source="unknown", power_plan=None, batteries=[]
            ),
            _make_sample(
                1, sensor_readings=[], power_source="unknown", power_plan=None, batteries=[]
            ),
        ],
    )
    rep_a = analyze_trace_file(no_sensor_trace)
    assert rep_a.analyzers["thermal_throttling"].status == "insufficient_data"
    assert rep_a.analyzers["thermal_throttling"].reason == "insufficient_sensor_data"
    assert rep_a.analyzers["thermal_throttling"].findings == []
    assert rep_a.analyzers["power_behavior"].status == "insufficient_data"
    assert rep_a.overall_status == "normal"

    # Case B: Multi-subsystem contention (RAM < 5%, swap +650 MiB, clock drop 3200 -> 2200 MHz,
    # AC -> battery transition, Power Saver under 96% CPU, wear 32.5%, network burst 115 MiB/s)
    stressed_trace = _write_synthetic_trace(
        tmp_path / "stressed.jsonl",
        [
            _make_sample(
                0,
                avail_ram_bytes=4 * 1024**3,
                used_swap_bytes=100 * 1024**2,
                cpu_pct=92.0,
                freq_mhz=3200,
                sensor_readings=[
                    {
                        "label": "CPU Package",
                        "category": "temperature",
                        "temperature_celsius": 74.0,
                        "max_celsius": 100.0,
                        "critical_celsius": 100.0,
                        "rpm": None,
                        "source": "hwmon",
                    }
                ],
                power_source="ac",
                power_plan="Balanced",
                batteries=[
                    {
                        "name": "BAT0",
                        "state": "full",
                        "charge_percent": 98.0,
                        "current_energy_mwh": 42000,
                        "wear_percent": 32.5,
                    }
                ],
                warm_net=False,
            ),
            _make_sample(
                1,
                avail_ram_bytes=int(0.03 * 16 * 1024**3),  # 3% available (< 5% critical)
                used_swap_bytes=750 * 1024**2,  # +650 MiB swap growth
                cpu_pct=96.5,
                freq_mhz=2200,  # 31.25% frequency drop at 92 C -> thermal throttling!
                sensor_readings=[
                    {
                        "label": "CPU Package",
                        "category": "temperature",
                        "temperature_celsius": 92.0,
                        "max_celsius": 100.0,
                        "critical_celsius": 100.0,
                        "rpm": None,
                        "source": "hwmon",
                    }
                ],
                power_source="battery",
                power_plan="Power Saver",
                batteries=[
                    {
                        "name": "BAT0",
                        "state": "discharging",
                        "charge_percent": 11.0,
                        "current_energy_mwh": 39500,
                        "wear_percent": 32.5,
                    }
                ],
                warm_net=True,
                rx_bps=110 * 1024**2,  # 110 MiB/s on 1000 Mbps link (> 80% link utilization)
                tx_bps=5 * 1024**2,
                link_speed_mbps=1000,
                top_proc_rss=11 * 1024**3,
                top_proc_cpu=89.5,
            ),
        ],
    )

    rc_cli = cli_main(["diag", "analyze", str(stressed_trace)])
    assert rc_cli == 0
    txt_out = capsys.readouterr().out
    assert "Overall Status : CRITICAL" in txt_out
    assert "thermal.throttling_correlated" in txt_out
    assert "memory.critical_low_available_ram" in txt_out

    rc_json = cli_main(["diag", "analyze", str(stressed_trace), "--json"])
    assert rc_json == 0
    data = json.loads(capsys.readouterr().out)
    assert data["overall_status"] == "critical"

    mem_ids = {f["finding_id"] for f in data["analyzers"]["memory_pressure"]["findings"]}
    assert "memory.critical_low_available_ram" in mem_ids
    assert "memory.swap_growth" in mem_ids

    thm_ids = {f["finding_id"] for f in data["analyzers"]["thermal_throttling"]["findings"]}
    assert "thermal.throttling_correlated" in thm_ids

    pwr_ids = {f["finding_id"] for f in data["analyzers"]["power_behavior"]["findings"]}
    assert {
        "power.source_transition",
        "power.plan_changed",
        "power.saver_plan_under_load",
        "power.battery_wear",
        "power.low_battery_discharging",
    }.issubset(pwr_ids)
    assert data["analyzers"]["power_behavior"]["metrics"]["battery_energy_drain_mwh"] == 2500

    bot_ids = {f["finding_id"] for f in data["analyzers"]["dynamic_bottlenecks"]["findings"]}
    assert {
        "bottleneck.cpu_saturation",
        "bottleneck.memory_swap_contention",
        "bottleneck.thermal_compute_cap",
        "bottleneck.network_throughput_spike",
    }.issubset(bot_ids)

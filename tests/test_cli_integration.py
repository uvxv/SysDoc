"""End-to-end integration tests running Python CLI -> Rust `sysdoc-cli`."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sysdoc.engine_client import EngineClient
from sysdoc.main import main as cli_main


def test_end_to_end_capabilities_text_and_json(
    compiled_engine_bin: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc_text = cli_main(["--engine-bin", str(compiled_engine_bin), "capabilities"])
    assert rc_text == 0
    out_text = capsys.readouterr().out
    assert "SysDoc Engine Capabilities" in out_text
    assert "sysdoc-cli" in out_text

    rc_json = cli_main(["--engine-bin", str(compiled_engine_bin), "capabilities", "--json"])
    assert rc_json == 0
    envelope = json.loads(capsys.readouterr().out)
    assert envelope["protocol_version"] == 1
    assert envelope["status"] == "success"
    assert "ok" not in envelope
    assert envelope["data"]["requires_elevation"] is False


def test_end_to_end_system_info(
    compiled_engine_bin: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = cli_main(["--engine-bin", str(compiled_engine_bin), "system", "info"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "System Information" in out
    assert "Memory" in out
    assert "Disks" in out

    rc_json = cli_main(
        ["--engine-bin", str(compiled_engine_bin), "system", "info", "--no-cpu-sample", "--json"]
    )
    assert rc_json == 0
    envelope = json.loads(capsys.readouterr().out)
    assert envelope["status"] == "success"
    assert envelope["data"]["cpu"]["logical_core_count"] >= 1
    assert envelope["data"]["cpu"]["global_usage_percent"] is None
    assert envelope["data"]["memory"]["total_bytes"] > 0


def test_end_to_end_system_processes_with_unicode_filter(
    compiled_engine_bin: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "system",
            "processes",
            "--limit",
            "5",
            "--sort",
            "cpu",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "Processes (showing" in out

    rc_unicode = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "system",
            "processes",
            "--filter",
            "nonexistent-日本語-🚀",
            "--no-cpu-sample",
            "--json",
        ]
    )
    assert rc_unicode == 0
    envelope = json.loads(capsys.readouterr().out)
    assert envelope["status"] == "success"
    assert envelope["data"]["returned_process_count"] == 0


def test_end_to_end_cli_error_returns_nonzero_exit_code(
    compiled_engine_bin: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "system",
            "processes",
            "--limit",
            "0",
        ]
    )
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "INVALID_ARGUMENTS" in captured.err


def test_engine_client_direct_process_cpu_sampling(compiled_engine_bin: Path) -> None:
    client = EngineClient(engine_bin=compiled_engine_bin)
    snapshot = client.get_system_processes(limit=5, sort_by="cpu_desc", sample_cpu_usage=True)
    assert snapshot.total_process_count > 0
    assert snapshot.returned_process_count <= 5
    for proc in snapshot.processes:
        assert proc.cpu_usage_percent is not None
        assert 0.0 <= proc.cpu_usage_percent <= 100.0

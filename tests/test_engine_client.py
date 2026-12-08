"""Unit and failure-mode tests for `sysdoc.engine_client` and `sysdoc.protocol`."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from sysdoc.engine_client import (
    EngineBinaryNotFoundError,
    EngineClient,
    EngineCommandError,
    EngineProtocolError,
    EngineTimeoutError,
    ExitCode,
    resolve_engine_binary,
)
from sysdoc.formatters import format_system_info, format_system_processes
from sysdoc.protocol import ResponseEnvelope, SystemInfoData, SystemProcessesData


def test_resolve_engine_binary_missing_env_override_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    missing = tmp_path / "does-not-exist-sysdoc-cli"
    monkeypatch.setenv("SYSDOC_ENGINE_BIN", str(missing))

    with pytest.raises(EngineBinaryNotFoundError):
        resolve_engine_binary()


def test_resolve_engine_binary_uses_sysdoc_engine_bin(
    monkeypatch: pytest.MonkeyPatch, compiled_engine_bin: Path
) -> None:
    monkeypatch.setenv("SYSDOC_ENGINE_BIN", str(compiled_engine_bin))
    resolved = resolve_engine_binary()
    assert resolved == compiled_engine_bin


def test_real_subprocess_timeout_raises_engine_timeout_error(
    compiled_engine_bin: Path,
) -> None:
    client = EngineClient(engine_bin=compiled_engine_bin, timeout_seconds=0.01)
    with pytest.raises(EngineTimeoutError):
        client.get_system_info(sample_cpu_usage=True)


def test_polluted_multiline_stdout_is_rejected(compiled_engine_bin: Path) -> None:
    fake_proc = subprocess.CompletedProcess(
        args=[str(compiled_engine_bin), "--stdin"],
        returncode=0,
        stdout='debug noise before json\n{"protocol_version":1}\n',
        stderr="",
    )
    client = EngineClient(engine_bin=compiled_engine_bin)

    with (
        patch("sysdoc.engine_client.subprocess.run", return_value=fake_proc),
        pytest.raises(EngineProtocolError, match="single-line NDJSON"),
    ):
        client.call("capabilities", {}, request_id="req-1")


def test_malformed_stdout_json_is_rejected(compiled_engine_bin: Path) -> None:
    fake_proc = subprocess.CompletedProcess(
        args=[str(compiled_engine_bin), "--stdin"],
        returncode=0,
        stdout="{broken-json\n",
        stderr="",
    )
    client = EngineClient(engine_bin=compiled_engine_bin)

    with (
        patch("sysdoc.engine_client.subprocess.run", return_value=fake_proc),
        pytest.raises(EngineProtocolError, match="not valid JSON"),
    ):
        client.call("capabilities", {}, request_id="req-2")


def test_request_id_mismatch_is_rejected(compiled_engine_bin: Path) -> None:
    wrong_id_envelope = json.dumps(
        {
            "protocol_version": 1,
            "request_id": "different-id",
            "status": "success",
            "timestamp_epoch_ms": 1_700_000_000_000,
            "duration_ms": 1,
            "data": {},
            "error": None,
        }
    )
    fake_proc = subprocess.CompletedProcess(
        args=[str(compiled_engine_bin), "--stdin"],
        returncode=0,
        stdout=wrong_id_envelope + "\n",
        stderr="",
    )
    client = EngineClient(engine_bin=compiled_engine_bin)

    with (
        patch("sysdoc.engine_client.subprocess.run", return_value=fake_proc),
        pytest.raises(EngineProtocolError, match="correlation mismatch"),
    ):
        client.call("capabilities", {}, request_id="expected-id")


def test_additive_unknown_fields_and_empty_disks_are_tolerated(
    compiled_engine_bin: Path,
) -> None:
    payload = {
        "protocol_version": 1,
        "request_id": "req-additive",
        "status": "success",
        "timestamp_epoch_ms": 1_700_000_000_000,
        "duration_ms": 5,
        "future_envelope_field": {"hello": "world"},
        "data": {
            "future_data_field": 42,
            "os": {
                "name": "Linux",
                "os_version": "24.04",
                "long_os_version": "Ubuntu 24.04 LTS",
                "kernel_version": "6.8.0",
                "hostname": "container-host",
                "arch": "x86_64",
                "uptime_seconds": 60,
                "boot_time_epoch_seconds": 1_700_000_000,
                "environment": {"is_wsl": False, "is_container": True},
                "extra_os_hint": "ignored",
            },
            "cpu": {
                "brand": "Virtual CPU",
                "vendor_id": None,
                "physical_core_count": None,
                "logical_core_count": 2,
                "frequency_mhz": None,
                "global_usage_percent": None,
                "load_average": {"one_min": 0.1, "five_min": 0.2, "fifteen_min": 0.3},
            },
            "memory": {
                "total_bytes": 1073741824,
                "available_bytes": 536870912,
                "used_bytes": 536870912,
                "usage_percent": 50.0,
                "total_swap_bytes": 0,
                "used_swap_bytes": 0,
            },
            "disks": [],
            "availability": [{"field": "disks", "reason": "none_detected"}],
        },
        "error": None,
    }
    fake_proc = subprocess.CompletedProcess(
        args=[str(compiled_engine_bin), "--stdin"],
        returncode=0,
        stdout=json.dumps(payload) + "\n",
        stderr="",
    )
    client = EngineClient(engine_bin=compiled_engine_bin)

    with patch("sysdoc.engine_client.subprocess.run", return_value=fake_proc):
        env: ResponseEnvelope = client.call("system.info", {}, request_id="req-additive")

    assert env.status == "success"
    assert env.data is not None
    info = SystemInfoData.from_dict(env.data)
    assert info.disks == []
    rendered = format_system_info(info)
    assert "No mounted disks detected." in rendered
    assert "disks: none_detected" in rendered


def test_unicode_process_names_and_paths_deserialize_and_format() -> None:
    raw = {
        "total_process_count": 2,
        "returned_process_count": 2,
        "processes": [
            {
                "pid": 101,
                "parent_pid": 1,
                "name": "日本語プロセス",
                "status": "run",
                "cpu_usage_percent": 12.5,
                "memory_rss_bytes": 2048,
                "memory_virtual_bytes": 4096,
                "run_time_seconds": 30,
                "start_time_epoch_seconds": 1_700_000_000,
                "exe_path": "C:\\Users\\тест\\CaféWorker\\app.exe",
                "cwd": "C:\\Users\\тест\\🚀",
                "user_id": "S-1-5-21-1000",
                "disk_read_bytes": 0,
                "disk_written_bytes": 0,
                "access_restricted": False,
            },
            {
                "pid": 202,
                "parent_pid": None,
                "name": "System",
                "status": "sleep",
                "cpu_usage_percent": None,
                "memory_rss_bytes": 4096,
                "memory_virtual_bytes": 8192,
                "run_time_seconds": 120,
                "start_time_epoch_seconds": None,
                "exe_path": None,
                "cwd": None,
                "user_id": None,
                "disk_read_bytes": None,
                "disk_written_bytes": None,
                "access_restricted": True,
            },
        ],
        "availability": [],
    }
    parsed = SystemProcessesData.from_dict(raw)
    rendered = format_system_processes(parsed)
    assert "日本語プロセス" in rendered
    assert "System [restricted]" in rendered
    assert "N/A" in rendered


def test_engine_command_errors_map_exit_codes(compiled_engine_bin: Path) -> None:
    client = EngineClient(engine_bin=compiled_engine_bin)

    with pytest.raises(EngineCommandError) as exc_unknown:
        client.call("nonexistent.command", {})
    assert exc_unknown.value.code == "UNKNOWN_COMMAND"
    assert exc_unknown.value.exit_code == ExitCode.UNKNOWN_COMMAND

    with pytest.raises(EngineCommandError) as exc_args:
        client.get_system_processes(limit=9999)
    assert exc_args.value.code == "INVALID_ARGUMENTS"
    assert exc_args.value.exit_code == ExitCode.INVALID_ARGUMENTS

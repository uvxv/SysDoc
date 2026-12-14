"""Phase 5A end-to-end Python integration tests (hardware, storage tree, network, warm serve)."""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path

import pytest

from sysdoc.engine_client import (
    EngineClient,
    EngineCommandError,
    ExitCode,
    SessionEngineClient,
)
from sysdoc.main import main as cli_main


def test_capabilities_advertises_all_20_commands_and_phase5a_flags(
    compiled_engine_bin: Path,
) -> None:
    client = EngineClient(engine_bin=compiled_engine_bin)
    caps = client.get_capabilities()
    assert len(caps.supported_commands) == 20
    assert caps.feature_flags.hardware_telemetry is True
    assert caps.feature_flags.storage_tree is True
    assert caps.feature_flags.network_visibility is True
    for cmd in (
        "hardware.inventory",
        "hardware.sensors",
        "hardware.power_state",
        "storage.tree",
        "network.interfaces",
        "network.connections",
    ):
        assert cmd in caps.supported_commands


def test_hardware_cli_subcommands_text_and_json(
    compiled_engine_bin: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. hardware inventory
    assert cli_main(["--engine-bin", str(compiled_engine_bin), "hardware", "inventory"]) == 0
    inv_text = capsys.readouterr().out
    assert "Hardware Inventory" in inv_text
    assert "Total RAM" in inv_text

    assert (
        cli_main(["--engine-bin", str(compiled_engine_bin), "hardware", "inventory", "--json"]) == 0
    )
    inv_env = json.loads(capsys.readouterr().out)
    assert inv_env["status"] == "success"
    assert inv_env["data"]["cpu"]["logical_core_count"] >= 1
    assert inv_env["data"]["memory"]["total_bytes"] > 0

    # 2. hardware sensors
    assert cli_main(["--engine-bin", str(compiled_engine_bin), "hardware", "sensors"]) == 0
    sens_text = capsys.readouterr().out
    assert "Hardware Sensors" in sens_text

    assert (
        cli_main(["--engine-bin", str(compiled_engine_bin), "hardware", "sensors", "--json"]) == 0
    )
    sens_env = json.loads(capsys.readouterr().out)
    assert sens_env["status"] == "success"
    if not sens_env["data"]["readings"]:
        assert len(sens_env["data"]["availability_notes"]) >= 1

    # 3. hardware power
    assert cli_main(["--engine-bin", str(compiled_engine_bin), "hardware", "power"]) == 0
    pwr_text = capsys.readouterr().out
    assert "Hardware Power State" in pwr_text

    assert cli_main(["--engine-bin", str(compiled_engine_bin), "hardware", "power", "--json"]) == 0
    pwr_env = json.loads(capsys.readouterr().out)
    assert pwr_env["status"] == "success"
    assert pwr_env["data"]["power_source"] in ("ac", "battery", "unknown")


def test_storage_tree_cli_duplicates_and_read_only_invariants(
    tmp_path: Path,
    compiled_engine_bin: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    scan_dir = tmp_path / "workspace_tree"
    sub_a = scan_dir / "pkg_a"
    sub_b = scan_dir / "pkg_b" / "nested"
    sub_a.mkdir(parents=True)
    sub_b.mkdir(parents=True)

    blob = b"sysdoc-phase5a-duplicate-block-" * 512  # 15,872 bytes (> 8 KiB)
    file_1 = sub_a / "artifact_a.bin"
    file_2 = sub_b / "artifact_b.bin"
    unique_file = sub_a / "unique.bin"
    file_1.write_bytes(blob)
    file_2.write_bytes(blob)
    unique_file.write_bytes(b"unique-content" * 100)

    before_stat = file_1.stat()

    # Human-readable text mode with --duplicates
    rc_txt = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "storage",
            "tree",
            str(scan_dir),
            "--max-depth",
            "4",
            "--top-dirs",
            "5",
            "--top-files",
            "5",
            "--duplicates",
            "--min-duplicate-bytes",
            "4096",
        ]
    )
    assert rc_txt == 0
    txt_out = capsys.readouterr().out
    assert "Storage Space Explorer (Read-Only)" in txt_out
    assert "Duplicate File Groups (1 groups" in txt_out

    # JSON mode
    rc_json = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "storage",
            "tree",
            str(scan_dir),
            "--duplicates",
            "--min-duplicate-bytes",
            "4096",
            "--json",
        ]
    )
    assert rc_json == 0
    tree_data = json.loads(capsys.readouterr().out)["data"]
    assert tree_data["total_files"] == 3
    assert tree_data["duplicate_scan_enabled"] is True
    assert len(tree_data["duplicate_groups"]) == 1
    assert tree_data["duplicate_groups"][0]["reclaimable_bytes"] == len(blob)

    after_stat = file_1.stat()
    assert before_stat.st_mtime_ns == after_stat.st_mtime_ns
    assert file_2.exists() and unique_file.exists()


def test_network_cli_and_live_ephemeral_listener_detection(
    compiled_engine_bin: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. network interfaces (text + JSON)
    assert cli_main(["--engine-bin", str(compiled_engine_bin), "network", "interfaces"]) == 0
    if_text = capsys.readouterr().out
    assert "Network Interfaces" in if_text

    assert (
        cli_main(["--engine-bin", str(compiled_engine_bin), "network", "interfaces", "--json"]) == 0
    )
    if_env = json.loads(capsys.readouterr().out)
    assert if_env["status"] == "success"
    assert if_env["data"]["warm_throughput_sampled"] is False

    # 2. network connections against an ephemeral TCP listener bound by this test process
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        bound_port = srv.getsockname()[1]

        assert (
            cli_main(
                [
                    "--engine-bin",
                    str(compiled_engine_bin),
                    "network",
                    "connections",
                    "--protocol",
                    "tcp",
                    "--listening",
                    "--port",
                    str(bound_port),
                ]
            )
            == 0
        )
        conn_text = capsys.readouterr().out
        assert "Network Connections" in conn_text
        assert str(bound_port) in conn_text

        assert (
            cli_main(
                [
                    "--engine-bin",
                    str(compiled_engine_bin),
                    "network",
                    "connections",
                    "--protocol",
                    "tcp",
                    "--listening",
                    "--port",
                    str(bound_port),
                    "--json",
                ]
            )
            == 0
        )
        conn_data = json.loads(capsys.readouterr().out)["data"]
        assert any(
            c["local_port"] == bound_port and c["state"] == "listen" and c["pid"] == os.getpid()
            for c in conn_data["connections"]
        )


def test_phase5a_filter_validation_errors_and_warm_session_client(
    compiled_engine_bin: Path,
) -> None:
    # 1. CLI argparse rejects unsupported --protocol choice with exit code 2
    with pytest.raises(SystemExit) as exc_cli:
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "network",
                "connections",
                "--protocol",
                "icmp",
            ]
        )
    assert exc_cli.value.code == 2

    # 2. EngineClient & SessionEngineClient map protocol validation errors to exit code 6
    with SessionEngineClient(engine_bin=compiled_engine_bin, timeout_seconds=15.0) as session:
        with pytest.raises(EngineCommandError) as exc_port:
            session.get_network_connections(port=0)
        assert exc_port.value.exit_code == ExitCode.INVALID_ARGUMENTS

        with pytest.raises(EngineCommandError) as exc_depth:
            session.get_storage_tree(max_depth=99)
        assert exc_depth.value.exit_code == ExitCode.INVALID_ARGUMENTS

        # Session stays healthy after structured validation errors; exercise warm calls!
        s1 = session.get_hardware_sensors()
        s2 = session.get_hardware_sensors()
        assert isinstance(s1.readings, list)
        assert isinstance(s2.readings, list)

        net_cold = session.get_network_interfaces()
        assert net_cold.warm_throughput_sampled is False
        assert all(i.rx_bytes_per_sec is None for i in net_cold.interfaces)

        net_warm = session.get_network_interfaces()
        assert net_warm.warm_throughput_sampled is True
        if net_warm.interfaces:
            assert any(
                i.rx_bytes_per_sec is not None
                and i.rx_bytes_per_sec >= 0.0
                and i.tx_bytes_per_sec is not None
                and i.tx_bytes_per_sec >= 0.0
                for i in net_warm.interfaces
            )

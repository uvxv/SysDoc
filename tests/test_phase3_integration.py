"""Phase 3 end-to-end Python integration tests (`SessionEngineClient`, `monitor`, `startup`)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from sysdoc.engine_client import (
    EngineCommandError,
    EnginePolicyDeniedError,
    EngineTimeoutError,
    EngineTokenInvalidError,
    ExitCode,
    SessionEngineClient,
)
from sysdoc.main import main as cli_main


def _setup_startup_sandbox(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    lock_mode: str | None = "elevated_maintenance",
) -> tuple[Path, Path, Path, Path]:
    guard_dir = tmp_path / "guard"
    startup_dir = tmp_path / "startup_sandbox"
    user_dir = startup_dir / "user"
    sys_dir = startup_dir / "system"
    guard_dir.mkdir()
    user_dir.mkdir(parents=True)
    sys_dir.mkdir(parents=True)

    user_desktop = user_dir / "dev_helper.desktop"
    user_desktop.write_bytes(
        b"# User header\n"
        b"[Desktop Entry]\n"
        b"Type=Application\n"
        b"Name=Dev Helper\n"
        b"Exec=/usr/bin/dev-helper\n"
    )
    sys_desktop = sys_dir / "system_service.desktop"
    sys_desktop.write_bytes(
        b"[Desktop Entry]\nType=Application\nName=System Service\nExec=/usr/sbin/sys-svc\n"
    )

    monkeypatch.setenv("SYSDOC_DATA_DIR", str(guard_dir))
    monkeypatch.setenv("SYSDOC_CUSTOM_STARTUP_DIR", str(startup_dir))
    if lock_mode is None:
        monkeypatch.delenv("SYSDOC_LOCK_MODE", raising=False)
    else:
        monkeypatch.setenv("SYSDOC_LOCK_MODE", lock_mode)

    return guard_dir, startup_dir, user_desktop, sys_desktop


def test_session_engine_client_lifecycle_error_recovery_and_timeout(
    tmp_path: Path,
    compiled_engine_bin: Path,
) -> None:
    with SessionEngineClient(engine_bin=compiled_engine_bin, timeout_seconds=10.0) as session:
        assert session.is_running
        caps = session.get_capabilities()
        assert "serve" in caps.execution_modes
        assert caps.feature_flags.serve_mode is True
        assert "startup.apply" in caps.supported_commands

        # Structured protocol error raises typed exception while keeping session alive!
        with pytest.raises(EngineCommandError) as exc_bad:
            session.get_system_processes(limit=0, sample_cpu_usage=False)
        assert exc_bad.value.exit_code == ExitCode.INVALID_ARGUMENTS
        assert session.is_running

        procs = session.get_system_processes(
            limit=5,
            status="running",
            min_memory_bytes=1024,
            sample_cpu_usage=False,
        )
        assert procs.total_process_count > 0
        assert procs.matched_process_count >= procs.returned_process_count

        shut = session.shutdown()
        assert shut.shutting_down is True
    assert not session.is_running

    # Verify timeout terminates unresponsive worker immediately
    slow_script = tmp_path / "slow_serve.py"
    slow_script.write_text(
        "import sys, time\nfor _ in sys.stdin:\n    time.sleep(5)\n",
        encoding="utf-8",
    )
    wrapper = tmp_path / ("slow_serve.cmd" if sys.platform == "win32" else "slow_serve.sh")
    if sys.platform == "win32":
        wrapper.write_text(f'@"{sys.executable}" "{slow_script}" %*\r\n', encoding="utf-8")
    else:
        wrapper.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" "{slow_script}" "$@"\n', encoding="utf-8"
        )
        wrapper.chmod(0o755)

    timed_client = SessionEngineClient(engine_bin=wrapper, timeout_seconds=0.35)
    with pytest.raises(EngineTimeoutError):
        timed_client.get_capabilities()
    assert not timed_client.is_running


def test_system_monitor_json_and_text_modes_and_interval_validation(
    compiled_engine_bin: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Interval < 0.2s must fail with exit code 2
    rc_bad = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "system",
            "monitor",
            "--interval",
            "0.05",
            "--iterations",
            "1",
        ]
    )
    assert rc_bad == 2
    assert ">= 0.2" in capsys.readouterr().err

    # 2 JSON iterations emit 2 valid NDJSON lines over a single warm serve session
    rc_json = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "system",
            "monitor",
            "--iterations",
            "2",
            "--interval",
            "0.2",
            "--limit",
            "3",
            "--sort",
            "cpu",
            "--json",
        ]
    )
    assert rc_json == 0
    lines = [ln for ln in capsys.readouterr().out.splitlines() if ln.strip()]
    assert len(lines) == 2
    tick1 = json.loads(lines[0])
    tick2 = json.loads(lines[1])
    assert tick1["iteration"] == 1
    assert tick2["iteration"] == 2
    assert tick1["status"] == "success"
    assert len(tick2["processes"]["processes"]) <= 3

    # Human-readable finite tick
    rc_text = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "system",
            "monitor",
            "--iterations",
            "1",
            "--interval",
            "0.2",
            "--limit",
            "3",
        ]
    )
    assert rc_text == 0
    assert "[Tick #1]" in capsys.readouterr().out


def test_startup_cli_end_to_end_list_disable_backups_restore_and_audit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    compiled_engine_bin: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _guard_dir, _startup_dir, user_desktop, _sys_desktop = _setup_startup_sandbox(
        tmp_path,
        monkeypatch,
        lock_mode="elevated_maintenance",
    )
    original_bytes = user_desktop.read_bytes()

    # 1. startup list (--json and text)
    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "startup",
                "list",
                "--scope",
                "user",
                "--json",
            ]
        )
        == 0
    )
    list_env = json.loads(capsys.readouterr().out)
    assert list_env["data"]["sandbox_active"] is True
    assert list_env["data"]["returned_count"] == 1
    entry_id = list_env["data"]["entries"][0]["entry_id"]

    assert cli_main(["--engine-bin", str(compiled_engine_bin), "startup", "list"]) == 0
    assert "Dev Helper" in capsys.readouterr().out

    # 2. dry-run disable
    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "startup",
                "disable",
                entry_id,
                "--dry-run",
                "--json",
            ]
        )
        == 0
    )
    prev_dis = json.loads(capsys.readouterr().out)["data"]
    assert user_desktop.read_bytes() == original_bytes

    # 3. apply disable with explicit token + --yes
    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "startup",
                "disable",
                entry_id,
                "--apply",
                "--approval-token",
                prev_dis["approval_token"],
                "--manifest-sha256",
                prev_dis["manifest_sha256"],
                "--yes",
                "--json",
            ]
        )
        == 0
    )
    app_dis = json.loads(capsys.readouterr().out)["data"]
    assert app_dis["resulting_state"] == "disabled"
    backup_id = app_dis["backup_id"]
    assert b"Hidden=true" in user_desktop.read_bytes()

    # 4. startup backups confirms checksum_valid=True
    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "startup",
                "backups",
                "--json",
            ]
        )
        == 0
    )
    bk_data = json.loads(capsys.readouterr().out)["data"]
    assert bk_data["total_backups"] == 1
    assert bk_data["backups"][0]["checksum_valid"] is True

    # 5. interactive restore: abort on "no", then succeed on "yes"
    with (
        patch("sys.stdin.isatty", return_value=True),
        patch("sysdoc.main._prompt_confirmation", return_value="no"),
    ):
        rc_abort = cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "startup",
                "restore",
                backup_id,
                "--apply",
            ]
        )
    assert rc_abort == 1
    assert b"Hidden=true" in user_desktop.read_bytes()
    capsys.readouterr()

    with (
        patch("sys.stdin.isatty", return_value=True),
        patch("sysdoc.main._prompt_confirmation", return_value="yes"),
    ):
        rc_restore = cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "startup",
                "restore",
                backup_id,
                "--apply",
            ]
        )
    assert rc_restore == 0
    assert "Startup Mutation Applied" in capsys.readouterr().out
    assert user_desktop.read_bytes() == original_bytes

    # 6. audit verify passes
    assert cli_main(["--engine-bin", str(compiled_engine_bin), "audit", "verify"]) == 0
    assert "Chain Valid    : PASS" in capsys.readouterr().out


def test_startup_policy_denials_in_python_client_and_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    compiled_engine_bin: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _guard_dir, _startup_dir, user_desktop, _sys_desktop = _setup_startup_sandbox(
        tmp_path,
        monkeypatch,
        lock_mode="standard",
    )

    with SessionEngineClient(engine_bin=compiled_engine_bin) as session:
        listing = session.list_startup()
        user_entry = next(e for e in listing.entries if e.scope == "user")
        sys_entry = next(e for e in listing.entries if e.scope == "system")

        # System entry cannot be previewed -> EnginePolicyDeniedError (exit 8)
        with pytest.raises(EnginePolicyDeniedError) as exc_sys:
            session.preview_startup(action="disable", entry_id=sys_entry.entry_id)
        assert exc_sys.value.exit_code == ExitCode.POLICY_DENIED

        # Standard lock mode blocks apply -> EnginePolicyDeniedError (exit 8)
        prev = session.preview_startup(action="disable", entry_id=user_entry.entry_id)
        assert prev.lock_mode_allows_apply is False
        with pytest.raises(EnginePolicyDeniedError) as exc_std:
            session.apply_startup(
                approval_token=prev.approval_token,
                manifest_sha256=prev.manifest_sha256,
            )
        assert exc_std.value.exit_code == ExitCode.POLICY_DENIED

        # ElevatedMaintenance + forged token -> EngineTokenInvalidError (exit 9)
        monkeypatch.setenv("SYSDOC_LOCK_MODE", "elevated_maintenance")
    with SessionEngineClient(engine_bin=compiled_engine_bin) as elevated_session:
        forged = prev.approval_token[:-1] + ("0" if prev.approval_token[-1] != "0" else "1")
        with pytest.raises(EngineTokenInvalidError) as exc_tok:
            elevated_session.apply_startup(
                approval_token=forged,
                manifest_sha256=prev.manifest_sha256,
            )
        assert exc_tok.value.exit_code == ExitCode.TOKEN_INVALID

    # Non-TTY --apply without explicit token fails closed with exit 2
    with patch("sys.stdin.isatty", return_value=False):
        rc_nontty = cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "startup",
                "disable",
                user_entry.entry_id,
                "--apply",
            ]
        )
    assert rc_nontty == 2
    assert "requires --approval-token" in capsys.readouterr().err
    assert b"Hidden=true" not in user_desktop.read_bytes()

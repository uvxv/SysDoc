"""Phase 2 end-to-end Python CLI & adversarial integration tests in isolated sandboxes."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from sysdoc.engine_client import (
    EngineAuditError,
    EngineClient,
    EnginePolicyDeniedError,
    EngineTokenInvalidError,
    ExitCode,
)
from sysdoc.main import main as cli_main


def _setup_sandbox(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    guard_dir = tmp_path / "guard"
    clean_root = tmp_path / "clean_sandbox"
    guard_dir.mkdir()
    clean_root.mkdir()
    monkeypatch.setenv("SYSDOC_DATA_DIR", str(guard_dir))
    monkeypatch.setenv("SYSDOC_CUSTOM_CLEAN_ROOTS", str(clean_root))
    monkeypatch.delenv("SYSDOC_LOCK_MODE", raising=False)
    return guard_dir, clean_root


def test_storage_analyze_and_analyse_alias_are_read_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    compiled_engine_bin: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _guard_dir, clean_root = _setup_sandbox(tmp_path, monkeypatch)
    target_dir = clean_root / "proj_日本語"
    target_dir.mkdir()
    sample = target_dir / "data_🚀.bin"
    sample.write_bytes(b"abc" * 100)
    before_mtime = sample.stat().st_mtime_ns

    rc1 = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "storage",
            "analyze",
            str(target_dir),
            "--max-depth",
            "3",
            "--top",
            "5",
        ]
    )
    assert rc1 == 0
    out1 = capsys.readouterr().out
    assert "Storage Usage Analysis" in out1
    assert "300 B" in out1

    rc2 = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "storage",
            "analyse",
            str(target_dir),
            "--json",
        ]
    )
    assert rc2 == 0
    envelope = json.loads(capsys.readouterr().out)
    assert envelope["status"] == "success"
    assert envelope["data"]["total_bytes"] == 300
    assert sample.stat().st_mtime_ns == before_mtime


def test_two_step_dry_run_and_explicit_token_apply_and_audit_flow(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    compiled_engine_bin: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _guard_dir, clean_root = _setup_sandbox(tmp_path, monkeypatch)
    stale = clean_root / "stale.tmp"
    stale.write_bytes(b"0123456789")

    # 1. guard status
    assert cli_main(["--engine-bin", str(compiled_engine_bin), "guard", "status"]) == 0
    gs_out = capsys.readouterr().out
    assert "Custom Clean Roots: yes" in gs_out

    # 2. fresh audit verify -> valid=True, exit 0
    assert cli_main(["--engine-bin", str(compiled_engine_bin), "audit", "verify"]) == 0
    av_out = capsys.readouterr().out
    assert "Chain Valid    : PASS" in av_out

    # 3. dry-run preview
    rc_prev = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "storage",
            "clean",
            "--dry-run",
            "--min-age-seconds",
            "0",
            "--json",
        ]
    )
    assert rc_prev == 0
    prev_env = json.loads(capsys.readouterr().out)
    token = prev_env["data"]["approval_token"]
    manifest_sha = prev_env["data"]["manifest_sha256"]
    assert prev_env["data"]["total_candidates"] == 1
    assert stale.exists()

    # 4. apply with explicit token + manifest + --yes
    rc_apply = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "storage",
            "clean",
            "--apply",
            "--approval-token",
            token,
            "--manifest-sha256",
            manifest_sha,
            "--yes",
            "--json",
        ]
    )
    assert rc_apply == 0
    apply_env = json.loads(capsys.readouterr().out)
    assert apply_env["data"]["targets_deleted"] == 1
    assert apply_env["data"]["bytes_reclaimed"] == 10
    assert not stale.exists()

    # 5. audit list & audit verify after apply
    assert (
        cli_main(["--engine-bin", str(compiled_engine_bin), "audit", "list", "--limit", "5"]) == 0
    )
    al_out = capsys.readouterr().out
    assert "op=storage.clean" in al_out
    assert cli_main(["--engine-bin", str(compiled_engine_bin), "audit", "verify"]) == 0
    assert "Chain Valid    : PASS" in capsys.readouterr().out


def test_interactive_apply_zero_candidates_exits_0_without_prompting(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    compiled_engine_bin: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _setup_sandbox(tmp_path, monkeypatch)

    with (
        patch("sys.stdin.isatty", return_value=True),
        patch("sysdoc.main._prompt_confirmation") as prompt_mock,
    ):
        rc = cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "storage",
                "clean",
                "--apply",
                "--min-age-seconds",
                "0",
            ]
        )
    assert rc == 0
    prompt_mock.assert_not_called()
    assert "No eligible temporary or cache items found" in capsys.readouterr().out


def test_interactive_apply_confirmation_and_abort(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    compiled_engine_bin: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _guard_dir, clean_root = _setup_sandbox(tmp_path, monkeypatch)
    victim = clean_root / "temp.log"
    victim.write_bytes(b"hello")

    # Abort on "no"
    with (
        patch("sys.stdin.isatty", return_value=True),
        patch("sysdoc.main._prompt_confirmation", return_value="no"),
    ):
        rc_abort = cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "storage",
                "clean",
                "--apply",
                "--min-age-seconds",
                "0",
            ]
        )
    assert rc_abort == 1
    assert victim.exists()
    assert "Cleanup aborted" in capsys.readouterr().out

    # Apply on "yes"
    with (
        patch("sys.stdin.isatty", return_value=True),
        patch("sysdoc.main._prompt_confirmation", return_value="yes"),
    ):
        rc_ok = cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "storage",
                "clean",
                "--apply",
                "--min-age-seconds",
                "0",
            ]
        )
    assert rc_ok == 0
    assert not victim.exists()
    assert "Storage Cleanup Applied" in capsys.readouterr().out


def test_non_tty_apply_without_explicit_token_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    compiled_engine_bin: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _guard_dir, clean_root = _setup_sandbox(tmp_path, monkeypatch)
    victim = clean_root / "keep.tmp"
    victim.write_bytes(b"keep")

    with patch("sys.stdin.isatty", return_value=False):
        rc = cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "storage",
                "clean",
                "--apply",
            ]
        )
    assert rc == 2
    assert victim.exists()
    assert "requires --approval-token" in capsys.readouterr().err


def test_engine_client_raises_typed_phase2_exceptions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    compiled_engine_bin: Path,
) -> None:
    guard_dir, clean_root = _setup_sandbox(tmp_path, monkeypatch)
    victim = clean_root / "item.tmp"
    victim.write_bytes(b"abc")

    client = EngineClient(engine_bin=compiled_engine_bin)
    preview = client.preview_storage_clean(min_age_seconds=0)

    # 1. Forged signature -> EngineTokenInvalidError (exit 9)
    forged = preview.approval_token[:-1] + ("0" if preview.approval_token[-1] != "0" else "1")
    with pytest.raises(EngineTokenInvalidError) as exc_tok:
        client.apply_storage_clean(
            approval_token=forged,
            manifest_sha256=preview.manifest_sha256,
            confirm=True,
        )
    assert exc_tok.value.exit_code == ExitCode.TOKEN_INVALID

    # 2. Locked mode -> EnginePolicyDeniedError (exit 8)
    monkeypatch.setenv("SYSDOC_LOCK_MODE", "locked")
    with pytest.raises(EnginePolicyDeniedError) as exc_pol:
        client.apply_storage_clean(
            approval_token=preview.approval_token,
            manifest_sha256=preview.manifest_sha256,
            confirm=True,
        )
    assert exc_pol.value.exit_code == ExitCode.POLICY_DENIED
    monkeypatch.delenv("SYSDOC_LOCK_MODE", raising=False)

    # 3. Corrupted audit log -> EngineAuditError (exit 10)
    audit_path = guard_dir / "audit.jsonl"
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    lines[0] = lines[0].replace("storage.clean", "tampered")
    audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    with pytest.raises(EngineAuditError) as exc_aud:
        client.apply_storage_clean(
            approval_token=preview.approval_token,
            manifest_sha256=preview.manifest_sha256,
            confirm=True,
        )
    assert exc_aud.value.exit_code == ExitCode.AUDIT_ERROR

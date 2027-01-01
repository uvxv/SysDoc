"""Tests for CLI UX polish, SHA-256 engine pinning, cross-OS packaging & docs hygiene."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tarfile
import time
import tomllib
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
LINUX_PKG_DIR = REPO_ROOT / "packaging" / "linux"
MACOS_PKG_DIR = REPO_ROOT / "packaging" / "macos"
for _p in (SCRIPTS_DIR, LINUX_PKG_DIR, MACOS_PKG_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import build_deb  # noqa: E402
import build_dmg  # noqa: E402

import bump_version  # noqa: E402
import package_release  # noqa: E402
from sysdoc import __version__, get_package_version  # noqa: E402
from sysdoc.engine_client import (  # noqa: E402
    EngineBinaryNotFoundError,
    EngineClient,
    EngineIntegrityError,
    SessionEngineClient,
)
from sysdoc.engine_integrity import (  # noqa: E402
    CANONICAL_PLATFORM_KEYS,
    CO_LOCATED_MANIFEST_FILENAME,
    MAX_ENGINE_MANIFEST_BYTES,
    PACKAGE_MANIFEST_FILENAME,
    build_engine_manifest_payload,
    cli_engine_sha256_scope,
    normalize_platform_key,
    verify_engine_binary,
)
from sysdoc.gui.app import main as gui_main  # noqa: E402
from sysdoc.main import build_parser  # noqa: E402
from sysdoc.main import main as cli_main  # noqa: E402

PHASE_LABEL_RE = re.compile(r"\bPhase\s+[1-6][A-Z]?\b", re.IGNORECASE)
FAKE_SCORE_RE = re.compile(
    r"(?:\b(?:health|system|security|tuneup|optimization)\s+score\b|\bscore\s*:\s*\d{1,3}\s*%)",
    re.IGNORECASE,
)

COMMAND_GROUPS_WITH_EXAMPLES: tuple[str, ...] = (
    "capabilities",
    "engine",
    "system",
    "hardware",
    "network",
    "storage",
    "startup",
    "tuning",
    "inventory",
    "logs",
    "security",
    "quarantine",
    "diag",
    "baseline",
    "report",
    "bundle",
    "env",
    "project",
    "policy",
    "schedule",
    "guard",
    "audit",
    "gui",
)


def _sha256_of_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _try_create_symlink(target: Path, link_path: Path) -> bool:
    try:
        os.symlink(target, link_path)
        return True
    except OSError:
        return False


def test_cli_and_gui_version_flags(capsys: pytest.CaptureFixture[str]) -> None:
    pkg_ver = get_package_version()
    assert pkg_ver == __version__

    for flag in ("--version", "-V"):
        with pytest.raises(SystemExit) as exc_info:
            cli_main([flag])
        assert exc_info.value.code == 0
        out = capsys.readouterr().out.strip()
        assert f"sysdoc {pkg_ver}" in out

    with pytest.raises(SystemExit) as gui_exc:
        gui_main(["--version"])
    assert gui_exc.value.code == 0
    gui_out = capsys.readouterr().out.strip()
    assert f"sysdoc-gui {pkg_ver}" in gui_out


def test_help_epilogs_have_examples_and_zero_phase_labels(
    capsys: pytest.CaptureFixture[str],
) -> None:
    parser = build_parser()
    top_help = parser.format_help()
    assert "Command Groups:" in top_help
    assert "Examples:" in top_help
    assert "--engine-sha256" in top_help
    assert "--version" in top_help
    assert not PHASE_LABEL_RE.search(top_help)

    for group in COMMAND_GROUPS_WITH_EXAMPLES:
        with pytest.raises(SystemExit) as exc_info:
            cli_main([group, "--help"])
        assert exc_info.value.code == 0
        grp_help = capsys.readouterr().out
        assert "Examples:" in grp_help, f"Missing Examples: epilog in 'sysdoc {group} --help'"
        assert not PHASE_LABEL_RE.search(grp_help), f"Phase label leaked in 'sysdoc {group} --help'"


def test_engine_verify_cli_text_and_json(
    compiled_engine_bin: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SYSDOC_ENGINE_SHA256", raising=False)
    monkeypatch.delenv("SYSDOC_ALLOW_UNPINNED_ENGINE", raising=False)
    expected_sha = _sha256_of_file(compiled_engine_bin)

    rc_txt = cli_main(["--engine-bin", str(compiled_engine_bin), "engine", "verify"])
    assert rc_txt == 0
    txt_out = capsys.readouterr().out
    assert expected_sha in txt_out
    assert "unpinned_dev" in txt_out
    assert "34 commands live" in txt_out

    rc_json = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "--engine-sha256",
            expected_sha.upper(),
            "engine",
            "verify",
            "--json",
        ]
    )
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "success"
    assert payload["verified"] is True
    assert payload["pin_enforced"] is True
    assert payload["pin_mode"] == "explicit_flag"
    assert payload["sha256"] == expected_sha
    assert payload["expected_sha256"] == expected_sha
    assert payload["platform_key"] in CANONICAL_PLATFORM_KEYS
    assert payload["capabilities"]["protocol_version"] == 1
    assert payload["capabilities"]["command_count"] == 34


def test_cli_plain_english_error_hints_preserve_exit_codes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    compiled_engine_bin: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. Missing engine binary -> exit 1 + Hint
    missing_bin = tmp_path / "missing-sysdoc-cli"
    rc_missing = cli_main(["--engine-bin", str(missing_bin), "capabilities"])
    assert rc_missing == 1
    err_missing = capsys.readouterr().err
    assert "Hint:" in err_missing
    assert "SYSDOC_ENGINE_BIN" in err_missing

    # 2. LockMode POLICY_DENIED -> exit 8 + Hint
    guard_dir = tmp_path / "guard"
    clean_dir = tmp_path / "clean"
    guard_dir.mkdir()
    clean_dir.mkdir()
    (clean_dir / "item.tmp").write_bytes(b"sample")
    monkeypatch.setenv("SYSDOC_DATA_DIR", str(guard_dir))
    monkeypatch.setenv("SYSDOC_CUSTOM_CLEAN_ROOTS", str(clean_dir))
    monkeypatch.setenv("SYSDOC_LOCK_MODE", "standard")

    client = EngineClient(engine_bin=compiled_engine_bin)
    prev = client.preview_storage_clean(min_age_seconds=0)

    monkeypatch.setenv("SYSDOC_LOCK_MODE", "locked")
    rc_locked = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "storage",
            "clean",
            "--apply",
            "--approval-token",
            prev.approval_token,
            "--manifest-sha256",
            prev.manifest_sha256,
            "--yes",
        ]
    )
    assert rc_locked == 8
    err_locked = capsys.readouterr().err
    assert "LOCK_MODE_BLOCKED" in err_locked
    assert "Hint:" in err_locked
    assert "sysdoc guard status" in err_locked

    # 3. Audit log tamper -> exit 10 + Hint
    monkeypatch.setenv("SYSDOC_LOCK_MODE", "standard")
    prev2 = client.preview_storage_clean(min_age_seconds=0)
    (guard_dir / "audit.jsonl").write_text("{corrupted-audit-line\n", encoding="utf-8")
    rc_audit = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "storage",
            "clean",
            "--apply",
            "--approval-token",
            prev2.approval_token,
            "--manifest-sha256",
            prev2.manifest_sha256,
            "--yes",
        ]
    )
    assert rc_audit == 10
    err_audit = capsys.readouterr().err
    assert "Hint:" in err_audit
    assert "sysdoc audit verify" in err_audit


def test_canonical_platform_key_normalizer() -> None:
    assert normalize_platform_key("win32", "AMD64") == ("windows", "x86_64", "windows-x86_64")
    assert normalize_platform_key("windows", "arm64") == ("windows", "arm64", "windows-arm64")
    assert normalize_platform_key("linux", "x86_64") == ("linux", "x86_64", "linux-x86_64")
    assert normalize_platform_key("linux", "aarch64") == ("linux", "arm64", "linux-arm64")
    assert normalize_platform_key("darwin", "x86_64") == ("macos", "x86_64", "macos-x86_64")
    assert normalize_platform_key("macos", "arm64") == ("macos", "arm64", "macos-arm64")

    with pytest.raises(ValueError, match="Unsupported operating system"):
        normalize_platform_key("plan9", "x86_64")
    with pytest.raises(ValueError, match="Unsupported CPU architecture"):
        normalize_platform_key("linux", "mips64")


def test_malformed_sha256_pin_fails_closed_exit_2_and_empty_env_is_unset(
    compiled_engine_bin: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Empty `--engine-sha256 ""` must fail closed with exit 2.
    rc_empty_flag = cli_main(
        ["--engine-bin", str(compiled_engine_bin), "--engine-sha256", "", "capabilities"]
    )
    assert rc_empty_flag == 2
    assert "64 hexadecimal" in capsys.readouterr().err

    # Non-hex `--engine-sha256` fails closed with exit 2 (and GUI launcher returns 2 too).
    rc_bad_flag = cli_main(
        ["--engine-bin", str(compiled_engine_bin), "--engine-sha256", "xyz123", "capabilities"]
    )
    assert rc_bad_flag == 2
    capsys.readouterr()
    assert gui_main(["--engine-sha256", "not-64-hex"]) == 2
    capsys.readouterr()

    # Non-empty malformed `SYSDOC_ENGINE_SHA256` (including `"   "`) fails closed with exit 2.
    for bad_env in ("not-a-valid-sha256", "   ", "a" * 63):
        monkeypatch.setenv("SYSDOC_ENGINE_SHA256", bad_env)
        rc_env = cli_main(["--engine-bin", str(compiled_engine_bin), "capabilities"])
        assert rc_env == 2
        capsys.readouterr()

    # Empty `SYSDOC_ENGINE_SHA256=""` is treated as unset (`unpinned_dev`).
    monkeypatch.setenv("SYSDOC_ENGINE_SHA256", "")
    ver = verify_engine_binary(compiled_engine_bin)
    assert ver.pin_mode == "unpinned_dev"
    assert ver.pin_enforced is False


def test_sha256_mismatch_refuses_execution_before_subprocess_spawn(
    tmp_path: Path,
    compiled_engine_bin: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    real_sha = _sha256_of_file(compiled_engine_bin)
    wrong_sha = ("0" if real_sha[0] != "0" else "f") + real_sha[1:]

    # 1. `EngineClient` (oneshot): subprocess.run MUST NOT be called on mismatch!
    with patch("sysdoc.engine_client.subprocess.run") as mock_run:
        client = EngineClient(engine_bin=compiled_engine_bin, expected_sha256=wrong_sha)
        with pytest.raises(EngineIntegrityError) as exc_one:
            client.call("capabilities", {})
        assert exc_one.value.exit_code == 10
        assert mock_run.called is False

    # 2. `SessionEngineClient` (serve): subprocess.Popen MUST NOT be called on mismatch!
    with patch("sysdoc.engine_client.subprocess.Popen") as mock_popen:
        sess = SessionEngineClient(engine_bin=compiled_engine_bin, expected_sha256=wrong_sha)
        with pytest.raises(EngineIntegrityError) as exc_srv:
            sess.start()
        assert exc_srv.value.exit_code == 10
        assert mock_popen.called is False

    # 3. CLI `--engine-sha256 <wrong>` returns exit code 10.
    rc_cli = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "--engine-sha256",
            wrong_sha,
            "capabilities",
        ]
    )
    assert rc_cli == 10
    err_txt = capsys.readouterr().err
    assert "SHA-256 mismatch" in err_txt
    assert "Hint:" in err_txt

    # 4. Precedence: `--engine-sha256` > `SYSDOC_ENGINE_SHA256` > `engine_manifest.json` > dev,
    #    and `SYSDOC_ALLOW_UNPINNED_ENGINE=1` overrides `engine_manifest.json` only.
    bin_dir = tmp_path / "pkg_bin"
    bin_dir.mkdir()
    copied_bin = bin_dir / compiled_engine_bin.name
    shutil.copyfile(compiled_engine_bin, copied_bin)
    _os_tag, _arch_tag, plat_key = normalize_platform_key()

    bad_manifest = build_engine_manifest_payload(
        package_version=get_package_version(),
        platform_entries={plat_key: {"filename": copied_bin.name, "sha256": wrong_sha}},
    )
    manifest_file = bin_dir / CO_LOCATED_MANIFEST_FILENAME
    manifest_file.write_text(json.dumps(bad_manifest), encoding="utf-8")

    # Manifest mismatch fails closed with exit 10.
    monkeypatch.delenv("SYSDOC_ENGINE_SHA256", raising=False)
    monkeypatch.delenv("SYSDOC_ALLOW_UNPINNED_ENGINE", raising=False)
    with pytest.raises(EngineIntegrityError) as exc_man:
        verify_engine_binary(copied_bin)
    assert exc_man.value.pin_mode == "release_manifest"

    # `SYSDOC_ENGINE_SHA256` overrides bad manifest when set to real digest.
    monkeypatch.setenv("SYSDOC_ENGINE_SHA256", real_sha)
    ver_env = verify_engine_binary(copied_bin)
    assert ver_env.pin_mode == "env_var"
    assert ver_env.verified is True

    # `--engine-sha256` ContextVar overrides wrong `SYSDOC_ENGINE_SHA256`.
    monkeypatch.setenv("SYSDOC_ENGINE_SHA256", wrong_sha)
    with cli_engine_sha256_scope(real_sha):
        ver_flag = verify_engine_binary(copied_bin)
        assert ver_flag.pin_mode == "explicit_flag"
        assert ver_flag.verified is True

    # `SYSDOC_ALLOW_UNPINNED_ENGINE=1` bypasses manifest when no explicit/env pin is set,
    # but NEVER bypasses an explicit `SYSDOC_ENGINE_SHA256` pin!
    monkeypatch.setenv("SYSDOC_ALLOW_UNPINNED_ENGINE", "1")
    with pytest.raises(EngineIntegrityError):
        verify_engine_binary(copied_bin)  # wrong SYSDOC_ENGINE_SHA256 is still enforced!

    monkeypatch.delenv("SYSDOC_ENGINE_SHA256", raising=False)
    ver_override = verify_engine_binary(copied_bin)
    assert ver_override.pin_mode == "unpinned_dev"
    assert ver_override.allow_unpinned_override is True


def test_symlink_and_corrupt_manifest_fail_closed_exit_10(
    tmp_path: Path,
    compiled_engine_bin: Path,
) -> None:
    real_sha = _sha256_of_file(compiled_engine_bin)
    _os_tag, _arch_tag, plat_key = normalize_platform_key()

    bin_dir = tmp_path / "manifest_tests"
    bin_dir.mkdir()
    copied_bin = bin_dir / compiled_engine_bin.name
    shutil.copyfile(compiled_engine_bin, copied_bin)
    manifest_path = bin_dir / CO_LOCATED_MANIFEST_FILENAME

    # 1. Oversized manifest (> 64 KiB) fails closed.
    manifest_path.write_bytes(b"{" + b" " * (MAX_ENGINE_MANIFEST_BYTES + 10) + b"}")
    with pytest.raises(EngineIntegrityError, match="safety bound"):
        verify_engine_binary(copied_bin)

    # 2. Corrupt JSON fails closed.
    manifest_path.write_text("{not-valid-json", encoding="utf-8")
    with pytest.raises(EngineIntegrityError, match="Corrupt JSON"):
        verify_engine_binary(copied_bin)

    # 3. Wrong filename in manifest fails closed.
    wrong_name_manifest = build_engine_manifest_payload(
        package_version=get_package_version(),
        platform_entries={plat_key: {"filename": "other-binary-name", "sha256": real_sha}},
    )
    manifest_path.write_text(json.dumps(wrong_name_manifest), encoding="utf-8")
    with pytest.raises(EngineIntegrityError, match="filename"):
        verify_engine_binary(copied_bin)

    manifest_path.unlink()

    # 4. Symlinked engine binary and symlinked manifest fail closed (when OS permits symlinks).
    sym_bin = tmp_path / f"link-{compiled_engine_bin.name}"
    if _try_create_symlink(copied_bin, sym_bin):
        with patch("sysdoc.engine_client.subprocess.run") as mock_run:
            rc_sym = cli_main(["--engine-bin", str(sym_bin), "capabilities"])
            assert rc_sym == 10
            assert mock_run.called is False

        real_man = tmp_path / "real_manifest.json"
        valid_manifest = build_engine_manifest_payload(
            package_version=get_package_version(),
            platform_entries={plat_key: {"filename": copied_bin.name, "sha256": real_sha}},
        )
        real_man.write_text(json.dumps(valid_manifest), encoding="utf-8")
        if _try_create_symlink(real_man, manifest_path):
            with pytest.raises(EngineIntegrityError, match="symlink"):
                verify_engine_binary(copied_bin)


def test_gui_bridge_inherits_sha256_pinning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    compiled_engine_bin: Path,
) -> None:
    require_gui = os.environ.get("SYSDOC_REQUIRE_GUI_TESTS") == "1"
    if importlib.util.find_spec("PySide6") is None:
        if require_gui:
            pytest.fail("SYSDOC_REQUIRE_GUI_TESTS=1 set but PySide6 is unavailable")
        pytest.skip("PySide6 optional extra not installed")

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtCore import QEventLoop
    from PySide6.QtWidgets import QApplication

    from sysdoc.gui.bridge import EngineBridgeController, EngineConnectionState

    monkeypatch.setenv("SYSDOC_DATA_DIR", str(tmp_path / "gui_guard"))
    existing = QApplication.instance()
    app = existing if isinstance(existing, QApplication) else QApplication([sys.argv[0]])

    real_sha = _sha256_of_file(compiled_engine_bin)
    wrong_sha = ("a" if real_sha[0] != "a" else "b") + real_sha[1:]

    states_bad: list[EngineConnectionState] = []
    bad_bridge = EngineBridgeController(
        engine_bin=compiled_engine_bin,
        expected_engine_sha256=wrong_sha,
        poll_interval_ms=2000,
    )
    bad_bridge.connection_changed.connect(states_bad.append)
    try:
        bad_bridge.start()
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline and not states_bad:
            app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 50)
            time.sleep(0.03)
        assert states_bad, "Expected connection_changed error signal on SHA-256 mismatch"
        assert states_bad[-1].connected is False
        assert states_bad[-1].error_message is not None
        assert "SHA-256 mismatch" in states_bad[-1].error_message
    finally:
        bad_bridge.shutdown()

    states_ok: list[EngineConnectionState] = []
    ok_bridge = EngineBridgeController(
        engine_bin=compiled_engine_bin,
        expected_engine_sha256=real_sha,
        poll_interval_ms=2000,
    )
    ok_bridge.connection_changed.connect(states_ok.append)
    try:
        ok_bridge.start()
        deadline = time.monotonic() + 12.0
        while time.monotonic() < deadline and not any(s.connected for s in states_ok):
            app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 50)
            time.sleep(0.03)
        connected_states = [s for s in states_ok if s.connected]
        assert connected_states, "Expected GUI bridge to connect with valid SHA-256 pin"
        assert connected_states[-1].pin_mode == "explicit_flag"
        assert connected_states[-1].engine_sha256 == real_sha
    finally:
        ok_bridge.shutdown()


def test_stdlib_boundary_and_clean_live_source_tree() -> None:
    assert not (REPO_ROOT / "python" / "sysdoc" / PACKAGE_MANIFEST_FILENAME).exists()

    probe_code = (
        "import sys\n"
        "import sysdoc\n"
        "import sysdoc.main\n"
        "import sysdoc.engine_integrity\n"
        "import sysdoc.gui.settings\n"
        "import sysdoc.gui.shortcuts\n"
        "loaded = [m for m in sys.modules if m == 'PySide6' or m.startswith('PySide6.')]\n"
        "assert not loaded, f'PySide6 leaked into stdlib imports: {loaded}'\n"
        "print('STDLIB_BOUNDARY_OK')\n"
    )
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT / "python")
    proc = subprocess.run(
        [sys.executable, "-c", probe_code],
        capture_output=True,
        text=True,
        shell=False,
        timeout=15.0,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "STDLIB_BOUNDARY_OK" in proc.stdout


def test_package_release_archives_wheel_sums_and_tamper_smoke_test(
    tmp_path: Path,
    compiled_engine_bin: Path,
) -> None:
    dist_dir = tmp_path / "dist"
    stage_keep = tmp_path / "stage_keep"

    # 1. Build .zip and .tar.gz archives, verify wheel metadata, and ensure repo tree stays clean.
    zip_res = package_release.build_release_archive(
        dist_dir=dist_dir,
        engine_bin=compiled_engine_bin,
        archive_format="zip",
        keep_stage_dir=stage_keep,
    )
    tgz_res = package_release.build_release_archive(
        dist_dir=dist_dir,
        engine_bin=compiled_engine_bin,
        archive_format="tar.gz",
    )
    assert Path(zip_res["archive_path"]).is_file()
    assert Path(tgz_res["archive_path"]).is_file()
    assert not (REPO_ROOT / "python" / "sysdoc" / PACKAGE_MANIFEST_FILENAME).exists()
    assert not (stage_keep / "OWNER_MANUAL.md").exists()

    with zipfile.ZipFile(zip_res["archive_path"], "r") as zf_check:
        assert not any(Path(n).name == "OWNER_MANUAL.md" for n in zf_check.namelist())
    with tarfile.open(tgz_res["archive_path"], "r:gz") as tf_check:
        assert not any(Path(n).name == "OWNER_MANUAL.md" for n in tf_check.getnames())

    # Prove `OWNER_MANUAL.md` is excluded even on CI checkouts where it is absent from REPO_ROOT.
    synth_repo = tmp_path / "repo_with_private_manual"
    synth_repo.mkdir()
    shutil.copyfile(REPO_ROOT / "pyproject.toml", synth_repo / "pyproject.toml")
    shutil.copyfile(REPO_ROOT / "LICENSE", synth_repo / "LICENSE")
    shutil.copyfile(REPO_ROOT / "README.md", synth_repo / "README.md")
    (synth_repo / "OWNER_MANUAL.md").write_text("PRIVATE LOCAL MANUAL\n", encoding="utf-8")
    shutil.copytree(REPO_ROOT / "python", synth_repo / "python")
    (synth_repo / "assets").mkdir()
    (synth_repo / "assets" / "placeholder.svg").write_text("<svg/>\n", encoding="utf-8")
    (synth_repo / "docs").mkdir()
    (synth_repo / "docs" / "guide.md").write_text("# Guide\n", encoding="utf-8")

    synth_dist = tmp_path / "synth_dist"
    synth_zip = package_release.build_release_archive(
        dist_dir=synth_dist,
        repo_root=synth_repo,
        engine_bin=compiled_engine_bin,
        archive_format="zip",
    )
    synth_tgz = package_release.build_release_archive(
        dist_dir=synth_dist,
        repo_root=synth_repo,
        engine_bin=compiled_engine_bin,
        archive_format="tar.gz",
    )
    with zipfile.ZipFile(synth_zip["archive_path"], "r") as szf:
        assert not any(Path(n).name == "OWNER_MANUAL.md" for n in szf.namelist())
    with tarfile.open(synth_tgz["archive_path"], "r:gz") as stf:
        assert not any(Path(n).name == "OWNER_MANUAL.md" for n in stf.getnames())

    # Verify staged portable launchers and built wheel (`_engine_manifest.json`, entrypoints, gui).
    assert (stage_keep / "bin" / "sysdoc").is_file()
    assert (stage_keep / "bin" / "sysdoc.cmd").is_file()
    assert (stage_keep / "bin" / "sysdoc-gui").is_file()
    assert (stage_keep / "bin" / "sysdoc-gui.cmd").is_file()
    assert "SCRIPT_DIR/" in (stage_keep / "bin" / "sysdoc").read_text(encoding="utf-8")
    assert "%SCRIPT_DIR%" in (stage_keep / "bin" / "sysdoc.cmd").read_text(encoding="utf-8")

    wheels = list((stage_keep / "wheels").glob("sysdoc-*.whl"))
    assert len(wheels) == 1
    with zipfile.ZipFile(wheels[0], "r") as wf:
        names = set(wf.namelist())
        assert f"sysdoc/{PACKAGE_MANIFEST_FILENAME}" in names
        assert any(
            n.endswith("templates/python/pyproject.toml.tmpl") or ".tmpl" in n for n in names
        )
        ep_file = next(n for n in names if n.endswith(".dist-info/entry_points.txt"))
        meta_file = next(n for n in names if n.endswith(".dist-info/METADATA"))
        ep_txt = wf.read(ep_file).decode("utf-8")
        meta_txt = wf.read(meta_file).decode("utf-8")
        assert "sysdoc = sysdoc.main:main" in ep_txt
        assert "sysdoc-gui = sysdoc.gui.app:main" in ep_txt
        assert "[gui_scripts]" in ep_txt
        assert "sysdoc-desktop = sysdoc.gui.app:main" in ep_txt
        assert "Provides-Extra: gui" in meta_txt
        assert "PySide6-Essentials>=6.10,<7" in meta_txt

    # 2. Write and verify SHA256SUMS, then verify tamper detection on SHA256SUMS.
    sums_path = package_release.write_sha256sums(dist_dir)
    verified = package_release.verify_sha256sums(dist_dir, sums_file=sums_path)
    assert len(verified) == 2

    # Run end-to-end positive + 1-byte tamper smoke test on both .zip and .tar.gz!
    smoke_zip = package_release.smoke_test_archive(
        Path(zip_res["archive_path"]),
        sums_file=sums_path,
    )
    assert smoke_zip["tamper_rejected_exit_code"] == 10
    assert smoke_zip["positive_verify"]["pin_mode"] == "release_manifest"

    smoke_tgz = package_release.smoke_test_archive(
        Path(tgz_res["archive_path"]),
        sums_file=sums_path,
    )
    assert smoke_tgz["tamper_rejected_exit_code"] == 10

    # Flip 1 byte in the .zip archive and confirm `verify_sha256sums` rejects it.
    zip_path = Path(zip_res["archive_path"])
    tampered_bytes = bytearray(zip_path.read_bytes())
    tampered_bytes[-10] ^= 0xFF
    zip_path.write_bytes(bytes(tampered_bytes))
    with pytest.raises(package_release.PackagingError, match="SHA-256 mismatch"):
        package_release.verify_sha256sums(dist_dir, sums_file=sums_path)


def test_native_os_packagers_deb_dmg_and_inno_setup(
    tmp_path: Path,
    compiled_engine_bin: Path,
) -> None:
    # 1. Debian `.deb` arch mapping (`x86_64 -> amd64`, `aarch64/arm64 -> arm64`) & staging tree.
    assert build_deb.map_debian_architecture("x86_64") == "amd64"
    assert build_deb.map_debian_architecture("aarch64") == "arm64"
    assert build_deb.map_debian_architecture("arm64") == "arm64"

    pkg_ver = get_package_version()
    deb_stage = tmp_path / "deb_stage"
    build_deb.build_deb_package(
        dist_dir=tmp_path / "deb_dist",
        engine_bin=compiled_engine_bin,
        version=pkg_ver,
        arch_name="x86_64",
        stage_only=True,
        stage_dir=deb_stage,
    )
    control_txt = (deb_stage / "DEBIAN" / "control").read_text(encoding="utf-8")
    assert "Architecture: amd64" in control_txt
    assert (deb_stage / "usr" / "lib" / "sysdoc" / "bin" / "sysdoc-cli").is_file()
    assert not (deb_stage / "usr" / "lib" / "sysdoc" / "bin" / "sysdoc-cli").is_symlink()
    assert (deb_stage / "usr" / "lib" / "sysdoc" / "bin" / CO_LOCATED_MANIFEST_FILENAME).is_file()
    assert (deb_stage / "usr" / "bin" / "sysdoc").is_file()
    assert (deb_stage / "usr" / "bin" / "sysdoc-gui").is_file()
    assert (deb_stage / "usr" / "share" / "applications" / "sysdoc.desktop").is_file()
    icon_rel = Path("usr/share/icons/hicolor/512x512/apps/sysdoc.png")
    assert (deb_stage / icon_rel).is_file()
    assert not any(p.name == "OWNER_MANUAL.md" for p in deb_stage.rglob("*"))

    # 2. macOS `.app` bundle staging + 3-attempt `hdiutil create` retry loop.
    dmg_stage = tmp_path / "dmg_stage"
    app_dir = build_dmg.build_dmg_package(
        dist_dir=tmp_path / "dmg_dist",
        engine_bin=compiled_engine_bin,
        version=pkg_ver,
        arch_name="arm64",
        stage_only=True,
        stage_dir=dmg_stage,
    )
    assert app_dir.name == "System Doctor.app"
    plist_path = app_dir / "Contents" / "Info.plist"
    assert plist_path.is_file()
    plist_data = plistlib.loads(plist_path.read_bytes())
    assert plist_data["CFBundleIdentifier"] == "io.sysdoc.desktop"
    assert plist_data["CFBundleShortVersionString"] == pkg_ver
    assert (app_dir / "Contents" / "MacOS" / "SystemDoctor").is_file()
    assert (app_dir / "Contents" / "Resources" / "bin" / "sysdoc-cli").is_file()
    assert (app_dir / "Contents" / "Resources" / "bin" / CO_LOCATED_MANIFEST_FILENAME).is_file()
    assert not any(p.name == "OWNER_MANUAL.md" for p in app_dir.rglob("*"))

    dmg_out = tmp_path / "retry_test.dmg"
    attempts = {"count": 0}

    def _flaky_hdiutil(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        attempts["count"] += 1
        if attempts["count"] < 3:
            return subprocess.CompletedProcess(cmd, returncode=1, stdout="", stderr="Resource busy")
        dmg_out.write_bytes(b"UDZO-DMG-MOCK")
        return subprocess.CompletedProcess(cmd, returncode=0, stdout="created", stderr="")

    with (
        patch("build_dmg.subprocess.run", side_effect=_flaky_hdiutil),
        patch("build_dmg.time.sleep", MagicMock()),
    ):
        build_dmg._create_dmg_with_retries(
            hdiutil_bin="/usr/bin/hdiutil",
            dmg_stage_root=dmg_stage,
            dmg_out=dmg_out,
            max_attempts=3,
        )
    assert attempts["count"] == 3
    assert dmg_out.is_file()

    # 3. Windows Inno Setup (`packaging/windows/sysdoc.iss`) parameterization & user scope.
    iss_path = REPO_ROOT / "packaging" / "windows" / "sysdoc.iss"
    iss_txt = iss_path.read_text(encoding="utf-8")
    assert "#ifndef AppVersion" in iss_txt
    assert "#ifndef StageDir" in iss_txt
    assert "PrivilegesRequired=lowest" in iss_txt
    assert r"assets\light\sysdoc-app-icon-light.ico" in iss_txt
    assert "OWNER_MANUAL.md" not in iss_txt


def test_windows_engine_bin_exe_suffix_resolution_and_release_workflow_audit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    compiled_engine_bin: Path,
) -> None:
    bin_dir = tmp_path / "win_bin"
    bin_dir.mkdir()
    exe_file = bin_dir / "sysdoc-cli.exe"
    shutil.copyfile(compiled_engine_bin, exe_file)
    suffixless = bin_dir / "sysdoc-cli"

    # 1. On `win32`, suffixless `sysdoc-cli` resolves to `sysdoc-cli.exe` when `.exe` exists.
    monkeypatch.setattr(package_release.sys, "platform", "win32")
    resolved = package_release.resolve_engine_bin_for_packaging(suffixless)
    assert resolved == exe_file

    dist_dir = tmp_path / "win_dist"
    archive_res = package_release.build_release_archive(
        dist_dir=dist_dir,
        engine_bin=suffixless,
        os_name="windows",
        arch_name="x86_64",
        archive_format="zip",
    )
    assert Path(archive_res["archive_path"]).is_file()
    assert Path(archive_res["engine_source"]) == exe_file

    # 2. Non-win32 does NOT silently append `.exe`; missing suffix or missing both fails closed.
    monkeypatch.setattr(package_release.sys, "platform", "linux")
    with pytest.raises(EngineBinaryNotFoundError):
        package_release.resolve_engine_bin_for_packaging(suffixless)

    monkeypatch.setattr(package_release.sys, "platform", "win32")
    with pytest.raises(EngineBinaryNotFoundError):
        package_release.resolve_engine_bin_for_packaging(bin_dir / "sysdoc-cli.bin")
    with pytest.raises(EngineBinaryNotFoundError):
        package_release.resolve_engine_bin_for_packaging(bin_dir / "missing-engine")

    # 3. Symlinked `.exe` fallback still fails closed via `lstat` check before packaging.
    sym_dir = tmp_path / "win_sym"
    sym_dir.mkdir()
    sym_exe = sym_dir / "sysdoc-cli.exe"
    if _try_create_symlink(exe_file, sym_exe):
        with pytest.raises(EngineIntegrityError, match="symlink"):
            package_release.build_release_archive(
                dist_dir=tmp_path / "sym_dist",
                engine_bin=sym_dir / "sysdoc-cli",
                os_name="windows",
                arch_name="x86_64",
                archive_format="zip",
            )

    # 4. Audit `.github/workflows/release.yml` for undefined matrix keys and `dist_stage` contract.
    rel_yml = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    matrix_refs = set(re.findall(r"\bmatrix\.([A-Za-z0-9_]+)", rel_yml))
    assert matrix_refs <= {"os", "artifact_label"}, (
        f"Undefined matrix keys in release.yml: {matrix_refs}"
    )
    assert "runner.os == 'Windows' && '.exe' || ''" in rel_yml
    assert "--keep-stage-dir dist_stage" in rel_yml


def test_workspace_version_parity_and_bump_version_script(
    tmp_path: Path,
    compiled_engine_bin: Path,
) -> None:
    # 1. Verify Cargo.toml == pyproject.toml == __version__ == get_package_version() == engine.
    cargo_toml = tomllib.loads((REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    pyproject_toml = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    cargo_ver = cargo_toml["workspace"]["package"]["version"]
    pyproject_ver = pyproject_toml["project"]["version"]

    assert cargo_ver == "1.0.0"
    assert cargo_ver == pyproject_ver
    assert cargo_ver == __version__
    assert cargo_ver == get_package_version()

    live_caps = EngineClient(engine_bin=compiled_engine_bin).get_capabilities()
    assert live_caps.engine_version == cargo_ver

    # 2. Verify `python scripts/bump_version.py --check` exits 0 via subprocess (`shell=False`).
    check_proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "bump_version.py"), "--check"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        shell=False,
        timeout=15.0,
        check=False,
    )
    assert check_proc.returncode == 0, check_proc.stderr
    assert cargo_ver in check_proc.stdout

    # 3. Verify drift detection, SemVer validation, and single-command bump in an isolated copy.
    sandbox_repo = tmp_path / "version_sandbox"
    (sandbox_repo / "python" / "sysdoc").mkdir(parents=True)
    (sandbox_repo / "packaging" / "windows").mkdir(parents=True)
    shutil.copyfile(REPO_ROOT / "Cargo.toml", sandbox_repo / "Cargo.toml")
    shutil.copyfile(REPO_ROOT / "pyproject.toml", sandbox_repo / "pyproject.toml")
    shutil.copyfile(
        REPO_ROOT / "python" / "sysdoc" / "__init__.py",
        sandbox_repo / "python" / "sysdoc" / "__init__.py",
    )
    shutil.copyfile(
        REPO_ROOT / "packaging" / "windows" / "sysdoc.iss",
        sandbox_repo / "packaging" / "windows" / "sysdoc.iss",
    )

    assert bump_version.main(["--check", "--repo-root", str(sandbox_repo)]) == 0
    assert bump_version.main(["v2.0.0", "--no-cargo-check", "--repo-root", str(sandbox_repo)]) == 2
    assert bump_version.main(["01.2.3", "--no-cargo-check", "--repo-root", str(sandbox_repo)]) == 2

    # Introduce drift into sandbox `__init__.py` -> `--check` must return 1.
    init_copy = sandbox_repo / "python" / "sysdoc" / "__init__.py"
    init_copy.write_text(
        init_copy.read_text(encoding="utf-8").replace(f'"{cargo_ver}"', '"9.9.9"'),
        encoding="utf-8",
    )
    assert bump_version.main(["--check", "--repo-root", str(sandbox_repo)]) == 1

    # Bump all manifests to `2.1.0` -> `--check` returns 0 and dependency pins remain untouched.
    assert bump_version.main(["2.1.0", "--no-cargo-check", "--repo-root", str(sandbox_repo)]) == 0
    assert bump_version.main(["--check", "--repo-root", str(sandbox_repo)]) == 0
    assert 'yara-x = "=1.25.0"' in (REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8")
    assert "PySide6-Essentials>=6.10,<7" in (sandbox_repo / "pyproject.toml").read_text(
        encoding="utf-8"
    )
    assert '#define AppVersion "2.1.0"' in (
        sandbox_repo / "packaging" / "windows" / "sysdoc.iss"
    ).read_text(encoding="utf-8")


def test_public_docs_readme_assets_and_zero_phase_labels() -> None:
    assert (REPO_ROOT / "LICENSE").is_file()
    readme_path = REPO_ROOT / "README.md"
    readme_txt = readme_path.read_text(encoding="utf-8")

    # Verify plain-English opening directly under the header and zero private-manual links.
    assert "System Doctor tools are" in readme_txt
    assert "OWNER_MANUAL.md" not in readme_txt

    # Verify every `assets/...` path referenced in README.md exists on disk and is non-empty.
    asset_refs = sorted(set(re.findall(r"assets/[A-Za-z0-9_./-]+", readme_txt)))
    assert len(asset_refs) >= 7, (
        f"Expected banner, icon, and screenshots in README.md, got {asset_refs}"
    )
    for rel in asset_refs:
        asset_file = REPO_ROOT / rel
        assert asset_file.is_file(), f"Missing asset referenced in README.md: {rel}"
        assert asset_file.stat().st_size > 0, f"Empty asset file referenced in README.md: {rel}"

    # Verify zero build-tracking phase labels or fabricated health scores across public docs.
    public_docs = [
        REPO_ROOT / "README.md",
        *sorted((REPO_ROOT / "docs").glob("*.md")),
    ]
    for doc in public_docs:
        assert doc.is_file()
        content = doc.read_text(encoding="utf-8")
        assert not PHASE_LABEL_RE.search(content), f"Build-tracking phase label found in {doc.name}"
        assert not FAKE_SCORE_RE.search(content), f"Fabricated percentage score found in {doc.name}"

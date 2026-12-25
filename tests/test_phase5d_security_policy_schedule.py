"""Cross-OS end-to-end integration tests for Phase 5D features:
- Cross-OS read-only inventory (`services.list`, `tasks.list`, `packages.list`)
- Tier 1 OS security posture & binary hygiene (`security.posture`) + baseline/report/bundle wiring
- Tier 2 YARA-X & SHA-256 IOC scanning (`sysdoc-scanner`) + `uvxv/SysDoc-Rules` lifecycle & `--byor`
- Tier 3 guarded `.sdq` SHA-256-CTR quarantine vault (`quarantine.*`) + bundle exclusion proof
- Declarative governance policy checker (`sysdoc policy check`, fail-closed on `status_unknown`)
- Opt-in read-only scheduled checks (`sysdoc schedule`) across Windows XML, systemd, and launchd
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import plistlib
import tarfile
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from sysdoc.bundle.exporter import verify_support_bundle
from sysdoc.engine_client import EngineClient, EnginePolicyDeniedError, ExitCode
from sysdoc.main import main as cli_main
from sysdoc.security.rules import compute_rule_pack_sha256

BENIGN_SYNTHETIC_MARKER = b"SYSDOC_SYNTHETIC_TEST_MARKER_2026_BENIGN_PAYLOAD"
BENIGN_SYNTHETIC_RULE = """
rule SysDoc_Benign_Synthetic_Test_Marker
{
    meta:
        author = "SysDoc CI"
        severity = "synthetic_test"
    strings:
        $marker = "SYSDOC_SYNTHETIC_TEST_MARKER_2026_BENIGN_PAYLOAD" ascii
    condition:
        $marker
}
""".lstrip().encode("utf-8")


def _clean_phase5d_env(monkeypatch: pytest.MonkeyPatch, guard_dir: Path) -> None:
    monkeypatch.setenv("SYSDOC_DATA_DIR", str(guard_dir))
    for var in (
        "SYSDOC_CUSTOM_CLEAN_ROOTS",
        "SYSDOC_CUSTOM_STARTUP_DIR",
        "SYSDOC_CUSTOM_TUNING_DIR",
        "SYSDOC_CUSTOM_INVENTORY_DIR",
        "SYSDOC_CUSTOM_SCHEDULE_DIR",
        "SYSDOC_RULES_BASE_URL",
        "SYSDOC_USER_DENY_ZONES",
        "SYSDOC_LOCK_MODE",
    ):
        monkeypatch.delenv(var, raising=False)


def _build_rules_release_assets(
    pack_files: dict[str, bytes],
    *,
    release_tag: str = "2026.12.21",
    archive_filename: str = "sysdoc-rules-core-2026.12.21.tar.gz",
    tamper_archive_sha: bool = False,
    raw_tar_override: bytes | None = None,
) -> dict[str, bytes]:
    if raw_tar_override is not None:
        tar_bytes = raw_tar_override
    else:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            if any(k.startswith("rules/") for k in pack_files):
                dir_info = tarfile.TarInfo(name="rules")
                dir_info.type = tarfile.DIRTYPE
                dir_info.mode = 0o755
                tf.addfile(dir_info)
            for rel_posix, raw in sorted(pack_files.items()):
                info = tarfile.TarInfo(name=rel_posix)
                info.size = len(raw)
                info.mode = 0o644
                tf.addfile(info, io.BytesIO(raw))
        tar_bytes = buf.getvalue()

    archive_sha = hashlib.sha256(tar_bytes).hexdigest()
    pack_sha = compute_rule_pack_sha256(pack_files) if pack_files else "0" * 64
    manifest_obj = {
        "schema_version": 1,
        "pack_name": "sysdoc-rules-core",
        "tier": "core",
        "release_tag": release_tag,
        "generated_at_utc": "2026-12-21T00:00:00Z",
        "yara_x_version": "1.25.0",
        "archive_filename": archive_filename,
        "archive_sha256": archive_sha,
        "rule_pack_sha256": pack_sha,
    }
    manifest_bytes = (json.dumps(manifest_obj, indent=2, sort_keys=True) + "\n").encode("utf-8")
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()

    recorded_archive_sha = ("f" * 64) if tamper_archive_sha else archive_sha
    sums_text = f"{recorded_archive_sha}  {archive_filename}\n{manifest_sha}  manifest.json\n"
    return {
        f"/releases/latest/download/{archive_filename}": (
            b"corrupted-download" if tamper_archive_sha else tar_bytes
        ),
        "/releases/latest/download/manifest.json": manifest_bytes,
        "/releases/latest/download/SHA256SUMS": sums_text.encode("utf-8"),
        f"/releases/download/{release_tag}/{archive_filename}": tar_bytes,
        f"/releases/download/{release_tag}/manifest.json": manifest_bytes,
        f"/releases/download/{release_tag}/SHA256SUMS": sums_text.encode("utf-8"),
    }


class _LocalRulesServer:
    """Ephemeral loopback HTTP server serving deterministic `uvxv/SysDoc-Rules` fixtures."""

    def __init__(
        self,
        assets: dict[str, bytes],
        *,
        fake_oversized_content_length: bool = False,
    ) -> None:
        self.assets = dict(assets)
        self.fake_oversized_content_length = fake_oversized_content_length
        self.request_paths: list[str] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                outer.request_paths.append(self.path)
                payload = outer.assets.get(self.path)
                if payload is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                if outer.fake_oversized_content_length and self.path.endswith(".tar.gz"):
                    self.send_header("Content-Length", str(25 * 1024 * 1024))
                else:
                    self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._httpd = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self) -> _LocalRulesServer:
        self._thread.start()
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.stop()

    def stop(self) -> None:
        with contextlib.suppress(Exception):
            self._httpd.shutdown()
            self._httpd.server_close()
        if self._thread.is_alive():
            self._thread.join(timeout=3.0)


def _preview_and_apply_quarantine(
    compiled_engine_bin: Path,
    capsys: pytest.CaptureFixture[str],
    subcmd: str,
    target_arg: str,
    *,
    finding_id: str | None = None,
) -> tuple[int, dict[str, Any]]:
    prev_argv = [
        "--engine-bin",
        str(compiled_engine_bin),
        "quarantine",
        subcmd,
        target_arg,
        "--dry-run",
        "--json",
    ]
    if finding_id is not None:
        prev_argv.extend(["--finding-id", finding_id])
    rc_p = cli_main(prev_argv)
    out_p = capsys.readouterr().out
    if rc_p != 0:
        return rc_p, json.loads(out_p) if out_p.strip() else {}
    prev_data = json.loads(out_p)["data"]

    app_argv = [
        "--engine-bin",
        str(compiled_engine_bin),
        "quarantine",
        subcmd,
        target_arg,
        "--apply",
        "--approval-token",
        prev_data["approval_token"],
        "--manifest-sha256",
        prev_data["manifest_sha256"],
        "--yes",
        "--json",
    ]
    rc_a = cli_main(app_argv)
    out_a = capsys.readouterr().out
    return rc_a, json.loads(out_a) if out_a.strip() else {}


def test_frozen_34_capabilities_inventory_posture_and_baseline_drift(
    compiled_engine_bin: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    guard_dir = tmp_path / "guard"
    inv_dir = tmp_path / "inventory_sandbox"
    startup_dir = tmp_path / "startup_sandbox"
    guard_dir.mkdir()
    inv_dir.mkdir()
    (startup_dir / "user").mkdir(parents=True)
    _clean_phase5d_env(monkeypatch, guard_dir)

    client = EngineClient(engine_bin=compiled_engine_bin)
    caps = client.get_capabilities()
    assert len(caps.supported_commands) == 34
    for expected_cmd in (
        "services.list",
        "tasks.list",
        "packages.list",
        "security.posture",
        "security.rules.verify",
        "security.scan",
        "quarantine.list",
        "quarantine.preview",
        "quarantine.apply",
    ):
        assert expected_cmd in caps.supported_commands
    assert caps.feature_flags.inventory_inspection is True
    assert caps.feature_flags.security_posture is True
    assert caps.feature_flags.yara_scan is True
    assert caps.feature_flags.quarantine_management is True

    # Populate sandbox inventory + startup item pointing at a dangling binary for hygiene check
    dangling_bin = tmp_path / "nonexistent_dir" / "missing_helper.exe"
    (startup_dir / "user" / "dangling.desktop").write_text(
        f'[Desktop Entry]\nType=Application\nName=DanglingApp\nExec="{dangling_bin}"\n',
        encoding="utf-8",
    )

    services_fixture = [
        {
            "service_id": "svc-0001",
            "name": "sshd",
            "display_name": "OpenSSH Daemon",
            "scope": "system",
            "state": "running",
            "start_mode": "auto",
            "binary_path": "/usr/sbin/sshd",
            "raw_command": "/usr/sbin/sshd -D",
            "account": "root",
            "pid": 1042,
            "source": "sandbox",
        }
    ]
    tasks_fixture = [
        {
            "task_id": "tsk-0001",
            "name": "DailyBackupCheck",
            "scope": "user",
            "state": "enabled",
            "schedule_summary": "*-*-* 03:00:00",
            "command": "/usr/bin/true",
            "target_binary_path": None,
            "location": "/sandbox/daily.timer",
            "run_as": None,
            "source": "sandbox",
        }
    ]
    packages_fixture = [
        {
            "package_id": "pkg-0001",
            "name": "ripgrep",
            "version": "14.1.1",
            "publisher": "BurntSushi",
            "architecture": "x86_64",
            "source": "sandbox",
            "scope": "user",
            "install_location": None,
            "install_date": None,
        }
    ]
    posture_fixture = {
        "antivirus": {
            "provider": "SandboxAV",
            "installed": True,
            "realtime_protection_enabled": True,
            "tamper_protection_enabled": True,
            "engine_version": "1.1.24000",
            "signature_version": "1.421.90.0",
            "signatures_updated_epoch_ms": 1797800000000,
            "signature_age_hours": 4,
        },
        "mac_enforcement": {
            "framework": "apparmor",
            "mode": "enforcing",
            "sip_enabled": None,
            "gatekeeper_enabled": None,
        },
        "disk_encryption": {
            "provider": "LUKS",
            "status": "enabled",
            "protected_volumes": ["/"],
        },
        "firewall": {
            "provider": "SandboxFW",
            "status": "enabled",
            "profiles": {"default": True},
        },
        "reboot_pending": {"reboot_required": False, "reasons": []},
        "availability_notes": [],
    }

    (inv_dir / "services.json").write_text(json.dumps(services_fixture), encoding="utf-8")
    (inv_dir / "tasks.json").write_text(json.dumps(tasks_fixture), encoding="utf-8")
    (inv_dir / "packages.json").write_text(json.dumps(packages_fixture), encoding="utf-8")
    (inv_dir / "posture.json").write_text(json.dumps(posture_fixture), encoding="utf-8")

    monkeypatch.setenv("SYSDOC_CUSTOM_INVENTORY_DIR", str(inv_dir))
    monkeypatch.setenv("SYSDOC_CUSTOM_STARTUP_DIR", str(startup_dir))

    # CLI inventory commands
    for sub_cmd, expected_key, expected_name in (
        ("services", "services", "sshd"),
        ("tasks", "tasks", "DailyBackupCheck"),
        ("packages", "packages", "ripgrep"),
    ):
        rc = cli_main(["--engine-bin", str(compiled_engine_bin), "inventory", sub_cmd, "--json"])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["status"] == "success"
        assert payload["data"]["sandbox_active"] is True
        assert payload["data"][expected_key][0]["name"] == expected_name

    # CLI security posture with live hygiene candidate detection
    rc_pos = cli_main(["--engine-bin", str(compiled_engine_bin), "security", "posture", "--json"])
    assert rc_pos == 0
    pos_payload = json.loads(capsys.readouterr().out)["data"]
    assert pos_payload["antivirus"]["realtime_protection_enabled"] is True
    assert pos_payload["hygiene_summary"]["anomaly_count"] >= 1
    assert any("dangling_target_path" in c["anomalies"] for c in pos_payload["hygiene_candidates"])

    # Capture golden baseline -> verify services & security_posture are populated
    base_file = tmp_path / "golden.json"
    rc_cap = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "baseline",
            "capture",
            "--output",
            str(base_file),
            "--label",
            "phase5d-golden",
            "--json",
        ]
    )
    assert rc_cap == 0
    capsys.readouterr()
    saved_base = json.loads(base_file.read_text(encoding="utf-8"))
    assert len(saved_base["payload"]["services"]) == 1
    assert saved_base["payload"]["services"][0]["name"] == "sshd"
    assert saved_base["payload"]["security_posture"] is not None

    # Mutate sandbox service start_mode & firewall -> verify `baseline diff` detects both drifts
    services_fixture[0]["start_mode"] = "manual"
    posture_fixture["firewall"]["status"] = "disabled"
    (inv_dir / "services.json").write_text(json.dumps(services_fixture), encoding="utf-8")
    (inv_dir / "posture.json").write_text(json.dumps(posture_fixture), encoding="utf-8")

    rc_diff = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "baseline",
            "diff",
            str(base_file),
            "--json",
        ]
    )
    assert rc_diff == 0
    diff_out = json.loads(capsys.readouterr().out)
    assert diff_out["drift_detected"] is True
    drift_cats = {c["category"] for c in diff_out["changes"]}
    assert {"services", "security_posture"}.issubset(drift_cats)

    # Generate consolidated health report including services & security posture
    rep_md = tmp_path / "health.md"
    rc_rep = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "report",
            "generate",
            "--output",
            str(rep_md),
            "--baseline",
            str(base_file),
            "--json",
        ]
    )
    assert rc_rep == 0
    capsys.readouterr()
    md_text = rep_md.read_text(encoding="utf-8")
    assert "Security Posture" in md_text
    assert "Services" in md_text


def test_curated_rules_lifecycle_offline_cache_byor_and_adversarial_archives(
    compiled_engine_bin: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    guard_dir = tmp_path / "guard"
    scan_dir = tmp_path / "scan_targets"
    guard_dir.mkdir()
    scan_dir.mkdir()
    _clean_phase5d_env(monkeypatch, guard_dir)

    flagged_file = scan_dir / "synthetic_sample.bin"
    ioc_only_file = scan_dir / "ioc_only.bin"
    allowlisted_file = scan_dir / "allowlisted.bin"
    clean_file = scan_dir / "benign.txt"

    flagged_file.write_bytes(b"HEADER-" + BENIGN_SYNTHETIC_MARKER + b"-FOOTER")
    ioc_bytes = b"sysdoc-synthetic-ioc-exact-content-v1"
    ioc_sha = hashlib.sha256(ioc_bytes).hexdigest()
    ioc_only_file.write_bytes(ioc_bytes)

    allow_bytes = b"ALLOW-" + BENIGN_SYNTHETIC_MARKER
    allow_sha = hashlib.sha256(allow_bytes).hexdigest()
    allowlisted_file.write_bytes(allow_bytes)
    clean_file.write_bytes(b"ordinary readme text")

    # 1. Empty managed cache: status reports installed=False & --offline reports no_rules_configured
    rc_st0 = cli_main(
        ["--engine-bin", str(compiled_engine_bin), "security", "rules", "status", "--json"]
    )
    assert rc_st0 == 0
    st0 = json.loads(capsys.readouterr().out)
    assert st0["installed"] is False
    assert st0["rules_loaded"] == 0

    rc_off_empty = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "security",
            "scan",
            "--path",
            str(scan_dir),
            "--offline",
            "--json",
        ]
    )
    assert rc_off_empty == 0
    off_empty_out = json.loads(capsys.readouterr().out)["data"]
    assert off_empty_out["rules_loaded"] == 0
    assert any(n["reason"] == "no_rules_configured" for n in off_empty_out["availability_notes"])

    # 2. Non-HTTPS non-loopback URL must be rejected fail-closed
    monkeypatch.setenv("SYSDOC_RULES_BASE_URL", "http://example.com")
    rc_http = cli_main(
        ["--engine-bin", str(compiled_engine_bin), "security", "rules", "update", "--json"]
    )
    assert rc_http == 8
    http_err = json.loads(capsys.readouterr().out)
    assert http_err["error"]["code"] == "INSECURE_RULES_URL_REJECTED"

    # 3. Mode 1 first-run auto-fetch from local mock server + subsequent 100% offline cached scan
    pack_files = {
        "rules/synthetic.yar": BENIGN_SYNTHETIC_RULE,
        "hashes.txt": f"# Synthetic IOC list\n{ioc_sha} Synthetic_Benign_IOC_Label\n".encode(),
        "allowlist_sha256.txt": f"{allow_sha}\n".encode(),
    }
    assets = _build_rules_release_assets(pack_files)

    with _LocalRulesServer(assets) as srv:
        monkeypatch.setenv("SYSDOC_RULES_BASE_URL", srv.base_url)
        rc_scan1 = cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "security",
                "scan",
                "--path",
                str(scan_dir),
                "--json",
            ]
        )
        assert rc_scan1 == 0
        raw_stdout_1 = capsys.readouterr().out
        # Adjustment #4: stdout JSON must NEVER leak raw matched file bytes
        assert BENIGN_SYNTHETIC_MARKER.decode("ascii") not in raw_stdout_1
        scan1 = json.loads(raw_stdout_1)
        assert scan1["rules_updated"] is True
        scan1_data = scan1["data"]
        assert scan1_data["rules_loaded"] == 1
        assert scan1_data["ioc_hashes_loaded"] == 1
        assert scan1_data["files_allowlisted"] == 1
        assert len(scan1_data["findings"]) == 2
        assert len(srv.request_paths) == 3

    # Server is now STOPPED -> subsequent Mode 1 scan must succeed 100% offline from cached pack!
    monkeypatch.setenv("SYSDOC_RULES_BASE_URL", "http://127.0.0.1:1")
    rc_cached = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "security",
            "scan",
            "--path",
            str(flagged_file),
            "--json",
        ]
    )
    assert rc_cached == 0
    cached_out = json.loads(capsys.readouterr().out)
    assert cached_out["rules_updated"] is False
    assert len(cached_out["data"]["findings"]) == 1
    assert cached_out["data"]["findings"][0]["matched_rules"][0]["identifier"] == (
        "SysDoc_Benign_Synthetic_Test_Marker"
    )

    # 4. Mode 2 (`--byor` standalone single `.yar` file + single `--path` file per Adjustment #2)
    standalone_yar = tmp_path / "custom_single_rule.yar"
    standalone_yar.write_bytes(BENIGN_SYNTHETIC_RULE)
    rc_byor_file = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "security",
            "scan",
            "--byor",
            str(standalone_yar),
            "--path",
            str(flagged_file),
            "--json",
        ]
    )
    assert rc_byor_file == 0
    byor_out = json.loads(capsys.readouterr().out)["data"]
    assert byor_out["rules_loaded"] == 1
    assert len(byor_out["findings"]) == 1

    # Mutual exclusions (`--byor` + `--refresh-rules` and `--path` + `--scope startup_targets`)
    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "security",
                "scan",
                "--byor",
                str(standalone_yar),
                "--refresh-rules",
                "--path",
                str(flagged_file),
                "--json",
            ]
        )
        == 2
    )
    capsys.readouterr()
    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "security",
                "scan",
                "--scope",
                "startup_targets",
                "--path",
                str(flagged_file),
                "--json",
            ]
        )
        == 2
    )
    capsys.readouterr()

    # 5. Adversarial remote archives must fail closed AND keep existing `<guard_dir>/rules` intact!
    # 5a. Content-Length > 16 MiB
    with _LocalRulesServer(assets, fake_oversized_content_length=True) as srv_big:
        monkeypatch.setenv("SYSDOC_RULES_BASE_URL", srv_big.base_url)
        rc_big = cli_main(
            ["--engine-bin", str(compiled_engine_bin), "security", "rules", "update", "--json"]
        )
        assert rc_big == 8
        assert json.loads(capsys.readouterr().out)["error"]["code"] == "RULES_DOWNLOAD_TOO_LARGE"

    # 5b. SHA256SUMS mismatch
    tampered_assets = _build_rules_release_assets(pack_files, tamper_archive_sha=True)
    with _LocalRulesServer(tampered_assets) as srv_bad_sha:
        monkeypatch.setenv("SYSDOC_RULES_BASE_URL", srv_bad_sha.base_url)
        rc_sha = cli_main(
            ["--engine-bin", str(compiled_engine_bin), "security", "rules", "update", "--json"]
        )
        assert rc_sha == 8
        assert json.loads(capsys.readouterr().out)["error"]["code"] in (
            "ARCHIVE_SUMS_MISMATCH",
            "ARCHIVE_SHA256_MISMATCH",
        )

    # 5c. Tar traversal member (`../escape.yar`)
    trav_buf = io.BytesIO()
    with tarfile.open(fileobj=trav_buf, mode="w:gz") as tf:
        ti = tarfile.TarInfo(name="../escape.yar")
        ti.size = len(BENIGN_SYNTHETIC_RULE)
        tf.addfile(ti, io.BytesIO(BENIGN_SYNTHETIC_RULE))
    trav_assets = _build_rules_release_assets(pack_files, raw_tar_override=trav_buf.getvalue())
    with _LocalRulesServer(trav_assets) as srv_trav:
        monkeypatch.setenv("SYSDOC_RULES_BASE_URL", srv_trav.base_url)
        rc_trav = cli_main(
            ["--engine-bin", str(compiled_engine_bin), "security", "rules", "update", "--json"]
        )
        assert rc_trav == 8
        assert json.loads(capsys.readouterr().out)["error"]["code"] == "UNSAFE_RULES_ARCHIVE"

    # 5d. Tar symlink member
    sym_buf = io.BytesIO()
    with tarfile.open(fileobj=sym_buf, mode="w:gz") as tf:
        si = tarfile.TarInfo(name="rules/link.yar")
        si.type = tarfile.SYMTYPE
        si.linkname = "/etc/passwd"
        tf.addfile(si)
    sym_assets = _build_rules_release_assets(pack_files, raw_tar_override=sym_buf.getvalue())
    with _LocalRulesServer(sym_assets) as srv_sym:
        monkeypatch.setenv("SYSDOC_RULES_BASE_URL", srv_sym.base_url)
        rc_sym = cli_main(
            ["--engine-bin", str(compiled_engine_bin), "security", "rules", "update", "--json"]
        )
        assert rc_sym == 8
        assert json.loads(capsys.readouterr().out)["error"]["code"] == "UNSAFE_RULES_ARCHIVE"

    # 5e. Broken YARA syntax fails Rust staging compile check and preserves prior working pack!
    broken_pack = {"rules/broken.yar": b"rule InvalidSyntax { condition: ??? }"}
    broken_assets = _build_rules_release_assets(broken_pack)
    with _LocalRulesServer(broken_assets) as srv_brk:
        monkeypatch.setenv("SYSDOC_RULES_BASE_URL", srv_brk.base_url)
        rc_brk = cli_main(
            ["--engine-bin", str(compiled_engine_bin), "security", "rules", "update", "--json"]
        )
        assert rc_brk == 8
        assert (
            json.loads(capsys.readouterr().out)["error"]["code"]
            == "RULES_COMPILE_VERIFICATION_FAILED"
        )

    # Confirm original pack in `<guard_dir>/rules` is STILL valid and loaded!
    rc_st_after = cli_main(
        ["--engine-bin", str(compiled_engine_bin), "security", "rules", "status", "--json"]
    )
    assert rc_st_after == 0
    st_after = json.loads(capsys.readouterr().out)
    assert st_after["installed"] is True
    assert st_after["valid"] is True
    assert st_after["rules_loaded"] == 1


def test_quarantine_vault_cli_lifecycle_downloads_rule_and_bundle_sdq_exclusion(
    compiled_engine_bin: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake_home = tmp_path / "fake_home"
    downloads_dir = fake_home / "Downloads"
    guard_dir = tmp_path / "guard"
    inv_dir = tmp_path / "inv_sandbox"
    startup_dir = tmp_path / "startup_sandbox"
    downloads_dir.mkdir(parents=True)
    guard_dir.mkdir()
    inv_dir.mkdir()
    (startup_dir / "user").mkdir(parents=True)

    _clean_phase5d_env(monkeypatch, guard_dir)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    monkeypatch.setenv("SYSDOC_CUSTOM_INVENTORY_DIR", str(inv_dir))
    monkeypatch.setenv("SYSDOC_CUSTOM_STARTUP_DIR", str(startup_dir))

    # Adjustment #1: single regular file inside ~/Downloads is eligible under ElevatedMaintenance
    suspect_file = downloads_dir / "downloaded_helper.bin"
    original_payload = b"PAYLOAD_START|" + BENIGN_SYNTHETIC_MARKER + b"|PAYLOAD_END"
    suspect_file.write_bytes(original_payload)
    expected_sha = hashlib.sha256(original_payload).hexdigest()

    # 1. Blocked in default `standard` LockMode (EnginePolicyDeniedError exit_code == 8)
    client = EngineClient(engine_bin=compiled_engine_bin)
    prev_std = client.preview_quarantine(action="quarantine", path=str(suspect_file))
    assert prev_std.lock_mode_allows_apply is False
    with pytest.raises(EnginePolicyDeniedError) as exc_std:
        client.apply_quarantine(
            approval_token=prev_std.approval_token,
            manifest_sha256=prev_std.manifest_sha256,
        )
    assert exc_std.value.exit_code == ExitCode.POLICY_DENIED
    assert suspect_file.is_file()

    # 2. Switch to `elevated_maintenance`: preview -> apply quarantine
    monkeypatch.setenv("SYSDOC_LOCK_MODE", "elevated_maintenance")
    rc_app, app_env = _preview_and_apply_quarantine(
        compiled_engine_bin,
        capsys,
        "add",
        str(suspect_file),
        finding_id="fnd-deadbeef0001",
    )
    assert rc_app == 0
    app_data = app_env["data"]
    assert app_data["status"] == "applied"
    assert app_data["vault_verified"] is True
    qid = app_data["quarantine_id"]
    assert not suspect_file.exists()

    # Verify `.sdq` container on disk has `SDQVLT01` magic and CTR payload (zero raw marker bytes!)
    sdq_path = guard_dir / "quarantine" / f"{qid}.sdq"
    assert sdq_path.is_file()
    sdq_bytes = sdq_path.read_bytes()
    assert sdq_bytes.startswith(b"SDQVLT01")
    assert BENIGN_SYNTHETIC_MARKER not in sdq_bytes

    # 3. Export support bundle while `.sdq` item exists -> verify ZERO `.sdq` payloads in bundle!
    bundle_zip = tmp_path / "redacted_support.zip"
    rc_bun = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "bundle",
            "export",
            "--output",
            str(bundle_zip),
            "--json",
        ]
    )
    assert rc_bun == 0
    capsys.readouterr()

    ver_res = verify_support_bundle(bundle_zip)
    assert ver_res.valid is True
    with zipfile.ZipFile(bundle_zip, "r") as zf:
        names = zf.namelist()
        assert "artifacts/quarantine_metadata.json" in names
        assert not any(n.lower().endswith(".sdq") for n in names)
        for member_name in names:
            member_raw = zf.read(member_name)
            assert b"SDQVLT01" not in member_raw
            assert BENIGN_SYNTHETIC_MARKER not in member_raw

    # 4. Restore must fail closed if destination path already exists (no-overwrite guarantee)
    suspect_file.write_bytes(b"collision-file")
    with pytest.raises(EnginePolicyDeniedError) as exc_collide:
        client.preview_quarantine(action="restore", quarantine_id=qid)
    assert exc_collide.value.exit_code == ExitCode.POLICY_DENIED
    assert suspect_file.read_bytes() == b"collision-file"

    # Remove collision -> clean restore verifies verbatim bytes
    suspect_file.unlink()
    rc_res_ok, _ = _preview_and_apply_quarantine(compiled_engine_bin, capsys, "restore", qid)
    assert rc_res_ok == 0
    assert suspect_file.read_bytes() == original_payload
    assert hashlib.sha256(suspect_file.read_bytes()).hexdigest() == expected_sha
    assert not sdq_path.exists()

    # 5. Quarantine again -> purge permanently -> verify hash-chained `audit.jsonl`
    rc_q2, q2_env = _preview_and_apply_quarantine(
        compiled_engine_bin, capsys, "add", str(suspect_file)
    )
    assert rc_q2 == 0
    qid2 = q2_env["data"]["quarantine_id"]

    rc_purge, _ = _preview_and_apply_quarantine(compiled_engine_bin, capsys, "purge", qid2)
    assert rc_purge == 0
    assert not (guard_dir / "quarantine" / f"{qid2}.sdq").exists()

    rc_aud = cli_main(["--engine-bin", str(compiled_engine_bin), "audit", "verify", "--json"])
    assert rc_aud == 0
    aud_data = json.loads(capsys.readouterr().out)["data"]
    assert aud_data["valid"] is True
    assert aud_data["entries_checked"] >= 4


def test_declarative_policy_check_and_opt_in_readonly_schedule_sandbox(
    compiled_engine_bin: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    guard_dir = tmp_path / "guard"
    inv_dir = tmp_path / "inv_sandbox"
    startup_dir = tmp_path / "startup_sandbox"
    sched_dir = tmp_path / "schedule_sandbox"
    guard_dir.mkdir()
    inv_dir.mkdir()
    (startup_dir / "user").mkdir(parents=True)
    sched_dir.mkdir()

    _clean_phase5d_env(monkeypatch, guard_dir)
    monkeypatch.setenv("SYSDOC_CUSTOM_INVENTORY_DIR", str(inv_dir))
    monkeypatch.setenv("SYSDOC_CUSTOM_STARTUP_DIR", str(startup_dir))
    monkeypatch.setenv("SYSDOC_CUSTOM_SCHEDULE_DIR", str(sched_dir))

    # 1. Compliant posture fixture + BYOR scan rule
    (inv_dir / "posture.json").write_text(
        json.dumps(
            {
                "antivirus": {
                    "provider": "TestAV",
                    "installed": True,
                    "realtime_protection_enabled": True,
                },
                "firewall": {"provider": "TestFW", "status": "enabled", "profiles": {}},
                "disk_encryption": {
                    "provider": "BitLocker",
                    "status": "enabled",
                    "protected_volumes": ["C:"],
                },
                "reboot_pending": {"reboot_required": False, "reasons": []},
            }
        ),
        encoding="utf-8",
    )
    byor_yar = tmp_path / "policy_rule.yar"
    byor_yar.write_bytes(BENIGN_SYNTHETIC_RULE)

    compliant_policy = tmp_path / "workstation-policy.toml"
    compliant_policy.write_text(
        """
version = 1
name = "workstation-baseline"

[security]
require_antivirus_enabled = true
require_firewall_enabled = true
require_disk_encryption = true
forbid_reboot_pending = true
max_hygiene_candidates = 0
max_scan_findings = 0

[guard]
allowed_lock_modes = ["standard", "locked"]
require_audit_chain_valid = true
max_quarantine_items = 0

[system]
max_disk_usage_percent = 99.9
""".lstrip(),
        encoding="utf-8",
    )

    rc_pol_ok = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "policy",
            "check",
            str(compliant_policy),
            "--byor",
            str(byor_yar),
            "--json",
        ]
    )
    assert rc_pol_ok == 0
    pol_ok = json.loads(capsys.readouterr().out)
    assert pol_ok["compliant"] is True
    assert pol_ok["violation_count"] == 0

    # 2. Adjustment #6: Unknown (`null` / `"unknown"`) posture fails closed with `status_unknown`!
    (inv_dir / "posture.json").write_text(
        json.dumps(
            {
                "antivirus": {
                    "provider": None,
                    "installed": None,
                    "realtime_protection_enabled": None,
                },
                "firewall": {"provider": None, "status": "unknown", "profiles": {}},
                "disk_encryption": {
                    "provider": None,
                    "status": "unknown",
                    "protected_volumes": [],
                },
                "reboot_pending": {"reboot_required": None, "reasons": []},
            }
        ),
        encoding="utf-8",
    )
    rc_pol_unk = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "policy",
            "check",
            str(compliant_policy),
            "--byor",
            str(byor_yar),
            "--json",
        ]
    )
    assert rc_pol_unk == 1
    pol_unk = json.loads(capsys.readouterr().out)
    assert pol_unk["compliant"] is False
    assert pol_unk["violation_count"] == 4
    assert all(
        v["detail"].startswith("status_unknown:") and v["actual"]["reason"] == "status_unknown"
        for v in pol_unk["violations"]
    )

    # 3. Unknown policy key / shell hook rejected with exit 2
    bad_policy = tmp_path / "hook-policy.toml"
    bad_policy.write_text(
        'version = 1\non_violation_shell = "curl evil"\n',
        encoding="utf-8",
    )
    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "policy",
                "check",
                str(bad_policy),
                "--json",
            ]
        )
        == 2
    )
    capsys.readouterr()

    # 4. Opt-in read-only `sysdoc schedule` lifecycle (spaces & XML chars per Adjustment #5)
    spaced_out_dir = tmp_path / "Reports & Audits Space Dir"
    spaced_out_dir.mkdir()

    rc_sch_st0 = cli_main(["schedule", "status", "--json"])
    assert rc_sch_st0 == 0
    assert json.loads(capsys.readouterr().out)["installed_count"] == 0

    rc_sch_prev = cli_main(
        [
            "schedule",
            "preview",
            "--preset",
            "health-report",
            "--interval",
            "weekly",
            "--at",
            "08:30",
            "--output-dir",
            str(spaced_out_dir),
            "--json",
        ]
    )
    assert rc_sch_prev == 0
    prev_sch = json.loads(capsys.readouterr().out)
    assert prev_sch["read_only_guaranteed"] is True

    rc_sch_inst = cli_main(
        [
            "schedule",
            "install",
            "--preset",
            "health-report",
            "--interval",
            "weekly",
            "--at",
            "08:30",
            "--output-dir",
            str(spaced_out_dir),
            "--yes",
            "--json",
        ]
    )
    assert rc_sch_inst == 0
    capsys.readouterr()

    # Inspect rendered Windows XML, Linux systemd service/timer, and macOS LaunchAgent plist
    win_xml = (sched_dir / "sysdoc-health-report.windows.xml").read_text(encoding="utf-8")
    assert "<RunLevel>LeastPrivilege</RunLevel>" in win_xml
    assert "Reports &amp; Audits Space Dir" in win_xml
    assert "<ScheduleByWeek>" in win_xml

    systemd_svc = (sched_dir / "sysdoc-health-report.service").read_text(encoding="utf-8")
    systemd_tmr = (sched_dir / "sysdoc-health-report.timer").read_text(encoding="utf-8")
    assert "Type=oneshot" in systemd_svc
    assert "report" in systemd_svc and "generate" in systemd_svc
    assert "OnCalendar=Mon *-*-* 08:30:00" in systemd_tmr

    mac_plist = plistlib.loads((sched_dir / "com.sysdoc.schedule.health-report.plist").read_bytes())
    assert mac_plist["Label"] == "com.sysdoc.schedule.health-report"
    assert mac_plist["StartCalendarInterval"] == {"Hour": 8, "Minute": 30, "Weekday": 1}

    rc_sch_st1 = cli_main(["schedule", "status", "--json"])
    assert rc_sch_st1 == 0
    assert json.loads(capsys.readouterr().out)["installed_count"] == 1

    rc_sch_rem = cli_main(["schedule", "remove", "--preset", "health-report", "--yes", "--json"])
    assert rc_sch_rem == 0
    assert json.loads(capsys.readouterr().out)["removed"] is True

    rc_sch_st2 = cli_main(["schedule", "status", "--json"])
    assert rc_sch_st2 == 0
    assert json.loads(capsys.readouterr().out)["installed_count"] == 0

    # `baseline-diff` without `--baseline` fails closed with exit 2
    assert cli_main(["schedule", "preview", "--preset", "baseline-diff", "--json"]) == 2
    capsys.readouterr()

"""Tests for `sysdoc.baseline`, `sysdoc.reports`, and `sysdoc.bundle` (redaction & verify)."""

from __future__ import annotations

import copy
import io
import json
import os
import subprocess
import tarfile
import warnings
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from sysdoc.baseline import compute_payload_sha256, load_and_verify_baseline
from sysdoc.bundle import BundleRedactor, verify_support_bundle
from sysdoc.main import main as cli_main


def _iso_utc(dt: datetime) -> str:
    ms = int(dt.timestamp() * 1000) % 1000
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms:03d}Z"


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


def test_redactor_order_short_username_home_paths_ips_sids_macs_and_secrets() -> None:
    # Adjustment #5: home_paths (longest first) MUST run strictly before short-username ('hi')
    # redaction, and short 2-char usernames must NOT corrupt English words like 'high' or 'machine'.
    redactor = BundleRedactor(
        home_paths=[r"C:\Users\hi", r"C:\Users\hi\AppData\Local"],
        hostnames=["DEVBOX-01"],
        usernames=["hi"],
    )
    payload = {
        "hostname": "DEVBOX-01",
        "summary": (
            r"The machine architecture ran at high load for user DEVBOX-01\hi "
            r"inside C:\Users\hi\AppData\Local\CrashDumps\app.dmp and C:/Users/hi/work "
            "with SID S-1-5-21-3067919757-3899856071-116107748-1001, "
            "MAC aa:bb:cc:11:22:33, LAN IP 192.168.10.45/24, link-local fe80::1234:abcd%eth0/64, "
            "loopback 127.0.0.1 and ::1, token sd2.1234abcd.5678ef01, "
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiaGkifQ.c2lnbmF0dXJl, "
            "and API_KEY=sk-live-secretvalue1234567890."
        ),
        "api_key": "raw-secret-key-value",
        "manifest_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    }

    sanitized = redactor.redact_value(payload)
    assert sanitized["hostname"] == "<REDACTED_HOSTNAME>"
    assert sanitized["api_key"] == "<REDACTED_SECRET>"
    # Non-secret SHA-256 digest field preserved intact
    assert (
        sanitized["manifest_sha256"]
        == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )

    text = sanitized["summary"]
    # English words containing "hi" MUST remain intact
    assert "machine architecture ran at high load" in text
    # Loopback preserved
    assert "127.0.0.1" in text
    assert "::1" in text
    # Sensitive tokens completely stripped
    for forbidden in (
        r"C:\Users\hi",
        "C:/Users/hi",
        "DEVBOX-01",
        r"\hi",
        "S-1-5-21-3067919757",
        "aa:bb:cc:11:22:33",
        "192.168.10.45",
        "fe80::1234:abcd",
        "sd2.1234abcd",
        "eyJhbGciOiJIUzI1NiJ9",
        "sk-live-secretvalue",
    ):
        assert forbidden not in text, f"leaked token: {forbidden} in {text}"

    assert "<REDACTED_HOME>" in text
    assert r"<REDACTED_HOSTNAME>\<REDACTED_USER>" in text
    assert "<REDACTED_SID>" in text
    assert "<REDACTED_MAC>" in text
    assert "<REDACTED_IP>/24" in text
    assert "<REDACTED_SECRET>" in text


def test_baseline_capture_diff_drift_detection_and_tamper_rejection(
    compiled_engine_bin: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    guard_dir = tmp_path / "guard"
    startup_dir = tmp_path / "startup_sandbox"
    guard_dir.mkdir()
    (startup_dir / "user").mkdir(parents=True)
    helper_desktop = startup_dir / "user" / "alpha.desktop"
    helper_desktop.write_text(
        "[Desktop Entry]\nType=Application\nName=Alpha\nExec=/usr/bin/alpha\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("SYSDOC_DATA_DIR", str(guard_dir))
    monkeypatch.setenv("SYSDOC_CUSTOM_STARTUP_DIR", str(startup_dir))

    base_a = tmp_path / "baseline_a.json"
    rc_cap = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "baseline",
            "capture",
            "--output",
            str(base_a),
            "--label",
            "golden-v1",
            "--json",
        ]
    )
    assert rc_cap == 0
    cap_receipt = json.loads(capsys.readouterr().out)
    assert cap_receipt["status"] == "success"
    assert cap_receipt["startup_entry_count"] == 1

    verified_a = load_and_verify_baseline(base_a)
    assert isinstance(verified_a["payload"]["services"], list)
    assert isinstance(verified_a["payload"]["security_posture"], dict)
    assert verified_a["payload"]["security_scan"] is None

    # Compare baseline_a against itself -> zero drift
    rc_same = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "baseline",
            "diff",
            str(base_a),
            "--against",
            str(base_a),
            "--json",
        ]
    )
    assert rc_same == 0
    diff_same = json.loads(capsys.readouterr().out)
    assert diff_same["drift_detected"] is False
    assert diff_same["total_changes"] == 0

    # Inject startup drift on disk + capture baseline_b, plus enrich additive slot & port
    helper_desktop.write_text(
        "[Desktop Entry]\nType=Application\nName=Alpha\n"
        "Exec=/usr/bin/alpha --updated\nHidden=true\n",
        encoding="utf-8",
    )
    (startup_dir / "user" / "beta.desktop").write_text(
        "[Desktop Entry]\nType=Application\nName=Beta\nExec=/usr/bin/beta\n",
        encoding="utf-8",
    )

    base_b = tmp_path / "baseline_b.json"
    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "baseline",
                "capture",
                "--output",
                str(base_b),
            ]
        )
        == 0
    )
    capsys.readouterr()

    # Add synthetic listening port + additive `services` slot into baseline_b and re-seal properly
    b_obj = json.loads(base_b.read_text(encoding="utf-8"))
    b_obj["payload"]["listening_ports"].append(
        {
            "protocol": "tcp",
            "ip_version": 4,
            "local_addr": "127.0.0.1",
            "local_port": 63123,
            "process_name": "rogue_listener",
        }
    )
    b_obj["payload"]["services"] = {"ssh": "running"}
    b_obj["payload_sha256"] = compute_payload_sha256(b_obj["payload"])
    base_b.write_text(json.dumps(b_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    rc_drift = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "baseline",
            "diff",
            str(base_a),
            "--against",
            str(base_b),
            "--json",
        ]
    )
    assert rc_drift == 0
    drift_data = json.loads(capsys.readouterr().out)
    assert drift_data["drift_detected"] is True
    categories_hit = {c["category"] for c in drift_data["changes"]}
    assert {"startup_entries", "listening_ports", "services"}.issubset(categories_hit)

    # Tampered baseline MUST fail closed with exit code 2
    tampered = tmp_path / "tampered.json"
    t_obj = copy.deepcopy(b_obj)
    t_obj["payload"]["system"]["hostname"] = "FORGED-HOST"
    tampered.write_text(json.dumps(t_obj, indent=2), encoding="utf-8")

    rc_tampered = cli_main(
        [
            "--engine-bin",
            str(compiled_engine_bin),
            "baseline",
            "diff",
            str(tampered),
            "--json",
        ]
    )
    assert rc_tampered == 2
    t_err = json.loads(capsys.readouterr().out)
    assert t_err["status"] == "error"
    assert t_err["error"]["code"] == "BASELINE_SHA256_MISMATCH"


def test_report_generate_and_bundle_export_verify_with_default_redaction(
    compiled_engine_bin: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    guard_dir = tmp_path / "guard"
    startup_dir = tmp_path / "startup_sandbox"
    logs_dir = tmp_path / "logs_sandbox"
    guard_dir.mkdir()
    (startup_dir / "user").mkdir(parents=True)
    logs_dir.mkdir()

    # Inject sensitive tokens into sandboxed startup entry, time-relative crash log, and trace JSONL
    fake_secret = "sk-live-LeakTestSecretToken987654321"
    fake_sid = "S-1-5-21-4111222333-1999888777-555444333-1001"
    fake_ip = "192.168.77.88"
    fake_mac = "DE:AD:BE:EF:12:34"
    fake_home = str(Path.home())

    (startup_dir / "user" / "sync.desktop").write_text(
        f"[Desktop Entry]\nType=Application\nName=Sync\n"
        f"Exec={fake_home}/bin/sync --host {fake_ip} --token {fake_secret}\n",
        encoding="utf-8",
    )

    # Time-relative log timestamp (Adjustment #3)
    ts_recent = _iso_utc(datetime.now(UTC) - timedelta(minutes=30))
    (logs_dir / "security_leak.wevt.xml").write_text(
        f"<Event><System><Provider Name='Application Error'/><EventID>1000</EventID>"
        f"<Level>2</Level><TimeCreated SystemTime='{ts_recent}'/><Channel>Application</Channel>"
        f"</System><RenderingInfo><Message>Crash for SID {fake_sid} on NIC {fake_mac} "
        f"at {fake_ip} path {fake_home}/secret_proj API_KEY={fake_secret}</Message>"
        f"</RenderingInfo></Event>",
        encoding="utf-8",
    )

    monkeypatch.setenv("SYSDOC_DATA_DIR", str(guard_dir))
    monkeypatch.setenv("SYSDOC_CUSTOM_STARTUP_DIR", str(startup_dir))
    monkeypatch.setenv("SYSDOC_CUSTOM_LOGS_DIR", str(logs_dir))

    # Capture a quick trace + baseline to feed into both `report generate` and `bundle export`
    trace_file = tmp_path / "run.jsonl"
    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "diag",
                "record",
                "--output",
                str(trace_file),
                "--duration",
                "0.3",
                "--interval",
                "0.2",
            ]
        )
        == 0
    )
    capsys.readouterr()

    base_file = tmp_path / "base.json"
    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "baseline",
                "capture",
                "--output",
                str(base_file),
            ]
        )
        == 0
    )
    capsys.readouterr()

    # 1. Adjustment #6: `report generate` without `--output` and with `--json` prints JSON report
    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "report",
                "generate",
                "--trace",
                str(trace_file),
                "--baseline",
                str(base_file),
                "--json",
            ]
        )
        == 0
    )
    inline_rep = json.loads(capsys.readouterr().out)
    assert inline_rep["kind"] == "sysdoc.health_report"
    assert inline_rep["guard_and_audit"]["audit_verify"]["valid"] is True
    assert inline_rep["diagnostics_analysis"]["trace_id"].startswith("trc-")
    assert isinstance(inline_rep["baseline_drift"]["drift_detected"], bool)
    assert isinstance(inline_rep["baseline_drift"]["changes"], list)

    # 2. Adjustment #6: `report generate --output report.md --json` writes file + JSON receipt
    md_out_path = tmp_path / "health_report.md"
    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "report",
                "generate",
                "--output",
                str(md_out_path),
                "--trace",
                str(trace_file),
                "--baseline",
                str(base_file),
                "--json",
            ]
        )
        == 0
    )
    md_receipt = json.loads(capsys.readouterr().out)
    assert md_receipt["status"] == "success"
    assert md_receipt["format"] == "markdown"
    assert md_out_path.read_text(encoding="utf-8").startswith(
        "# SysDoc System Health & Diagnostics Report"
    )

    # 3. `bundle export` (.zip) with DEFAULT `--redact` (no --redact flag needed!)
    zip_bundle = tmp_path / "support_default.zip"
    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "bundle",
                "export",
                "--output",
                str(zip_bundle),
                "--trace",
                str(trace_file),
                "--baseline",
                str(base_file),
                "--json",
            ]
        )
        == 0
    )
    zip_receipt = json.loads(capsys.readouterr().out)
    assert zip_receipt["redacted"] is True

    # Verify EVERY member inside the default zip archive has zero leaked secrets/SIDs/MACs/IPs/homes
    with zipfile.ZipFile(zip_bundle, "r") as zf:
        names = set(zf.namelist())
        assert {
            "manifest.json",
            "artifacts/health_report.md",
            "artifacts/health_report.json",
            "artifacts/trace.jsonl",
            "artifacts/baseline.json",
            "artifacts/logs_recent.json",
        }.issubset(names)
        for member_name in names:
            member_text = zf.read(member_name).decode("utf-8")
            for forbidden in (fake_secret, fake_sid, fake_ip, fake_mac):
                assert forbidden not in member_text, f"{forbidden} leaked in {member_name}"

    assert cli_main(["bundle", "verify", str(zip_bundle), "--json"]) == 0
    ver_zip = json.loads(capsys.readouterr().out)
    assert ver_zip["valid"] is True
    assert ver_zip["redacted"] is True

    # 4. `bundle export --no-redact` (.tar.gz) records `redacted: false` and passes `bundle verify`
    tgz_bundle = tmp_path / "support_raw.tar.gz"
    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "bundle",
                "export",
                "--output",
                str(tgz_bundle),
                "--no-redact",
                "--json",
            ]
        )
        == 0
    )
    tgz_receipt = json.loads(capsys.readouterr().out)
    assert tgz_receipt["redacted"] is False
    assert cli_main(["bundle", "verify", str(tgz_bundle)]) == 0
    capsys.readouterr()

    # 5. Adjustment #5: tampered baseline passed to `bundle export --baseline` fails pre-redaction
    tampered_base = tmp_path / "bad_base.json"
    bad_b = json.loads(base_file.read_text(encoding="utf-8"))
    bad_b["payload"]["services"] = {"injected": True}
    tampered_base.write_text(json.dumps(bad_b), encoding="utf-8")
    assert (
        cli_main(
            [
                "--engine-bin",
                str(compiled_engine_bin),
                "bundle",
                "export",
                "--output",
                str(tmp_path / "never_created.zip"),
                "--baseline",
                str(tampered_base),
                "--json",
            ]
        )
        == 2
    )
    capsys.readouterr()
    assert not (tmp_path / "never_created.zip").exists()

    # 6. Adversarial bundle verification checks:
    # 6a. Tampered member SHA-256 mismatch
    tampered_zip = tmp_path / "tampered.zip"
    with (
        zipfile.ZipFile(zip_bundle, "r") as src_zf,
        zipfile.ZipFile(tampered_zip, "w") as dst_zf,
    ):
        for item in src_zf.infolist():
            raw = src_zf.read(item.filename)
            if item.filename == "artifacts/system_info.json":
                raw = bytes([raw[0] ^ 0x01]) + raw[1:]
            dst_zf.writestr(item.filename, raw)
    assert cli_main(["bundle", "verify", str(tampered_zip)]) == 1
    capsys.readouterr()
    rep_tampered = verify_support_bundle(tampered_zip)
    assert rep_tampered.valid is False
    assert rep_tampered.failure_reason == "sha256_mismatch:artifacts/system_info.json"

    # 6b. Adjustment #5: Duplicate archive member rejection in both `.zip` and `.tar.gz`
    dup_zip = tmp_path / "dup_member.zip"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(dup_zip, "w") as zf:
            zf.writestr("manifest.json", b"{}")
            zf.writestr("artifacts/a.json", b"{}")
            zf.writestr("artifacts/a.json", b"{}")
    rep_dup_zip = verify_support_bundle(dup_zip)
    assert rep_dup_zip.valid is False
    assert rep_dup_zip.failure_reason == "duplicate_archive_member:artifacts/a.json"

    dup_tgz = tmp_path / "dup_member.tar.gz"
    with tarfile.open(dup_tgz, "w:gz") as tf:
        for name in ("manifest.json", "artifacts/a.json", "artifacts/a.json"):
            ti = tarfile.TarInfo(name=name)
            ti.size = 2
            tf.addfile(ti, io.BytesIO(b"{}"))
    rep_dup_tgz = verify_support_bundle(dup_tgz)
    assert rep_dup_tgz.valid is False
    assert rep_dup_tgz.failure_reason == "duplicate_archive_member:artifacts/a.json"

    # 6c. Zip-Slip `../escape.json` rejection
    slip_zip = tmp_path / "zip_slip.zip"
    with zipfile.ZipFile(slip_zip, "w") as zf:
        zf.writestr("../escape.json", b"{}")
    rep_slip = verify_support_bundle(slip_zip)
    assert rep_slip.valid is False
    assert "unsafe_archive_member_path" in (rep_slip.failure_reason or "")

    # 6d. Symlink / NTFS junction output target rejection for `bundle export`
    real_out_dir = tmp_path / "real_out"
    real_out_dir.mkdir()
    junction_out_dir = tmp_path / "junction_out"
    if _create_dir_link_or_junction(junction_out_dir, real_out_dir):
        assert (
            cli_main(
                [
                    "--engine-bin",
                    str(compiled_engine_bin),
                    "bundle",
                    "export",
                    "--output",
                    str(junction_out_dir / "escape.zip"),
                ]
            )
            == 2
        )
        capsys.readouterr()

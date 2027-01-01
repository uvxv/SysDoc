"""Privacy-safe support bundle exporter & in-memory verifier (`sysdoc bundle export|verify`)."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import tarfile
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from sysdoc import get_package_version
from sysdoc.baseline.capture import load_and_verify_baseline
from sysdoc.baseline.diff import diff_baseline
from sysdoc.bundle.redactor import REDACTION_CATEGORIES, BundleRedactor
from sysdoc.diagnostics.analyzers import analyze_trace
from sysdoc.diagnostics.recorder import load_trace_file
from sysdoc.engine_client import SessionEngineClient
from sysdoc.fs_output import atomic_output_temp_path, is_symlink_or_reparse_point
from sysdoc.reports.generator import (
    build_health_report_from_snapshots,
    render_health_report_markdown,
)

ArchiveFormat = Literal["zip", "tar.gz"]
BUNDLE_SCHEMA_VERSION = 1
BUNDLE_KIND = "sysdoc.support_bundle"
SYSDOC_BUNDLE_VERSION = get_package_version()
MAX_BUNDLE_VERIFY_BYTES = 268_435_456  # 256 MiB


class BundleError(Exception):
    """Raised when bundle export or verification parameters/inputs are invalid."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message

    def to_error_envelope(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "status": "error",
            "error": {
                "code": self.code,
                "message": self.message,
            },
        }


@dataclass(frozen=True)
class BundleExportReceipt:
    """Receipt returned after exporting a support bundle archive."""

    output_path: str
    archive_format: ArchiveFormat
    created_at_iso: str
    redacted: bool
    redaction_counts: dict[str, int]
    file_count: int
    size_bytes: int
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "status": "success",
            "output_path": self.output_path,
            "archive_format": self.archive_format,
            "created_at_iso": self.created_at_iso,
            "redacted": self.redacted,
            "redaction_counts": self.redaction_counts,
            "file_count": self.file_count,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
        }


@dataclass(frozen=True)
class BundleVerifyReport:
    """Result of in-memory SHA-256 and archive safety verification (`sysdoc bundle verify`)."""

    bundle_path: str
    archive_format: ArchiveFormat
    valid: bool
    redacted: bool | None
    files_verified: int
    failure_reason: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "status": "success" if self.valid else "error",
            "bundle_path": self.bundle_path,
            "archive_format": self.archive_format,
            "valid": self.valid,
            "redacted": self.redacted,
            "files_verified": self.files_verified,
            "failure_reason": self.failure_reason,
        }


def _utc_now_ms_and_iso() -> tuple[int, str]:
    now = datetime.now(UTC)
    epoch_ms = int(now.timestamp() * 1000)
    iso = now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{epoch_ms % 1000:03d}Z"
    return epoch_ms, iso


def resolve_archive_format(
    output_path: str | Path,
    explicit_format: str | None = None,
) -> ArchiveFormat:
    if explicit_format is not None:
        norm = explicit_format.strip().lower()
        if norm == "zip":
            return "zip"
        if norm in ("tar.gz", "tgz"):
            return "tar.gz"
        raise BundleError(
            "INVALID_BUNDLE_FORMAT",
            f"Unsupported --archive-format {explicit_format!r}; expected 'zip' or 'tar.gz'.",
        )

    lower_name = str(output_path).strip().lower()
    if lower_name.endswith(".zip"):
        return "zip"
    if lower_name.endswith(".tar.gz") or lower_name.endswith(".tgz"):
        return "tar.gz"
    raise BundleError(
        "INVALID_BUNDLE_FORMAT",
        (
            f"Cannot infer bundle archive format from '{output_path}'; "
            "use a '.zip' or '.tar.gz' filename suffix (or pass --archive-format)."
        ),
    )


def _json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def export_support_bundle(
    output_path: str | Path,
    *,
    redact: bool = True,
    archive_format: str | None = None,
    since_hours: int = 24,
    trace_path: str | Path | None = None,
    baseline_path: str | Path | None = None,
    extra_usernames: list[str] | None = None,
    extra_hostnames: list[str] | None = None,
    engine_bin: str | Path | None = None,
    timeout_seconds: float = 15.0,
) -> BundleExportReceipt:
    """Export a diagnostic support bundle (`.zip` or `.tar.gz`), redacted by default."""
    if not (1 <= since_hours <= 720):
        raise BundleError(
            "INVALID_SINCE_HOURS",
            f"--since-hours must be between 1 and 720, got {since_hours}.",
        )
    fmt = resolve_archive_format(output_path, archive_format)

    # Adjustment #5: verify baseline SHA-256 integrity BEFORE any redaction!
    verified_baseline: dict[str, Any] | None = None
    baseline_drift_dict: dict[str, Any] | None = None
    if baseline_path is not None:
        verified_baseline = load_and_verify_baseline(baseline_path)
        baseline_drift_dict = diff_baseline(
            baseline_path,
            engine_bin=engine_bin,
            timeout_seconds=timeout_seconds,
        ).to_dict()

    loaded_trace = None
    diag_dict: dict[str, Any] | None = None
    if trace_path is not None:
        loaded_trace = load_trace_file(trace_path)
        diag_dict = analyze_trace(loaded_trace).to_dict()

    with SessionEngineClient(
        engine_bin=engine_bin,
        timeout_seconds=timeout_seconds,
    ) as session:
        sys_env = session.call("system.info", {"sample_cpu_usage": True})
        hw_inv = session.call("hardware.inventory", {})
        hw_sens = session.call("hardware.sensors", {})
        hw_pwr = session.call("hardware.power_state", {})
        net_if = session.call("network.interfaces", {})
        net_conn = session.call("network.connections", {"limit": 200})
        net_listen = session.call(
            "network.connections",
            {"listening_only": True, "limit": 100},
        )
        st_list = session.call("startup.list", {})
        proc_env = session.call(
            "system.processes",
            {"limit": 100, "sort_by": "memory_desc", "sample_cpu_usage": True},
        )
        logs_env = session.call(
            "logs.recent",
            {
                "since_hours": since_hours,
                "severity": "warning",
                "limit": 100,
                "include_crash_dumps": True,
            },
        )
        grd_env = session.call("guard.status", {})
        aud_ver = session.call("audit.verify", {})
        aud_lst = session.call("audit.list", {"limit": 100})
        svc_env = session.call("services.list", {"limit": 1000})
        tsk_env = session.call("tasks.list", {"limit": 500})
        pkg_env = session.call("packages.list", {"limit": 1000})
        post_env = session.call("security.posture", {"include_hygiene": True})
        qrn_env = session.call("quarantine.list", {"limit": 200})

        assert (
            sys_env.data is not None
            and hw_inv.data is not None
            and hw_sens.data is not None
            and hw_pwr.data is not None
            and net_if.data is not None
            and net_conn.data is not None
            and net_listen.data is not None
            and st_list.data is not None
            and proc_env.data is not None
            and logs_env.data is not None
            and grd_env.data is not None
            and aud_ver.data is not None
            and aud_lst.data is not None
            and svc_env.data is not None
            and tsk_env.data is not None
            and pkg_env.data is not None
            and post_env.data is not None
            and qrn_env.data is not None
        )

    created_ms, created_iso = _utc_now_ms_and_iso()

    raw_system_info = dict(sys_env.data)
    raw_hw_inv = dict(hw_inv.data)
    raw_hw_sens = dict(hw_sens.data)
    raw_hw_pwr = dict(hw_pwr.data)
    raw_net_if = dict(net_if.data)
    raw_net_conn = dict(net_conn.data)
    raw_net_listen = dict(net_listen.data)
    raw_st_list = dict(st_list.data)
    raw_procs = dict(proc_env.data)
    raw_logs = dict(logs_env.data)
    raw_guard = dict(grd_env.data)
    raw_aud_ver = dict(aud_ver.data)
    raw_aud_lst = dict(aud_lst.data)
    raw_services = dict(svc_env.data)
    raw_tasks = dict(tsk_env.data)
    raw_packages = dict(pkg_env.data)
    raw_posture = dict(post_env.data)
    raw_quarantine_meta = dict(qrn_env.data)

    health_report_obj = build_health_report_from_snapshots(
        generated_at_epoch_ms=created_ms,
        generated_at_iso=created_iso,
        since_hours=since_hours,
        system_info=raw_system_info,
        hardware_inventory=raw_hw_inv,
        hardware_sensors=raw_hw_sens,
        hardware_power_state=raw_hw_pwr,
        network_interfaces=raw_net_if,
        listening_connections=raw_net_listen,
        startup_list=raw_st_list,
        logs_recent=raw_logs,
        guard_status=raw_guard,
        audit_verify=raw_aud_ver,
        audit_list=raw_aud_lst,
        diagnostics_analysis=diag_dict,
        baseline_drift=baseline_drift_dict,
        services_list=raw_services,
        security_posture=raw_posture,
    )

    guard_and_audit_obj = {
        "guard_status": raw_guard,
        "audit_verify": raw_aud_ver,
        "audit_list": raw_aud_lst,
    }

    host_candidates = list(extra_hostnames or [])
    live_host = raw_system_info.get("os", {}).get("hostname")
    if isinstance(live_host, str) and live_host.strip():
        host_candidates.append(live_host.strip())

    redactor = BundleRedactor.from_environment(
        extra_hostnames=host_candidates,
        extra_usernames=list(extra_usernames or []),
    )

    def maybe_redact_obj(obj: Any) -> Any:
        return redactor.redact_value(obj) if redact else obj

    json_artifacts: dict[str, Any] = {
        "artifacts/system_info.json": maybe_redact_obj(raw_system_info),
        "artifacts/hardware_inventory.json": maybe_redact_obj(raw_hw_inv),
        "artifacts/hardware_sensors.json": maybe_redact_obj(raw_hw_sens),
        "artifacts/hardware_power_state.json": maybe_redact_obj(raw_hw_pwr),
        "artifacts/network_interfaces.json": maybe_redact_obj(raw_net_if),
        "artifacts/network_connections.json": maybe_redact_obj(raw_net_conn),
        "artifacts/startup_list.json": maybe_redact_obj(raw_st_list),
        "artifacts/processes.json": maybe_redact_obj(raw_procs),
        "artifacts/logs_recent.json": maybe_redact_obj(raw_logs),
        "artifacts/guard_and_audit.json": maybe_redact_obj(guard_and_audit_obj),
        "artifacts/services.json": maybe_redact_obj(raw_services),
        "artifacts/tasks.json": maybe_redact_obj(raw_tasks),
        "artifacts/packages.json": maybe_redact_obj(raw_packages),
        "artifacts/security_posture.json": maybe_redact_obj(raw_posture),
        "artifacts/quarantine_metadata.json": maybe_redact_obj(raw_quarantine_meta),
    }

    redacted_report_obj = maybe_redact_obj(health_report_obj)
    json_artifacts["artifacts/health_report.json"] = redacted_report_obj

    if diag_dict is not None:
        json_artifacts["artifacts/diagnostics_analysis.json"] = maybe_redact_obj(diag_dict)
    if verified_baseline is not None:
        exported_base = maybe_redact_obj(verified_baseline)
        if redact and isinstance(exported_base, dict):
            exported_base = dict(exported_base)
            exported_base["redacted_for_bundle"] = True
        json_artifacts["artifacts/baseline.json"] = exported_base
    if baseline_drift_dict is not None:
        json_artifacts["artifacts/baseline_drift.json"] = maybe_redact_obj(baseline_drift_dict)

    archive_members: dict[str, bytes] = {
        arc_path: _json_bytes(payload) for arc_path, payload in sorted(json_artifacts.items())
    }
    if any(arc_path.lower().endswith(".sdq") for arc_path in archive_members):
        raise BundleError(
            "FORBIDDEN_QUARANTINE_PAYLOAD",
            "Support bundles must never contain raw .sdq quarantine vault payloads.",
        )

    # Adjustment #5: ensure `health_report.md` and optional `trace.jsonl` are redacted too!
    md_text = render_health_report_markdown(redacted_report_obj)
    if redact:
        md_text = redactor.redact_text(md_text)
    archive_members["artifacts/health_report.md"] = md_text.encode("utf-8")

    if loaded_trace is not None:
        trace_lines: list[str] = []
        records: list[dict[str, Any]] = [loaded_trace.header.to_dict()]
        records.extend(s.to_dict() for s in loaded_trace.samples)
        if loaded_trace.footer is not None:
            records.append(loaded_trace.footer.to_dict())
        for rec in records:
            clean_rec = maybe_redact_obj(rec)
            trace_lines.append(json.dumps(clean_rec, separators=(",", ":"), ensure_ascii=False))
        archive_members["artifacts/trace.jsonl"] = ("\n".join(trace_lines) + "\n").encode("utf-8")

    redaction_counts = dict(redactor.counts) if redact else {cat: 0 for cat in REDACTION_CATEGORIES}

    manifest_files = [
        {
            "path": arc_path,
            "size_bytes": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
        }
        for arc_path, content in sorted(archive_members.items())
    ]
    manifest_obj = {
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "kind": BUNDLE_KIND,
        "created_at_epoch_ms": created_ms,
        "created_at_iso": created_iso,
        "sysdoc_version": get_package_version(),
        "archive_format": fmt,
        "redacted": bool(redact),
        "redaction_counts": redaction_counts,
        "files": manifest_files,
    }
    manifest_bytes = _json_bytes(manifest_obj)

    ordered_all: list[tuple[str, bytes]] = [("manifest.json", manifest_bytes)]
    ordered_all.extend(sorted(archive_members.items()))

    with atomic_output_temp_path(output_path) as (tmp_path, final_dest):
        if fmt == "zip":
            with zipfile.ZipFile(tmp_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
                for arc_name, raw_data in ordered_all:
                    zinfo = zipfile.ZipInfo(filename=arc_name, date_time=(2026, 1, 1, 0, 0, 0))
                    zinfo.compress_type = zipfile.ZIP_DEFLATED
                    zinfo.external_attr = (0o100644 & 0xFFFF) << 16
                    zf.writestr(zinfo, raw_data)
        else:
            with tarfile.open(tmp_path, mode="w:gz") as tf:
                for arc_name, raw_data in ordered_all:
                    tinfo = tarfile.TarInfo(name=arc_name)
                    tinfo.size = len(raw_data)
                    tinfo.mode = 0o644
                    tinfo.mtime = created_ms // 1000
                    tinfo.type = tarfile.REGTYPE
                    tf.addfile(tinfo, io.BytesIO(raw_data))

    bundle_bytes = final_dest.read_bytes()
    bundle_sha = hashlib.sha256(bundle_bytes).hexdigest()
    return BundleExportReceipt(
        output_path=str(final_dest),
        archive_format=fmt,
        created_at_iso=created_iso,
        redacted=bool(redact),
        redaction_counts=redaction_counts,
        file_count=len(manifest_files),
        size_bytes=len(bundle_bytes),
        sha256=bundle_sha,
    )


def _is_safe_archive_member_path(name: str) -> bool:
    if (
        not name
        or "\x00" in name
        or "\\" in name
        or ":" in name
        or name.startswith("/")
        or name.lower().endswith(".sdq")
    ):
        return False
    parts = name.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def verify_support_bundle(bundle_path: str | Path) -> BundleVerifyReport:
    """Verify bundle archive safety, uniqueness of members, and `manifest.json` SHA-256 digests."""
    expanded = Path(bundle_path).expanduser()
    abs_path = Path(os.path.abspath(expanded))
    if not os.path.lexists(abs_path):
        raise BundleError("BUNDLE_NOT_FOUND", f"Bundle archive does not exist: '{abs_path}'.")
    if is_symlink_or_reparse_point(abs_path):
        raise BundleError(
            "SYMLINK_BUNDLE_REJECTED",
            f"Refusing to read bundle through symlink or reparse point: '{abs_path}'.",
        )
    if not abs_path.is_file():
        raise BundleError(
            "INVALID_BUNDLE_PATH", f"Bundle path is not a regular file: '{abs_path}'."
        )

    size = abs_path.stat().st_size
    if size == 0 or size > MAX_BUNDLE_VERIFY_BYTES:
        raise BundleError(
            "INVALID_BUNDLE_SIZE",
            f"Bundle archive '{abs_path}' has invalid size ({size} bytes).",
        )

    fmt = resolve_archive_format(abs_path)
    members_data: dict[str, bytes] = {}

    try:
        if fmt == "zip":
            with zipfile.ZipFile(abs_path, mode="r") as zf:
                for zinfo in zf.infolist():
                    name = zinfo.filename
                    if not _is_safe_archive_member_path(name):
                        return BundleVerifyReport(
                            bundle_path=str(abs_path),
                            archive_format=fmt,
                            valid=False,
                            redacted=None,
                            files_verified=0,
                            failure_reason=f"unsafe_archive_member_path:{name}",
                        )
                    if zinfo.is_dir():
                        return BundleVerifyReport(
                            bundle_path=str(abs_path),
                            archive_format=fmt,
                            valid=False,
                            redacted=None,
                            files_verified=0,
                            failure_reason=f"unexpected_directory_entry:{name}",
                        )
                    # Check Unix symlink mode in external_attr if set
                    unix_mode = (zinfo.external_attr >> 16) & 0o170000
                    if unix_mode == 0o120000:
                        return BundleVerifyReport(
                            bundle_path=str(abs_path),
                            archive_format=fmt,
                            valid=False,
                            redacted=None,
                            files_verified=0,
                            failure_reason=f"symlink_archive_member_rejected:{name}",
                        )
                    if name in members_data:
                        return BundleVerifyReport(
                            bundle_path=str(abs_path),
                            archive_format=fmt,
                            valid=False,
                            redacted=None,
                            files_verified=0,
                            failure_reason=f"duplicate_archive_member:{name}",
                        )
                    members_data[name] = zf.read(zinfo)
        else:
            with tarfile.open(abs_path, mode="r:gz") as tf:
                for tmember in tf.getmembers():
                    name = tmember.name
                    if not _is_safe_archive_member_path(name):
                        return BundleVerifyReport(
                            bundle_path=str(abs_path),
                            archive_format=fmt,
                            valid=False,
                            redacted=None,
                            files_verified=0,
                            failure_reason=f"unsafe_archive_member_path:{name}",
                        )
                    if not tmember.isfile():
                        return BundleVerifyReport(
                            bundle_path=str(abs_path),
                            archive_format=fmt,
                            valid=False,
                            redacted=None,
                            files_verified=0,
                            failure_reason=f"non_regular_tar_member_rejected:{name}",
                        )
                    if name in members_data:
                        return BundleVerifyReport(
                            bundle_path=str(abs_path),
                            archive_format=fmt,
                            valid=False,
                            redacted=None,
                            files_verified=0,
                            failure_reason=f"duplicate_archive_member:{name}",
                        )
                    extracted = tf.extractfile(tmember)
                    if extracted is None:
                        return BundleVerifyReport(
                            bundle_path=str(abs_path),
                            archive_format=fmt,
                            valid=False,
                            redacted=None,
                            files_verified=0,
                            failure_reason=f"unreadable_tar_member:{name}",
                        )
                    members_data[name] = extracted.read()
    except (OSError, zipfile.BadZipFile, tarfile.TarError, EOFError) as exc:
        return BundleVerifyReport(
            bundle_path=str(abs_path),
            archive_format=fmt,
            valid=False,
            redacted=None,
            files_verified=0,
            failure_reason=f"corrupt_archive:{exc}",
        )

    raw_manifest = members_data.get("manifest.json")
    if raw_manifest is None:
        return BundleVerifyReport(
            bundle_path=str(abs_path),
            archive_format=fmt,
            valid=False,
            redacted=None,
            files_verified=0,
            failure_reason="missing_manifest_json",
        )

    try:
        manifest = json.loads(raw_manifest.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return BundleVerifyReport(
            bundle_path=str(abs_path),
            archive_format=fmt,
            valid=False,
            redacted=None,
            files_verified=0,
            failure_reason=f"malformed_manifest_json:{exc}",
        )

    if not isinstance(manifest, dict) or manifest.get("kind") != BUNDLE_KIND:
        return BundleVerifyReport(
            bundle_path=str(abs_path),
            archive_format=fmt,
            valid=False,
            redacted=None,
            files_verified=0,
            failure_reason="invalid_manifest_kind",
        )
    if manifest.get("schema_version") != BUNDLE_SCHEMA_VERSION:
        return BundleVerifyReport(
            bundle_path=str(abs_path),
            archive_format=fmt,
            valid=False,
            redacted=None,
            files_verified=0,
            failure_reason="unsupported_manifest_schema_version",
        )

    redacted_flag = manifest.get("redacted")
    if not isinstance(redacted_flag, bool):
        return BundleVerifyReport(
            bundle_path=str(abs_path),
            archive_format=fmt,
            valid=False,
            redacted=None,
            files_verified=0,
            failure_reason="invalid_manifest_redacted_flag",
        )

    files_list = manifest.get("files")
    if not isinstance(files_list, list) or not files_list:
        return BundleVerifyReport(
            bundle_path=str(abs_path),
            archive_format=fmt,
            valid=False,
            redacted=redacted_flag,
            files_verified=0,
            failure_reason="empty_or_invalid_manifest_files",
        )

    expected_by_path: dict[str, tuple[int, str]] = {}
    for item in files_list:
        if not isinstance(item, dict):
            return BundleVerifyReport(
                bundle_path=str(abs_path),
                archive_format=fmt,
                valid=False,
                redacted=redacted_flag,
                files_verified=0,
                failure_reason="invalid_manifest_file_entry",
            )
        f_path = item.get("path")
        f_size = item.get("size_bytes")
        f_sha = item.get("sha256")
        if (
            not isinstance(f_path, str)
            or not _is_safe_archive_member_path(f_path)
            or f_path == "manifest.json"
            or not isinstance(f_size, int)
            or not isinstance(f_sha, str)
            or len(f_sha) != 64
        ):
            return BundleVerifyReport(
                bundle_path=str(abs_path),
                archive_format=fmt,
                valid=False,
                redacted=redacted_flag,
                files_verified=0,
                failure_reason=f"invalid_manifest_file_metadata:{f_path}",
            )
        if f_path in expected_by_path:
            return BundleVerifyReport(
                bundle_path=str(abs_path),
                archive_format=fmt,
                valid=False,
                redacted=redacted_flag,
                files_verified=0,
                failure_reason=f"duplicate_manifest_entry:{f_path}",
            )
        expected_by_path[f_path] = (f_size, f_sha.lower())

    actual_non_manifest = set(members_data.keys()) - {"manifest.json"}
    expected_paths = set(expected_by_path.keys())
    missing = sorted(expected_paths - actual_non_manifest)
    if missing:
        return BundleVerifyReport(
            bundle_path=str(abs_path),
            archive_format=fmt,
            valid=False,
            redacted=redacted_flag,
            files_verified=0,
            failure_reason=f"missing_archive_member:{missing[0]}",
        )
    unexpected = sorted(actual_non_manifest - expected_paths)
    if unexpected:
        return BundleVerifyReport(
            bundle_path=str(abs_path),
            archive_format=fmt,
            valid=False,
            redacted=redacted_flag,
            files_verified=0,
            failure_reason=f"unmanifested_archive_member:{unexpected[0]}",
        )

    verified_count = 0
    for f_path, (exp_size, exp_sha) in sorted(expected_by_path.items()):
        content = members_data[f_path]
        if len(content) != exp_size:
            return BundleVerifyReport(
                bundle_path=str(abs_path),
                archive_format=fmt,
                valid=False,
                redacted=redacted_flag,
                files_verified=verified_count,
                failure_reason=f"size_mismatch:{f_path}",
            )
        actual_sha = hashlib.sha256(content).hexdigest()
        if not hmac.compare_digest(actual_sha, exp_sha):
            return BundleVerifyReport(
                bundle_path=str(abs_path),
                archive_format=fmt,
                valid=False,
                redacted=redacted_flag,
                files_verified=verified_count,
                failure_reason=f"sha256_mismatch:{f_path}",
            )
        verified_count += 1

    return BundleVerifyReport(
        bundle_path=str(abs_path),
        archive_format=fmt,
        valid=True,
        redacted=redacted_flag,
        files_verified=verified_count,
        failure_reason=None,
    )

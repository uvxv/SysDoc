"""Deterministic SHA-256 golden baseline snapshot capture & fail-closed verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sysdoc import get_package_version
from sysdoc.engine_client import SessionEngineClient
from sysdoc.fs_output import atomic_write_text, is_symlink_or_reparse_point
from sysdoc.projects.toolchain import check_environment

BASELINE_SCHEMA_VERSION = 1
BASELINE_KIND = "sysdoc.golden_baseline"
SYSDOC_BASELINE_VERSION = get_package_version()
MAX_BASELINE_LABEL_CHARS = 128
MAX_BASELINE_FILE_BYTES = 33_554_432  # 32 MiB
REQUIRED_PAYLOAD_KEYS = (
    "system",
    "hardware",
    "startup_entries",
    "listening_ports",
    "toolchains",
)
ADDITIVE_SLOT_KEYS = ("services", "security_posture", "security_scan")


class BaselineError(Exception):
    """Base error for `sysdoc.baseline` capture, verification, and drift operations."""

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


class BaselineIntegrityError(BaselineError):
    """Raised when a baseline file is malformed, missing fields, or fails SHA-256 verification."""


@dataclass(frozen=True)
class BaselineCaptureReceipt:
    """Receipt returned after capturing and sealing a golden baseline file."""

    output_path: str
    captured_at_iso: str
    label: str | None
    payload_sha256: str
    size_bytes: int
    startup_entry_count: int
    listening_port_count: int
    available_tool_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "status": "success",
            "output_path": self.output_path,
            "captured_at_iso": self.captured_at_iso,
            "label": self.label,
            "payload_sha256": self.payload_sha256,
            "size_bytes": self.size_bytes,
            "startup_entry_count": self.startup_entry_count,
            "listening_port_count": self.listening_port_count,
            "available_tool_count": self.available_tool_count,
        }


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize `obj` deterministically into sorted compact UTF-8 JSON bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def compute_payload_sha256(payload: dict[str, Any]) -> str:
    """Compute lowercase hex SHA-256 digest over canonical JSON of `payload`."""
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def _utc_now_ms_and_iso() -> tuple[int, str]:
    now = datetime.now(UTC)
    epoch_ms = int(now.timestamp() * 1000)
    iso = now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{epoch_ms % 1000:03d}Z"
    return epoch_ms, iso


def build_live_baseline_payload(
    *,
    engine_bin: str | Path | None = None,
    timeout_seconds: float = 15.0,
) -> dict[str, Any]:
    """Collect a normalized, non-volatile system/hardware/startup/ports/toolchain payload."""
    with SessionEngineClient(
        engine_bin=engine_bin,
        timeout_seconds=timeout_seconds,
    ) as session:
        sys_env = session.call("system.info", {"sample_cpu_usage": False})
        hw_env = session.call("hardware.inventory", {})
        st_env = session.call("startup.list", {})
        conn_env = session.call(
            "network.connections",
            {"protocol": "tcp", "listening_only": True, "limit": 2000},
        )
        svc_env = session.call("services.list", {"limit": 2000})
        post_env = session.call("security.posture", {"include_hygiene": True})
        assert (
            sys_env.data is not None
            and hw_env.data is not None
            and st_env.data is not None
            and conn_env.data is not None
            and svc_env.data is not None
            and post_env.data is not None
        )

    env_report = check_environment(timeout_seconds=min(timeout_seconds, 10.0))

    os_raw = sys_env.data.get("os", {})
    env_hints = os_raw.get("environment", {})
    normalized_system = {
        "os_name": os_raw.get("name"),
        "os_version": os_raw.get("os_version"),
        "long_os_version": os_raw.get("long_os_version"),
        "kernel_version": os_raw.get("kernel_version"),
        "hostname": os_raw.get("hostname"),
        "arch": os_raw.get("arch"),
        "environment": {
            "is_wsl": env_hints.get("is_wsl"),
            "is_container": env_hints.get("is_container"),
        },
    }

    hw_raw = hw_env.data
    cpu_raw = hw_raw.get("cpu", {})
    mem_raw = hw_raw.get("memory", {})
    board_raw = hw_raw.get("board", {})

    gpus_norm = sorted(
        [
            {
                "name": g.get("name"),
                "vendor": g.get("vendor"),
                "pci_address": g.get("pci_address"),
                "vram_bytes": g.get("vram_bytes"),
                "driver_version": g.get("driver_version"),
            }
            for g in hw_raw.get("gpus", [])
        ],
        key=lambda g: (
            str(g.get("name") or ""),
            str(g.get("pci_address") or ""),
            str(g.get("vendor") or ""),
        ),
    )

    # Exclude volatile `available_bytes` so disk free-space fluctuations do not cause false drift
    storage_norm = sorted(
        [
            {
                "mount_point": d.get("mount_point"),
                "name": d.get("name"),
                "model": d.get("model"),
                "kind": d.get("kind"),
                "file_system": d.get("file_system"),
                "capacity_bytes": d.get("capacity_bytes"),
                "is_removable": bool(d.get("is_removable", False)),
                "is_read_only": bool(d.get("is_read_only", False)),
            }
            for d in hw_raw.get("storage_devices", [])
        ],
        key=lambda d: (str(d.get("mount_point") or ""), str(d.get("name") or "")),
    )

    normalized_hardware = {
        "cpu": {
            "brand": cpu_raw.get("brand"),
            "vendor_id": cpu_raw.get("vendor_id"),
            "arch": cpu_raw.get("arch"),
            "physical_core_count": cpu_raw.get("physical_core_count"),
            "logical_core_count": cpu_raw.get("logical_core_count"),
        },
        "memory": {
            "total_bytes": mem_raw.get("total_bytes"),
            "total_swap_bytes": mem_raw.get("total_swap_bytes"),
            "populated_slots": mem_raw.get("populated_slots"),
            "total_slots": mem_raw.get("total_slots"),
            "memory_type": mem_raw.get("memory_type"),
            "speed_mts": mem_raw.get("speed_mts"),
        },
        "board": {
            "system_vendor": board_raw.get("system_vendor"),
            "product_name": board_raw.get("product_name"),
            "product_version": board_raw.get("product_version"),
            "board_vendor": board_raw.get("board_vendor"),
            "board_name": board_raw.get("board_name"),
            "board_version": board_raw.get("board_version"),
            "bios_version": board_raw.get("bios_version"),
        },
        "gpus": gpus_norm,
        "storage_devices": storage_norm,
    }

    startup_norm = sorted(
        [
            {
                "entry_id": e.get("entry_id"),
                "name": e.get("name"),
                "scope": e.get("scope"),
                "kind": e.get("kind"),
                "state": e.get("state"),
                "command": e.get("command"),
                "location": e.get("location"),
                "modifiable": bool(e.get("modifiable", False)),
                "content_sha256": e.get("content_sha256"),
            }
            for e in st_env.data.get("entries", [])
        ],
        key=lambda e: (str(e.get("entry_id") or ""), str(e.get("location") or "")),
    )

    # Deduplicate listening endpoints and omit ephemeral `pid`
    seen_ports: set[tuple[str, int, str, int, str]] = set()
    ports_norm: list[dict[str, Any]] = []
    for conn in conn_env.data.get("connections", []):
        proto = str(conn.get("protocol") or "tcp")
        ip_ver = int(conn.get("ip_version") or 4)
        l_addr = str(conn.get("local_addr") or "")
        l_port = int(conn.get("local_port") or 0)
        proc_name = conn.get("process_name")
        key = (proto, ip_ver, l_addr, l_port, str(proc_name or ""))
        if key in seen_ports:
            continue
        seen_ports.add(key)
        ports_norm.append(
            {
                "protocol": proto,
                "ip_version": ip_ver,
                "local_addr": l_addr,
                "local_port": l_port,
                "process_name": proc_name,
            }
        )
    ports_norm.sort(
        key=lambda p: (
            p["protocol"],
            p["ip_version"],
            p["local_port"],
            p["local_addr"],
            str(p.get("process_name") or ""),
        )
    )

    tools_norm = sorted(
        [
            {
                "name": t.name,
                "status": t.status,
                "version": t.version,
                "path": t.path,
            }
            for t in env_report.tools
        ],
        key=lambda t: t["name"],
    )
    stacks_norm = {
        st_name: {
            "ready": st_obj.ready,
            "compiler_found": st_obj.compiler_found,
            "available_tools": list(st_obj.available_tools),
            "missing_tools": list(st_obj.missing_tools),
        }
        for st_name, st_obj in sorted(env_report.stacks.items())
    }

    services_norm = sorted(
        [
            {
                "service_id": s.get("service_id"),
                "name": s.get("name"),
                "display_name": s.get("display_name"),
                "scope": s.get("scope"),
                "start_mode": s.get("start_mode"),
                "binary_path": s.get("binary_path"),
                "account": s.get("account"),
                "source": s.get("source"),
            }
            for s in svc_env.data.get("services", [])
        ],
        key=lambda s: (str(s.get("name") or "").lower(), str(s.get("service_id") or "")),
    )

    post_raw = post_env.data
    av_raw = post_raw.get("antivirus") or {}
    mac_raw = post_raw.get("mac_enforcement") or {}
    enc_raw = post_raw.get("disk_encryption") or {}
    fw_raw = post_raw.get("firewall") or {}
    hyg_norm = sorted(
        [
            {
                "origin_kind": c.get("origin_kind"),
                "origin_name": c.get("origin_name"),
                "target_path": c.get("target_path"),
                "anomalies": sorted(str(a) for a in (c.get("anomalies") or [])),
            }
            for c in post_raw.get("hygiene_candidates", [])
        ],
        key=lambda c: (
            str(c.get("target_path") or ""),
            str(c.get("origin_kind") or ""),
            str(c.get("origin_name") or ""),
        ),
    )
    posture_norm = {
        "antivirus": {
            "provider": av_raw.get("provider"),
            "installed": av_raw.get("installed"),
            "realtime_protection_enabled": av_raw.get("realtime_protection_enabled"),
            "tamper_protection_enabled": av_raw.get("tamper_protection_enabled"),
        },
        "mac_enforcement": {
            "framework": mac_raw.get("framework"),
            "mode": mac_raw.get("mode"),
            "sip_enabled": mac_raw.get("sip_enabled"),
            "gatekeeper_enabled": mac_raw.get("gatekeeper_enabled"),
        },
        "disk_encryption": {
            "provider": enc_raw.get("provider"),
            "status": enc_raw.get("status"),
            "protected_volumes": sorted(str(v) for v in (enc_raw.get("protected_volumes") or [])),
        },
        "firewall": {
            "provider": fw_raw.get("provider"),
            "status": fw_raw.get("status"),
            "profiles": {
                str(k): bool(v) for k, v in sorted((fw_raw.get("profiles") or {}).items())
            },
        },
        "hygiene_anomaly_count": len(hyg_norm),
        "hygiene_candidates": hyg_norm,
    }

    return {
        "system": normalized_system,
        "hardware": normalized_hardware,
        "startup_entries": startup_norm,
        "listening_ports": ports_norm,
        "toolchains": {
            "python_runtime": env_report.python_runtime,
            "tools": tools_norm,
            "stacks": stacks_norm,
        },
        "services": services_norm,
        "security_posture": posture_norm,
        "security_scan": None,
    }


def capture_baseline(
    output_path: str | Path,
    *,
    label: str | None = None,
    engine_bin: str | Path | None = None,
    timeout_seconds: float = 15.0,
) -> BaselineCaptureReceipt:
    """Capture a canonical golden baseline and seal it with `payload_sha256`."""
    clean_label: str | None = None
    if label is not None:
        clean_label = label.strip()
        if not clean_label:
            clean_label = None
        elif len(clean_label) > MAX_BASELINE_LABEL_CHARS or any(
            ord(ch) < 32 or ord(ch) == 127 for ch in clean_label
        ):
            raise BaselineError(
                "INVALID_BASELINE_LABEL",
                f"--label must be <= {MAX_BASELINE_LABEL_CHARS} printable characters.",
            )

    payload = build_live_baseline_payload(
        engine_bin=engine_bin,
        timeout_seconds=timeout_seconds,
    )
    payload_sha256 = compute_payload_sha256(payload)
    captured_ms, captured_iso = _utc_now_ms_and_iso()

    envelope = {
        "schema_version": BASELINE_SCHEMA_VERSION,
        "kind": BASELINE_KIND,
        "captured_at_epoch_ms": captured_ms,
        "captured_at_iso": captured_iso,
        "sysdoc_version": SYSDOC_BASELINE_VERSION,
        "label": clean_label,
        "payload_sha256": payload_sha256,
        "payload": payload,
    }
    serialized = json.dumps(envelope, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    dest = atomic_write_text(output_path, serialized)
    size_bytes = dest.stat().st_size

    avail_tools = sum(1 for t in payload["toolchains"]["tools"] if t.get("status") == "available")
    return BaselineCaptureReceipt(
        output_path=str(dest),
        captured_at_iso=captured_iso,
        label=clean_label,
        payload_sha256=payload_sha256,
        size_bytes=size_bytes,
        startup_entry_count=len(payload["startup_entries"]),
        listening_port_count=len(payload["listening_ports"]),
        available_tool_count=avail_tools,
    )


def verify_baseline_envelope(envelope: Any, *, source_label: str = "<memory>") -> dict[str, Any]:
    """Verify baseline schema and constant-time `payload_sha256`; fail closed on tampering."""
    if not isinstance(envelope, dict):
        raise BaselineIntegrityError(
            "INVALID_BASELINE_FORMAT",
            f"Baseline '{source_label}' root must be a JSON object.",
        )
    if envelope.get("kind") != BASELINE_KIND:
        raise BaselineIntegrityError(
            "INVALID_BASELINE_KIND",
            f"Baseline '{source_label}' has unexpected kind {envelope.get('kind')!r}.",
        )
    if envelope.get("schema_version") != BASELINE_SCHEMA_VERSION:
        raise BaselineIntegrityError(
            "UNSUPPORTED_BASELINE_SCHEMA",
            (
                f"Baseline '{source_label}' has unsupported schema_version "
                f"{envelope.get('schema_version')!r}."
            ),
        )

    expected_sha = envelope.get("payload_sha256")
    if not isinstance(expected_sha, str) or len(expected_sha) != 64:
        raise BaselineIntegrityError(
            "INVALID_BASELINE_DIGEST",
            f"Baseline '{source_label}' is missing a valid 64-hex payload_sha256.",
        )

    payload = envelope.get("payload")
    if not isinstance(payload, dict):
        raise BaselineIntegrityError(
            "INVALID_BASELINE_PAYLOAD",
            f"Baseline '{source_label}' payload must be a JSON object.",
        )
    for req_key in REQUIRED_PAYLOAD_KEYS:
        if req_key not in payload:
            raise BaselineIntegrityError(
                "MISSING_BASELINE_SECTION",
                f"Baseline '{source_label}' payload is missing required section '{req_key}'.",
            )

    actual_sha = compute_payload_sha256(payload)
    if not hmac.compare_digest(actual_sha, expected_sha.lower()):
        raise BaselineIntegrityError(
            "BASELINE_SHA256_MISMATCH",
            (
                f"Baseline integrity check failed for '{source_label}': "
                f"expected payload_sha256={expected_sha}, computed={actual_sha}."
            ),
        )

    return envelope


def load_and_verify_baseline(baseline_path: str | Path) -> dict[str, Any]:
    """Load `baseline_path` from disk and verify its SHA-256 seal fail-closed."""
    expanded = Path(baseline_path).expanduser()
    abs_path = Path(os.path.abspath(expanded))

    if not os.path.lexists(abs_path):
        raise BaselineError(
            "BASELINE_NOT_FOUND",
            f"Baseline file does not exist: '{abs_path}'.",
        )
    if is_symlink_or_reparse_point(abs_path):
        raise BaselineIntegrityError(
            "SYMLINK_BASELINE_REJECTED",
            f"Refusing to load baseline through symlink or reparse point: '{abs_path}'.",
        )
    if not abs_path.is_file():
        raise BaselineIntegrityError(
            "INVALID_BASELINE_PATH",
            f"Baseline path is not a regular file: '{abs_path}'.",
        )

    size = abs_path.stat().st_size
    if size == 0 or size > MAX_BASELINE_FILE_BYTES:
        raise BaselineIntegrityError(
            "INVALID_BASELINE_SIZE",
            f"Baseline file '{abs_path}' has invalid size ({size} bytes).",
        )

    try:
        raw_text = abs_path.read_text(encoding="utf-8")
        parsed = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BaselineIntegrityError(
            "MALFORMED_BASELINE_JSON",
            f"Failed parsing baseline JSON from '{abs_path}': {exc}",
        ) from exc

    return verify_baseline_envelope(parsed, source_label=str(abs_path))

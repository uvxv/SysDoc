"""Declarative TOML/JSON host governance & security policy evaluator (zero shell hooks)."""

from __future__ import annotations

import json
import math
import os
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sysdoc.baseline.capture import BaselineError
from sysdoc.baseline.diff import diff_baseline
from sysdoc.engine_client import SessionEngineClient
from sysdoc.fs_output import is_symlink_or_reparse_point
from sysdoc.security.rules import RulesLifecycleError, execute_security_scan

MAX_POLICY_FILE_BYTES = 65_536  # 64 KiB

_ALLOWED_TOP_KEYS = {"version", "name", "description", "security", "guard", "system"}
_ALLOWED_SECURITY_KEYS = {
    "require_antivirus_enabled",
    "require_firewall_enabled",
    "require_disk_encryption",
    "forbid_reboot_pending",
    "max_hygiene_candidates",
    "max_scan_findings",
}
_ALLOWED_GUARD_KEYS = {
    "allowed_lock_modes",
    "require_audit_chain_valid",
    "max_quarantine_items",
}
_ALLOWED_SYSTEM_KEYS = {
    "max_disk_usage_percent",
    "forbid_listening_ports",
    "forbid_baseline_drift",
}
_VALID_LOCK_MODES = {"locked", "standard", "elevated_maintenance"}


class PolicyValidationError(Exception):
    """Raised when a policy file is missing, symlinked, oversized, or uses unknown keys."""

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
class PolicyCheckReport:
    """Deterministic evaluation result for `sysdoc policy check`."""

    policy_path: str
    policy_name: str
    compliant: bool
    rules_evaluated: int
    rules_passed: int
    violation_count: int
    checks: list[dict[str, Any]]
    violations: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "status": "success",
            "policy_path": self.policy_path,
            "policy_name": self.policy_name,
            "compliant": self.compliant,
            "rules_evaluated": self.rules_evaluated,
            "rules_passed": self.rules_passed,
            "violation_count": self.violation_count,
            "checks": self.checks,
            "violations": self.violations,
        }


def _expect_bool(val: Any, key_label: str) -> bool:
    if not isinstance(val, bool):
        raise PolicyValidationError(
            "INVALID_POLICY_TYPE",
            f"Policy rule '{key_label}' must be a boolean, got {type(val).__name__}.",
        )
    return val


def _expect_non_neg_int(val: Any, key_label: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise PolicyValidationError(
            "INVALID_POLICY_TYPE",
            f"Policy rule '{key_label}' must be a non-negative integer.",
        )
    return val


def load_and_validate_policy_file(policy_path: str | Path) -> tuple[Path, dict[str, Any]]:
    """Load and strictly validate a `.toml` or `.json` declarative policy file."""
    raw_str = str(policy_path).strip()
    if not raw_str or "\x00" in raw_str:
        raise PolicyValidationError("INVALID_POLICY_PATH", "Policy path must be non-empty.")

    abs_path = Path(os.path.abspath(Path(raw_str).expanduser()))
    if not os.path.lexists(abs_path):
        raise PolicyValidationError(
            "POLICY_NOT_FOUND",
            f"Policy file does not exist: '{abs_path}'.",
        )
    if is_symlink_or_reparse_point(abs_path):
        raise PolicyValidationError(
            "SYMLINK_POLICY_REJECTED",
            f"Refusing to load policy file through symlink or reparse point: '{abs_path}'.",
        )
    if not abs_path.is_file():
        raise PolicyValidationError(
            "INVALID_POLICY_PATH",
            f"Policy path is not a regular file: '{abs_path}'.",
        )

    size = abs_path.stat().st_size
    if size == 0 or size > MAX_POLICY_FILE_BYTES:
        raise PolicyValidationError(
            "POLICY_FILE_SIZE_INVALID",
            f"Policy file '{abs_path}' must be between 1 and "
            f"{MAX_POLICY_FILE_BYTES} bytes (got {size}).",
        )

    try:
        raw_text = abs_path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise PolicyValidationError(
            "POLICY_READ_ERROR",
            f"Failed reading UTF-8 policy file '{abs_path}': {exc}",
        ) from exc

    suffix = abs_path.suffix.lower()
    try:
        if suffix == ".toml":
            doc = tomllib.loads(raw_text)
        elif suffix == ".json":
            doc = json.loads(raw_text)
        else:
            raise PolicyValidationError(
                "UNSUPPORTED_POLICY_FORMAT",
                f"Policy file '{abs_path}' must use '.toml' or '.json' extension.",
            )
    except PolicyValidationError:
        raise
    except (tomllib.TOMLDecodeError, json.JSONDecodeError) as exc:
        raise PolicyValidationError(
            "MALFORMED_POLICY_FILE",
            f"Malformed policy file '{abs_path}': {exc}",
        ) from exc

    if not isinstance(doc, dict):
        raise PolicyValidationError("INVALID_POLICY_SCHEMA", "Policy root must be an object/table.")

    unknown_top = sorted(set(doc.keys()) - _ALLOWED_TOP_KEYS)
    if unknown_top:
        raise PolicyValidationError(
            "UNKNOWN_POLICY_KEY",
            "Unknown top-level key(s) in policy (shell hooks forbidden): "
            f"{', '.join(unknown_top)}.",
        )

    ver = doc.get("version")
    if isinstance(ver, bool) or ver != 1:
        raise PolicyValidationError(
            "UNSUPPORTED_POLICY_VERSION",
            f"Policy must specify 'version = 1' (got {ver!r}).",
        )

    name = doc.get("name", abs_path.stem)
    if not isinstance(name, str) or not name.strip() or len(name) > 128:
        raise PolicyValidationError(
            "INVALID_POLICY_NAME",
            "Policy 'name' must be a non-empty string of at most 128 characters.",
        )

    desc = doc.get("description")
    if desc is not None and (not isinstance(desc, str) or len(desc) > 512):
        raise PolicyValidationError(
            "INVALID_POLICY_DESCRIPTION",
            "Policy 'description' must be a string of at most 512 characters.",
        )

    sec = doc.get("security", {})
    grd = doc.get("guard", {})
    sys_sec = doc.get("system", {})
    for sec_label, sec_obj, allowed in (
        ("security", sec, _ALLOWED_SECURITY_KEYS),
        ("guard", grd, _ALLOWED_GUARD_KEYS),
        ("system", sys_sec, _ALLOWED_SYSTEM_KEYS),
    ):
        if not isinstance(sec_obj, dict):
            raise PolicyValidationError(
                "INVALID_POLICY_SECTION",
                f"Section '[{sec_label}]' must be a table/object.",
            )
        unknown_sec = sorted(set(sec_obj.keys()) - allowed)
        if unknown_sec:
            raise PolicyValidationError(
                "UNKNOWN_POLICY_KEY",
                f"Unknown key(s) in '[{sec_label}]' (shell hooks forbidden): "
                f"{', '.join(unknown_sec)}.",
            )

    # Validate rule types strictly upfront
    for bool_key in (
        "require_antivirus_enabled",
        "require_firewall_enabled",
        "require_disk_encryption",
        "forbid_reboot_pending",
    ):
        if bool_key in sec:
            _expect_bool(sec[bool_key], f"security.{bool_key}")
    for int_key in ("max_hygiene_candidates", "max_scan_findings"):
        if int_key in sec:
            _expect_non_neg_int(sec[int_key], f"security.{int_key}")

    if "allowed_lock_modes" in grd:
        modes = grd["allowed_lock_modes"]
        if (
            not isinstance(modes, list)
            or not modes
            or not all(isinstance(m, str) and m.strip().lower() in _VALID_LOCK_MODES for m in modes)
        ):
            raise PolicyValidationError(
                "INVALID_POLICY_TYPE",
                "guard.allowed_lock_modes must be a non-empty list from "
                f"{sorted(_VALID_LOCK_MODES)}.",
            )
    if "require_audit_chain_valid" in grd:
        _expect_bool(grd["require_audit_chain_valid"], "guard.require_audit_chain_valid")
    if "max_quarantine_items" in grd:
        _expect_non_neg_int(grd["max_quarantine_items"], "guard.max_quarantine_items")

    if "max_disk_usage_percent" in sys_sec:
        pct = sys_sec["max_disk_usage_percent"]
        if (
            isinstance(pct, bool)
            or not isinstance(pct, (int, float))
            or not math.isfinite(float(pct))
            or not (1.0 <= float(pct) <= 100.0)
        ):
            raise PolicyValidationError(
                "INVALID_POLICY_TYPE",
                "system.max_disk_usage_percent must be a finite number between 1.0 and 100.0.",
            )
    if "forbid_listening_ports" in sys_sec:
        ports = sys_sec["forbid_listening_ports"]
        if not isinstance(ports, list) or not all(
            not isinstance(p, bool) and isinstance(p, int) and 1 <= p <= 65535 for p in ports
        ):
            raise PolicyValidationError(
                "INVALID_POLICY_TYPE",
                "system.forbid_listening_ports must be a list of TCP/UDP ports (1..65535).",
            )
    if "forbid_baseline_drift" in sys_sec:
        _expect_bool(sys_sec["forbid_baseline_drift"], "system.forbid_baseline_drift")

    return abs_path, {
        "version": 1,
        "name": name.strip(),
        "description": desc,
        "security": dict(sec),
        "guard": dict(grd),
        "system": dict(sys_sec),
    }


def evaluate_policy_file(
    policy_path: str | Path,
    *,
    baseline_path: str | Path | None = None,
    scan_scope: str = "startup_targets",
    byor_path: str | Path | None = None,
    offline: bool = False,
    engine_bin: str | Path | None = None,
    timeout_seconds: float = 25.0,
) -> PolicyCheckReport:
    """Evaluate all configured declarative assertions fail-closed against live host state."""
    abs_policy_path, policy = load_and_validate_policy_file(policy_path)
    sec = policy["security"]
    grd = policy["guard"]
    sys_sec = policy["system"]

    if sys_sec.get("forbid_baseline_drift") is True and baseline_path is None:
        raise PolicyValidationError(
            "BASELINE_REQUIRED_BY_POLICY",
            "Policy sets system.forbid_baseline_drift = true; pass --baseline <baseline.json>.",
        )

    checks: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []

    def record(
        rule_id: str,
        passed: bool,
        expected: Any,
        actual: Any,
        detail: str,
    ) -> None:
        item = {
            "rule": rule_id,
            "passed": passed,
            "expected": expected,
            "actual": actual,
            "detail": detail,
        }
        checks.append(item)
        if not passed:
            violations.append(item)

    need_posture = any(
        k in sec
        for k in (
            "require_antivirus_enabled",
            "require_firewall_enabled",
            "require_disk_encryption",
            "forbid_reboot_pending",
            "max_hygiene_candidates",
        )
    )
    need_guard = "allowed_lock_modes" in grd
    need_audit = "require_audit_chain_valid" in grd
    need_quarantine = "max_quarantine_items" in grd
    need_sys_info = "max_disk_usage_percent" in sys_sec
    need_ports = bool(sys_sec.get("forbid_listening_ports"))

    posture = None
    guard_status = None
    audit_verify = None
    quarantine_list = None
    sys_info = None
    net_conns = None

    if any((need_posture, need_guard, need_audit, need_quarantine, need_sys_info, need_ports)):
        with SessionEngineClient(engine_bin=engine_bin, timeout_seconds=timeout_seconds) as session:
            if need_posture:
                posture = session.get_security_posture(include_hygiene=True)
            if need_guard:
                guard_status = session.get_guard_status()
            if need_audit:
                audit_verify = session.verify_audit()
            if need_quarantine:
                quarantine_list = session.list_quarantine(limit=500)
            if need_sys_info:
                sys_info = session.get_system_info(sample_cpu_usage=False)
            if need_ports:
                net_conns = session.get_network_connections(listening_only=True, limit=2000)

    # --- [security] assertions (fail closed on null / "unknown" when require_* = true) ---
    if sec.get("require_antivirus_enabled") is True:
        assert posture is not None
        av = posture.antivirus
        if av.installed is True and av.realtime_protection_enabled is True:
            record(
                "security.require_antivirus_enabled",
                True,
                True,
                {"installed": True, "realtime_protection_enabled": True, "provider": av.provider},
                f"Active endpoint protection verified ({av.provider or 'OS AV'}).",
            )
        elif av.installed is None or (
            av.installed is True and av.realtime_protection_enabled is None
        ):
            record(
                "security.require_antivirus_enabled",
                False,
                True,
                {
                    "installed": av.installed,
                    "realtime_protection_enabled": av.realtime_protection_enabled,
                    "reason": "status_unknown",
                },
                "status_unknown: antivirus active/realtime posture could not "
                "be verified unprivileged.",
            )
        else:
            record(
                "security.require_antivirus_enabled",
                False,
                True,
                {
                    "installed": av.installed,
                    "realtime_protection_enabled": av.realtime_protection_enabled,
                },
                "Antivirus is not installed or real-time protection is disabled.",
            )

    if sec.get("require_firewall_enabled") is True:
        assert posture is not None
        fw_status = posture.firewall.status
        if fw_status == "enabled":
            record(
                "security.require_firewall_enabled",
                True,
                "enabled",
                fw_status,
                f"Host firewall enabled ({posture.firewall.provider or 'OS firewall'}).",
            )
        elif fw_status == "unknown":
            record(
                "security.require_firewall_enabled",
                False,
                "enabled",
                {"status": "unknown", "reason": "status_unknown"},
                "status_unknown: host firewall status is unknown without elevated privileges.",
            )
        else:
            record(
                "security.require_firewall_enabled",
                False,
                "enabled",
                fw_status,
                f"Host firewall status is '{fw_status}' (expected 'enabled').",
            )

    if sec.get("require_disk_encryption") is True:
        assert posture is not None
        enc_status = posture.disk_encryption.status
        if enc_status == "enabled":
            record(
                "security.require_disk_encryption",
                True,
                "enabled",
                enc_status,
                f"Disk encryption enabled ({posture.disk_encryption.provider or 'FDE'}).",
            )
        elif enc_status == "unknown":
            record(
                "security.require_disk_encryption",
                False,
                "enabled",
                {"status": "unknown", "reason": "status_unknown"},
                "status_unknown: disk encryption status is unknown unprivileged.",
            )
        else:
            record(
                "security.require_disk_encryption",
                False,
                "enabled",
                enc_status,
                f"Disk encryption status is '{enc_status}' (expected 'enabled').",
            )

    if sec.get("forbid_reboot_pending") is True:
        assert posture is not None
        reb = posture.reboot_pending.reboot_required
        if reb is False:
            record(
                "security.forbid_reboot_pending",
                True,
                False,
                False,
                "No pending OS reboot detected.",
            )
        elif reb is None:
            record(
                "security.forbid_reboot_pending",
                False,
                False,
                {"reboot_required": None, "reason": "status_unknown"},
                "status_unknown: reboot-pending status is unknown on this platform.",
            )
        else:
            record(
                "security.forbid_reboot_pending",
                False,
                False,
                {"reboot_required": True, "reasons": posture.reboot_pending.reasons},
                f"Pending OS reboot detected ({', '.join(posture.reboot_pending.reasons)}).",
            )

    if "max_hygiene_candidates" in sec:
        assert posture is not None
        cap = int(sec["max_hygiene_candidates"])
        actual_hyg = posture.hygiene_summary.anomaly_count
        record(
            "security.max_hygiene_candidates",
            actual_hyg <= cap,
            f"<= {cap}",
            actual_hyg,
            f"Observed {actual_hyg} startup/task binary hygiene anomaly candidate(s) (max {cap}).",
        )

    if "max_scan_findings" in sec:
        cap_f = int(sec["max_scan_findings"])
        try:
            scan_rep, _ = execute_security_scan(
                scope=scan_scope,
                byor_path=byor_path,
                offline=offline,
                engine_bin=engine_bin,
                timeout_seconds=timeout_seconds,
            )
        except RulesLifecycleError as exc:
            raise PolicyValidationError(exc.code, exc.message) from exc

        if scan_rep.scan_status == "no_rules_configured":
            record(
                "security.max_scan_findings",
                False,
                f"<= {cap_f} (with active rules)",
                {"scan_status": "no_rules_configured", "reason": "status_unknown"},
                "status_unknown: no YARA/IOC rules are configured to verify max_scan_findings.",
            )
        else:
            record(
                "security.max_scan_findings",
                scan_rep.finding_count <= cap_f,
                f"<= {cap_f}",
                scan_rep.finding_count,
                (
                    f"Scanned {scan_rep.files_scanned} file(s) across '{scan_rep.scope}': "
                    f"{scan_rep.finding_count} finding(s) (max {cap_f})."
                ),
            )

    # --- [guard] assertions ---
    if "allowed_lock_modes" in grd:
        assert guard_status is not None
        allowed_modes = [m.strip().lower() for m in grd["allowed_lock_modes"]]
        cur_mode = guard_status.lock_mode.lower()
        record(
            "guard.allowed_lock_modes",
            cur_mode in allowed_modes,
            allowed_modes,
            cur_mode,
            f"Active guard lock_mode is '{cur_mode}'.",
        )

    if grd.get("require_audit_chain_valid") is True:
        assert audit_verify is not None
        record(
            "guard.require_audit_chain_valid",
            audit_verify.valid,
            True,
            audit_verify.valid,
            (
                f"Audit hash chain valid ({audit_verify.entries_checked} record(s) verified)."
                if audit_verify.valid
                else f"Audit chain corrupted: {audit_verify.failure_reason}"
            ),
        )

    if "max_quarantine_items" in grd:
        assert quarantine_list is not None
        max_q = int(grd["max_quarantine_items"])
        actual_q = quarantine_list.total_items
        record(
            "guard.max_quarantine_items",
            actual_q <= max_q,
            f"<= {max_q}",
            actual_q,
            f"Quarantine vault holds {actual_q} item(s) (max {max_q}).",
        )

    # --- [system] assertions ---
    if "max_disk_usage_percent" in sys_sec:
        assert sys_info is not None
        max_pct = float(sys_sec["max_disk_usage_percent"])
        offending = [
            f"{d.mount_point} ({d.usage_percent:.1f}%)"
            for d in sys_info.disks
            if d.usage_percent is not None and not d.is_read_only and d.usage_percent > max_pct
        ]
        highest = max(
            (
                d.usage_percent
                for d in sys_info.disks
                if d.usage_percent is not None and not d.is_read_only
            ),
            default=0.0,
        )
        record(
            "system.max_disk_usage_percent",
            len(offending) == 0,
            f"<= {max_pct:.1f}%",
            round(float(highest), 2),
            (
                f"All writable mounts within {max_pct:.1f}% threshold (peak {highest:.1f}%)."
                if not offending
                else f"Disk threshold exceeded on: {', '.join(offending)}."
            ),
        )

    if "forbid_listening_ports" in sys_sec and sys_sec["forbid_listening_ports"]:
        assert net_conns is not None
        forbidden_set = {int(p) for p in sys_sec["forbid_listening_ports"]}
        hits = sorted(
            {c.local_port for c in net_conns.connections if c.local_port in forbidden_set}
        )
        record(
            "system.forbid_listening_ports",
            len(hits) == 0,
            f"none of {sorted(forbidden_set)}",
            hits,
            (
                "No forbidden listening ports active."
                if not hits
                else f"Forbidden listening port(s) active: {hits}."
            ),
        )

    if sys_sec.get("forbid_baseline_drift") is True:
        assert baseline_path is not None
        try:
            drift = diff_baseline(
                baseline_path,
                engine_bin=engine_bin,
                timeout_seconds=timeout_seconds,
            )
        except BaselineError as exc:
            raise PolicyValidationError(exc.code, exc.message) from exc

        record(
            "system.forbid_baseline_drift",
            not drift.drift_detected,
            0,
            drift.total_changes,
            (
                "Zero configuration drift against golden baseline."
                if not drift.drift_detected
                else f"Detected {drift.total_changes} drift change(s) against golden baseline."
            ),
        )

    total_eval = len(checks)
    passed_cnt = sum(1 for c in checks if c["passed"])
    viol_cnt = len(violations)
    return PolicyCheckReport(
        policy_path=str(abs_policy_path),
        policy_name=policy["name"],
        compliant=(viol_cnt == 0),
        rules_evaluated=total_eval,
        rules_passed=passed_cnt,
        violation_count=viol_cnt,
        checks=checks,
        violations=violations,
    )

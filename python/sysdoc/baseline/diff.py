"""Deterministic configuration drift comparison for SysDoc golden baselines."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from sysdoc.baseline.capture import (
    ADDITIVE_SLOT_KEYS,
    build_live_baseline_payload,
    load_and_verify_baseline,
)

ChangeType = Literal["added", "removed", "changed"]


@dataclass(frozen=True)
class DriftChange:
    """Single deterministic configuration drift item between baseline and target."""

    category: str
    change_type: ChangeType
    key: str
    before: Any
    after: Any

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "change_type": self.change_type,
            "key": self.key,
            "before": self.before,
            "after": self.after,
        }


@dataclass(frozen=True)
class BaselineDiffReport:
    """Deterministic drift report comparing a verified golden baseline against target state."""

    baseline_source: str
    baseline_sha256: str
    target_source: str
    target_sha256: str | None
    drift_detected: bool
    total_changes: int
    summary_by_category: dict[str, dict[str, int]]
    additive_slots_status: dict[str, str]
    changes: list[DriftChange]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "status": "success",
            "baseline_source": self.baseline_source,
            "baseline_sha256": self.baseline_sha256,
            "target_source": self.target_source,
            "target_sha256": self.target_sha256,
            "drift_detected": self.drift_detected,
            "total_changes": self.total_changes,
            "summary_by_category": self.summary_by_category,
            "additive_slots_status": self.additive_slots_status,
            "changes": [c.to_dict() for c in self.changes],
        }


def _diff_flat_mapping(
    category: str,
    prefix: str,
    before_map: dict[str, Any],
    after_map: dict[str, Any],
    out: list[DriftChange],
) -> None:
    all_keys = sorted(set(before_map.keys()) | set(after_map.keys()))
    for k in all_keys:
        full_key = f"{prefix}.{k}" if prefix else k
        in_before = k in before_map
        in_after = k in after_map
        if in_before and not in_after:
            out.append(DriftChange(category, "removed", full_key, before_map[k], None))
        elif not in_before and in_after:
            out.append(DriftChange(category, "added", full_key, None, after_map[k]))
        else:
            b_val = before_map[k]
            a_val = after_map[k]
            if isinstance(b_val, dict) and isinstance(a_val, dict):
                _diff_flat_mapping(category, full_key, b_val, a_val, out)
            elif b_val != a_val:
                out.append(DriftChange(category, "changed", full_key, b_val, a_val))


def _diff_keyed_records(
    category: str,
    before_items: list[dict[str, Any]],
    after_items: list[dict[str, Any]],
    key_fn: Any,
    out: list[DriftChange],
) -> None:
    b_map = {key_fn(item): item for item in before_items}
    a_map = {key_fn(item): item for item in after_items}
    for k in sorted(set(b_map.keys()) | set(a_map.keys())):
        if k in b_map and k not in a_map:
            out.append(DriftChange(category, "removed", k, b_map[k], None))
        elif k not in b_map and k in a_map:
            out.append(DriftChange(category, "added", k, None, a_map[k]))
        elif b_map[k] != a_map[k]:
            # Emit compact sub-field delta map for changed keyed records
            b_rec = b_map[k]
            a_rec = a_map[k]
            b_diff: dict[str, Any] = {}
            a_diff: dict[str, Any] = {}
            for field in sorted(set(b_rec.keys()) | set(a_rec.keys())):
                if b_rec.get(field) != a_rec.get(field):
                    b_diff[field] = b_rec.get(field)
                    a_diff[field] = a_rec.get(field)
            out.append(DriftChange(category, "changed", k, b_diff, a_diff))


def diff_baseline_payloads(
    base_payload: dict[str, Any],
    target_payload: dict[str, Any],
    *,
    baseline_source: str,
    baseline_sha256: str,
    target_source: str,
    target_sha256: str | None = None,
) -> BaselineDiffReport:
    """Compute deterministic categorized drift between two normalized baseline payloads."""
    changes: list[DriftChange] = []

    # 1. System
    _diff_flat_mapping(
        "system",
        "system",
        dict(base_payload.get("system") or {}),
        dict(target_payload.get("system") or {}),
        changes,
    )

    # 2. Hardware
    b_hw = dict(base_payload.get("hardware") or {})
    a_hw = dict(target_payload.get("hardware") or {})
    for sub_sec in ("cpu", "memory", "board"):
        _diff_flat_mapping(
            "hardware",
            f"hardware.{sub_sec}",
            dict(b_hw.get(sub_sec) or {}),
            dict(a_hw.get(sub_sec) or {}),
            changes,
        )
    _diff_keyed_records(
        "hardware",
        list(b_hw.get("gpus") or []),
        list(a_hw.get("gpus") or []),
        lambda g: f"gpu:{g.get('name') or 'unknown'}@{g.get('pci_address') or 'default'}",
        changes,
    )
    _diff_keyed_records(
        "hardware",
        list(b_hw.get("storage_devices") or []),
        list(a_hw.get("storage_devices") or []),
        lambda d: f"disk:{d.get('mount_point') or ''}:{d.get('name') or ''}",
        changes,
    )

    # 3. Startup entries
    _diff_keyed_records(
        "startup_entries",
        list(base_payload.get("startup_entries") or []),
        list(target_payload.get("startup_entries") or []),
        lambda e: str(e.get("entry_id") or e.get("location") or "unknown"),
        changes,
    )

    # 4. Listening ports
    _diff_keyed_records(
        "listening_ports",
        list(base_payload.get("listening_ports") or []),
        list(target_payload.get("listening_ports") or []),
        lambda p: (
            f"{p.get('protocol', 'tcp')}{p.get('ip_version', 4)}:"
            f"{p.get('local_addr', '')}:{p.get('local_port', 0)}"
        ),
        changes,
    )

    # 5. Toolchains
    b_tc = dict(base_payload.get("toolchains") or {})
    a_tc = dict(target_payload.get("toolchains") or {})
    if b_tc.get("python_runtime") != a_tc.get("python_runtime"):
        changes.append(
            DriftChange(
                "toolchains",
                "changed",
                "toolchains.python_runtime",
                b_tc.get("python_runtime"),
                a_tc.get("python_runtime"),
            )
        )
    _diff_keyed_records(
        "toolchains",
        list(b_tc.get("tools") or []),
        list(a_tc.get("tools") or []),
        lambda t: f"tool:{t.get('name') or 'unknown'}",
        changes,
    )
    _diff_flat_mapping(
        "toolchains",
        "toolchains.stacks",
        dict(b_tc.get("stacks") or {}),
        dict(a_tc.get("stacks") or {}),
        changes,
    )

    # 6. Additive forward-compatible slots (`services`, `security_posture`, `security_scan`)
    additive_slots_status: dict[str, str] = {}
    for slot in ADDITIVE_SLOT_KEYS:
        b_slot = base_payload.get(slot)
        a_slot = target_payload.get(slot)
        if b_slot is None and a_slot is None:
            additive_slots_status[slot] = "not_populated"
        elif b_slot is None and a_slot is not None:
            additive_slots_status[slot] = "populated_in_target"
            changes.append(DriftChange(slot, "added", slot, None, a_slot))
        elif b_slot is not None and a_slot is None:
            additive_slots_status[slot] = "populated_in_baseline_only"
            changes.append(DriftChange(slot, "removed", slot, b_slot, None))
        else:
            additive_slots_status[slot] = "compared"
            if slot == "services" and isinstance(b_slot, list) and isinstance(a_slot, list):
                _diff_keyed_records(
                    "services",
                    list(b_slot),
                    list(a_slot),
                    lambda s: str(s.get("service_id") or s.get("name") or "unknown"),
                    changes,
                )
            elif isinstance(b_slot, dict) and isinstance(a_slot, dict):
                _diff_flat_mapping(slot, slot, b_slot, a_slot, changes)
            elif b_slot != a_slot:
                changes.append(DriftChange(slot, "changed", slot, b_slot, a_slot))

    changes.sort(key=lambda c: (c.category, c.key, c.change_type))

    categories = (
        "system",
        "hardware",
        "startup_entries",
        "listening_ports",
        "toolchains",
        *ADDITIVE_SLOT_KEYS,
    )
    summary_by_cat: dict[str, dict[str, int]] = {}
    for cat in categories:
        cat_items = [c for c in changes if c.category == cat]
        if cat_items or cat not in ADDITIVE_SLOT_KEYS:
            summary_by_cat[cat] = {
                "added": sum(1 for c in cat_items if c.change_type == "added"),
                "removed": sum(1 for c in cat_items if c.change_type == "removed"),
                "changed": sum(1 for c in cat_items if c.change_type == "changed"),
                "total": len(cat_items),
            }

    return BaselineDiffReport(
        baseline_source=baseline_source,
        baseline_sha256=baseline_sha256,
        target_source=target_source,
        target_sha256=target_sha256,
        drift_detected=len(changes) > 0,
        total_changes=len(changes),
        summary_by_category=summary_by_cat,
        additive_slots_status=additive_slots_status,
        changes=changes,
    )


def diff_baseline(
    baseline_path: str | Path,
    *,
    against_path: str | Path | None = None,
    engine_bin: str | Path | None = None,
    timeout_seconds: float = 15.0,
) -> BaselineDiffReport:
    """Verify `baseline_path` SHA-256 integrity and diff against `against_path` or live state."""
    base_env = load_and_verify_baseline(baseline_path)
    base_sha = str(base_env["payload_sha256"])
    base_src = str(Path(baseline_path).expanduser().resolve(strict=False))

    if against_path is not None:
        target_env = load_and_verify_baseline(against_path)
        target_payload = dict(target_env["payload"])
        target_sha: str | None = str(target_env["payload_sha256"])
        target_src = str(Path(against_path).expanduser().resolve(strict=False))
    else:
        target_payload = build_live_baseline_payload(
            engine_bin=engine_bin,
            timeout_seconds=timeout_seconds,
        )
        target_sha = None
        target_src = "live_system"

    return diff_baseline_payloads(
        dict(base_env["payload"]),
        target_payload,
        baseline_source=base_src,
        baseline_sha256=base_sha,
        target_source=target_src,
        target_sha256=target_sha,
    )

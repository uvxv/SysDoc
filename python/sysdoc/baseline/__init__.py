"""SysDoc Golden Baseline Snapshots & Configuration Drift Engine (`sysdoc.baseline`)."""

from __future__ import annotations

from sysdoc.baseline.capture import (
    ADDITIVE_SLOT_KEYS,
    BASELINE_KIND,
    BASELINE_SCHEMA_VERSION,
    BaselineCaptureReceipt,
    BaselineError,
    BaselineIntegrityError,
    build_live_baseline_payload,
    canonical_json_bytes,
    capture_baseline,
    compute_payload_sha256,
    load_and_verify_baseline,
    verify_baseline_envelope,
)
from sysdoc.baseline.diff import (
    BaselineDiffReport,
    DriftChange,
    diff_baseline,
    diff_baseline_payloads,
)

__all__ = [
    "ADDITIVE_SLOT_KEYS",
    "BASELINE_KIND",
    "BASELINE_SCHEMA_VERSION",
    "BaselineCaptureReceipt",
    "BaselineDiffReport",
    "BaselineError",
    "BaselineIntegrityError",
    "DriftChange",
    "build_live_baseline_payload",
    "canonical_json_bytes",
    "capture_baseline",
    "compute_payload_sha256",
    "diff_baseline",
    "diff_baseline_payloads",
    "load_and_verify_baseline",
    "verify_baseline_envelope",
]

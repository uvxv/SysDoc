"""Reversible user-scoped startup set orchestration (`sysdoc tuning startup-set`).

Built strictly atop Protocol v1's guarded `startup.{list,preview,apply,backups}` pipeline so
every modified startup entry retains its individual HMAC-authenticated backup snapshot and
hash-chained `audit.jsonl` record. Writes a SHA-256-sealed rollback receipt even on partial
multi-entry failure so partial edits remain one-command reversible.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sysdoc.engine_client import EngineCommandError, SysDocEngineError
from sysdoc.fs_output import (
    atomic_write_text,
    is_symlink_or_reparse_point,
    validate_output_file_path,
)

if TYPE_CHECKING:
    from sysdoc.engine_client import EngineClient, SessionEngineClient

MAX_STARTUP_SET_RECEIPT_BYTES = 65_536
RECEIPT_SCHEMA_VERSION = 1
RECEIPT_TYPE = "sysdoc.startup_set_receipt"


class TuningSetError(Exception):
    """Base operational error for startup-set orchestration."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        exit_code: int = 1,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code
        self.details = details

    def to_error_envelope(self) -> dict[str, Any]:
        err_obj: dict[str, Any] = {
            "code": self.code,
            "message": self.message,
        }
        if self.details is not None:
            err_obj["details"] = self.details
        return {
            "schema_version": 1,
            "status": "error",
            "error": err_obj,
        }


class TuningSetValidationError(TuningSetError):
    """Raised when startup-set CLI arguments or rollback receipt integrity checks fail."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(code, message, exit_code=2)


@dataclass(frozen=True)
class StartupSetPreviewItem:
    entry_id: str
    name: str
    scope: str
    kind: str
    location: str
    current_state: str | None
    proposed_state: str
    diff_summary: str
    manifest_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "name": self.name,
            "scope": self.scope,
            "kind": self.kind,
            "location": self.location,
            "current_state": self.current_state,
            "proposed_state": self.proposed_state,
            "diff_summary": self.diff_summary,
            "manifest_sha256": self.manifest_sha256,
        }


@dataclass(frozen=True)
class StartupSetPreviewReport:
    schema_version: int
    action: str
    lock_mode: str
    lock_mode_allows_apply: bool
    sandbox_active: bool
    entry_count: int
    items: list[StartupSetPreviewItem]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "status": "success",
            "action": self.action,
            "lock_mode": self.lock_mode,
            "lock_mode_allows_apply": self.lock_mode_allows_apply,
            "sandbox_active": self.sandbox_active,
            "entry_count": self.entry_count,
            "items": [item.to_dict() for item in self.items],
        }


@dataclass(frozen=True)
class StartupSetAppliedItem:
    entry_id: str
    name: str
    location: str
    previous_state: str | None
    resulting_state: str
    backup_id: str
    backup_path: str
    audit_sequence: int
    audit_entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "name": self.name,
            "location": self.location,
            "previous_state": self.previous_state,
            "resulting_state": self.resulting_state,
            "backup_id": self.backup_id,
            "backup_path": self.backup_path,
            "audit_sequence": self.audit_sequence,
            "audit_entry_hash": self.audit_entry_hash,
        }


@dataclass(frozen=True)
class StartupSetApplyResult:
    schema_version: int
    status: str  # "applied" | "partial_failure"
    action: str
    output_path: str
    requested_entry_ids: list[str]
    applied_count: int
    applied_entries: list[StartupSetAppliedItem]
    failed_entry_id: str | None
    failure_error: dict[str, Any] | None
    payload_sha256: str
    exit_code: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "receipt_type": RECEIPT_TYPE,
            "status": self.status,
            "action": self.action,
            "output_path": self.output_path,
            "requested_entry_ids": list(self.requested_entry_ids),
            "applied_count": self.applied_count,
            "applied_entries": [item.to_dict() for item in self.applied_entries],
            "failed_entry_id": self.failed_entry_id,
            "failure_error": self.failure_error,
            "payload_sha256": self.payload_sha256,
        }


@dataclass(frozen=True)
class StartupSetRestoredItem:
    entry_id: str
    name: str
    location: str
    source_backup_id: str
    previous_state: str | None
    resulting_state: str
    audit_sequence: int
    audit_entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "name": self.name,
            "location": self.location,
            "source_backup_id": self.source_backup_id,
            "previous_state": self.previous_state,
            "resulting_state": self.resulting_state,
            "audit_sequence": self.audit_sequence,
            "audit_entry_hash": self.audit_entry_hash,
        }


@dataclass(frozen=True)
class StartupSetRestoreResult:
    schema_version: int
    source_receipt_path: str
    source_receipt_status: str
    source_receipt_sha256: str
    restored_count: int
    restored_entries: list[StartupSetRestoredItem]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "status": "success",
            "source_receipt_path": self.source_receipt_path,
            "source_receipt_status": self.source_receipt_status,
            "source_receipt_sha256": self.source_receipt_sha256,
            "restored_count": self.restored_count,
            "restored_entries": [item.to_dict() for item in self.restored_entries],
        }


def _now_utc() -> tuple[int, str]:
    dt = datetime.now(UTC)
    epoch_ms = int(dt.timestamp() * 1000)
    iso = dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{epoch_ms % 1000:03d}Z"
    return epoch_ms, iso


def _validate_action(action: str) -> str:
    norm = action.strip().lower()
    if norm not in ("disable", "enable"):
        raise TuningSetValidationError(
            "INVALID_STARTUP_SET_ACTION",
            f"Startup-set action must be 'disable' or 'enable', got {action!r}.",
        )
    return norm


def _validate_ttl_seconds(ttl_seconds: int) -> int:
    if type(ttl_seconds) is not int or not (10 <= ttl_seconds <= 3600):
        raise TuningSetValidationError(
            "INVALID_TTL_SECONDS",
            f"ttl_seconds must be between 10 and 3600 seconds, got {ttl_seconds!r}.",
        )
    return ttl_seconds


def _normalize_entry_ids(entry_ids: Sequence[str]) -> list[str]:
    if not entry_ids:
        raise TuningSetValidationError(
            "EMPTY_STARTUP_SET_ENTRIES",
            "At least one startup entry ID (`--entry <entry_id>`) is required.",
        )
    deduped: list[str] = []
    seen: set[str] = set()
    for raw in entry_ids:
        if not isinstance(raw, str) or not raw.strip():
            raise TuningSetValidationError(
                "INVALID_STARTUP_ENTRY_ID",
                "Startup entry ID must be a non-empty string.",
            )
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
            raise TuningSetValidationError(
                "INVALID_STARTUP_ENTRY_ID",
                "Startup entry ID must not contain control characters.",
            )
        trimmed = raw.strip()
        if trimmed not in seen:
            seen.add(trimmed)
            deduped.append(trimmed)
    return deduped


def compute_receipt_payload_sha256(body: dict[str, Any]) -> str:
    """Compute canonical SHA-256 over a startup-set receipt body (excluding `payload_sha256`)."""
    canonical = json.dumps(
        body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def preview_startup_set(
    client: EngineClient | SessionEngineClient,
    *,
    entry_ids: Sequence[str],
    action: str = "disable",
    ttl_seconds: int = 300,
) -> StartupSetPreviewReport:
    """Preview a batch of user-scoped startup toggles read-only without mutating state."""
    norm_action = _validate_action(action)
    norm_ttl = _validate_ttl_seconds(ttl_seconds)
    norm_ids = _normalize_entry_ids(entry_ids)

    items: list[StartupSetPreviewItem] = []
    lock_mode = "unknown"
    lock_mode_allows_apply = False
    sandbox_active = False

    for idx, eid in enumerate(norm_ids):
        prev = client.preview_startup(
            action=norm_action,
            entry_id=eid,
            ttl_seconds=norm_ttl,
        )
        if idx == 0:
            lock_mode = prev.lock_mode
            lock_mode_allows_apply = prev.lock_mode_allows_apply
            sandbox_active = prev.sandbox_active
        else:
            lock_mode_allows_apply = lock_mode_allows_apply and prev.lock_mode_allows_apply
        items.append(
            StartupSetPreviewItem(
                entry_id=prev.entry_id,
                name=prev.name,
                scope=prev.scope,
                kind=prev.kind,
                location=prev.location,
                current_state=prev.current_state,
                proposed_state=prev.proposed_state,
                diff_summary=prev.diff_summary,
                manifest_sha256=prev.manifest_sha256,
            )
        )

    return StartupSetPreviewReport(
        schema_version=RECEIPT_SCHEMA_VERSION,
        action=norm_action,
        lock_mode=lock_mode,
        lock_mode_allows_apply=lock_mode_allows_apply,
        sandbox_active=sandbox_active,
        entry_count=len(items),
        items=items,
    )


def _write_sealed_receipt(
    dest_path: Path,
    *,
    action: str,
    status: str,
    requested_entry_ids: list[str],
    applied_items: list[StartupSetAppliedItem],
    failed_entry_id: str | None,
    failure_error: dict[str, Any] | None,
) -> tuple[Path, str]:
    now_ms, now_iso = _now_utc()
    body: dict[str, Any] = {
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "receipt_type": RECEIPT_TYPE,
        "created_at_epoch_ms": now_ms,
        "created_at_iso": now_iso,
        "action": action,
        "status": status,
        "requested_entry_ids": list(requested_entry_ids),
        "applied_count": len(applied_items),
        "applied_entries": [item.to_dict() for item in applied_items],
        "failed_entry_id": failed_entry_id,
        "failure_error": failure_error,
    }
    payload_sha256 = compute_receipt_payload_sha256(body)
    sealed = dict(body)
    sealed["payload_sha256"] = payload_sha256
    written = atomic_write_text(
        dest_path,
        json.dumps(sealed, indent=2, ensure_ascii=False) + "\n",
    )
    return written, payload_sha256


def apply_startup_set(
    client: EngineClient | SessionEngineClient,
    *,
    entry_ids: Sequence[str],
    output_manifest_path: str | Path,
    action: str = "disable",
    ttl_seconds: int = 300,
) -> StartupSetApplyResult:
    """Apply a user-scoped startup set sequentially and write a SHA-256 rollback receipt.

    If a multi-entry run fails partway through (after >= 1 entries succeeded), still writes the
    SHA-256-sealed rollback receipt with `status='partial_failure'` and non-zero `exit_code` so
    every completed edit remains one-command reversible via `restore_startup_set`.
    """
    norm_action = _validate_action(action)
    norm_ttl = _validate_ttl_seconds(ttl_seconds)
    norm_ids = _normalize_entry_ids(entry_ids)
    dest_path = validate_output_file_path(output_manifest_path)

    applied_items: list[StartupSetAppliedItem] = []

    for eid in norm_ids:
        try:
            prev = client.preview_startup(
                action=norm_action,
                entry_id=eid,
                ttl_seconds=norm_ttl,
            )
            res = client.apply_startup(
                approval_token=prev.approval_token,
                manifest_sha256=prev.manifest_sha256,
                confirm=True,
            )
            applied_items.append(
                StartupSetAppliedItem(
                    entry_id=res.entry_id,
                    name=res.name,
                    location=res.location,
                    previous_state=res.previous_state,
                    resulting_state=res.resulting_state,
                    backup_id=res.backup_id,
                    backup_path=res.backup_path,
                    audit_sequence=res.audit_sequence,
                    audit_entry_hash=res.audit_entry_hash,
                )
            )
        except SysDocEngineError as exc:
            if not applied_items:
                raise
            err_code = exc.code if isinstance(exc, EngineCommandError) else "ENGINE_ERROR"
            err_msg = exc.message if isinstance(exc, EngineCommandError) else str(exc)
            err_exit = exc.exit_code if isinstance(exc, EngineCommandError) else 1
            failure_info: dict[str, Any] = {
                "code": err_code,
                "message": err_msg,
                "exit_code": err_exit,
            }
            written_path, payload_sha = _write_sealed_receipt(
                dest_path,
                action=norm_action,
                status="partial_failure",
                requested_entry_ids=norm_ids,
                applied_items=applied_items,
                failed_entry_id=eid,
                failure_error=failure_info,
            )
            return StartupSetApplyResult(
                schema_version=RECEIPT_SCHEMA_VERSION,
                status="partial_failure",
                action=norm_action,
                output_path=str(written_path),
                requested_entry_ids=norm_ids,
                applied_count=len(applied_items),
                applied_entries=applied_items,
                failed_entry_id=eid,
                failure_error=failure_info,
                payload_sha256=payload_sha,
                exit_code=err_exit if err_exit != 0 else 1,
            )

    written_path, payload_sha = _write_sealed_receipt(
        dest_path,
        action=norm_action,
        status="applied",
        requested_entry_ids=norm_ids,
        applied_items=applied_items,
        failed_entry_id=None,
        failure_error=None,
    )
    return StartupSetApplyResult(
        schema_version=RECEIPT_SCHEMA_VERSION,
        status="applied",
        action=norm_action,
        output_path=str(written_path),
        requested_entry_ids=norm_ids,
        applied_count=len(applied_items),
        applied_entries=applied_items,
        failed_entry_id=None,
        failure_error=None,
        payload_sha256=payload_sha,
        exit_code=0,
    )


def load_and_verify_startup_set_receipt(receipt_path: str | Path) -> tuple[Path, dict[str, Any]]:
    """Validate and verify the SHA-256 seal on a saved startup-set rollback receipt."""
    raw_str = str(receipt_path)
    if not raw_str.strip() or "\x00" in raw_str:
        raise TuningSetValidationError(
            "INVALID_RECEIPT_PATH",
            "Receipt path must be a non-empty string without null bytes.",
        )

    abs_path = Path(os.path.abspath(Path(raw_str).expanduser()))
    if not os.path.lexists(abs_path):
        raise TuningSetValidationError(
            "RECEIPT_NOT_FOUND",
            f"Startup-set rollback receipt does not exist: '{abs_path}'.",
        )
    if is_symlink_or_reparse_point(abs_path):
        raise TuningSetValidationError(
            "SYMLINK_RECEIPT_REJECTED",
            f"Refusing to read symlink or reparse-point receipt: '{abs_path}'.",
        )
    try:
        st = os.lstat(abs_path)
    except OSError as exc:
        raise TuningSetValidationError(
            "RECEIPT_READ_FAILED",
            f"Failed to stat receipt '{abs_path}': {exc}",
        ) from exc

    if not stat.S_ISREG(st.st_mode):
        raise TuningSetValidationError(
            "INVALID_RECEIPT_FILE",
            f"Receipt path is not a regular file: '{abs_path}'.",
        )
    if st.st_size > MAX_STARTUP_SET_RECEIPT_BYTES:
        raise TuningSetValidationError(
            "RECEIPT_TOO_LARGE",
            f"Receipt exceeds {MAX_STARTUP_SET_RECEIPT_BYTES} bytes (got {st.st_size} bytes).",
        )

    try:
        parsed = json.loads(abs_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TuningSetValidationError(
            "MALFORMED_RECEIPT_JSON",
            f"Failed to parse startup-set receipt '{abs_path}': {exc}",
        ) from exc

    if not isinstance(parsed, dict):
        raise TuningSetValidationError(
            "MALFORMED_RECEIPT_JSON",
            "Startup-set receipt JSON root must be an object.",
        )
    if parsed.get("schema_version") != RECEIPT_SCHEMA_VERSION:
        raise TuningSetValidationError(
            "UNSUPPORTED_RECEIPT_SCHEMA",
            f"Unsupported startup-set receipt schema_version: {parsed.get('schema_version')!r}.",
        )
    if parsed.get("receipt_type") != RECEIPT_TYPE:
        raise TuningSetValidationError(
            "INVALID_RECEIPT_TYPE",
            f"Expected receipt_type={RECEIPT_TYPE!r}, got {parsed.get('receipt_type')!r}.",
        )
    status = parsed.get("status")
    if status not in ("applied", "partial_failure"):
        raise TuningSetValidationError(
            "INVALID_RECEIPT_STATUS",
            f"Unsupported receipt status: {status!r}.",
        )

    claimed_sha = parsed.get("payload_sha256")
    if not isinstance(claimed_sha, str) or len(claimed_sha) != 64:
        raise TuningSetValidationError(
            "MISSING_RECEIPT_SHA256",
            "Startup-set receipt is missing a valid 64-hex 'payload_sha256' seal.",
        )

    body = {k: v for k, v in parsed.items() if k != "payload_sha256"}
    expected_sha = compute_receipt_payload_sha256(body)
    if not hmac.compare_digest(expected_sha, claimed_sha.lower()):
        raise TuningSetValidationError(
            "RECEIPT_INTEGRITY_MISMATCH",
            f"Startup-set receipt '{abs_path}' failed SHA-256 integrity verification.",
        )

    applied_entries = parsed.get("applied_entries")
    if not isinstance(applied_entries, list) or not applied_entries:
        raise TuningSetValidationError(
            "EMPTY_RECEIPT_APPLIED_ENTRIES",
            "Startup-set receipt contains zero applied_entries to restore.",
        )
    for idx, item in enumerate(applied_entries):
        if not isinstance(item, dict):
            raise TuningSetValidationError(
                "MALFORMED_RECEIPT_ENTRY",
                f"applied_entries[{idx}] must be an object.",
            )
        bid = item.get("backup_id")
        eid = item.get("entry_id")
        if (
            not isinstance(bid, str)
            or not bid.strip()
            or not isinstance(eid, str)
            or not eid.strip()
        ):
            raise TuningSetValidationError(
                "MALFORMED_RECEIPT_ENTRY",
                f"applied_entries[{idx}] must contain non-empty 'entry_id' and 'backup_id'.",
            )

    return abs_path, parsed


def restore_startup_set(
    client: EngineClient | SessionEngineClient,
    receipt_path: str | Path,
    *,
    ttl_seconds: int = 300,
) -> StartupSetRestoreResult:
    """Verify a startup-set receipt (`applied` or `partial_failure`) and restore in reverse."""
    norm_ttl = _validate_ttl_seconds(ttl_seconds)
    verified_path, parsed = load_and_verify_startup_set_receipt(receipt_path)
    applied_entries: list[dict[str, Any]] = list(parsed["applied_entries"])

    restored: list[StartupSetRestoredItem] = []
    for item in reversed(applied_entries):
        backup_id = str(item["backup_id"]).strip()
        prev = client.preview_startup(
            action="restore",
            backup_id=backup_id,
            ttl_seconds=norm_ttl,
        )
        res = client.apply_startup(
            approval_token=prev.approval_token,
            manifest_sha256=prev.manifest_sha256,
            confirm=True,
        )
        restored.append(
            StartupSetRestoredItem(
                entry_id=res.entry_id,
                name=res.name,
                location=res.location,
                source_backup_id=backup_id,
                previous_state=res.previous_state,
                resulting_state=res.resulting_state,
                audit_sequence=res.audit_sequence,
                audit_entry_hash=res.audit_entry_hash,
            )
        )

    return StartupSetRestoreResult(
        schema_version=RECEIPT_SCHEMA_VERSION,
        source_receipt_path=str(verified_path),
        source_receipt_status=str(parsed["status"]),
        source_receipt_sha256=str(parsed["payload_sha256"]),
        restored_count=len(restored),
        restored_entries=restored,
    )

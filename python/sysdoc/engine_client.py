"""Subprocess clients wrapping the headless `sysdoc-cli` Protocol v1 engine (oneshot & `serve`)."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import queue
import shutil
import subprocess
import threading
import uuid
from collections import deque
from collections.abc import Mapping
from enum import IntEnum
from pathlib import Path
from types import TracebackType
from typing import Any

from sysdoc._subproc import windows_no_window_kwargs
from sysdoc.engine_integrity import (
    EngineIntegrityError as EngineIntegrityError,
)
from sysdoc.engine_integrity import (
    EnginePinConfigError as EnginePinConfigError,
)
from sysdoc.engine_integrity import (
    EngineVerificationResult,
    SysDocEngineError,
    verify_engine_binary,
)
from sysdoc.fs_output import is_symlink_or_reparse_point
from sysdoc.protocol import (
    PROTOCOL_VERSION,
    AuditListData,
    AuditVerifyData,
    CapabilitiesData,
    GuardStatusData,
    HardwareInventoryData,
    HardwarePowerStateData,
    HardwareSensorsData,
    LogsRecentData,
    NetworkConnectionsData,
    NetworkInterfacesData,
    PackagesListData,
    QuarantineApplyData,
    QuarantineListData,
    QuarantinePreviewData,
    ResponseEnvelope,
    RulesVerifyData,
    SecurityPostureData,
    SecurityScanData,
    ServicesListData,
    SessionShutdownData,
    StartupApplyData,
    StartupBackupsData,
    StartupListData,
    StartupPreviewData,
    StorageAnalyzeData,
    StorageApplyData,
    StoragePreviewData,
    StorageTreeData,
    SystemInfoData,
    SystemProcessesData,
    TasksListData,
    TuningApplyData,
    TuningBackupsData,
    TuningListData,
    TuningPreviewData,
)

LOGGER = logging.getLogger(__name__)


class ExitCode(IntEnum):
    """Canonical exit codes mirrored from `crates/sysdoc-protocol/src/exit_codes.rs`."""

    OK = 0
    INVALID_CLI_USAGE = 2
    PROTOCOL_PARSE_ERROR = 3
    UNSUPPORTED_VERSION = 4
    UNKNOWN_COMMAND = 5
    INVALID_ARGUMENTS = 6
    EXECUTION_ERROR = 7
    POLICY_DENIED = 8
    TOKEN_INVALID = 9
    AUDIT_ERROR = 10


ERROR_CODE_TO_EXIT_CODE: dict[str, ExitCode] = {
    "INVALID_CLI_ARGS": ExitCode.INVALID_CLI_USAGE,
    "PAYLOAD_TOO_LARGE": ExitCode.PROTOCOL_PARSE_ERROR,
    "MALFORMED_JSON": ExitCode.PROTOCOL_PARSE_ERROR,
    "INVALID_REQUEST": ExitCode.PROTOCOL_PARSE_ERROR,
    "UNSUPPORTED_PROTOCOL_VERSION": ExitCode.UNSUPPORTED_VERSION,
    "UNKNOWN_COMMAND": ExitCode.UNKNOWN_COMMAND,
    "INVALID_ARGUMENTS": ExitCode.INVALID_ARGUMENTS,
    "PROVIDER_ERROR": ExitCode.EXECUTION_ERROR,
    "INTERNAL_ERROR": ExitCode.EXECUTION_ERROR,
    "UNSUPPORTED_FEATURE": ExitCode.EXECUTION_ERROR,
    "LOCK_MODE_BLOCKED": ExitCode.POLICY_DENIED,
    "POLICY_DENIED": ExitCode.POLICY_DENIED,
    "DENY_ZONE_VIOLATION": ExitCode.POLICY_DENIED,
    "UNSAFE_TARGET": ExitCode.POLICY_DENIED,
    "CONFIRMATION_REQUIRED": ExitCode.POLICY_DENIED,
    "TOKEN_MALFORMED": ExitCode.TOKEN_INVALID,
    "TOKEN_SIGNATURE_INVALID": ExitCode.TOKEN_INVALID,
    "TOKEN_EXPIRED": ExitCode.TOKEN_INVALID,
    "TOKEN_REPLAYED": ExitCode.TOKEN_INVALID,
    "MANIFEST_MISMATCH": ExitCode.TOKEN_INVALID,
    "AUDIT_CHAIN_CORRUPTED": ExitCode.AUDIT_ERROR,
    "AUDIT_WRITE_FAILED": ExitCode.AUDIT_ERROR,
}


class EngineBinaryNotFoundError(SysDocEngineError):
    """Raised when `sysdoc-cli` cannot be located."""


class EngineTimeoutError(SysDocEngineError):
    """Raised when the Rust engine subprocess exceeds the configured timeout."""


class EngineTransportError(SysDocEngineError):
    """Raised when spawning or communicating with the subprocess fails."""


class EngineProtocolError(SysDocEngineError):
    """Raised when the engine returns malformed, polluted, or mismatched JSON."""


class EngineCommandError(SysDocEngineError):
    """Raised when the engine returns a structured Protocol v1 error response."""

    def __init__(
        self,
        *,
        code: str,
        message: str,
        exit_code: int,
        request_id: str | None = None,
        details: dict[str, Any] | None = None,
        stderr: str = "",
    ) -> None:
        super().__init__(f"[{code}] (exit={exit_code}): {message}")
        self.code = code
        self.message = message
        self.exit_code = exit_code
        self.request_id = request_id
        self.details = details
        self.stderr = stderr


class EnginePolicyDeniedError(EngineCommandError):
    """Raised when `sysdoc-guard` denies an operation due to lock mode, scope, or deny-zones."""


class EngineTokenInvalidError(EngineCommandError):
    """Raised when an approval token fails HMAC verification, TTL, replay, or manifest checks."""


class EngineAuditError(EngineCommandError):
    """Raised when the hash-chained JSONL audit log is corrupted or unwritable."""


def _command_error_for_response(
    *,
    code: str,
    message: str,
    exit_code: int | None,
    request_id: str | None,
    details: dict[str, Any] | None,
    stderr: str,
) -> EngineCommandError:
    resolved_exit = (
        exit_code
        if exit_code is not None and exit_code != 0
        else int(ERROR_CODE_TO_EXIT_CODE.get(code, ExitCode.EXECUTION_ERROR))
    )
    kwargs: dict[str, Any] = {
        "code": code,
        "message": message,
        "exit_code": resolved_exit,
        "request_id": request_id,
        "details": details,
        "stderr": stderr,
    }
    if resolved_exit == ExitCode.POLICY_DENIED or code in {
        "LOCK_MODE_BLOCKED",
        "POLICY_DENIED",
        "DENY_ZONE_VIOLATION",
        "UNSAFE_TARGET",
        "CONFIRMATION_REQUIRED",
    }:
        return EnginePolicyDeniedError(**kwargs)
    if resolved_exit == ExitCode.TOKEN_INVALID or code in {
        "TOKEN_MALFORMED",
        "TOKEN_SIGNATURE_INVALID",
        "TOKEN_EXPIRED",
        "TOKEN_REPLAYED",
        "MANIFEST_MISMATCH",
    }:
        return EngineTokenInvalidError(**kwargs)
    if resolved_exit == ExitCode.AUDIT_ERROR or code in {
        "AUDIT_CHAIN_CORRUPTED",
        "AUDIT_WRITE_FAILED",
    }:
        return EngineAuditError(**kwargs)
    return EngineCommandError(**kwargs)


def resolve_engine_binary(explicit_path: Path | str | None = None) -> Path:
    """Resolve `sysdoc-cli` via explicit path -> SYSDOC_ENGINE_BIN -> PATH -> dev build."""
    if explicit_path is not None:
        candidate = Path(explicit_path)
        if is_symlink_or_reparse_point(candidate):
            return candidate
        if not candidate.is_file():
            raise EngineBinaryNotFoundError(f"Configured engine binary does not exist: {candidate}")
        return candidate

    env_override = os.environ.get("SYSDOC_ENGINE_BIN")
    if env_override is not None:
        trimmed = env_override.strip()
        if not trimmed:
            raise EngineBinaryNotFoundError("SYSDOC_ENGINE_BIN is set to an empty string")
        candidate = Path(trimmed)
        if is_symlink_or_reparse_point(candidate):
            return candidate
        if not candidate.is_file():
            raise EngineBinaryNotFoundError(
                f"SYSDOC_ENGINE_BIN points to missing binary: {candidate}"
            )
        return candidate

    which_hit = shutil.which("sysdoc-cli")
    if which_hit is not None:
        return Path(which_hit)

    exe_name = "sysdoc-cli.exe" if os.name == "nt" else "sysdoc-cli"
    repo_root = Path(__file__).resolve().parents[2]
    for profile in ("release", "debug"):
        dev_candidate = repo_root / "target" / profile / exe_name
        if is_symlink_or_reparse_point(dev_candidate) or dev_candidate.is_file():
            return dev_candidate

    raise EngineBinaryNotFoundError(
        "Unable to locate 'sysdoc-cli'. Build the Rust engine (`cargo build`) or set "
        "SYSDOC_ENGINE_BIN."
    )


def _parse_single_ndjson_line(line: str) -> ResponseEnvelope:
    try:
        raw_obj = json.loads(line)
    except json.JSONDecodeError as exc:
        raise EngineProtocolError(f"Engine stdout is not valid JSON: {exc}") from exc

    if not isinstance(raw_obj, dict):
        raise EngineProtocolError("Engine stdout JSON root must be an object")

    try:
        return ResponseEnvelope.from_dict(raw_obj)
    except (KeyError, TypeError, ValueError) as exc:
        raise EngineProtocolError(
            f"Engine response envelope failed schema validation: {exc}"
        ) from exc


class _TypedCommandsMixin:
    """Typed Protocol v1 helper methods shared by `EngineClient` and `SessionEngineClient`."""

    def call(
        self,
        command: str,
        arguments: dict[str, Any] | None = None,
        *,
        request_id: str | None = None,
    ) -> ResponseEnvelope:
        raise NotImplementedError

    # --- Phase 1 & 3A Commands ---

    def get_capabilities(self) -> CapabilitiesData:
        """Query engine capabilities."""
        resp = self.call("capabilities", {})
        assert resp.data is not None
        return CapabilitiesData.from_dict(resp.data)

    def get_system_info(self, *, sample_cpu_usage: bool = True) -> SystemInfoData:
        """Query OS, CPU, memory, and disk summaries."""
        resp = self.call("system.info", {"sample_cpu_usage": sample_cpu_usage})
        assert resp.data is not None
        return SystemInfoData.from_dict(resp.data)

    def get_system_processes(
        self,
        *,
        limit: int = 50,
        sort_by: str = "memory_desc",
        name_contains: str | None = None,
        status: str | None = None,
        min_cpu_percent: float | None = None,
        min_memory_bytes: int | None = None,
        sample_cpu_usage: bool = True,
    ) -> SystemProcessesData:
        """Query a bounded, filtered, sorted snapshot of running processes."""
        args: dict[str, Any] = {
            "limit": limit,
            "sort_by": sort_by,
            "sample_cpu_usage": sample_cpu_usage,
        }
        if name_contains is not None:
            args["name_contains"] = name_contains
        if status is not None:
            args["status"] = status
        if min_cpu_percent is not None:
            args["min_cpu_percent"] = min_cpu_percent
        if min_memory_bytes is not None:
            args["min_memory_bytes"] = min_memory_bytes
        resp = self.call("system.processes", args)
        assert resp.data is not None
        return SystemProcessesData.from_dict(resp.data)

    # --- Phase 2 Guard, Audit & Storage Commands ---

    def get_guard_status(self) -> GuardStatusData:
        """Query active lock mode, keystore status, audit health, and clean roots."""
        resp = self.call("guard.status", {})
        assert resp.data is not None
        return GuardStatusData.from_dict(resp.data)

    def verify_audit(self) -> AuditVerifyData:
        """Verify the hash-chained JSONL audit log."""
        resp = self.call("audit.verify", {})
        assert resp.data is not None
        return AuditVerifyData.from_dict(resp.data)

    def list_audit(self, *, limit: int = 50) -> AuditListData:
        """List recent audit log entries."""
        resp = self.call("audit.list", {"limit": limit})
        assert resp.data is not None
        return AuditListData.from_dict(resp.data)

    def analyze_storage(
        self,
        *,
        path: str | None = None,
        max_depth: int = 4,
        top_n: int = 20,
        max_entries: int = 200_000,
        profile: str | None = None,
    ) -> StorageAnalyzeData:
        """Run a read-only bounded storage usage or developer bloat profile analysis."""
        args: dict[str, Any] = {
            "max_depth": max_depth,
            "top_n": top_n,
            "max_entries": max_entries,
        }
        if path is not None:
            args["path"] = path
        if profile is not None:
            args["profile"] = profile
        resp = self.call("storage.analyze", args)
        assert resp.data is not None
        return StorageAnalyzeData.from_dict(resp.data)

    def preview_storage_clean(
        self,
        *,
        categories: list[str] | None = None,
        min_age_seconds: int = 3600,
        max_candidates: int = 5000,
        ttl_seconds: int = 300,
        profile: str | None = None,
        root_path: str | None = None,
    ) -> StoragePreviewData:
        """Discover eligible allowlisted temp/cache or bloat files and mint an approval token."""
        args: dict[str, Any] = {
            "min_age_seconds": min_age_seconds,
            "max_candidates": max_candidates,
            "ttl_seconds": ttl_seconds,
        }
        if categories:
            args["categories"] = categories
        if profile is not None:
            args["profile"] = profile
        if root_path is not None:
            args["root_path"] = root_path
        resp = self.call("storage.preview", args)
        assert resp.data is not None
        return StoragePreviewData.from_dict(resp.data)

    def apply_storage_clean(
        self,
        *,
        approval_token: str,
        manifest_sha256: str,
        confirm: bool = True,
    ) -> StorageApplyData:
        """Execute token-gated safe storage cleanup."""
        resp = self.call(
            "storage.apply",
            {
                "approval_token": approval_token,
                "manifest_sha256": manifest_sha256,
                "confirm": confirm,
            },
        )
        assert resp.data is not None
        return StorageApplyData.from_dict(resp.data)

    # --- Phase 3B/3C Startup Commands ---

    def list_startup(
        self,
        *,
        scope: str | None = None,
        state: str | None = None,
        modifiable_only: bool = False,
    ) -> StartupListData:
        """Discover user-scoped and system-scoped startup entries read-only."""
        args: dict[str, Any] = {"modifiable_only": modifiable_only}
        if scope is not None:
            args["scope"] = scope
        if state is not None:
            args["state"] = state
        resp = self.call("startup.list", args)
        assert resp.data is not None
        return StartupListData.from_dict(resp.data)

    def preview_startup(
        self,
        *,
        action: str,
        entry_id: str | None = None,
        backup_id: str | None = None,
        ttl_seconds: int = 300,
    ) -> StartupPreviewData:
        """Preview a user-scoped startup disable, enable, or restore mutation and mint a token."""
        args: dict[str, Any] = {
            "action": action,
            "ttl_seconds": ttl_seconds,
        }
        if entry_id is not None:
            args["entry_id"] = entry_id
        if backup_id is not None:
            args["backup_id"] = backup_id
        resp = self.call("startup.preview", args)
        assert resp.data is not None
        return StartupPreviewData.from_dict(resp.data)

    def apply_startup(
        self,
        *,
        approval_token: str,
        manifest_sha256: str,
        confirm: bool = True,
    ) -> StartupApplyData:
        """Apply a signed user-scoped startup mutation token (requires ElevatedMaintenance)."""
        resp = self.call(
            "startup.apply",
            {
                "approval_token": approval_token,
                "manifest_sha256": manifest_sha256,
                "confirm": confirm,
            },
        )
        assert resp.data is not None
        return StartupApplyData.from_dict(resp.data)

    def list_startup_backups(
        self,
        *,
        limit: int = 50,
        entry_id: str | None = None,
    ) -> StartupBackupsData:
        """List startup backup snapshots with live HMAC + SHA-256 verification status."""
        args: dict[str, Any] = {"limit": limit}
        if entry_id is not None:
            args["entry_id"] = entry_id
        resp = self.call("startup.backups", args)
        assert resp.data is not None
        return StartupBackupsData.from_dict(resp.data)

    # --- Phase 5A Read-Only Hardware, Storage Tree & Network Commands ---

    def get_hardware_inventory(self) -> HardwareInventoryData:
        """Query unprivileged CPU, RAM, motherboard/BIOS, GPU, and storage device inventory."""
        resp = self.call("hardware.inventory", {})
        assert resp.data is not None
        return HardwareInventoryData.from_dict(resp.data)

    def get_hardware_sensors(self) -> HardwareSensorsData:
        """Query unprivileged user-space temperature and fan sensor readings."""
        resp = self.call("hardware.sensors", {})
        assert resp.data is not None
        return HardwareSensorsData.from_dict(resp.data)

    def get_hardware_power_state(self) -> HardwarePowerStateData:
        """Query AC/battery power source, active OS power plan, battery health, and wake events."""
        resp = self.call("hardware.power_state", {})
        assert resp.data is not None
        return HardwarePowerStateData.from_dict(resp.data)

    def get_storage_tree(
        self,
        *,
        path: str | None = None,
        max_depth: int = 4,
        top_dirs: int = 20,
        top_files: int = 20,
        max_entries: int = 200_000,
        find_duplicates: bool = False,
        min_duplicate_bytes: int = 1_048_576,
        max_duplicate_groups: int = 50,
    ) -> StorageTreeData:
        """Run a read-only bounded directory tree scan with opt-in 3-stage duplicate detection."""
        args: dict[str, Any] = {
            "max_depth": max_depth,
            "top_dirs": top_dirs,
            "top_files": top_files,
            "max_entries": max_entries,
            "find_duplicates": find_duplicates,
            "min_duplicate_bytes": min_duplicate_bytes,
            "max_duplicate_groups": max_duplicate_groups,
        }
        if path is not None:
            args["path"] = path
        resp = self.call("storage.tree", args)
        assert resp.data is not None
        return StorageTreeData.from_dict(resp.data)

    def get_network_interfaces(self) -> NetworkInterfacesData:
        """Query network interfaces, counters, DNS/gateway hints, and warm throughput deltas."""
        resp = self.call("network.interfaces", {})
        assert resp.data is not None
        return NetworkInterfacesData.from_dict(resp.data)

    def get_network_connections(
        self,
        *,
        protocol: str | None = None,
        listening_only: bool = False,
        port: int | None = None,
        pid: int | None = None,
        limit: int = 100,
    ) -> NetworkConnectionsData:
        """Query unprivileged active TCP/UDP sockets, listeners, and accessible owning PIDs."""
        args: dict[str, Any] = {
            "listening_only": listening_only,
            "limit": limit,
        }
        if protocol is not None:
            args["protocol"] = protocol
        if port is not None:
            args["port"] = port
        if pid is not None:
            args["pid"] = pid
        resp = self.call("network.connections", args)
        assert resp.data is not None
        return NetworkConnectionsData.from_dict(resp.data)

    def get_logs_recent(
        self,
        *,
        limit: int = 50,
        since_hours: int = 24,
        severity: str = "error",
        include_crash_dumps: bool = True,
    ) -> LogsRecentData:
        """Query bounded recent unprivileged OS error/boot events and user crash dump metadata."""
        resp = self.call(
            "logs.recent",
            {
                "limit": limit,
                "since_hours": since_hours,
                "severity": severity,
                "include_crash_dumps": include_crash_dumps,
            },
        )
        assert resp.data is not None
        return LogsRecentData.from_dict(resp.data)

    # --- Guarded Reversible Tuning Commands ---

    def list_tuning(self) -> TuningListData:
        """Discover reversible unprivileged OS or sandbox tuning levers read-only."""
        resp = self.call("tuning.list", {})
        assert resp.data is not None
        return TuningListData.from_dict(resp.data)

    def preview_tuning(
        self,
        *,
        action: str,
        lever_id: str | None = None,
        target_value_id: str | None = None,
        backup_id: str | None = None,
        ttl_seconds: int = 300,
    ) -> TuningPreviewData:
        """Preview a reversible tuning mutation (`apply` or `restore`) and mint an `sd2.` token."""
        args: dict[str, Any] = {
            "action": action,
            "ttl_seconds": ttl_seconds,
        }
        if lever_id is not None:
            args["lever_id"] = lever_id
        if target_value_id is not None:
            args["target_value_id"] = target_value_id
        if backup_id is not None:
            args["backup_id"] = backup_id
        resp = self.call("tuning.preview", args)
        assert resp.data is not None
        return TuningPreviewData.from_dict(resp.data)

    def apply_tuning(
        self,
        *,
        approval_token: str,
        manifest_sha256: str,
        confirm: bool = True,
    ) -> TuningApplyData:
        """Apply a signed reversible tuning mutation token (requires ElevatedMaintenance)."""
        resp = self.call(
            "tuning.apply",
            {
                "approval_token": approval_token,
                "manifest_sha256": manifest_sha256,
                "confirm": confirm,
            },
        )
        assert resp.data is not None
        return TuningApplyData.from_dict(resp.data)

    def list_tuning_backups(
        self,
        *,
        limit: int = 50,
        lever_id: str | None = None,
    ) -> TuningBackupsData:
        """List authenticated reversible tuning backup snapshots with HMAC/SHA-256 verification."""
        args: dict[str, Any] = {"limit": limit}
        if lever_id is not None:
            args["lever_id"] = lever_id
        resp = self.call("tuning.backups", args)
        assert resp.data is not None
        return TuningBackupsData.from_dict(resp.data)

    # --- Cross-OS Inventory, Security Posture, YARA-X Scanner & Quarantine Commands ---

    def list_services(
        self,
        *,
        scope: str | None = None,
        state: str | None = None,
        start_mode: str | None = None,
        name_contains: str | None = None,
        limit: int = 200,
    ) -> ServicesListData:
        """Discover OS services read-only without mutating service configuration."""
        args: dict[str, Any] = {"limit": limit}
        if scope is not None:
            args["scope"] = scope
        if state is not None:
            args["state"] = state
        if start_mode is not None:
            args["start_mode"] = start_mode
        if name_contains is not None:
            args["name_contains"] = name_contains
        resp = self.call("services.list", args)
        assert resp.data is not None
        return ServicesListData.from_dict(resp.data)

    def list_tasks(
        self,
        *,
        scope: str | None = None,
        state: str | None = None,
        name_contains: str | None = None,
        limit: int = 200,
    ) -> TasksListData:
        """Discover OS scheduled tasks, timers, and cron jobs read-only."""
        args: dict[str, Any] = {"limit": limit}
        if scope is not None:
            args["scope"] = scope
        if state is not None:
            args["state"] = state
        if name_contains is not None:
            args["name_contains"] = name_contains
        resp = self.call("tasks.list", args)
        assert resp.data is not None
        return TasksListData.from_dict(resp.data)

    def list_packages(
        self,
        *,
        source: str | None = None,
        name_contains: str | None = None,
        limit: int = 500,
    ) -> PackagesListData:
        """Discover installed software packages read-only."""
        args: dict[str, Any] = {"limit": limit}
        if source is not None:
            args["source"] = source
        if name_contains is not None:
            args["name_contains"] = name_contains
        resp = self.call("packages.list", args)
        assert resp.data is not None
        return PackagesListData.from_dict(resp.data)

    def get_security_posture(self, *, include_hygiene: bool = True) -> SecurityPostureData:
        """Inspect Tier 1 OS defense posture and startup/task binary hygiene anomalies."""
        resp = self.call("security.posture", {"include_hygiene": include_hygiene})
        assert resp.data is not None
        return SecurityPostureData.from_dict(resp.data)

    def verify_security_rules(self, *, rules_dir: str | None = None) -> RulesVerifyData:
        """Verify and compile a YARA-X rule pack directory or standalone `.yar`/`.yara` file."""
        args: dict[str, Any] = {}
        if rules_dir is not None:
            args["rules_dir"] = rules_dir
        resp = self.call("security.rules.verify", args)
        assert resp.data is not None
        return RulesVerifyData.from_dict(resp.data)

    def run_security_scan(
        self,
        *,
        scope: str,
        paths: list[str] | None = None,
        rules_dir: str | None = None,
        max_files: int = 2500,
        max_file_bytes: int = 33_554_432,
        per_file_timeout_ms: int = 2000,
    ) -> SecurityScanData:
        """Execute a bounded read-only YARA-X and SHA-256 IOC scan."""
        args: dict[str, Any] = {
            "scope": scope,
            "max_files": max_files,
            "max_file_bytes": max_file_bytes,
            "per_file_timeout_ms": per_file_timeout_ms,
        }
        if paths is not None:
            args["paths"] = paths
        if rules_dir is not None:
            args["rules_dir"] = rules_dir
        resp = self.call("security.scan", args)
        assert resp.data is not None
        return SecurityScanData.from_dict(resp.data)

    def list_quarantine(self, *, limit: int = 50) -> QuarantineListData:
        """List `.sdq` quarantine vault metadata with live HMAC + payload verification."""
        resp = self.call("quarantine.list", {"limit": limit})
        assert resp.data is not None
        return QuarantineListData.from_dict(resp.data)

    def preview_quarantine(
        self,
        *,
        action: str,
        path: str | None = None,
        finding_id: str | None = None,
        expected_sha256: str | None = None,
        quarantine_id: str | None = None,
        ttl_seconds: int = 300,
    ) -> QuarantinePreviewData:
        """Preview a `.sdq` quarantine, restore, or purge operation and mint an `sd2.` token."""
        args: dict[str, Any] = {
            "action": action,
            "ttl_seconds": ttl_seconds,
        }
        if path is not None:
            args["path"] = path
        if finding_id is not None:
            args["finding_id"] = finding_id
        if expected_sha256 is not None:
            args["expected_sha256"] = expected_sha256
        if quarantine_id is not None:
            args["quarantine_id"] = quarantine_id
        resp = self.call("quarantine.preview", args)
        assert resp.data is not None
        return QuarantinePreviewData.from_dict(resp.data)

    def apply_quarantine(
        self,
        *,
        approval_token: str,
        manifest_sha256: str,
        confirm: bool = True,
    ) -> QuarantineApplyData:
        """Apply a signed `.sdq` quarantine vault token (requires ElevatedMaintenance)."""
        resp = self.call(
            "quarantine.apply",
            {
                "approval_token": approval_token,
                "manifest_sha256": manifest_sha256,
                "confirm": confirm,
            },
        )
        assert resp.data is not None
        return QuarantineApplyData.from_dict(resp.data)


def _merge_subprocess_env(env_overrides: Mapping[str, str] | None) -> dict[str, str] | None:
    if env_overrides is None:
        return None
    merged = os.environ.copy()
    for key, value in env_overrides.items():
        merged[str(key)] = str(value)
    return merged


class EngineClient(_TypedCommandsMixin):
    """Safe one-shot NDJSON client for invoking `sysdoc-cli` without a shell."""

    def __init__(
        self,
        *,
        engine_bin: Path | str | None = None,
        timeout_seconds: float = 15.0,
        env_overrides: Mapping[str, str] | None = None,
        expected_sha256: str | None = None,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be greater than 0")
        self._explicit_bin = engine_bin
        self.timeout_seconds = timeout_seconds
        self._expected_sha256 = expected_sha256
        self._last_verification: EngineVerificationResult | None = None
        self._env_overrides: dict[str, str] | None = (
            {str(k): str(v) for k, v in env_overrides.items()}
            if env_overrides is not None
            else None
        )

    @property
    def env_overrides(self) -> dict[str, str] | None:
        return dict(self._env_overrides) if self._env_overrides is not None else None

    @property
    def last_verification(self) -> EngineVerificationResult | None:
        return self._last_verification

    def call(
        self,
        command: str,
        arguments: dict[str, Any] | None = None,
        *,
        request_id: str | None = None,
    ) -> ResponseEnvelope:
        """Execute a Protocol v1 command against `sysdoc-cli` and validate the response."""
        bin_path = resolve_engine_binary(self._explicit_bin)
        merged_env = _merge_subprocess_env(self._env_overrides)
        self._last_verification = verify_engine_binary(
            bin_path,
            explicit_sha256=self._expected_sha256,
            env=merged_env,
        )
        req_id = request_id or f"py-{uuid.uuid4().hex[:12]}"
        payload = {
            "protocol_version": PROTOCOL_VERSION,
            "request_id": req_id,
            "command": command,
            "arguments": {} if arguments is None else arguments,
        }
        serialized_req = json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n"

        try:
            proc = subprocess.run(
                [str(bin_path), "--stdin"],
                input=serialized_req,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="strict",
                shell=False,
                timeout=self.timeout_seconds,
                env=merged_env,
                check=False,
                **windows_no_window_kwargs(),
            )
        except subprocess.TimeoutExpired as exc:
            raise EngineTimeoutError(
                f"Engine timed out after {self.timeout_seconds}s executing '{command}'"
            ) from exc
        except OSError as exc:
            raise EngineTransportError(
                f"Failed to execute engine binary '{bin_path}': {exc}"
            ) from exc

        if proc.stderr:
            LOGGER.debug("sysdoc-cli stderr: %s", proc.stderr.strip())

        envelope = self._parse_stdout(proc.stdout, proc.returncode, proc.stderr)

        if envelope.protocol_version != PROTOCOL_VERSION:
            raise EngineProtocolError(
                f"Expected protocol_version {PROTOCOL_VERSION}, got {envelope.protocol_version}"
            )

        if envelope.status == "error":
            err = envelope.error
            if err is None:
                raise EngineProtocolError("Response had status='error' without an error payload")
            raise _command_error_for_response(
                code=err.code,
                message=err.message,
                exit_code=proc.returncode,
                request_id=envelope.request_id,
                details=err.details,
                stderr=proc.stderr,
            )

        if proc.returncode != ExitCode.OK:
            raise EngineProtocolError(
                f"Engine returned status='success' with non-zero exit code {proc.returncode}"
            )

        if envelope.request_id != req_id:
            raise EngineProtocolError(
                f"Request/response correlation mismatch: sent {req_id!r}, "
                f"got {envelope.request_id!r}"
            )

        if envelope.data is None:
            raise EngineProtocolError("Response had status='success' without a data object")

        return envelope

    def _parse_stdout(self, stdout: str, returncode: int, stderr: str) -> ResponseEnvelope:
        lines = [line for line in stdout.splitlines() if line.strip()]
        if not lines:
            raise EngineProtocolError(
                f"Engine produced empty stdout (exit={returncode}, stderr={stderr.strip()!r})"
            )
        if len(lines) != 1:
            raise EngineProtocolError(
                f"Engine stdout violated single-line NDJSON contract ({len(lines)} lines)"
            )
        return _parse_single_ndjson_line(lines[0])


class SessionEngineClient(_TypedCommandsMixin):
    """Session-scoped NDJSON client wrapping `sysdoc-cli serve` with warm telemetry state."""

    def __init__(
        self,
        *,
        engine_bin: Path | str | None = None,
        timeout_seconds: float = 15.0,
        env_overrides: Mapping[str, str] | None = None,
        expected_sha256: str | None = None,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be greater than 0")
        self._explicit_bin = engine_bin
        self.timeout_seconds = timeout_seconds
        self._expected_sha256 = expected_sha256
        self._last_verification: EngineVerificationResult | None = None
        self._env_overrides: dict[str, str] | None = (
            {str(k): str(v) for k, v in env_overrides.items()}
            if env_overrides is not None
            else None
        )
        self._proc: subprocess.Popen[str] | None = None
        self._queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self._stderr_tail: deque[str] = deque(maxlen=32)
        self._closed = False
        self._lock = threading.Lock()

    @property
    def env_overrides(self) -> dict[str, str] | None:
        return dict(self._env_overrides) if self._env_overrides is not None else None

    @property
    def last_verification(self) -> EngineVerificationResult | None:
        return self._last_verification

    def __enter__(self) -> SessionEngineClient:
        self.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    @property
    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None and not self._closed

    def start(self) -> None:
        """Spawn the `sysdoc-cli serve` worker if not already running."""
        if self._closed:
            raise EngineTransportError("SessionEngineClient has already been closed")
        if self._proc is not None:
            return

        bin_path = resolve_engine_binary(self._explicit_bin)
        merged_env = _merge_subprocess_env(self._env_overrides)
        self._last_verification = verify_engine_binary(
            bin_path,
            explicit_sha256=self._expected_sha256,
            env=merged_env,
        )
        try:
            proc = subprocess.Popen(
                [str(bin_path), "serve"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="strict",
                bufsize=1,
                shell=False,
                env=merged_env,
                **windows_no_window_kwargs(),
            )
        except OSError as exc:
            raise EngineTransportError(f"Failed to start serve worker '{bin_path}': {exc}") from exc

        self._proc = proc
        threading.Thread(
            target=self._stdout_reader_loop,
            args=(proc,),
            name="sysdoc-serve-stdout",
            daemon=True,
        ).start()
        threading.Thread(
            target=self._stderr_drain_loop,
            args=(proc,),
            name="sysdoc-serve-stderr",
            daemon=True,
        ).start()

    def _stdout_reader_loop(self, proc: subprocess.Popen[str]) -> None:
        assert proc.stdout is not None
        try:
            while True:
                line = proc.stdout.readline()
                if line == "":
                    self._queue.put(("eof", ""))
                    break
                self._queue.put(("line", line))
        except BaseException as exc:  # noqa: BLE001
            self._queue.put(("err", exc))

    def _stderr_drain_loop(self, proc: subprocess.Popen[str]) -> None:
        assert proc.stderr is not None
        try:
            for line in proc.stderr:
                stripped = line.rstrip()
                if stripped:
                    self._stderr_tail.append(stripped)
                    LOGGER.debug("sysdoc-cli serve stderr: %s", stripped)
        except BaseException:  # noqa: BLE001
            pass

    def call(
        self,
        command: str,
        arguments: dict[str, Any] | None = None,
        *,
        request_id: str | None = None,
        timeout_seconds: float | None = None,
    ) -> ResponseEnvelope:
        """Send one NDJSON request over the warm `serve` pipe and validate its correlated reply."""
        effective_timeout = self.timeout_seconds if timeout_seconds is None else timeout_seconds
        if effective_timeout <= 0:
            raise ValueError("timeout_seconds must be greater than 0")

        with self._lock:
            if self._closed:
                raise EngineTransportError("SessionEngineClient is closed")
            if self._proc is None:
                self.start()
            assert self._proc is not None
            if self._proc.poll() is not None:
                rc = self._proc.returncode
                self.close(force=True)
                raise EngineTransportError(
                    f"sysdoc-cli serve worker exited unexpectedly (exit={rc})"
                )

            req_id = request_id or f"py-sess-{uuid.uuid4().hex[:12]}"
            payload = {
                "protocol_version": PROTOCOL_VERSION,
                "request_id": req_id,
                "command": command,
                "arguments": {} if arguments is None else arguments,
            }
            wire_line = json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n"
            return self._send_raw_line_locked(
                wire_line,
                expected_request_id=req_id,
                command_label=command,
                timeout_seconds=effective_timeout,
            )

    def _send_raw_line_locked(
        self,
        wire_line: str,
        *,
        expected_request_id: str | None,
        command_label: str,
        timeout_seconds: float,
    ) -> ResponseEnvelope:
        assert self._proc is not None and self._proc.stdin is not None
        try:
            self._proc.stdin.write(wire_line)
            self._proc.stdin.flush()
        except OSError as exc:
            self.close(force=True)
            raise EngineTransportError(f"Failed writing to sysdoc-cli serve stdin: {exc}") from exc

        try:
            kind, item = self._queue.get(timeout=timeout_seconds)
        except queue.Empty as exc:
            # Terminate immediately so a delayed reply cannot desynchronize future request_ids.
            self.close(force=True)
            raise EngineTimeoutError(
                f"Serve session timed out after {timeout_seconds}s executing '{command_label}'"
            ) from exc

        stderr_text = "\n".join(self._stderr_tail)
        if kind == "eof":
            rc = self._proc.poll()
            self.close(force=True)
            raise EngineTransportError(
                f"Serve worker closed stdout unexpectedly (exit={rc}, stderr={stderr_text!r})"
            )
        if kind == "err":
            self.close(force=True)
            raise EngineProtocolError(f"Failed decoding serve worker stdout: {item}") from item

        raw_line = str(item).strip()
        if not raw_line:
            self.close(force=True)
            raise EngineProtocolError("Serve worker emitted an empty stdout line")

        envelope = _parse_single_ndjson_line(raw_line)
        if envelope.protocol_version != PROTOCOL_VERSION:
            self.close(force=True)
            raise EngineProtocolError(
                f"Expected protocol_version {PROTOCOL_VERSION}, got {envelope.protocol_version}"
            )

        if envelope.status == "error":
            err = envelope.error
            if err is None:
                self.close(force=True)
                raise EngineProtocolError("Response had status='error' without an error payload")
            raise _command_error_for_response(
                code=err.code,
                message=err.message,
                exit_code=None,
                request_id=envelope.request_id,
                details=err.details,
                stderr=stderr_text,
            )

        if expected_request_id is not None and envelope.request_id != expected_request_id:
            self.close(force=True)
            raise EngineProtocolError(
                f"Request/response correlation mismatch in serve session: "
                f"sent {expected_request_id!r}, got {envelope.request_id!r}"
            )

        if envelope.data is None:
            self.close(force=True)
            raise EngineProtocolError("Response had status='success' without a data object")

        return envelope

    def shutdown(self) -> SessionShutdownData:
        """Send an explicit `session.shutdown` request and close the worker cleanly."""
        resp = self.call(
            "session.shutdown",
            {},
            timeout_seconds=min(2.0, self.timeout_seconds),
        )
        assert resp.data is not None
        data = SessionShutdownData.from_dict(resp.data)
        self.close(force=False)
        return data

    def close(self, *, force: bool = False) -> None:
        """Gracefully shut down (or forcefully terminate) the `serve` worker process."""
        if self._closed and self._proc is None:
            return
        self._closed = True
        proc = self._proc
        self._proc = None
        if proc is None:
            return

        if not force and proc.poll() is None and proc.stdin is not None:
            try:
                shutdown_req = (
                    json.dumps(
                        {
                            "protocol_version": PROTOCOL_VERSION,
                            "request_id": f"py-shutdown-{uuid.uuid4().hex[:8]}",
                            "command": "session.shutdown",
                            "arguments": {},
                        },
                        separators=(",", ":"),
                    )
                    + "\n"
                )
                proc.stdin.write(shutdown_req)
                proc.stdin.flush()
                with contextlib.suppress(queue.Empty):
                    self._queue.get(timeout=min(1.5, self.timeout_seconds))
            except OSError:
                pass

        if proc.stdin is not None:
            with contextlib.suppress(OSError):
                proc.stdin.close()

        if proc.poll() is None:
            if not force:
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=2.0)
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=1.5)
                except (OSError, subprocess.TimeoutExpired):
                    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                        proc.kill()
                        proc.wait(timeout=1.5)

        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                with contextlib.suppress(OSError):
                    stream.close()

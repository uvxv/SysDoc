"""Non-blocking `QThread` bridge wrapping a single warm `SessionEngineClient` (`serve`)."""

from __future__ import annotations

import contextlib
import os
import threading
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from PySide6.QtCore import QObject, Qt, QThread, QTimer, Signal, Slot

from sysdoc.engine_client import SessionEngineClient, SysDocEngineError
from sysdoc.engine_integrity import cli_engine_sha256_scope, get_active_cli_engine_sha256
from sysdoc.guard_config import (
    GuardConfigError,
    add_user_deny_zone,
    list_user_deny_zones,
    remove_user_deny_zone,
)
from sysdoc.gui.shortcuts import (
    ShortcutError,
    get_shortcut_status,
    install_shortcuts,
    remove_shortcuts,
)
from sysdoc.projects import EnvCheckReport, ProjectError, check_environment
from sysdoc.protocol import (
    AuditListData,
    AuditVerifyData,
    AvailabilityNote,
    CapabilitiesData,
    GuardStatusData,
    HardwarePowerStateData,
    HardwareSensorsData,
    LogsRecentData,
    NetworkConnectionsData,
    NetworkInterfacesData,
    QuarantineListData,
    SecurityPostureData,
    StartupListData,
    SystemInfoData,
    SystemProcessesData,
    TuningListData,
)
from sysdoc.schedule import ScheduleError, get_schedule_status
from sysdoc.security import (
    RulesLifecycleError,
    execute_security_scan,
    get_managed_rules_status,
    update_managed_rules,
)

RING_BUFFER_CAPACITY = 60
ALLOWED_LOCK_MODES: tuple[str, ...] = ("locked", "standard", "elevated_maintenance")

_CLEAN_CATEGORY_LABELS: dict[str, str] = {
    "user_temp": "Temporary Files",
    "user_cache": "Application Caches",
    "custom_clean_root": "Custom Clean Roots",
}


@dataclass(frozen=True)
class ProcessQueryFilter:
    """Read-only `system.processes` query parameters controlled by the `Performance` view."""

    limit: int = 100
    sort_by: str = "cpu_desc"
    name_contains: str | None = None
    status: str | None = None
    min_cpu_percent: float | None = None
    min_memory_bytes: int | None = None


@dataclass(frozen=True)
class EngineConnectionState:
    """Current status of the GUI's warm `sysdoc-cli serve` session."""

    connected: bool
    engine_version: str | None
    lock_mode: str
    lock_mode_source: str
    error_message: str | None = None
    pin_mode: str | None = None
    engine_sha256: str | None = None


@dataclass(frozen=True)
class LiveTickSnapshot:
    """Immutable telemetry payload emitted on each non-blocking live polling tick."""

    timestamp_epoch_ms: int
    system_info: SystemInfoData
    top_processes: SystemProcessesData
    filtered_processes: SystemProcessesData
    sensors: HardwareSensorsData | None
    power_state: HardwarePowerStateData | None
    network_interfaces: NetworkInterfacesData | None
    network_connections: NetworkConnectionsData | None
    cpu_history: tuple[float, ...]
    memory_history: tuple[float, ...]
    net_rx_mbps_history: tuple[float, ...]
    net_tx_mbps_history: tuple[float, ...]
    current_net_rx_mbps: float | None
    current_net_tx_mbps: float | None
    net_warming_up: bool
    peak_temp_celsius: float | None
    availability_notes: tuple[AvailabilityNote, ...]


@dataclass(frozen=True)
class SystemPostureSnapshot:
    """Immutable on-demand snapshot of security posture, guard state, logs, and DEM readiness."""

    capabilities: CapabilitiesData | None = None
    guard_status: GuardStatusData | None = None
    audit_verify: AuditVerifyData | None = None
    audit_recent: AuditListData | None = None
    security_posture: SecurityPostureData | None = None
    logs_recent: LogsRecentData | None = None
    env_report: EnvCheckReport | None = None
    deny_zones_report: dict[str, Any] | None = None
    startup_list: StartupListData | None = None
    tuning_list: TuningListData | None = None
    quarantine_list: QuarantineListData | None = None
    schedule_status: dict[str, Any] | None = None
    rules_status: dict[str, Any] | None = None
    shortcut_status: dict[str, Any] | None = None
    errors: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class TempCategoryAnalysis:
    """Read-only `storage.analyze` summary for an allowlisted clean-root category."""

    category: str
    label: str
    roots: tuple[str, ...]
    total_files: int
    total_bytes: int


@dataclass(frozen=True)
class TempJunkAnalysisSummary:
    """Aggregated read-only discovery summary across allowlisted temporary/cache roots."""

    total_files: int
    total_bytes: int
    custom_roots_active: bool
    categories: tuple[TempCategoryAnalysis, ...]


@dataclass(frozen=True)
class StorageTreeRequest:
    path: str | None = None
    max_depth: int = 4
    find_duplicates: bool = False
    min_duplicate_bytes: int = 1024


@dataclass(frozen=True)
class StoragePreviewRequest:
    categories: tuple[str, ...] | None = None
    min_age_seconds: int = 3600
    profile: str | None = None
    root_path: str | None = None


@dataclass(frozen=True)
class SecurityScanRequest:
    scope: str = "startup_targets"
    paths: tuple[str, ...] | None = None
    byor_path: str | None = None
    offline: bool = False


@dataclass(frozen=True)
class QuarantinePreviewRequest:
    action: str
    path: str | None = None
    finding_id: str | None = None
    expected_sha256: str | None = None
    quarantine_id: str | None = None


def compute_network_throughput_mbps(
    net_if: NetworkInterfacesData | None,
) -> tuple[float | None, float | None]:
    """Derive RX/TX Mbps directly from warm `network.interfaces` `*_bytes_per_sec` fields."""
    if net_if is None or not net_if.warm_throughput_sampled:
        return (None, None)

    non_loopback = [
        iface for iface in net_if.interfaces if iface.interface_type.lower() != "loopback"
    ]
    candidates = non_loopback if non_loopback else net_if.interfaces

    rx_vals = [iface.rx_bytes_per_sec for iface in candidates if iface.rx_bytes_per_sec is not None]
    tx_vals = [iface.tx_bytes_per_sec for iface in candidates if iface.tx_bytes_per_sec is not None]
    rx_mbps = (sum(rx_vals) * 8.0) / 1_000_000.0 if rx_vals else None
    tx_mbps = (sum(tx_vals) * 8.0) / 1_000_000.0 if tx_vals else None
    return (rx_mbps, tx_mbps)


def extract_peak_temperature_celsius(sensors: HardwareSensorsData | None) -> float | None:
    """Return the highest non-null temperature reading in Celsius, or `None` if unavailable."""
    if sensors is None:
        return None
    temps = [r.temperature_celsius for r in sensors.readings if r.temperature_celsius is not None]
    return max(temps) if temps else None


def merge_availability_notes(
    *note_groups: list[AvailabilityNote] | None,
) -> tuple[AvailabilityNote, ...]:
    """Deduplicate `AvailabilityNote` items preserving discovery order."""
    seen: set[tuple[str, str]] = set()
    merged: list[AvailabilityNote] = []
    for group in note_groups:
        if not group:
            continue
        for note in group:
            key = (note.field, note.reason)
            if key not in seen:
                seen.add(key)
                merged.append(note)
    return tuple(merged)


def resolve_initial_session_lock_mode() -> str:
    """Default session `LockMode` to `'standard'`, respecting valid external `SYSDOC_LOCK_MODE`."""
    raw = os.environ.get("SYSDOC_LOCK_MODE")
    if raw is not None:
        cleaned = raw.strip().lower()
        if cleaned in ALLOWED_LOCK_MODES:
            return cleaned
    return "standard"


class EngineBridgeWorker(QObject):
    """Worker `QObject` executing exclusively on a dedicated `QThread`."""

    connection_changed = Signal(object)  # EngineConnectionState
    busy_changed = Signal(bool, str)  # (is_busy, activity_label)
    tick_updated = Signal(object)  # LiveTickSnapshot
    posture_updated = Signal(object)  # SystemPostureSnapshot
    deny_zones_updated = Signal(object)  # dict[str, Any]
    shortcut_status_updated = Signal(object)  # dict[str, Any]
    operation_feedback = Signal(str, str, bool)  # (kind, message, is_error)
    workflow_error = Signal(str, str)  # (domain, message)

    storage_tree_ready = Signal(object)  # StorageTreeData
    temp_junk_analyzed = Signal(object)  # TempJunkAnalysisSummary
    bloat_analyzed = Signal(object)  # StorageAnalyzeData
    storage_preview_ready = Signal(object)  # StoragePreviewData
    storage_apply_completed = Signal(object)  # StorageApplyData

    rules_status_updated = Signal(object)  # dict[str, Any]
    rules_update_completed = Signal(object)  # dict[str, Any]
    security_scan_completed = Signal(object)  # SecurityScanData
    quarantine_list_updated = Signal(object)  # QuarantineListData
    quarantine_preview_ready = Signal(object)  # QuarantinePreviewData
    quarantine_apply_completed = Signal(object)  # QuarantineApplyData

    def __init__(
        self,
        *,
        engine_bin: Path | str | None = None,
        timeout_seconds: float = 15.0,
        poll_interval_ms: int = 2000,
        initial_lock_mode: str | None = None,
        expected_engine_sha256: str | None = None,
    ) -> None:
        super().__init__()
        self._engine_bin = engine_bin
        self._timeout_seconds = timeout_seconds
        self._poll_interval_ms = max(250, int(poll_interval_ms))
        self._expected_engine_sha256 = (
            expected_engine_sha256
            if expected_engine_sha256 is not None
            else get_active_cli_engine_sha256()
        )
        self._session_lock_mode = (
            initial_lock_mode
            if initial_lock_mode in ALLOWED_LOCK_MODES
            else resolve_initial_session_lock_mode()
        )
        self._process_filter = ProcessQueryFilter()

        # Timer is strictly constructed inside `start_worker()` on the worker QThread.
        self._timer: QTimer | None = None
        self._session: SessionEngineClient | None = None
        self._session_ref_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._tick_in_progress = False
        self._busy_label: str | None = None

        self._engine_version: str | None = None
        self._lock_mode_source = "env"
        self._pin_mode: str | None = None
        self._engine_sha256: str | None = None

        self._cpu_history: deque[float] = deque(maxlen=RING_BUFFER_CAPACITY)
        self._memory_history: deque[float] = deque(maxlen=RING_BUFFER_CAPACITY)
        self._net_rx_history: deque[float] = deque(maxlen=RING_BUFFER_CAPACITY)
        self._net_tx_history: deque[float] = deque(maxlen=RING_BUFFER_CAPACITY)
        self._cached_env_report: EnvCheckReport | None = None

    def signal_stop(self) -> None:
        """Thread-safe flag preventing any further ticks or timer re-arming."""
        self._stop_event.set()

    def force_abort_session(self) -> None:
        """Emergency fallback invoked only if bounded thread wait expires during shutdown."""
        self._stop_event.set()
        with self._session_ref_lock:
            sess = self._session
            self._session = None
        if sess is not None:
            with contextlib.suppress(Exception):
                sess.close(force=True)

    @contextlib.contextmanager
    def _exclusive_op(self, label: str = "") -> Iterator[None]:
        """Pause periodic polling during long operations and unconditionally re-arm in `finally`."""
        if self._timer is not None and self._timer.isActive():
            self._timer.stop()
        self._tick_in_progress = True
        if label:
            self._busy_label = label
            self.busy_changed.emit(True, label)
        try:
            with cli_engine_sha256_scope(self._expected_engine_sha256):
                yield
        finally:
            had_label = self._busy_label is not None
            self._busy_label = None
            self._tick_in_progress = False
            if had_label:
                self.busy_changed.emit(False, "")
            self._arm_next_tick()

    @Slot()
    def start_worker(self) -> None:
        """Initialize single-shot polling timer and warm `serve` session on worker thread."""
        if self._stop_event.is_set():
            return
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self._on_poll_timeout)

        with self._exclusive_op():
            self._collect_posture_snapshot(include_env_probe=True)
            if not self._stop_event.is_set():
                self._collect_live_tick()

    def _arm_next_tick(self) -> None:
        if self._stop_event.is_set() or self._timer is None or self._tick_in_progress:
            return
        self._timer.start(self._poll_interval_ms)

    @Slot()
    def _on_poll_timeout(self) -> None:
        if self._stop_event.is_set() or self._tick_in_progress:
            return
        with self._exclusive_op():
            self._collect_live_tick()

    def _ensure_session(self) -> SessionEngineClient:
        with self._session_ref_lock:
            current = self._session
            if current is not None and current.is_running:
                return current

        new_session = SessionEngineClient(
            engine_bin=self._engine_bin,
            timeout_seconds=self._timeout_seconds,
            env_overrides={"SYSDOC_LOCK_MODE": self._session_lock_mode},
            expected_sha256=self._expected_engine_sha256,
        )
        new_session.start()
        if new_session.last_verification is not None:
            self._pin_mode = new_session.last_verification.pin_mode
            self._engine_sha256 = new_session.last_verification.sha256
        with self._session_ref_lock:
            self._session = new_session
        return new_session

    def _close_session_gracefully(self) -> None:
        with self._session_ref_lock:
            sess = self._session
            self._session = None
        if sess is None:
            return
        try:
            if sess.is_running:
                sess.shutdown()
            else:
                sess.close(force=False)
        except SysDocEngineError:
            sess.close(force=True)

    def _emit_connection_state(self, *, connected: bool, error: str | None = None) -> None:
        self.connection_changed.emit(
            EngineConnectionState(
                connected=connected,
                engine_version=self._engine_version,
                lock_mode=self._session_lock_mode,
                lock_mode_source=self._lock_mode_source,
                error_message=error,
                pin_mode=self._pin_mode,
                engine_sha256=self._engine_sha256,
            )
        )

    def _collect_live_tick(self) -> None:
        if self._stop_event.is_set():
            return
        try:
            session = self._ensure_session()
            if self._engine_version is None:
                caps = session.get_capabilities()
                self._engine_version = caps.engine_version

            info_env = session.call("system.info", {"sample_cpu_usage": True})
            assert info_env.data is not None
            sys_info = SystemInfoData.from_dict(info_env.data)

            if self._stop_event.is_set():
                return

            pf = self._process_filter
            filtered_procs = session.get_system_processes(
                limit=pf.limit,
                sort_by=pf.sort_by,
                name_contains=pf.name_contains,
                status=pf.status,
                min_cpu_percent=pf.min_cpu_percent,
                min_memory_bytes=pf.min_memory_bytes,
                sample_cpu_usage=True,
            )

            if (
                pf.name_contains is None
                and pf.status is None
                and pf.min_cpu_percent is None
                and pf.min_memory_bytes is None
                and pf.sort_by in ("cpu_desc", "memory_desc")
                and pf.limit >= 8
            ):
                top_procs = filtered_procs
            else:
                top_procs = session.get_system_processes(
                    limit=8,
                    sort_by="cpu_desc",
                    sample_cpu_usage=False,
                )

            sensors: HardwareSensorsData | None = None
            with contextlib.suppress(SysDocEngineError):
                sensors = session.get_hardware_sensors()

            power_state: HardwarePowerStateData | None = None
            with contextlib.suppress(SysDocEngineError):
                power_state = session.get_hardware_power_state()

            net_interfaces: NetworkInterfacesData | None = None
            with contextlib.suppress(SysDocEngineError):
                net_interfaces = session.get_network_interfaces()

            net_connections: NetworkConnectionsData | None = None
            with contextlib.suppress(SysDocEngineError):
                net_connections = session.get_network_connections(limit=200)

        except SysDocEngineError as exc:
            self._close_session_gracefully()
            self._emit_connection_state(connected=False, error=str(exc))
            return

        if sys_info.cpu.global_usage_percent is not None:
            self._cpu_history.append(max(0.0, min(100.0, float(sys_info.cpu.global_usage_percent))))
        if sys_info.memory.usage_percent is not None:
            self._memory_history.append(max(0.0, min(100.0, float(sys_info.memory.usage_percent))))

        rx_mbps, tx_mbps = compute_network_throughput_mbps(net_interfaces)
        if rx_mbps is not None:
            self._net_rx_history.append(max(0.0, rx_mbps))
        if tx_mbps is not None:
            self._net_tx_history.append(max(0.0, tx_mbps))

        net_warming_up = net_interfaces is not None and not net_interfaces.warm_throughput_sampled
        peak_temp = extract_peak_temperature_celsius(sensors)
        notes = merge_availability_notes(
            sys_info.availability,
            filtered_procs.availability,
            sensors.availability_notes if sensors is not None else None,
            power_state.availability_notes if power_state is not None else None,
            net_interfaces.availability_notes if net_interfaces is not None else None,
            net_connections.availability_notes if net_connections is not None else None,
        )

        self._emit_connection_state(connected=True, error=None)
        self.tick_updated.emit(
            LiveTickSnapshot(
                timestamp_epoch_ms=info_env.timestamp_epoch_ms,
                system_info=sys_info,
                top_processes=top_procs,
                filtered_processes=filtered_procs,
                sensors=sensors,
                power_state=power_state,
                network_interfaces=net_interfaces,
                network_connections=net_connections,
                cpu_history=tuple(self._cpu_history),
                memory_history=tuple(self._memory_history),
                net_rx_mbps_history=tuple(self._net_rx_history),
                net_tx_mbps_history=tuple(self._net_tx_history),
                current_net_rx_mbps=rx_mbps,
                current_net_tx_mbps=tx_mbps,
                net_warming_up=net_warming_up,
                peak_temp_celsius=peak_temp,
                availability_notes=notes,
            )
        )

    def _collect_posture_snapshot(self, *, include_env_probe: bool = False) -> None:
        if self._stop_event.is_set():
            return
        errors: list[str] = []
        capabilities: CapabilitiesData | None = None
        guard_status: GuardStatusData | None = None
        audit_verify: AuditVerifyData | None = None
        audit_recent: AuditListData | None = None
        security_posture: SecurityPostureData | None = None
        logs_recent: LogsRecentData | None = None
        deny_zones_report: dict[str, Any] | None = None
        startup_list: StartupListData | None = None
        tuning_list: TuningListData | None = None
        quarantine_list: QuarantineListData | None = None
        schedule_status: dict[str, Any] | None = None
        rules_status: dict[str, Any] | None = None
        shortcut_status: dict[str, Any] | None = None

        try:
            session = self._ensure_session()
            capabilities = session.get_capabilities()
            self._engine_version = capabilities.engine_version

            guard_status = session.get_guard_status()
            self._session_lock_mode = guard_status.lock_mode
            self._lock_mode_source = guard_status.lock_mode_source

            try:
                audit_verify = session.verify_audit()
            except SysDocEngineError as exc:
                errors.append(f"audit.verify: {exc}")

            with contextlib.suppress(SysDocEngineError):
                audit_recent = session.list_audit(limit=15)

            try:
                security_posture = session.get_security_posture(include_hygiene=True)
            except SysDocEngineError as exc:
                errors.append(f"security.posture: {exc}")

            with contextlib.suppress(SysDocEngineError):
                logs_recent = session.get_logs_recent(limit=20, since_hours=24, severity="warning")

            try:
                deny_zones_report = list_user_deny_zones(session)
            except (GuardConfigError, SysDocEngineError) as exc:
                errors.append(f"deny_zones: {exc}")

            with contextlib.suppress(SysDocEngineError):
                startup_list = session.list_startup()
            with contextlib.suppress(SysDocEngineError):
                tuning_list = session.list_tuning()
            with contextlib.suppress(SysDocEngineError):
                quarantine_list = session.list_quarantine(limit=50)
            with contextlib.suppress(RulesLifecycleError, SysDocEngineError):
                rules_status = get_managed_rules_status(
                    engine_bin=self._engine_bin,
                    timeout_seconds=self._timeout_seconds,
                    client=session,
                )

            self._emit_connection_state(connected=True, error=None)
        except SysDocEngineError as exc:
            self._close_session_gracefully()
            errors.append(str(exc))
            self._emit_connection_state(connected=False, error=str(exc))

        if include_env_probe or self._cached_env_report is None:
            try:
                self._cached_env_report = check_environment(timeout_seconds=3.5)
            except ProjectError as exc:
                errors.append(f"env.check: {exc}")

        with contextlib.suppress(ScheduleError, OSError):
            schedule_status = get_schedule_status()

        with contextlib.suppress(ShortcutError, OSError):
            shortcut_status = get_shortcut_status()

        if deny_zones_report is not None:
            self.deny_zones_updated.emit(deny_zones_report)
        if quarantine_list is not None:
            self.quarantine_list_updated.emit(quarantine_list)
        if rules_status is not None:
            self.rules_status_updated.emit(rules_status)
        if shortcut_status is not None:
            self.shortcut_status_updated.emit(shortcut_status)

        self.posture_updated.emit(
            SystemPostureSnapshot(
                capabilities=capabilities,
                guard_status=guard_status,
                audit_verify=audit_verify,
                audit_recent=audit_recent,
                security_posture=security_posture,
                logs_recent=logs_recent,
                env_report=self._cached_env_report,
                deny_zones_report=deny_zones_report,
                startup_list=startup_list,
                tuning_list=tuning_list,
                quarantine_list=quarantine_list,
                schedule_status=schedule_status,
                rules_status=rules_status,
                shortcut_status=shortcut_status,
                errors=tuple(errors),
            )
        )

    @Slot(bool)
    def refresh_now(self, include_env_probe: bool = False) -> None:
        if self._stop_event.is_set():
            return
        with self._exclusive_op("Refreshing system snapshot…"):
            self._collect_posture_snapshot(include_env_probe=include_env_probe)
            if not self._stop_event.is_set():
                self._collect_live_tick()

    @Slot(int)
    def set_poll_interval_ms(self, interval_ms: int) -> None:
        self._poll_interval_ms = max(250, int(interval_ms))
        if not self._stop_event.is_set() and self._timer is not None and not self._tick_in_progress:
            self._timer.start(self._poll_interval_ms)

    @Slot(object)
    def set_process_filter(self, proc_filter: ProcessQueryFilter) -> None:
        self._process_filter = proc_filter
        if self._stop_event.is_set() or self._tick_in_progress:
            return
        with self._exclusive_op():
            self._collect_live_tick()

    @Slot(str)
    def set_session_lock_mode(self, mode: str) -> None:
        cleaned = mode.strip().lower()
        if cleaned not in ALLOWED_LOCK_MODES:
            self.operation_feedback.emit(
                "lock_mode",
                f"Unsupported session LockMode {mode!r}.",
                True,
            )
            return
        if self._stop_event.is_set():
            return

        with self._exclusive_op(f"Switching session guard to {cleaned}…"):
            self._close_session_gracefully()
            self._session_lock_mode = cleaned
            self._collect_posture_snapshot(include_env_probe=False)
            if not self._stop_event.is_set():
                self._collect_live_tick()
            self.operation_feedback.emit(
                "lock_mode",
                f"Active session LockMode switched to '{self._session_lock_mode}'.",
                False,
            )

    @Slot(str)
    def add_deny_zone(self, raw_path: str) -> None:
        if self._stop_event.is_set():
            return
        with self._exclusive_op("Updating user deny zones…"):
            try:
                session = self._ensure_session()
                receipt = add_user_deny_zone(session, raw_path)
                dz_report = list_user_deny_zones(session)
                self.deny_zones_updated.emit(dz_report)
                self._collect_posture_snapshot(include_env_probe=False)
                action = receipt.get("action", "added")
                norm_path = receipt.get("path", raw_path)
                msg = (
                    f"Added protected user deny zone: {norm_path}"
                    if action == "added"
                    else f"Path is already present in deny_zones.toml: {norm_path}"
                )
                self.operation_feedback.emit("deny_zones", msg, False)
            except GuardConfigError as exc:
                self.operation_feedback.emit("deny_zones", f"[{exc.code}] {exc.message}", True)
            except SysDocEngineError as exc:
                self.operation_feedback.emit("deny_zones", str(exc), True)

    @Slot(str)
    def remove_deny_zone(self, raw_path: str) -> None:
        if self._stop_event.is_set():
            return
        with self._exclusive_op("Updating user deny zones…"):
            try:
                session = self._ensure_session()
                receipt = remove_user_deny_zone(session, raw_path)
                dz_report = list_user_deny_zones(session)
                self.deny_zones_updated.emit(dz_report)
                self._collect_posture_snapshot(include_env_probe=False)
                self.operation_feedback.emit(
                    "deny_zones",
                    f"Removed user deny zone: {receipt.get('path', raw_path)}",
                    False,
                )
            except GuardConfigError as exc:
                self.operation_feedback.emit("deny_zones", f"[{exc.code}] {exc.message}", True)
            except SysDocEngineError as exc:
                self.operation_feedback.emit("deny_zones", str(exc), True)

    # --- Desktop Shortcut Worker Operations ---

    @Slot()
    def refresh_shortcut_status(self) -> None:
        if self._stop_event.is_set():
            return
        try:
            rep = get_shortcut_status()
            self.shortcut_status_updated.emit(rep)
        except ShortcutError as exc:
            self.operation_feedback.emit("shortcut", f"[{exc.code}] {exc.message}", True)

    @Slot()
    def install_desktop_shortcut(self) -> None:
        if self._stop_event.is_set():
            return
        with self._exclusive_op("Creating desktop shortcut…"):
            try:
                rep = install_shortcuts(timeout_seconds=max(self._timeout_seconds, 15.0))
                self.shortcut_status_updated.emit(rep)
                created = ", ".join(rep.get("created_paths", []))
                self.operation_feedback.emit(
                    "shortcut",
                    f"Created user shortcut(s): {created}",
                    False,
                )
            except ShortcutError as exc:
                self.operation_feedback.emit("shortcut", f"[{exc.code}] {exc.message}", True)

    @Slot()
    def remove_desktop_shortcut(self) -> None:
        if self._stop_event.is_set():
            return
        with self._exclusive_op("Removing desktop shortcut…"):
            try:
                rep = remove_shortcuts()
                self.shortcut_status_updated.emit(rep)
                self.operation_feedback.emit(
                    "shortcut",
                    "Removed user-scoped System Doctor shortcut(s).",
                    False,
                )
            except ShortcutError as exc:
                self.operation_feedback.emit("shortcut", f"[{exc.code}] {exc.message}", True)

    # --- Storage Explorer Worker Operations ---

    @Slot(object)
    def scan_storage_tree(self, req: StorageTreeRequest) -> None:
        if self._stop_event.is_set():
            return
        label = (
            "Scanning space & SHA-256 duplicates…"
            if req.find_duplicates
            else "Scanning directory space…"
        )
        data = None
        err_msg: str | None = None
        with self._exclusive_op(label):
            try:
                session = self._ensure_session()
                data = session.get_storage_tree(
                    path=req.path,
                    max_depth=req.max_depth,
                    top_dirs=25,
                    top_files=25,
                    max_entries=200_000,
                    find_duplicates=req.find_duplicates,
                    min_duplicate_bytes=req.min_duplicate_bytes,
                    max_duplicate_groups=50,
                )
            except SysDocEngineError as exc:
                err_msg = str(exc)
        if err_msg is not None:
            self.workflow_error.emit("storage", err_msg)
        elif data is not None:
            self.storage_tree_ready.emit(data)

    # --- Clean Up Worker Operations ---

    @Slot()
    def analyze_temp_junk(self) -> None:
        if self._stop_event.is_set():
            return
        summary: TempJunkAnalysisSummary | None = None
        err_msg: str | None = None
        with self._exclusive_op("Scanning allowlisted temporary & cache roots…"):
            try:
                session = self._ensure_session()
                gs = session.get_guard_status()
                by_cat_roots: dict[str, list[str]] = {}
                by_cat_files: dict[str, int] = {}
                by_cat_bytes: dict[str, int] = {}

                for root in gs.allowlisted_clean_roots:
                    cat = root.category
                    by_cat_roots.setdefault(cat, []).append(root.path)
                    by_cat_files.setdefault(cat, 0)
                    by_cat_bytes.setdefault(cat, 0)
                    if not root.exists:
                        continue
                    rep = session.analyze_storage(
                        path=root.path,
                        max_depth=4,
                        top_n=10,
                        max_entries=100_000,
                    )
                    by_cat_files[cat] += rep.total_files
                    by_cat_bytes[cat] += rep.total_bytes

                cat_items: list[TempCategoryAnalysis] = []
                for cat, roots in by_cat_roots.items():
                    cat_items.append(
                        TempCategoryAnalysis(
                            category=cat,
                            label=_CLEAN_CATEGORY_LABELS.get(cat, cat.replace("_", " ").title()),
                            roots=tuple(roots),
                            total_files=by_cat_files.get(cat, 0),
                            total_bytes=by_cat_bytes.get(cat, 0),
                        )
                    )
                summary = TempJunkAnalysisSummary(
                    total_files=sum(c.total_files for c in cat_items),
                    total_bytes=sum(c.total_bytes for c in cat_items),
                    custom_roots_active=gs.custom_clean_roots_active,
                    categories=tuple(cat_items),
                )
            except SysDocEngineError as exc:
                err_msg = str(exc)
        if err_msg is not None:
            self.workflow_error.emit("cleanup", err_msg)
        elif summary is not None:
            self.temp_junk_analyzed.emit(summary)

    @Slot(str, object)
    def analyze_bloat_profile(self, profile: str, workspace_path: str | None) -> None:
        if self._stop_event.is_set():
            return
        rep = None
        err_msg: str | None = None
        with self._exclusive_op(f"Analyzing developer bloat ({profile})…"):
            try:
                session = self._ensure_session()
                effective_path = None if profile == "dev-caches" else workspace_path
                rep = session.analyze_storage(
                    path=effective_path,
                    max_depth=6,
                    top_n=25,
                    max_entries=200_000,
                    profile=profile,
                )
            except SysDocEngineError as exc:
                err_msg = str(exc)
        if err_msg is not None:
            self.workflow_error.emit("cleanup", err_msg)
        elif rep is not None:
            self.bloat_analyzed.emit(rep)

    @Slot(object)
    def preview_storage_cleanup(self, req: StoragePreviewRequest) -> None:
        if self._stop_event.is_set():
            return
        preview = None
        err_msg: str | None = None
        with self._exclusive_op("Building signed cleanup preview manifest…"):
            try:
                session = self._ensure_session()
                cats = list(req.categories) if req.categories else None
                max_cand = 20_000 if req.profile else 5_000
                preview = session.preview_storage_clean(
                    categories=cats,
                    min_age_seconds=req.min_age_seconds,
                    max_candidates=max_cand,
                    ttl_seconds=300,
                    profile=req.profile,
                    root_path=None if req.profile == "dev-caches" else req.root_path,
                )
            except SysDocEngineError as exc:
                err_msg = str(exc)
        if err_msg is not None:
            self.workflow_error.emit("cleanup", err_msg)
        elif preview is not None:
            self.storage_preview_ready.emit(preview)

    @Slot(str, str)
    def apply_storage_cleanup(self, approval_token: str, manifest_sha256: str) -> None:
        if self._stop_event.is_set():
            return
        applied = None
        err_msg: str | None = None
        with self._exclusive_op("Applying token-gated cleanup & verifying audit log…"):
            try:
                session = self._ensure_session()
                applied = session.apply_storage_clean(
                    approval_token=approval_token,
                    manifest_sha256=manifest_sha256,
                    confirm=True,
                )
                self._collect_posture_snapshot(include_env_probe=False)
            except SysDocEngineError as exc:
                err_msg = str(exc)
        if err_msg is not None:
            self.workflow_error.emit("cleanup", err_msg)
        elif applied is not None:
            self.storage_apply_completed.emit(applied)

    # --- Protection (Rules, YARA-X Scan & .sdq Quarantine) Worker Operations ---

    @Slot()
    def refresh_rules_status(self) -> None:
        if self._stop_event.is_set():
            return
        try:
            session = self._ensure_session()
            rep = get_managed_rules_status(
                engine_bin=self._engine_bin,
                timeout_seconds=self._timeout_seconds,
                client=session,
            )
            self.rules_status_updated.emit(rep)
        except (RulesLifecycleError, SysDocEngineError) as exc:
            self.workflow_error.emit("protection", str(exc))

    @Slot()
    def update_rules_pack(self) -> None:
        if self._stop_event.is_set():
            return
        receipt: dict[str, Any] | None = None
        status: dict[str, Any] | None = None
        err_msg: str | None = None
        with self._exclusive_op("Updating & verifying uvxv/SysDoc-Rules pack…"):
            try:
                session = self._ensure_session()
                receipt = update_managed_rules(
                    engine_bin=self._engine_bin,
                    timeout_seconds=max(self._timeout_seconds, 25.0),
                    client=session,
                )
                status = get_managed_rules_status(
                    engine_bin=self._engine_bin,
                    timeout_seconds=self._timeout_seconds,
                    client=session,
                )
            except (RulesLifecycleError, SysDocEngineError) as exc:
                err_msg = str(exc)
        if err_msg is not None:
            self.workflow_error.emit("protection", err_msg)
        else:
            if status is not None:
                self.rules_status_updated.emit(status)
            if receipt is not None:
                self.rules_update_completed.emit(receipt)

    @Slot(object)
    def run_security_scan_job(self, req: SecurityScanRequest) -> None:
        if self._stop_event.is_set():
            return
        scan_rep = None
        status: dict[str, Any] | None = None
        err_msg: str | None = None
        with self._exclusive_op(f"Running read-only YARA-X & IOC scan ({req.scope})…"):
            try:
                session = self._ensure_session()
                paths_list = list(req.paths) if req.paths else None
                scan_rep, upd_receipt = execute_security_scan(
                    scope=req.scope,
                    paths=paths_list,
                    byor_path=req.byor_path,
                    offline=req.offline,
                    refresh_rules=False,
                    engine_bin=self._engine_bin,
                    timeout_seconds=max(self._timeout_seconds, 30.0),
                    client=session,
                )
                if upd_receipt is not None:
                    with contextlib.suppress(RulesLifecycleError, SysDocEngineError):
                        status = get_managed_rules_status(
                            engine_bin=self._engine_bin,
                            timeout_seconds=self._timeout_seconds,
                            client=session,
                        )
            except (RulesLifecycleError, SysDocEngineError) as exc:
                err_msg = str(exc)
        if err_msg is not None:
            self.workflow_error.emit("protection", err_msg)
        else:
            if status is not None:
                self.rules_status_updated.emit(status)
            if scan_rep is not None:
                self.security_scan_completed.emit(scan_rep)

    @Slot()
    def refresh_quarantine_vault(self) -> None:
        if self._stop_event.is_set():
            return
        try:
            session = self._ensure_session()
            q_list = session.list_quarantine(limit=50)
            self.quarantine_list_updated.emit(q_list)
        except SysDocEngineError as exc:
            self.workflow_error.emit("protection", str(exc))

    @Slot(object)
    def preview_quarantine_op(self, req: QuarantinePreviewRequest) -> None:
        if self._stop_event.is_set():
            return
        preview = None
        err_msg: str | None = None
        with self._exclusive_op(f"Building signed quarantine '{req.action}' preview…"):
            try:
                session = self._ensure_session()
                preview = session.preview_quarantine(
                    action=req.action,
                    path=req.path,
                    finding_id=req.finding_id,
                    expected_sha256=req.expected_sha256,
                    quarantine_id=req.quarantine_id,
                    ttl_seconds=300,
                )
            except SysDocEngineError as exc:
                err_msg = str(exc)
        if err_msg is not None:
            self.workflow_error.emit("protection", err_msg)
        elif preview is not None:
            self.quarantine_preview_ready.emit(preview)

    @Slot(str, str)
    def apply_quarantine_op(self, approval_token: str, manifest_sha256: str) -> None:
        if self._stop_event.is_set():
            return
        applied = None
        q_list: QuarantineListData | None = None
        err_msg: str | None = None
        with self._exclusive_op("Applying token-gated .sdq quarantine mutation…"):
            try:
                session = self._ensure_session()
                applied = session.apply_quarantine(
                    approval_token=approval_token,
                    manifest_sha256=manifest_sha256,
                    confirm=True,
                )
                q_list = session.list_quarantine(limit=50)
                self._collect_posture_snapshot(include_env_probe=False)
            except SysDocEngineError as exc:
                err_msg = str(exc)
        if err_msg is not None:
            self.workflow_error.emit("protection", err_msg)
        else:
            if q_list is not None:
                self.quarantine_list_updated.emit(q_list)
            if applied is not None:
                self.quarantine_apply_completed.emit(applied)

    @Slot()
    def stop_and_shutdown(self) -> None:
        """Stop worker timer, send `session.shutdown`, and exit the worker `QThread` loop."""
        self._stop_event.set()
        if self._timer is not None:
            self._timer.stop()
            self._timer.deleteLater()
            self._timer = None
        self._close_session_gracefully()
        current_thread = self.thread()
        if current_thread is not None:
            current_thread.quit()


class EngineBridgeController(QObject):
    """UI-thread facade owning the background `QThread` and `EngineBridgeWorker`."""

    connection_changed = Signal(object)  # EngineConnectionState
    busy_changed = Signal(bool, str)  # (is_busy, activity_label)
    tick_updated = Signal(object)  # LiveTickSnapshot
    posture_updated = Signal(object)  # SystemPostureSnapshot
    deny_zones_updated = Signal(object)  # dict[str, Any]
    shortcut_status_updated = Signal(object)  # dict[str, Any]
    operation_feedback = Signal(str, str, bool)  # (kind, message, is_error)
    workflow_error = Signal(str, str)  # (domain, message)

    storage_tree_ready = Signal(object)  # StorageTreeData
    temp_junk_analyzed = Signal(object)  # TempJunkAnalysisSummary
    bloat_analyzed = Signal(object)  # StorageAnalyzeData
    storage_preview_ready = Signal(object)  # StoragePreviewData
    storage_apply_completed = Signal(object)  # StorageApplyData

    rules_status_updated = Signal(object)  # dict[str, Any]
    rules_update_completed = Signal(object)  # dict[str, Any]
    security_scan_completed = Signal(object)  # SecurityScanData
    quarantine_list_updated = Signal(object)  # QuarantineListData
    quarantine_preview_ready = Signal(object)  # QuarantinePreviewData
    quarantine_apply_completed = Signal(object)  # QuarantineApplyData

    _sig_refresh = Signal(bool)
    _sig_set_interval = Signal(int)
    _sig_set_filter = Signal(object)
    _sig_set_lock_mode = Signal(str)
    _sig_add_deny_zone = Signal(str)
    _sig_remove_deny_zone = Signal(str)

    _sig_refresh_shortcut = Signal()
    _sig_install_shortcut = Signal()
    _sig_remove_shortcut = Signal()

    _sig_scan_tree = Signal(object)
    _sig_analyze_temp = Signal()
    _sig_analyze_bloat = Signal(str, object)
    _sig_preview_cleanup = Signal(object)
    _sig_apply_cleanup = Signal(str, str)

    _sig_refresh_rules = Signal()
    _sig_update_rules = Signal()
    _sig_run_scan = Signal(object)
    _sig_refresh_quarantine = Signal()
    _sig_preview_quarantine = Signal(object)
    _sig_apply_quarantine = Signal(str, str)

    _sig_shutdown = Signal()

    def __init__(
        self,
        *,
        engine_bin: Path | str | None = None,
        timeout_seconds: float = 15.0,
        poll_interval_ms: int = 2000,
        initial_lock_mode: str | None = None,
        expected_engine_sha256: str | None = None,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._started = False
        self._shut_down = False
        self._is_busy = False
        self._thread = QThread(self)
        self._thread.setObjectName("sysdoc-gui-engine-bridge")
        self._worker = EngineBridgeWorker(
            engine_bin=engine_bin,
            timeout_seconds=timeout_seconds,
            poll_interval_ms=poll_interval_ms,
            initial_lock_mode=initial_lock_mode,
            expected_engine_sha256=expected_engine_sha256,
        )
        self._worker.moveToThread(self._thread)

        qc = Qt.ConnectionType.QueuedConnection
        self._thread.started.connect(self._worker.start_worker)
        self._sig_refresh.connect(self._worker.refresh_now, qc)
        self._sig_set_interval.connect(self._worker.set_poll_interval_ms, qc)
        self._sig_set_filter.connect(self._worker.set_process_filter, qc)
        self._sig_set_lock_mode.connect(self._worker.set_session_lock_mode, qc)
        self._sig_add_deny_zone.connect(self._worker.add_deny_zone, qc)
        self._sig_remove_deny_zone.connect(self._worker.remove_deny_zone, qc)

        self._sig_refresh_shortcut.connect(self._worker.refresh_shortcut_status, qc)
        self._sig_install_shortcut.connect(self._worker.install_desktop_shortcut, qc)
        self._sig_remove_shortcut.connect(self._worker.remove_desktop_shortcut, qc)

        self._sig_scan_tree.connect(self._worker.scan_storage_tree, qc)
        self._sig_analyze_temp.connect(self._worker.analyze_temp_junk, qc)
        self._sig_analyze_bloat.connect(self._worker.analyze_bloat_profile, qc)
        self._sig_preview_cleanup.connect(self._worker.preview_storage_cleanup, qc)
        self._sig_apply_cleanup.connect(self._worker.apply_storage_cleanup, qc)

        self._sig_refresh_rules.connect(self._worker.refresh_rules_status, qc)
        self._sig_update_rules.connect(self._worker.update_rules_pack, qc)
        self._sig_run_scan.connect(self._worker.run_security_scan_job, qc)
        self._sig_refresh_quarantine.connect(self._worker.refresh_quarantine_vault, qc)
        self._sig_preview_quarantine.connect(self._worker.preview_quarantine_op, qc)
        self._sig_apply_quarantine.connect(self._worker.apply_quarantine_op, qc)

        self._sig_shutdown.connect(self._worker.stop_and_shutdown, qc)

        self._worker.connection_changed.connect(self.connection_changed)
        self._worker.busy_changed.connect(self._on_worker_busy_changed)
        self._worker.tick_updated.connect(self.tick_updated)
        self._worker.posture_updated.connect(self.posture_updated)
        self._worker.deny_zones_updated.connect(self.deny_zones_updated)
        self._worker.shortcut_status_updated.connect(self.shortcut_status_updated)
        self._worker.operation_feedback.connect(self.operation_feedback)
        self._worker.workflow_error.connect(self.workflow_error)

        self._worker.storage_tree_ready.connect(self.storage_tree_ready)
        self._worker.temp_junk_analyzed.connect(self.temp_junk_analyzed)
        self._worker.bloat_analyzed.connect(self.bloat_analyzed)
        self._worker.storage_preview_ready.connect(self.storage_preview_ready)
        self._worker.storage_apply_completed.connect(self.storage_apply_completed)

        self._worker.rules_status_updated.connect(self.rules_status_updated)
        self._worker.rules_update_completed.connect(self.rules_update_completed)
        self._worker.security_scan_completed.connect(self.security_scan_completed)
        self._worker.quarantine_list_updated.connect(self.quarantine_list_updated)
        self._worker.quarantine_preview_ready.connect(self.quarantine_preview_ready)
        self._worker.quarantine_apply_completed.connect(self.quarantine_apply_completed)

    def _on_worker_busy_changed(self, busy: bool, label: str) -> None:
        self._is_busy = busy
        self.busy_changed.emit(busy, label)

    @property
    def is_running(self) -> bool:
        return self._thread.isRunning() and not self._shut_down

    @property
    def is_busy(self) -> bool:
        return self._is_busy

    def start(self) -> None:
        if self._started or self._shut_down:
            return
        self._started = True
        self._thread.start()

    def request_refresh(self, *, include_env_probe: bool = False) -> None:
        if not self._shut_down and not self._is_busy:
            self._sig_refresh.emit(include_env_probe)

    def set_poll_interval_ms(self, interval_ms: int) -> None:
        if not self._shut_down:
            self._sig_set_interval.emit(int(interval_ms))

    def set_process_filter(self, proc_filter: ProcessQueryFilter) -> None:
        if not self._shut_down:
            self._sig_set_filter.emit(proc_filter)

    def set_session_lock_mode(self, mode: str) -> None:
        if not self._shut_down:
            self._sig_set_lock_mode.emit(mode)

    def add_deny_zone(self, raw_path: str) -> None:
        if not self._shut_down:
            self._sig_add_deny_zone.emit(raw_path)

    def remove_deny_zone(self, raw_path: str) -> None:
        if not self._shut_down:
            self._sig_remove_deny_zone.emit(raw_path)

    def refresh_shortcut_status(self) -> None:
        if not self._shut_down:
            self._sig_refresh_shortcut.emit()

    def install_desktop_shortcut(self) -> None:
        if not self._shut_down and not self._is_busy:
            self._sig_install_shortcut.emit()

    def remove_desktop_shortcut(self) -> None:
        if not self._shut_down and not self._is_busy:
            self._sig_remove_shortcut.emit()

    def scan_storage_tree(
        self,
        path: str | None = None,
        *,
        max_depth: int = 4,
        find_duplicates: bool = False,
        min_duplicate_bytes: int = 1024,
    ) -> None:
        if not self._shut_down and not self._is_busy:
            self._sig_scan_tree.emit(
                StorageTreeRequest(
                    path=path,
                    max_depth=max_depth,
                    find_duplicates=find_duplicates,
                    min_duplicate_bytes=min_duplicate_bytes,
                )
            )

    def analyze_temp_junk(self) -> None:
        if not self._shut_down and not self._is_busy:
            self._sig_analyze_temp.emit()

    def analyze_bloat_profile(self, profile: str, workspace_path: str | None = None) -> None:
        if not self._shut_down and not self._is_busy:
            self._sig_analyze_bloat.emit(profile, workspace_path)

    def preview_storage_cleanup(
        self,
        *,
        categories: list[str] | None = None,
        min_age_seconds: int = 3600,
        profile: str | None = None,
        root_path: str | None = None,
    ) -> None:
        if not self._shut_down and not self._is_busy:
            self._sig_preview_cleanup.emit(
                StoragePreviewRequest(
                    categories=tuple(categories) if categories else None,
                    min_age_seconds=min_age_seconds,
                    profile=profile,
                    root_path=root_path,
                )
            )

    def apply_storage_cleanup(self, approval_token: str, manifest_sha256: str) -> None:
        if not self._shut_down:
            self._sig_apply_cleanup.emit(approval_token, manifest_sha256)

    def refresh_rules_status(self) -> None:
        if not self._shut_down:
            self._sig_refresh_rules.emit()

    def update_rules_pack(self) -> None:
        if not self._shut_down and not self._is_busy:
            self._sig_update_rules.emit()

    def run_security_scan(
        self,
        *,
        scope: str = "startup_targets",
        paths: list[str] | None = None,
        byor_path: str | None = None,
        offline: bool = False,
    ) -> None:
        if not self._shut_down and not self._is_busy:
            self._sig_run_scan.emit(
                SecurityScanRequest(
                    scope=scope,
                    paths=tuple(paths) if paths else None,
                    byor_path=byor_path,
                    offline=offline,
                )
            )

    def refresh_quarantine_vault(self) -> None:
        if not self._shut_down:
            self._sig_refresh_quarantine.emit()

    def preview_quarantine(
        self,
        *,
        action: str,
        path: str | None = None,
        finding_id: str | None = None,
        expected_sha256: str | None = None,
        quarantine_id: str | None = None,
    ) -> None:
        if not self._shut_down and not self._is_busy:
            self._sig_preview_quarantine.emit(
                QuarantinePreviewRequest(
                    action=action,
                    path=path,
                    finding_id=finding_id,
                    expected_sha256=expected_sha256,
                    quarantine_id=quarantine_id,
                )
            )

    def apply_quarantine(self, approval_token: str, manifest_sha256: str) -> None:
        if not self._shut_down:
            self._sig_apply_quarantine.emit(approval_token, manifest_sha256)

    @Slot()
    def shutdown(self) -> None:
        """Stop worker timer, send `session.shutdown`, and join `QThread` with bounded fallback."""
        if self._shut_down:
            return
        self._shut_down = True
        self._worker.signal_stop()

        if self._thread.isRunning():
            self._sig_shutdown.emit()
            if not self._thread.wait(3000):
                self._worker.force_abort_session()
                self._thread.quit()
                self._thread.wait(1500)
        else:
            self._worker.force_abort_session()

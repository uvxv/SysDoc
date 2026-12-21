"""Typed Protocol v1 models and additive-field-tolerant deserializers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

PROTOCOL_VERSION = 1

ResponseStatus = Literal["success", "error"]


@dataclass(frozen=True)
class AvailabilityNote:
    field: str
    reason: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> AvailabilityNote:
        return cls(
            field=str(raw["field"]),
            reason=str(raw["reason"]),
        )


@dataclass(frozen=True)
class PlatformDescriptor:
    os: str
    arch: str
    family: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> PlatformDescriptor:
        return cls(
            os=str(raw["os"]),
            arch=str(raw["arch"]),
            family=str(raw["family"]),
        )


@dataclass(frozen=True)
class FeatureFlags:
    system_info: bool
    system_processes: bool
    serve_mode: bool
    guard_foundation: bool = False
    storage_analyze: bool = False
    storage_clean: bool = False
    audit_chain: bool = False
    startup_inspection: bool = False
    startup_management: bool = False
    hardware_telemetry: bool = False
    storage_tree: bool = False
    network_visibility: bool = False
    logs_inspection: bool = False
    user_deny_zones: bool = False
    dev_bloat_cleanup: bool = False
    tuning_management: bool = False
    inventory_inspection: bool = False
    security_posture: bool = False
    yara_scan: bool = False
    quarantine_management: bool = False

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> FeatureFlags:
        return cls(
            system_info=bool(raw["system_info"]),
            system_processes=bool(raw["system_processes"]),
            serve_mode=bool(raw["serve_mode"]),
            guard_foundation=bool(raw.get("guard_foundation", False)),
            storage_analyze=bool(raw.get("storage_analyze", False)),
            storage_clean=bool(raw.get("storage_clean", False)),
            audit_chain=bool(raw.get("audit_chain", False)),
            startup_inspection=bool(raw.get("startup_inspection", False)),
            startup_management=bool(raw.get("startup_management", False)),
            hardware_telemetry=bool(raw.get("hardware_telemetry", False)),
            storage_tree=bool(raw.get("storage_tree", False)),
            network_visibility=bool(raw.get("network_visibility", False)),
            logs_inspection=bool(raw.get("logs_inspection", False)),
            user_deny_zones=bool(raw.get("user_deny_zones", False)),
            dev_bloat_cleanup=bool(raw.get("dev_bloat_cleanup", False)),
            tuning_management=bool(raw.get("tuning_management", False)),
            inventory_inspection=bool(raw.get("inventory_inspection", False)),
            security_posture=bool(raw.get("security_posture", False)),
            yara_scan=bool(raw.get("yara_scan", False)),
            quarantine_management=bool(raw.get("quarantine_management", False)),
        )


@dataclass(frozen=True)
class CapabilitiesData:
    engine_name: str
    engine_version: str
    protocol_version: int
    supported_protocol_versions: list[int]
    platform: PlatformDescriptor
    execution_modes: list[str]
    supported_commands: list[str]
    feature_flags: FeatureFlags
    requires_elevation: bool

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CapabilitiesData:
        return cls(
            engine_name=str(raw["engine_name"]),
            engine_version=str(raw["engine_version"]),
            protocol_version=int(raw["protocol_version"]),
            supported_protocol_versions=[int(v) for v in raw["supported_protocol_versions"]],
            platform=PlatformDescriptor.from_dict(raw["platform"]),
            execution_modes=[str(m) for m in raw["execution_modes"]],
            supported_commands=[str(c) for c in raw["supported_commands"]],
            feature_flags=FeatureFlags.from_dict(raw["feature_flags"]),
            requires_elevation=bool(raw["requires_elevation"]),
        )


@dataclass(frozen=True)
class EnvironmentHints:
    is_wsl: bool | None
    is_container: bool | None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> EnvironmentHints:
        return cls(
            is_wsl=raw.get("is_wsl"),
            is_container=raw.get("is_container"),
        )


@dataclass(frozen=True)
class OsSummary:
    name: str | None
    os_version: str | None
    long_os_version: str | None
    kernel_version: str | None
    hostname: str | None
    arch: str
    uptime_seconds: int
    boot_time_epoch_seconds: int
    environment: EnvironmentHints

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> OsSummary:
        return cls(
            name=raw.get("name"),
            os_version=raw.get("os_version"),
            long_os_version=raw.get("long_os_version"),
            kernel_version=raw.get("kernel_version"),
            hostname=raw.get("hostname"),
            arch=str(raw["arch"]),
            uptime_seconds=int(raw["uptime_seconds"]),
            boot_time_epoch_seconds=int(raw["boot_time_epoch_seconds"]),
            environment=EnvironmentHints.from_dict(raw["environment"]),
        )


@dataclass(frozen=True)
class LoadAverage:
    one_min: float
    five_min: float
    fifteen_min: float

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> LoadAverage:
        return cls(
            one_min=float(raw["one_min"]),
            five_min=float(raw["five_min"]),
            fifteen_min=float(raw["fifteen_min"]),
        )


@dataclass(frozen=True)
class CpuSummary:
    brand: str | None
    vendor_id: str | None
    physical_core_count: int | None
    logical_core_count: int
    frequency_mhz: int | None
    global_usage_percent: float | None
    load_average: LoadAverage | None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CpuSummary:
        load_raw = raw.get("load_average")
        return cls(
            brand=raw.get("brand"),
            vendor_id=raw.get("vendor_id"),
            physical_core_count=raw.get("physical_core_count"),
            logical_core_count=int(raw["logical_core_count"]),
            frequency_mhz=raw.get("frequency_mhz"),
            global_usage_percent=raw.get("global_usage_percent"),
            load_average=LoadAverage.from_dict(load_raw) if isinstance(load_raw, dict) else None,
        )


@dataclass(frozen=True)
class MemorySummary:
    total_bytes: int
    available_bytes: int | None
    used_bytes: int
    usage_percent: float | None
    total_swap_bytes: int
    used_swap_bytes: int

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> MemorySummary:
        return cls(
            total_bytes=int(raw["total_bytes"]),
            available_bytes=raw.get("available_bytes"),
            used_bytes=int(raw["used_bytes"]),
            usage_percent=raw.get("usage_percent"),
            total_swap_bytes=int(raw["total_swap_bytes"]),
            used_swap_bytes=int(raw["used_swap_bytes"]),
        )


@dataclass(frozen=True)
class DiskSummary:
    name: str
    mount_point: str
    file_system: str | None
    kind: str
    is_removable: bool
    is_read_only: bool
    total_bytes: int
    available_bytes: int
    used_bytes: int
    usage_percent: float | None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> DiskSummary:
        return cls(
            name=str(raw["name"]),
            mount_point=str(raw["mount_point"]),
            file_system=raw.get("file_system"),
            kind=str(raw["kind"]),
            is_removable=bool(raw["is_removable"]),
            is_read_only=bool(raw["is_read_only"]),
            total_bytes=int(raw["total_bytes"]),
            available_bytes=int(raw["available_bytes"]),
            used_bytes=int(raw["used_bytes"]),
            usage_percent=raw.get("usage_percent"),
        )


@dataclass(frozen=True)
class SystemInfoData:
    os: OsSummary
    cpu: CpuSummary
    memory: MemorySummary
    disks: list[DiskSummary]
    availability: list[AvailabilityNote]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SystemInfoData:
        return cls(
            os=OsSummary.from_dict(raw["os"]),
            cpu=CpuSummary.from_dict(raw["cpu"]),
            memory=MemorySummary.from_dict(raw["memory"]),
            disks=[DiskSummary.from_dict(d) for d in raw.get("disks", [])],
            availability=[AvailabilityNote.from_dict(n) for n in raw.get("availability", [])],
        )


@dataclass(frozen=True)
class ProcessSummary:
    pid: int
    parent_pid: int | None
    name: str
    status: str
    cpu_usage_percent: float | None
    memory_rss_bytes: int
    memory_virtual_bytes: int
    run_time_seconds: int
    start_time_epoch_seconds: int | None
    exe_path: str | None
    cwd: str | None
    user_id: str | None
    disk_read_bytes: int | None
    disk_written_bytes: int | None
    access_restricted: bool

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ProcessSummary:
        return cls(
            pid=int(raw["pid"]),
            parent_pid=raw.get("parent_pid"),
            name=str(raw["name"]),
            status=str(raw["status"]),
            cpu_usage_percent=raw.get("cpu_usage_percent"),
            memory_rss_bytes=int(raw["memory_rss_bytes"]),
            memory_virtual_bytes=int(raw["memory_virtual_bytes"]),
            run_time_seconds=int(raw["run_time_seconds"]),
            start_time_epoch_seconds=raw.get("start_time_epoch_seconds"),
            exe_path=raw.get("exe_path"),
            cwd=raw.get("cwd"),
            user_id=raw.get("user_id"),
            disk_read_bytes=raw.get("disk_read_bytes"),
            disk_written_bytes=raw.get("disk_written_bytes"),
            access_restricted=bool(raw["access_restricted"]),
        )


@dataclass(frozen=True)
class SystemProcessesData:
    total_process_count: int
    returned_process_count: int
    processes: list[ProcessSummary]
    availability: list[AvailabilityNote]
    matched_process_count: int = 0

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SystemProcessesData:
        returned = int(raw["returned_process_count"])
        matched = int(raw.get("matched_process_count", returned))
        return cls(
            total_process_count=int(raw["total_process_count"]),
            returned_process_count=returned,
            processes=[ProcessSummary.from_dict(p) for p in raw.get("processes", [])],
            availability=[AvailabilityNote.from_dict(n) for n in raw.get("availability", [])],
            matched_process_count=matched,
        )


# --- Phase 2 Guard, Audit & Storage Models ---


@dataclass(frozen=True)
class KeyStoreStatusData:
    backend: str
    key_path: str | None
    key_present: bool
    permissions_valid: bool
    detail: str | None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> KeyStoreStatusData:
        return cls(
            backend=str(raw["backend"]),
            key_path=raw.get("key_path"),
            key_present=bool(raw["key_present"]),
            permissions_valid=bool(raw["permissions_valid"]),
            detail=raw.get("detail"),
        )


@dataclass(frozen=True)
class AuditLogSummaryData:
    path: str
    exists: bool
    chain_valid: bool
    entry_count: int
    last_sequence: int | None
    failure_reason: str | None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> AuditLogSummaryData:
        return cls(
            path=str(raw["path"]),
            exists=bool(raw["exists"]),
            chain_valid=bool(raw["chain_valid"]),
            entry_count=int(raw["entry_count"]),
            last_sequence=raw.get("last_sequence"),
            failure_reason=raw.get("failure_reason"),
        )


@dataclass(frozen=True)
class DenyZonesSummaryData:
    system_roots: list[str]
    protected_user_dirs: list[str]
    protected_patterns: list[str]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> DenyZonesSummaryData:
        return cls(
            system_roots=[str(s) for s in raw.get("system_roots", [])],
            protected_user_dirs=[str(s) for s in raw.get("protected_user_dirs", [])],
            protected_patterns=[str(s) for s in raw.get("protected_patterns", [])],
        )


@dataclass(frozen=True)
class CleanRootEntryData:
    category: str
    path: str
    exists: bool

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CleanRootEntryData:
        return cls(
            category=str(raw["category"]),
            path=str(raw["path"]),
            exists=bool(raw["exists"]),
        )


@dataclass(frozen=True)
class GuardStatusData:
    lock_mode: str
    lock_mode_source: str
    config_valid: bool
    config_error: str | None
    mutations_permitted: bool
    custom_clean_roots_active: bool
    custom_clean_roots_error: str | None
    data_dir: str
    keystore: KeyStoreStatusData
    audit_log: AuditLogSummaryData
    deny_zones: DenyZonesSummaryData
    allowlisted_clean_roots: list[CleanRootEntryData]
    user_deny_zones: list[str] = field(default_factory=list)
    user_deny_zones_file: str = ""
    user_deny_zones_status: str = "none"
    user_deny_zones_error: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> GuardStatusData:
        err_raw = raw.get("user_deny_zones_error")
        return cls(
            lock_mode=str(raw["lock_mode"]),
            lock_mode_source=str(raw["lock_mode_source"]),
            config_valid=bool(raw["config_valid"]),
            config_error=raw.get("config_error"),
            mutations_permitted=bool(raw["mutations_permitted"]),
            custom_clean_roots_active=bool(raw["custom_clean_roots_active"]),
            custom_clean_roots_error=raw.get("custom_clean_roots_error"),
            data_dir=str(raw["data_dir"]),
            keystore=KeyStoreStatusData.from_dict(raw["keystore"]),
            audit_log=AuditLogSummaryData.from_dict(raw["audit_log"]),
            deny_zones=DenyZonesSummaryData.from_dict(raw["deny_zones"]),
            allowlisted_clean_roots=[
                CleanRootEntryData.from_dict(item)
                for item in raw.get("allowlisted_clean_roots", [])
            ],
            user_deny_zones=[str(p) for p in raw.get("user_deny_zones", [])],
            user_deny_zones_file=str(raw.get("user_deny_zones_file", "")),
            user_deny_zones_status=str(raw.get("user_deny_zones_status", "none")),
            user_deny_zones_error=str(err_raw) if err_raw is not None else None,
        )


@dataclass(frozen=True)
class AuditVerifyData:
    audit_path: str
    file_exists: bool
    valid: bool
    entries_checked: int
    last_sequence: int | None
    last_hash: str | None
    first_invalid_sequence: int | None
    failure_reason: str | None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> AuditVerifyData:
        return cls(
            audit_path=str(raw["audit_path"]),
            file_exists=bool(raw["file_exists"]),
            valid=bool(raw["valid"]),
            entries_checked=int(raw["entries_checked"]),
            last_sequence=raw.get("last_sequence"),
            last_hash=raw.get("last_hash"),
            first_invalid_sequence=raw.get("first_invalid_sequence"),
            failure_reason=raw.get("failure_reason"),
        )


@dataclass(frozen=True)
class AuditEntryData:
    schema_version: int
    sequence: int
    entry_id: str
    timestamp_epoch_ms: int
    request_id: str
    operation: str
    lock_mode: str
    custom_clean_roots_active: bool
    token_id: str | None
    manifest_sha256: str | None
    targets_attempted: int
    targets_deleted: int
    targets_skipped: int
    bytes_reclaimed: int
    status: str
    prev_hash: str
    entry_hash: str
    target_id: str | None = None
    backup_id: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> AuditEntryData:
        return cls(
            schema_version=int(raw["schema_version"]),
            sequence=int(raw["sequence"]),
            entry_id=str(raw["entry_id"]),
            timestamp_epoch_ms=int(raw["timestamp_epoch_ms"]),
            request_id=str(raw["request_id"]),
            operation=str(raw["operation"]),
            lock_mode=str(raw["lock_mode"]),
            custom_clean_roots_active=bool(raw["custom_clean_roots_active"]),
            token_id=raw.get("token_id"),
            manifest_sha256=raw.get("manifest_sha256"),
            targets_attempted=int(raw["targets_attempted"]),
            targets_deleted=int(raw["targets_deleted"]),
            targets_skipped=int(raw["targets_skipped"]),
            bytes_reclaimed=int(raw["bytes_reclaimed"]),
            status=str(raw["status"]),
            prev_hash=str(raw["prev_hash"]),
            entry_hash=str(raw["entry_hash"]),
            target_id=raw.get("target_id"),
            backup_id=raw.get("backup_id"),
        )


@dataclass(frozen=True)
class AuditListData:
    audit_path: str
    total_entries: int
    returned_entries: int
    entries: list[AuditEntryData]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> AuditListData:
        return cls(
            audit_path=str(raw["audit_path"]),
            total_entries=int(raw["total_entries"]),
            returned_entries=int(raw["returned_entries"]),
            entries=[AuditEntryData.from_dict(e) for e in raw.get("entries", [])],
        )


@dataclass(frozen=True)
class DirectoryUsageData:
    path: str
    size_bytes: int
    file_count: int

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> DirectoryUsageData:
        return cls(
            path=str(raw["path"]),
            size_bytes=int(raw["size_bytes"]),
            file_count=int(raw["file_count"]),
        )


@dataclass(frozen=True)
class FileUsageData:
    path: str
    size_bytes: int

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> FileUsageData:
        return cls(
            path=str(raw["path"]),
            size_bytes=int(raw["size_bytes"]),
        )


@dataclass(frozen=True)
class BloatArtifactData:
    path: str
    category: str
    artifact_kind: str
    verification_marker: str | None
    size_bytes: int
    file_count: int

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> BloatArtifactData:
        marker = raw.get("verification_marker")
        return cls(
            path=str(raw["path"]),
            category=str(raw["category"]),
            artifact_kind=str(raw["artifact_kind"]),
            verification_marker=str(marker) if marker is not None else None,
            size_bytes=int(raw["size_bytes"]),
            file_count=int(raw["file_count"]),
        )


@dataclass(frozen=True)
class StorageAnalyzeData:
    root_path: str
    total_bytes: int
    total_files: int
    total_directories: int
    total_symlinks_skipped: int
    permission_denied_count: int
    other_error_count: int
    truncated: bool
    truncation_reasons: list[str]
    largest_directories: list[DirectoryUsageData]
    largest_files: list[FileUsageData]
    profile: str | None = None
    matched_artifacts: list[BloatArtifactData] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> StorageAnalyzeData:
        prof = raw.get("profile")
        return cls(
            root_path=str(raw["root_path"]),
            total_bytes=int(raw["total_bytes"]),
            total_files=int(raw["total_files"]),
            total_directories=int(raw["total_directories"]),
            total_symlinks_skipped=int(raw["total_symlinks_skipped"]),
            permission_denied_count=int(raw["permission_denied_count"]),
            other_error_count=int(raw["other_error_count"]),
            truncated=bool(raw["truncated"]),
            truncation_reasons=[str(r) for r in raw.get("truncation_reasons", [])],
            largest_directories=[
                DirectoryUsageData.from_dict(d) for d in raw.get("largest_directories", [])
            ],
            largest_files=[FileUsageData.from_dict(f) for f in raw.get("largest_files", [])],
            profile=str(prof) if prof is not None else None,
            matched_artifacts=[
                BloatArtifactData.from_dict(a) for a in raw.get("matched_artifacts", [])
            ],
        )


@dataclass(frozen=True)
class CategoryPreviewData:
    category: str
    candidate_count: int
    estimated_reclaimable_bytes: int

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CategoryPreviewData:
        return cls(
            category=str(raw["category"]),
            candidate_count=int(raw["candidate_count"]),
            estimated_reclaimable_bytes=int(raw["estimated_reclaimable_bytes"]),
        )


@dataclass(frozen=True)
class SkippedPreviewData:
    total_skipped: int
    permission_denied: int
    symlink_skipped: int
    in_use_or_recent: int
    deny_zone: int

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SkippedPreviewData:
        return cls(
            total_skipped=int(raw["total_skipped"]),
            permission_denied=int(raw["permission_denied"]),
            symlink_skipped=int(raw["symlink_skipped"]),
            in_use_or_recent=int(raw["in_use_or_recent"]),
            deny_zone=int(raw["deny_zone"]),
        )


@dataclass(frozen=True)
class PreviewCandidateData:
    path: str
    allowlist_root: str
    category: str
    kind: str
    size_bytes: int
    modified_epoch_ms: int
    reason: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> PreviewCandidateData:
        return cls(
            path=str(raw["path"]),
            allowlist_root=str(raw["allowlist_root"]),
            category=str(raw["category"]),
            kind=str(raw["kind"]),
            size_bytes=int(raw["size_bytes"]),
            modified_epoch_ms=int(raw["modified_epoch_ms"]),
            reason=str(raw["reason"]),
        )


@dataclass(frozen=True)
class StoragePreviewData:
    lock_mode: str
    lock_mode_allows_apply: bool
    custom_clean_roots_active: bool
    total_candidates: int
    estimated_reclaimable_bytes: int
    truncated: bool
    categories: list[CategoryPreviewData]
    candidates: list[PreviewCandidateData]
    skipped: SkippedPreviewData
    approval_token: str
    token_id: str
    manifest_sha256: str
    issued_at_epoch_ms: int
    expires_at_epoch_ms: int
    profile: str | None = None
    workspace_root: str | None = None
    matched_artifacts: list[BloatArtifactData] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> StoragePreviewData:
        prof = raw.get("profile")
        ws_root = raw.get("workspace_root")
        return cls(
            lock_mode=str(raw["lock_mode"]),
            lock_mode_allows_apply=bool(raw["lock_mode_allows_apply"]),
            custom_clean_roots_active=bool(raw["custom_clean_roots_active"]),
            total_candidates=int(raw["total_candidates"]),
            estimated_reclaimable_bytes=int(raw["estimated_reclaimable_bytes"]),
            truncated=bool(raw["truncated"]),
            categories=[CategoryPreviewData.from_dict(c) for c in raw.get("categories", [])],
            candidates=[PreviewCandidateData.from_dict(c) for c in raw.get("candidates", [])],
            skipped=SkippedPreviewData.from_dict(raw["skipped"]),
            approval_token=str(raw["approval_token"]),
            token_id=str(raw["token_id"]),
            manifest_sha256=str(raw["manifest_sha256"]),
            issued_at_epoch_ms=int(raw["issued_at_epoch_ms"]),
            expires_at_epoch_ms=int(raw["expires_at_epoch_ms"]),
            profile=str(prof) if prof is not None else None,
            workspace_root=str(ws_root) if ws_root is not None else None,
            matched_artifacts=[
                BloatArtifactData.from_dict(a) for a in raw.get("matched_artifacts", [])
            ],
        )


@dataclass(frozen=True)
class SkippedApplyItemData:
    path: str
    reason: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SkippedApplyItemData:
        return cls(
            path=str(raw["path"]),
            reason=str(raw["reason"]),
        )


@dataclass(frozen=True)
class StorageApplyData:
    lock_mode: str
    custom_clean_roots_active: bool
    token_id: str
    manifest_sha256: str
    status: str
    targets_attempted: int
    targets_deleted: int
    targets_skipped: int
    bytes_reclaimed: int
    post_check_verified: bool
    skipped_items: list[SkippedApplyItemData]
    audit_sequence: int
    audit_entry_hash: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> StorageApplyData:
        return cls(
            lock_mode=str(raw["lock_mode"]),
            custom_clean_roots_active=bool(raw["custom_clean_roots_active"]),
            token_id=str(raw["token_id"]),
            manifest_sha256=str(raw["manifest_sha256"]),
            status=str(raw["status"]),
            targets_attempted=int(raw["targets_attempted"]),
            targets_deleted=int(raw["targets_deleted"]),
            targets_skipped=int(raw["targets_skipped"]),
            bytes_reclaimed=int(raw["bytes_reclaimed"]),
            post_check_verified=bool(raw["post_check_verified"]),
            skipped_items=[SkippedApplyItemData.from_dict(s) for s in raw.get("skipped_items", [])],
            audit_sequence=int(raw["audit_sequence"]),
            audit_entry_hash=str(raw["audit_entry_hash"]),
        )


# --- Phase 3 Session & Startup Models ---


@dataclass(frozen=True)
class SessionShutdownData:
    shutting_down: bool

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SessionShutdownData:
        return cls(shutting_down=bool(raw["shutting_down"]))


@dataclass(frozen=True)
class StartupEntryData:
    entry_id: str
    name: str
    scope: str
    kind: str
    state: str
    command: str | None
    location: str
    modifiable: bool
    unmodifiable_reason: str | None
    source_description: str
    effect_summary: str
    content_sha256: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> StartupEntryData:
        return cls(
            entry_id=str(raw["entry_id"]),
            name=str(raw["name"]),
            scope=str(raw["scope"]),
            kind=str(raw["kind"]),
            state=str(raw["state"]),
            command=raw.get("command"),
            location=str(raw["location"]),
            modifiable=bool(raw["modifiable"]),
            unmodifiable_reason=raw.get("unmodifiable_reason"),
            source_description=str(raw["source_description"]),
            effect_summary=str(raw["effect_summary"]),
            content_sha256=str(raw["content_sha256"]),
        )


@dataclass(frozen=True)
class StartupListData:
    sandbox_active: bool
    total_count: int
    returned_count: int
    modifiable_count: int
    entries: list[StartupEntryData]
    availability_notes: list[AvailabilityNote]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> StartupListData:
        return cls(
            sandbox_active=bool(raw["sandbox_active"]),
            total_count=int(raw["total_count"]),
            returned_count=int(raw["returned_count"]),
            modifiable_count=int(raw["modifiable_count"]),
            entries=[StartupEntryData.from_dict(e) for e in raw.get("entries", [])],
            availability_notes=[
                AvailabilityNote.from_dict(n) for n in raw.get("availability_notes", [])
            ],
        )


@dataclass(frozen=True)
class StartupPreviewData:
    action: str
    lock_mode: str
    lock_mode_allows_apply: bool
    sandbox_active: bool
    entry_id: str
    name: str
    scope: str
    kind: str
    location: str
    current_state: str | None
    proposed_state: str
    backup_id: str | None
    will_create_backup: bool
    diff_summary: str
    approval_token: str
    token_id: str
    manifest_sha256: str
    issued_at_epoch_ms: int
    expires_at_epoch_ms: int

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> StartupPreviewData:
        return cls(
            action=str(raw["action"]),
            lock_mode=str(raw["lock_mode"]),
            lock_mode_allows_apply=bool(raw["lock_mode_allows_apply"]),
            sandbox_active=bool(raw["sandbox_active"]),
            entry_id=str(raw["entry_id"]),
            name=str(raw["name"]),
            scope=str(raw["scope"]),
            kind=str(raw["kind"]),
            location=str(raw["location"]),
            current_state=raw.get("current_state"),
            proposed_state=str(raw["proposed_state"]),
            backup_id=raw.get("backup_id"),
            will_create_backup=bool(raw["will_create_backup"]),
            diff_summary=str(raw["diff_summary"]),
            approval_token=str(raw["approval_token"]),
            token_id=str(raw["token_id"]),
            manifest_sha256=str(raw["manifest_sha256"]),
            issued_at_epoch_ms=int(raw["issued_at_epoch_ms"]),
            expires_at_epoch_ms=int(raw["expires_at_epoch_ms"]),
        )


@dataclass(frozen=True)
class StartupApplyData:
    action: str
    lock_mode: str
    sandbox_active: bool
    token_id: str
    manifest_sha256: str
    entry_id: str
    name: str
    location: str
    previous_state: str | None
    resulting_state: str
    backup_id: str
    backup_path: str
    backup_verified: bool
    post_check_verified: bool
    status: str
    audit_sequence: int
    audit_entry_hash: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> StartupApplyData:
        return cls(
            action=str(raw["action"]),
            lock_mode=str(raw["lock_mode"]),
            sandbox_active=bool(raw["sandbox_active"]),
            token_id=str(raw["token_id"]),
            manifest_sha256=str(raw["manifest_sha256"]),
            entry_id=str(raw["entry_id"]),
            name=str(raw["name"]),
            location=str(raw["location"]),
            previous_state=raw.get("previous_state"),
            resulting_state=str(raw["resulting_state"]),
            backup_id=str(raw["backup_id"]),
            backup_path=str(raw["backup_path"]),
            backup_verified=bool(raw["backup_verified"]),
            post_check_verified=bool(raw["post_check_verified"]),
            status=str(raw["status"]),
            audit_sequence=int(raw["audit_sequence"]),
            audit_entry_hash=str(raw["audit_entry_hash"]),
        )


@dataclass(frozen=True)
class StartupBackupItemData:
    backup_id: str
    created_epoch_ms: int
    entry_id: str
    name: str
    scope: str
    kind: str
    location: str
    original_state: str
    payload_sha256: str
    snapshot_hmac_sha256: str
    checksum_valid: bool
    corrupt_reason: str | None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> StartupBackupItemData:
        return cls(
            backup_id=str(raw["backup_id"]),
            created_epoch_ms=int(raw["created_epoch_ms"]),
            entry_id=str(raw["entry_id"]),
            name=str(raw["name"]),
            scope=str(raw["scope"]),
            kind=str(raw["kind"]),
            location=str(raw["location"]),
            original_state=str(raw["original_state"]),
            payload_sha256=str(raw["payload_sha256"]),
            snapshot_hmac_sha256=str(raw.get("snapshot_hmac_sha256", "")),
            checksum_valid=bool(raw["checksum_valid"]),
            corrupt_reason=raw.get("corrupt_reason"),
        )


@dataclass(frozen=True)
class StartupBackupsData:
    backups_dir: str
    total_backups: int
    returned_backups: int
    backups: list[StartupBackupItemData]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> StartupBackupsData:
        return cls(
            backups_dir=str(raw["backups_dir"]),
            total_backups=int(raw["total_backups"]),
            returned_backups=int(raw["returned_backups"]),
            backups=[StartupBackupItemData.from_dict(b) for b in raw.get("backups", [])],
        )


# --- Phase 5A Hardware Telemetry, Disk Tree & Network Visibility Models ---


@dataclass(frozen=True)
class HardwareCpuInventoryData:
    brand: str | None
    vendor_id: str | None
    arch: str
    physical_core_count: int | None
    logical_core_count: int
    base_frequency_mhz: int | None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> HardwareCpuInventoryData:
        phys = raw.get("physical_core_count")
        freq = raw.get("base_frequency_mhz")
        return cls(
            brand=raw.get("brand"),
            vendor_id=raw.get("vendor_id"),
            arch=str(raw["arch"]),
            physical_core_count=int(phys) if phys is not None else None,
            logical_core_count=int(raw["logical_core_count"]),
            base_frequency_mhz=int(freq) if freq is not None else None,
        )


@dataclass(frozen=True)
class HardwareMemoryInventoryData:
    total_bytes: int
    total_swap_bytes: int
    populated_slots: int | None = None
    total_slots: int | None = None
    memory_type: str | None = None
    speed_mts: int | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> HardwareMemoryInventoryData:
        pop = raw.get("populated_slots")
        tot = raw.get("total_slots")
        spd = raw.get("speed_mts")
        return cls(
            total_bytes=int(raw["total_bytes"]),
            total_swap_bytes=int(raw.get("total_swap_bytes", 0)),
            populated_slots=int(pop) if pop is not None else None,
            total_slots=int(tot) if tot is not None else None,
            memory_type=raw.get("memory_type"),
            speed_mts=int(spd) if spd is not None else None,
        )


@dataclass(frozen=True)
class HardwareBoardInventoryData:
    system_vendor: str | None = None
    product_name: str | None = None
    product_version: str | None = None
    board_vendor: str | None = None
    board_name: str | None = None
    board_version: str | None = None
    bios_version: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> HardwareBoardInventoryData:
        return cls(
            system_vendor=raw.get("system_vendor"),
            product_name=raw.get("product_name"),
            product_version=raw.get("product_version"),
            board_vendor=raw.get("board_vendor"),
            board_name=raw.get("board_name"),
            board_version=raw.get("board_version"),
            bios_version=raw.get("bios_version"),
        )


@dataclass(frozen=True)
class HardwareGpuEntryData:
    name: str
    vendor: str | None
    pci_address: str | None
    vram_bytes: int | None
    driver_version: str | None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> HardwareGpuEntryData:
        vram = raw.get("vram_bytes")
        return cls(
            name=str(raw["name"]),
            vendor=raw.get("vendor"),
            pci_address=raw.get("pci_address"),
            vram_bytes=int(vram) if vram is not None else None,
            driver_version=raw.get("driver_version"),
        )


@dataclass(frozen=True)
class HardwareStorageDeviceEntryData:
    name: str
    mount_point: str
    model: str | None
    kind: str
    file_system: str | None
    capacity_bytes: int
    available_bytes: int
    is_removable: bool
    is_read_only: bool

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> HardwareStorageDeviceEntryData:
        return cls(
            name=str(raw["name"]),
            mount_point=str(raw["mount_point"]),
            model=raw.get("model"),
            kind=str(raw["kind"]),
            file_system=raw.get("file_system"),
            capacity_bytes=int(raw["capacity_bytes"]),
            available_bytes=int(raw.get("available_bytes", 0)),
            is_removable=bool(raw.get("is_removable", False)),
            is_read_only=bool(raw.get("is_read_only", False)),
        )


@dataclass(frozen=True)
class HardwareInventoryData:
    cpu: HardwareCpuInventoryData
    memory: HardwareMemoryInventoryData
    board: HardwareBoardInventoryData
    gpus: list[HardwareGpuEntryData]
    storage_devices: list[HardwareStorageDeviceEntryData]
    availability_notes: list[AvailabilityNote]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> HardwareInventoryData:
        board_raw = raw.get("board")
        return cls(
            cpu=HardwareCpuInventoryData.from_dict(raw["cpu"]),
            memory=HardwareMemoryInventoryData.from_dict(raw["memory"]),
            board=(
                HardwareBoardInventoryData.from_dict(board_raw)
                if isinstance(board_raw, dict)
                else HardwareBoardInventoryData()
            ),
            gpus=[HardwareGpuEntryData.from_dict(g) for g in raw.get("gpus", [])],
            storage_devices=[
                HardwareStorageDeviceEntryData.from_dict(d) for d in raw.get("storage_devices", [])
            ],
            availability_notes=[
                AvailabilityNote.from_dict(n) for n in raw.get("availability_notes", [])
            ],
        )


@dataclass(frozen=True)
class SensorReadingData:
    label: str
    category: str
    temperature_celsius: float | None
    max_celsius: float | None
    critical_celsius: float | None
    rpm: int | None
    source: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SensorReadingData:
        temp = raw.get("temperature_celsius")
        max_c = raw.get("max_celsius")
        crit_c = raw.get("critical_celsius")
        rpm_val = raw.get("rpm")
        return cls(
            label=str(raw["label"]),
            category=str(raw["category"]),
            temperature_celsius=float(temp) if temp is not None else None,
            max_celsius=float(max_c) if max_c is not None else None,
            critical_celsius=float(crit_c) if crit_c is not None else None,
            rpm=int(rpm_val) if rpm_val is not None else None,
            source=str(raw.get("source", "unknown")),
        )


@dataclass(frozen=True)
class HardwareSensorsData:
    readings: list[SensorReadingData]
    availability_notes: list[AvailabilityNote]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> HardwareSensorsData:
        return cls(
            readings=[SensorReadingData.from_dict(r) for r in raw.get("readings", [])],
            availability_notes=[
                AvailabilityNote.from_dict(n) for n in raw.get("availability_notes", [])
            ],
        )


@dataclass(frozen=True)
class BatteryHealthEntryData:
    name: str
    vendor: str | None
    model: str | None
    state: str
    charge_percent: float | None
    design_capacity_mwh: int | None
    full_charge_capacity_mwh: int | None
    current_energy_mwh: int | None
    wear_percent: float | None
    cycle_count: int | None
    time_to_empty_seconds: int | None
    time_to_full_seconds: int | None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> BatteryHealthEntryData:
        chg = raw.get("charge_percent")
        des = raw.get("design_capacity_mwh")
        full = raw.get("full_charge_capacity_mwh")
        cur = raw.get("current_energy_mwh")
        wear = raw.get("wear_percent")
        cyc = raw.get("cycle_count")
        tte = raw.get("time_to_empty_seconds")
        ttf = raw.get("time_to_full_seconds")
        return cls(
            name=str(raw["name"]),
            vendor=raw.get("vendor"),
            model=raw.get("model"),
            state=str(raw["state"]),
            charge_percent=float(chg) if chg is not None else None,
            design_capacity_mwh=int(des) if des is not None else None,
            full_charge_capacity_mwh=int(full) if full is not None else None,
            current_energy_mwh=int(cur) if cur is not None else None,
            wear_percent=float(wear) if wear is not None else None,
            cycle_count=int(cyc) if cyc is not None else None,
            time_to_empty_seconds=int(tte) if tte is not None else None,
            time_to_full_seconds=int(ttf) if ttf is not None else None,
        )


@dataclass(frozen=True)
class WakeEventEntryData:
    timestamp: str | None
    wake_type: str | None
    reason: str
    source: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> WakeEventEntryData:
        return cls(
            timestamp=raw.get("timestamp"),
            wake_type=raw.get("wake_type"),
            reason=str(raw["reason"]),
            source=str(raw.get("source", "unknown")),
        )


@dataclass(frozen=True)
class HardwarePowerStateData:
    power_source: str
    active_power_plan: str | None
    batteries: list[BatteryHealthEntryData]
    recent_wake_events: list[WakeEventEntryData]
    availability_notes: list[AvailabilityNote]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> HardwarePowerStateData:
        return cls(
            power_source=str(raw["power_source"]),
            active_power_plan=raw.get("active_power_plan"),
            batteries=[BatteryHealthEntryData.from_dict(b) for b in raw.get("batteries", [])],
            recent_wake_events=[
                WakeEventEntryData.from_dict(w) for w in raw.get("recent_wake_events", [])
            ],
            availability_notes=[
                AvailabilityNote.from_dict(n) for n in raw.get("availability_notes", [])
            ],
        )


@dataclass(frozen=True)
class StorageTreeNodeData:
    name: str
    path: str
    depth: int
    size_bytes: int
    file_count: int
    dir_count: int
    children: list[StorageTreeNodeData]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> StorageTreeNodeData:
        return cls(
            name=str(raw["name"]),
            path=str(raw["path"]),
            depth=int(raw["depth"]),
            size_bytes=int(raw["size_bytes"]),
            file_count=int(raw.get("file_count", 0)),
            dir_count=int(raw.get("dir_count", 0)),
            children=[StorageTreeNodeData.from_dict(c) for c in raw.get("children", [])],
        )


@dataclass(frozen=True)
class DuplicateFileGroupData:
    sha256: str
    file_size_bytes: int
    reclaimable_bytes: int
    paths: list[str]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> DuplicateFileGroupData:
        return cls(
            sha256=str(raw["sha256"]),
            file_size_bytes=int(raw["file_size_bytes"]),
            reclaimable_bytes=int(raw["reclaimable_bytes"]),
            paths=[str(p) for p in raw.get("paths", [])],
        )


@dataclass(frozen=True)
class StorageTreeData:
    root_path: str
    max_depth: int
    walked_entries: int
    total_bytes: int
    total_files: int
    total_directories: int
    skipped_symlinks: int
    skipped_permission_denied: int
    other_error_count: int
    truncated: bool
    max_entries_reached: bool
    truncation_reasons: list[str]
    tree: StorageTreeNodeData
    top_directories: list[DirectoryUsageData]
    top_files: list[FileUsageData]
    duplicate_scan_enabled: bool
    total_duplicate_reclaimable_bytes: int
    duplicate_hash_errors: int
    duplicate_groups: list[DuplicateFileGroupData]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> StorageTreeData:
        return cls(
            root_path=str(raw["root_path"]),
            max_depth=int(raw["max_depth"]),
            walked_entries=int(raw.get("walked_entries", 0)),
            total_bytes=int(raw["total_bytes"]),
            total_files=int(raw["total_files"]),
            total_directories=int(raw["total_directories"]),
            skipped_symlinks=int(raw["skipped_symlinks"]),
            skipped_permission_denied=int(raw["skipped_permission_denied"]),
            other_error_count=int(raw.get("other_error_count", 0)),
            truncated=bool(raw["truncated"]),
            max_entries_reached=bool(raw.get("max_entries_reached", False)),
            truncation_reasons=[str(r) for r in raw.get("truncation_reasons", [])],
            tree=StorageTreeNodeData.from_dict(raw["tree"]),
            top_directories=[
                DirectoryUsageData.from_dict(d) for d in raw.get("top_directories", [])
            ],
            top_files=[FileUsageData.from_dict(f) for f in raw.get("top_files", [])],
            duplicate_scan_enabled=bool(raw.get("duplicate_scan_enabled", False)),
            total_duplicate_reclaimable_bytes=int(raw.get("total_duplicate_reclaimable_bytes", 0)),
            duplicate_hash_errors=int(raw.get("duplicate_hash_errors", 0)),
            duplicate_groups=[
                DuplicateFileGroupData.from_dict(g) for g in raw.get("duplicate_groups", [])
            ],
        )


@dataclass(frozen=True)
class NetworkInterfaceEntryData:
    name: str
    is_up: bool
    operational_state: str
    interface_type: str
    mac_address: str | None
    mtu: int | None
    ipv4_addresses: list[str]
    ipv6_addresses: list[str]
    rx_bytes_total: int
    tx_bytes_total: int
    rx_packets_total: int
    tx_packets_total: int
    rx_bytes_per_sec: float | None
    tx_bytes_per_sec: float | None
    link_speed_mbps: int | None
    wifi_ssid: str | None
    wifi_link_speed_mbps: int | None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> NetworkInterfaceEntryData:
        mtu = raw.get("mtu")
        rx_bps = raw.get("rx_bytes_per_sec")
        tx_bps = raw.get("tx_bytes_per_sec")
        spd = raw.get("link_speed_mbps")
        wspd = raw.get("wifi_link_speed_mbps")
        return cls(
            name=str(raw["name"]),
            is_up=bool(raw["is_up"]),
            operational_state=str(raw.get("operational_state", "unknown")),
            interface_type=str(raw["interface_type"]),
            mac_address=raw.get("mac_address"),
            mtu=int(mtu) if mtu is not None else None,
            ipv4_addresses=[str(a) for a in raw.get("ipv4_addresses", [])],
            ipv6_addresses=[str(a) for a in raw.get("ipv6_addresses", [])],
            rx_bytes_total=int(raw["rx_bytes_total"]),
            tx_bytes_total=int(raw["tx_bytes_total"]),
            rx_packets_total=int(raw.get("rx_packets_total", 0)),
            tx_packets_total=int(raw.get("tx_packets_total", 0)),
            rx_bytes_per_sec=float(rx_bps) if rx_bps is not None else None,
            tx_bytes_per_sec=float(tx_bps) if tx_bps is not None else None,
            link_speed_mbps=int(spd) if spd is not None else None,
            wifi_ssid=raw.get("wifi_ssid"),
            wifi_link_speed_mbps=int(wspd) if wspd is not None else None,
        )


@dataclass(frozen=True)
class NetworkInterfacesData:
    interfaces: list[NetworkInterfaceEntryData]
    dns_servers: list[str]
    default_gateway: str | None
    warm_throughput_sampled: bool
    availability_notes: list[AvailabilityNote]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> NetworkInterfacesData:
        return cls(
            interfaces=[NetworkInterfaceEntryData.from_dict(i) for i in raw.get("interfaces", [])],
            dns_servers=[str(s) for s in raw.get("dns_servers", [])],
            default_gateway=raw.get("default_gateway"),
            warm_throughput_sampled=bool(raw.get("warm_throughput_sampled", False)),
            availability_notes=[
                AvailabilityNote.from_dict(n) for n in raw.get("availability_notes", [])
            ],
        )


@dataclass(frozen=True)
class NetworkConnectionEntryData:
    protocol: str
    ip_version: int
    local_addr: str
    local_port: int
    remote_addr: str | None
    remote_port: int | None
    state: str
    pid: int | None
    process_name: str | None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> NetworkConnectionEntryData:
        rport = raw.get("remote_port")
        pid = raw.get("pid")
        return cls(
            protocol=str(raw["protocol"]),
            ip_version=int(raw["ip_version"]),
            local_addr=str(raw["local_addr"]),
            local_port=int(raw["local_port"]),
            remote_addr=raw.get("remote_addr"),
            remote_port=int(rport) if rport is not None else None,
            state=str(raw["state"]),
            pid=int(pid) if pid is not None else None,
            process_name=raw.get("process_name"),
        )


@dataclass(frozen=True)
class NetworkConnectionsData:
    total_connection_count: int
    matched_connection_count: int
    returned_connection_count: int
    connections: list[NetworkConnectionEntryData]
    availability_notes: list[AvailabilityNote]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> NetworkConnectionsData:
        returned = int(raw["returned_connection_count"])
        matched = int(raw.get("matched_connection_count", returned))
        return cls(
            total_connection_count=int(raw["total_connection_count"]),
            matched_connection_count=matched,
            returned_connection_count=returned,
            connections=[
                NetworkConnectionEntryData.from_dict(c) for c in raw.get("connections", [])
            ],
            availability_notes=[
                AvailabilityNote.from_dict(n) for n in raw.get("availability_notes", [])
            ],
        )


@dataclass(frozen=True)
class LogEventEntryData:
    timestamp_epoch_ms: int
    timestamp_iso: str
    severity: str
    source: str
    event_id: str | None
    category: str
    summary: str
    details: str | None
    artifact_path: str | None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> LogEventEntryData:
        ev_id = raw.get("event_id")
        det = raw.get("details")
        art = raw.get("artifact_path")
        return cls(
            timestamp_epoch_ms=int(raw["timestamp_epoch_ms"]),
            timestamp_iso=str(raw["timestamp_iso"]),
            severity=str(raw["severity"]),
            source=str(raw["source"]),
            event_id=str(ev_id) if ev_id is not None else None,
            category=str(raw["category"]),
            summary=str(raw["summary"]),
            details=str(det) if det is not None else None,
            artifact_path=str(art) if art is not None else None,
        )


@dataclass(frozen=True)
class LogsRecentData:
    sandbox_active: bool
    since_hours: int
    cutoff_epoch_ms: int
    severity_filter: str
    include_crash_dumps: bool
    total_matched_count: int
    returned_count: int
    events: list[LogEventEntryData]
    availability_notes: list[AvailabilityNote]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> LogsRecentData:
        events = [LogEventEntryData.from_dict(e) for e in raw.get("events", [])]
        returned = int(raw.get("returned_count", len(events)))
        matched = int(raw.get("total_matched_count", returned))
        return cls(
            sandbox_active=bool(raw.get("sandbox_active", False)),
            since_hours=int(raw.get("since_hours", 24)),
            cutoff_epoch_ms=int(raw.get("cutoff_epoch_ms", 0)),
            severity_filter=str(raw.get("severity_filter", "error")),
            include_crash_dumps=bool(raw.get("include_crash_dumps", True)),
            total_matched_count=matched,
            returned_count=returned,
            events=events,
            availability_notes=[
                AvailabilityNote.from_dict(n) for n in raw.get("availability_notes", [])
            ],
        )


# --- Guarded Reversible Tuning Models (`tuning.*`) ---


@dataclass(frozen=True)
class TuningOptionData:
    value_id: str
    label: str
    is_active: bool

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> TuningOptionData:
        return cls(
            value_id=str(raw["value_id"]),
            label=str(raw["label"]),
            is_active=bool(raw["is_active"]),
        )


@dataclass(frozen=True)
class TuningLeverData:
    lever_id: str
    kind: str
    backend: str
    title: str
    current_value_id: str | None
    current_label: str | None
    options: list[TuningOptionData]
    modifiable: bool
    unmodifiable_reason: str | None
    requires_lock_mode: str
    state_sha256: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> TuningLeverData:
        cur_val = raw.get("current_value_id")
        cur_lbl = raw.get("current_label")
        unmod = raw.get("unmodifiable_reason")
        return cls(
            lever_id=str(raw["lever_id"]),
            kind=str(raw["kind"]),
            backend=str(raw["backend"]),
            title=str(raw["title"]),
            current_value_id=str(cur_val) if cur_val is not None else None,
            current_label=str(cur_lbl) if cur_lbl is not None else None,
            options=[TuningOptionData.from_dict(o) for o in raw.get("options", [])],
            modifiable=bool(raw["modifiable"]),
            unmodifiable_reason=str(unmod) if unmod is not None else None,
            requires_lock_mode=str(raw.get("requires_lock_mode", "elevated_maintenance")),
            state_sha256=str(raw["state_sha256"]),
        )


@dataclass(frozen=True)
class TuningListData:
    sandbox_active: bool
    lock_mode: str
    lock_mode_allows_apply: bool
    total_count: int
    modifiable_count: int
    levers: list[TuningLeverData]
    availability_notes: list[AvailabilityNote]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> TuningListData:
        levers = [TuningLeverData.from_dict(x) for x in raw.get("levers", [])]
        return cls(
            sandbox_active=bool(raw.get("sandbox_active", False)),
            lock_mode=str(raw["lock_mode"]),
            lock_mode_allows_apply=bool(raw["lock_mode_allows_apply"]),
            total_count=int(raw.get("total_count", len(levers))),
            modifiable_count=int(raw.get("modifiable_count", 0)),
            levers=levers,
            availability_notes=[
                AvailabilityNote.from_dict(n) for n in raw.get("availability_notes", [])
            ],
        )


@dataclass(frozen=True)
class TuningPreviewData:
    action: str
    lock_mode: str
    lock_mode_allows_apply: bool
    sandbox_active: bool
    lever_id: str
    kind: str
    backend: str
    current_value_id: str | None
    current_label: str | None
    proposed_value_id: str
    proposed_label: str
    backup_id: str | None
    will_create_backup: bool
    diff_summary: str
    approval_token: str
    token_id: str
    manifest_sha256: str
    issued_at_epoch_ms: int
    expires_at_epoch_ms: int

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> TuningPreviewData:
        cur_val = raw.get("current_value_id")
        cur_lbl = raw.get("current_label")
        bid = raw.get("backup_id")
        return cls(
            action=str(raw["action"]),
            lock_mode=str(raw["lock_mode"]),
            lock_mode_allows_apply=bool(raw["lock_mode_allows_apply"]),
            sandbox_active=bool(raw["sandbox_active"]),
            lever_id=str(raw["lever_id"]),
            kind=str(raw["kind"]),
            backend=str(raw["backend"]),
            current_value_id=str(cur_val) if cur_val is not None else None,
            current_label=str(cur_lbl) if cur_lbl is not None else None,
            proposed_value_id=str(raw["proposed_value_id"]),
            proposed_label=str(raw["proposed_label"]),
            backup_id=str(bid) if bid is not None else None,
            will_create_backup=bool(raw["will_create_backup"]),
            diff_summary=str(raw["diff_summary"]),
            approval_token=str(raw["approval_token"]),
            token_id=str(raw["token_id"]),
            manifest_sha256=str(raw["manifest_sha256"]),
            issued_at_epoch_ms=int(raw["issued_at_epoch_ms"]),
            expires_at_epoch_ms=int(raw["expires_at_epoch_ms"]),
        )


@dataclass(frozen=True)
class TuningApplyData:
    action: str
    lock_mode: str
    sandbox_active: bool
    token_id: str
    manifest_sha256: str
    lever_id: str
    kind: str
    backend: str
    previous_value_id: str | None
    resulting_value_id: str
    resulting_label: str
    backup_id: str
    backup_path: str
    backup_verified: bool
    post_check_verified: bool
    status: str
    audit_sequence: int
    audit_entry_hash: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> TuningApplyData:
        prev_val = raw.get("previous_value_id")
        return cls(
            action=str(raw["action"]),
            lock_mode=str(raw["lock_mode"]),
            sandbox_active=bool(raw["sandbox_active"]),
            token_id=str(raw["token_id"]),
            manifest_sha256=str(raw["manifest_sha256"]),
            lever_id=str(raw["lever_id"]),
            kind=str(raw["kind"]),
            backend=str(raw["backend"]),
            previous_value_id=str(prev_val) if prev_val is not None else None,
            resulting_value_id=str(raw["resulting_value_id"]),
            resulting_label=str(raw["resulting_label"]),
            backup_id=str(raw["backup_id"]),
            backup_path=str(raw["backup_path"]),
            backup_verified=bool(raw["backup_verified"]),
            post_check_verified=bool(raw["post_check_verified"]),
            status=str(raw["status"]),
            audit_sequence=int(raw["audit_sequence"]),
            audit_entry_hash=str(raw["audit_entry_hash"]),
        )


@dataclass(frozen=True)
class TuningBackupItemData:
    backup_id: str
    created_epoch_ms: int
    lever_id: str
    kind: str
    backend: str
    original_value_id: str
    original_label: str
    payload_sha256: str
    snapshot_hmac_sha256: str
    checksum_valid: bool
    corrupt_reason: str | None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> TuningBackupItemData:
        corrupt = raw.get("corrupt_reason")
        return cls(
            backup_id=str(raw["backup_id"]),
            created_epoch_ms=int(raw["created_epoch_ms"]),
            lever_id=str(raw["lever_id"]),
            kind=str(raw["kind"]),
            backend=str(raw["backend"]),
            original_value_id=str(raw["original_value_id"]),
            original_label=str(raw["original_label"]),
            payload_sha256=str(raw["payload_sha256"]),
            snapshot_hmac_sha256=str(raw["snapshot_hmac_sha256"]),
            checksum_valid=bool(raw["checksum_valid"]),
            corrupt_reason=str(corrupt) if corrupt is not None else None,
        )


@dataclass(frozen=True)
class TuningBackupsData:
    backups_dir: str
    total_backups: int
    returned_backups: int
    backups: list[TuningBackupItemData]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> TuningBackupsData:
        items = [TuningBackupItemData.from_dict(x) for x in raw.get("backups", [])]
        return cls(
            backups_dir=str(raw["backups_dir"]),
            total_backups=int(raw.get("total_backups", len(items))),
            returned_backups=int(raw.get("returned_backups", len(items))),
            backups=items,
        )


# --- Cross-OS Inventory, Security Posture, YARA-X Scanner & Quarantine Vault Models ---


@dataclass(frozen=True)
class ServiceEntryData:
    service_id: str
    name: str
    display_name: str | None
    scope: str
    state: str
    start_mode: str
    binary_path: str | None
    raw_command: str | None
    account: str | None
    pid: int | None
    source: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ServiceEntryData:
        pid_val = raw.get("pid")
        return cls(
            service_id=str(raw["service_id"]),
            name=str(raw["name"]),
            display_name=raw.get("display_name"),
            scope=str(raw["scope"]),
            state=str(raw["state"]),
            start_mode=str(raw["start_mode"]),
            binary_path=raw.get("binary_path"),
            raw_command=raw.get("raw_command"),
            account=raw.get("account"),
            pid=int(pid_val) if pid_val is not None else None,
            source=str(raw["source"]),
        )


@dataclass(frozen=True)
class ServicesListData:
    sandbox_active: bool
    total_count: int
    matched_count: int
    returned_count: int
    services: list[ServiceEntryData]
    availability_notes: list[AvailabilityNote]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ServicesListData:
        items = [ServiceEntryData.from_dict(x) for x in raw.get("services", [])]
        returned = int(raw.get("returned_count", len(items)))
        return cls(
            sandbox_active=bool(raw.get("sandbox_active", False)),
            total_count=int(raw.get("total_count", returned)),
            matched_count=int(raw.get("matched_count", returned)),
            returned_count=returned,
            services=items,
            availability_notes=[
                AvailabilityNote.from_dict(n) for n in raw.get("availability_notes", [])
            ],
        )


@dataclass(frozen=True)
class ScheduledTaskEntryData:
    task_id: str
    name: str
    scope: str
    state: str
    schedule_summary: str | None
    command: str | None
    target_binary_path: str | None
    location: str
    run_as: str | None
    source: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ScheduledTaskEntryData:
        return cls(
            task_id=str(raw["task_id"]),
            name=str(raw["name"]),
            scope=str(raw["scope"]),
            state=str(raw["state"]),
            schedule_summary=raw.get("schedule_summary"),
            command=raw.get("command"),
            target_binary_path=raw.get("target_binary_path"),
            location=str(raw["location"]),
            run_as=raw.get("run_as"),
            source=str(raw["source"]),
        )


@dataclass(frozen=True)
class TasksListData:
    sandbox_active: bool
    total_count: int
    matched_count: int
    returned_count: int
    tasks: list[ScheduledTaskEntryData]
    availability_notes: list[AvailabilityNote]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> TasksListData:
        items = [ScheduledTaskEntryData.from_dict(x) for x in raw.get("tasks", [])]
        returned = int(raw.get("returned_count", len(items)))
        return cls(
            sandbox_active=bool(raw.get("sandbox_active", False)),
            total_count=int(raw.get("total_count", returned)),
            matched_count=int(raw.get("matched_count", returned)),
            returned_count=returned,
            tasks=items,
            availability_notes=[
                AvailabilityNote.from_dict(n) for n in raw.get("availability_notes", [])
            ],
        )


@dataclass(frozen=True)
class InstalledPackageEntryData:
    package_id: str
    name: str
    version: str
    publisher: str | None
    architecture: str | None
    source: str
    scope: str
    install_location: str | None
    install_date: str | None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> InstalledPackageEntryData:
        return cls(
            package_id=str(raw["package_id"]),
            name=str(raw["name"]),
            version=str(raw["version"]),
            publisher=raw.get("publisher"),
            architecture=raw.get("architecture"),
            source=str(raw["source"]),
            scope=str(raw["scope"]),
            install_location=raw.get("install_location"),
            install_date=raw.get("install_date"),
        )


@dataclass(frozen=True)
class PackagesListData:
    sandbox_active: bool
    total_count: int
    matched_count: int
    returned_count: int
    packages: list[InstalledPackageEntryData]
    availability_notes: list[AvailabilityNote]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> PackagesListData:
        items = [InstalledPackageEntryData.from_dict(x) for x in raw.get("packages", [])]
        returned = int(raw.get("returned_count", len(items)))
        return cls(
            sandbox_active=bool(raw.get("sandbox_active", False)),
            total_count=int(raw.get("total_count", returned)),
            matched_count=int(raw.get("matched_count", returned)),
            returned_count=returned,
            packages=items,
            availability_notes=[
                AvailabilityNote.from_dict(n) for n in raw.get("availability_notes", [])
            ],
        )


@dataclass(frozen=True)
class AntivirusPostureData:
    provider: str | None = None
    installed: bool | None = None
    realtime_protection_enabled: bool | None = None
    tamper_protection_enabled: bool | None = None
    engine_version: str | None = None
    signature_version: str | None = None
    signatures_updated_epoch_ms: int | None = None
    signature_age_hours: int | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> AntivirusPostureData:
        upd = raw.get("signatures_updated_epoch_ms")
        age = raw.get("signature_age_hours")
        return cls(
            provider=raw.get("provider"),
            installed=raw.get("installed"),
            realtime_protection_enabled=raw.get("realtime_protection_enabled"),
            tamper_protection_enabled=raw.get("tamper_protection_enabled"),
            engine_version=raw.get("engine_version"),
            signature_version=raw.get("signature_version"),
            signatures_updated_epoch_ms=int(upd) if upd is not None else None,
            signature_age_hours=int(age) if age is not None else None,
        )


@dataclass(frozen=True)
class MacEnforcementPostureData:
    framework: str | None = None
    mode: str | None = None
    sip_enabled: bool | None = None
    gatekeeper_enabled: bool | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> MacEnforcementPostureData:
        return cls(
            framework=raw.get("framework"),
            mode=raw.get("mode"),
            sip_enabled=raw.get("sip_enabled"),
            gatekeeper_enabled=raw.get("gatekeeper_enabled"),
        )


@dataclass(frozen=True)
class DiskEncryptionPostureData:
    provider: str | None = None
    status: str = "unknown"
    protected_volumes: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> DiskEncryptionPostureData:
        return cls(
            provider=raw.get("provider"),
            status=str(raw.get("status", "unknown")),
            protected_volumes=[str(v) for v in raw.get("protected_volumes", [])],
        )


@dataclass(frozen=True)
class FirewallPostureData:
    provider: str | None = None
    status: str = "unknown"
    profiles: dict[str, bool] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> FirewallPostureData:
        prof = raw.get("profiles") or {}
        return cls(
            provider=raw.get("provider"),
            status=str(raw.get("status", "unknown")),
            profiles={str(k): bool(v) for k, v in prof.items()},
        )


@dataclass(frozen=True)
class RebootPendingPostureData:
    reboot_required: bool | None = None
    reasons: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> RebootPendingPostureData:
        return cls(
            reboot_required=raw.get("reboot_required"),
            reasons=[str(r) for r in raw.get("reasons", [])],
        )


@dataclass(frozen=True)
class HygieneSummaryData:
    inspected_targets: int = 0
    anomaly_count: int = 0

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> HygieneSummaryData:
        return cls(
            inspected_targets=int(raw.get("inspected_targets", 0)),
            anomaly_count=int(raw.get("anomaly_count", 0)),
        )


@dataclass(frozen=True)
class HygieneCandidateEntryData:
    candidate_id: str
    origin_kind: str
    origin_id: str
    origin_name: str
    target_path: str
    anomalies: list[str]
    target_exists: bool
    is_symlink_or_reparse: bool
    is_world_writable: bool

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> HygieneCandidateEntryData:
        return cls(
            candidate_id=str(raw["candidate_id"]),
            origin_kind=str(raw["origin_kind"]),
            origin_id=str(raw["origin_id"]),
            origin_name=str(raw["origin_name"]),
            target_path=str(raw["target_path"]),
            anomalies=[str(a) for a in raw.get("anomalies", [])],
            target_exists=bool(raw["target_exists"]),
            is_symlink_or_reparse=bool(raw["is_symlink_or_reparse"]),
            is_world_writable=bool(raw["is_world_writable"]),
        )


@dataclass(frozen=True)
class SecurityPostureData:
    sandbox_active: bool
    antivirus: AntivirusPostureData
    mac_enforcement: MacEnforcementPostureData
    disk_encryption: DiskEncryptionPostureData
    firewall: FirewallPostureData
    reboot_pending: RebootPendingPostureData
    hygiene_summary: HygieneSummaryData
    hygiene_candidates: list[HygieneCandidateEntryData]
    availability_notes: list[AvailabilityNote]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SecurityPostureData:
        return cls(
            sandbox_active=bool(raw.get("sandbox_active", False)),
            antivirus=AntivirusPostureData.from_dict(raw.get("antivirus") or {}),
            mac_enforcement=MacEnforcementPostureData.from_dict(
                raw.get("mac_enforcement") or {}
            ),
            disk_encryption=DiskEncryptionPostureData.from_dict(
                raw.get("disk_encryption") or {}
            ),
            firewall=FirewallPostureData.from_dict(raw.get("firewall") or {}),
            reboot_pending=RebootPendingPostureData.from_dict(raw.get("reboot_pending") or {}),
            hygiene_summary=HygieneSummaryData.from_dict(raw.get("hygiene_summary") or {}),
            hygiene_candidates=[
                HygieneCandidateEntryData.from_dict(c) for c in raw.get("hygiene_candidates", [])
            ],
            availability_notes=[
                AvailabilityNote.from_dict(n) for n in raw.get("availability_notes", [])
            ],
        )


@dataclass(frozen=True)
class RulesVerifyData:
    rules_dir: str
    directory_exists: bool
    target_kind: str
    valid: bool
    yara_x_version: str
    rule_files_checked: int
    rules_loaded: int
    ioc_hashes_loaded: int
    allowlist_hashes_loaded: int
    rule_pack_sha256: str | None
    compile_errors: list[str]
    availability_notes: list[AvailabilityNote]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> RulesVerifyData:
        return cls(
            rules_dir=str(raw["rules_dir"]),
            directory_exists=bool(raw["directory_exists"]),
            target_kind=str(raw.get("target_kind", "directory")),
            valid=bool(raw["valid"]),
            yara_x_version=str(raw["yara_x_version"]),
            rule_files_checked=int(raw["rule_files_checked"]),
            rules_loaded=int(raw["rules_loaded"]),
            ioc_hashes_loaded=int(raw.get("ioc_hashes_loaded", 0)),
            allowlist_hashes_loaded=int(raw.get("allowlist_hashes_loaded", 0)),
            rule_pack_sha256=raw.get("rule_pack_sha256"),
            compile_errors=[str(e) for e in raw.get("compile_errors", [])],
            availability_notes=[
                AvailabilityNote.from_dict(n) for n in raw.get("availability_notes", [])
            ],
        )


@dataclass(frozen=True)
class MatchedYaraRuleData:
    identifier: str
    namespace: str
    tags: list[str]
    match_count: int
    match_offsets: list[int]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> MatchedYaraRuleData:
        return cls(
            identifier=str(raw["identifier"]),
            namespace=str(raw["namespace"]),
            tags=[str(t) for t in raw.get("tags", [])],
            match_count=int(raw.get("match_count", 0)),
            match_offsets=[int(o) for o in raw.get("match_offsets", [])],
        )


@dataclass(frozen=True)
class MatchedIocEntryData:
    sha256: str
    label: str | None = None

    @classmethod
    def from_dict(cls, raw: Any) -> MatchedIocEntryData:
        if isinstance(raw, str):
            return cls(sha256=raw, label=None)
        return cls(
            sha256=str(raw["sha256"]),
            label=raw.get("label"),
        )


@dataclass(frozen=True)
class ScanFindingData:
    finding_id: str
    path: str
    file_size_bytes: int
    modified_epoch_ms: int
    content_sha256: str
    matched_rules: list[MatchedYaraRuleData]
    matched_iocs: list[MatchedIocEntryData]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ScanFindingData:
        return cls(
            finding_id=str(raw["finding_id"]),
            path=str(raw["path"]),
            file_size_bytes=int(raw["file_size_bytes"]),
            modified_epoch_ms=int(raw.get("modified_epoch_ms", 0)),
            content_sha256=str(raw["content_sha256"]),
            matched_rules=[
                MatchedYaraRuleData.from_dict(r) for r in raw.get("matched_rules", [])
            ],
            matched_iocs=[MatchedIocEntryData.from_dict(i) for i in raw.get("matched_iocs", [])],
        )


@dataclass(frozen=True)
class SecurityScanData:
    scope: str
    rules_dir: str
    rule_pack_sha256: str | None
    rules_loaded: int
    ioc_hashes_loaded: int
    allowlist_hashes_loaded: int
    warm_cache_hit: bool
    scan_status: str
    files_discovered: int
    files_scanned: int
    files_allowlisted: int
    files_skipped_oversized: int
    files_skipped_symlink: int
    files_skipped_permission_denied: int
    files_timed_out: int
    truncated: bool
    total_bytes_scanned: int
    finding_count: int
    findings: list[ScanFindingData]
    availability_notes: list[AvailabilityNote]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SecurityScanData:
        findings = [ScanFindingData.from_dict(f) for f in raw.get("findings", [])]
        return cls(
            scope=str(raw["scope"]),
            rules_dir=str(raw["rules_dir"]),
            rule_pack_sha256=raw.get("rule_pack_sha256"),
            rules_loaded=int(raw["rules_loaded"]),
            ioc_hashes_loaded=int(raw.get("ioc_hashes_loaded", 0)),
            allowlist_hashes_loaded=int(raw.get("allowlist_hashes_loaded", 0)),
            warm_cache_hit=bool(raw.get("warm_cache_hit", False)),
            scan_status=str(raw["scan_status"]),
            files_discovered=int(raw.get("files_discovered", 0)),
            files_scanned=int(raw.get("files_scanned", 0)),
            files_allowlisted=int(raw.get("files_allowlisted", 0)),
            files_skipped_oversized=int(raw.get("files_skipped_oversized", 0)),
            files_skipped_symlink=int(raw.get("files_skipped_symlink", 0)),
            files_skipped_permission_denied=int(raw.get("files_skipped_permission_denied", 0)),
            files_timed_out=int(raw.get("files_timed_out", 0)),
            truncated=bool(raw.get("truncated", False)),
            total_bytes_scanned=int(raw.get("total_bytes_scanned", 0)),
            finding_count=int(raw.get("finding_count", len(findings))),
            findings=findings,
            availability_notes=[
                AvailabilityNote.from_dict(n) for n in raw.get("availability_notes", [])
            ],
        )


@dataclass(frozen=True)
class QuarantineVaultItemData:
    quarantine_id: str
    quarantined_epoch_ms: int
    original_path: str
    file_size_bytes: int
    content_sha256: str
    finding_id: str | None
    vault_path: str
    hmac_valid: bool
    payload_valid: bool
    corrupt_reason: str | None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> QuarantineVaultItemData:
        return cls(
            quarantine_id=str(raw["quarantine_id"]),
            quarantined_epoch_ms=int(raw["quarantined_epoch_ms"]),
            original_path=str(raw["original_path"]),
            file_size_bytes=int(raw["file_size_bytes"]),
            content_sha256=str(raw["content_sha256"]),
            finding_id=raw.get("finding_id"),
            vault_path=str(raw["vault_path"]),
            hmac_valid=bool(raw["hmac_valid"]),
            payload_valid=bool(raw["payload_valid"]),
            corrupt_reason=raw.get("corrupt_reason"),
        )


@dataclass(frozen=True)
class QuarantineListData:
    quarantine_dir: str
    total_items: int
    returned_items: int
    items: list[QuarantineVaultItemData]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> QuarantineListData:
        items = [QuarantineVaultItemData.from_dict(i) for i in raw.get("items", [])]
        return cls(
            quarantine_dir=str(raw["quarantine_dir"]),
            total_items=int(raw.get("total_items", len(items))),
            returned_items=int(raw.get("returned_items", len(items))),
            items=items,
        )


@dataclass(frozen=True)
class QuarantinePreviewData:
    action: str
    lock_mode: str
    lock_mode_allows_apply: bool
    quarantine_id: str | None
    target_path: str
    file_size_bytes: int
    content_sha256: str
    finding_id: str | None
    diff_summary: str
    approval_token: str
    token_id: str
    manifest_sha256: str
    issued_at_epoch_ms: int
    expires_at_epoch_ms: int

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> QuarantinePreviewData:
        return cls(
            action=str(raw["action"]),
            lock_mode=str(raw["lock_mode"]),
            lock_mode_allows_apply=bool(raw["lock_mode_allows_apply"]),
            quarantine_id=raw.get("quarantine_id"),
            target_path=str(raw["target_path"]),
            file_size_bytes=int(raw["file_size_bytes"]),
            content_sha256=str(raw["content_sha256"]),
            finding_id=raw.get("finding_id"),
            diff_summary=str(raw["diff_summary"]),
            approval_token=str(raw["approval_token"]),
            token_id=str(raw["token_id"]),
            manifest_sha256=str(raw["manifest_sha256"]),
            issued_at_epoch_ms=int(raw["issued_at_epoch_ms"]),
            expires_at_epoch_ms=int(raw["expires_at_epoch_ms"]),
        )


@dataclass(frozen=True)
class QuarantineApplyData:
    action: str
    lock_mode: str
    token_id: str
    manifest_sha256: str
    quarantine_id: str
    original_path: str
    vault_path: str
    content_sha256: str
    file_size_bytes: int
    finding_id: str | None
    vault_verified: bool
    post_check_verified: bool
    status: str
    audit_sequence: int
    audit_entry_hash: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> QuarantineApplyData:
        return cls(
            action=str(raw["action"]),
            lock_mode=str(raw["lock_mode"]),
            token_id=str(raw["token_id"]),
            manifest_sha256=str(raw["manifest_sha256"]),
            quarantine_id=str(raw["quarantine_id"]),
            original_path=str(raw["original_path"]),
            vault_path=str(raw["vault_path"]),
            content_sha256=str(raw["content_sha256"]),
            file_size_bytes=int(raw["file_size_bytes"]),
            finding_id=raw.get("finding_id"),
            vault_verified=bool(raw["vault_verified"]),
            post_check_verified=bool(raw["post_check_verified"]),
            status=str(raw["status"]),
            audit_sequence=int(raw["audit_sequence"]),
            audit_entry_hash=str(raw["audit_entry_hash"]),
        )


@dataclass(frozen=True)
class ProtocolError:
    code: str
    message: str
    details: dict[str, Any] | None
    retryable: bool

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ProtocolError:
        details = raw.get("details")
        return cls(
            code=str(raw["code"]),
            message=str(raw["message"]),
            details=details if isinstance(details, dict) else None,
            retryable=bool(raw.get("retryable", False)),
        )


@dataclass(frozen=True)
class ResponseEnvelope:
    protocol_version: int
    request_id: str | None
    status: ResponseStatus
    timestamp_epoch_ms: int
    duration_ms: int
    data: dict[str, Any] | None
    error: ProtocolError | None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ResponseEnvelope:
        status_raw = raw.get("status")
        if status_raw not in ("success", "error"):
            raise ValueError(f"Invalid response status: {status_raw!r}")

        err_raw = raw.get("error")
        data_raw = raw.get("data")
        return cls(
            protocol_version=int(raw["protocol_version"]),
            request_id=raw.get("request_id"),
            status=status_raw,
            timestamp_epoch_ms=int(raw["timestamp_epoch_ms"]),
            duration_ms=int(raw["duration_ms"]),
            data=data_raw if isinstance(data_raw, dict) else None,
            error=ProtocolError.from_dict(err_raw) if isinstance(err_raw, dict) else None,
        )

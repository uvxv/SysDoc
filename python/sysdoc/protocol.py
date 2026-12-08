"""Typed Protocol v1 models and additive-field-tolerant deserializers."""

from __future__ import annotations

from dataclasses import dataclass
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

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SystemProcessesData:
        return cls(
            total_process_count=int(raw["total_process_count"]),
            returned_process_count=int(raw["returned_process_count"]),
            processes=[ProcessSummary.from_dict(p) for p in raw.get("processes", [])],
            availability=[AvailabilityNote.from_dict(n) for n in raw.get("availability", [])],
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

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> GuardStatusData:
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

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> StorageAnalyzeData:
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

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> StoragePreviewData:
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

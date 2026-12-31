"""Human-readable terminal formatters for Protocol v1 responses and SysDoc reports."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from sysdoc.baseline.capture import BaselineCaptureReceipt
    from sysdoc.baseline.diff import BaselineDiffReport
    from sysdoc.bundle.exporter import BundleExportReceipt, BundleVerifyReport
    from sysdoc.diagnostics.models import (
        DiagnosticsAnalysisReport,
        TraceComparisonReport,
        TraceRecordReceipt,
    )
    from sysdoc.policy.checker import PolicyCheckReport
    from sysdoc.projects.profiles import ProjectProfile
    from sysdoc.projects.scaffold import ScaffoldResult
    from sysdoc.projects.toolchain import EnvCheckReport
    from sysdoc.reports.generator import ReportWriteReceipt
    from sysdoc.tuning.startup_sets import (
        StartupSetApplyResult,
        StartupSetPreviewReport,
        StartupSetRestoreResult,
    )

from sysdoc.protocol import (
    AuditListData,
    AuditVerifyData,
    AvailabilityNote,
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
    RulesVerifyData,
    SecurityPostureData,
    SecurityScanData,
    ServicesListData,
    StartupApplyData,
    StartupBackupsData,
    StartupListData,
    StartupPreviewData,
    StorageAnalyzeData,
    StorageApplyData,
    StoragePreviewData,
    StorageTreeData,
    StorageTreeNodeData,
    SystemInfoData,
    SystemProcessesData,
    TasksListData,
    TuningApplyData,
    TuningBackupsData,
    TuningListData,
    TuningPreviewData,
)


def format_bytes(num_bytes: int | None) -> str:
    """Format byte counts using binary IEC units (B, KiB, MiB, GiB, TiB)."""
    if num_bytes is None:
        return "N/A"
    units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
    value = float(num_bytes)
    for unit in units:
        if abs(value) < 1024.0 or unit == units[-1]:
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"


def format_duration_seconds(seconds: int) -> str:
    """Format elapsed seconds into a compact human-readable duration."""
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days}d")
    if hours or parts:
        parts.append(f"{hours}h")
    if minutes or parts:
        parts.append(f"{minutes}m")
    parts.append(f"{secs}s")
    return " ".join(parts)


def format_capabilities(caps: CapabilitiesData) -> str:
    """Render engine capabilities into a concise summary."""
    lines = [
        "SysDoc Engine Capabilities",
        "============================",
        f"Engine          : {caps.engine_name} v{caps.engine_version}",
        (
            f"Protocol        : v{caps.protocol_version} "
            f"(supported: {caps.supported_protocol_versions})"
        ),
        f"Platform        : {caps.platform.os} / {caps.platform.arch} ({caps.platform.family})",
        f"Execution Modes : {', '.join(caps.execution_modes)}",
        f"Commands        : {', '.join(caps.supported_commands)}",
        f"Requires Root   : {'yes' if caps.requires_elevation else 'no'}",
    ]
    return "\n".join(lines)


def format_system_info(info: SystemInfoData) -> str:
    """Render OS, CPU, memory, and disk telemetry without fabricating missing values."""
    os_info = info.os
    cpu = info.cpu
    mem = info.memory

    os_label = os_info.long_os_version or os_info.name or "Unknown OS"
    cpu_freq = f"{cpu.frequency_mhz} MHz" if cpu.frequency_mhz is not None else "N/A"
    cpu_usage = (
        f"{cpu.global_usage_percent:.1f}%" if cpu.global_usage_percent is not None else "N/A"
    )
    phys_cores = str(cpu.physical_core_count) if cpu.physical_core_count is not None else "N/A"
    mem_pct = f"{mem.usage_percent:.1f}%" if mem.usage_percent is not None else "N/A"
    load_str = (
        f"{cpu.load_average.one_min:.2f}, {cpu.load_average.five_min:.2f}, "
        f"{cpu.load_average.fifteen_min:.2f}"
        if cpu.load_average is not None
        else "N/A"
    )

    lines = [
        "System Information",
        "==================",
        f"OS              : {os_label} ({os_info.arch})",
        f"Kernel          : {os_info.kernel_version or 'N/A'}",
        f"Hostname        : {os_info.hostname or 'N/A'}",
        f"Uptime          : {format_duration_seconds(os_info.uptime_seconds)}",
        (
            f"Environment     : WSL={_fmt_opt_bool(os_info.environment.is_wsl)}, "
            f"Container={_fmt_opt_bool(os_info.environment.is_container)}"
        ),
        "",
        "CPU",
        "---",
        f"Model           : {cpu.brand or 'N/A'}",
        f"Cores           : {phys_cores} physical / {cpu.logical_core_count} logical",
        f"Frequency       : {cpu_freq}",
        f"Global Usage    : {cpu_usage}",
        f"Load Average    : {load_str}",
        "",
        "Memory",
        "------",
        (
            f"RAM Used / Total: {format_bytes(mem.used_bytes)} / "
            f"{format_bytes(mem.total_bytes)} ({mem_pct})"
        ),
        f"RAM Available   : {format_bytes(mem.available_bytes)}",
        (
            f"Swap Used/Total : {format_bytes(mem.used_swap_bytes)} / "
            f"{format_bytes(mem.total_swap_bytes)}"
        ),
        "",
        "Disks",
        "-----",
    ]

    if not info.disks:
        lines.append("No mounted disks detected.")
    else:
        for disk in info.disks:
            pct = f"{disk.usage_percent:.1f}%" if disk.usage_percent is not None else "N/A"
            fs = disk.file_system or "N/A"
            used_fmt = format_bytes(disk.used_bytes)
            total_fmt = format_bytes(disk.total_bytes)
            lines.append(
                f"{disk.mount_point:<18} {disk.kind:<7} {fs:<8} "
                f"{used_fmt:>10} / {total_fmt:<10} ({pct})"
            )

    if info.availability:
        lines.append("")
        lines.append("Availability Notes")
        lines.append("------------------")
        for note in info.availability:
            lines.append(f"- {note.field}: {note.reason}")

    return "\n".join(lines)


def format_system_processes(snapshot: SystemProcessesData) -> str:
    """Render a process snapshot table safely across Unicode names and optional metrics."""
    count_desc = (
        f"{snapshot.returned_process_count} of {snapshot.matched_process_count} matched / "
        f"{snapshot.total_process_count} total"
        if snapshot.matched_process_count != snapshot.total_process_count
        else f"{snapshot.returned_process_count} of {snapshot.total_process_count} total"
    )
    lines = [
        f"Processes (showing {count_desc})",
        "=" * 78,
        f"{'PID':>8}  {'CPU%':>6}  {'RSS':>10}  {'STATUS':<10}  {'NAME'}",
        f"{'-' * 8}  {'-' * 6}  {'-' * 10}  {'-' * 10}  {'-' * 28}",
    ]

    if not snapshot.processes:
        lines.append("No processes matched the filter criteria.")
    else:
        for proc in snapshot.processes:
            cpu_str = (
                f"{proc.cpu_usage_percent:.1f}" if proc.cpu_usage_percent is not None else "N/A"
            )
            rss_str = format_bytes(proc.memory_rss_bytes)
            restricted_tag = " [restricted]" if proc.access_restricted else ""
            lines.append(
                f"{proc.pid:>8}  {cpu_str:>6}  {rss_str:>10}  "
                f"{proc.status:<10}  {proc.name}{restricted_tag}"
            )

    if snapshot.availability:
        lines.append("")
        lines.append("Availability Notes")
        lines.append("------------------")
        for note in snapshot.availability:
            lines.append(f"- {note.field}: {note.reason}")

    return "\n".join(lines)


# --- Phase 2 Formatters ---


def format_guard_status(status: GuardStatusData) -> str:
    """Render guard lock mode, keystore, audit status, and clean roots."""
    lines = [
        "SysDoc Guard Status",
        "=====================",
        f"Lock Mode         : {status.lock_mode} (source: {status.lock_mode_source})",
        f"Config Valid      : {'yes' if status.config_valid else 'NO'}",
        f"Mutations Allowed : {'yes' if status.mutations_permitted else 'no'}",
        f"Custom Clean Roots: {'yes' if status.custom_clean_roots_active else 'no'}",
        f"Guard Data Dir    : {status.data_dir}",
        (
            f"Keystore          : {status.keystore.backend} "
            f"(present={'yes' if status.keystore.key_present else 'no'}, "
            f"perms_ok={'yes' if status.keystore.permissions_valid else 'NO'})"
        ),
        (
            f"Audit Log         : {status.audit_log.path} "
            f"(exists={'yes' if status.audit_log.exists else 'no'}, "
            f"valid={'yes' if status.audit_log.chain_valid else 'NO'}, "
            f"entries={status.audit_log.entry_count})"
        ),
    ]
    if status.config_error:
        lines.append(f"Config Error      : {status.config_error}")
    if status.custom_clean_roots_error:
        lines.append(f"Clean Root Error  : {status.custom_clean_roots_error}")
    lines.append(
        f"User Deny Zones   : {status.user_deny_zones_status} "
        f"({len(status.user_deny_zones)} active)"
    )
    if status.user_deny_zones_file:
        lines.append(f"Deny Zones File   : {status.user_deny_zones_file}")
    if status.user_deny_zones_error:
        lines.append(f"User Deny Error   : {status.user_deny_zones_error}")
    if status.user_deny_zones:
        lines.append("")
        lines.append("User-Defined Deny Zones")
        lines.append("-----------------------")
        for dz in status.user_deny_zones:
            lines.append(f"- {dz}")
    lines.append("")
    lines.append("Allowlisted Clean Roots")
    lines.append("-----------------------")
    if not status.allowlisted_clean_roots:
        lines.append("None active.")
    else:
        for root in status.allowlisted_clean_roots:
            state = "exists" if root.exists else "absent"
            lines.append(f"- [{root.category}] {root.path} ({state})")
    return "\n".join(lines)


def format_audit_verify(report: AuditVerifyData) -> str:
    """Render hash-chained audit verification status."""
    lines = [
        "SysDoc Audit Chain Verification",
        "=================================",
        f"Audit Path     : {report.audit_path}",
        f"File Exists    : {'yes' if report.file_exists else 'no'}",
        f"Chain Valid    : {'PASS' if report.valid else 'FAIL'}",
        f"Entries Checked: {report.entries_checked}",
        (
            f"Last Sequence  : {report.last_sequence}"
            if report.last_sequence is not None
            else "Last Sequence  : N/A"
        ),
        f"Last Hash      : {report.last_hash or 'N/A'}",
    ]
    if report.first_invalid_sequence is not None:
        lines.append(f"First Invalid  : sequence {report.first_invalid_sequence}")
    if report.failure_reason:
        lines.append(f"Failure Reason : {report.failure_reason}")
    return "\n".join(lines)


def format_audit_list(report: AuditListData) -> str:
    """Render recent audit log entries."""
    lines = [
        f"Audit Log Entries (showing {report.returned_entries} of {report.total_entries})",
        "=" * 78,
    ]
    if not report.entries:
        lines.append("No audit entries recorded yet.")
        return "\n".join(lines)
    for entry in report.entries:
        extra = ""
        if entry.target_id:
            extra += f"  target={entry.target_id}"
        if entry.backup_id:
            extra += f"  backup={entry.backup_id}"
        if entry.operation.startswith(("startup.", "tuning.")):
            metrics = f"applied={entry.targets_deleted}/{entry.targets_attempted}"
        else:
            metrics = (
                f"deleted={entry.targets_deleted}/{entry.targets_attempted}  "
                f"reclaimed={format_bytes(entry.bytes_reclaimed)}"
            )
        lines.append(
            f"seq={entry.sequence}  status={entry.status:<7}  op={entry.operation}  "
            f"mode={entry.lock_mode}  {metrics}{extra}"
        )
    return "\n".join(lines)


def format_storage_analyze(report: StorageAnalyzeData) -> str:
    """Render read-only storage analysis results."""
    lines = [
        "Storage Usage Analysis",
        "======================",
        f"Root Path        : {report.root_path}",
    ]
    if report.profile:
        lines.append(f"Bloat Profile    : {report.profile}")
    lines.extend(
        [
            f"Total Size       : {format_bytes(report.total_bytes)}",
            (
                f"Files / Dirs     : {report.total_files} files / "
                f"{report.total_directories} directories"
            ),
            f"Symlinks Skipped : {report.total_symlinks_skipped}",
            f"Permission Denied: {report.permission_denied_count}",
            f"Truncated        : {'yes' if report.truncated else 'no'}",
        ]
    )
    if report.truncation_reasons:
        lines.append(f"Truncation Why   : {', '.join(report.truncation_reasons)}")

    if report.matched_artifacts:
        lines.append("")
        lines.append("Matched Bloat Artifacts")
        lines.append("-----------------------")
        for art in report.matched_artifacts:
            marker_note = (
                f" [verified: {art.verification_marker}]" if art.verification_marker else ""
            )
            lines.append(
                f"{format_bytes(art.size_bytes):>12}  ({art.file_count} files)  "
                f"[{art.category}/{art.artifact_kind}]  {art.path}{marker_note}"
            )

    lines.append("")
    lines.append("Largest Directories")
    lines.append("-------------------")
    if not report.largest_directories:
        lines.append("None.")
    else:
        for d in report.largest_directories:
            lines.append(f"{format_bytes(d.size_bytes):>12}  ({d.file_count} files)  {d.path}")

    lines.append("")
    lines.append("Largest Files")
    lines.append("-------------")
    if not report.largest_files:
        lines.append("None.")
    else:
        for f in report.largest_files:
            lines.append(f"{format_bytes(f.size_bytes):>12}  {f.path}")
    return "\n".join(lines)


def format_storage_preview(preview: StoragePreviewData) -> str:
    """Render dry-run storage cleanup preview and signed approval token metadata."""
    lines = [
        "Storage Cleanup Preview (Dry-Run)",
        "=================================",
        f"Lock Mode         : {preview.lock_mode}",
        f"Apply Permitted   : {'yes' if preview.lock_mode_allows_apply else 'no'}",
        f"Custom Roots      : {'yes' if preview.custom_clean_roots_active else 'no'}",
    ]
    if preview.profile:
        lines.append(f"Bloat Profile     : {preview.profile}")
    if preview.workspace_root:
        lines.append(f"Workspace Root    : {preview.workspace_root}")
    lines.extend(
        [
            f"Candidates Found  : {preview.total_candidates}",
            f"Reclaimable Space : {format_bytes(preview.estimated_reclaimable_bytes)}",
            f"Truncated         : {'yes' if preview.truncated else 'no'}",
            (
                f"Skipped Summary   : total={preview.skipped.total_skipped} "
                f"(recent/in-use={preview.skipped.in_use_or_recent}, "
                f"symlink={preview.skipped.symlink_skipped}, "
                f"perm={preview.skipped.permission_denied}, "
                f"deny_zone={preview.skipped.deny_zone})"
            ),
            f"Manifest SHA-256  : {preview.manifest_sha256}",
            f"Approval Token    : {preview.approval_token}",
            f"Expires Epoch ms  : {preview.expires_at_epoch_ms}",
        ]
    )
    if preview.matched_artifacts:
        lines.append("")
        lines.append("Matched Bloat Artifacts")
        lines.append("-----------------------")
        for art in preview.matched_artifacts[:25]:
            lines.append(
                f"{format_bytes(art.size_bytes):>12}  ({art.file_count} files)  "
                f"[{art.category}/{art.artifact_kind}]  {art.path}"
            )
    if preview.candidates:
        lines.append("")
        lines.append("Candidate Sample (up to 25)")
        lines.append("---------------------------")
        for cand in preview.candidates[:25]:
            lines.append(
                f"{format_bytes(cand.size_bytes):>12}  [{cand.category}/{cand.kind}]  {cand.path}"
            )
    return "\n".join(lines)


def format_storage_apply(result: StorageApplyData) -> str:
    """Render storage cleanup execution summary and audit hash linkage."""
    lines = [
        "Storage Cleanup Applied",
        "=======================",
        f"Status             : {result.status}",
        f"Lock Mode          : {result.lock_mode}",
        f"Custom Clean Roots : {'yes' if result.custom_clean_roots_active else 'no'}",
        f"Targets Deleted    : {result.targets_deleted} / {result.targets_attempted}",
        f"Targets Skipped    : {result.targets_skipped}",
        f"Bytes Reclaimed    : {format_bytes(result.bytes_reclaimed)}",
        f"Post-Check Verified: {'yes' if result.post_check_verified else 'NO'}",
        f"Audit Sequence     : {result.audit_sequence}",
        f"Audit Entry Hash   : {result.audit_entry_hash}",
    ]
    if result.skipped_items:
        lines.append("")
        lines.append("Skipped Items")
        lines.append("-------------")
        for item in result.skipped_items:
            lines.append(f"- {item.path}: {item.reason}")
    return "\n".join(lines)


def _fmt_opt_bool(value: bool | None) -> str:
    if value is None:
        return "unknown"
    return "yes" if value else "no"


# --- Phase 3 Monitor & Startup Formatters ---


def format_monitor_tick(
    iteration: int,
    info: SystemInfoData,
    procs: SystemProcessesData,
) -> str:
    """Render one live monitor frame combining CPU/memory telemetry and top processes."""
    cpu_pct = (
        f"{info.cpu.global_usage_percent:.1f}%"
        if info.cpu.global_usage_percent is not None
        else "N/A"
    )
    mem_pct = (
        f"{info.memory.usage_percent:.1f}%" if info.memory.usage_percent is not None else "N/A"
    )
    header = (
        f"[Tick #{iteration}] CPU: {cpu_pct}  |  RAM: {format_bytes(info.memory.used_bytes)} / "
        f"{format_bytes(info.memory.total_bytes)} ({mem_pct})  |  "
        f"Uptime: {format_duration_seconds(info.os.uptime_seconds)}"
    )
    return f"{header}\n{format_system_processes(procs)}"


def format_startup_list(report: StartupListData) -> str:
    """Render discovered user-scoped and system-scoped startup entries."""
    sandbox_tag = " [SANDBOX]" if report.sandbox_active else ""
    lines = [
        (
            f"Startup Entries{sandbox_tag} (showing {report.returned_count} of "
            f"{report.total_count} total, {report.modifiable_count} modifiable)"
        ),
        "=" * 88,
    ]
    if not report.entries:
        lines.append("No startup entries matched the filter criteria.")
    else:
        for item in report.entries:
            mod_label = (
                "modifiable"
                if item.modifiable
                else f"read-only ({item.unmodifiable_reason or 'restricted'})"
            )
            lines.extend(
                [
                    f"[{item.entry_id}] {item.name}  ({item.scope} | {item.state} | {mod_label})",
                    f"  Kind    : {item.kind}",
                    f"  Location: {item.location}",
                    f"  Command : {item.command or 'N/A'}",
                    f"  Source  : {item.source_description}",
                    f"  Effect  : {item.effect_summary}",
                ]
            )

    if report.availability_notes:
        lines.append("")
        lines.append("Availability Notes")
        lines.append("------------------")
        for note in report.availability_notes:
            lines.append(f"- {note.field}: {note.reason}")

    return "\n".join(lines)


def format_startup_preview(preview: StartupPreviewData) -> str:
    """Render dry-run startup mutation preview and signed approval token metadata."""
    cur_state = preview.current_state or "absent"
    apply_note = "yes" if preview.lock_mode_allows_apply else "no (requires elevated_maintenance)"
    backup_note = "yes" if preview.will_create_backup else "no (restoring existing backup)"
    lines = [
        f"Startup Mutation Preview ({preview.action.upper()} - Dry-Run)",
        "=" * 54,
        f"Entry ID          : {preview.entry_id}",
        f"Name              : {preview.name}",
        f"Scope / Kind      : {preview.scope} / {preview.kind}",
        f"Location          : {preview.location}",
        f"State Transition  : {cur_state} -> {preview.proposed_state}",
        f"Lock Mode         : {preview.lock_mode}",
        f"Apply Permitted   : {apply_note}",
        f"Sandbox Active    : {'yes' if preview.sandbox_active else 'no'}",
        f"Backup Before Edit: {backup_note}",
    ]
    if preview.backup_id:
        lines.append(f"Source Backup ID  : {preview.backup_id}")
    lines.extend(
        [
            f"Summary           : {preview.diff_summary}",
            f"Manifest SHA-256  : {preview.manifest_sha256}",
            f"Approval Token    : {preview.approval_token}",
            f"Expires Epoch ms  : {preview.expires_at_epoch_ms}",
        ]
    )
    return "\n".join(lines)


def format_startup_apply(result: StartupApplyData) -> str:
    """Render startup mutation execution outcome, backup receipt, and audit hash linkage."""
    prev_state = result.previous_state or "absent"
    lines = [
        f"Startup Mutation Applied ({result.action.upper()})",
        "=" * 44,
        f"Status             : {result.status}",
        f"Entry ID           : {result.entry_id} ({result.name})",
        f"Location           : {result.location}",
        f"State Transition   : {prev_state} -> {result.resulting_state}",
        f"Lock Mode          : {result.lock_mode}",
        f"Backup ID          : {result.backup_id}",
        f"Backup Path        : {result.backup_path}",
        f"Backup Verified    : {'yes' if result.backup_verified else 'NO'}",
        f"Post-Check Verified: {'yes' if result.post_check_verified else 'NO'}",
        f"Audit Sequence     : {result.audit_sequence}",
        f"Audit Entry Hash   : {result.audit_entry_hash}",
    ]
    return "\n".join(lines)


def format_startup_backups(report: StartupBackupsData) -> str:
    """Render startup backup snapshots and cryptographic HMAC/SHA-256 integrity status."""
    lines = [
        f"Startup Backups (showing {report.returned_backups} of {report.total_backups})",
        f"Directory: {report.backups_dir}",
        "=" * 88,
    ]
    if not report.backups:
        lines.append("No startup backups recorded yet.")
        return "\n".join(lines)

    for item in report.backups:
        integrity = "VALID" if item.checksum_valid else "CORRUPT"
        lines.append(
            f"[{item.backup_id}] {integrity:<7}  entry={item.entry_id}  "
            f"orig_state={item.original_state:<8}  name={item.name}"
        )
        lines.append(f"  Location: {item.location}")
        if item.corrupt_reason:
            lines.append(f"  Error   : {item.corrupt_reason}")
    return "\n".join(lines)


# --- Phase 4 Developer Environment Manager Formatters ---


def format_env_check(report: EnvCheckReport) -> str:
    """Render developer toolchain diagnostics and stack readiness."""
    filter_note = f" [stack={report.stack_filter}]" if report.stack_filter else ""
    lines = [
        f"Developer Environment Check{filter_note}",
        "=" * 78,
        f"Platform       : {report.os_name} / {report.arch}",
        f"Python Runtime : {report.python_runtime}",
        "",
        "Toolchain Probes",
        "----------------",
        f"{'TOOL':<10}  {'STATUS':<10}  {'VERSION':<18}  {'PATH'}",
        f"{'-' * 10}  {'-' * 10}  {'-' * 18}  {'-' * 34}",
    ]
    hints: list[tuple[str, str]] = []
    for tool in report.tools:
        ver = tool.version or "N/A"
        path_disp = tool.path or "-"
        lines.append(f"{tool.name:<10}  {tool.status:<10}  {ver:<18}  {path_disp}")
        if tool.detail:
            lines.append(f"            Detail: {tool.detail}")
        if tool.status != "available" and tool.remediation:
            hints.append((tool.name, tool.remediation))

    lines.append("")
    lines.append("Stack Readiness")
    lines.append("---------------")
    for stack_name, st in report.stacks.items():
        badge = "READY" if st.ready else "INCOMPLETE"
        lines.append(f"[{badge:<10}] {stack_name:<7} - {st.summary}")

    if hints:
        lines.append("")
        lines.append("Remediation Hints")
        lines.append("-----------------")
        for tool_name, hint in hints:
            lines.append(f"- {tool_name}: {hint}")

    return "\n".join(lines)


def format_project_create(result: ScaffoldResult) -> str:
    """Render project scaffolding summary (dry-run or applied)."""
    mode_tag = " (DRY-RUN - no files written)" if result.dry_run else ""
    lines = [
        f"Project Scaffold{mode_tag}",
        "=" * 64,
        f"Stack        : {result.stack}",
        f"Project Name : {result.project_name}",
        f"Profile      : {result.profile}",
        f"Target Dir   : {result.target_dir}",
        "",
        "Files",
        "-----",
    ]
    for item in result.files:
        lines.append(f"  [{item.action:<11}] {item.path}")

    lines.append("")
    lines.append("Tool Steps")
    lines.append("----------")
    if not result.steps:
        lines.append("  None.")
    else:
        for step in result.steps:
            lines.append(f"  [{step.status:<8}] {step.name:<11} - {step.detail}")

    if result.warnings:
        lines.append("")
        lines.append("Warnings")
        lines.append("--------")
        for warn_msg in result.warnings:
            lines.append(f"  ! {warn_msg}")

    return "\n".join(lines)


def format_profiles_list(profiles: list[ProjectProfile]) -> str:
    """Render built-in setup profiles summary."""
    lines = [
        f"Project Setup Profiles ({len(profiles)} built-in)",
        "=" * 78,
        f"{'NAME':<14}  {'STACK':<8}  {'GIT':<5}  {'VENV':<5}  {'CARGO':<5}  {'DESCRIPTION'}",
        f"{'-' * 14}  {'-' * 8}  {'-' * 5}  {'-' * 5}  {'-' * 5}  {'-' * 30}",
    ]
    for prof in profiles:
        st = prof.stack or "any"
        git_s = "yes" if prof.git else "no"
        venv_s = "yes" if prof.venv else "no"
        cargo_s = "yes" if prof.cargo_init else "no"
        lines.append(
            f"{prof.name:<14}  {st:<8}  {git_s:<5}  {venv_s:<5}  {cargo_s:<5}  {prof.description}"
        )
    return "\n".join(lines)


def format_profile_detail(profile: ProjectProfile) -> str:
    """Render full configuration fields of a resolved setup profile."""
    lines = [
        f"Project Setup Profile: {profile.name}",
        "=" * 54,
        f"Name            : {profile.name}",
        f"Source          : {profile.source}",
    ]
    if profile.source_path:
        lines.append(f"Source Path     : {profile.source_path}")
    lines.extend(
        [
            f"Target Stack    : {profile.stack or 'any'}",
            f"Description     : {profile.description}",
            f"Git Init        : {'yes' if profile.git else 'no'}",
            f"Python .venv    : {'yes' if profile.venv else 'no'}",
            f"Cargo Init      : {'yes' if profile.cargo_init else 'no'}",
            f"Python Requires : {profile.python_requires}",
            f"C Standard      : C{profile.c_standard}",
            f"C++ Standard    : C++{profile.cpp_standard}",
            f"License         : {profile.license}",
            f"Author          : {profile.author or 'N/A'}",
        ]
    )
    return "\n".join(lines)


# --- Phase 5A Hardware, Storage Tree & Network Formatters ---


def _append_availability_notes(lines: list[str], notes: list[AvailabilityNote]) -> None:
    if not notes:
        return
    lines.append("")
    lines.append("Availability Notes")
    lines.append("------------------")
    for note in notes:
        lines.append(f"- {note.field}: {note.reason}")


def format_hardware_inventory(report: HardwareInventoryData) -> str:
    """Render unprivileged CPU, RAM, motherboard/BIOS, GPU, and storage device inventory."""
    cpu = report.cpu
    mem = report.memory
    board = report.board

    phys_str = str(cpu.physical_core_count) if cpu.physical_core_count is not None else "N/A"
    freq_str = f"{cpu.base_frequency_mhz} MHz" if cpu.base_frequency_mhz is not None else "N/A"
    slots_str = (
        f"{mem.populated_slots}/{mem.total_slots}"
        if mem.populated_slots is not None or mem.total_slots is not None
        else "N/A"
    )
    mem_speed_str = f"{mem.speed_mts} MT/s" if mem.speed_mts is not None else "N/A"

    lines = [
        "Hardware Inventory",
        "==================",
        "CPU",
        "---",
        f"Brand          : {cpu.brand or 'N/A'}",
        f"Vendor / Arch  : {cpu.vendor_id or 'N/A'} / {cpu.arch}",
        f"Cores          : {phys_str} physical / {cpu.logical_core_count} logical",
        f"Base Frequency : {freq_str}",
        "",
        "Memory",
        "------",
        f"Total RAM      : {format_bytes(mem.total_bytes)}",
        f"Total Swap     : {format_bytes(mem.total_swap_bytes)}",
        f"DIMM Slots     : {slots_str} (type={mem.memory_type or 'N/A'}, speed={mem_speed_str})",
        "",
        "System & Board",
        "--------------",
        f"System Vendor  : {board.system_vendor or 'N/A'}",
        f"Product        : {board.product_name or 'N/A'} ({board.product_version or 'N/A'})",
        f"Board          : {board.board_vendor or 'N/A'} {board.board_name or ''}".rstrip(),
        f"BIOS / Firmware: {board.bios_version or 'N/A'}",
        "",
        "GPUs",
        "----",
    ]
    if not report.gpus:
        lines.append("No GPUs detected.")
    else:
        for gpu in report.gpus:
            vram = format_bytes(gpu.vram_bytes)
            pci = gpu.pci_address or "N/A"
            drv = gpu.driver_version or "N/A"
            lines.append(
                f"- {gpu.name} (vendor={gpu.vendor or 'N/A'}, vram={vram}, pci={pci}, driver={drv})"
            )

    lines.append("")
    lines.append("Storage Devices")
    lines.append("---------------")
    if not report.storage_devices:
        lines.append("No storage devices detected.")
    else:
        for dev in report.storage_devices:
            fs = dev.file_system or "N/A"
            model_tag = f" [{dev.model}]" if dev.model else ""
            flags = []
            if dev.is_removable:
                flags.append("removable")
            if dev.is_read_only:
                flags.append("ro")
            flag_str = f" ({', '.join(flags)})" if flags else ""
            lines.append(
                f"- {dev.mount_point:<16} {dev.kind:<7} {fs:<8} "
                f"{format_bytes(dev.capacity_bytes):>10} "
                f"(free {format_bytes(dev.available_bytes)}){model_tag}{flag_str}"
            )

    _append_availability_notes(lines, report.availability_notes)
    return "\n".join(lines)


def format_hardware_sensors(report: HardwareSensorsData) -> str:
    """Render user-space temperature and fan speed sensor readings."""
    lines = [
        f"Hardware Sensors ({len(report.readings)} readings)",
        "=" * 76,
    ]
    if not report.readings:
        lines.append("No unprivileged user-space hardware sensors available on this host.")
    else:
        lines.append(
            f"{'CATEGORY':<12}  {'VALUE':>12}  {'MAX / CRIT':<18}  {'SOURCE':<18}  {'LABEL'}"
        )
        lines.append(f"{'-' * 12}  {'-' * 12}  {'-' * 18}  {'-' * 18}  {'-' * 20}")
        for item in report.readings:
            if item.rpm is not None:
                val_str = f"{item.rpm} RPM"
            elif item.temperature_celsius is not None:
                val_str = f"{item.temperature_celsius:.1f} C"
            else:
                val_str = "N/A"
            max_str = f"{item.max_celsius:.1f} C" if item.max_celsius is not None else "-"
            crit_str = (
                f"{item.critical_celsius:.1f} C" if item.critical_celsius is not None else "-"
            )
            limits = f"{max_str} / {crit_str}"
            lines.append(
                f"{item.category:<12}  {val_str:>12}  {limits:<18}  {item.source:<18}  {item.label}"
            )

    _append_availability_notes(lines, report.availability_notes)
    return "\n".join(lines)


def format_hardware_power_state(report: HardwarePowerStateData) -> str:
    """Render AC/battery power source, active OS power plan, battery health, and wake events."""
    lines = [
        "Hardware Power State",
        "====================",
        f"Power Source     : {report.power_source}",
        f"Active Power Plan: {report.active_power_plan or 'N/A'}",
        "",
        "Batteries",
        "---------",
    ]
    if not report.batteries:
        lines.append("No physical batteries detected.")
    else:
        for bat in report.batteries:
            chg = f"{bat.charge_percent:.1f}%" if bat.charge_percent is not None else "N/A"
            des = f"{bat.design_capacity_mwh} mWh" if bat.design_capacity_mwh is not None else "N/A"
            full = (
                f"{bat.full_charge_capacity_mwh} mWh"
                if bat.full_charge_capacity_mwh is not None
                else "N/A"
            )
            wear = f"{bat.wear_percent:.1f}%" if bat.wear_percent is not None else "N/A"
            cycles = str(bat.cycle_count) if bat.cycle_count is not None else "N/A"
            eta = "N/A"
            if bat.time_to_empty_seconds is not None:
                eta = f"{format_duration_seconds(bat.time_to_empty_seconds)} remaining"
            elif bat.time_to_full_seconds is not None:
                eta = f"{format_duration_seconds(bat.time_to_full_seconds)} until full"
            lines.extend(
                [
                    f"- {bat.name} ({bat.vendor or 'N/A'} {bat.model or 'N/A'}) [{bat.state}]",
                    f"  Charge / ETA    : {chg} ({eta})",
                    f"  Capacity (F/D)  : {full} / {des} (wear: {wear}, cycles: {cycles})",
                ]
            )

    lines.append("")
    lines.append("Recent Wake Events")
    lines.append("------------------")
    if not report.recent_wake_events:
        lines.append("No recent wake events available.")
    else:
        for wake in report.recent_wake_events:
            wtype = f"[{wake.wake_type}] " if wake.wake_type else ""
            ts = f"{wake.timestamp} " if wake.timestamp else ""
            lines.append(f"- {ts}{wtype}{wake.reason} (source: {wake.source})")

    _append_availability_notes(lines, report.availability_notes)
    return "\n".join(lines)


def format_storage_tree(report: StorageTreeData) -> str:
    """Render hierarchical disk space tree, top dirs/files, and optional SHA-256 duplicates."""
    lines = [
        "Storage Space Explorer (Read-Only)",
        "==================================",
        f"Root Path        : {report.root_path}",
        f"Max Depth        : {report.max_depth}",
        f"Total Size       : {format_bytes(report.total_bytes)}",
        f"Walked Entries   : {report.walked_entries} "
        f"({report.total_files} files, {report.total_directories} dirs)",
        f"Symlinks Skipped : {report.skipped_symlinks}",
        f"Permission Denied: {report.skipped_permission_denied}",
        f"Truncated        : {'yes' if report.truncated else 'no'}",
    ]
    if report.truncation_reasons:
        lines.append(f"Truncation Why   : {', '.join(report.truncation_reasons)}")

    lines.append("")
    lines.append("Directory Tree")
    lines.append("--------------")
    _render_tree_node(report.tree, prefix="", is_last=True, is_root=True, out=lines)

    lines.append("")
    lines.append("Top Directories")
    lines.append("---------------")
    if not report.top_directories:
        lines.append("None.")
    else:
        for d in report.top_directories:
            lines.append(f"{format_bytes(d.size_bytes):>12}  ({d.file_count} files)  {d.path}")

    lines.append("")
    lines.append("Top Files")
    lines.append("---------")
    if not report.top_files:
        lines.append("None.")
    else:
        for f in report.top_files:
            lines.append(f"{format_bytes(f.size_bytes):>12}  {f.path}")

    if report.duplicate_scan_enabled:
        lines.append("")
        lines.append(
            f"Duplicate File Groups ({len(report.duplicate_groups)} groups, "
            f"reclaimable: {format_bytes(report.total_duplicate_reclaimable_bytes)})"
        )
        lines.append("-" * 72)
        if not report.duplicate_groups:
            lines.append("No duplicate files meeting the minimum size threshold were found.")
        else:
            for grp in report.duplicate_groups:
                lines.append(
                    f"- SHA-256 {grp.sha256[:16]}...  each={format_bytes(grp.file_size_bytes)}  "
                    f"reclaimable={format_bytes(grp.reclaimable_bytes)}  ({len(grp.paths)} copies)"
                )
                for p in grp.paths:
                    lines.append(f"    {p}")

    return "\n".join(lines)


def _render_tree_node(
    node: StorageTreeNodeData,
    *,
    prefix: str,
    is_last: bool,
    is_root: bool,
    out: list[str],
) -> None:
    if is_root:
        out.append(f"{node.name} [{format_bytes(node.size_bytes)}, {node.file_count} files]")
        child_prefix = ""
    else:
        branch = "`-- " if is_last else "|-- "
        out.append(
            f"{prefix}{branch}{node.name} "
            f"[{format_bytes(node.size_bytes)}, {node.file_count} files]"
        )
        child_prefix = prefix + ("    " if is_last else "|   ")

    for idx, child in enumerate(node.children):
        _render_tree_node(
            child,
            prefix=child_prefix,
            is_last=(idx == len(node.children) - 1),
            is_root=False,
            out=out,
        )


def format_network_interfaces(report: NetworkInterfacesData) -> str:
    """Render read-only network interfaces, counters, DNS/gateway, and warm session rates."""
    dns_str = ", ".join(report.dns_servers) if report.dns_servers else "N/A"
    warm_str = "warm delta" if report.warm_throughput_sampled else "cold snapshot (N/A)"
    lines = [
        f"Network Interfaces ({len(report.interfaces)} detected)",
        "=" * 78,
        f"Default Gateway : {report.default_gateway or 'N/A'}",
        f"DNS Servers     : {dns_str}",
        f"Throughput Mode : {warm_str}",
        "",
    ]
    if not report.interfaces:
        lines.append("No network interfaces detected.")
    else:
        for iface in report.interfaces:
            state_badge = "UP" if iface.is_up else "DOWN"
            spd = f", {iface.link_speed_mbps} Mbps" if iface.link_speed_mbps is not None else ""
            mac = iface.mac_address or "N/A"
            addrs = iface.ipv4_addresses + iface.ipv6_addresses
            addr_str = ", ".join(addrs) if addrs else "none"
            rx_rate = (
                f"{format_bytes(int(iface.rx_bytes_per_sec))}/s"
                if iface.rx_bytes_per_sec is not None
                else "N/A"
            )
            tx_rate = (
                f"{format_bytes(int(iface.tx_bytes_per_sec))}/s"
                if iface.tx_bytes_per_sec is not None
                else "N/A"
            )
            lines.extend(
                [
                    f"[{state_badge:<4}] {iface.name} ({iface.interface_type}{spd})  MAC: {mac}",
                    f"  Addresses : {addr_str}",
                    (
                        f"  Traffic   : RX {format_bytes(iface.rx_bytes_total)} ({rx_rate})  |  "
                        f"TX {format_bytes(iface.tx_bytes_total)} ({tx_rate})"
                    ),
                ]
            )

    _append_availability_notes(lines, report.availability_notes)
    return "\n".join(lines)


def format_network_connections(report: NetworkConnectionsData) -> str:
    """Render unprivileged active TCP/UDP sockets, listeners, and owning PIDs."""
    count_desc = (
        f"{report.returned_connection_count} of {report.matched_connection_count} matched / "
        f"{report.total_connection_count} total"
        if report.matched_connection_count != report.total_connection_count
        else f"{report.returned_connection_count} of {report.total_connection_count} total"
    )
    lines = [
        f"Network Connections (showing {count_desc})",
        "=" * 92,
        f"{'PROTO':<6}  {'LOCAL':<26}  {'REMOTE':<26}  {'STATE':<13}  {'PID':>7}  {'PROCESS'}",
        f"{'-' * 6}  {'-' * 26}  {'-' * 26}  {'-' * 13}  {'-' * 7}  {'-' * 16}",
    ]
    if not report.connections:
        lines.append("No active network connections matched the filter criteria.")
    else:
        for conn in report.connections:
            proto_label = f"{conn.protocol}{conn.ip_version}"
            local_ep = _format_socket_endpoint(conn.local_addr, conn.local_port, conn.ip_version)
            if conn.remote_addr is not None and conn.remote_port is not None:
                remote_ep = _format_socket_endpoint(
                    conn.remote_addr, conn.remote_port, conn.ip_version
                )
            else:
                remote_ep = "*:*"
            pid_str = str(conn.pid) if conn.pid is not None else "-"
            proc_str = conn.process_name or ("-" if conn.pid is None else "N/A")
            lines.append(
                f"{proto_label:<6}  {local_ep:<26}  {remote_ep:<26}  "
                f"{conn.state:<13}  {pid_str:>7}  {proc_str}"
            )

    _append_availability_notes(lines, report.availability_notes)
    return "\n".join(lines)


def _format_socket_endpoint(addr: str, port: int, ip_version: int) -> str:
    if ip_version == 6:
        return f"[{addr}]:{port}"
    return f"{addr}:{port}"


def format_logs_recent(report: LogsRecentData) -> str:
    """Render recent OS error/boot events and crash dump metadata in plain English."""
    sandbox_tag = " [SANDBOX]" if report.sandbox_active else ""
    dumps_tag = "included" if report.include_crash_dumps else "excluded"
    lines = [
        (
            f"Crash & Boot Timeline{sandbox_tag} "
            f"(last {report.since_hours}h, severity >= {report.severity_filter}, "
            f"crash dumps: {dumps_tag})"
        ),
        "=" * 92,
        f"Showing {report.returned_count} of {report.total_matched_count} matched event(s)",
    ]
    if not report.events:
        lines.append("No matching OS errors, boot warnings, or crash dumps found in window.")
    else:
        for ev in report.events:
            ev_id_str = f" [id={ev.event_id}]" if ev.event_id else ""
            lines.append(
                f"[{ev.timestamp_iso}] [{ev.severity.upper():<8}] "
                f"({ev.category}) {ev.source}{ev_id_str}"
            )
            lines.append(f"  Summary : {ev.summary}")
            if ev.artifact_path:
                lines.append(f"  Artifact: {ev.artifact_path}")

    _append_availability_notes(lines, report.availability_notes)
    return "\n".join(lines)


def format_diag_record_receipt(receipt: TraceRecordReceipt) -> str:
    """Render a summary receipt after `sysdoc diag record` completes."""
    lines = [
        f"Workload Trace Recorded ({receipt.trace_id})",
        "=" * 78,
        f"Output Path   : {receipt.output_path}",
        f"Samples       : {receipt.sample_count} ({receipt.total_duration_ms} ms)",
        f"Stop Reason   : {receipt.stop_reason}",
        f"File Size     : {format_bytes(receipt.size_bytes)} (SHA-256: {receipt.sha256[:16]}...)",
    ]
    if receipt.workload_result is not None:
        wl = receipt.workload_result
        lines.append(
            f"Workload      : {' '.join(wl.command)} "
            f"(exit={wl.exit_code}, timed_out={wl.timed_out}, {wl.duration_ms} ms)"
        )
    return "\n".join(lines)


def format_diag_analysis(report: DiagnosticsAnalysisReport) -> str:
    """Render evidence-based workload diagnostics findings."""
    lines = [
        f"Workload Diagnostics Analysis ({report.trace_id})",
        "=" * 86,
        f"Trace File     : {report.trace_path}",
        f"Samples        : {report.sample_count} ({report.total_duration_ms} ms)",
        f"Overall Status : {report.overall_status.upper()}",
    ]
    if report.workload_result is not None:
        wl = report.workload_result
        lines.append(
            f"Workload       : {' '.join(wl.command)} "
            f"(exit={wl.exit_code}, timed_out={wl.timed_out})"
        )

    for sec_key, sec in report.analyzers.items():
        lines.append("")
        reason_str = f" [{sec.reason}]" if sec.reason else ""
        lines.append(f"[{sec.status.upper():<17}] {sec_key}{reason_str}")
        lines.append(f"  Summary : {sec.summary}")
        for finding in sec.findings:
            lines.append(f"  * [{finding.severity.upper()}] {finding.title} ({finding.finding_id})")
            lines.append(f"    {finding.explanation}")
            for ev in finding.evidence:
                lines.append(
                    f"    - Evidence (tick #{ev.sample_index} @ {ev.timestamp_iso}): "
                    f"{ev.field} = {ev.measured_value} {ev.unit} (threshold {ev.threshold})"
                )
    return "\n".join(lines)


def format_baseline_capture_receipt(receipt: BaselineCaptureReceipt) -> str:
    """Render a summary receipt after `sysdoc baseline capture` completes."""
    lbl = f" [{receipt.label}]" if receipt.label else ""
    lines = [
        f"Golden Baseline Captured{lbl}",
        "=" * 78,
        f"Output Path     : {receipt.output_path}",
        f"Captured (UTC)  : {receipt.captured_at_iso}",
        f"Payload SHA-256 : {receipt.payload_sha256}",
        f"Inventory       : {receipt.startup_entry_count} startup entries, "
        f"{receipt.listening_port_count} listening ports, "
        f"{receipt.available_tool_count} available developer tools",
    ]
    return "\n".join(lines)


def format_baseline_diff(report: BaselineDiffReport) -> str:
    """Render deterministic configuration drift between a golden baseline and target state."""
    badge = "DRIFT DETECTED" if report.drift_detected else "NO DRIFT"
    lines = [
        f"Golden Baseline Drift Report [{badge}]",
        "=" * 86,
        f"Baseline : {report.baseline_source} (sha256={report.baseline_sha256[:16]}...)",
        f"Target   : {report.target_source}",
        f"Changes  : {report.total_changes}",
    ]
    if not report.changes:
        lines.append("System state matches the verified golden baseline.")
    else:
        lines.append("")
        for chg in report.changes:
            lines.append(f"  [{chg.change_type.upper():<7}] {chg.category:<16} {chg.key}")
            if chg.before is not None:
                lines.append(f"    before: {chg.before}")
            if chg.after is not None:
                lines.append(f"    after : {chg.after}")
    return "\n".join(lines)


def format_report_write_receipt(receipt: ReportWriteReceipt) -> str:
    """Render a terminal receipt when `sysdoc report generate --output` writes to disk."""
    return (
        f"Health report written to {receipt.output_path} "
        f"(format={receipt.report_format}, size={format_bytes(receipt.size_bytes)}, "
        f"sha256={receipt.sha256})"
    )


def format_bundle_export_receipt(receipt: BundleExportReceipt) -> str:
    """Render a terminal receipt after `sysdoc bundle export` creates an archive."""
    red_label = "ENABLED (privacy-safe default)" if receipt.redacted else "DISABLED (--no-redact)"
    total_redactions = sum(receipt.redaction_counts.values())
    lines = [
        "Support Bundle Exported",
        "=" * 78,
        f"Output Path : {receipt.output_path}",
        f"Format      : {receipt.archive_format} ({receipt.file_count} files, "
        f"{format_bytes(receipt.size_bytes)})",
        f"Redaction   : {red_label} ({total_redactions} token replacement(s))",
        f"SHA-256     : {receipt.sha256}",
    ]
    return "\n".join(lines)


def format_bundle_verify_report(report: BundleVerifyReport) -> str:
    """Render verification results for `sysdoc bundle verify`."""
    badge = "VALID" if report.valid else "INVALID"
    lines = [
        f"Support Bundle Verification [{badge}]",
        "=" * 78,
        f"Bundle Path    : {report.bundle_path}",
        f"Archive Format : {report.archive_format}",
        f"Files Verified : {report.files_verified}",
        f"Redacted Flag  : {report.redacted}",
    ]
    if report.failure_reason:
        lines.append(f"Failure Reason : {report.failure_reason}")
    return "\n".join(lines)


def format_guard_deny_zones(report: dict[str, Any]) -> str:
    """Render `sysdoc guard deny-zones {list,add,remove}` outcomes."""
    action = report.get("action")
    lines = [
        "SysDoc User-Defined Deny Zones",
        "==============================",
        f"Config File : {report.get('file_path', '')}",
    ]
    if action in ("added", "already_present", "removed"):
        lines.append(f"Action      : {action} ({report.get('path', '')})")
    else:
        lines.append(f"Status      : {report.get('user_deny_zones_status', 'none')}")
        if report.get("user_deny_zones_error"):
            lines.append(f"Error       : {report['user_deny_zones_error']}")

    zones = report.get("user_deny_zones", [])
    lines.append(f"Active Zones: {len(zones)}")
    if not zones:
        lines.append(
            "No user-defined deny zones configured (built-in DenyZonePolicy floor active)."
        )
    else:
        for z in zones:
            lines.append(f"- {z}")
    return "\n".join(lines)


def format_bloat_profiles(profiles: Sequence[dict[str, Any]]) -> str:
    """Render built-in developer bloat cleanup profiles."""
    lines = [
        "Developer Bloat Cleanup Profiles",
        "================================",
    ]
    for prof in profiles:
        scope = (
            "workspace root required"
            if prof.get("requires_workspace_root")
            else "allowlisted user cache roots only (root_path forbidden)"
        )
        lines.extend(
            [
                f"[{prof['name']}] ({scope})",
                f"  Targets     : {prof['description']}",
                f"  Verification: {prof['verification_rule']}",
            ]
        )
    return "\n".join(lines)


def format_diag_compare(report: TraceComparisonReport) -> str:
    """Render controlled A/B workload trace comparison report with cited evidence."""
    env_badge = "VALID" if report.environment_valid else "MISMATCH / INVALID"
    lines = [
        f"Controlled A/B Workload Comparison [{report.verdict.upper()}]",
        "=" * 88,
        f"Verdict           : {report.verdict}",
        f"Reason            : {report.verdict_reason}",
        f"Environment Check : {env_badge}",
        (
            f"Baseline (A)      : {report.baseline_trace_id} "
            f"({report.baseline_sample_count} samples @ {report.baseline_started_at_iso}) "
            f"[{report.baseline_path}]"
        ),
        (
            f"Candidate (B)     : {report.candidate_trace_id} "
            f"({report.candidate_sample_count} samples @ {report.candidate_started_at_iso}) "
            f"[{report.candidate_path}]"
        ),
        "",
        "Environmental Validity Checks",
        "-----------------------------",
    ]
    for chk in report.validity_checks:
        lines.append(f"  [{chk.status.upper():<11}] {chk.check_id}: {chk.summary}")

    if report.external_metric is not None:
        ext = report.external_metric
        pct_str = f" ({ext.delta_percent:+.2f}%)" if ext.delta_percent is not None else " (n/a %)"
        lines.extend(
            [
                "",
                "External Benchmark Metric",
                "-------------------------",
                (
                    f"  [{ext.outcome.upper():<13}] {ext.label} ({ext.polarity}): "
                    f"{ext.baseline_value} -> {ext.candidate_value} "
                    f"(delta={ext.delta_abs}{pct_str})"
                ),
            ]
        )

    lines.extend(
        [
            "",
            "Telemetry Metric Deltas",
            "-----------------------",
        ]
    )
    for m in report.metrics:
        if m.baseline_value is None or m.candidate_value is None:
            note_sfx = f" ({m.note})" if m.note else ""
            lines.append(f"  [{m.outcome.upper():<17}] {m.label}: unavailable{note_sfx}")
            continue
        pct_str = f" ({m.delta_percent:+.2f}%)" if m.delta_percent is not None else ""
        ts_str = ""
        if m.baseline_timestamp_iso and m.candidate_timestamp_iso:
            ts_str = f" [A@{m.baseline_timestamp_iso} vs B@{m.candidate_timestamp_iso}]"
        lines.append(
            f"  [{m.outcome.upper():<17}] {m.label} ({m.unit}): "
            f"{m.baseline_value} -> {m.candidate_value} (delta={m.delta_abs}{pct_str}){ts_str}"
        )

    if report.availability_notes:
        lines.extend(
            [
                "",
                "Availability Notes",
                "------------------",
            ]
        )
        for note in report.availability_notes:
            lines.append(f"- {note}")

    return "\n".join(lines)


def format_tuning_list(report: TuningListData) -> str:
    """Render reversible unprivileged OS/sandbox tuning levers."""
    sandbox_tag = " [SANDBOX]" if report.sandbox_active else ""
    apply_note = "yes" if report.lock_mode_allows_apply else "no (requires elevated_maintenance)"
    lines = [
        (
            f"Reversible Tuning Levers{sandbox_tag} "
            f"({report.modifiable_count} of {report.total_count} modifiable)"
        ),
        "=" * 88,
        f"Lock Mode       : {report.lock_mode} (apply permitted: {apply_note})",
    ]
    if not report.levers:
        lines.append("No tuning levers discovered.")
    else:
        for lv in report.levers:
            mod_str = (
                "modifiable"
                if lv.modifiable
                else f"read-only ({lv.unmodifiable_reason or 'restricted'})"
            )
            cur_disp = (
                f"{lv.current_value_id} ({lv.current_label})"
                if lv.current_value_id and lv.current_label
                else (lv.current_value_id or lv.current_label or "unavailable")
            )
            lines.extend(
                [
                    "",
                    f"[{lv.lever_id}] {lv.title}  ({lv.backend} | {mod_str})",
                    f"  Current : {cur_disp}",
                ]
            )
            if lv.options:
                lines.append("  Options :")
                for opt in lv.options:
                    mark = "*" if opt.is_active else " "
                    lines.append(f"    {mark} {opt.value_id} — {opt.label}")

    _append_availability_notes(lines, report.availability_notes)
    return "\n".join(lines)


def format_tuning_preview(preview: TuningPreviewData) -> str:
    """Render dry-run reversible tuning mutation preview and `sd2.` approval token."""
    cur_disp = (
        f"{preview.current_value_id} ({preview.current_label})"
        if preview.current_value_id and preview.current_label
        else (preview.current_value_id or "unknown")
    )
    prop_disp = f"{preview.proposed_value_id} ({preview.proposed_label})"
    apply_note = "yes" if preview.lock_mode_allows_apply else "no (requires elevated_maintenance)"
    backup_note = "yes" if preview.will_create_backup else "no (restoring verified backup)"
    lines = [
        f"Reversible Tuning Preview ({preview.action.upper()} - Dry-Run)",
        "=" * 58,
        f"Lever ID          : {preview.lever_id} ({preview.kind})",
        f"Backend           : {preview.backend}",
        f"Transition        : {cur_disp} -> {prop_disp}",
        f"Lock Mode         : {preview.lock_mode}",
        f"Apply Permitted   : {apply_note}",
        f"Sandbox Active    : {'yes' if preview.sandbox_active else 'no'}",
        f"Backup Before Edit: {backup_note}",
    ]
    if preview.backup_id:
        lines.append(f"Source Backup ID  : {preview.backup_id}")
    lines.extend(
        [
            f"Summary           : {preview.diff_summary}",
            f"Manifest SHA-256  : {preview.manifest_sha256}",
            f"Approval Token    : {preview.approval_token}",
            f"Expires Epoch ms  : {preview.expires_at_epoch_ms}",
        ]
    )
    return "\n".join(lines)


def format_tuning_apply(result: TuningApplyData) -> str:
    """Render reversible tuning execution outcome, backup receipt, and audit hash linkage."""
    prev_val = result.previous_value_id or "unknown"
    lines = [
        f"Reversible Tuning Applied ({result.action.upper()})",
        "=" * 48,
        f"Status             : {result.status}",
        f"Lever ID           : {result.lever_id} ({result.backend})",
        (
            f"Transition         : {prev_val} -> {result.resulting_value_id} "
            f"({result.resulting_label})"
        ),
        f"Lock Mode          : {result.lock_mode}",
        f"Backup ID          : {result.backup_id}",
        f"Backup Path        : {result.backup_path}",
        f"Backup Verified    : {'yes' if result.backup_verified else 'NO'}",
        f"Post-Check Verified: {'yes' if result.post_check_verified else 'NO'}",
        f"Audit Sequence     : {result.audit_sequence}",
        f"Audit Entry Hash   : {result.audit_entry_hash}",
    ]
    return "\n".join(lines)


def format_tuning_backups(report: TuningBackupsData) -> str:
    """Render authenticated reversible tuning backup snapshots and HMAC/SHA-256 status."""
    lines = [
        f"Tuning Backups (showing {report.returned_backups} of {report.total_backups})",
        f"Directory: {report.backups_dir}",
        "=" * 88,
    ]
    if not report.backups:
        lines.append("No tuning backups recorded yet.")
        return "\n".join(lines)

    for item in report.backups:
        integrity = "VALID" if item.checksum_valid else "CORRUPT"
        lines.append(
            f"[{item.backup_id}] {integrity:<7}  lever={item.lever_id}  "
            f"backend={item.backend}  orig={item.original_value_id} ({item.original_label})"
        )
        if item.corrupt_reason:
            lines.append(f"  Error: {item.corrupt_reason}")
    return "\n".join(lines)


def format_startup_set_preview(report: StartupSetPreviewReport) -> str:
    """Render batch startup-set dry-run preview."""
    apply_note = "yes" if report.lock_mode_allows_apply else "no (requires elevated_maintenance)"
    lines = [
        f"Startup Set Preview ({report.action.upper()} - {report.entry_count} entry/entries)",
        "=" * 78,
        f"Lock Mode       : {report.lock_mode} (apply permitted: {apply_note})",
        f"Sandbox Active  : {'yes' if report.sandbox_active else 'no'}",
        "",
    ]
    for item in report.items:
        cur = item.current_state or "absent"
        lines.append(
            f"- [{item.entry_id}] {item.name}: {cur} -> {item.proposed_state} ({item.location})"
        )
    return "\n".join(lines)


def format_startup_set_apply(result: StartupSetApplyResult) -> str:
    """Render startup-set apply receipt (including partial-failure rollback receipts)."""
    lines = [
        f"Startup Set Apply Receipt [{result.status.upper()}]",
        "=" * 78,
        f"Action          : {result.action}",
        f"Applied Entries : {result.applied_count} / {len(result.requested_entry_ids)}",
        f"Receipt Path    : {result.output_path}",
        f"Payload SHA-256 : {result.payload_sha256}",
    ]
    if result.failed_entry_id:
        err_msg = (
            result.failure_error.get("message", "unknown failure")
            if isinstance(result.failure_error, dict)
            else "unknown failure"
        )
        lines.append(f"Failed Entry    : {result.failed_entry_id} ({err_msg})")
    if result.applied_entries:
        lines.append("")
        lines.append("Backed-Up Applied Entries")
        lines.append("-------------------------")
        for item in result.applied_entries:
            prev = item.previous_state or "absent"
            lines.append(
                f"- [{item.entry_id}] {item.name}: {prev} -> {item.resulting_state}  "
                f"backup={item.backup_id}  audit_seq={item.audit_sequence}"
            )
    return "\n".join(lines)


def format_startup_set_restore(result: StartupSetRestoreResult) -> str:
    """Render startup-set batch rollback summary."""
    lines = [
        f"Startup Set Restored ({result.restored_count} entry/entries)",
        "=" * 78,
        f"Source Receipt  : {result.source_receipt_path} (status={result.source_receipt_status})",
        f"Receipt SHA-256 : {result.source_receipt_sha256}",
        "",
    ]
    for item in result.restored_entries:
        prev = item.previous_state or "absent"
        lines.append(
            f"- [{item.entry_id}] {item.name}: {prev} -> {item.resulting_state}  "
            f"(from backup {item.source_backup_id}, audit_seq={item.audit_sequence})"
        )
    return "\n".join(lines)


def format_services_list(report: ServicesListData) -> str:
    """Render cross-OS read-only service discovery (`services.list`)."""
    sb = " [SANDBOX]" if report.sandbox_active else ""
    lines = [
        f"OS Services Inventory{sb} (showing {report.returned_count} of "
        f"{report.matched_count} matched / {report.total_count} total)",
        "=" * 94,
        f"{'STATE':<10}  {'START':<9}  {'SCOPE':<7}  {'PID':>7}  {'NAME':<28}  {'BINARY / SOURCE'}",
        f"{'-' * 10}  {'-' * 9}  {'-' * 7}  {'-' * 7}  {'-' * 28}  {'-' * 24}",
    ]
    if not report.services:
        lines.append("No services matched the filter criteria.")
    else:
        for s in report.services:
            pid_s = str(s.pid) if s.pid is not None else "-"
            bin_s = s.binary_path or s.source
            lines.append(
                f"{s.state:<10}  {s.start_mode:<9}  {s.scope:<7}  "
                f"{pid_s:>7}  {s.name[:28]:<28}  {bin_s}"
            )
    _append_availability_notes(lines, report.availability_notes)
    return "\n".join(lines)


def format_tasks_list(report: TasksListData) -> str:
    """Render cross-OS read-only scheduled tasks, timers, and cron jobs (`tasks.list`)."""
    sb = " [SANDBOX]" if report.sandbox_active else ""
    lines = [
        f"Scheduled Tasks & Timers{sb} (showing {report.returned_count} of "
        f"{report.matched_count} matched / {report.total_count} total)",
        "=" * 94,
        f"{'STATE':<10}  {'SCOPE':<7}  {'SOURCE':<20}  {'NAME':<28}  {'SCHEDULE / TARGET'}",
        f"{'-' * 10}  {'-' * 7}  {'-' * 20}  {'-' * 28}  {'-' * 24}",
    ]
    if not report.tasks:
        lines.append("No scheduled tasks matched the filter criteria.")
    else:
        for t in report.tasks:
            sched = t.schedule_summary or "-"
            tgt = t.target_binary_path or t.location
            lines.append(
                f"{t.state:<10}  {t.scope:<7}  {t.source[:20]:<20}  "
                f"{t.name[:28]:<28}  [{sched}] {tgt}"
            )
    _append_availability_notes(lines, report.availability_notes)
    return "\n".join(lines)


def format_packages_list(report: PackagesListData) -> str:
    """Render cross-OS read-only installed packages inventory (`packages.list`)."""
    sb = " [SANDBOX]" if report.sandbox_active else ""
    lines = [
        f"Installed Software Packages{sb} (showing {report.returned_count} of "
        f"{report.matched_count} matched / {report.total_count} total)",
        "=" * 94,
        f"{'SOURCE':<18}  {'SCOPE':<7}  {'VERSION':<20}  {'NAME'}",
        f"{'-' * 18}  {'-' * 7}  {'-' * 20}  {'-' * 32}",
    ]
    if not report.packages:
        lines.append("No installed packages matched the filter criteria.")
    else:
        for p in report.packages:
            pub = f" ({p.publisher})" if p.publisher else ""
            lines.append(f"{p.source[:18]:<18}  {p.scope:<7}  {p.version[:20]:<20}  {p.name}{pub}")
    _append_availability_notes(lines, report.availability_notes)
    return "\n".join(lines)


def format_security_posture(report: SecurityPostureData) -> str:
    """Render Tier 1 OS defense posture and binary hygiene anomalies (`security.posture`)."""
    sb = " [SANDBOX]" if report.sandbox_active else ""
    av = report.antivirus
    mac = report.mac_enforcement
    enc = report.disk_encryption
    fw = report.firewall
    reb = report.reboot_pending
    hyg = report.hygiene_summary

    age_s = f"{av.signature_age_hours}h old" if av.signature_age_hours is not None else "N/A"
    lines = [
        f"Tier 1 Host Security Posture{sb}",
        "=" * 84,
        f"Antivirus / EDR   : {av.provider or 'N/A'} "
        f"(installed={av.installed}, realtime={av.realtime_protection_enabled}, "
        f"tamper={av.tamper_protection_enabled})",
        f"AV Signatures     : version={av.signature_version or 'N/A'}, "
        f"engine={av.engine_version or 'N/A'}, freshness={age_s}",
        f"MAC / Integrity   : framework={mac.framework or 'N/A'}, mode={mac.mode or 'N/A'}, "
        f"SIP={mac.sip_enabled}, Gatekeeper={mac.gatekeeper_enabled}",
        f"Disk Encryption   : {enc.status} (provider={enc.provider or 'N/A'}, "
        f"volumes={', '.join(enc.protected_volumes) or 'none'})",
        f"Host Firewall     : {fw.status} "
        f"(provider={fw.provider or 'N/A'}, profiles={fw.profiles})",
        f"Reboot Pending    : {reb.reboot_required} "
        f"({', '.join(reb.reasons) if reb.reasons else 'none'})",
        "",
        f"Startup & Task Binary Hygiene "
        f"({hyg.anomaly_count} anomaly candidate(s) / {hyg.inspected_targets} inspected)",
        "-" * 84,
    ]
    if not report.hygiene_candidates:
        lines.append(
            "No binary hygiene anomalies detected across active startup and scheduled task targets."
        )
    else:
        for c in report.hygiene_candidates:
            lines.append(f"- [{c.candidate_id}] ({c.origin_kind}) {c.origin_name}: {c.target_path}")
            lines.append(f"  Anomalies: {', '.join(c.anomalies)}")

    _append_availability_notes(lines, report.availability_notes)
    return "\n".join(lines)


def format_rules_status(status_obj: dict[str, Any]) -> str:
    """Render managed `uvxv/SysDoc-Rules` status."""
    inst = "INSTALLED & VERIFIED" if status_obj.get("installed") else "NOT INSTALLED (empty)"
    lines = [
        f"SysDoc Managed Security Rules [{inst}]",
        "=" * 78,
        f"Rules Directory   : {status_obj.get('rules_dir')}",
        f"YARA-X Engine     : v{status_obj.get('yara_x_version')}",
        f"Compiled Rules    : {status_obj.get('rules_loaded', 0)} "
        f"({status_obj.get('rule_files_checked', 0)} file(s))",
        f"IOC / Allowlist   : {status_obj.get('ioc_hashes_loaded', 0)} IOC SHA-256 / "
        f"{status_obj.get('allowlist_hashes_loaded', 0)} allowlisted",
        f"Rule Pack SHA-256 : {status_obj.get('rule_pack_sha256') or 'none'}",
    ]
    manifest = status_obj.get("manifest")
    if isinstance(manifest, dict):
        lines.append(
            f"Curated Release   : {manifest.get('pack_name')}@{manifest.get('release_tag')} "
            f"(generated {manifest.get('generated_at_utc')})"
        )
    return "\n".join(lines)


def format_rules_verify(report: RulesVerifyData) -> str:
    """Render `security.rules.verify` output."""
    badge = "VALID" if report.valid else "INVALID"
    lines = [
        f"Security Rule Pack Verification [{badge}]",
        "=" * 78,
        f"Target            : {report.rules_dir} ({report.target_kind})",
        f"YARA-X Version    : {report.yara_x_version}",
        f"Rules Loaded      : {report.rules_loaded} ({report.rule_files_checked} file(s))",
        f"IOC / Allowlist   : {report.ioc_hashes_loaded} IOC / "
        f"{report.allowlist_hashes_loaded} allowlist",
        f"Rule Pack SHA-256 : {report.rule_pack_sha256 or 'none'}",
    ]
    for err in report.compile_errors:
        lines.append(f"  Compile Error: {err}")
    _append_availability_notes(lines, report.availability_notes)
    return "\n".join(lines)


def format_rules_update(receipt: dict[str, Any]) -> str:
    """Render `sysdoc security rules update` receipt."""
    return "\n".join(
        [
            f"Curated Security Rules Updated ({receipt.get('repo')}@{receipt.get('release_tag')})",
            "=" * 78,
            f"Rules Directory   : {receipt.get('rules_dir')}",
            f"Archive           : {receipt.get('archive_filename')} "
            f"(sha256={str(receipt.get('archive_sha256', ''))[:16]}...)",
            f"Rule Pack SHA-256 : {receipt.get('rule_pack_sha256')}",
            f"Loaded            : {receipt.get('rules_loaded')} YARA-X rules, "
            f"{receipt.get('ioc_hashes_loaded')} IOC hashes, "
            f"{receipt.get('allowlist_hashes_loaded')} allowlisted hashes",
        ]
    )


def format_security_scan(report: SecurityScanData) -> str:
    """Render Tier 2 bounded YARA-X + SHA-256 IOC scan findings (`security.scan`)."""
    lines = [
        f"Tier 2 Security Scan [{report.scan_status.upper()}]",
        "=" * 84,
        f"Scope             : {report.scope}",
        f"Rules Source      : {report.rules_dir}",
        f"Rule Pack SHA-256 : {report.rule_pack_sha256 or 'none (no rules configured)'}",
        f"Rules / IOCs      : {report.rules_loaded} YARA-X rules, "
        f"{report.ioc_hashes_loaded} IOC hashes "
        f"(warm cache: {'hit' if report.warm_cache_hit else 'cold'})",
        f"Files Scanned     : {report.files_scanned} / {report.files_discovered} discovered "
        f"({format_bytes(report.total_bytes_scanned)})",
        f"Suppressed/Skipped: {report.files_allowlisted} allowlisted, "
        f"{report.files_skipped_oversized} oversized, {report.files_skipped_symlink} symlinks, "
        f"{report.files_skipped_permission_denied} perm-denied, {report.files_timed_out} timed-out",
        f"Findings          : {report.finding_count}",
    ]
    if report.findings:
        lines.append("")
        lines.append("Matched Findings (Read-Only — Zero Auto-Mutation)")
        lines.append("-" * 84)
        for f in report.findings:
            lines.append(
                f"* [{f.finding_id}] {f.path} "
                f"({format_bytes(f.file_size_bytes)}, sha256={f.content_sha256})"
            )
            for r in f.matched_rules:
                tags_s = f" tags={r.tags}" if r.tags else ""
                lines.append(
                    f"    YARA: {r.namespace}:{r.identifier} "
                    f"(matches={r.match_count}, offsets={r.match_offsets}){tags_s}"
                )
            for ioc in f.matched_iocs:
                lbl = f" ({ioc.label})" if ioc.label else ""
                lines.append(f"    IOC : {ioc.sha256}{lbl}")

    _append_availability_notes(lines, report.availability_notes)
    return "\n".join(lines)


def format_quarantine_list(report: QuarantineListData) -> str:
    """Render `.sdq` quarantine vault metadata (`quarantine.list`)."""
    lines = [
        f"Quarantine Vault (showing {report.returned_items} of {report.total_items})",
        f"Directory: {report.quarantine_dir}",
        "=" * 88,
    ]
    if not report.items:
        lines.append("Quarantine vault is empty.")
        return "\n".join(lines)

    for item in report.items:
        badge = "VALID" if (item.hmac_valid and item.payload_valid) else "CORRUPT"
        fid = f" [finding={item.finding_id}]" if item.finding_id else ""
        lines.append(
            f"[{item.quarantine_id}] {badge:<7}  {format_bytes(item.file_size_bytes):>10}  "
            f"{item.original_path}{fid}"
        )
        if item.corrupt_reason:
            lines.append(f"  Error: {item.corrupt_reason}")
    return "\n".join(lines)


def format_quarantine_preview(preview: QuarantinePreviewData) -> str:
    """Render dry-run `.sdq` quarantine/restore/purge preview and `sd2.` token."""
    apply_note = "yes" if preview.lock_mode_allows_apply else "no (requires elevated_maintenance)"
    lines = [
        f"Quarantine Vault Preview ({preview.action.upper()} - Dry-Run)",
        "=" * 64,
        f"Action            : {preview.action}",
        f"Target Path       : {preview.target_path}",
        f"File Size         : {format_bytes(preview.file_size_bytes)}",
        f"Content SHA-256   : {preview.content_sha256}",
        f"Lock Mode         : {preview.lock_mode} (apply permitted: {apply_note})",
    ]
    if preview.quarantine_id:
        lines.append(f"Quarantine ID     : {preview.quarantine_id}")
    if preview.finding_id:
        lines.append(f"Finding ID        : {preview.finding_id}")
    lines.extend(
        [
            f"Summary           : {preview.diff_summary}",
            f"Manifest SHA-256  : {preview.manifest_sha256}",
            f"Approval Token    : {preview.approval_token}",
            f"Expires Epoch ms  : {preview.expires_at_epoch_ms}",
        ]
    )
    return "\n".join(lines)


def format_quarantine_apply(result: QuarantineApplyData) -> str:
    """Render `.sdq` quarantine vault execution receipt and audit hash linkage."""
    return "\n".join(
        [
            f"Quarantine Vault Action Applied ({result.action.upper()})",
            "=" * 58,
            f"Status             : {result.status}",
            f"Quarantine ID      : {result.quarantine_id}",
            f"Original Path      : {result.original_path}",
            f"Vault Container    : {result.vault_path}",
            f"Content SHA-256    : {result.content_sha256} "
            f"({format_bytes(result.file_size_bytes)})",
            f"Vault Verified     : {'yes' if result.vault_verified else 'NO'}",
            f"Post-Check Verified: {'yes' if result.post_check_verified else 'NO'}",
            f"Audit Sequence     : {result.audit_sequence}",
            f"Audit Entry Hash   : {result.audit_entry_hash}",
        ]
    )


def format_policy_check(report: PolicyCheckReport) -> str:
    """Render declarative `sysdoc policy check` compliance results."""
    badge = "COMPLIANT" if report.compliant else "NON-COMPLIANT"
    lines = [
        f"Declarative Policy Evaluation [{badge}]",
        "=" * 84,
        f"Policy Name : {report.policy_name} ({report.policy_path})",
        f"Evaluated   : {report.rules_passed} / {report.rules_evaluated} rule(s) passed "
        f"({report.violation_count} violation(s))",
        "",
    ]
    for chk in report.checks:
        mark = "PASS" if chk["passed"] else "FAIL"
        lines.append(f"  [{mark}] {chk['rule']}: {chk['detail']}")
    return "\n".join(lines)


def format_schedule_report(report: dict[str, Any]) -> str:
    """Render `sysdoc schedule {status,preview,install,remove}` output."""
    sb = " [SANDBOX]" if report.get("sandbox_active") else ""
    if "schedules" in report:
        lines = [
            f"Opt-In Read-Only Scheduled Watchdogs{sb} (backend: {report.get('backend')})",
            "=" * 82,
        ]
        for s in report.get("schedules", []):
            state = "INSTALLED" if s.get("installed") else "not installed"
            cad = (
                f" ({s['interval']} @ {s['at_time']})"
                if s.get("interval") and s.get("at_time")
                else ""
            )
            lines.append(f"- {s['preset']:<18} [{state}]{cad} -> {s['target_location']}")
        return "\n".join(lines)

    action = report.get("action", "preview")
    lines = [
        f"Opt-In Read-Only Schedule ({str(action).upper()}){sb}",
        "=" * 78,
        f"Backend  : {report.get('backend')}",
        f"Preset   : {report.get('preset')}",
        f"Target   : {report.get('target_location')}",
    ]
    if "interval" in report:
        lines.append(f"Cadence  : {report.get('interval')} @ {report.get('at_time')}")
    if "executable" in report:
        argv_str = " ".join(
            [str(report["executable"]), *[str(a) for a in report.get("arguments", [])]]
        )
        lines.append(f"Command  : {argv_str}")
    if "artifact_preview" in report:
        lines.extend(
            ["", "Artifact Preview", "----------------", str(report["artifact_preview"]).rstrip()]
        )
    return "\n".join(lines)


def format_engine_verify(report: Mapping[str, Any]) -> str:
    """Render `sysdoc engine verify` integrity and Protocol v1 handshake summary."""
    pin_mode = str(report.get("pin_mode", "unpinned_dev"))
    pin_enforced = bool(report.get("pin_enforced", False))
    allow_override = bool(report.get("allow_unpinned_override", False))
    badge = "PINNED & VERIFIED" if pin_enforced else "VERIFIED (UNPINNED DEV)"

    if pin_enforced:
        pin_detail = f"{pin_mode} (SHA-256 enforced before every launch)"
    elif allow_override:
        pin_detail = f"{pin_mode} (SYSDOC_ALLOW_UNPINNED_ENGINE=1 developer override active)"
    else:
        pin_detail = f"{pin_mode} (no manifest or explicit SHA-256 pin active)"

    expected_sha = report.get("expected_sha256")
    manifest_path = report.get("manifest_path")
    size_bytes = int(report.get("size_bytes", 0))
    caps = report.get("capabilities")
    caps_map = caps if isinstance(caps, Mapping) else {}

    lines = [
        f"SysDoc Engine Binary Integrity & Protocol Handshake [{badge}]",
        "=" * 78,
        f"Engine Binary   : {report.get('engine_path')}",
        f"Binary Size     : {format_bytes(size_bytes)} ({size_bytes:,} bytes)",
        f"Platform Key    : {report.get('platform_key')}",
        f"SHA-256 Digest  : {report.get('sha256')}",
        f"Pin Mode        : {pin_detail}",
        f"Expected SHA-256: {expected_sha if expected_sha else 'n/a (unpinned_dev)'}",
        f"Manifest Path   : {manifest_path if manifest_path else 'none'}",
    ]
    if caps_map:
        lines.extend(
            [
                "Protocol Check  : "
                f"{caps_map.get('engine_name', 'sysdoc-cli')} "
                f"v{caps_map.get('engine_version', '?')} | "
                f"Protocol v{caps_map.get('protocol_version', '?')} | "
                f"{caps_map.get('os', '?')}/{caps_map.get('arch', '?')} | "
                f"{caps_map.get('command_count', 0)} commands live",
            ]
        )
    return "\n".join(lines)

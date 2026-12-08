"""Human-readable terminal formatters for SysDoc Phase 1 and Phase 2 outputs."""

from __future__ import annotations

from sysdoc.protocol import (
    AuditListData,
    AuditVerifyData,
    CapabilitiesData,
    GuardStatusData,
    StorageAnalyzeData,
    StorageApplyData,
    StoragePreviewData,
    SystemInfoData,
    SystemProcessesData,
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
    lines = [
        (
            f"Processes (showing {snapshot.returned_process_count} of "
            f"{snapshot.total_process_count} total)"
        ),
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
        lines.append(
            f"seq={entry.sequence}  status={entry.status:<7}  op={entry.operation}  "
            f"mode={entry.lock_mode}  deleted={entry.targets_deleted}/{entry.targets_attempted}  "
            f"reclaimed={format_bytes(entry.bytes_reclaimed)}"
        )
    return "\n".join(lines)


def format_storage_analyze(report: StorageAnalyzeData) -> str:
    """Render read-only storage analysis results."""
    lines = [
        "Storage Usage Analysis",
        "======================",
        f"Root Path        : {report.root_path}",
        f"Total Size       : {format_bytes(report.total_bytes)}",
        f"Files / Dirs     : {report.total_files} files / {report.total_directories} directories",
        f"Symlinks Skipped : {report.total_symlinks_skipped}",
        f"Permission Denied: {report.permission_denied_count}",
        f"Truncated        : {'yes' if report.truncated else 'no'}",
    ]
    if report.truncation_reasons:
        lines.append(f"Truncation Why   : {', '.join(report.truncation_reasons)}")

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

"""Consolidated Markdown and JSON Health Report generator (`sysdoc report generate`)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from sysdoc.baseline.diff import diff_baseline
from sysdoc.diagnostics.analyzers import analyze_trace_file
from sysdoc.engine_client import SessionEngineClient
from sysdoc.formatters import format_bytes, format_duration_seconds
from sysdoc.fs_output import atomic_write_text

ReportFormat = Literal["markdown", "json"]
REPORT_SCHEMA_VERSION = 1
REPORT_KIND = "sysdoc.health_report"


class ReportError(Exception):
    """Raised when health report parameters or referenced artifacts are invalid."""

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
class ReportWriteReceipt:
    """Receipt emitted when `--output <path>` writes a health report to disk."""

    output_path: str
    report_format: ReportFormat
    generated_at_iso: str
    size_bytes: int
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "status": "success",
            "output_path": self.output_path,
            "format": self.report_format,
            "generated_at_iso": self.generated_at_iso,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
        }


def _utc_now_ms_and_iso() -> tuple[int, str]:
    now = datetime.now(UTC)
    epoch_ms = int(now.timestamp() * 1000)
    iso = now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{epoch_ms % 1000:03d}Z"
    return epoch_ms, iso


def build_health_report_from_snapshots(
    *,
    generated_at_epoch_ms: int,
    generated_at_iso: str,
    since_hours: int,
    system_info: dict[str, Any],
    hardware_inventory: dict[str, Any],
    hardware_sensors: dict[str, Any],
    hardware_power_state: dict[str, Any],
    network_interfaces: dict[str, Any],
    listening_connections: dict[str, Any],
    startup_list: dict[str, Any],
    logs_recent: dict[str, Any],
    guard_status: dict[str, Any],
    audit_verify: dict[str, Any],
    audit_list: dict[str, Any],
    diagnostics_analysis: dict[str, Any] | None = None,
    baseline_drift: dict[str, Any] | None = None,
    services_list: dict[str, Any] | None = None,
    security_posture: dict[str, Any] | None = None,
    security_scan: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble a canonical `sysdoc.health_report` dictionary from collected snapshots."""
    entries = list(startup_list.get("entries") or [])
    enabled_user = sum(
        1 for e in entries if e.get("scope") == "user" and e.get("state") == "enabled"
    )
    enabled_sys = sum(
        1 for e in entries if e.get("scope") == "system" and e.get("state") == "enabled"
    )

    services_hook: dict[str, Any] | None = None
    if isinstance(services_list, dict):
        svcs = list(services_list.get("services") or [])
        services_hook = {
            "sandbox_active": bool(services_list.get("sandbox_active", False)),
            "total_count": int(services_list.get("total_count", len(svcs))),
            "running_count": sum(1 for s in svcs if s.get("state") == "running"),
            "auto_start_count": sum(1 for s in svcs if s.get("start_mode") == "auto"),
        }

    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "kind": REPORT_KIND,
        "status": "success",
        "generated_at_epoch_ms": generated_at_epoch_ms,
        "generated_at_iso": generated_at_iso,
        "since_hours": since_hours,
        "system_info": system_info,
        "hardware": {
            "inventory": hardware_inventory,
            "sensors": hardware_sensors,
            "power_state": hardware_power_state,
        },
        "network": {
            "interfaces": network_interfaces,
            "listening_connections": listening_connections,
        },
        "startup_summary": {
            "sandbox_active": bool(startup_list.get("sandbox_active", False)),
            "total_count": int(startup_list.get("total_count", len(entries))),
            "modifiable_count": int(startup_list.get("modifiable_count", 0)),
            "enabled_user_count": enabled_user,
            "enabled_system_count": enabled_sys,
        },
        "crash_and_boot_timeline": logs_recent,
        "guard_and_audit": {
            "guard_status": guard_status,
            "audit_verify": audit_verify,
            "recent_audit_entries": list(audit_list.get("entries") or []),
            "total_audit_entries": int(audit_list.get("total_entries", 0)),
        },
        "diagnostics_analysis": diagnostics_analysis,
        "baseline_drift": baseline_drift,
        "security_hooks": {
            "services": services_hook,
            "security_posture": security_posture,
            "security_scan": security_scan,
        },
    }


def collect_health_report_data(
    *,
    since_hours: int = 24,
    trace_path: str | Path | None = None,
    baseline_path: str | Path | None = None,
    engine_bin: str | Path | None = None,
    timeout_seconds: float = 15.0,
) -> dict[str, Any]:
    """Collect live telemetry, logs, audit verification, and optional trace/baseline findings."""
    if not (1 <= since_hours <= 720):
        raise ReportError(
            "INVALID_SINCE_HOURS",
            f"--since-hours must be between 1 and 720, got {since_hours}.",
        )

    diag_dict: dict[str, Any] | None = None
    if trace_path is not None:
        diag_dict = analyze_trace_file(trace_path).to_dict()

    drift_dict: dict[str, Any] | None = None
    if baseline_path is not None:
        drift_dict = diff_baseline(
            baseline_path,
            engine_bin=engine_bin,
            timeout_seconds=timeout_seconds,
        ).to_dict()

    with SessionEngineClient(
        engine_bin=engine_bin,
        timeout_seconds=timeout_seconds,
    ) as session:
        sys_env = session.call("system.info", {"sample_cpu_usage": True})
        hw_inv = session.call("hardware.inventory", {})
        hw_sens = session.call("hardware.sensors", {})
        hw_pwr = session.call("hardware.power_state", {})
        net_if = session.call("network.interfaces", {})
        net_conn = session.call(
            "network.connections",
            {"listening_only": True, "limit": 100},
        )
        st_list = session.call("startup.list", {})
        logs_env = session.call(
            "logs.recent",
            {
                "since_hours": since_hours,
                "severity": "warning",
                "limit": 50,
                "include_crash_dumps": True,
            },
        )
        grd_env = session.call("guard.status", {})
        aud_ver = session.call("audit.verify", {})
        aud_lst = session.call("audit.list", {"limit": 20})
        svc_env = session.call("services.list", {"limit": 2000})
        post_env = session.call("security.posture", {"include_hygiene": True})

        assert (
            sys_env.data is not None
            and hw_inv.data is not None
            and hw_sens.data is not None
            and hw_pwr.data is not None
            and net_if.data is not None
            and net_conn.data is not None
            and st_list.data is not None
            and logs_env.data is not None
            and grd_env.data is not None
            and aud_ver.data is not None
            and aud_lst.data is not None
            and svc_env.data is not None
            and post_env.data is not None
        )

    gen_ms, gen_iso = _utc_now_ms_and_iso()
    return build_health_report_from_snapshots(
        generated_at_epoch_ms=gen_ms,
        generated_at_iso=gen_iso,
        since_hours=since_hours,
        system_info=dict(sys_env.data),
        hardware_inventory=dict(hw_inv.data),
        hardware_sensors=dict(hw_sens.data),
        hardware_power_state=dict(hw_pwr.data),
        network_interfaces=dict(net_if.data),
        listening_connections=dict(net_conn.data),
        startup_list=dict(st_list.data),
        logs_recent=dict(logs_env.data),
        guard_status=dict(grd_env.data),
        audit_verify=dict(aud_ver.data),
        audit_list=dict(aud_lst.data),
        diagnostics_analysis=diag_dict,
        baseline_drift=drift_dict,
        services_list=dict(svc_env.data),
        security_posture=dict(post_env.data),
    )


def render_health_report_markdown(report: dict[str, Any]) -> str:
    """Render a `sysdoc.health_report` dictionary into deterministic GitHub-Flavored Markdown."""
    gen_iso = report.get("generated_at_iso", "unknown")
    since_hours = report.get("since_hours", 24)
    sys_info = report.get("system_info", {})
    os_obj = sys_info.get("os", {})
    cpu_obj = sys_info.get("cpu", {})
    mem_obj = sys_info.get("memory", {})

    hw = report.get("hardware", {})
    inv = hw.get("inventory", {})
    board = inv.get("board", {})
    sensors = hw.get("sensors", {})
    power = hw.get("power_state", {})

    cpu_pct = cpu_obj.get("global_usage_percent")
    cpu_pct_str = f"{float(cpu_pct):.1f}%" if cpu_pct is not None else "N/A"
    mem_total = int(mem_obj.get("total_bytes") or 0)
    mem_avail = mem_obj.get("available_bytes")
    mem_avail_str = format_bytes(int(mem_avail)) if mem_avail is not None else "N/A"
    uptime_str = format_duration_seconds(int(os_obj.get("uptime_seconds") or 0))

    os_label = os_obj.get("long_os_version") or os_obj.get("name") or "N/A"
    os_arch = os_obj.get("arch") or "N/A"
    sys_vendor = board.get("system_vendor") or "N/A"
    prod_name = board.get("product_name") or ""
    bios_ver = board.get("bios_version") or "N/A"
    cpu_brand = cpu_obj.get("brand") or "N/A"
    cpu_cores = cpu_obj.get("logical_core_count") or 0
    pwr_src = power.get("power_source") or "unknown"
    pwr_plan = power.get("active_power_plan") or "N/A"

    lines: list[str] = [
        "# SysDoc System Health & Diagnostics Report",
        "",
        f"- **Generated (UTC):** `{gen_iso}`",
        f"- **Log Inspection Window:** Last `{since_hours}` hour(s)",
        "",
        "## 1. Host & Hardware Summary",
        "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| Hostname | `{os_obj.get('hostname') or 'N/A'}` |",
        f"| Operating System | `{os_label}` (`{os_arch}`) |",
        f"| Kernel | `{os_obj.get('kernel_version') or 'N/A'}` |",
        f"| Uptime | `{uptime_str}` |",
        f"| System / Board | `{sys_vendor}` `{prod_name}` (BIOS `{bios_ver}`) |",
        f"| CPU | `{cpu_brand}` (`{cpu_cores}` logical cores, load `{cpu_pct_str}`) |",
        f"| Physical Memory | `{mem_avail_str}` available / `{format_bytes(mem_total)}` total |",
        f"| Power Source & Plan | `{pwr_src}` / `{pwr_plan}` |",
        "",
    ]

    gpus = inv.get("gpus") or []
    if gpus:
        lines.append("### GPUs")
        for g in gpus:
            vram = g.get("vram_bytes")
            vram_s = format_bytes(int(vram)) if vram is not None else "unified/N/A"
            drv_s = g.get("driver_version") or "N/A"
            lines.append(f"- **{g.get('name')}** (VRAM: `{vram_s}`, Driver: `{drv_s}`)")
        lines.append("")

    readings = sensors.get("readings") or []
    lines.append("### User-Space Sensors")
    if not readings:
        s_notes = ", ".join(n.get("reason", "") for n in (sensors.get("availability_notes") or []))
        lines.append(f"- No user-space thermal/fan sensors exposed (`{s_notes or 'none'}`).")
    else:
        for r in readings[:15]:
            t_val = r.get("temperature_celsius")
            rpm_val = r.get("rpm")
            metric = (
                f"{float(t_val):.1f} °C"
                if t_val is not None
                else (f"{int(rpm_val)} RPM" if rpm_val is not None else "N/A")
            )
            lines.append(f"- `{r.get('label')}` ({r.get('category')}): `{metric}`")
    lines.append("")

    # 2. Network & Listening Ports
    net = report.get("network", {})
    ifaces = (net.get("interfaces") or {}).get("interfaces") or []
    up_ifaces = sum(1 for i in ifaces if i.get("is_up"))
    listeners = (net.get("listening_connections") or {}).get("connections") or []
    lines.extend(
        [
            "## 2. Network & Listening Ports",
            "",
            f"- **Interfaces Detected:** `{len(ifaces)}` (`{up_ifaces}` up)",
            f"- **Active Listening Endpoints:** `{len(listeners)}`",
            "",
        ]
    )
    if listeners:
        lines.extend(
            [
                "| Protocol | Local Endpoint | State | Process |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for conn in listeners[:25]:
            proto = f"{conn.get('protocol')}{conn.get('ip_version')}"
            ep = f"{conn.get('local_addr')}:{conn.get('local_port')}"
            proc = conn.get("process_name") or "-"
            lines.append(f"| `{proto}` | `{ep}` | `{conn.get('state')}` | `{proc}` |")
        lines.append("")

    # 3. Startup Summary
    st_sum = report.get("startup_summary", {})
    st_mod = st_sum.get("modifiable_count", 0)
    st_en_user = st_sum.get("enabled_user_count", 0)
    st_en_sys = st_sum.get("enabled_system_count", 0)
    lines.extend(
        [
            "## 3. Startup Configuration Summary",
            "",
            f"- **Total Discovered Entries:** `{st_sum.get('total_count', 0)}`",
            f"- **User-Scoped Modifiable Entries:** `{st_mod}` (`{st_en_user}` enabled)",
            f"- **System-Scoped Read-Only Entries:** `{st_en_sys}` enabled",
            "",
        ]
    )

    # 4. Crash & Boot Timeline
    timeline = report.get("crash_and_boot_timeline", {})
    t_events = timeline.get("events") or []
    t_matched = timeline.get("total_matched_count", 0)
    lines.extend(
        [
            f"## 4. Crash & Boot Timeline (Last {since_hours}h)",
            "",
            f"- **Matched Events:** `{t_matched}` (showing `{len(t_events)}`)",
            "",
        ]
    )
    if not t_events:
        lines.append("No OS errors, boot warnings, or user crash dumps recorded in window.")
        lines.append("")
    else:
        lines.extend(
            [
                "| Timestamp (UTC) | Severity | Category | Source | Summary |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for ev in t_events[:25]:
            clean_sum = str(ev.get("summary") or "").replace("|", "\\|")
            lines.append(
                f"| `{ev.get('timestamp_iso')}` | `{ev.get('severity')}` | "
                f"`{ev.get('category')}` | `{ev.get('source')}` | {clean_sum} |"
            )
        lines.append("")

    # 5. Guard & Audit Integrity
    ga = report.get("guard_and_audit", {})
    g_stat = ga.get("guard_status", {})
    a_ver = ga.get("audit_verify", {})
    a_entries = ga.get("recent_audit_entries") or []
    chain_badge = "VALID" if a_ver.get("valid") else "INVALID / CORRUPTED"
    lock_m = g_stat.get("lock_mode") or "unknown"
    lock_src = g_stat.get("lock_mode_source") or "unknown"
    aud_checked = a_ver.get("entries_checked", 0)
    lines.extend(
        [
            "## 5. Security Guard & Hash-Chained Audit Integrity",
            "",
            f"- **Effective Lock Mode:** `{lock_m}` (source: `{lock_src}`)",
            f"- **Audit Hash Chain:** **{chain_badge}** (`{aud_checked}` record(s) verified)",
            f"- **Total Maintenance Audit Records:** `{ga.get('total_audit_entries', 0)}`",
            "",
        ]
    )
    if a_entries:
        for rec in a_entries[:10]:
            lines.append(
                f"- `seq={rec.get('sequence')}` `{rec.get('operation')}` -> "
                f"`{rec.get('status')}` (`hash={str(rec.get('entry_hash') or '')[:16]}...`)"
            )
        lines.append("")

    # 6. Optional Workload Diagnostics Analysis
    diag = report.get("diagnostics_analysis")
    lines.append("## 6. Workload Diagnostics Findings")
    lines.append("")
    if diag is None:
        lines.append("_No workload trace provided (`--trace` omitted)._")
        lines.append("")
    else:
        lines.append(
            f"- **Trace ID:** `{diag.get('trace_id')}` (`{diag.get('sample_count')}` sample(s), "
            f"overall status: `{diag.get('overall_status')}`)"
        )
        for sec_name, sec in (diag.get("analyzers") or {}).items():
            lines.append(f"- **{sec_name}** (`{sec.get('status')}`): {sec.get('summary')}")
            for finding in sec.get("findings") or []:
                lines.append(
                    f"  - `[{str(finding.get('severity')).upper()}]` **{finding.get('title')}** — "
                    f"{finding.get('explanation')}"
                )
        lines.append("")

    # 7. Optional Golden Baseline Drift
    drift = report.get("baseline_drift")
    lines.append("## 7. Golden Baseline Configuration Drift")
    lines.append("")
    if drift is None:
        lines.append("_No golden baseline provided (`--baseline` omitted)._")
        lines.append("")
    else:
        lines.append(f"- **Baseline SHA-256:** `{drift.get('baseline_sha256')}`")
        lines.append(
            f"- **Drift Detected:** `{drift.get('drift_detected')}` "
            f"(`{drift.get('total_changes', 0)}` change(s))"
        )
        for chg in (drift.get("changes") or [])[:25]:
            lines.append(
                f"  - `[{chg.get('change_type')}]` `{chg.get('category')}` -> `{chg.get('key')}`"
            )
        lines.append("")

    # 8. Additive Security & Service Hooks
    hooks = report.get("security_hooks", {})
    svc_hook = hooks.get("services")
    post_hook = hooks.get("security_posture")
    scan_hook = hooks.get("security_scan")
    lines.extend(["## 8. Service Inventory & Security Posture", ""])
    if isinstance(svc_hook, dict):
        lines.append(
            f"- **Services Discovered:** `{svc_hook.get('total_count', 0)}` "
            f"(`{svc_hook.get('running_count', 0)}` running, "
            f"`{svc_hook.get('auto_start_count', 0)}` auto-start)"
        )
    else:
        lines.append(f"- **Services Snapshot:** `{svc_hook}`")
    if isinstance(post_hook, dict):
        av_obj = post_hook.get("antivirus") or {}
        fw_obj = post_hook.get("firewall") or {}
        enc_obj = post_hook.get("disk_encryption") or {}
        hyg_obj = post_hook.get("hygiene_summary") or {}
        lines.append(
            f"- **Antivirus / Endpoint Protection:** `{av_obj.get('provider') or 'N/A'}` "
            f"(installed=`{av_obj.get('installed')}`, "
            f"realtime=`{av_obj.get('realtime_protection_enabled')}`)"
        )
        lines.append(
            f"- **Firewall & Disk Encryption:** firewall=`{fw_obj.get('status', 'unknown')}`, "
            f"encryption=`{enc_obj.get('status', 'unknown')}`"
        )
        lines.append(
            f"- **Binary Hygiene Anomalies:** `{hyg_obj.get('anomaly_count', 0)}` "
            f"across `{hyg_obj.get('inspected_targets', 0)}` startup/task target(s)"
        )
    else:
        lines.append(f"- **Security Posture:** `{post_hook}`")
    lines.append(f"- **Security Scan:** `{scan_hook}`")
    lines.append("")
    return "\n".join(lines)


def write_health_report_file(
    report_data: dict[str, Any],
    output_path: str | Path,
    *,
    report_format: ReportFormat = "markdown",
) -> ReportWriteReceipt:
    """Serialize `report_data` in `report_format` and write atomically to `output_path`."""
    if report_format == "json":
        rendered = json.dumps(report_data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    elif report_format == "markdown":
        rendered = render_health_report_markdown(report_data)
    else:
        raise ReportError("INVALID_REPORT_FORMAT", f"Unsupported report format: {report_format!r}.")

    dest = atomic_write_text(output_path, rendered)
    raw_bytes = dest.read_bytes()
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    return ReportWriteReceipt(
        output_path=str(dest),
        report_format=report_format,
        generated_at_iso=str(report_data.get("generated_at_iso") or ""),
        size_bytes=len(raw_bytes),
        sha256=sha256,
    )

"""SysDoc Consolidated Health Report Generator (`sysdoc.reports`)."""

from __future__ import annotations

from sysdoc.reports.generator import (
    REPORT_KIND,
    REPORT_SCHEMA_VERSION,
    ReportError,
    ReportFormat,
    ReportWriteReceipt,
    build_health_report_from_snapshots,
    collect_health_report_data,
    render_health_report_markdown,
    write_health_report_file,
)

__all__ = [
    "REPORT_KIND",
    "REPORT_SCHEMA_VERSION",
    "ReportError",
    "ReportFormat",
    "ReportWriteReceipt",
    "build_health_report_from_snapshots",
    "collect_health_report_data",
    "render_health_report_markdown",
    "write_health_report_file",
]

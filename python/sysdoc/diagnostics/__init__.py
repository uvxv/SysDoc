"""SysDoc Workload Trace Recorder & Evidence-Based Diagnostic Analyzers (`sysdoc.diagnostics`)."""

from __future__ import annotations

from sysdoc.diagnostics.analyzers import (
    analyze_bottlenecks,
    analyze_memory_pressure,
    analyze_power_behavior,
    analyze_thermal_throttling,
    analyze_trace,
    analyze_trace_file,
)
from sysdoc.diagnostics.models import (
    AnalyzerSectionReport,
    DiagnosticFinding,
    DiagnosticsAnalysisReport,
    DiagnosticsError,
    DiagnosticsValidationError,
    EvidenceCitation,
    LoadedTrace,
    TraceFooter,
    TraceHeader,
    TraceRecordReceipt,
    TraceSample,
    WorkloadResult,
)
from sysdoc.diagnostics.recorder import load_trace_file, record_workload_trace

__all__ = [
    "AnalyzerSectionReport",
    "DiagnosticFinding",
    "DiagnosticsAnalysisReport",
    "DiagnosticsError",
    "DiagnosticsValidationError",
    "EvidenceCitation",
    "LoadedTrace",
    "TraceFooter",
    "TraceHeader",
    "TraceRecordReceipt",
    "TraceSample",
    "WorkloadResult",
    "analyze_bottlenecks",
    "analyze_memory_pressure",
    "analyze_power_behavior",
    "analyze_thermal_throttling",
    "analyze_trace",
    "analyze_trace_file",
    "load_trace_file",
    "record_workload_trace",
]

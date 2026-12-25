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
from sysdoc.diagnostics.compare import (
    DEFAULT_MAX_STARTING_CPU_DELTA_PERCENT,
    DEFAULT_MAX_STARTING_TEMP_DELTA_CELSIUS,
    compare_trace_files,
    compare_traces,
)
from sysdoc.diagnostics.models import (
    AnalyzerSectionReport,
    ComparisonVerdict,
    DiagnosticFinding,
    DiagnosticsAnalysisReport,
    DiagnosticsError,
    DiagnosticsValidationError,
    EnvironmentValidityCheck,
    EvidenceCitation,
    LoadedTrace,
    MetricComparisonDelta,
    TraceComparisonReport,
    TraceFooter,
    TraceHeader,
    TraceRecordReceipt,
    TraceSample,
    WorkloadResult,
)
from sysdoc.diagnostics.recorder import load_trace_file, record_workload_trace

__all__ = [
    "DEFAULT_MAX_STARTING_CPU_DELTA_PERCENT",
    "DEFAULT_MAX_STARTING_TEMP_DELTA_CELSIUS",
    "AnalyzerSectionReport",
    "ComparisonVerdict",
    "DiagnosticFinding",
    "DiagnosticsAnalysisReport",
    "DiagnosticsError",
    "DiagnosticsValidationError",
    "EnvironmentValidityCheck",
    "EvidenceCitation",
    "LoadedTrace",
    "MetricComparisonDelta",
    "TraceComparisonReport",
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
    "compare_trace_files",
    "compare_traces",
    "load_trace_file",
    "record_workload_trace",
]

"""Typed models for `sysdoc.diagnostics` workload traces and evidence-based analyzers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

FindingSeverity = Literal["info", "warning", "critical"]
AnalyzerStatus = Literal["normal", "warning", "critical", "insufficient_data"]
ComparisonVerdict = Literal[
    "improved",
    "regressed",
    "no_measurable_difference",
    "inconclusive_environment_mismatch",
]
ValidityCheckStatus = Literal[
    "pass",
    "fail",
    "insufficient_sensor_data",
    "unavailable",
    "not_applicable",
]
MetricPolarity = Literal["higher_is_better", "lower_is_better", "informational"]
MetricDeltaOutcome = Literal[
    "improved",
    "regressed",
    "unchanged",
    "informational",
    "insufficient_data",
]


class DiagnosticsError(Exception):
    """Base exception for `sysdoc.diagnostics` recording and analysis errors."""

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


class DiagnosticsValidationError(DiagnosticsError):
    """Raised when CLI arguments or a trace JSONL file violate schema/bounds rules."""


@dataclass(frozen=True)
class WorkloadResult:
    """Execution outcome of an optional wrapped workload process (`shell=False`)."""

    command: list[str]
    exit_code: int | None
    timed_out: bool
    duration_ms: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "command": list(self.command),
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "duration_ms": self.duration_ms,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> WorkloadResult:
        ec = raw.get("exit_code")
        return cls(
            command=[str(x) for x in raw.get("command", [])],
            exit_code=int(ec) if ec is not None else None,
            timed_out=bool(raw.get("timed_out", False)),
            duration_ms=int(raw.get("duration_ms", 0)),
        )


@dataclass(frozen=True)
class TraceHeader:
    """Line-1 NDJSON header record of a SysDoc workload trace."""

    schema_version: int
    trace_id: str
    started_at_epoch_ms: int
    started_at_iso: str
    interval_seconds: float
    max_duration_seconds: float
    workload_command: list[str] | None
    platform: dict[str, Any]
    hardware_inventory: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_type": "trace_header",
            "schema_version": self.schema_version,
            "trace_id": self.trace_id,
            "started_at_epoch_ms": self.started_at_epoch_ms,
            "started_at_iso": self.started_at_iso,
            "interval_seconds": self.interval_seconds,
            "max_duration_seconds": self.max_duration_seconds,
            "workload_command": list(self.workload_command)
            if self.workload_command is not None
            else None,
            "platform": self.platform,
            "hardware_inventory": self.hardware_inventory,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> TraceHeader:
        wl = raw.get("workload_command")
        return cls(
            schema_version=int(raw["schema_version"]),
            trace_id=str(raw["trace_id"]),
            started_at_epoch_ms=int(raw["started_at_epoch_ms"]),
            started_at_iso=str(raw["started_at_iso"]),
            interval_seconds=float(raw.get("interval_seconds", 1.0)),
            max_duration_seconds=float(raw.get("max_duration_seconds", 5.0)),
            workload_command=[str(x) for x in wl] if isinstance(wl, list) else None,
            platform=dict(raw.get("platform", {})),
            hardware_inventory=dict(raw.get("hardware_inventory", {})),
        )


@dataclass(frozen=True)
class TraceSample:
    """Single warm-session telemetry tick inside a workload trace."""

    sample_index: int
    timestamp_epoch_ms: int
    timestamp_iso: str
    elapsed_ms: int
    system_info: dict[str, Any]
    processes: dict[str, Any]
    sensors: dict[str, Any]
    power_state: dict[str, Any]
    network_interfaces: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_type": "sample",
            "sample_index": self.sample_index,
            "timestamp_epoch_ms": self.timestamp_epoch_ms,
            "timestamp_iso": self.timestamp_iso,
            "elapsed_ms": self.elapsed_ms,
            "system_info": self.system_info,
            "processes": self.processes,
            "sensors": self.sensors,
            "power_state": self.power_state,
            "network_interfaces": self.network_interfaces,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> TraceSample:
        return cls(
            sample_index=int(raw["sample_index"]),
            timestamp_epoch_ms=int(raw["timestamp_epoch_ms"]),
            timestamp_iso=str(raw["timestamp_iso"]),
            elapsed_ms=int(raw.get("elapsed_ms", 0)),
            system_info=dict(raw.get("system_info", {})),
            processes=dict(raw.get("processes", {})),
            sensors=dict(raw.get("sensors", {})),
            power_state=dict(raw.get("power_state", {})),
            network_interfaces=dict(raw.get("network_interfaces", {})),
        )


@dataclass(frozen=True)
class TraceFooter:
    """Final NDJSON summary record of a SysDoc workload trace."""

    schema_version: int
    trace_id: str
    ended_at_epoch_ms: int
    ended_at_iso: str
    sample_count: int
    total_duration_ms: int
    stop_reason: str
    workload_result: WorkloadResult | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_type": "trace_footer",
            "schema_version": self.schema_version,
            "trace_id": self.trace_id,
            "ended_at_epoch_ms": self.ended_at_epoch_ms,
            "ended_at_iso": self.ended_at_iso,
            "sample_count": self.sample_count,
            "total_duration_ms": self.total_duration_ms,
            "stop_reason": self.stop_reason,
            "workload_result": (
                self.workload_result.to_dict() if self.workload_result is not None else None
            ),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> TraceFooter:
        wr = raw.get("workload_result")
        return cls(
            schema_version=int(raw.get("schema_version", 1)),
            trace_id=str(raw["trace_id"]),
            ended_at_epoch_ms=int(raw["ended_at_epoch_ms"]),
            ended_at_iso=str(raw["ended_at_iso"]),
            sample_count=int(raw["sample_count"]),
            total_duration_ms=int(raw["total_duration_ms"]),
            stop_reason=str(raw["stop_reason"]),
            workload_result=WorkloadResult.from_dict(wr) if isinstance(wr, dict) else None,
        )


@dataclass(frozen=True)
class LoadedTrace:
    """In-memory representation of a parsed `.jsonl` workload trace."""

    source_path: str
    header: TraceHeader
    samples: list[TraceSample]
    footer: TraceFooter | None


@dataclass(frozen=True)
class TraceRecordReceipt:
    """Receipt returned after recording and atomically committing a workload trace."""

    trace_id: str
    output_path: str
    sample_count: int
    total_duration_ms: int
    stop_reason: str
    workload_result: WorkloadResult | None
    size_bytes: int
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "status": "success",
            "trace_id": self.trace_id,
            "output_path": self.output_path,
            "sample_count": self.sample_count,
            "total_duration_ms": self.total_duration_ms,
            "stop_reason": self.stop_reason,
            "workload_result": (
                self.workload_result.to_dict() if self.workload_result is not None else None
            ),
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
        }


@dataclass(frozen=True)
class EvidenceCitation:
    """Concrete measured sample value and threshold backing a diagnostic finding."""

    sample_index: int
    timestamp_epoch_ms: int
    timestamp_iso: str
    field: str
    measured_value: Any
    threshold: str
    unit: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample_index": self.sample_index,
            "timestamp_epoch_ms": self.timestamp_epoch_ms,
            "timestamp_iso": self.timestamp_iso,
            "field": self.field,
            "measured_value": self.measured_value,
            "threshold": self.threshold,
            "unit": self.unit,
        }


@dataclass(frozen=True)
class DiagnosticFinding:
    """Evidence-backed diagnostic finding (zero black-box optimization scores)."""

    finding_id: str
    severity: FindingSeverity
    title: str
    explanation: str
    evidence: list[EvidenceCitation]

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "severity": self.severity,
            "title": self.title,
            "explanation": self.explanation,
            "evidence": [e.to_dict() for e in self.evidence],
        }


@dataclass(frozen=True)
class AnalyzerSectionReport:
    """Output of one specialized diagnostic analyzer."""

    analyzer: str
    status: AnalyzerStatus
    reason: str | None
    summary: str
    metrics: dict[str, Any]
    findings: list[DiagnosticFinding]

    def to_dict(self) -> dict[str, Any]:
        return {
            "analyzer": self.analyzer,
            "status": self.status,
            "reason": self.reason,
            "summary": self.summary,
            "metrics": self.metrics,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class DiagnosticsAnalysisReport:
    """Complete multi-analyzer report produced by `analyze_trace`."""

    schema_version: int
    trace_id: str
    trace_path: str
    sample_count: int
    total_duration_ms: int
    workload_result: WorkloadResult | None
    overall_status: AnalyzerStatus
    analyzers: dict[str, AnalyzerSectionReport]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "status": "success",
            "trace_id": self.trace_id,
            "trace_path": self.trace_path,
            "sample_count": self.sample_count,
            "total_duration_ms": self.total_duration_ms,
            "workload_result": (
                self.workload_result.to_dict() if self.workload_result is not None else None
            ),
            "overall_status": self.overall_status,
            "analyzers": {k: v.to_dict() for k, v in self.analyzers.items()},
        }


@dataclass(frozen=True)
class EnvironmentValidityCheck:
    """Result of one automated environmental validity gate for A/B trace comparison."""

    check_id: str
    status: ValidityCheckStatus
    summary: str
    baseline_value: Any
    candidate_value: Any
    threshold: str | None = None
    note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "status": self.status,
            "summary": self.summary,
            "baseline_value": self.baseline_value,
            "candidate_value": self.candidate_value,
            "threshold": self.threshold,
            "note": self.note,
        }


@dataclass(frozen=True)
class MetricComparisonDelta:
    """Measured Before (`A`) vs. After (`B`) distribution delta with timestamp citations."""

    metric_id: str
    label: str
    unit: str
    polarity: MetricPolarity
    baseline_value: float | int | None
    candidate_value: float | int | None
    delta_abs: float | int | None
    delta_percent: float | None
    outcome: MetricDeltaOutcome
    baseline_timestamp_iso: str | None = None
    candidate_timestamp_iso: str | None = None
    note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "metric_id": self.metric_id,
            "label": self.label,
            "unit": self.unit,
            "polarity": self.polarity,
            "baseline_value": self.baseline_value,
            "candidate_value": self.candidate_value,
            "delta_abs": self.delta_abs,
            "delta_percent": self.delta_percent,
            "outcome": self.outcome,
            "baseline_timestamp_iso": self.baseline_timestamp_iso,
            "candidate_timestamp_iso": self.candidate_timestamp_iso,
            "note": self.note,
        }


@dataclass(frozen=True)
class TraceComparisonReport:
    """Evidence-cited A/B comparison report produced by `sysdoc diag compare`."""

    schema_version: int
    verdict: ComparisonVerdict
    verdict_reason: str
    environment_valid: bool
    baseline_trace_id: str
    baseline_path: str
    baseline_started_at_iso: str
    baseline_sample_count: int
    candidate_trace_id: str
    candidate_path: str
    candidate_started_at_iso: str
    candidate_sample_count: int
    validity_checks: list[EnvironmentValidityCheck]
    metrics: list[MetricComparisonDelta]
    external_metric: MetricComparisonDelta | None
    availability_notes: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "status": "success",
            "verdict": self.verdict,
            "verdict_reason": self.verdict_reason,
            "environment_valid": self.environment_valid,
            "baseline": {
                "trace_id": self.baseline_trace_id,
                "path": self.baseline_path,
                "started_at_iso": self.baseline_started_at_iso,
                "sample_count": self.baseline_sample_count,
            },
            "candidate": {
                "trace_id": self.candidate_trace_id,
                "path": self.candidate_path,
                "started_at_iso": self.candidate_started_at_iso,
                "sample_count": self.candidate_sample_count,
            },
            "validity_checks": [c.to_dict() for c in self.validity_checks],
            "metrics": [m.to_dict() for m in self.metrics],
            "external_metric": (
                self.external_metric.to_dict() if self.external_metric is not None else None
            ),
            "availability_notes": list(self.availability_notes),
        }

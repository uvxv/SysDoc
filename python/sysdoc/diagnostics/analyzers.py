"""Evidence-based workload diagnostic analyzers (`sysdoc diag analyze`).

Every finding cites concrete measured timestamps, fields, values, and thresholds.
Zero black-box optimization scores or fabricated sensor readings are emitted.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sysdoc.diagnostics.models import (
    AnalyzerSectionReport,
    AnalyzerStatus,
    DiagnosticFinding,
    DiagnosticsAnalysisReport,
    EvidenceCitation,
    FindingSeverity,
    LoadedTrace,
    TraceSample,
)
from sysdoc.diagnostics.recorder import load_trace_file

# Explicit, documented diagnostic thresholds
MEMORY_CRITICAL_AVAILABLE_PERCENT = 5.0
MEMORY_WARNING_AVAILABLE_PERCENT = 12.0
SWAP_WARNING_DELTA_BYTES = 64 * 1024 * 1024  # 64 MiB
SWAP_CRITICAL_DELTA_BYTES = 512 * 1024 * 1024  # 512 MiB
CONTENTION_AVAILABLE_RAM_PERCENT = 10.0
CONTENTION_SWAP_DELTA_BYTES = 32 * 1024 * 1024  # 32 MiB

THERMAL_WARNING_CELSIUS = 85.0
THERMAL_CRITICAL_CELSIUS = 95.0
THERMAL_THROTTLE_LOAD_PERCENT = 50.0
THERMAL_THROTTLE_CLOCK_DROP_PERCENT = 15.0

BATTERY_WEAR_WARNING_PERCENT = 25.0
BATTERY_WEAR_CRITICAL_PERCENT = 40.0
BATTERY_LOW_CHARGE_PERCENT = 15.0
SAVER_PLAN_HIGH_CPU_PERCENT = 80.0

CPU_SATURATION_WARNING_PERCENT = 85.0
CPU_SATURATION_CRITICAL_PERCENT = 95.0
NETWORK_SPIKE_BYTES_PER_SEC = 50 * 1024 * 1024  # 50 MiB/s
NETWORK_LINK_UTILIZATION_PERCENT = 80.0


def _worst_status(statuses: list[AnalyzerStatus]) -> AnalyzerStatus:
    rank: dict[AnalyzerStatus, int] = {
        "insufficient_data": 0,
        "normal": 1,
        "warning": 2,
        "critical": 3,
    }
    if not statuses:
        return "insufficient_data"
    non_insuff = [s for s in statuses if s != "insufficient_data"]
    if not non_insuff:
        return "insufficient_data"
    return max(non_insuff, key=lambda s: rank[s])


def _status_from_findings(findings: list[DiagnosticFinding]) -> AnalyzerStatus:
    severities = {f.severity for f in findings}
    if "critical" in severities:
        return "critical"
    if "warning" in severities:
        return "warning"
    return "normal"


def analyze_memory_pressure(trace: LoadedTrace) -> AnalyzerSectionReport:
    """Analyze available RAM %, swap growth deltas, and top resident memory consumers."""
    if not trace.samples:
        return AnalyzerSectionReport(
            analyzer="memory_pressure",
            status="insufficient_data",
            reason="no_samples",
            summary="Trace contains zero telemetry samples.",
            metrics={},
            findings=[],
        )

    avail_rows: list[tuple[TraceSample, float, int, int]] = []
    swap_rows: list[tuple[TraceSample, int]] = []
    top_proc_peak: tuple[int, str, int, TraceSample] | None = None

    for sample in trace.samples:
        mem = sample.system_info.get("memory", {})
        total_b = int(mem.get("total_bytes") or 0)
        avail_b = mem.get("available_bytes")
        used_swap_b = int(mem.get("used_swap_bytes") or 0)
        swap_rows.append((sample, used_swap_b))

        if total_b > 0 and avail_b is not None:
            avail_int = int(avail_b)
            avail_pct = round((avail_int / total_b) * 100.0, 2)
            avail_rows.append((sample, avail_pct, avail_int, total_b))

        for proc in sample.processes.get("processes", []):
            rss = int(proc.get("memory_rss_bytes") or 0)
            pid = int(proc.get("pid") or 0)
            name = str(proc.get("name") or "unknown")
            if top_proc_peak is None or rss > top_proc_peak[2]:
                top_proc_peak = (pid, name, rss, sample)

    if not avail_rows:
        return AnalyzerSectionReport(
            analyzer="memory_pressure",
            status="insufficient_data",
            reason="memory_availability_unavailable",
            summary="Available physical RAM metrics were unavailable in trace samples.",
            metrics={},
            findings=[],
        )

    min_sample, min_avail_pct, min_avail_bytes, total_bytes = min(avail_rows, key=lambda r: r[1])
    avg_avail_pct = round(sum(r[1] for r in avail_rows) / len(avail_rows), 2)

    first_swap_sample, first_swap_bytes = swap_rows[0]
    peak_swap_sample, peak_swap_bytes = max(swap_rows, key=lambda r: r[1])
    swap_delta_bytes = max(0, peak_swap_bytes - first_swap_bytes) if len(swap_rows) >= 2 else 0

    findings: list[DiagnosticFinding] = []

    if min_avail_pct < MEMORY_CRITICAL_AVAILABLE_PERCENT:
        findings.append(
            DiagnosticFinding(
                finding_id="memory.critical_low_available_ram",
                severity="critical",
                title="Critical physical RAM exhaustion observed",
                explanation=(
                    f"Available physical RAM dropped to {min_avail_pct:.2f}% "
                    f"({min_avail_bytes} bytes of {total_bytes} bytes) at "
                    f"{min_sample.timestamp_iso}, below the "
                    f"{MEMORY_CRITICAL_AVAILABLE_PERCENT:.1f}% critical threshold."
                ),
                evidence=[
                    EvidenceCitation(
                        sample_index=min_sample.sample_index,
                        timestamp_epoch_ms=min_sample.timestamp_epoch_ms,
                        timestamp_iso=min_sample.timestamp_iso,
                        field="system_info.memory.available_percent",
                        measured_value=min_avail_pct,
                        threshold=f"< {MEMORY_CRITICAL_AVAILABLE_PERCENT:.1f}",
                        unit="percent",
                    )
                ],
            )
        )
    elif min_avail_pct < MEMORY_WARNING_AVAILABLE_PERCENT:
        findings.append(
            DiagnosticFinding(
                finding_id="memory.low_available_ram",
                severity="warning",
                title="Low available physical RAM observed",
                explanation=(
                    f"Available physical RAM reached {min_avail_pct:.2f}% "
                    f"({min_avail_bytes} bytes) at {min_sample.timestamp_iso}, below the "
                    f"{MEMORY_WARNING_AVAILABLE_PERCENT:.1f}% warning threshold."
                ),
                evidence=[
                    EvidenceCitation(
                        sample_index=min_sample.sample_index,
                        timestamp_epoch_ms=min_sample.timestamp_epoch_ms,
                        timestamp_iso=min_sample.timestamp_iso,
                        field="system_info.memory.available_percent",
                        measured_value=min_avail_pct,
                        threshold=f"< {MEMORY_WARNING_AVAILABLE_PERCENT:.1f}",
                        unit="percent",
                    )
                ],
            )
        )

    if len(swap_rows) >= 2 and swap_delta_bytes >= SWAP_WARNING_DELTA_BYTES:
        sev: FindingSeverity = (
            "critical" if swap_delta_bytes >= SWAP_CRITICAL_DELTA_BYTES else "warning"
        )
        thresh_b = SWAP_CRITICAL_DELTA_BYTES if sev == "critical" else SWAP_WARNING_DELTA_BYTES
        findings.append(
            DiagnosticFinding(
                finding_id="memory.swap_growth",
                severity=sev,
                title="Sustained swap usage growth during trace",
                explanation=(
                    f"Used swap grew by {swap_delta_bytes} bytes "
                    f"(from {first_swap_bytes} bytes at {first_swap_sample.timestamp_iso} "
                    f"to {peak_swap_bytes} bytes at {peak_swap_sample.timestamp_iso})."
                ),
                evidence=[
                    EvidenceCitation(
                        sample_index=first_swap_sample.sample_index,
                        timestamp_epoch_ms=first_swap_sample.timestamp_epoch_ms,
                        timestamp_iso=first_swap_sample.timestamp_iso,
                        field="system_info.memory.used_swap_bytes",
                        measured_value=first_swap_bytes,
                        threshold="baseline",
                        unit="bytes",
                    ),
                    EvidenceCitation(
                        sample_index=peak_swap_sample.sample_index,
                        timestamp_epoch_ms=peak_swap_sample.timestamp_epoch_ms,
                        timestamp_iso=peak_swap_sample.timestamp_iso,
                        field="system_info.memory.swap_growth_delta_bytes",
                        measured_value=swap_delta_bytes,
                        threshold=f">= {thresh_b}",
                        unit="bytes",
                    ),
                ],
            )
        )

    top_consumer_dict: dict[str, Any] | None = None
    if top_proc_peak is not None:
        p_pid, p_name, p_rss, p_sample = top_proc_peak
        top_consumer_dict = {
            "pid": p_pid,
            "name": p_name,
            "peak_rss_bytes": p_rss,
            "sample_index": p_sample.sample_index,
            "timestamp_iso": p_sample.timestamp_iso,
        }

    status = _status_from_findings(findings)
    swap_note = (
        f"swap delta +{swap_delta_bytes} B"
        if len(swap_rows) >= 2
        else "single-sample trace (swap delta requires >= 2 samples)"
    )
    summary = f"Min available RAM {min_avail_pct:.2f}% (avg {avg_avail_pct:.2f}%), {swap_note}."
    return AnalyzerSectionReport(
        analyzer="memory_pressure",
        status=status,
        reason=None,
        summary=summary,
        metrics={
            "total_memory_bytes": total_bytes,
            "min_available_bytes": min_avail_bytes,
            "min_available_percent": min_avail_pct,
            "avg_available_percent": avg_avail_pct,
            "swap_growth_delta_bytes": swap_delta_bytes if len(swap_rows) >= 2 else None,
            "top_memory_consumer": top_consumer_dict,
        },
        findings=findings,
    )


def analyze_thermal_throttling(trace: LoadedTrace) -> AnalyzerSectionReport:
    """Correlate temperatures with CPU clock drops and load; degrade honestly when absent."""
    if not trace.samples:
        return AnalyzerSectionReport(
            analyzer="thermal_throttling",
            status="insufficient_data",
            reason="no_samples",
            summary="Trace contains zero telemetry samples.",
            metrics={},
            findings=[],
        )

    # Collect per-sample hottest sensor reading
    sample_thermals: list[
        tuple[TraceSample, str, float, float | None, int | None, float | None]
    ] = []
    sensor_notes: list[str] = []

    for sample in trace.samples:
        for note in sample.sensors.get("availability_notes", []):
            reason = str(note.get("reason") or "")
            if reason and reason not in sensor_notes:
                sensor_notes.append(reason)

        best_temp: tuple[str, float, float | None] | None = None
        for reading in sample.sensors.get("readings", []):
            t_val = reading.get("temperature_celsius")
            if t_val is None:
                continue
            temp_c = float(t_val)
            label = str(reading.get("label") or "sensor")
            ceil_raw = reading.get("critical_celsius") or reading.get("max_celsius")
            ceil_c = float(ceil_raw) if ceil_raw is not None else None
            if best_temp is None or temp_c > best_temp[1]:
                best_temp = (label, temp_c, ceil_c)

        if best_temp is not None:
            cpu_obj = sample.system_info.get("cpu", {})
            freq_raw = cpu_obj.get("frequency_mhz")
            freq_mhz = int(freq_raw) if freq_raw is not None and int(freq_raw) > 0 else None
            load_raw = cpu_obj.get("global_usage_percent")
            load_pct = float(load_raw) if load_raw is not None else None
            sample_thermals.append(
                (sample, best_temp[0], best_temp[1], best_temp[2], freq_mhz, load_pct)
            )

    if not sample_thermals:
        note_suffix = f" ({', '.join(sensor_notes)})" if sensor_notes else ""
        return AnalyzerSectionReport(
            analyzer="thermal_throttling",
            status="insufficient_data",
            reason="insufficient_sensor_data",
            summary=(
                "User-space temperature sensors were unavailable across all trace samples"
                f"{note_suffix}; thermal throttling cannot be evaluated without fabricating data."
            ),
            metrics={"availability_reasons": sensor_notes},
            findings=[],
        )

    peak_row = max(sample_thermals, key=lambda r: r[2])
    peak_sample, peak_label, peak_temp_c, peak_ceiling_c, _, _ = peak_row

    hw_cpu = trace.header.hardware_inventory.get("cpu", {})
    base_freq_raw = hw_cpu.get("base_frequency_mhz")
    base_freq_mhz = (
        int(base_freq_raw) if base_freq_raw is not None and int(base_freq_raw) > 0 else None
    )

    observed_freqs = [(r[0], r[4]) for r in sample_thermals if r[4] is not None]
    ref_freq_sample: TraceSample | None = None
    ref_freq_mhz: int | None = base_freq_mhz
    if observed_freqs:
        max_f_sample, max_f = max(observed_freqs, key=lambda pair: pair[1])
        if ref_freq_mhz is None or max_f > ref_freq_mhz:
            ref_freq_mhz = max_f
            ref_freq_sample = max_f_sample

    if len(sample_thermals) < 2 and peak_temp_c < THERMAL_CRITICAL_CELSIUS:
        return AnalyzerSectionReport(
            analyzer="thermal_throttling",
            status="insufficient_data",
            reason="insufficient_time_series_samples",
            summary=(
                f"Single thermal sample ({peak_temp_c:.1f} °C on {peak_label}) is below critical "
                "ceiling, but time-series throttling correlation requires >= 2 samples."
            ),
            metrics={
                "peak_temperature_celsius": round(peak_temp_c, 2),
                "peak_sensor_label": peak_label,
            },
            findings=[],
        )

    findings: list[DiagnosticFinding] = []
    throttled_row: tuple[TraceSample, str, float, int, float, float] | None = None

    if len(sample_thermals) >= 2 and ref_freq_mhz is not None and ref_freq_mhz > 0:
        for s_item, label, temp_c, ceil_c, freq_mhz, load_pct in sample_thermals:
            effective_hot = THERMAL_WARNING_CELSIUS
            if ceil_c is not None and ceil_c > 0:
                effective_hot = min(effective_hot, round(ceil_c * 0.95, 2))
            if (
                temp_c >= effective_hot
                and freq_mhz is not None
                and load_pct is not None
                and load_pct >= THERMAL_THROTTLE_LOAD_PERCENT
            ):
                drop_pct = round(((ref_freq_mhz - freq_mhz) / ref_freq_mhz) * 100.0, 2)
                if drop_pct >= THERMAL_THROTTLE_CLOCK_DROP_PERCENT and (
                    throttled_row is None or drop_pct > throttled_row[5]
                ):
                    throttled_row = (s_item, label, temp_c, freq_mhz, load_pct, drop_pct)

    if throttled_row is not None and ref_freq_mhz is not None:
        t_sample, t_label, t_temp, t_freq, t_load, t_drop = throttled_row
        evidence = [
            EvidenceCitation(
                sample_index=t_sample.sample_index,
                timestamp_epoch_ms=t_sample.timestamp_epoch_ms,
                timestamp_iso=t_sample.timestamp_iso,
                field=f"sensors.{t_label}.temperature_celsius",
                measured_value=round(t_temp, 2),
                threshold=f">= {THERMAL_WARNING_CELSIUS:.1f}",
                unit="celsius",
            ),
            EvidenceCitation(
                sample_index=t_sample.sample_index,
                timestamp_epoch_ms=t_sample.timestamp_epoch_ms,
                timestamp_iso=t_sample.timestamp_iso,
                field="system_info.cpu.frequency_mhz",
                measured_value=t_freq,
                threshold=(
                    f"drop >= {THERMAL_THROTTLE_CLOCK_DROP_PERCENT:.1f}% from {ref_freq_mhz} MHz"
                ),
                unit="mhz",
            ),
            EvidenceCitation(
                sample_index=t_sample.sample_index,
                timestamp_epoch_ms=t_sample.timestamp_epoch_ms,
                timestamp_iso=t_sample.timestamp_iso,
                field="system_info.cpu.global_usage_percent",
                measured_value=round(t_load, 2),
                threshold=f">= {THERMAL_THROTTLE_LOAD_PERCENT:.1f}",
                unit="percent",
            ),
        ]
        if ref_freq_sample is not None:
            evidence.insert(
                0,
                EvidenceCitation(
                    sample_index=ref_freq_sample.sample_index,
                    timestamp_epoch_ms=ref_freq_sample.timestamp_epoch_ms,
                    timestamp_iso=ref_freq_sample.timestamp_iso,
                    field="system_info.cpu.reference_peak_frequency_mhz",
                    measured_value=ref_freq_mhz,
                    threshold="reference_peak",
                    unit="mhz",
                ),
            )
        findings.append(
            DiagnosticFinding(
                finding_id="thermal.throttling_correlated",
                severity="critical",
                title="Thermal throttling correlated with CPU frequency drop under load",
                explanation=(
                    f"Sensor '{t_label}' reached {t_temp:.1f} °C at {t_sample.timestamp_iso} "
                    f"while CPU load was {t_load:.1f}%, coinciding with a {t_drop:.1f}% CPU "
                    f"frequency drop ({ref_freq_mhz} MHz -> {t_freq} MHz)."
                ),
                evidence=evidence,
            )
        )
    elif peak_temp_c >= THERMAL_WARNING_CELSIUS or (
        peak_ceiling_c is not None and peak_temp_c >= peak_ceiling_c * 0.95
    ):
        is_crit = peak_temp_c >= THERMAL_CRITICAL_CELSIUS or (
            peak_ceiling_c is not None and peak_temp_c >= peak_ceiling_c
        )
        sev: FindingSeverity = "critical" if is_crit else "warning"
        thresh_val = THERMAL_CRITICAL_CELSIUS if is_crit else THERMAL_WARNING_CELSIUS
        findings.append(
            DiagnosticFinding(
                finding_id="thermal.high_temperature",
                severity=sev,
                title="Elevated hardware temperature observed",
                explanation=(
                    f"Sensor '{peak_label}' reached {peak_temp_c:.1f} °C at "
                    f"{peak_sample.timestamp_iso} (threshold >= {thresh_val:.1f} °C) "
                    "without a correlated >= 15% CPU clock drop."
                ),
                evidence=[
                    EvidenceCitation(
                        sample_index=peak_sample.sample_index,
                        timestamp_epoch_ms=peak_sample.timestamp_epoch_ms,
                        timestamp_iso=peak_sample.timestamp_iso,
                        field=f"sensors.{peak_label}.temperature_celsius",
                        measured_value=round(peak_temp_c, 2),
                        threshold=f">= {thresh_val:.1f}",
                        unit="celsius",
                    )
                ],
            )
        )

    status = _status_from_findings(findings)
    summary = (
        f"Peak temperature {peak_temp_c:.1f} °C on '{peak_label}'; "
        f"throttling correlated: {'yes' if throttled_row is not None else 'no'}."
    )
    return AnalyzerSectionReport(
        analyzer="thermal_throttling",
        status=status,
        reason=None,
        summary=summary,
        metrics={
            "peak_temperature_celsius": round(peak_temp_c, 2),
            "peak_sensor_label": peak_label,
            "reference_frequency_mhz": ref_freq_mhz,
            "throttling_detected": throttled_row is not None,
        },
        findings=findings,
    )


def analyze_power_behavior(trace: LoadedTrace) -> AnalyzerSectionReport:
    """Analyze AC/battery transitions, active OS power plan shifts, and battery wear/drain."""
    if not trace.samples:
        return AnalyzerSectionReport(
            analyzer="power_behavior",
            status="insufficient_data",
            reason="no_samples",
            summary="Trace contains zero telemetry samples.",
            metrics={},
            findings=[],
        )

    sources = [str(s.power_state.get("power_source") or "unknown") for s in trace.samples]
    plans = [s.power_state.get("active_power_plan") for s in trace.samples]
    any_battery = any(bool(s.power_state.get("batteries")) for s in trace.samples)

    if (
        all(src == "unknown" for src in sources)
        and all(p is None for p in plans)
        and not any_battery
    ):
        return AnalyzerSectionReport(
            analyzer="power_behavior",
            status="insufficient_data",
            reason="insufficient_power_telemetry",
            summary="Power source, active OS power plan, and battery telemetry were unavailable.",
            metrics={},
            findings=[],
        )

    findings: list[DiagnosticFinding] = []

    # 1. Power source transitions
    prev_src = sources[0]
    prev_sample = trace.samples[0]
    transitions: list[dict[str, Any]] = []
    for sample, curr_src in zip(trace.samples[1:], sources[1:], strict=True):
        if curr_src != prev_src:
            transitions.append(
                {
                    "from": prev_src,
                    "to": curr_src,
                    "sample_index": sample.sample_index,
                    "timestamp_iso": sample.timestamp_iso,
                }
            )
            findings.append(
                DiagnosticFinding(
                    finding_id="power.source_transition",
                    severity="warning" if curr_src == "battery" else "info",
                    title=f"Power source changed from '{prev_src}' to '{curr_src}'",
                    explanation=(
                        f"Host power supply transitioned from '{prev_src}' "
                        f"({prev_sample.timestamp_iso}) to '{curr_src}' ({sample.timestamp_iso})."
                    ),
                    evidence=[
                        EvidenceCitation(
                            sample_index=sample.sample_index,
                            timestamp_epoch_ms=sample.timestamp_epoch_ms,
                            timestamp_iso=sample.timestamp_iso,
                            field="power_state.power_source",
                            measured_value=curr_src,
                            threshold=f"changed_from:{prev_src}",
                            unit="state",
                        )
                    ],
                )
            )
            prev_src = curr_src
        prev_sample = sample

    # 2. Power plan shifts & power-saver plan under heavy CPU load
    known_plans = [(s, str(p)) for s, p in zip(trace.samples, plans, strict=True) if p is not None]
    if len(known_plans) >= 2:
        first_plan_sample, first_plan = known_plans[0]
        for s_item, p_str in known_plans[1:]:
            if p_str != first_plan:
                findings.append(
                    DiagnosticFinding(
                        finding_id="power.plan_changed",
                        severity="info",
                        title="Active OS power plan changed during trace",
                        explanation=(
                            f"Active OS power plan changed from '{first_plan}' "
                            f"({first_plan_sample.timestamp_iso}) to '{p_str}' "
                            f"({s_item.timestamp_iso})."
                        ),
                        evidence=[
                            EvidenceCitation(
                                sample_index=s_item.sample_index,
                                timestamp_epoch_ms=s_item.timestamp_epoch_ms,
                                timestamp_iso=s_item.timestamp_iso,
                                field="power_state.active_power_plan",
                                measured_value=p_str,
                                threshold=f"changed_from:{first_plan}",
                                unit="plan",
                            )
                        ],
                    )
                )
                break

    for s_item, p_str in known_plans:
        p_lower = p_str.lower()
        is_saver = "saver" in p_lower or "low power" in p_lower or p_lower == "powersave"
        cpu_raw = s_item.system_info.get("cpu", {}).get("global_usage_percent")
        cpu_pct = float(cpu_raw) if cpu_raw is not None else 0.0
        if is_saver and cpu_pct >= SAVER_PLAN_HIGH_CPU_PERCENT:
            findings.append(
                DiagnosticFinding(
                    finding_id="power.saver_plan_under_load",
                    severity="warning",
                    title="Power-saving OS plan active during high CPU demand",
                    explanation=(
                        f"Power plan '{p_str}' was active while global CPU usage reached "
                        f"{cpu_pct:.1f}% at {s_item.timestamp_iso}, which may cap CPU boost clocks."
                    ),
                    evidence=[
                        EvidenceCitation(
                            sample_index=s_item.sample_index,
                            timestamp_epoch_ms=s_item.timestamp_epoch_ms,
                            timestamp_iso=s_item.timestamp_iso,
                            field="power_state.active_power_plan",
                            measured_value=p_str,
                            threshold="power_saver_under_cpu_load",
                            unit="plan",
                        ),
                        EvidenceCitation(
                            sample_index=s_item.sample_index,
                            timestamp_epoch_ms=s_item.timestamp_epoch_ms,
                            timestamp_iso=s_item.timestamp_iso,
                            field="system_info.cpu.global_usage_percent",
                            measured_value=round(cpu_pct, 2),
                            threshold=f">= {SAVER_PLAN_HIGH_CPU_PERCENT:.1f}",
                            unit="percent",
                        ),
                    ],
                )
            )
            break

    # 3. Battery wear, low charge, and observed energy drain
    max_wear: tuple[TraceSample, str, float] | None = None
    low_charge: tuple[TraceSample, str, float] | None = None
    energy_points: list[tuple[TraceSample, int]] = []

    for sample in trace.samples:
        for bat in sample.power_state.get("batteries", []):
            b_name = str(bat.get("name") or "battery")
            wear_raw = bat.get("wear_percent")
            if wear_raw is not None:
                wear_val = float(wear_raw)
                if max_wear is None or wear_val > max_wear[2]:
                    max_wear = (sample, b_name, wear_val)
            chg_raw = bat.get("charge_percent")
            b_state = str(bat.get("state") or "").lower()
            if chg_raw is not None and "discharg" in b_state:
                chg_val = float(chg_raw)
                if chg_val < BATTERY_LOW_CHARGE_PERCENT and (
                    low_charge is None or chg_val < low_charge[2]
                ):
                    low_charge = (sample, b_name, chg_val)
            cur_mwh = bat.get("current_energy_mwh")
            if cur_mwh is not None:
                energy_points.append((sample, int(cur_mwh)))

    if max_wear is not None and max_wear[2] >= BATTERY_WEAR_WARNING_PERCENT:
        w_sample, w_name, w_pct = max_wear
        w_sev: FindingSeverity = "critical" if w_pct >= BATTERY_WEAR_CRITICAL_PERCENT else "warning"
        w_thresh = (
            BATTERY_WEAR_CRITICAL_PERCENT if w_sev == "critical" else BATTERY_WEAR_WARNING_PERCENT
        )
        findings.append(
            DiagnosticFinding(
                finding_id="power.battery_wear",
                severity=w_sev,
                title="Significant battery capacity wear detected",
                explanation=(
                    f"Battery '{w_name}' reports {w_pct:.1f}% capacity wear against design "
                    f"capacity at {w_sample.timestamp_iso} (threshold >= {w_thresh:.1f}%)."
                ),
                evidence=[
                    EvidenceCitation(
                        sample_index=w_sample.sample_index,
                        timestamp_epoch_ms=w_sample.timestamp_epoch_ms,
                        timestamp_iso=w_sample.timestamp_iso,
                        field=f"power_state.batteries[{w_name}].wear_percent",
                        measured_value=round(w_pct, 2),
                        threshold=f">= {w_thresh:.1f}",
                        unit="percent",
                    )
                ],
            )
        )

    if low_charge is not None:
        c_sample, c_name, c_pct = low_charge
        findings.append(
            DiagnosticFinding(
                finding_id="power.low_battery_discharging",
                severity="warning",
                title="Low battery charge while discharging",
                explanation=(
                    f"Battery '{c_name}' discharged to {c_pct:.1f}% at {c_sample.timestamp_iso}."
                ),
                evidence=[
                    EvidenceCitation(
                        sample_index=c_sample.sample_index,
                        timestamp_epoch_ms=c_sample.timestamp_epoch_ms,
                        timestamp_iso=c_sample.timestamp_iso,
                        field=f"power_state.batteries[{c_name}].charge_percent",
                        measured_value=round(c_pct, 2),
                        threshold=f"< {BATTERY_LOW_CHARGE_PERCENT:.1f}",
                        unit="percent",
                    )
                ],
            )
        )

    drain_mwh: int | None = None
    if len(energy_points) >= 2:
        drain_mwh = max(0, energy_points[0][1] - energy_points[-1][1])

    status = _status_from_findings(findings)
    active_plan_summary = known_plans[-1][1] if known_plans else "unknown"
    summary = (
        f"Power source '{sources[-1]}' (transitions: {len(transitions)}), "
        f"active plan: {active_plan_summary}."
    )
    return AnalyzerSectionReport(
        analyzer="power_behavior",
        status=status,
        reason=None,
        summary=summary,
        metrics={
            "initial_power_source": sources[0],
            "final_power_source": sources[-1],
            "transition_count": len(transitions),
            "active_power_plan": known_plans[-1][1] if known_plans else None,
            "max_battery_wear_percent": round(max_wear[2], 2) if max_wear is not None else None,
            "battery_energy_drain_mwh": drain_mwh,
        },
        findings=findings,
    )


def analyze_bottlenecks(
    trace: LoadedTrace,
    *,
    memory_report: AnalyzerSectionReport | None = None,
    thermal_report: AnalyzerSectionReport | None = None,
) -> AnalyzerSectionReport:
    """Correlate CPU saturation, memory/swap pressure, thermal caps, and warm network bursts."""
    if not trace.samples:
        return AnalyzerSectionReport(
            analyzer="dynamic_bottlenecks",
            status="insufficient_data",
            reason="no_samples",
            summary="Trace contains zero telemetry samples.",
            metrics={},
            findings=[],
        )

    mem_rep = memory_report if memory_report is not None else analyze_memory_pressure(trace)
    thm_rep = thermal_report if thermal_report is not None else analyze_thermal_throttling(trace)

    findings: list[DiagnosticFinding] = []

    # 1. Sustained CPU saturation
    cpu_points: list[tuple[TraceSample, float]] = []
    top_cpu_proc: tuple[int, str, float, TraceSample] | None = None
    for sample in trace.samples:
        cpu_raw = sample.system_info.get("cpu", {}).get("global_usage_percent")
        if cpu_raw is not None:
            cpu_points.append((sample, float(cpu_raw)))
        for proc in sample.processes.get("processes", []):
            p_cpu_raw = proc.get("cpu_usage_percent")
            if p_cpu_raw is not None:
                p_cpu = float(p_cpu_raw)
                p_pid = int(proc.get("pid") or 0)
                p_name = str(proc.get("name") or "unknown")
                if top_cpu_proc is None or p_cpu > top_cpu_proc[2]:
                    top_cpu_proc = (p_pid, p_name, p_cpu, sample)

    saturated_samples = [(s, val) for s, val in cpu_points if val >= CPU_SATURATION_WARNING_PERCENT]
    if (len(cpu_points) >= 2 and len(saturated_samples) >= 2) or (
        len(cpu_points) == 1
        and saturated_samples
        and saturated_samples[0][1] >= CPU_SATURATION_CRITICAL_PERCENT
    ):
        peak_cpu_sample, peak_cpu = max(saturated_samples, key=lambda r: r[1])
        is_crit = all(
            val >= CPU_SATURATION_CRITICAL_PERCENT for _, val in saturated_samples[:2]
        ) or (peak_cpu >= CPU_SATURATION_CRITICAL_PERCENT and len(saturated_samples) >= 2)
        sev: FindingSeverity = "critical" if is_crit else "warning"
        proc_clause = (
            f"; top CPU process '{top_cpu_proc[1]}' (PID {top_cpu_proc[0]}) at "
            f"{top_cpu_proc[2]:.1f}%"
            if top_cpu_proc is not None
            else ""
        )
        findings.append(
            DiagnosticFinding(
                finding_id="bottleneck.cpu_saturation",
                severity=sev,
                title="Sustained host CPU saturation",
                explanation=(
                    f"Global CPU utilization exceeded {CPU_SATURATION_WARNING_PERCENT:.1f}% in "
                    f"{len(saturated_samples)} of {len(cpu_points)} sample(s), peaking at "
                    f"{peak_cpu:.1f}% at {peak_cpu_sample.timestamp_iso}{proc_clause}."
                ),
                evidence=[
                    EvidenceCitation(
                        sample_index=peak_cpu_sample.sample_index,
                        timestamp_epoch_ms=peak_cpu_sample.timestamp_epoch_ms,
                        timestamp_iso=peak_cpu_sample.timestamp_iso,
                        field="system_info.cpu.global_usage_percent",
                        measured_value=round(peak_cpu, 2),
                        threshold=f">= {CPU_SATURATION_WARNING_PERCENT:.1f}",
                        unit="percent",
                    )
                ],
            )
        )

    # 2. Memory + swap contention
    min_avail_pct = mem_rep.metrics.get("min_available_percent")
    swap_delta = mem_rep.metrics.get("swap_growth_delta_bytes")
    if (
        isinstance(min_avail_pct, (int, float))
        and isinstance(swap_delta, int)
        and min_avail_pct < CONTENTION_AVAILABLE_RAM_PERCENT
        and swap_delta >= CONTENTION_SWAP_DELTA_BYTES
    ):
        # Locate sample with lowest available RAM for timestamp citation
        worst_mem_sample = min(
            trace.samples,
            key=lambda s: int(s.system_info.get("memory", {}).get("available_bytes") or 0),
        )
        findings.append(
            DiagnosticFinding(
                finding_id="bottleneck.memory_swap_contention",
                severity="critical",
                title="Combined physical RAM depletion and active swap paging",
                explanation=(
                    f"Available RAM dropped to {min_avail_pct:.2f}% while swap usage expanded by "
                    f"{swap_delta} bytes across the trace, indicating active paging contention."
                ),
                evidence=[
                    EvidenceCitation(
                        sample_index=worst_mem_sample.sample_index,
                        timestamp_epoch_ms=worst_mem_sample.timestamp_epoch_ms,
                        timestamp_iso=worst_mem_sample.timestamp_iso,
                        field="system_info.memory.available_percent",
                        measured_value=min_avail_pct,
                        threshold=f"< {CONTENTION_AVAILABLE_RAM_PERCENT:.1f}",
                        unit="percent",
                    ),
                    EvidenceCitation(
                        sample_index=trace.samples[-1].sample_index,
                        timestamp_epoch_ms=trace.samples[-1].timestamp_epoch_ms,
                        timestamp_iso=trace.samples[-1].timestamp_iso,
                        field="system_info.memory.swap_growth_delta_bytes",
                        measured_value=swap_delta,
                        threshold=f">= {CONTENTION_SWAP_DELTA_BYTES}",
                        unit="bytes",
                    ),
                ],
            )
        )

    # 3. Thermal compute cap cross-correlation
    for thm_finding in thm_rep.findings:
        if thm_finding.finding_id == "thermal.throttling_correlated":
            findings.append(
                DiagnosticFinding(
                    finding_id="bottleneck.thermal_compute_cap",
                    severity="critical",
                    title="Compute throughput capped by thermal clock throttling",
                    explanation=thm_finding.explanation,
                    evidence=list(thm_finding.evidence),
                )
            )
            break

    # 4. Warm network throughput burst
    peak_net: tuple[TraceSample, str, float, float | None] | None = None
    warm_net_samples = 0
    for sample in trace.samples:
        if not sample.network_interfaces.get("warm_throughput_sampled", False):
            continue
        warm_net_samples += 1
        for iface in sample.network_interfaces.get("interfaces", []):
            rx_bps = float(iface.get("rx_bytes_per_sec") or 0.0)
            tx_bps = float(iface.get("tx_bytes_per_sec") or 0.0)
            combined_bps = rx_bps + tx_bps
            link_mbps_raw = iface.get("link_speed_mbps")
            util_pct: float | None = None
            if link_mbps_raw is not None and int(link_mbps_raw) > 0:
                link_capacity_bps = (int(link_mbps_raw) * 1_000_000) / 8.0
                max_dir_bps = max(rx_bps, tx_bps)
                util_pct = round((max_dir_bps / link_capacity_bps) * 100.0, 2)
            if peak_net is None or combined_bps > peak_net[2]:
                peak_net = (sample, str(iface.get("name") or "iface"), combined_bps, util_pct)

    if peak_net is not None:
        n_sample, n_iface, n_bps, n_util = peak_net
        saturated_link = n_util is not None and n_util >= NETWORK_LINK_UTILIZATION_PERCENT
        if saturated_link or n_bps >= NETWORK_SPIKE_BYTES_PER_SEC:
            findings.append(
                DiagnosticFinding(
                    finding_id="bottleneck.network_throughput_spike",
                    severity="warning" if saturated_link else "info",
                    title=f"High network throughput observed on '{n_iface}'",
                    explanation=(
                        f"Interface '{n_iface}' transferred {n_bps:.0f} bytes/sec at "
                        f"{n_sample.timestamp_iso}"
                        + (f" ({n_util:.1f}% of link speed)." if n_util is not None else ".")
                    ),
                    evidence=[
                        EvidenceCitation(
                            sample_index=n_sample.sample_index,
                            timestamp_epoch_ms=n_sample.timestamp_epoch_ms,
                            timestamp_iso=n_sample.timestamp_iso,
                            field=f"network_interfaces[{n_iface}].combined_bytes_per_sec",
                            measured_value=round(n_bps, 2),
                            threshold=f">= {NETWORK_SPIKE_BYTES_PER_SEC}",
                            unit="bytes_per_sec",
                        )
                    ],
                )
            )

    peak_cpu_val = round(max((v for _, v in cpu_points), default=0.0), 2) if cpu_points else None
    status = _status_from_findings(findings)
    summary = (
        f"Evaluated {len(trace.samples)} sample(s) (warm network samples: {warm_net_samples}); "
        f"{len(findings)} bottleneck finding(s)."
    )
    return AnalyzerSectionReport(
        analyzer="dynamic_bottlenecks",
        status=status,
        reason=None,
        summary=summary,
        metrics={
            "sample_count": len(trace.samples),
            "warm_network_samples": warm_net_samples,
            "peak_cpu_usage_percent": peak_cpu_val,
            "top_cpu_process": (
                {
                    "pid": top_cpu_proc[0],
                    "name": top_cpu_proc[1],
                    "peak_cpu_percent": round(top_cpu_proc[2], 2),
                    "timestamp_iso": top_cpu_proc[3].timestamp_iso,
                }
                if top_cpu_proc is not None
                else None
            ),
        },
        findings=findings,
    )


def analyze_trace(trace: LoadedTrace) -> DiagnosticsAnalysisReport:
    """Run all 4 deterministic diagnostic analyzers over `trace`."""
    memory_rep = analyze_memory_pressure(trace)
    thermal_rep = analyze_thermal_throttling(trace)
    power_rep = analyze_power_behavior(trace)
    bottleneck_rep = analyze_bottlenecks(
        trace,
        memory_report=memory_rep,
        thermal_report=thermal_rep,
    )

    sections = {
        "memory_pressure": memory_rep,
        "thermal_throttling": thermal_rep,
        "power_behavior": power_rep,
        "dynamic_bottlenecks": bottleneck_rep,
    }
    overall = _worst_status([sec.status for sec in sections.values()])
    total_dur_ms = (
        trace.footer.total_duration_ms
        if trace.footer is not None
        else (trace.samples[-1].elapsed_ms if trace.samples else 0)
    )
    wl_res = trace.footer.workload_result if trace.footer is not None else None

    return DiagnosticsAnalysisReport(
        schema_version=1,
        trace_id=trace.header.trace_id,
        trace_path=trace.source_path,
        sample_count=len(trace.samples),
        total_duration_ms=total_dur_ms,
        workload_result=wl_res,
        overall_status=overall,
        analyzers=sections,
    )


def analyze_trace_file(trace_path: str | Path) -> DiagnosticsAnalysisReport:
    """Load `trace_path` and run all 4 evidence-based diagnostic analyzers."""
    return analyze_trace(load_trace_file(trace_path))

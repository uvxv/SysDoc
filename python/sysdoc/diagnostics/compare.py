"""Controlled A/B workload trace comparator (`sysdoc diag compare`).

Validates environmental parity (hardware/OS, power source, starting CPU delta, starting thermal
delta with honest missing-sensor degradation, and wrapped workload exit codes) before computing
measured Before vs. After deltas. Emits deterministic, evidence-cited verdicts with zero
fabricated optimization scores.
"""

from __future__ import annotations

import math
from pathlib import Path

from sysdoc.diagnostics.models import (
    ComparisonVerdict,
    DiagnosticsValidationError,
    EnvironmentValidityCheck,
    LoadedTrace,
    MetricComparisonDelta,
    MetricDeltaOutcome,
    MetricPolarity,
    TraceComparisonReport,
    TraceSample,
)
from sysdoc.diagnostics.recorder import load_trace_file

DEFAULT_MAX_STARTING_CPU_DELTA_PERCENT = 15.0
DEFAULT_MAX_STARTING_TEMP_DELTA_CELSIUS = 8.0

# Documented noise floors for deterministic verdict classification
EXTERNAL_METRIC_SIGNIFICANCE_PERCENT = 2.0
WORKLOAD_DURATION_SIGNIFICANCE_PERCENT = 5.0
WORKLOAD_DURATION_SIGNIFICANCE_MS = 100
CPU_SIGNIFICANCE_PERCENT_POINTS = 5.0
AVAILABLE_RAM_SIGNIFICANCE_PERCENT_POINTS = 5.0
SWAP_GROWTH_SIGNIFICANCE_BYTES = 32 * 1024 * 1024  # 32 MiB
THERMAL_PEAK_SIGNIFICANCE_CELSIUS = 3.0


def _safe_delta_percent(baseline_val: float | int, candidate_val: float | int) -> float | None:
    if baseline_val == 0:
        return None
    return round(
        ((float(candidate_val) - float(baseline_val)) / abs(float(baseline_val))) * 100.0, 2
    )


def _sample_hottest_celsius(sample: TraceSample) -> tuple[float, str] | None:
    best: tuple[float, str] | None = None
    for reading in sample.sensors.get("readings", []):
        raw_t = reading.get("temperature_celsius")
        if raw_t is None:
            continue
        temp_c = float(raw_t)
        if not math.isfinite(temp_c):
            continue
        label = str(reading.get("label") or "sensor")
        if best is None or temp_c > best[0]:
            best = (round(temp_c, 2), label)
    return best


def _sample_cpu_percent(sample: TraceSample) -> float | None:
    raw = sample.system_info.get("cpu", {}).get("global_usage_percent")
    if raw is None:
        return None
    val = float(raw)
    return round(val, 2) if math.isfinite(val) else None


def _percentile_95_with_sample(
    points: list[tuple[TraceSample, float]],
) -> tuple[float, TraceSample] | None:
    if not points:
        return None
    ordered = sorted(points, key=lambda pair: (pair[1], pair[0].sample_index))
    idx = min(len(ordered) - 1, max(0, math.ceil(0.95 * len(ordered)) - 1))
    sample, val = ordered[idx]
    return round(val, 2), sample


def _extract_trace_duration_ms(trace: LoadedTrace) -> tuple[int, bool]:
    if trace.footer is not None and trace.footer.workload_result is not None:
        return int(trace.footer.workload_result.duration_ms), True
    if trace.footer is not None:
        return int(trace.footer.total_duration_ms), False
    if len(trace.samples) >= 2:
        span = max(0, trace.samples[-1].timestamp_epoch_ms - trace.samples[0].timestamp_epoch_ms)
        return span, False
    return 0, False


def _validate_compare_options(
    *,
    metric_name: str | None,
    baseline_metric: float | None,
    candidate_metric: float | None,
    higher_is_better: bool | None,
    max_cpu_delta: float,
    max_temp_delta: float,
) -> bool:
    if not math.isfinite(max_cpu_delta) or max_cpu_delta <= 0.0:
        raise DiagnosticsValidationError(
            "INVALID_MAX_CPU_DELTA",
            f"--max-cpu-delta must be a finite number > 0, got {max_cpu_delta}.",
        )
    if not math.isfinite(max_temp_delta) or max_temp_delta <= 0.0:
        raise DiagnosticsValidationError(
            "INVALID_MAX_TEMP_DELTA",
            f"--max-temp-delta must be a finite number > 0, got {max_temp_delta}.",
        )

    provided = [
        metric_name is not None,
        baseline_metric is not None,
        candidate_metric is not None,
        higher_is_better is not None,
    ]
    if any(provided) and not all(provided):
        raise DiagnosticsValidationError(
            "INCOMPLETE_EXTERNAL_METRIC_ARGS",
            (
                "External benchmark comparison requires all four flags together: "
                "--metric-name, --baseline-metric, --candidate-metric, and either "
                "--higher-is-better or --lower-is-better."
            ),
        )

    if all(provided):
        assert metric_name is not None
        assert baseline_metric is not None
        assert candidate_metric is not None
        if not metric_name.strip():
            raise DiagnosticsValidationError(
                "INVALID_EXTERNAL_METRIC_NAME",
                "--metric-name must be a non-empty string.",
            )
        if not math.isfinite(baseline_metric) or not math.isfinite(candidate_metric):
            raise DiagnosticsValidationError(
                "NON_FINITE_EXTERNAL_METRIC",
                "--baseline-metric and --candidate-metric must be finite numbers (not NaN or Inf).",
            )
        return True
    return False


def compare_traces(
    baseline: LoadedTrace,
    candidate: LoadedTrace,
    *,
    metric_name: str | None = None,
    baseline_metric: float | None = None,
    candidate_metric: float | None = None,
    higher_is_better: bool | None = None,
    max_cpu_delta: float = DEFAULT_MAX_STARTING_CPU_DELTA_PERCENT,
    max_temp_delta: float = DEFAULT_MAX_STARTING_TEMP_DELTA_CELSIUS,
) -> TraceComparisonReport:
    """Compare baseline (`A`) vs. candidate (`B`) `LoadedTrace` recordings deterministically."""
    has_external = _validate_compare_options(
        metric_name=metric_name,
        baseline_metric=baseline_metric,
        candidate_metric=candidate_metric,
        higher_is_better=higher_is_better,
        max_cpu_delta=max_cpu_delta,
        max_temp_delta=max_temp_delta,
    )

    validity_checks: list[EnvironmentValidityCheck] = []
    availability_notes: list[str] = []

    # 1. Sample sufficiency (guards 0-sample traces cleanly with zero IndexError)
    base_n = len(baseline.samples)
    cand_n = len(candidate.samples)
    if base_n == 0 or cand_n == 0:
        validity_checks.append(
            EnvironmentValidityCheck(
                check_id="sample_sufficiency",
                status="fail",
                summary=(
                    f"Both traces must contain >= 1 sample (baseline={base_n}, candidate={cand_n})."
                ),
                baseline_value=base_n,
                candidate_value=cand_n,
                threshold=">= 1 sample each",
            )
        )
    else:
        validity_checks.append(
            EnvironmentValidityCheck(
                check_id="sample_sufficiency",
                status="pass",
                summary=f"Baseline has {base_n} sample(s); candidate has {cand_n} sample(s).",
                baseline_value=base_n,
                candidate_value=cand_n,
                threshold=">= 1 sample each",
            )
        )

    # 2. Hardware / OS parity check
    b_os = str(baseline.header.platform.get("os") or "unknown")
    c_os = str(candidate.header.platform.get("os") or "unknown")
    b_arch = str(baseline.header.platform.get("arch") or "unknown")
    c_arch = str(candidate.header.platform.get("arch") or "unknown")
    b_cpu = baseline.header.hardware_inventory.get("cpu", {})
    c_cpu = candidate.header.hardware_inventory.get("cpu", {})
    b_brand = str(b_cpu.get("brand") or "unknown")
    c_brand = str(c_cpu.get("brand") or "unknown")
    b_cores = int(b_cpu.get("logical_core_count") or 0)
    c_cores = int(c_cpu.get("logical_core_count") or 0)

    b_hw_sig = f"{b_os}/{b_arch} ({b_brand}, {b_cores} logical cores)"
    c_hw_sig = f"{c_os}/{c_arch} ({c_brand}, {c_cores} logical cores)"
    hw_matches = (
        (b_os == c_os) and (b_arch == c_arch) and (b_brand == c_brand) and (b_cores == c_cores)
    )
    validity_checks.append(
        EnvironmentValidityCheck(
            check_id="hardware_platform_match",
            status="pass" if hw_matches else "fail",
            summary=(
                f"Hardware and OS match: {b_hw_sig}."
                if hw_matches
                else f"Hardware/OS mismatch: baseline '{b_hw_sig}' vs candidate '{c_hw_sig}'."
            ),
            baseline_value=b_hw_sig,
            candidate_value=c_hw_sig,
            threshold="exact_match",
        )
    )

    # 3. Power source parity check
    if base_n > 0 and cand_n > 0:
        b_sources = [str(s.power_state.get("power_source") or "unknown") for s in baseline.samples]
        c_sources = [str(s.power_state.get("power_source") or "unknown") for s in candidate.samples]
        b_unique = sorted(set(b_sources))
        c_unique = sorted(set(c_sources))
        b_src_disp = "+".join(b_unique)
        c_src_disp = "+".join(c_unique)
        if len(b_unique) > 1 or len(c_unique) > 1:
            validity_checks.append(
                EnvironmentValidityCheck(
                    check_id="power_source_match",
                    status="fail",
                    summary=(
                        f"Power source transitioned mid-trace (baseline='{b_src_disp}', "
                        f"candidate='{c_src_disp}')."
                    ),
                    baseline_value=b_src_disp,
                    candidate_value=c_src_disp,
                    threshold="constant_and_matching_power_source",
                )
            )
        elif b_unique[0] != c_unique[0]:
            validity_checks.append(
                EnvironmentValidityCheck(
                    check_id="power_source_match",
                    status="fail",
                    summary=(
                        f"Power source mismatch: baseline='{b_unique[0]}' vs "
                        f"candidate='{c_unique[0]}'."
                    ),
                    baseline_value=b_unique[0],
                    candidate_value=c_unique[0],
                    threshold="exact_match",
                )
            )
        else:
            pwr_note = "power_source_unknown_both_traces" if b_unique[0] == "unknown" else None
            if pwr_note is not None:
                availability_notes.append(pwr_note)
            validity_checks.append(
                EnvironmentValidityCheck(
                    check_id="power_source_match",
                    status="pass",
                    summary=f"Power source consistent across both traces ('{b_unique[0]}').",
                    baseline_value=b_unique[0],
                    candidate_value=c_unique[0],
                    threshold="exact_match",
                    note=pwr_note,
                )
            )
    else:
        validity_checks.append(
            EnvironmentValidityCheck(
                check_id="power_source_match",
                status="unavailable",
                summary="Power source unavailable because at least one trace has zero samples.",
                baseline_value=None,
                candidate_value=None,
            )
        )

    # 4. Starting background CPU delta check (sample 0)
    if base_n > 0 and cand_n > 0:
        b_s0 = baseline.samples[0]
        c_s0 = candidate.samples[0]
        b_cpu0 = _sample_cpu_percent(b_s0)
        c_cpu0 = _sample_cpu_percent(c_s0)
        if b_cpu0 is not None and c_cpu0 is not None:
            cpu0_diff = round(abs(c_cpu0 - b_cpu0), 2)
            cpu0_ok = cpu0_diff <= max_cpu_delta
            validity_checks.append(
                EnvironmentValidityCheck(
                    check_id="starting_cpu_delta",
                    status="pass" if cpu0_ok else "fail",
                    summary=(
                        f"Starting CPU usage delta {cpu0_diff:.2f} pct pts "
                        f"(baseline={b_cpu0:.2f}% at {b_s0.timestamp_iso}, "
                        f"candidate={c_cpu0:.2f}% at {c_s0.timestamp_iso}; "
                        f"max allowed {max_cpu_delta:.2f})."
                    ),
                    baseline_value=b_cpu0,
                    candidate_value=c_cpu0,
                    threshold=f"<= {max_cpu_delta:.2f} percent",
                )
            )
        else:
            availability_notes.append("starting_cpu_usage_not_sampled")
            validity_checks.append(
                EnvironmentValidityCheck(
                    check_id="starting_cpu_delta",
                    status="unavailable",
                    summary="Starting CPU usage was not sampled on sample 0 of one or both traces.",
                    baseline_value=b_cpu0,
                    candidate_value=c_cpu0,
                    threshold=f"<= {max_cpu_delta:.2f} percent",
                )
            )
    else:
        validity_checks.append(
            EnvironmentValidityCheck(
                check_id="starting_cpu_delta",
                status="unavailable",
                summary="Starting CPU delta unavailable due to zero samples.",
                baseline_value=None,
                candidate_value=None,
            )
        )

    # 5. Starting temperature delta check (sample 0; honest degradation without sensors)
    if base_n > 0 and cand_n > 0:
        b_s0 = baseline.samples[0]
        c_s0 = candidate.samples[0]
        b_t0 = _sample_hottest_celsius(b_s0)
        c_t0 = _sample_hottest_celsius(c_s0)
        if b_t0 is not None and c_t0 is not None:
            t0_diff = round(abs(c_t0[0] - b_t0[0]), 2)
            t0_ok = t0_diff <= max_temp_delta
            validity_checks.append(
                EnvironmentValidityCheck(
                    check_id="starting_temperature_delta",
                    status="pass" if t0_ok else "fail",
                    summary=(
                        f"Starting temperature delta {t0_diff:.2f} °C "
                        f"(baseline={b_t0[0]:.2f} °C on '{b_t0[1]}' at {b_s0.timestamp_iso}, "
                        f"candidate={c_t0[0]:.2f} °C on '{c_t0[1]}' at {c_s0.timestamp_iso}; "
                        f"max allowed {max_temp_delta:.2f} °C)."
                    ),
                    baseline_value=b_t0[0],
                    candidate_value=c_t0[0],
                    threshold=f"<= {max_temp_delta:.2f} celsius",
                )
            )
        else:
            availability_notes.append("insufficient_sensor_data")
            validity_checks.append(
                EnvironmentValidityCheck(
                    check_id="starting_temperature_delta",
                    status="insufficient_sensor_data",
                    summary=(
                        "User-space temperature sensors unavailable on one or both traces; "
                        "starting thermal check skipped without fabricating sensor data."
                    ),
                    baseline_value=b_t0[0] if b_t0 is not None else None,
                    candidate_value=c_t0[0] if c_t0 is not None else None,
                    threshold=f"<= {max_temp_delta:.2f} celsius",
                    note="insufficient_sensor_data",
                )
            )
    else:
        availability_notes.append("insufficient_sensor_data")
        validity_checks.append(
            EnvironmentValidityCheck(
                check_id="starting_temperature_delta",
                status="insufficient_sensor_data",
                summary="Temperature check skipped because at least one trace has zero samples.",
                baseline_value=None,
                candidate_value=None,
                note="insufficient_sensor_data",
            )
        )

    # 6. Wrapped workload exit-code match
    b_wl = baseline.footer.workload_result if baseline.footer is not None else None
    c_wl = candidate.footer.workload_result if candidate.footer is not None else None
    if b_wl is None and c_wl is None:
        validity_checks.append(
            EnvironmentValidityCheck(
                check_id="workload_exit_code_match",
                status="not_applicable",
                summary="Neither trace wrapped a workload command.",
                baseline_value=None,
                candidate_value=None,
            )
        )
    elif b_wl is None or c_wl is None:
        validity_checks.append(
            EnvironmentValidityCheck(
                check_id="workload_exit_code_match",
                status="fail",
                summary="One trace wrapped a workload command while the other was passive polling.",
                baseline_value=b_wl.exit_code if b_wl is not None else "no_workload",
                candidate_value=c_wl.exit_code if c_wl is not None else "no_workload",
                threshold="matching_wrapped_workload_outcome",
            )
        )
    elif b_wl.timed_out or c_wl.timed_out or b_wl.exit_code != c_wl.exit_code:
        validity_checks.append(
            EnvironmentValidityCheck(
                check_id="workload_exit_code_match",
                status="fail",
                summary=(
                    f"Wrapped workload exit mismatch or timeout "
                    f"(baseline exit={b_wl.exit_code}, timed_out={b_wl.timed_out}; "
                    f"candidate exit={c_wl.exit_code}, timed_out={c_wl.timed_out})."
                ),
                baseline_value={"exit_code": b_wl.exit_code, "timed_out": b_wl.timed_out},
                candidate_value={"exit_code": c_wl.exit_code, "timed_out": c_wl.timed_out},
                threshold="identical_exit_code_without_timeout",
            )
        )
    else:
        validity_checks.append(
            EnvironmentValidityCheck(
                check_id="workload_exit_code_match",
                status="pass",
                summary=f"Both wrapped workloads exited cleanly with exit_code={b_wl.exit_code}.",
                baseline_value=b_wl.exit_code,
                candidate_value=c_wl.exit_code,
                threshold="identical_exit_code_without_timeout",
            )
        )

    environment_valid = all(c.status != "fail" for c in validity_checks)

    # --- Compute Measured Metric Distributions ---
    metrics: list[MetricComparisonDelta] = []

    # 1. Elapsed / workload duration
    b_dur_ms, b_has_wl = _extract_trace_duration_ms(baseline)
    c_dur_ms, c_has_wl = _extract_trace_duration_ms(candidate)
    dur_abs = c_dur_ms - b_dur_ms
    dur_pct = _safe_delta_percent(b_dur_ms, c_dur_ms)
    both_wrapped = b_has_wl and c_has_wl
    dur_polarity: MetricPolarity = "lower_is_better" if both_wrapped else "informational"
    if not both_wrapped:
        dur_outcome: MetricDeltaOutcome = "informational"
    elif (
        dur_pct is not None
        and abs(dur_pct) >= WORKLOAD_DURATION_SIGNIFICANCE_PERCENT
        and abs(dur_abs) >= WORKLOAD_DURATION_SIGNIFICANCE_MS
    ):
        dur_outcome = "improved" if dur_abs < 0 else "regressed"
    elif b_dur_ms == 0 and abs(dur_abs) >= WORKLOAD_DURATION_SIGNIFICANCE_MS:
        dur_outcome = "regressed" if dur_abs > 0 else "unchanged"
    else:
        dur_outcome = "unchanged"

    metrics.append(
        MetricComparisonDelta(
            metric_id="duration_ms",
            label="Workload Duration" if both_wrapped else "Trace Recording Duration",
            unit="ms",
            polarity=dur_polarity,
            baseline_value=b_dur_ms,
            candidate_value=c_dur_ms,
            delta_abs=dur_abs,
            delta_percent=dur_pct,
            outcome=dur_outcome,
            baseline_timestamp_iso=(
                baseline.footer.ended_at_iso
                if baseline.footer is not None
                else baseline.header.started_at_iso
            ),
            candidate_timestamp_iso=(
                candidate.footer.ended_at_iso
                if candidate.footer is not None
                else candidate.header.started_at_iso
            ),
        )
    )

    # 2. CPU mean & p95
    b_cpu_pts = [(s, val) for s in baseline.samples if (val := _sample_cpu_percent(s)) is not None]
    c_cpu_pts = [(s, val) for s in candidate.samples if (val := _sample_cpu_percent(s)) is not None]
    if b_cpu_pts and c_cpu_pts:
        b_cpu_mean = round(sum(v for _, v in b_cpu_pts) / len(b_cpu_pts), 2)
        c_cpu_mean = round(sum(v for _, v in c_cpu_pts) / len(c_cpu_pts), 2)
        cpu_mean_delta = round(c_cpu_mean - b_cpu_mean, 2)
        cpu_mean_pct = _safe_delta_percent(b_cpu_mean, c_cpu_mean)
        if abs(cpu_mean_delta) >= CPU_SIGNIFICANCE_PERCENT_POINTS:
            cpu_mean_outcome: MetricDeltaOutcome = "improved" if cpu_mean_delta < 0 else "regressed"
        else:
            cpu_mean_outcome = "unchanged"

        metrics.append(
            MetricComparisonDelta(
                metric_id="cpu_usage_mean_percent",
                label="CPU Global Usage (Mean)",
                unit="percent",
                polarity="lower_is_better",
                baseline_value=b_cpu_mean,
                candidate_value=c_cpu_mean,
                delta_abs=cpu_mean_delta,
                delta_percent=cpu_mean_pct,
                outcome=cpu_mean_outcome,
                baseline_timestamp_iso=b_cpu_pts[0][0].timestamp_iso,
                candidate_timestamp_iso=c_cpu_pts[0][0].timestamp_iso,
            )
        )

        b_p95_pair = _percentile_95_with_sample(b_cpu_pts)
        c_p95_pair = _percentile_95_with_sample(c_cpu_pts)
        assert b_p95_pair is not None and c_p95_pair is not None
        b_cpu_p95, b_p95_sample = b_p95_pair
        c_cpu_p95, c_p95_sample = c_p95_pair
        cpu_p95_delta = round(c_cpu_p95 - b_cpu_p95, 2)
        cpu_p95_pct = _safe_delta_percent(b_cpu_p95, c_cpu_p95)
        if abs(cpu_p95_delta) >= CPU_SIGNIFICANCE_PERCENT_POINTS:
            cpu_p95_outcome: MetricDeltaOutcome = "improved" if cpu_p95_delta < 0 else "regressed"
        else:
            cpu_p95_outcome = "unchanged"

        metrics.append(
            MetricComparisonDelta(
                metric_id="cpu_usage_p95_percent",
                label="CPU Global Usage (p95)",
                unit="percent",
                polarity="lower_is_better",
                baseline_value=b_cpu_p95,
                candidate_value=c_cpu_p95,
                delta_abs=cpu_p95_delta,
                delta_percent=cpu_p95_pct,
                outcome=cpu_p95_outcome,
                baseline_timestamp_iso=b_p95_sample.timestamp_iso,
                candidate_timestamp_iso=c_p95_sample.timestamp_iso,
            )
        )
    else:
        for mid, lbl in (
            ("cpu_usage_mean_percent", "CPU Global Usage (Mean)"),
            ("cpu_usage_p95_percent", "CPU Global Usage (p95)"),
        ):
            metrics.append(
                MetricComparisonDelta(
                    metric_id=mid,
                    label=lbl,
                    unit="percent",
                    polarity="lower_is_better",
                    baseline_value=None,
                    candidate_value=None,
                    delta_abs=None,
                    delta_percent=None,
                    outcome="insufficient_data",
                    note="cpu_usage_not_sampled",
                )
            )

    # 3. Available RAM min & mean + Swap growth delta
    def _ram_rows(tr: LoadedTrace) -> list[tuple[TraceSample, int, float]]:
        rows: list[tuple[TraceSample, int, float]] = []
        for s in tr.samples:
            mem = s.system_info.get("memory", {})
            tot = int(mem.get("total_bytes") or 0)
            avail = mem.get("available_bytes")
            if tot > 0 and avail is not None:
                avail_i = int(avail)
                rows.append((s, avail_i, (avail_i / tot) * 100.0))
        return rows

    b_ram = _ram_rows(baseline)
    c_ram = _ram_rows(candidate)
    if b_ram and c_ram:
        b_min_s, b_min_b, b_min_pct = min(b_ram, key=lambda r: r[1])
        c_min_s, c_min_b, c_min_pct = min(c_ram, key=lambda r: r[1])
        min_b_delta = c_min_b - b_min_b
        min_pct_pts_delta = c_min_pct - b_min_pct
        if abs(min_pct_pts_delta) >= AVAILABLE_RAM_SIGNIFICANCE_PERCENT_POINTS:
            ram_min_outcome: MetricDeltaOutcome = (
                "improved" if min_pct_pts_delta > 0 else "regressed"
            )
        else:
            ram_min_outcome = "unchanged"

        metrics.append(
            MetricComparisonDelta(
                metric_id="available_memory_min_bytes",
                label="Available Physical RAM (Min)",
                unit="bytes",
                polarity="higher_is_better",
                baseline_value=b_min_b,
                candidate_value=c_min_b,
                delta_abs=min_b_delta,
                delta_percent=_safe_delta_percent(b_min_b, c_min_b),
                outcome=ram_min_outcome,
                baseline_timestamp_iso=b_min_s.timestamp_iso,
                candidate_timestamp_iso=c_min_s.timestamp_iso,
            )
        )

        b_mean_b = round(sum(r[1] for r in b_ram) / len(b_ram))
        c_mean_b = round(sum(r[1] for r in c_ram) / len(c_ram))
        metrics.append(
            MetricComparisonDelta(
                metric_id="available_memory_mean_bytes",
                label="Available Physical RAM (Mean)",
                unit="bytes",
                polarity="informational",
                baseline_value=b_mean_b,
                candidate_value=c_mean_b,
                delta_abs=c_mean_b - b_mean_b,
                delta_percent=_safe_delta_percent(b_mean_b, c_mean_b),
                outcome="informational",
                baseline_timestamp_iso=b_ram[0][0].timestamp_iso,
                candidate_timestamp_iso=c_ram[0][0].timestamp_iso,
            )
        )
    else:
        for mid, lbl, pol in (
            ("available_memory_min_bytes", "Available Physical RAM (Min)", "higher_is_better"),
            ("available_memory_mean_bytes", "Available Physical RAM (Mean)", "informational"),
        ):
            metrics.append(
                MetricComparisonDelta(
                    metric_id=mid,
                    label=lbl,
                    unit="bytes",
                    polarity=pol,  # type: ignore[arg-type]
                    baseline_value=None,
                    candidate_value=None,
                    delta_abs=None,
                    delta_percent=None,
                    outcome="insufficient_data",
                    note="memory_availability_unavailable",
                )
            )

    def _swap_growth(tr: LoadedTrace) -> tuple[int, TraceSample] | None:
        if not tr.samples:
            return None
        swaps = [
            (s, int(s.system_info.get("memory", {}).get("used_swap_bytes") or 0))
            for s in tr.samples
        ]
        first_val = swaps[0][1]
        peak_s, peak_val = max(swaps, key=lambda pair: pair[1])
        growth = max(0, peak_val - first_val) if len(swaps) >= 2 else 0
        return growth, peak_s

    b_swap = _swap_growth(baseline)
    c_swap = _swap_growth(candidate)
    if b_swap is not None and c_swap is not None:
        swap_delta = c_swap[0] - b_swap[0]
        if abs(swap_delta) >= SWAP_GROWTH_SIGNIFICANCE_BYTES:
            swap_outcome: MetricDeltaOutcome = "improved" if swap_delta < 0 else "regressed"
        else:
            swap_outcome = "unchanged"
        metrics.append(
            MetricComparisonDelta(
                metric_id="swap_growth_delta_bytes",
                label="Swap Growth Delta",
                unit="bytes",
                polarity="lower_is_better",
                baseline_value=b_swap[0],
                candidate_value=c_swap[0],
                delta_abs=swap_delta,
                delta_percent=_safe_delta_percent(b_swap[0], c_swap[0]),
                outcome=swap_outcome,
                baseline_timestamp_iso=b_swap[1].timestamp_iso,
                candidate_timestamp_iso=c_swap[1].timestamp_iso,
            )
        )
    else:
        metrics.append(
            MetricComparisonDelta(
                metric_id="swap_growth_delta_bytes",
                label="Swap Growth Delta",
                unit="bytes",
                polarity="lower_is_better",
                baseline_value=None,
                candidate_value=None,
                delta_abs=None,
                delta_percent=None,
                outcome="insufficient_data",
                note="no_samples",
            )
        )

    # 4. Thermal peak (when sensors exist)
    b_therms = [
        (s, pair[0]) for s in baseline.samples if (pair := _sample_hottest_celsius(s)) is not None
    ]
    c_therms = [
        (s, pair[0]) for s in candidate.samples if (pair := _sample_hottest_celsius(s)) is not None
    ]
    if b_therms and c_therms:
        b_t_peak_s, b_t_peak = max(b_therms, key=lambda r: r[1])
        c_t_peak_s, c_t_peak = max(c_therms, key=lambda r: r[1])
        t_delta = round(c_t_peak - b_t_peak, 2)
        if abs(t_delta) >= THERMAL_PEAK_SIGNIFICANCE_CELSIUS:
            t_outcome: MetricDeltaOutcome = "improved" if t_delta < 0 else "regressed"
        else:
            t_outcome = "unchanged"
        metrics.append(
            MetricComparisonDelta(
                metric_id="thermal_peak_celsius",
                label="Peak Hardware Temperature",
                unit="celsius",
                polarity="lower_is_better",
                baseline_value=b_t_peak,
                candidate_value=c_t_peak,
                delta_abs=t_delta,
                delta_percent=_safe_delta_percent(b_t_peak, c_t_peak),
                outcome=t_outcome,
                baseline_timestamp_iso=b_t_peak_s.timestamp_iso,
                candidate_timestamp_iso=c_t_peak_s.timestamp_iso,
            )
        )
    else:
        if "insufficient_sensor_data" not in availability_notes:
            availability_notes.append("insufficient_sensor_data")
        metrics.append(
            MetricComparisonDelta(
                metric_id="thermal_peak_celsius",
                label="Peak Hardware Temperature",
                unit="celsius",
                polarity="lower_is_better",
                baseline_value=b_therms[0][1] if b_therms else None,
                candidate_value=c_therms[0][1] if c_therms else None,
                delta_abs=None,
                delta_percent=None,
                outcome="insufficient_data",
                note="insufficient_sensor_data",
            )
        )

    # 5. Warm network throughput (informational when available)
    def _net_rates(tr: LoadedTrace) -> tuple[float, float, TraceSample] | None:
        rx_vals: list[float] = []
        tx_vals: list[float] = []
        ref_sample: TraceSample | None = None
        for s in tr.samples:
            if not s.network_interfaces.get("warm_throughput_sampled"):
                continue
            tick_rx = 0.0
            tick_tx = 0.0
            any_rate = False
            for iface in s.network_interfaces.get("interfaces", []):
                if iface.get("interface_type") == "loopback":
                    continue
                rx_r = iface.get("rx_bytes_per_sec")
                tx_r = iface.get("tx_bytes_per_sec")
                if rx_r is not None:
                    tick_rx += float(rx_r)
                    any_rate = True
                if tx_r is not None:
                    tick_tx += float(tx_r)
                    any_rate = True
            if any_rate:
                rx_vals.append(tick_rx)
                tx_vals.append(tick_tx)
                if ref_sample is None:
                    ref_sample = s
        if not rx_vals or ref_sample is None:
            return None
        return (
            round(sum(rx_vals) / len(rx_vals), 2),
            round(sum(tx_vals) / len(tx_vals), 2),
            ref_sample,
        )

    b_net = _net_rates(baseline)
    c_net = _net_rates(candidate)
    if b_net is not None and c_net is not None:
        metrics.append(
            MetricComparisonDelta(
                metric_id="network_rx_mean_bytes_per_sec",
                label="Network RX Throughput (Mean)",
                unit="bytes_per_sec",
                polarity="informational",
                baseline_value=b_net[0],
                candidate_value=c_net[0],
                delta_abs=round(c_net[0] - b_net[0], 2),
                delta_percent=_safe_delta_percent(b_net[0], c_net[0]),
                outcome="informational",
                baseline_timestamp_iso=b_net[2].timestamp_iso,
                candidate_timestamp_iso=c_net[2].timestamp_iso,
            )
        )
        metrics.append(
            MetricComparisonDelta(
                metric_id="network_tx_mean_bytes_per_sec",
                label="Network TX Throughput (Mean)",
                unit="bytes_per_sec",
                polarity="informational",
                baseline_value=b_net[1],
                candidate_value=c_net[1],
                delta_abs=round(c_net[1] - b_net[1], 2),
                delta_percent=_safe_delta_percent(b_net[1], c_net[1]),
                outcome="informational",
                baseline_timestamp_iso=b_net[2].timestamp_iso,
                candidate_timestamp_iso=c_net[2].timestamp_iso,
            )
        )
    else:
        availability_notes.append("warm_network_throughput_unavailable")
        for mid, lbl in (
            ("network_rx_mean_bytes_per_sec", "Network RX Throughput (Mean)"),
            ("network_tx_mean_bytes_per_sec", "Network TX Throughput (Mean)"),
        ):
            metrics.append(
                MetricComparisonDelta(
                    metric_id=mid,
                    label=lbl,
                    unit="bytes_per_sec",
                    polarity="informational",
                    baseline_value=None,
                    candidate_value=None,
                    delta_abs=None,
                    delta_percent=None,
                    outcome="insufficient_data",
                    note="warm_network_throughput_unavailable",
                )
            )

    # 6. Optional user-supplied external benchmark metric
    external_delta: MetricComparisonDelta | None = None
    if has_external:
        assert metric_name is not None
        assert baseline_metric is not None
        assert candidate_metric is not None
        assert higher_is_better is not None

        ext_pol: MetricPolarity = "higher_is_better" if higher_is_better else "lower_is_better"
        ext_abs = round(candidate_metric - baseline_metric, 4)
        ext_pct = _safe_delta_percent(baseline_metric, candidate_metric)

        if ext_pct is None:
            # Baseline is 0.0 -> guard division by zero cleanly
            if candidate_metric == 0.0:
                ext_outcome: MetricDeltaOutcome = "unchanged"
            elif higher_is_better:
                ext_outcome = "improved" if candidate_metric > 0.0 else "regressed"
            else:
                ext_outcome = "improved" if candidate_metric < 0.0 else "regressed"
        elif abs(ext_pct) < EXTERNAL_METRIC_SIGNIFICANCE_PERCENT:
            ext_outcome = "unchanged"
        elif higher_is_better:
            ext_outcome = "improved" if ext_pct > 0.0 else "regressed"
        else:
            ext_outcome = "improved" if ext_pct < 0.0 else "regressed"

        external_delta = MetricComparisonDelta(
            metric_id="external_benchmark_metric",
            label=metric_name.strip(),
            unit="external_unit",
            polarity=ext_pol,
            baseline_value=baseline_metric,
            candidate_value=candidate_metric,
            delta_abs=ext_abs,
            delta_percent=ext_pct,
            outcome=ext_outcome,
            baseline_timestamp_iso=baseline.header.started_at_iso,
            candidate_timestamp_iso=candidate.header.started_at_iso,
        )

    # --- Deterministic Verdict Classification ---
    verdict, verdict_reason = _classify_verdict(
        environment_valid=environment_valid,
        validity_checks=validity_checks,
        metrics=metrics,
        external_metric=external_delta,
    )

    return TraceComparisonReport(
        schema_version=1,
        verdict=verdict,
        verdict_reason=verdict_reason,
        environment_valid=environment_valid,
        baseline_trace_id=baseline.header.trace_id,
        baseline_path=baseline.source_path,
        baseline_started_at_iso=baseline.header.started_at_iso,
        baseline_sample_count=base_n,
        candidate_trace_id=candidate.header.trace_id,
        candidate_path=candidate.source_path,
        candidate_started_at_iso=candidate.header.started_at_iso,
        candidate_sample_count=cand_n,
        validity_checks=validity_checks,
        metrics=metrics,
        external_metric=external_delta,
        availability_notes=availability_notes,
    )


def _classify_verdict(
    *,
    environment_valid: bool,
    validity_checks: list[EnvironmentValidityCheck],
    metrics: list[MetricComparisonDelta],
    external_metric: MetricComparisonDelta | None,
) -> tuple[ComparisonVerdict, str]:
    if not environment_valid:
        failed_ids = [c.check_id for c in validity_checks if c.status == "fail"]
        return (
            "inconclusive_environment_mismatch",
            (
                "Environmental validity check(s) failed ("
                + ", ".join(failed_ids)
                + "); A/B comparison cannot isolate the change cleanly."
            ),
        )

    if external_metric is not None:
        pct_clause = (
            f" ({external_metric.delta_percent:+.2f}%)"
            if external_metric.delta_percent is not None
            else " (baseline=0, delta_percent=null)"
        )
        if external_metric.outcome == "improved":
            return (
                "improved",
                (
                    f"External metric '{external_metric.label}' ({external_metric.polarity}) "
                    f"improved from {external_metric.baseline_value} to "
                    f"{external_metric.candidate_value}{pct_clause} under valid test conditions."
                ),
            )
        if external_metric.outcome == "regressed":
            return (
                "regressed",
                (
                    f"External metric '{external_metric.label}' ({external_metric.polarity}) "
                    f"regressed from {external_metric.baseline_value} to "
                    f"{external_metric.candidate_value}{pct_clause} under valid test conditions."
                ),
            )
        return (
            "no_measurable_difference",
            (
                f"External metric '{external_metric.label}' delta{pct_clause} remained within "
                f"the ±{EXTERNAL_METRIC_SIGNIFICANCE_PERCENT:.1f}% noise threshold."
            ),
        )

    improved_labels = [m.label for m in metrics if m.outcome == "improved"]
    regressed_labels = [m.label for m in metrics if m.outcome == "regressed"]

    if regressed_labels:
        return (
            "regressed",
            "Measured telemetry regressed in: " + ", ".join(regressed_labels) + ".",
        )
    if improved_labels:
        return (
            "improved",
            "Measured telemetry improved in: " + ", ".join(improved_labels) + ".",
        )
    return (
        "no_measurable_difference",
        "All comparable telemetry metrics remained within documented measurement noise thresholds.",
    )


def compare_trace_files(
    baseline_path: str | Path,
    candidate_path: str | Path,
    *,
    metric_name: str | None = None,
    baseline_metric: float | None = None,
    candidate_metric: float | None = None,
    higher_is_better: bool | None = None,
    max_cpu_delta: float = DEFAULT_MAX_STARTING_CPU_DELTA_PERCENT,
    max_temp_delta: float = DEFAULT_MAX_STARTING_TEMP_DELTA_CELSIUS,
) -> TraceComparisonReport:
    """Load two `.jsonl` trace recordings and run controlled A/B comparison."""
    # Validate numeric/CLI options up-front so invalid CLI arguments fail fast with exit code 2.
    _validate_compare_options(
        metric_name=metric_name,
        baseline_metric=baseline_metric,
        candidate_metric=candidate_metric,
        higher_is_better=higher_is_better,
        max_cpu_delta=max_cpu_delta,
        max_temp_delta=max_temp_delta,
    )
    baseline = load_trace_file(baseline_path)
    candidate = load_trace_file(candidate_path)
    return compare_traces(
        baseline,
        candidate,
        metric_name=metric_name,
        baseline_metric=baseline_metric,
        candidate_metric=candidate_metric,
        higher_is_better=higher_is_better,
        max_cpu_delta=max_cpu_delta,
        max_temp_delta=max_temp_delta,
    )

"""Warm `serve`-backed workload trace recorder and JSONL loader (`sysdoc diag record`)."""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import subprocess
import threading
import time
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from sysdoc.diagnostics.models import (
    DiagnosticsError,
    DiagnosticsValidationError,
    LoadedTrace,
    TraceFooter,
    TraceHeader,
    TraceRecordReceipt,
    TraceSample,
    WorkloadResult,
)
from sysdoc.engine_client import SessionEngineClient
from sysdoc.fs_output import atomic_output_temp_path, is_symlink_or_reparse_point

MIN_TRACE_INTERVAL_SECONDS = 0.2
MAX_TRACE_INTERVAL_SECONDS = 300.0
MIN_TRACE_DURATION_SECONDS = 0.2
MAX_TRACE_DURATION_SECONDS = 3600.0
MIN_TRACE_MAX_SAMPLES = 1
MAX_TRACE_MAX_SAMPLES = 3600
MIN_TRACE_PROCESS_LIMIT = 1
MAX_TRACE_PROCESS_LIMIT = 200
MAX_TRACE_FILE_BYTES = 134_217_728  # 128 MiB


def utc_now_ms_and_iso() -> tuple[int, str]:
    now = datetime.now(UTC)
    epoch_ms = int(now.timestamp() * 1000)
    iso = now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{epoch_ms % 1000:03d}Z"
    return epoch_ms, iso


def _drain_stream(stream: IO[bytes] | None) -> None:
    if stream is None:
        return
    try:
        while True:
            chunk = stream.read(16_384)
            if not chunk:
                break
    except OSError:
        pass
    finally:
        with contextlib.suppress(OSError):
            stream.close()


def _terminate_workload(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    with contextlib.suppress(OSError):
        proc.terminate()
    try:
        proc.wait(timeout=2.0)
        return
    except subprocess.TimeoutExpired:
        pass
    with contextlib.suppress(OSError):
        proc.kill()
    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
        proc.wait(timeout=2.0)


def record_workload_trace(
    output_path: str | Path,
    *,
    duration_seconds: float | None = None,
    interval_seconds: float = 1.0,
    max_samples: int = 600,
    process_limit: int = 25,
    workload_command: Sequence[str] | None = None,
    engine_bin: str | Path | None = None,
    engine_timeout_seconds: float = 15.0,
) -> TraceRecordReceipt:
    """Record warm time-series telemetry snapshots via `SessionEngineClient` into JSONL."""
    if (
        not math.isfinite(interval_seconds)
        or interval_seconds < MIN_TRACE_INTERVAL_SECONDS
        or interval_seconds > MAX_TRACE_INTERVAL_SECONDS
    ):
        raise DiagnosticsValidationError(
            "INVALID_TRACE_INTERVAL",
            (
                f"--interval must be between {MIN_TRACE_INTERVAL_SECONDS} and "
                f"{MAX_TRACE_INTERVAL_SECONDS} seconds, got {interval_seconds}."
            ),
        )

    effective_duration = (
        duration_seconds
        if duration_seconds is not None
        else (60.0 if workload_command is not None else 5.0)
    )
    if (
        not math.isfinite(effective_duration)
        or effective_duration < MIN_TRACE_DURATION_SECONDS
        or effective_duration > MAX_TRACE_DURATION_SECONDS
    ):
        raise DiagnosticsValidationError(
            "INVALID_TRACE_DURATION",
            (
                f"--duration must be between {MIN_TRACE_DURATION_SECONDS} and "
                f"{MAX_TRACE_DURATION_SECONDS} seconds, got {effective_duration}."
            ),
        )

    if not (MIN_TRACE_MAX_SAMPLES <= max_samples <= MAX_TRACE_MAX_SAMPLES):
        raise DiagnosticsValidationError(
            "INVALID_MAX_SAMPLES",
            (
                f"--max-samples must be between {MIN_TRACE_MAX_SAMPLES} and "
                f"{MAX_TRACE_MAX_SAMPLES}, got {max_samples}."
            ),
        )

    if not (MIN_TRACE_PROCESS_LIMIT <= process_limit <= MAX_TRACE_PROCESS_LIMIT):
        raise DiagnosticsValidationError(
            "INVALID_PROCESS_LIMIT",
            (
                f"--process-limit must be between {MIN_TRACE_PROCESS_LIMIT} and "
                f"{MAX_TRACE_PROCESS_LIMIT}, got {process_limit}."
            ),
        )

    normalized_cmd: list[str] | None = None
    if workload_command is not None:
        normalized_cmd = [str(arg) for arg in workload_command]
        if not normalized_cmd or not normalized_cmd[0].strip():
            raise DiagnosticsValidationError(
                "EMPTY_WORKLOAD_COMMAND",
                "Workload command after `--` must specify at least an executable.",
            )

    trace_id = f"trc-{uuid.uuid4().hex[:16]}"
    workload_proc: subprocess.Popen[bytes] | None = None
    workload_started_mono: float | None = None
    workload_timed_out = False
    stop_reason = "duration_reached"
    sample_count = 0
    started_epoch_ms = 0
    ended_epoch_ms = 0
    workload_result: WorkloadResult | None = None

    with (
        atomic_output_temp_path(output_path) as (tmp_path, final_dest),
        open(tmp_path, "w", encoding="utf-8", newline="\n") as out_fh,
        SessionEngineClient(
            engine_bin=engine_bin,
            timeout_seconds=engine_timeout_seconds,
        ) as session,
    ):
        cap_env = session.call("capabilities", {})
        hw_env = session.call("hardware.inventory", {})
        assert cap_env.data is not None and hw_env.data is not None

        started_epoch_ms, started_iso = utc_now_ms_and_iso()
        started_mono = time.monotonic()

        header = TraceHeader(
            schema_version=1,
            trace_id=trace_id,
            started_at_epoch_ms=started_epoch_ms,
            started_at_iso=started_iso,
            interval_seconds=interval_seconds,
            max_duration_seconds=effective_duration,
            workload_command=normalized_cmd,
            platform=dict(cap_env.data.get("platform", {})),
            hardware_inventory=dict(hw_env.data),
        )
        out_fh.write(json.dumps(header.to_dict(), separators=(",", ":"), ensure_ascii=False) + "\n")
        out_fh.flush()

        if normalized_cmd is not None:
            try:
                workload_started_mono = time.monotonic()
                workload_proc = subprocess.Popen(
                    normalized_cmd,
                    shell=False,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
            except FileNotFoundError as exc:
                raise DiagnosticsError(
                    "WORKLOAD_NOT_FOUND",
                    f"Workload executable not found: '{normalized_cmd[0]}'.",
                ) from exc
            except OSError as exc:
                raise DiagnosticsError(
                    "WORKLOAD_SPAWN_FAILED",
                    f"Failed to start workload '{normalized_cmd[0]}': {exc}",
                ) from exc

            threading.Thread(
                target=_drain_stream,
                args=(workload_proc.stdout,),
                daemon=True,
            ).start()
            threading.Thread(
                target=_drain_stream,
                args=(workload_proc.stderr,),
                daemon=True,
            ).start()

        try:
            while True:
                tick_epoch_ms, tick_iso = utc_now_ms_and_iso()
                elapsed_ms = max(0, int((time.monotonic() - started_mono) * 1000))

                sys_env = session.call("system.info", {"sample_cpu_usage": True})
                proc_env = session.call(
                    "system.processes",
                    {
                        "limit": process_limit,
                        "sort_by": "cpu_desc",
                        "sample_cpu_usage": True,
                    },
                )
                sens_env = session.call("hardware.sensors", {})
                pwr_env = session.call("hardware.power_state", {})
                net_env = session.call("network.interfaces", {})
                assert (
                    sys_env.data is not None
                    and proc_env.data is not None
                    and sens_env.data is not None
                    and pwr_env.data is not None
                    and net_env.data is not None
                )

                sample = TraceSample(
                    sample_index=sample_count,
                    timestamp_epoch_ms=tick_epoch_ms,
                    timestamp_iso=tick_iso,
                    elapsed_ms=elapsed_ms,
                    system_info=dict(sys_env.data),
                    processes=dict(proc_env.data),
                    sensors=dict(sens_env.data),
                    power_state=dict(pwr_env.data),
                    network_interfaces=dict(net_env.data),
                )
                out_fh.write(
                    json.dumps(sample.to_dict(), separators=(",", ":"), ensure_ascii=False) + "\n"
                )
                out_fh.flush()
                sample_count += 1

                # Check stopping conditions AFTER capturing at least 1 guaranteed sample
                if sample_count >= max_samples:
                    stop_reason = "max_samples_reached"
                    break

                if workload_proc is not None and workload_proc.poll() is not None:
                    stop_reason = "workload_exited"
                    break

                elapsed_secs = time.monotonic() - started_mono
                remaining_secs = effective_duration - elapsed_secs
                if remaining_secs <= 0:
                    if workload_proc is not None and workload_proc.poll() is None:
                        workload_timed_out = True
                        _terminate_workload(workload_proc)
                        stop_reason = "workload_timed_out"
                    else:
                        stop_reason = "duration_reached"
                    break

                sleep_for = min(interval_seconds, remaining_secs)
                if workload_proc is not None:
                    try:
                        workload_proc.wait(timeout=sleep_for)
                        stop_reason = "workload_exited"
                        break
                    except subprocess.TimeoutExpired:
                        pass
                else:
                    time.sleep(sleep_for)
                    if (time.monotonic() - started_mono) >= effective_duration:
                        stop_reason = "duration_reached"
                        break
        finally:
            if workload_proc is not None and workload_proc.poll() is None:
                _terminate_workload(workload_proc)

        ended_epoch_ms, ended_iso = utc_now_ms_and_iso()
        total_duration_ms = max(0, ended_epoch_ms - started_epoch_ms)

        if workload_proc is not None and normalized_cmd is not None:
            wl_dur_ms = (
                max(0, int((time.monotonic() - workload_started_mono) * 1000))
                if workload_started_mono is not None
                else total_duration_ms
            )
            workload_result = WorkloadResult(
                command=normalized_cmd,
                exit_code=workload_proc.returncode,
                timed_out=workload_timed_out,
                duration_ms=wl_dur_ms,
            )

        footer = TraceFooter(
            schema_version=1,
            trace_id=trace_id,
            ended_at_epoch_ms=ended_epoch_ms,
            ended_at_iso=ended_iso,
            sample_count=sample_count,
            total_duration_ms=total_duration_ms,
            stop_reason=stop_reason,
            workload_result=workload_result,
        )
        out_fh.write(json.dumps(footer.to_dict(), separators=(",", ":"), ensure_ascii=False) + "\n")
        out_fh.flush()
        os.fsync(out_fh.fileno())

    raw_bytes = final_dest.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()
    return TraceRecordReceipt(
        trace_id=trace_id,
        output_path=str(final_dest),
        sample_count=sample_count,
        total_duration_ms=max(0, ended_epoch_ms - started_epoch_ms),
        stop_reason=stop_reason,
        workload_result=workload_result,
        size_bytes=len(raw_bytes),
        sha256=digest,
    )


def load_trace_file(trace_path: str | Path) -> LoadedTrace:
    """Load and validate a SysDoc `.jsonl` workload trace file."""
    path = Path(trace_path).expanduser()
    abs_path = Path(os.path.abspath(path))
    if not os.path.lexists(abs_path):
        raise DiagnosticsValidationError(
            "TRACE_NOT_FOUND",
            f"Trace file does not exist: '{abs_path}'.",
        )
    if is_symlink_or_reparse_point(abs_path):
        raise DiagnosticsValidationError(
            "SYMLINK_TRACE_REJECTED",
            f"Refusing to read trace through symlink or reparse point: '{abs_path}'.",
        )
    if not abs_path.is_file():
        raise DiagnosticsValidationError(
            "INVALID_TRACE_PATH",
            f"Trace path is not a regular file: '{abs_path}'.",
        )

    size = abs_path.stat().st_size
    if size == 0:
        raise DiagnosticsValidationError("EMPTY_TRACE_FILE", f"Trace file is empty: '{abs_path}'.")
    if size > MAX_TRACE_FILE_BYTES:
        raise DiagnosticsValidationError(
            "TRACE_TOO_LARGE",
            f"Trace file exceeds {MAX_TRACE_FILE_BYTES} bytes: '{abs_path}'.",
        )

    header: TraceHeader | None = None
    samples: list[TraceSample] = []
    footer: TraceFooter | None = None

    try:
        lines = abs_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise DiagnosticsValidationError(
            "TRACE_READ_ERROR",
            f"Unable to read UTF-8 trace file '{abs_path}': {exc}",
        ) from exc

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            obj: Any = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise DiagnosticsValidationError(
                "MALFORMED_TRACE_JSONL",
                f"Invalid JSON on line {line_no} of '{abs_path}': {exc}",
            ) from exc
        if not isinstance(obj, dict):
            raise DiagnosticsValidationError(
                "MALFORMED_TRACE_JSONL",
                f"Expected JSON object on line {line_no} of '{abs_path}'.",
            )

        rec_type = obj.get("record_type")
        try:
            if rec_type == "trace_header":
                if header is not None:
                    raise DiagnosticsValidationError(
                        "DUPLICATE_TRACE_HEADER",
                        f"Duplicate trace_header on line {line_no} of '{abs_path}'.",
                    )
                if int(obj.get("schema_version", 0)) != 1:
                    raise DiagnosticsValidationError(
                        "UNSUPPORTED_TRACE_SCHEMA",
                        f"Unsupported trace schema_version: {obj.get('schema_version')!r}.",
                    )
                header = TraceHeader.from_dict(obj)
            elif rec_type == "sample":
                samples.append(TraceSample.from_dict(obj))
            elif rec_type == "trace_footer":
                footer = TraceFooter.from_dict(obj)
            else:
                raise DiagnosticsValidationError(
                    "UNKNOWN_TRACE_RECORD",
                    f"Unknown record_type {rec_type!r} on line {line_no} of '{abs_path}'.",
                )
        except (KeyError, TypeError, ValueError) as exc:
            raise DiagnosticsValidationError(
                "INVALID_TRACE_SCHEMA",
                f"Schema validation failed on line {line_no} of '{abs_path}': {exc}",
            ) from exc

    if header is None:
        raise DiagnosticsValidationError(
            "MISSING_TRACE_HEADER",
            f"Trace file '{abs_path}' is missing a trace_header record.",
        )

    return LoadedTrace(
        source_path=str(abs_path),
        header=header,
        samples=samples,
        footer=footer,
    )

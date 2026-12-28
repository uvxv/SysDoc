"""Opt-in, user-scoped, strictly read-only scheduled checks across Windows, Linux, and macOS.

Safety invariants:
- Strictly allowlisted read-only presets (`health-report`, `security-posture`, `baseline-diff`).
- Never schedules cleanup, tuning, startup toggles, or quarantine mutations.
- Windows installs via fixed `%SystemRoot%\\System32\\schtasks.exe /Create /XML <temp.xml> /F`
  with `<RunLevel>LeastPrivilege</RunLevel>`, XML-escaped `<Command>`/`<Arguments>`, `shell=False`,
  and immediate temp XML cleanup.
- Supports `SYSDOC_CUSTOM_SCHEDULE_DIR` for deterministic cross-OS CI testing.
"""

from __future__ import annotations

import contextlib
import json
import os
import plistlib
import re
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from sysdoc._subproc import windows_no_window_kwargs
from sysdoc.fs_output import atomic_write_bytes, atomic_write_text, is_symlink_or_reparse_point

ENV_CUSTOM_SCHEDULE_DIR = "SYSDOC_CUSTOM_SCHEDULE_DIR"
ALLOWED_SCHEDULE_PRESETS = ("health-report", "security-posture", "baseline-diff")
ALLOWED_INTERVALS = ("daily", "weekly")
_TIME_RE = re.compile(r"^([01][0-9]|2[0-3]):([0-5][0-9])$")


class ScheduleError(Exception):
    """Raised when schedule parameters, sandbox paths, or OS scheduler calls fail."""

    def __init__(self, code: str, message: str, *, exit_code: int = 2) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code

    def to_error_envelope(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "status": "error",
            "error": {
                "code": self.code,
                "message": self.message,
            },
        }


def _validate_preset_and_cadence(
    preset: str,
    interval: str = "daily",
    at_time: str = "09:00",
) -> tuple[str, str, int, int]:
    clean_preset = preset.strip().lower()
    if clean_preset not in ALLOWED_SCHEDULE_PRESETS:
        raise ScheduleError(
            "INVALID_SCHEDULE_PRESET",
            (
                f"Unsupported schedule preset {preset!r}; strictly read-only presets allowed: "
                f"{', '.join(ALLOWED_SCHEDULE_PRESETS)}."
            ),
            exit_code=2,
        )
    clean_interval = interval.strip().lower()
    if clean_interval not in ALLOWED_INTERVALS:
        raise ScheduleError(
            "INVALID_SCHEDULE_INTERVAL",
            f"Unsupported --interval {interval!r}; expected 'daily' or 'weekly'.",
            exit_code=2,
        )
    m = _TIME_RE.match(at_time.strip())
    if not m:
        raise ScheduleError(
            "INVALID_SCHEDULE_TIME",
            f"Invalid --at time {at_time!r}; expected 24-hour 'HH:MM' (00:00..23:59).",
            exit_code=2,
        )
    return clean_preset, clean_interval, int(m.group(1)), int(m.group(2))


def _resolve_sandbox_dir() -> Path | None:
    raw = os.environ.get(ENV_CUSTOM_SCHEDULE_DIR)
    if raw is None:
        return None
    trimmed = raw.strip()
    if not trimmed or "\x00" in trimmed:
        raise ScheduleError(
            "INVALID_SCHEDULE_SANDBOX",
            f"{ENV_CUSTOM_SCHEDULE_DIR} is set to an empty or invalid path.",
            exit_code=8,
        )
    p = Path(os.path.abspath(Path(trimmed).expanduser()))
    if os.path.lexists(p) and is_symlink_or_reparse_point(p):
        raise ScheduleError(
            "SYMLINK_SCHEDULE_SANDBOX_REJECTED",
            f"{ENV_CUSTOM_SCHEDULE_DIR} '{p}' must not be a symlink or reparse point.",
            exit_code=8,
        )
    return p


def _default_reports_output_dir() -> Path:
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA")
        if base:
            return Path(base) / "SysDoc" / "scheduled-reports"
    elif sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "SysDoc" / "scheduled-reports"
    else:
        xdg = os.environ.get("XDG_DATA_HOME")
        if xdg:
            return Path(xdg) / "sysdoc" / "scheduled-reports"
        return Path.home() / ".local" / "share" / "sysdoc" / "scheduled-reports"
    return Path.home() / ".sysdoc-scheduled-reports"


def _build_readonly_argv(
    preset: str,
    *,
    output_dir: str | Path | None = None,
    baseline_path: str | Path | None = None,
) -> tuple[str, list[str]]:
    python_exe = os.path.abspath(sys.executable)
    if not Path(python_exe).is_file():
        raise ScheduleError(
            "PYTHON_EXECUTABLE_NOT_FOUND",
            f"Resolved Python executable does not exist: '{python_exe}'.",
            exit_code=7,
        )

    resolved_out_dir = (
        Path(os.path.abspath(Path(output_dir).expanduser()))
        if output_dir is not None
        else _default_reports_output_dir()
    )
    if os.path.lexists(resolved_out_dir) and is_symlink_or_reparse_point(resolved_out_dir):
        raise ScheduleError(
            "SYMLINK_OUTPUT_DIR_REJECTED",
            f"Schedule --output-dir '{resolved_out_dir}' must not be a symlink or reparse point.",
            exit_code=8,
        )

    if preset == "health-report":
        out_file = resolved_out_dir / "scheduled-health-report.md"
        return python_exe, ["-m", "sysdoc.main", "report", "generate", "--output", str(out_file)]

    if preset == "security-posture":
        return python_exe, ["-m", "sysdoc.main", "security", "posture", "--json"]

    if preset == "baseline-diff":
        if baseline_path is None or not str(baseline_path).strip():
            raise ScheduleError(
                "BASELINE_REQUIRED_FOR_PRESET",
                "Preset 'baseline-diff' requires --baseline <golden_baseline.json>.",
                exit_code=2,
            )
        abs_base = Path(os.path.abspath(Path(str(baseline_path)).expanduser()))
        if not os.path.lexists(abs_base) or not abs_base.is_file():
            raise ScheduleError(
                "BASELINE_NOT_FOUND",
                f"Baseline file for schedule does not exist: '{abs_base}'.",
                exit_code=2,
            )
        if is_symlink_or_reparse_point(abs_base):
            raise ScheduleError(
                "SYMLINK_BASELINE_REJECTED",
                f"Schedule --baseline '{abs_base}' must not be a symlink or reparse point.",
                exit_code=8,
            )
        return python_exe, ["-m", "sysdoc.main", "baseline", "diff", str(abs_base), "--json"]

    raise AssertionError(f"Unreachable preset: {preset}")


def _quote_windows_createprocess_arg(arg: str) -> str:
    """Standard Win32 CommandLineToArgvW quoting for `<Arguments>` in Task Scheduler XML."""
    if arg and not any(ch in arg for ch in (" ", "\t", '"')):
        return arg
    out = ['"']
    backslashes = 0
    for ch in arg:
        if ch == "\\":
            backslashes += 1
        elif ch == '"':
            out.append("\\" * (backslashes * 2 + 1))
            out.append('"')
            backslashes = 0
        else:
            out.append("\\" * backslashes)
            out.append(ch)
            backslashes = 0
    out.append("\\" * (backslashes * 2))
    out.append('"')
    return "".join(out)


def render_windows_task_xml(
    preset: str,
    interval: str,
    hour: int,
    minute: int,
    python_exe: str,
    args: list[str],
) -> str:
    """Render validated unprivileged Windows Task Scheduler 1.2 XML (`LeastPrivilege`)."""
    start_boundary = f"2026-01-05T{hour:02d}:{minute:02d}:00"
    if interval == "weekly":
        schedule_xml = (
            "      <ScheduleByWeek>\n"
            "        <DaysOfWeek><Monday /></DaysOfWeek>\n"
            "        <WeeksInterval>1</WeeksInterval>\n"
            "      </ScheduleByWeek>"
        )
    else:
        schedule_xml = (
            "      <ScheduleByDay>\n        <DaysInterval>1</DaysInterval>\n      </ScheduleByDay>"
        )

    joined_args = " ".join(_quote_windows_createprocess_arg(a) for a in args)
    esc_cmd = xml_escape(python_exe)
    esc_args = xml_escape(joined_args)
    esc_desc = xml_escape(f"SysDoc opt-in read-only scheduled check ({preset})")

    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
        "  <RegistrationInfo>\n"
        f"    <Description>{esc_desc}</Description>\n"
        "  </RegistrationInfo>\n"
        "  <Triggers>\n"
        "    <CalendarTrigger>\n"
        f"      <StartBoundary>{start_boundary}</StartBoundary>\n"
        "      <Enabled>true</Enabled>\n"
        f"{schedule_xml}\n"
        "    </CalendarTrigger>\n"
        "  </Triggers>\n"
        "  <Principals>\n"
        '    <Principal id="Author">\n'
        "      <LogonType>InteractiveToken</LogonType>\n"
        "      <RunLevel>LeastPrivilege</RunLevel>\n"
        "    </Principal>\n"
        "  </Principals>\n"
        "  <Settings>\n"
        "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n"
        "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n"
        "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n"
        "    <ExecutionTimeLimit>PT15M</ExecutionTimeLimit>\n"
        "    <Enabled>true</Enabled>\n"
        "  </Settings>\n"
        '  <Actions Context="Author">\n'
        "    <Exec>\n"
        f"      <Command>{esc_cmd}</Command>\n"
        f"      <Arguments>{esc_args}</Arguments>\n"
        "    </Exec>\n"
        "  </Actions>\n"
        "</Task>\n"
    )


def _quote_systemd_arg(arg: str) -> str:
    escaped = arg.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
    return f'"{escaped}"'


def render_systemd_timer_and_service(
    preset: str,
    interval: str,
    hour: int,
    minute: int,
    python_exe: str,
    args: list[str],
) -> tuple[str, str]:
    """Render user-scoped Linux `systemd` `.service` and `.timer` unit definitions."""
    exec_line = " ".join(_quote_systemd_arg(tok) for tok in [python_exe, *args])
    service_text = (
        "[Unit]\n"
        f"Description=SysDoc opt-in read-only scheduled check ({preset})\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart={exec_line}\n"
    )
    on_calendar = (
        f"Mon *-*-* {hour:02d}:{minute:02d}:00"
        if interval == "weekly"
        else f"*-*-* {hour:02d}:{minute:02d}:00"
    )
    timer_text = (
        "[Unit]\n"
        f"Description=SysDoc opt-in read-only timer ({preset})\n\n"
        "[Timer]\n"
        f"OnCalendar={on_calendar}\n"
        "Persistent=true\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )
    return service_text, timer_text


def render_launchd_plist_bytes(
    preset: str,
    interval: str,
    hour: int,
    minute: int,
    python_exe: str,
    args: list[str],
    output_dir: Path | None = None,
) -> bytes:
    """Render user-scoped macOS `LaunchAgent` XML plist bytes via stdlib `plistlib`."""
    label = f"com.sysdoc.schedule.{preset}"
    cal: dict[str, int] = {"Hour": hour, "Minute": minute}
    if interval == "weekly":
        cal["Weekday"] = 1  # Monday

    payload: dict[str, Any] = {
        "Label": label,
        "ProgramArguments": [python_exe, *args],
        "RunAtLoad": False,
        "StartCalendarInterval": cal,
    }
    if output_dir is not None:
        payload["StandardOutPath"] = str(output_dir / f"sysdoc-{preset}.out.log")
        payload["StandardErrorPath"] = str(output_dir / f"sysdoc-{preset}.err.log")
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True)


def _active_backend_name(sandbox_dir: Path | None) -> str:
    if sandbox_dir is not None:
        return "sandbox"
    if sys.platform == "win32":
        return "windows_task_scheduler"
    if sys.platform == "darwin":
        return "macos_launch_agent"
    return "linux_systemd_user_timer"


def _windows_schtasks_exe() -> Path:
    sys_root = os.environ.get("SYSTEMROOT") or r"C:\Windows"
    return Path(sys_root) / "System32" / "schtasks.exe"


def preview_schedule(
    preset: str,
    *,
    interval: str = "daily",
    at_time: str = "09:00",
    output_dir: str | Path | None = None,
    baseline_path: str | Path | None = None,
) -> dict[str, Any]:
    """Render the exact read-only OS or sandbox schedule definition with zero host mutations."""
    clean_preset, clean_interval, hour, minute = _validate_preset_and_cadence(
        preset, interval, at_time
    )
    sandbox_dir = _resolve_sandbox_dir()
    python_exe, args = _build_readonly_argv(
        clean_preset,
        output_dir=output_dir,
        baseline_path=baseline_path,
    )
    backend = _active_backend_name(sandbox_dir)

    if backend == "windows_task_scheduler":
        artifact_preview = render_windows_task_xml(
            clean_preset, clean_interval, hour, minute, python_exe, args
        )
        target_location = rf"\SysDoc\{clean_preset}"
    elif backend == "macos_launch_agent":
        plist_path = (
            Path.home() / "Library" / "LaunchAgents" / f"com.sysdoc.schedule.{clean_preset}.plist"
        )
        artifact_preview = render_launchd_plist_bytes(
            clean_preset, clean_interval, hour, minute, python_exe, args
        ).decode("utf-8")
        target_location = str(plist_path)
    elif backend == "linux_systemd_user_timer":
        unit_dir = Path.home() / ".config" / "systemd" / "user"
        svc_txt, tmr_txt = render_systemd_timer_and_service(
            clean_preset, clean_interval, hour, minute, python_exe, args
        )
        artifact_preview = (
            f"# --- sysdoc-{clean_preset}.service ---\n{svc_txt}\n"
            f"# --- sysdoc-{clean_preset}.timer ---\n{tmr_txt}"
        )
        target_location = str(unit_dir / f"sysdoc-{clean_preset}.timer")
    else:
        assert sandbox_dir is not None
        svc_txt, tmr_txt = render_systemd_timer_and_service(
            clean_preset, clean_interval, hour, minute, python_exe, args
        )
        win_xml = render_windows_task_xml(
            clean_preset, clean_interval, hour, minute, python_exe, args
        )
        artifact_preview = win_xml if os.name == "nt" else tmr_txt
        target_location = str(sandbox_dir / f"sysdoc-{clean_preset}.schedule.json")
        _ = svc_txt

    return {
        "schema_version": 1,
        "status": "success",
        "sandbox_active": sandbox_dir is not None,
        "backend": backend,
        "preset": clean_preset,
        "read_only_guaranteed": True,
        "interval": clean_interval,
        "at_time": f"{hour:02d}:{minute:02d}",
        "target_location": target_location,
        "executable": python_exe,
        "arguments": args,
        "artifact_preview": artifact_preview,
    }


def install_schedule(
    preset: str,
    *,
    interval: str = "daily",
    at_time: str = "09:00",
    output_dir: str | Path | None = None,
    baseline_path: str | Path | None = None,
) -> dict[str, Any]:
    """Install a strictly read-only user-scoped scheduled check (or sandbox descriptor)."""
    clean_preset, clean_interval, hour, minute = _validate_preset_and_cadence(
        preset, interval, at_time
    )
    sandbox_dir = _resolve_sandbox_dir()
    python_exe, args = _build_readonly_argv(
        clean_preset,
        output_dir=output_dir,
        baseline_path=baseline_path,
    )
    backend = _active_backend_name(sandbox_dir)
    notes: list[str] = []

    if sandbox_dir is not None:
        sandbox_dir.mkdir(parents=True, exist_ok=True)
        if is_symlink_or_reparse_point(sandbox_dir):
            raise ScheduleError(
                "SYMLINK_SCHEDULE_SANDBOX_REJECTED",
                f"Sandbox directory '{sandbox_dir}' must not be a symlink or reparse point.",
                exit_code=8,
            )
        win_xml = render_windows_task_xml(
            clean_preset, clean_interval, hour, minute, python_exe, args
        )
        svc_txt, tmr_txt = render_systemd_timer_and_service(
            clean_preset, clean_interval, hour, minute, python_exe, args
        )
        mac_plist = render_launchd_plist_bytes(
            clean_preset, clean_interval, hour, minute, python_exe, args
        )
        desc_path = sandbox_dir / f"sysdoc-{clean_preset}.schedule.json"
        atomic_write_text(sandbox_dir / f"sysdoc-{clean_preset}.windows.xml", win_xml)
        atomic_write_text(sandbox_dir / f"sysdoc-{clean_preset}.service", svc_txt)
        atomic_write_text(sandbox_dir / f"sysdoc-{clean_preset}.timer", tmr_txt)
        atomic_write_bytes(sandbox_dir / f"com.sysdoc.schedule.{clean_preset}.plist", mac_plist)
        descriptor = {
            "schema_version": 1,
            "preset": clean_preset,
            "interval": clean_interval,
            "at_time": f"{hour:02d}:{minute:02d}",
            "read_only_guaranteed": True,
            "executable": python_exe,
            "arguments": args,
        }
        atomic_write_text(desc_path, json.dumps(descriptor, indent=2, sort_keys=True) + "\n")
        target_location = str(desc_path)

    elif backend == "windows_task_scheduler":
        schtasks = _windows_schtasks_exe()
        if not schtasks.is_file():
            raise ScheduleError(
                "SCHTASKS_UNAVAILABLE",
                f"Windows Task Scheduler binary not found at '{schtasks}'.",
                exit_code=7,
            )
        xml_body = render_windows_task_xml(
            clean_preset, clean_interval, hour, minute, python_exe, args
        )
        tmp_dir = _default_reports_output_dir()
        tmp_dir.mkdir(parents=True, exist_ok=True)
        if is_symlink_or_reparse_point(tmp_dir):
            raise ScheduleError(
                "SYMLINK_TEMP_DIR_REJECTED",
                f"Refusing to stage Task Scheduler XML in symlink dir '{tmp_dir}'.",
                exit_code=8,
            )
        tmp_xml = tmp_dir / f".sysdoc-task-{clean_preset}-{os.getpid()}-{secrets.token_hex(6)}.xml"
        task_name = rf"\SysDoc\{clean_preset}"
        try:
            # Windows schtasks.exe reliably accepts UTF-16LE BOM XML files
            tmp_xml.write_bytes(xml_body.encode("utf-16"))
            proc = subprocess.run(
                [str(schtasks), "/Create", "/TN", task_name, "/XML", str(tmp_xml), "/F"],
                capture_output=True,
                text=True,
                shell=False,
                timeout=15.0,
                check=False,
                **windows_no_window_kwargs(),
            )
            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout).strip()
                raise ScheduleError(
                    "SCHTASKS_CREATE_FAILED",
                    f"schtasks.exe /Create failed (exit={proc.returncode}): {detail}",
                    exit_code=7,
                )
        finally:
            with contextlib.suppress(OSError):
                tmp_xml.unlink()
        target_location = task_name

    elif backend == "macos_launch_agent":
        agents_dir = Path.home() / "Library" / "LaunchAgents"
        agents_dir.mkdir(parents=True, exist_ok=True)
        if is_symlink_or_reparse_point(agents_dir):
            raise ScheduleError(
                "SYMLINK_LAUNCHAGENTS_REJECTED",
                f"LaunchAgents directory '{agents_dir}' must not be a symlink.",
                exit_code=8,
            )
        out_dir = _default_reports_output_dir()
        out_dir.mkdir(parents=True, exist_ok=True)
        plist_path = agents_dir / f"com.sysdoc.schedule.{clean_preset}.plist"
        plist_bytes = render_launchd_plist_bytes(
            clean_preset, clean_interval, hour, minute, python_exe, args, output_dir=out_dir
        )
        atomic_write_bytes(plist_path, plist_bytes)
        launchctl = Path("/bin/launchctl")
        if launchctl.is_file():
            subprocess.run(
                [str(launchctl), "unload", str(plist_path)],
                capture_output=True,
                shell=False,
                timeout=10.0,
                check=False,
            )
            load_proc = subprocess.run(
                [str(launchctl), "load", str(plist_path)],
                capture_output=True,
                text=True,
                shell=False,
                timeout=10.0,
                check=False,
            )
            if load_proc.returncode != 0:
                notes.append("launchctl_load_skipped_or_headless_session")
        target_location = str(plist_path)

    else:
        unit_dir = Path.home() / ".config" / "systemd" / "user"
        unit_dir.mkdir(parents=True, exist_ok=True)
        if is_symlink_or_reparse_point(unit_dir):
            raise ScheduleError(
                "SYMLINK_SYSTEMD_USER_REJECTED",
                f"User systemd directory '{unit_dir}' must not be a symlink.",
                exit_code=8,
            )
        svc_txt, tmr_txt = render_systemd_timer_and_service(
            clean_preset, clean_interval, hour, minute, python_exe, args
        )
        svc_path = unit_dir / f"sysdoc-{clean_preset}.service"
        tmr_path = unit_dir / f"sysdoc-{clean_preset}.timer"
        atomic_write_text(svc_path, svc_txt)
        atomic_write_text(tmr_path, tmr_txt)
        for candidate in ("/usr/bin/systemctl", "/bin/systemctl"):
            systemctl = Path(candidate)
            if systemctl.is_file():
                subprocess.run(
                    [str(systemctl), "--user", "daemon-reload"],
                    capture_output=True,
                    shell=False,
                    timeout=10.0,
                    check=False,
                )
                en_proc = subprocess.run(
                    [str(systemctl), "--user", "enable", "--now", tmr_path.name],
                    capture_output=True,
                    text=True,
                    shell=False,
                    timeout=10.0,
                    check=False,
                )
                if en_proc.returncode != 0:
                    notes.append("systemd_user_bus_unavailable_units_written")
                break
        target_location = str(tmr_path)

    return {
        "schema_version": 1,
        "status": "success",
        "action": "installed",
        "sandbox_active": sandbox_dir is not None,
        "backend": backend,
        "preset": clean_preset,
        "read_only_guaranteed": True,
        "interval": clean_interval,
        "at_time": f"{hour:02d}:{minute:02d}",
        "target_location": target_location,
        "executable": python_exe,
        "arguments": args,
        "notes": notes,
    }


def remove_schedule(preset: str) -> dict[str, Any]:
    """Remove a user-scoped scheduled SysDoc preset cleanly."""
    clean_preset, _, _, _ = _validate_preset_and_cadence(preset)
    sandbox_dir = _resolve_sandbox_dir()
    backend = _active_backend_name(sandbox_dir)
    removed = False

    if sandbox_dir is not None:
        desc_path = sandbox_dir / f"sysdoc-{clean_preset}.schedule.json"
        for p in (
            desc_path,
            sandbox_dir / f"sysdoc-{clean_preset}.windows.xml",
            sandbox_dir / f"sysdoc-{clean_preset}.service",
            sandbox_dir / f"sysdoc-{clean_preset}.timer",
            sandbox_dir / f"com.sysdoc.schedule.{clean_preset}.plist",
        ):
            if os.path.lexists(p):
                if is_symlink_or_reparse_point(p):
                    raise ScheduleError(
                        "SYMLINK_SCHEDULE_ARTIFACT_REJECTED",
                        f"Refusing to remove symlink schedule artifact '{p}'.",
                        exit_code=8,
                    )
                p.unlink()
                removed = True
        target_location = str(desc_path)

    elif backend == "windows_task_scheduler":
        schtasks = _windows_schtasks_exe()
        task_name = rf"\SysDoc\{clean_preset}"
        target_location = task_name
        if schtasks.is_file():
            q_proc = subprocess.run(
                [str(schtasks), "/Query", "/TN", task_name],
                capture_output=True,
                shell=False,
                timeout=10.0,
                check=False,
                **windows_no_window_kwargs(),
            )
            if q_proc.returncode == 0:
                del_proc = subprocess.run(
                    [str(schtasks), "/Delete", "/TN", task_name, "/F"],
                    capture_output=True,
                    text=True,
                    shell=False,
                    timeout=10.0,
                    check=False,
                    **windows_no_window_kwargs(),
                )
                if del_proc.returncode != 0:
                    err_msg = (del_proc.stderr or del_proc.stdout).strip()
                    raise ScheduleError(
                        "SCHTASKS_DELETE_FAILED",
                        f"Failed deleting scheduled task '{task_name}': {err_msg}",
                        exit_code=7,
                    )
                removed = True

    elif backend == "macos_launch_agent":
        plist_path = (
            Path.home() / "Library" / "LaunchAgents" / f"com.sysdoc.schedule.{clean_preset}.plist"
        )
        target_location = str(plist_path)
        if os.path.lexists(plist_path):
            if is_symlink_or_reparse_point(plist_path):
                raise ScheduleError(
                    "SYMLINK_SCHEDULE_ARTIFACT_REJECTED",
                    f"Refusing to unlink symlink LaunchAgent '{plist_path}'.",
                    exit_code=8,
                )
            launchctl = Path("/bin/launchctl")
            if launchctl.is_file():
                subprocess.run(
                    [str(launchctl), "unload", str(plist_path)],
                    capture_output=True,
                    shell=False,
                    timeout=10.0,
                    check=False,
                )
            plist_path.unlink()
            removed = True

    else:
        unit_dir = Path.home() / ".config" / "systemd" / "user"
        svc_path = unit_dir / f"sysdoc-{clean_preset}.service"
        tmr_path = unit_dir / f"sysdoc-{clean_preset}.timer"
        target_location = str(tmr_path)
        for candidate in ("/usr/bin/systemctl", "/bin/systemctl"):
            systemctl = Path(candidate)
            if systemctl.is_file() and tmr_path.exists():
                subprocess.run(
                    [str(systemctl), "--user", "disable", "--now", tmr_path.name],
                    capture_output=True,
                    shell=False,
                    timeout=10.0,
                    check=False,
                )
                break
        for p in (tmr_path, svc_path):
            if os.path.lexists(p):
                if is_symlink_or_reparse_point(p):
                    raise ScheduleError(
                        "SYMLINK_SCHEDULE_ARTIFACT_REJECTED",
                        f"Refusing to unlink symlink systemd unit '{p}'.",
                        exit_code=8,
                    )
                p.unlink()
                removed = True

    return {
        "schema_version": 1,
        "status": "success",
        "action": "removed" if removed else "not_installed",
        "removed": removed,
        "sandbox_active": sandbox_dir is not None,
        "backend": backend,
        "preset": clean_preset,
        "target_location": target_location,
    }


def get_schedule_status() -> dict[str, Any]:
    """Inspect installed SysDoc opt-in read-only scheduled tasks/timers/agents."""
    sandbox_dir = _resolve_sandbox_dir()
    backend = _active_backend_name(sandbox_dir)
    schedules: list[dict[str, Any]] = []

    for preset in ALLOWED_SCHEDULE_PRESETS:
        if sandbox_dir is not None:
            desc_path = sandbox_dir / f"sysdoc-{preset}.schedule.json"
            installed = desc_path.is_file() and not is_symlink_or_reparse_point(desc_path)
            meta: dict[str, Any] = {}
            if installed:
                with contextlib.suppress(OSError, json.JSONDecodeError):
                    meta = json.loads(desc_path.read_text(encoding="utf-8"))
            schedules.append(
                {
                    "preset": preset,
                    "installed": installed,
                    "interval": meta.get("interval"),
                    "at_time": meta.get("at_time"),
                    "target_location": str(desc_path),
                }
            )
        elif backend == "windows_task_scheduler":
            schtasks = _windows_schtasks_exe()
            task_name = rf"\SysDoc\{preset}"
            installed = False
            if schtasks.is_file():
                proc = subprocess.run(
                    [str(schtasks), "/Query", "/TN", task_name, "/FO", "LIST"],
                    capture_output=True,
                    text=True,
                    shell=False,
                    timeout=10.0,
                    check=False,
                    **windows_no_window_kwargs(),
                )
                installed = proc.returncode == 0
            schedules.append(
                {
                    "preset": preset,
                    "installed": installed,
                    "interval": None,
                    "at_time": None,
                    "target_location": task_name,
                }
            )
        elif backend == "macos_launch_agent":
            plist_path = (
                Path.home() / "Library" / "LaunchAgents" / f"com.sysdoc.schedule.{preset}.plist"
            )
            installed = plist_path.is_file() and not is_symlink_or_reparse_point(plist_path)
            schedules.append(
                {
                    "preset": preset,
                    "installed": installed,
                    "interval": None,
                    "at_time": None,
                    "target_location": str(plist_path),
                }
            )
        else:
            tmr_path = Path.home() / ".config" / "systemd" / "user" / f"sysdoc-{preset}.timer"
            installed = tmr_path.is_file() and not is_symlink_or_reparse_point(tmr_path)
            schedules.append(
                {
                    "preset": preset,
                    "installed": installed,
                    "interval": None,
                    "at_time": None,
                    "target_location": str(tmr_path),
                }
            )

    return {
        "schema_version": 1,
        "status": "success",
        "sandbox_active": sandbox_dir is not None,
        "backend": backend,
        "installed_count": sum(1 for s in schedules if s["installed"]),
        "schedules": schedules,
    }

"""Strictly opt-in, user-scoped, read-only OS watchdog scheduler (`sysdoc schedule`)."""

from sysdoc.schedule.manager import (
    ALLOWED_INTERVALS,
    ALLOWED_SCHEDULE_PRESETS,
    ENV_CUSTOM_SCHEDULE_DIR,
    ScheduleError,
    get_schedule_status,
    install_schedule,
    preview_schedule,
    remove_schedule,
    render_launchd_plist_bytes,
    render_systemd_timer_and_service,
    render_windows_task_xml,
)

__all__ = [
    "ALLOWED_INTERVALS",
    "ALLOWED_SCHEDULE_PRESETS",
    "ENV_CUSTOM_SCHEDULE_DIR",
    "ScheduleError",
    "get_schedule_status",
    "install_schedule",
    "preview_schedule",
    "remove_schedule",
    "render_launchd_plist_bytes",
    "render_systemd_timer_and_service",
    "render_windows_task_xml",
]

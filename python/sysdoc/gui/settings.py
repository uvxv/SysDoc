"""Atomic, symlink-safe GUI preferences persistence (`gui_settings.json`)."""

from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Literal

from sysdoc.fs_output import ArtifactOutputError, atomic_write_text, is_symlink_or_reparse_point

ENV_GUI_CONFIG_DIR = "SYSDOC_GUI_CONFIG_DIR"
GUI_SETTINGS_FILENAME = "gui_settings.json"
GUI_SETTINGS_SCHEMA_VERSION = 1
MAX_GUI_SETTINGS_BYTES = 32_768

ThemeMode = Literal["system", "dark", "light"]
AccentPreset = Literal["crimson", "emerald", "cobalt", "amber", "graphite"]
SpacingDensity = Literal["comfortable", "compact"]
DisplayMode = Literal["simple", "advanced"]

ALLOWED_THEME_MODES: tuple[ThemeMode, ...] = ("system", "dark", "light")
ALLOWED_ACCENT_PRESETS: tuple[AccentPreset, ...] = (
    "crimson",
    "emerald",
    "cobalt",
    "amber",
    "graphite",
)
ALLOWED_DENSITIES: tuple[SpacingDensity, ...] = ("comfortable", "compact")
ALLOWED_DISPLAY_MODES: tuple[DisplayMode, ...] = ("simple", "advanced")
ALLOWED_POLL_INTERVALS_MS: tuple[int, ...] = (1000, 2000, 5000)

MIN_FONT_SCALE_PERCENT = 90
MAX_FONT_SCALE_PERCENT = 125

_SAFE_FONT_FAMILY_RE = re.compile(r"^[A-Za-z0-9 _.,+#()/-]{1,80}$")


class GuiSettingsError(Exception):
    """Raised when `gui_settings.json` or its config directory fails safety or schema checks."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def sanitize_font_family(raw_value: object) -> str:
    """Validate a single font family name so QSS rules can never be injected."""
    if raw_value is None:
        return ""
    if not isinstance(raw_value, str):
        raise GuiSettingsError("INVALID_FONT_FAMILY", "Font family must be a string.")
    cleaned = raw_value.strip()
    if not cleaned:
        return ""
    if not _SAFE_FONT_FAMILY_RE.fullmatch(cleaned):
        raise GuiSettingsError(
            "INVALID_FONT_FAMILY",
            f"Font family {raw_value!r} contains disallowed characters.",
        )
    return cleaned


@dataclass(frozen=True)
class GuiPreferences:
    """Validated user preferences for the SysDoc desktop GUI."""

    schema_version: int = GUI_SETTINGS_SCHEMA_VERSION
    theme_mode: ThemeMode = "dark"
    accent_preset: AccentPreset = "crimson"
    ui_font_family: str = ""
    mono_font_family: str = ""
    font_scale_percent: int = 100
    density: SpacingDensity = "comfortable"
    startup_mode: DisplayMode = "simple"
    poll_interval_ms: int = 2000

    def validated(self) -> GuiPreferences:
        if self.schema_version != GUI_SETTINGS_SCHEMA_VERSION:
            raise GuiSettingsError(
                "UNSUPPORTED_SETTINGS_VERSION",
                f"Expected schema_version {GUI_SETTINGS_SCHEMA_VERSION}, "
                f"got {self.schema_version!r}.",
            )
        if self.theme_mode not in ALLOWED_THEME_MODES:
            raise GuiSettingsError(
                "INVALID_THEME_MODE",
                f"Unsupported theme_mode {self.theme_mode!r}; expected one of "
                f"{ALLOWED_THEME_MODES}.",
            )
        if self.accent_preset not in ALLOWED_ACCENT_PRESETS:
            raise GuiSettingsError(
                "INVALID_ACCENT_PRESET",
                f"Unsupported accent_preset {self.accent_preset!r}; expected one of "
                f"{ALLOWED_ACCENT_PRESETS}.",
            )
        if (
            isinstance(self.font_scale_percent, bool)
            or not isinstance(self.font_scale_percent, int)
            or not (MIN_FONT_SCALE_PERCENT <= self.font_scale_percent <= MAX_FONT_SCALE_PERCENT)
        ):
            raise GuiSettingsError(
                "INVALID_FONT_SCALE",
                f"font_scale_percent must be an integer between {MIN_FONT_SCALE_PERCENT} and "
                f"{MAX_FONT_SCALE_PERCENT}, got {self.font_scale_percent!r}.",
            )
        if self.density not in ALLOWED_DENSITIES:
            raise GuiSettingsError(
                "INVALID_DENSITY",
                f"Unsupported density {self.density!r}; expected one of {ALLOWED_DENSITIES}.",
            )
        if self.startup_mode not in ALLOWED_DISPLAY_MODES:
            raise GuiSettingsError(
                "INVALID_STARTUP_MODE",
                f"Unsupported startup_mode {self.startup_mode!r}; expected one of "
                f"{ALLOWED_DISPLAY_MODES}.",
            )
        if isinstance(self.poll_interval_ms, bool) or (
            self.poll_interval_ms not in ALLOWED_POLL_INTERVALS_MS
        ):
            raise GuiSettingsError(
                "INVALID_POLL_INTERVAL",
                f"Unsupported poll_interval_ms {self.poll_interval_ms!r}; expected one of "
                f"{ALLOWED_POLL_INTERVALS_MS}.",
            )

        clean_ui_font = sanitize_font_family(self.ui_font_family)
        clean_mono_font = sanitize_font_family(self.mono_font_family)
        return replace(
            self,
            ui_font_family=clean_ui_font,
            mono_font_family=clean_mono_font,
        )

    def to_dict(self) -> dict[str, Any]:
        checked = self.validated()
        return {
            "schema_version": checked.schema_version,
            "theme_mode": checked.theme_mode,
            "accent_preset": checked.accent_preset,
            "ui_font_family": checked.ui_font_family,
            "mono_font_family": checked.mono_font_family,
            "font_scale_percent": checked.font_scale_percent,
            "density": checked.density,
            "startup_mode": checked.startup_mode,
            "poll_interval_ms": checked.poll_interval_ms,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> GuiPreferences:
        if not isinstance(raw, dict):
            raise GuiSettingsError("INVALID_SETTINGS_ROOT", "Settings JSON root must be an object.")
        allowed_keys = {
            "schema_version",
            "theme_mode",
            "accent_preset",
            "ui_font_family",
            "mono_font_family",
            "font_scale_percent",
            "density",
            "startup_mode",
            "poll_interval_ms",
        }
        unknown = set(raw.keys()) - allowed_keys
        if unknown:
            bad = ", ".join(sorted(unknown))
            raise GuiSettingsError(
                "UNKNOWN_SETTINGS_KEYS",
                f"Unknown keys in {GUI_SETTINGS_FILENAME}: {bad}.",
            )

        version_raw = raw.get("schema_version", GUI_SETTINGS_SCHEMA_VERSION)
        if isinstance(version_raw, bool) or not isinstance(version_raw, int):
            raise GuiSettingsError(
                "UNSUPPORTED_SETTINGS_VERSION",
                f"Invalid schema_version {version_raw!r}.",
            )

        prefs = cls(
            schema_version=version_raw,
            theme_mode=raw.get("theme_mode", "dark"),
            accent_preset=raw.get("accent_preset", "crimson"),
            ui_font_family=sanitize_font_family(raw.get("ui_font_family", "")),
            mono_font_family=sanitize_font_family(raw.get("mono_font_family", "")),
            font_scale_percent=raw.get("font_scale_percent", 100),
            density=raw.get("density", "comfortable"),
            startup_mode=raw.get("startup_mode", "simple"),
            poll_interval_ms=raw.get("poll_interval_ms", 2000),
        )
        return prefs.validated()


def resolve_gui_config_dir(explicit_dir: Path | str | None = None) -> Path:
    """Resolve the non-symlink OS user config directory for GUI preferences."""
    if explicit_dir is not None:
        raw_str = str(explicit_dir).strip()
        if not raw_str or "\x00" in raw_str:
            raise GuiSettingsError(
                "INVALID_CONFIG_DIR",
                "Explicit GUI config directory must be a non-empty path without null bytes.",
            )
        target = Path(os.path.abspath(Path(raw_str).expanduser()))
    elif ENV_GUI_CONFIG_DIR in os.environ:
        env_raw = os.environ[ENV_GUI_CONFIG_DIR].strip()
        if not env_raw or "\x00" in env_raw:
            raise GuiSettingsError(
                "INVALID_CONFIG_DIR",
                f"{ENV_GUI_CONFIG_DIR} must not be empty or contain null bytes.",
            )
        target = Path(os.path.abspath(Path(env_raw).expanduser()))
    elif os.name == "nt":
        appdata = os.environ.get("APPDATA", "").strip()
        base = Path(appdata) if appdata else (Path.home() / "AppData" / "Roaming")
        target = Path(os.path.abspath(base / "SysDoc"))
    elif sys.platform == "darwin":
        target = Path(os.path.abspath(Path.home() / "Library" / "Application Support" / "SysDoc"))
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
        base = Path(xdg) if xdg else (Path.home() / ".config")
        target = Path(os.path.abspath(base / "sysdoc"))

    probe = target
    while not os.path.lexists(probe):
        parent = probe.parent
        if parent == probe:
            break
        probe = parent

    if os.path.lexists(probe) and is_symlink_or_reparse_point(probe):
        raise GuiSettingsError(
            "SYMLINK_CONFIG_DIR_REJECTED",
            f"Refusing to use symlink or reparse-point GUI config directory: '{probe}'.",
        )
    if os.path.lexists(target) and not target.is_dir():
        raise GuiSettingsError(
            "INVALID_CONFIG_DIR",
            f"GUI config directory path exists and is not a directory: '{target}'.",
        )
    return target


def resolve_gui_settings_path(config_dir: Path | str | None = None) -> Path:
    """Resolve `<gui_config_dir>/gui_settings.json`."""
    return resolve_gui_config_dir(config_dir) / GUI_SETTINGS_FILENAME


def load_gui_preferences(config_dir: Path | str | None = None) -> GuiPreferences:
    """Load and validate `gui_settings.json` (returns defaults if the file does not exist yet)."""
    settings_path = resolve_gui_settings_path(config_dir)
    if not os.path.lexists(settings_path):
        return GuiPreferences()

    if is_symlink_or_reparse_point(settings_path):
        raise GuiSettingsError(
            "SYMLINK_SETTINGS_REJECTED",
            f"Refusing to read symlink or reparse-point settings file: '{settings_path}'.",
        )
    if not settings_path.is_file():
        raise GuiSettingsError(
            "INVALID_SETTINGS_FILE",
            f"GUI settings path is not a regular file: '{settings_path}'.",
        )

    size = settings_path.stat().st_size
    if size > MAX_GUI_SETTINGS_BYTES:
        raise GuiSettingsError(
            "SETTINGS_FILE_TOO_LARGE",
            f"{GUI_SETTINGS_FILENAME} exceeds {MAX_GUI_SETTINGS_BYTES} bytes (got {size} bytes).",
        )

    try:
        raw_text = settings_path.read_text(encoding="utf-8")
        parsed = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GuiSettingsError(
            "MALFORMED_SETTINGS_JSON",
            f"Failed to parse '{settings_path}': {exc}",
        ) from exc

    return GuiPreferences.from_dict(parsed)


def save_gui_preferences(
    prefs: GuiPreferences,
    config_dir: Path | str | None = None,
) -> Path:
    """Validate and atomically persist `GuiPreferences` to `<gui_config_dir>/gui_settings.json`."""
    checked = prefs.validated()
    settings_path = resolve_gui_settings_path(config_dir)
    payload = json.dumps(checked.to_dict(), indent=2, ensure_ascii=False) + "\n"
    if len(payload.encode("utf-8")) > MAX_GUI_SETTINGS_BYTES:
        raise GuiSettingsError(
            "SETTINGS_FILE_TOO_LARGE",
            f"Serialized settings exceed {MAX_GUI_SETTINGS_BYTES} bytes.",
        )
    try:
        return atomic_write_text(settings_path, payload)
    except ArtifactOutputError as exc:
        code = "SYMLINK_SETTINGS_REJECTED" if "SYMLINK" in exc.code else "SETTINGS_WRITE_FAILED"
        raise GuiSettingsError(code, exc.message) from exc

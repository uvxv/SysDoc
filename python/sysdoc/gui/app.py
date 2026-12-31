"""GUI launcher entrypoint (`sysdoc gui`, `sysdoc-gui`, and windowless `sysdoc-desktop`)."""

from __future__ import annotations

import argparse
import contextlib
import sys
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from sysdoc.gui import GUI_MISSING_DEPENDENCY_MESSAGE
from sysdoc.gui.settings import (
    DisplayMode,
    GuiPreferences,
    GuiSettingsError,
    ThemeMode,
    load_gui_preferences,
)

WINDOWS_APP_USER_MODEL_ID = "SysDoc.SystemDoctor.Desktop.1"


def set_windows_app_user_model_id() -> bool:
    """Bind explicit `AppUserModelID` before `QApplication` so Windows shows the `SD` icon."""
    if sys.platform != "win32":
        return False
    with contextlib.suppress(Exception):
        import ctypes

        hr = ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
            WINDOWS_APP_USER_MODEL_ID
        )
        return hr == 0
    return False


def build_gui_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sysdoc-gui",
        description="Launch the SysDoc cross-platform desktop graphical interface.",
    )
    parser.add_argument(
        "--engine-bin",
        default=None,
        help="Optional explicit path to the sysdoc-cli engine binary.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Engine request timeout in seconds (default: 15.0).",
    )
    parser.add_argument(
        "--mode",
        choices=("simple", "advanced"),
        default=None,
        help="Override initial display mode (`simple` or `advanced`).",
    )
    parser.add_argument(
        "--theme",
        choices=("system", "dark", "light"),
        default=None,
        help="Override initial color theme (`system`, `dark`, or `light`).",
    )
    return parser


def launch_gui(
    *,
    engine_bin: Path | str | None = None,
    timeout_seconds: float = 15.0,
    mode_override: DisplayMode | None = None,
    theme_override: ThemeMode | None = None,
    config_dir: Path | str | None = None,
) -> int:
    """Launch the SysDoc PySide6 desktop GUI application cleanly."""
    try:
        from PySide6.QtWidgets import QApplication
    except ImportError:
        print(GUI_MISSING_DEPENDENCY_MESSAGE, file=sys.stderr)
        return 2

    set_windows_app_user_model_id()

    from sysdoc.gui.bridge import EngineBridgeController
    from sysdoc.gui.icons import load_window_icon
    from sysdoc.gui.main_window import MainWindow
    from sysdoc.gui.theme import (
        apply_theme_to_app,
        detect_qt_system_scheme,
        resolve_theme_tokens,
    )

    try:
        prefs = load_gui_preferences(config_dir=config_dir)
    except GuiSettingsError as exc:
        if sys.stderr is not None:
            print(
                f"sysdoc-gui warning: {exc.message} (falling back to default preferences)",
                file=sys.stderr,
            )
        prefs = GuiPreferences()

    if mode_override is not None:
        prefs = replace(prefs, startup_mode=mode_override)
    if theme_override is not None:
        prefs = replace(prefs, theme_mode=theme_override)

    existing = QApplication.instance()
    app = existing if isinstance(existing, QApplication) else QApplication(sys.argv[:1])
    app.setApplicationName("SysDoc")
    app.setApplicationDisplayName("System Doctor (SysDoc)")
    app.setOrganizationName("SysDoc")
    app.setStyle("Fusion")

    tokens = resolve_theme_tokens(prefs, system_scheme=detect_qt_system_scheme())
    apply_theme_to_app(app, tokens)
    win_icon = load_window_icon(tokens.scheme)
    app.setWindowIcon(win_icon)

    bridge = EngineBridgeController(
        engine_bin=engine_bin,
        timeout_seconds=timeout_seconds,
        poll_interval_ms=prefs.poll_interval_ms,
    )
    window = MainWindow(
        bridge=bridge,
        initial_preferences=prefs,
        initial_tokens=tokens,
        config_dir=config_dir,
    )
    window.setWindowIcon(win_icon)

    hints = app.styleHints()
    if hints is not None:
        hints.colorSchemeChanged.connect(lambda _scheme: window.on_system_color_scheme_changed())

    app.aboutToQuit.connect(bridge.shutdown)
    window.show()
    bridge.start()
    return int(app.exec())


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    parser = build_gui_parser()
    args = parser.parse_args(raw_argv)
    if args.timeout <= 0:
        if sys.stderr is not None:
            print("sysdoc-gui error: --timeout must be greater than 0.", file=sys.stderr)
        return 2
    return launch_gui(
        engine_bin=args.engine_bin,
        timeout_seconds=args.timeout,
        mode_override=args.mode,
        theme_override=args.theme,
    )


if __name__ == "__main__":
    raise SystemExit(main())

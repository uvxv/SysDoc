"""Phase 6B-1 tests: stdlib shortcuts, Two-Axis Guard model, widgets & live GUI workflows."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from sysdoc.engine_client import EngineClient
from sysdoc.gui.settings import (
    ENV_GUI_CONFIG_DIR,
    GUI_SETTINGS_FILENAME,
    GuiPreferences,
    save_gui_preferences,
)
from sysdoc.gui.shortcuts import (
    ENV_SHORTCUT_DIR,
    LauncherTarget,
    ShortcutError,
    format_freedesktop_exec,
    get_shortcut_status,
    install_shortcuts,
    remove_shortcuts,
    render_linux_desktop_entry,
    render_macos_launcher_script,
    resolve_gui_launcher,
)
from sysdoc.gui.theme import resolve_theme_tokens

HAS_PYSIDE6 = importlib.util.find_spec("PySide6") is not None

FORBIDDEN_CLI_WALL_SNIPPETS: tuple[str, ...] = (
    "cli reference workflows",
    "sysdoc storage clean",
    "sysdoc storage bloat",
    "sysdoc security scan",
    "sysdoc quarantine list",
    "sysdoc startup list",
    "sysdoc tuning list",
)

FORBIDDEN_FAKE_SCORE_SNIPPETS: tuple[str, ...] = (
    "care score",
    "optimization score",
    "pc health %",
    "health score",
    "system score",
)


def _create_directory_alias(alias: Path, target: Path) -> None:
    if os.name == "nt":
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(alias), str(target)],
            capture_output=True,
            text=True,
            shell=False,
            check=False,
        )
    else:
        proc = subprocess.run(
            ["ln", "-s", str(target), str(alias)],
            capture_output=True,
            text=True,
            shell=False,
            check=False,
        )
    assert proc.returncode == 0, f"Failed creating dir alias: {proc.stderr}"


def _get_qapp() -> Any:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    inst = QApplication.instance()
    app = inst if isinstance(inst, QApplication) else QApplication(["sysdoc-gui-6b1-test"])
    app.setStyle("Fusion")
    return app


def _wait_until(predicate: Any, timeout_ms: int = 15_000) -> None:
    from PySide6.QtCore import QEventLoop, QTimer

    if predicate():
        return
    loop = QEventLoop()
    poll = QTimer()
    poll.setInterval(35)

    def _check() -> None:
        if predicate():
            poll.stop()
            loop.quit()

    poll.timeout.connect(_check)
    fail_timer = QTimer()
    fail_timer.setSingleShot(True)
    fail_timer.timeout.connect(loop.quit)

    poll.start()
    fail_timer.start(timeout_ms)
    loop.exec()
    poll.stop()
    fail_timer.stop()
    assert predicate(), f"Condition timed out after {timeout_ms} ms"


# ---------------------------------------------------------------------------
# 1. Stdlib-Only Shortcut Manager & `sysdoc gui shortcut` CLI Tests
# ---------------------------------------------------------------------------


def test_shortcuts_native_and_cross_os_install_status_remove_and_hardening(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sandbox = tmp_path / "shortcut_sandbox"
    sandbox.mkdir()
    monkeypatch.setenv(ENV_SHORTCUT_DIR, str(sandbox))

    win_launcher = resolve_gui_launcher(os_family="windows")
    assert win_launcher.icon_path is not None
    assert (
        Path(win_launcher.icon_path).as_posix().endswith("assets/light/sysdoc-app-icon-light.ico")
    )
    posix_launcher = resolve_gui_launcher(os_family="linux")
    assert posix_launcher.icon_path is not None
    assert (
        Path(posix_launcher.icon_path)
        .as_posix()
        .endswith("assets/light/sysdoc-app-icon-light-1024x1024.png")
    )

    # 1. Native host OS roundtrip (Windows .lnk via PowerShell, Linux .desktop, or macOS .app)
    initial = get_shortcut_status()
    assert initial["status"] == "success"
    assert initial["sandbox_active"] is True
    assert initial["installed"] is False

    installed = install_shortcuts(timeout_seconds=15.0)
    assert installed["action"] == "installed"
    assert installed["installed"] is True
    assert len(installed["created_paths"]) >= 1
    for created_str in installed["created_paths"]:
        assert Path(created_str).exists()

    after_status = get_shortcut_status()
    assert after_status["installed"] is True

    removed = remove_shortcuts()
    assert removed["action"] == "removed"
    assert removed["installed"] is False
    for removed_str in removed["removed_paths"]:
        assert not Path(removed_str).exists()

    # 2. Cross-OS Linux .desktop quoting & space-safe Exec= verification
    spaced_launcher = LauncherTarget(
        executable="/opt/My Programs/SysDoc Env/bin/python3",
        arguments=("-m", "sysdoc.gui.app"),
        working_dir=str(tmp_path),
        icon_path="/opt/My Programs/SysDoc/assets/favicon-96x96.png",
    )
    exec_line = format_freedesktop_exec(spaced_launcher.executable, spaced_launcher.arguments)
    assert exec_line.startswith('"/opt/My Programs/SysDoc Env/bin/python3"')
    desktop_txt = render_linux_desktop_entry(spaced_launcher)
    assert "Terminal=false\n" in desktop_txt
    assert f"Exec={exec_line}\n" in desktop_txt

    linux_sandbox = tmp_path / "linux_sc"
    linux_sandbox.mkdir()
    monkeypatch.setenv(ENV_SHORTCUT_DIR, str(linux_sandbox))
    lin_inst = install_shortcuts(platform_override="linux")
    assert lin_inst["installed"] is True
    for p in lin_inst["created_paths"]:
        assert "[Desktop Entry]" in Path(p).read_text(encoding="utf-8")
    lin_rem = remove_shortcuts(platform_override="linux")
    assert lin_rem["installed"] is False

    # 3. Cross-OS macOS .app bundle quoting + symlink removal refusal
    mac_script = render_macos_launcher_script(spaced_launcher)
    assert "'/opt/My Programs/SysDoc Env/bin/python3'" in mac_script
    assert '"$@"' in mac_script

    mac_sandbox = tmp_path / "mac_sc"
    mac_sandbox.mkdir()
    monkeypatch.setenv(ENV_SHORTCUT_DIR, str(mac_sandbox))
    mac_inst = install_shortcuts(platform_override="macos")
    assert mac_inst["installed"] is True
    bundle_dir = mac_sandbox / "Applications" / "System Doctor.app"
    assert (bundle_dir / "Contents" / "Info.plist").is_file()
    assert (bundle_dir / "Contents" / "MacOS" / "sysdoc-launcher").is_file()
    mac_rem = remove_shortcuts(platform_override="macos")
    assert mac_rem["installed"] is False
    assert not bundle_dir.exists()

    # Replace `System Doctor.app` with a directory alias/symlink -> removal MUST fail closed
    decoy_target = tmp_path / "decoy_important_folder"
    decoy_target.mkdir()
    important_file = decoy_target / "keep_me.txt"
    important_file.write_text("do not delete", encoding="utf-8")
    _create_directory_alias(bundle_dir, decoy_target)

    with pytest.raises(ShortcutError) as exc_mac_sym:
        remove_shortcuts(platform_override="macos")
    assert exc_mac_sym.value.code == "SYMLINK_SHORTCUT_REJECTED"
    assert important_file.is_file()

    # 4. Symlink sandbox root itself MUST fail closed
    alias_sandbox = tmp_path / "alias_sc_root"
    _create_directory_alias(alias_sandbox, sandbox)
    monkeypatch.setenv(ENV_SHORTCUT_DIR, str(alias_sandbox))
    with pytest.raises(ShortcutError) as exc_root_sym:
        get_shortcut_status()
    assert exc_root_sym.value.code == "SYMLINK_SHORTCUT_REJECTED"


def test_cli_sysdoc_gui_shortcut_works_without_pyside6(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import sysdoc.main as cli_main

    sc_dir = tmp_path / "cli_shortcut_dir"
    sc_dir.mkdir()
    monkeypatch.setenv(ENV_SHORTCUT_DIR, str(sc_dir))

    # Mask PySide6 in sys.modules to prove `sysdoc gui shortcut` is 100% stdlib-only
    for mod_name in list(sys.modules):
        if mod_name == "PySide6" or mod_name.startswith("PySide6."):
            monkeypatch.setitem(sys.modules, mod_name, None)  # type: ignore[arg-type]
    monkeypatch.setitem(sys.modules, "PySide6", None)  # type: ignore[arg-type]

    rc_st0 = cli_main.main(["gui", "shortcut", "status", "--json"])
    out_st0 = json.loads(capsys.readouterr().out)
    assert rc_st0 == 0
    assert out_st0["installed"] is False

    rc_inst = cli_main.main(["gui", "shortcut", "install", "--no-start-menu", "--json"])
    out_inst = json.loads(capsys.readouterr().out)
    assert rc_inst == 0
    assert out_inst["installed"] is True

    rc_rem = cli_main.main(["gui", "shortcut", "remove", "--no-start-menu", "--json"])
    out_rem = json.loads(capsys.readouterr().out)
    assert rc_rem == 0
    assert out_rem["installed"] is False


# ---------------------------------------------------------------------------
# 2. Offscreen Controls, Unclipped Slider, Bézier Curves, Dialog & Two-Axis Shell
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not HAS_PYSIDE6, reason="PySide6-Essentials not installed")
def test_modern_controls_unclipped_slider_bezier_curves_and_review_dialog() -> None:
    app = _get_qapp()
    from PySide6.QtCore import QPointF
    from PySide6.QtGui import QPainterPath
    from PySide6.QtWidgets import QAbstractSpinBox, QPushButton

    from sysdoc.gui.theme import apply_theme_to_app
    from sysdoc.gui.views import AppSettingsView
    from sysdoc.gui.widgets import (
        PillDoubleSpinBox,
        PillSpinBox,
        ReviewConfirmDialog,
        ReviewConfirmSpec,
        ReviewTargetRow,
        ToggleSwitch,
        build_smooth_bezier_path,
    )

    tokens = resolve_theme_tokens(GuiPreferences(theme_mode="light", accent_preset="cobalt"))
    apply_theme_to_app(app, tokens)

    # 1. ToggleSwitch
    sw = ToggleSwitch("Find Exact Duplicates", checked=False, tokens=tokens)
    sw.resize(sw.sizeHint())
    assert not sw.isChecked()
    assert not sw.grab().isNull()
    sw.click()
    assert sw.isChecked()
    assert not sw.grab().isNull()

    # 2. PillSpinBox & PillDoubleSpinBox (zero legacy 3D arrow buttons)
    ispin = PillSpinBox(tokens=tokens, minimum=0, maximum=500, step=50, suffix=" MiB")
    assert ispin.inner_spinbox.buttonSymbols() == QAbstractSpinBox.ButtonSymbols.NoButtons
    ispin.setValue(100)
    assert ispin.value() == 100
    assert not ispin.grab().isNull()

    dspin = PillDoubleSpinBox(
        tokens=tokens, minimum=0.0, maximum=100.0, step=1.5, decimals=1, suffix="%"
    )
    assert dspin.inner_spinbox.buttonSymbols() == QAbstractSpinBox.ButtonSymbols.NoButtons
    dspin.setValue(12.5)
    assert dspin.value() == pytest.approx(12.5)
    assert not dspin.grab().isNull()

    # 3. Unclipped QSlider height >= 28px
    settings_view = AppSettingsView(preferences=GuiPreferences(), tokens=tokens)
    settings_view.resize(960, 720)
    settings_view.show()
    app.processEvents()
    assert settings_view.scale_slider.height() >= 28
    assert not settings_view.scale_slider.grab().isNull()
    settings_view.close()

    # 4. Smooth monotone cubic Bézier path (CurveToElement + clamped Y bounds)
    pts = [
        QPointF(0.0, 90.0),
        QPointF(40.0, 20.0),
        QPointF(80.0, 20.0),
        QPointF(120.0, 75.0),
    ]
    path = build_smooth_bezier_path(pts, min_y=10.0, max_y=100.0)
    elem_types = {path.elementAt(i).type for i in range(path.elementCount())}
    assert QPainterPath.ElementType.CurveToElement in elem_types
    for i in range(path.elementCount()):
        el = path.elementAt(i)
        assert 10.0 <= el.y <= 100.0

    # 5. ReviewConfirmDialog: Technical drawer collapsed by default + zero inline elevation
    spec = ReviewConfirmSpec(
        title="Clean Temporary & Cache Files",
        subtitle="Deletes eligible temporary files outside protected user directories.",
        icon_name="clean_up",
        item_count_label="2 item(s)",
        bytes_label="4.0 MiB",
        reversibility_note="Permanent deletion of temporary/cache files",
        confirm_button_label="Clean Now (4.0 MiB)",
        is_destructive=False,
        targets=(
            ReviewTargetRow("/tmp/cache_a.tmp", "2.0 MiB", "user_temp (file)"),
            ReviewTargetRow("/tmp/cache_b.tmp", "2.0 MiB", "user_temp (file)"),
        ),
        truncated_note=None,
        approval_token="sd2.synthetic_token_payload_1234567890",
        token_id="tok_test_01",
        manifest_sha256="b" * 64,
        expires_at_epoch_ms=1_800_000_000_000,
        lock_mode="standard",
        skipped_breakdown="0 skipped",
    )
    dlg = ReviewConfirmDialog(spec, tokens=tokens)
    dlg.show()
    app.processEvents()
    assert dlg.is_technical_drawer_expanded is False
    assert not dlg.grab().isNull()

    dlg.drawer_toggle_button.click()
    app.processEvents()
    assert dlg.is_technical_drawer_expanded is True
    assert not dlg.grab().isNull()

    btn_labels = [b.text().lower() for b in dlg.findChildren(QPushButton)]
    assert not any("elevate" in lbl or "unlock" in lbl for lbl in btn_labels)
    dlg.close()


@pytest.mark.skipif(not HAS_PYSIDE6, reason="PySide6-Essentials not installed")
def test_all_referenced_ui_icons_resolve_to_real_assets_icons_svgs_and_render() -> None:
    _get_qapp()
    import ast

    from sysdoc.gui.icons import (
        UI_ICON_FILES,
        load_svg_icon,
        load_svg_pixmap,
        load_window_icon,
        resolve_ui_icon_path,
        resolve_window_icon_source_path,
    )

    repo_root = Path(__file__).resolve().parents[1]
    icons_dir = repo_root / "assets" / "icons"
    assert icons_dir.is_dir()

    # 1. Verify window icon points strictly to assets/light/sysdoc-app-icon-light-1024x1024.png
    win_src = resolve_window_icon_source_path()
    assert win_src == repo_root / "assets" / "light" / "sysdoc-app-icon-light-1024x1024.png"
    dark_win_ic = load_window_icon("dark")
    light_win_ic = load_window_icon("light")
    assert dark_win_ic.pixmap(32, 32).toImage() == light_win_ic.pixmap(32, 32).toImage()

    # 2. AST-scan python/sysdoc/gui/**/*.py to collect every string literal passed to load_svg_*
    gui_dir = repo_root / "python" / "sysdoc" / "gui"
    referenced_keys: set[str] = set(UI_ICON_FILES.keys())
    for py_file in sorted(gui_dir.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in ("load_svg_icon", "load_svg_pixmap")
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                referenced_keys.add(node.args[0].value)

    # 3. Every referenced key must map to a real SVG file in assets/icons/ and render tinted pixels
    for key in sorted(referenced_keys):
        assert key in UI_ICON_FILES, f"Unmapped UI icon key referenced in GUI: {key!r}"
        svg_path = resolve_ui_icon_path(key)
        assert svg_path is not None and svg_path.is_file(), f"Missing SVG for {key!r}"
        assert svg_path.parent == icons_dir

        pm = load_svg_pixmap(key, "#E14B5A", size_px=24)
        assert not pm.isNull()
        img = pm.toImage()
        opaque_pixels = [
            img.pixelColor(x, y)
            for y in range(img.height())
            for x in range(img.width())
            if img.pixelColor(x, y).alpha() > 32
        ]
        assert len(opaque_pixels) > 25, f"SVG {svg_path.name} rendered empty pixmap"
        # Confirm SourceIn tinting applied the requested accent color (#E14B5A -> R=225)
        assert any(c.red() >= 200 and c.blue() <= 110 for c in opaque_pixels)
        assert not load_svg_icon(key, "#2563EB", size_px=18).isNull()


@pytest.mark.skipif(not HAS_PYSIDE6, reason="PySide6-Essentials not installed")
def test_two_axis_model_sidebar_padlocks_settings_jump_and_zero_cli_boxes(
    tmp_path: Path,
) -> None:
    app = _get_qapp()
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QLabel, QPushButton

    from sysdoc.gui.bridge import EngineBridgeController, EngineConnectionState
    from sysdoc.gui.main_window import MainWindow
    from sysdoc.gui.theme import apply_theme_to_app
    from test_phase6a_gui import _build_mock_snapshots

    cfg_dir = tmp_path / "two_axis_cfg"
    prefs = GuiPreferences()  # Defaults: startup_mode="simple"
    tokens = resolve_theme_tokens(prefs)
    apply_theme_to_app(app, tokens)

    bridge = EngineBridgeController(poll_interval_ms=2000)
    window = MainWindow(
        bridge=bridge,
        initial_preferences=prefs,
        initial_tokens=tokens,
        config_dir=cfg_dir,
    )
    window.resize(1300, 840)
    window.show()

    from sysdoc import get_package_version

    pkg_ver = get_package_version()
    tick, posture = _build_mock_snapshots(tmp_path)
    window.on_connection_changed(
        EngineConnectionState(
            connected=True,
            engine_version=pkg_ver,
            lock_mode="standard",
            lock_mode_source="env",
        )
    )
    window.on_posture_updated(posture)
    window.on_live_tick(tick)
    app.processEvents()

    # Axis 1: Launch defaults to Simple (6 visible items) + Standard LockMode
    assert window.active_mode == "simple"
    assert window.active_lock_mode == "standard"
    assert window.visible_nav_keys == [
        "overview",
        "clean_up",
        "protection",
        "performance",
        "storage_explorer",
        "settings",
    ]

    # Performance: widened search input, User/Restricted Access cells, Simple column hiding
    perf = window.performance_view
    assert perf.search_input.minimumWidth() >= 220
    assert perf.table_view.isColumnHidden(0) is True  # PID hidden in Simple
    assert perf.table_view.isColumnHidden(5) is True  # Virtual Mem hidden in Simple
    access_user = perf.process_model.index(0, 8)
    access_restr = perf.process_model.index(2, 8)
    assert perf.process_model.data(access_user, Qt.ItemDataRole.DisplayRole) == "User"
    assert "user" in str(perf.process_model.data(access_user, Qt.ItemDataRole.ToolTipRole)).lower()
    assert perf.process_model.data(access_restr, Qt.ItemDataRole.DisplayRole) == "Restricted"

    # Freely switch to Advanced (10 visible items) WITHOUT changing LockMode
    window.set_display_mode("advanced", persist=True)
    app.processEvents()
    assert window.active_mode == "advanced"
    assert window.active_lock_mode == "standard"
    assert len(window.visible_nav_keys) == 10
    assert perf.table_view.isColumnHidden(0) is False
    assert perf.table_view.isColumnHidden(5) is False

    # Viewing an Advanced-only tab and switching back to Simple redirects cleanly to Home/overview
    window.navigate_to("software_stacks")
    assert window.active_view_key == "software_stacks"
    window.set_display_mode("simple", persist=False)
    assert window.active_view_key == "overview"

    # Audit ALL 10 views in both modes for ZERO CLI command boxes and ZERO fake score terms
    for mode in ("simple", "advanced"):
        window.set_display_mode(mode, persist=False)
        for key in window.nav_buttons:
            window.navigate_to(key)
            app.processEvents()
            for lbl in window.findChildren(QLabel):
                low = lbl.text().lower()
                for bad_cli in FORBIDDEN_CLI_WALL_SNIPPETS:
                    assert bad_cli not in low, f"CLI wall text {bad_cli!r} found on {key}: {low!r}"
                for bad_score in FORBIDDEN_FAKE_SCORE_SNIPPETS:
                    assert bad_score not in low, f"Fake score {bad_score!r} found on {key}"
            for btn in window.findChildren(QPushButton):
                low_b = btn.text().lower()
                for bad_score in FORBIDDEN_FAKE_SCORE_SNIPPETS:
                    assert bad_score not in low_b

    # Axis 2: Verify Padlock & Settings-jump gating across Locked -> Standard -> ElevatedMaintenance
    window.set_display_mode("advanced", persist=False)

    # Under Standard: CleanUp is unlocked, Protection Tier 3 is padlocked + jumps to Settings
    assert window.cleanup_view.clean_temp_button.property("btnRole") == "primary"
    assert window.cleanup_view.clean_bloat_button.property("btnRole") == "primary"
    assert window.protection_view.is_quarantine_gated_by_lock_mode is True
    window.navigate_to("protection")
    window.protection_view.open_guard_settings_button.click()
    assert window.active_view_key == "settings"

    # Under Locked: CleanUp mutations also padlock and jump to Settings
    window.on_connection_changed(
        EngineConnectionState(
            connected=True,
            engine_version=pkg_ver,
            lock_mode="locked",
            lock_mode_source="env",
        )
    )
    assert window.active_lock_mode == "locked"
    assert window.cleanup_view.is_clean_gated_by_lock_mode is True
    assert window.cleanup_view.clean_temp_button.property("btnRole") == "gatedLock"
    assert window.cleanup_view.clean_bloat_button.property("btnRole") == "gatedLock"
    window.navigate_to("clean_up")
    window.cleanup_view.clean_temp_button.click()
    assert window.active_view_key == "settings"

    # Under ElevatedMaintenance: Both CleanUp and Protection Tier 3 unlock
    window.on_connection_changed(
        EngineConnectionState(
            connected=True,
            engine_version=pkg_ver,
            lock_mode="elevated_maintenance",
            lock_mode_source="env",
        )
    )
    assert window.active_lock_mode == "elevated_maintenance"
    assert window.cleanup_view.is_clean_gated_by_lock_mode is False
    assert window.protection_view.is_quarantine_gated_by_lock_mode is False

    # Confirm gui_settings.json never stores lock_mode or elevated_maintenance
    save_gui_preferences(window.preferences, config_dir=cfg_dir)
    raw_gui_json = (cfg_dir / GUI_SETTINGS_FILENAME).read_text(encoding="utf-8")
    assert "elevated_maintenance" not in raw_gui_json
    assert "lock_mode" not in raw_gui_json

    window.close()
    bridge.shutdown()


# ---------------------------------------------------------------------------
# 3. Live Sandboxed End-to-End `QThread` GUI Flows (`Storage`, `Clean Up`, `Protection`)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not HAS_PYSIDE6, reason="PySide6-Essentials not installed")
def test_live_qthread_storage_explorer_cleanup_and_sdq_quarantine_end_to_end(
    tmp_path: Path,
    compiled_engine_bin: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = _get_qapp()
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QPushButton

    from sysdoc.gui.bridge import EngineBridgeController
    from sysdoc.gui.main_window import MainWindow
    from sysdoc.gui.theme import apply_theme_to_app
    from sysdoc.gui.views.storage_view import resolve_safe_open_folder
    from sysdoc.gui.widgets import ReviewConfirmDialog

    guard_dir = tmp_path / "e2e_guard"
    gui_cfg_dir = tmp_path / "e2e_gui_cfg"
    sc_dir = tmp_path / "e2e_shortcuts"
    clean_root = tmp_path / "e2e_clean_root"
    inv_dir = tmp_path / "e2e_inventory"
    for d in (guard_dir, gui_cfg_dir, sc_dir, clean_root, inv_dir):
        d.mkdir()

    (inv_dir / "posture.json").write_text(
        json.dumps(
            {
                "antivirus": {
                    "provider": "SandboxDefender",
                    "installed": True,
                    "realtime_protection_enabled": True,
                },
                "firewall": {"provider": "SandboxFW", "status": "enabled", "profiles": {}},
                "disk_encryption": {
                    "provider": "SandboxDiskCrypt",
                    "status": "enabled",
                    "protected_volumes": ["/"],
                },
                "reboot_pending": {"reboot_required": False, "reasons": []},
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setenv("SYSDOC_DATA_DIR", str(guard_dir))
    monkeypatch.setenv(ENV_GUI_CONFIG_DIR, str(gui_cfg_dir))
    monkeypatch.setenv(ENV_SHORTCUT_DIR, str(sc_dir))
    monkeypatch.setenv("SYSDOC_CUSTOM_CLEAN_ROOTS", str(clean_root))
    monkeypatch.setenv("SYSDOC_CUSTOM_INVENTORY_DIR", str(inv_dir))
    monkeypatch.delenv("SYSDOC_LOCK_MODE", raising=False)

    prefs = GuiPreferences()
    tokens = resolve_theme_tokens(prefs)
    apply_theme_to_app(app, tokens)

    bridge = EngineBridgeController(
        engine_bin=compiled_engine_bin,
        timeout_seconds=20.0,
        poll_interval_ms=800,
    )
    window = MainWindow(
        bridge=bridge,
        initial_preferences=prefs,
        initial_tokens=tokens,
        config_dir=gui_cfg_dir,
    )
    window.show()

    observed_dialogs: list[tuple[str, bool]] = []

    def _schedule_modal_accept() -> None:
        """Auto-accept active modal `ReviewConfirmDialog` while recording drawer state."""

        def _poll_modal() -> None:
            modal = app.activeModalWidget()
            if isinstance(modal, ReviewConfirmDialog):
                observed_dialogs.append((modal.spec.title, modal.is_technical_drawer_expanded))
                modal.confirm_button.click()
            else:
                QTimer.singleShot(30, _poll_modal)

        QTimer.singleShot(30, _poll_modal)

    try:
        bridge.start()
        _wait_until(
            lambda: (
                window.active_lock_mode == "standard"
                and window.storage_view.top_dirs_table is not None
                and window.overview_view._last_posture is not None
            ),
            timeout_ms=18_000,
        )

        # ------------------------------------------------------------------
        # Flow 1: Storage Explorer (`storage.tree` + SHA-256 duplicates + safe Open Folder)
        # ------------------------------------------------------------------
        space_dir = tmp_path / "space_explorer_target"
        (space_dir / "nested").mkdir(parents=True)
        dup_payload = b"sysdoc-6b1-exact-duplicate-block-" * 200
        dup_a = space_dir / "dup_one.dat"
        dup_b = space_dir / "nested" / "dup_two.dat"
        unique_f = space_dir / "unique_notes.dat"
        dup_a.write_bytes(dup_payload)
        dup_b.write_bytes(dup_payload)
        unique_f.write_bytes(b"unique-bytes-" * 64)

        assert resolve_safe_open_folder(str(dup_a)) == space_dir.resolve()
        assert resolve_safe_open_folder(str(tmp_path / "missing" / "ghost.txt")) is None
        alias_dir = tmp_path / "unsafe_open_alias"
        _create_directory_alias(alias_dir, space_dir)
        assert resolve_safe_open_folder(str(alias_dir)) is None

        window.navigate_to("storage_explorer")
        sv = window.storage_view
        sv.path_input.setText(str(space_dir))
        sv.duplicates_toggle.setChecked(True)
        sv.scan_button.click()

        _wait_until(
            lambda: (
                sv.top_files_table.rowCount() >= 3 and sv.duplicates_tree.topLevelItemCount() == 1
            ),
            timeout_ms=15_000,
        )
        assert not bridge.is_busy

        # ------------------------------------------------------------------
        # Flow 2: Clean Up (Simple Temp Junk + Advanced `dev-rust` Bloat under Standard LockMode)
        # ------------------------------------------------------------------
        temp_junk_file = clean_root / "old_session_junk.tmp"
        temp_junk_file.write_bytes(b"reclaimable-temp-junk-" * 128)

        window.navigate_to("clean_up")
        cv = window.cleanup_view
        cv.scan_temp_button.click()
        _wait_until(
            lambda: (
                cv._last_temp_summary is not None
                and cv._last_temp_summary.total_files >= 1
                and not bridge.is_busy
            ),
            timeout_ms=15_000,
        )

        # Select 0s age filter so freshly written test file is eligible, then Review & Clean
        cv.age_combo.setCurrentIndex(2)
        observed_dialogs.clear()
        _schedule_modal_accept()
        cv.clean_temp_button.click()

        _wait_until(
            lambda: (
                not temp_junk_file.exists()
                and not cv.receipt_banner.isHidden()
                and not bridge.is_busy
            ),
            timeout_ms=15_000,
        )
        assert len(observed_dialogs) == 1
        assert observed_dialogs[0][1] is False  # Technical drawer collapsed by default!

        # Switch to Advanced Mode (stays Standard LockMode) and clean verified Rust bloat
        window.set_display_mode("advanced", persist=False)
        assert window.active_lock_mode == "standard"
        rust_ws = tmp_path / "rust_workspace"
        crate_dir = rust_ws / "sample_crate"
        (crate_dir / "target" / "debug").mkdir(parents=True)
        cargo_toml = crate_dir / "Cargo.toml"
        cargo_toml.write_text(
            '[package]\nname = "sample_crate"\nversion = "1.0.0"\n', encoding="utf-8"
        )
        rust_artifact = crate_dir / "target" / "debug" / "deps.rmeta"
        rust_artifact.write_bytes(b"compiled-rust-meta-" * 256)

        cv.profile_toggle.set_value("dev-rust", emit_signal=True)
        cv.workspace_input.setText(str(rust_ws))
        cv.analyze_bloat_button.click()
        _wait_until(
            lambda: cv.bloat_table.rowCount() == 1 and not bridge.is_busy, timeout_ms=15_000
        )

        observed_dialogs.clear()
        _schedule_modal_accept()
        cv.clean_bloat_button.click()
        _wait_until(
            lambda: not (crate_dir / "target").exists() and not bridge.is_busy,
            timeout_ms=15_000,
        )
        assert cargo_toml.is_file()
        assert len(observed_dialogs) == 1

        # ------------------------------------------------------------------
        # Flow 3: Protection (--byor Scan -> Padlock Jump -> Elevate -> Quarantine -> Restore)
        # ------------------------------------------------------------------
        yar_file = tmp_path / "gui_synthetic.yar"
        yar_file.write_text(
            "rule GUI_Synthetic_Detection {\n"
            '  strings: $m = "SYSDOC_GUI_6B1_SYNTHETIC_SAMPLE_TOKEN"\n'
            "  condition: $m\n"
            "}\n",
            encoding="utf-8",
        )
        scan_dir = tmp_path / "scan_sandbox"
        scan_dir.mkdir()
        suspect_file = scan_dir / "suspect_payload.bin"
        original_payload = b"header::SYSDOC_GUI_6B1_SYNTHETIC_SAMPLE_TOKEN::footer"
        suspect_file.write_bytes(original_payload)

        window.navigate_to("protection")
        pv = window.protection_view
        pv.byor_input.setText(str(yar_file))
        pv.scan_explicit_path(str(suspect_file))

        _wait_until(
            lambda: pv.findings_table.rowCount() == 1 and not bridge.is_busy, timeout_ms=15_000
        )

        # Under Standard LockMode, Quarantine button is padlocked and jumps to Settings!
        finding_cell_0 = pv.findings_table.cellWidget(0, 4)
        assert finding_cell_0 is not None
        gated_q_btn = finding_cell_0.findChild(QPushButton)
        assert gated_q_btn is not None
        assert gated_q_btn.property("btnRole") == "gatedLock"
        gated_q_btn.click()
        assert window.active_view_key == "settings"
        assert suspect_file.is_file()

        # Elevate session LockMode strictly in App Settings -> Session Guard LockMode
        window.settings_view.lock_mode_toggle.set_value("elevated_maintenance", emit_signal=True)
        _wait_until(
            lambda: window.active_lock_mode == "elevated_maintenance" and not bridge.is_busy,
            timeout_ms=15_000,
        )

        # Verify elevated_maintenance is NEVER persisted to gui_settings.json or config.json
        if (gui_cfg_dir / GUI_SETTINGS_FILENAME).is_file():
            assert "elevated_maintenance" not in (gui_cfg_dir / GUI_SETTINGS_FILENAME).read_text(
                encoding="utf-8"
            )
        if (guard_dir / "config.json").is_file():
            assert "elevated_maintenance" not in (guard_dir / "config.json").read_text(
                encoding="utf-8"
            )

        # Return to Protection -> Quarantine finding into .sdq vault via ReviewConfirmDialog
        window.navigate_to("protection")
        unlocked_cell = pv.findings_table.cellWidget(0, 4)
        assert unlocked_cell is not None
        unlocked_q_btn = unlocked_cell.findChild(QPushButton)
        assert unlocked_q_btn is not None
        assert unlocked_q_btn.property("btnRole") == "primary"

        observed_dialogs.clear()
        _schedule_modal_accept()
        unlocked_q_btn.click()

        _wait_until(
            lambda: (
                not suspect_file.exists() and pv.vault_table.rowCount() == 1 and not bridge.is_busy
            ),
            timeout_ms=15_000,
        )
        assert len(observed_dialogs) == 1
        assert observed_dialogs[0][1] is False

        # Restore file from .sdq Quarantine Vault via ReviewConfirmDialog
        vault_actions_widget = pv.vault_table.cellWidget(0, 4)
        assert vault_actions_widget is not None
        vault_btns = vault_actions_widget.findChildren(QPushButton)
        restore_btn = next(b for b in vault_btns if "restore" in b.text().lower())

        observed_dialogs.clear()
        _schedule_modal_accept()
        restore_btn.click()

        _wait_until(
            lambda: (
                suspect_file.is_file() and pv.vault_table.rowCount() == 0 and not bridge.is_busy
            ),
            timeout_ms=15_000,
        )
        assert suspect_file.read_bytes() == original_payload
        assert len(observed_dialogs) == 1
    finally:
        window.close()
        bridge.shutdown()

    assert not bridge.is_running

    # Verify auto-relock on fresh engine client + intact SHA-256 audit chain across all 4 mutations
    verifier = EngineClient(engine_bin=compiled_engine_bin)
    gs_after = verifier.get_guard_status()
    assert gs_after.lock_mode == "standard"
    audit_after = verifier.verify_audit()
    assert audit_after.valid is True
    assert audit_after.entries_checked >= 4

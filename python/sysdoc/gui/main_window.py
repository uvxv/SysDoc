"""Two-Axis desktop shell window (`Simple` | `Advanced` grouping + Settings-only `LockMode`)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QCloseEvent, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from sysdoc.gui.bridge import (
    EngineBridgeController,
    EngineConnectionState,
    LiveTickSnapshot,
    SystemPostureSnapshot,
    TempJunkAnalysisSummary,
)
from sysdoc.gui.icons import load_brand_mark_pixmap, load_svg_icon, load_window_icon
from sysdoc.gui.settings import (
    DisplayMode,
    GuiPreferences,
    GuiSettingsError,
    save_gui_preferences,
)
from sysdoc.gui.theme import (
    ThemeTokens,
    apply_theme_to_app,
    detect_qt_system_scheme,
    resolve_theme_tokens,
)
from sysdoc.gui.views import (
    STUB_SPECS,
    AppSettingsView,
    CleanUpView,
    OverviewView,
    PerformanceView,
    ProtectionView,
    ReadOnlyInspectionView,
    StorageExplorerView,
)
from sysdoc.gui.views._helpers import format_lock_mode_label, make_label
from sysdoc.gui.widgets import (
    ReviewConfirmDialog,
    ReviewConfirmSpec,
    SegmentedToggle,
    StatusBadge,
)
from sysdoc.protocol import (
    QuarantineApplyData,
    QuarantineListData,
    QuarantinePreviewData,
    SecurityScanData,
    StorageAnalyzeData,
    StorageApplyData,
    StoragePreviewData,
    StorageTreeData,
)

# Simple Mode: 6 calm, plain-English everyday sidebar items (zero jargon, no dev stacks).
SIMPLE_NAV_ITEMS: tuple[tuple[str, str, str, str], ...] = (
    (
        "overview",
        "Home",
        "home",
        "Plain-English system health, free space, and protection glance",
    ),
    (
        "clean_up",
        "Clean Up",
        "clean_up",
        "Safely clear temporary files and application caches",
    ),
    (
        "protection",
        "Protection",
        "protection",
        "System defense status, threat scanner, and quarantine vault",
    ),
    (
        "performance",
        "Performance",
        "performance",
        "Live processor, memory, network, and running apps",
    ),
    (
        "storage_explorer",
        "Storage",
        "storage_explorer",
        "Explore disk usage, large files, and exact duplicates",
    ),
    (
        "settings",
        "Settings",
        "settings",
        "Appearance, desktop shortcut, session guard, and protected folders",
    ),
)

# Advanced Mode: Full 10-item grouped power workbench.
NAV_GROUPS: tuple[tuple[str, tuple[tuple[str, str, str, str], ...]], ...] = (
    (
        "MONITOR & CORE",
        (
            (
                "overview",
                "Overview",
                "overview",
                "Live system health, guard integrity, and telemetry glance",
            ),
            (
                "performance",
                "Performance",
                "performance",
                "Real-time CPU, memory, network & process telemetry",
            ),
        ),
    ),
    (
        "MANAGE",
        (
            (
                "clean_up",
                "Clean Up",
                "clean_up",
                "Allowlisted cleanup roots & marker-verified developer bloat profiles",
            ),
            (
                "protection",
                "Protection",
                "protection",
                "OS defense posture, YARA-X scanner & .sdq quarantine vault",
            ),
            (
                "software_stacks",
                "Software & Stacks",
                "software_stacks",
                "Developer Environment Manager toolchains",
            ),
            (
                "storage_explorer",
                "Storage Explorer",
                "storage_explorer",
                "Mounted volumes, proportional directory bars & SHA-256 duplicates",
            ),
            (
                "diagnostics_logs",
                "Diagnostics & Logs",
                "diagnostics_logs",
                "Recent OS warnings, errors, and crash dump metadata",
            ),
            (
                "tuning_baselines",
                "Tuning & Baselines",
                "tuning_baselines",
                "Reversible power levers & discovered startup entries",
            ),
        ),
    ),
    (
        "AUTOMATION",
        (
            (
                "schedules_tasks",
                "Schedules & Tasks",
                "schedules_tasks",
                "Opt-in read-only scheduled checks",
            ),
            (
                "settings",
                "App Settings",
                "settings",
                "Appearance, shortcuts, Session Guard LockMode & user deny zones",
            ),
        ),
    ),
)


class MainWindow(QMainWindow):
    """Two-Axis SysDoc desktop window (`Simple` | `Advanced` grouping + Settings `LockMode`)."""

    def __init__(
        self,
        *,
        bridge: EngineBridgeController,
        initial_preferences: GuiPreferences,
        initial_tokens: ThemeTokens,
        config_dir: Path | str | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._bridge = bridge
        self._prefs = initial_preferences
        self._tokens = initial_tokens
        self._config_dir = config_dir
        self._active_mode: DisplayMode = initial_preferences.startup_mode
        self._active_lock_mode = "standard"
        self._confirm_handler: Callable[[ReviewConfirmSpec], bool] | None = None

        self._simple_meta: dict[str, tuple[str, str, str]] = {
            key: (title, icon_name, subtitle)
            for key, title, icon_name, subtitle in SIMPLE_NAV_ITEMS
        }
        self._advanced_meta: dict[str, tuple[str, str, str]] = {}
        for _group_name, items in NAV_GROUPS:
            for key, title, icon_name, subtitle in items:
                self._advanced_meta[key] = (title, icon_name, subtitle)

        self.setWindowTitle("System Doctor (SysDoc)")
        self.setMinimumSize(1100, 720)
        self.resize(1300, 840)
        self.setWindowIcon(load_window_icon(initial_tokens.scheme))

        central = QWidget(self)
        central.setObjectName("CanvasRoot")
        self.setCentralWidget(central)

        shell_layout = QHBoxLayout(central)
        shell_layout.setContentsMargins(0, 0, 0, 0)
        shell_layout.setSpacing(0)

        # Left Branded Sidebar
        self._sidebar = self._build_sidebar(central)
        shell_layout.addWidget(self._sidebar)

        # Right Main Content Column (Header Bar + View Stack)
        right_col = QWidget(central)
        right_layout = QVBoxLayout(right_col)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(0)

        self._header = self._build_top_header(right_col)
        right_layout.addWidget(self._header)

        self._view_stack = QStackedWidget(right_col)
        right_layout.addWidget(self._view_stack, 1)
        shell_layout.addWidget(right_col, 1)

        # Instantiate All 10 Views (6 Interactive Core Views + 4 Live Read-Only Advanced Views)
        self._overview_view = OverviewView(
            tokens=initial_tokens,
            initial_mode=self._active_mode,
            parent=self._view_stack,
        )
        self._performance_view = PerformanceView(
            tokens=initial_tokens,
            initial_mode=self._active_mode,
            parent=self._view_stack,
        )
        self._cleanup_view = CleanUpView(
            tokens=initial_tokens,
            initial_mode=self._active_mode,
            parent=self._view_stack,
        )
        self._protection_view = ProtectionView(
            tokens=initial_tokens,
            initial_mode=self._active_mode,
            parent=self._view_stack,
        )
        self._storage_view = StorageExplorerView(
            tokens=initial_tokens,
            initial_mode=self._active_mode,
            parent=self._view_stack,
        )
        self._settings_view = AppSettingsView(
            preferences=initial_preferences,
            tokens=initial_tokens,
            parent=self._view_stack,
        )
        self._stub_views: dict[str, ReadOnlyInspectionView] = {
            key: ReadOnlyInspectionView(spec, tokens=initial_tokens, parent=self._view_stack)
            for key, spec in STUB_SPECS.items()
        }

        self._views_by_key: dict[str, QWidget] = {
            "overview": self._overview_view,
            "performance": self._performance_view,
            "clean_up": self._cleanup_view,
            "protection": self._protection_view,
            "storage_explorer": self._storage_view,
            "settings": self._settings_view,
            **self._stub_views,
        }
        for _group_name, items in NAV_GROUPS:
            for key, _title, _icon, _subtitle in items:
                self._view_stack.addWidget(self._views_by_key[key])

        self._wire_signals()

        # Keyboard Shortcuts
        QShortcut(QKeySequence("Ctrl+F"), self, activated=self._search_box.setFocus)
        QShortcut(QKeySequence("Ctrl+K"), self, activated=self._search_box.setFocus)
        QShortcut(
            QKeySequence("F5"),
            self,
            activated=lambda: self._bridge.request_refresh(include_env_probe=False),
        )

        self._sync_sidebar_for_mode()
        self.navigate_to("overview")
        self._refresh_header_icons_and_guard_badge()

    def _wire_signals(self) -> None:
        # Overview & Performance
        self._overview_view.navigate_requested.connect(self.navigate_to)
        self._overview_view.refresh_requested.connect(
            lambda probe: self._bridge.request_refresh(include_env_probe=probe)
        )
        self._performance_view.filter_changed.connect(self._bridge.set_process_filter)

        # Storage Explorer
        self._storage_view.scan_tree_requested.connect(
            lambda path, depth, dups: self._bridge.scan_storage_tree(
                path,
                max_depth=depth,
                find_duplicates=dups,
            )
        )

        # Clean Up
        self._cleanup_view.analyze_temp_requested.connect(self._bridge.analyze_temp_junk)
        self._cleanup_view.analyze_bloat_requested.connect(self._bridge.analyze_bloat_profile)
        self._cleanup_view.preview_cleanup_requested.connect(
            lambda cats, min_age, prof, root: self._bridge.preview_storage_cleanup(
                categories=cats,
                min_age_seconds=min_age,
                profile=prof,
                root_path=root,
            )
        )
        self._cleanup_view.open_guard_settings_requested.connect(self.open_guard_settings)

        # Protection
        self._protection_view.update_rules_requested.connect(self._bridge.update_rules_pack)
        self._protection_view.run_scan_requested.connect(
            lambda scope, paths, byor, offline: self._bridge.run_security_scan(
                scope=scope,
                paths=paths,
                byor_path=byor,
                offline=offline,
            )
        )
        self._protection_view.refresh_quarantine_requested.connect(
            self._bridge.refresh_quarantine_vault
        )
        self._protection_view.preview_quarantine_requested.connect(
            lambda act, path, fid, sha, qid: self._bridge.preview_quarantine(
                action=act,
                path=path,
                finding_id=fid,
                expected_sha256=sha,
                quarantine_id=qid,
            )
        )
        self._protection_view.open_guard_settings_requested.connect(self.open_guard_settings)

        # App Settings
        self._settings_view.preferences_changed.connect(self._on_preferences_changed)
        self._settings_view.lock_mode_requested.connect(self._bridge.set_session_lock_mode)
        self._settings_view.add_deny_zone_requested.connect(self._bridge.add_deny_zone)
        self._settings_view.remove_deny_zone_requested.connect(self._bridge.remove_deny_zone)
        self._settings_view.install_shortcut_requested.connect(
            self._bridge.install_desktop_shortcut
        )
        self._settings_view.remove_shortcut_requested.connect(self._bridge.remove_desktop_shortcut)

        # Bridge -> Window / Views
        self._bridge.connection_changed.connect(self.on_connection_changed)
        self._bridge.busy_changed.connect(self.on_busy_changed)
        self._bridge.tick_updated.connect(self.on_live_tick)
        self._bridge.posture_updated.connect(self.on_posture_updated)
        self._bridge.deny_zones_updated.connect(self.on_deny_zones_updated)
        self._bridge.shortcut_status_updated.connect(self._settings_view.update_shortcut_status)
        self._bridge.operation_feedback.connect(self._settings_view.show_operation_feedback)
        self._bridge.workflow_error.connect(self.on_workflow_error)

        self._bridge.storage_tree_ready.connect(self.on_storage_tree_ready)
        self._bridge.temp_junk_analyzed.connect(self.on_temp_junk_analyzed)
        self._bridge.bloat_analyzed.connect(self.on_bloat_analyzed)
        self._bridge.storage_preview_ready.connect(self.on_storage_preview_ready)
        self._bridge.storage_apply_completed.connect(self.on_storage_apply_completed)

        self._bridge.rules_status_updated.connect(self._protection_view.apply_rules_status)
        self._bridge.rules_update_completed.connect(
            self._protection_view.apply_rules_update_receipt
        )
        self._bridge.security_scan_completed.connect(self.on_security_scan_completed)
        self._bridge.quarantine_list_updated.connect(self.on_quarantine_list_updated)
        self._bridge.quarantine_preview_ready.connect(self.on_quarantine_preview_ready)
        self._bridge.quarantine_apply_completed.connect(self.on_quarantine_apply_completed)

    @property
    def active_mode(self) -> DisplayMode:
        return self._active_mode

    @property
    def active_lock_mode(self) -> str:
        return self._active_lock_mode

    @property
    def active_view_key(self) -> str:
        current = self._view_stack.currentWidget()
        for key, widget in self._views_by_key.items():
            if widget is current:
                return key
        return "overview"

    @property
    def tokens(self) -> ThemeTokens:
        return self._tokens

    @property
    def preferences(self) -> GuiPreferences:
        return self._prefs

    @property
    def overview_view(self) -> OverviewView:
        return self._overview_view

    @property
    def performance_view(self) -> PerformanceView:
        return self._performance_view

    @property
    def cleanup_view(self) -> CleanUpView:
        return self._cleanup_view

    @property
    def protection_view(self) -> ProtectionView:
        return self._protection_view

    @property
    def storage_view(self) -> StorageExplorerView:
        return self._storage_view

    @property
    def settings_view(self) -> AppSettingsView:
        return self._settings_view

    @property
    def mode_toggle(self) -> SegmentedToggle:
        return self._mode_toggle

    @property
    def nav_buttons(self) -> dict[str, QPushButton]:
        return dict(self._nav_buttons)

    @property
    def visible_nav_keys(self) -> list[str]:
        """Return sidebar navigation keys currently visible for the active display mode."""
        if self._active_mode == "simple":
            return [k for k, *_rest in SIMPLE_NAV_ITEMS if not self._nav_buttons[k].isHidden()]
        ordered: list[str] = []
        for _g, items in NAV_GROUPS:
            for k, *_rest in items:
                if not self._nav_buttons[k].isHidden():
                    ordered.append(k)
        return ordered

    def set_confirm_handler(self, handler: Callable[[ReviewConfirmSpec], bool] | None) -> None:
        """Optional review confirmation callback used by automated tests (None = modal dialog)."""
        self._confirm_handler = handler

    def open_guard_settings(self) -> None:
        """Navigate directly to `App Settings -> Session Guard LockMode`."""
        self.navigate_to("settings")
        self._settings_view.focus_guard_lock_mode_section()

    def _build_sidebar(self, parent: QWidget) -> QFrame:
        sidebar = QFrame(parent)
        sidebar.setObjectName("SidebarRoot")
        sidebar.setFixedWidth(244)

        vbox = QVBoxLayout(sidebar)
        vbox.setContentsMargins(14, 16, 14, 14)
        vbox.setSpacing(6)

        # Verified `SD` Brand Header
        brand_row = QHBoxLayout()
        brand_row.setContentsMargins(4, 2, 4, 12)
        brand_row.setSpacing(10)

        self._brand_logo_lbl = QLabel(sidebar)
        self._brand_logo_lbl.setFixedSize(36, 36)
        self._brand_logo_lbl.setPixmap(load_brand_mark_pixmap(self._tokens.scheme, size_px=34))
        brand_row.addWidget(self._brand_logo_lbl)

        brand_text_col = QVBoxLayout()
        brand_text_col.setSpacing(0)
        title_lbl = make_label("System Doctor", sidebar, role="section")
        sub_lbl = make_label("SysDoc Desktop", sidebar, role="muted")
        brand_text_col.addWidget(title_lbl)
        brand_text_col.addWidget(sub_lbl)
        brand_row.addLayout(brand_text_col, 1)
        vbox.addLayout(brand_row)

        # Dynamic Mode-Aware Navigation Container
        self._nav_container = QWidget(sidebar)
        self._nav_list_layout = QVBoxLayout(self._nav_container)
        self._nav_list_layout.setContentsMargins(0, 0, 0, 0)
        self._nav_list_layout.setSpacing(4)

        self._nav_group = QButtonGroup(self)
        self._nav_group.setExclusive(True)
        self._nav_buttons: dict[str, QPushButton] = {}
        self._nav_group_labels: dict[str, QLabel] = {}

        for group_label, items in NAV_GROUPS:
            g_lbl = make_label(group_label, self._nav_container, role="navGroup")
            self._nav_group_labels[group_label] = g_lbl
            for key, label, _icon_name, tooltip in items:
                btn = QPushButton(label.replace("&", "&&"), self._nav_container)
                btn.setProperty("btnRole", "nav")
                btn.setCheckable(True)
                btn.setIconSize(QSize(18, 18))
                btn.setToolTip(tooltip)
                btn.setCursor(Qt.CursorShape.PointingHandCursor)
                btn.clicked.connect(lambda _c=False, k=key: self.navigate_to(k))
                self._nav_group.addButton(btn)
                self._nav_buttons[key] = btn

        vbox.addWidget(self._nav_container)
        vbox.addStretch(1)

        # Persistent Engine & Session LockMode Status Footer
        footer = QFrame(sidebar)
        footer.setObjectName("EngineFooterCard")
        f_lay = QVBoxLayout(footer)
        f_lay.setContentsMargins(12, 10, 12, 10)
        f_lay.setSpacing(6)

        self._conn_badge = StatusBadge(
            "Starting serve…", tone="warn", tokens=self._tokens, parent=footer
        )
        self._footer_lock_badge = StatusBadge(
            "Guard: Standard",
            tone="info",
            tokens=self._tokens,
            tooltip="Active session LockMode (change in App Settings -> Session Guard LockMode)",
            parent=footer,
        )
        self._engine_ver_lbl = make_label("sysdoc-cli \u2022 Protocol v1", footer, role="muted")
        f_lay.addWidget(self._conn_badge)
        f_lay.addWidget(self._footer_lock_badge)
        f_lay.addWidget(self._engine_ver_lbl)
        vbox.addWidget(footer)

        return sidebar

    def _build_top_header(self, parent: QWidget) -> QFrame:
        header = QFrame(parent)
        header.setObjectName("TopHeaderBar")
        hbox = QHBoxLayout(header)
        hbox.setContentsMargins(24, 12, 24, 12)
        hbox.setSpacing(12)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        self._page_title_lbl = make_label("Home", header, role="title")
        self._page_subtitle_lbl = make_label(
            "Plain-English system health, free space, and protection glance",
            header,
            role="secondary",
        )
        title_col.addWidget(self._page_title_lbl)
        title_col.addWidget(self._page_subtitle_lbl)
        hbox.addLayout(title_col, 1)

        # Worker Activity Badge (visible only during active scans / mutations)
        self._busy_badge = StatusBadge("Working…", tone="warn", tokens=self._tokens, parent=header)
        self._busy_badge.setVisible(False)
        hbox.addWidget(self._busy_badge)

        # Top-Bar Guard LockMode Pill (visible when Locked or Elevated Maintenance)
        self._header_guard_badge = StatusBadge(
            "Guard: Standard",
            tone="info",
            tokens=self._tokens,
            parent=header,
        )
        self._header_guard_badge.setVisible(False)
        hbox.addWidget(self._header_guard_badge)

        # Axis 1: Freely Switchable Simple | Advanced Feature-Grouping Toggle (No Padlock)
        self._mode_toggle = SegmentedToggle(
            [("simple", "Simple"), ("advanced", "Advanced")],
            initial_value=self._active_mode,
            tokens=self._tokens,
            parent=header,
        )
        self._mode_toggle.setToolTip(
            "Switch freely between Simple (6 everyday views) and Advanced (10-view workbench). "
            "Execution authority is controlled separately via Session Guard LockMode in Settings."
        )
        self._mode_toggle.value_changed.connect(self._on_header_mode_toggled)
        hbox.addWidget(self._mode_toggle)

        # Live Search Input
        self._search_box = QLineEdit(header)
        self._search_box.setPlaceholderText("Search processes or views (Ctrl+K)…")
        self._search_box.setClearButtonEnabled(True)
        self._search_box.setFixedWidth(230)
        self._search_box.textChanged.connect(self._on_header_search_changed)
        self._search_box.returnPressed.connect(self._on_header_search_submitted)
        hbox.addWidget(self._search_box)

        # Manual Refresh Button
        self._refresh_btn = QPushButton("Refresh", header)
        self._refresh_btn.setToolTip("Refresh telemetry and posture snapshot now (F5)")
        self._refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._refresh_btn.clicked.connect(
            lambda: self._bridge.request_refresh(include_env_probe=False)
        )
        hbox.addWidget(self._refresh_btn)

        # Quick Light / Dark Theme Toggle Button
        self._quick_theme_btn = QPushButton("Light Theme", header)
        self._quick_theme_btn.setToolTip("Toggle quickly between Dark and Light color schemes")
        self._quick_theme_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._quick_theme_btn.clicked.connect(self.toggle_light_dark_theme)
        hbox.addWidget(self._quick_theme_btn)

        return header

    def _current_meta_for(self, view_key: str) -> tuple[str, str, str]:
        if self._active_mode == "simple" and view_key in self._simple_meta:
            return self._simple_meta[view_key]
        return self._advanced_meta.get(view_key, ("SysDoc", "overview", ""))

    def _sync_sidebar_for_mode(self) -> None:
        while self._nav_list_layout.count():
            self._nav_list_layout.takeAt(0)

        if self._active_mode == "simple":
            for g_lbl in self._nav_group_labels.values():
                g_lbl.setVisible(False)
            simple_keys = {k for k, *_r in SIMPLE_NAV_ITEMS}
            for key, btn in self._nav_buttons.items():
                if key not in simple_keys:
                    btn.setVisible(False)
            for key, label, _icon_name, tooltip in SIMPLE_NAV_ITEMS:
                btn = self._nav_buttons[key]
                btn.setText(f"  {label}".replace("&", "&&"))
                btn.setToolTip(tooltip)
                btn.setVisible(True)
                self._nav_list_layout.addWidget(btn)
        else:
            for group_label, items in NAV_GROUPS:
                g_lbl = self._nav_group_labels[group_label]
                g_lbl.setVisible(True)
                self._nav_list_layout.addWidget(g_lbl)
                for key, label, _icon_name, tooltip in items:
                    btn = self._nav_buttons[key]
                    btn.setText(f"  {label}".replace("&", "&&"))
                    btn.setToolTip(tooltip)
                    btn.setVisible(True)
                    self._nav_list_layout.addWidget(btn)

        self._refresh_nav_button_icons()
        title, _icon_name, subtitle = self._current_meta_for(self.active_view_key)
        self._page_title_lbl.setText(title)
        self._page_subtitle_lbl.setText(subtitle)

    def _refresh_nav_button_icons(self) -> None:
        active_key = self.active_view_key
        t = self._tokens
        for key, btn in self._nav_buttons.items():
            _title, icon_name, _sub = self._current_meta_for(key)
            color = t.accent if key == active_key else t.ink_secondary
            btn.setIcon(load_svg_icon(icon_name, color, size_px=18))

    def _refresh_header_icons_and_guard_badge(self) -> None:
        t = self._tokens
        self._refresh_btn.setIcon(load_svg_icon("refresh", t.ink_primary, size_px=15))
        if t.scheme == "dark":
            self._quick_theme_btn.setText("Light Theme")
            self._quick_theme_btn.setIcon(load_svg_icon("sun", t.ink_primary, size_px=15))
        else:
            self._quick_theme_btn.setText("Dark Theme")
            self._quick_theme_btn.setIcon(load_svg_icon("moon", t.ink_primary, size_px=15))

        lm = self._active_lock_mode
        lm_label = format_lock_mode_label(lm)
        if lm == "elevated_maintenance":
            self._footer_lock_badge.set_badge(f"LockMode: {lm_label}", tone="warn")
            self._header_guard_badge.set_badge(
                "Guard: Elevated (Session)",
                tone="warn",
                tooltip=(
                    "Session Guard LockMode is Elevated Maintenance for this session only. "
                    "Auto-relocks to Standard when closed."
                ),
            )
            self._header_guard_badge.setVisible(True)
        elif lm == "locked":
            self._footer_lock_badge.set_badge(f"LockMode: {lm_label}", tone="neutral")
            self._header_guard_badge.set_badge(
                "Guard: Locked (Read-Only)",
                tone="neutral",
                tooltip="Session Guard LockMode is Locked — all mutating actions are blocked.",
            )
            self._header_guard_badge.setVisible(True)
        else:
            self._footer_lock_badge.set_badge(f"LockMode: {lm_label}", tone="info")
            self._header_guard_badge.setVisible(False)

    def navigate_to(self, view_key: str) -> None:
        if view_key not in self._views_by_key:
            return
        self._view_stack.setCurrentWidget(self._views_by_key[view_key])
        btn = self._nav_buttons.get(view_key)
        if btn is not None:
            btn.setChecked(True)
        title, _icon_name, subtitle = self._current_meta_for(view_key)
        self._page_title_lbl.setText(title)
        self._page_subtitle_lbl.setText(subtitle)
        self._refresh_nav_button_icons()

    def set_display_mode(self, mode: DisplayMode, *, persist: bool = True) -> None:
        if mode not in ("simple", "advanced"):
            return
        self._active_mode = mode
        self._mode_toggle.set_value(mode, emit_signal=False)
        self._overview_view.set_display_mode(mode)
        self._performance_view.set_display_mode(mode)
        self._cleanup_view.set_display_mode(mode)
        self._protection_view.set_display_mode(mode)
        self._storage_view.set_display_mode(mode)
        self._sync_sidebar_for_mode()

        if mode == "simple" and self.active_view_key not in self._simple_meta:
            self.navigate_to("overview")

        if persist and self._prefs.startup_mode != mode:
            updated = replace(self._prefs, startup_mode=mode)
            self._prefs = updated
            self._settings_view.sync_preferences(updated)
            self._persist_preferences_safe(updated)

    def _on_header_mode_toggled(self, mode: str) -> None:
        if mode in ("simple", "advanced"):
            self.set_display_mode(mode, persist=True)  # type: ignore[arg-type]

    def _on_header_search_changed(self, text: str) -> None:
        self._overview_view.set_search_query(text)
        self._performance_view.set_external_search_query(text)

    def _on_header_search_submitted(self) -> None:
        query = self._search_box.text().strip().lower()
        if not query:
            return
        for key in self.visible_nav_keys:
            title, _ic, _sub = self._current_meta_for(key)
            if query == title.lower():
                self.navigate_to(key)
                return
        if self.active_view_key != "performance":
            self.navigate_to("performance")

    def toggle_light_dark_theme(self) -> None:
        next_mode = "light" if self._tokens.scheme == "dark" else "dark"
        updated = replace(self._prefs, theme_mode=next_mode)
        self._settings_view.sync_preferences(updated)
        self._on_preferences_changed(updated)

    def on_system_color_scheme_changed(self) -> None:
        if self._prefs.theme_mode == "system":
            self._apply_resolved_theme(self._prefs)

    def _on_preferences_changed(self, updated: GuiPreferences) -> None:
        prev_poll = self._prefs.poll_interval_ms
        prev_startup = self._prefs.startup_mode
        self._prefs = updated
        self._apply_resolved_theme(updated)

        if updated.poll_interval_ms != prev_poll:
            self._bridge.set_poll_interval_ms(updated.poll_interval_ms)
        if updated.startup_mode != prev_startup and updated.startup_mode != self._active_mode:
            self.set_display_mode(updated.startup_mode, persist=False)

        self._persist_preferences_safe(updated)

    def _apply_resolved_theme(self, prefs: GuiPreferences) -> None:
        tokens = resolve_theme_tokens(prefs, system_scheme=detect_qt_system_scheme())
        self._tokens = tokens
        app = QApplication.instance()
        if isinstance(app, QApplication):
            apply_theme_to_app(app, tokens)
            app.setWindowIcon(load_window_icon(tokens.scheme))

        self.setWindowIcon(load_window_icon(tokens.scheme))
        self._brand_logo_lbl.setPixmap(load_brand_mark_pixmap(tokens.scheme, size_px=34))
        self._mode_toggle.set_theme(tokens)
        self._conn_badge.set_theme(tokens)
        self._footer_lock_badge.set_theme(tokens)
        self._header_guard_badge.set_theme(tokens)
        self._busy_badge.set_theme(tokens)
        self._refresh_nav_button_icons()
        self._refresh_header_icons_and_guard_badge()

        self._overview_view.set_theme(tokens)
        self._performance_view.set_theme(tokens)
        self._cleanup_view.set_theme(tokens)
        self._protection_view.set_theme(tokens)
        self._storage_view.set_theme(tokens)
        self._settings_view.set_theme(tokens)
        for stub in self._stub_views.values():
            stub.set_theme(tokens)

    def _persist_preferences_safe(self, prefs: GuiPreferences) -> None:
        try:
            save_gui_preferences(prefs, config_dir=self._config_dir)
        except GuiSettingsError as exc:
            self._settings_view.show_operation_feedback("deny_zones", exc.message, True)

    def _apply_lock_mode_state(self, lock_mode: str) -> None:
        cleaned = lock_mode.strip().lower()
        self._active_lock_mode = cleaned
        self._cleanup_view.set_lock_mode(cleaned)
        self._protection_view.set_lock_mode(cleaned)
        self._refresh_header_icons_and_guard_badge()

    def on_connection_changed(self, state: EngineConnectionState) -> None:
        ver_str = f"v{state.engine_version}" if state.engine_version else "Protocol v1"
        self._engine_ver_lbl.setText(f"sysdoc-cli {ver_str}")
        self._apply_lock_mode_state(state.lock_mode)

        if state.connected:
            self._conn_badge.set_badge(
                "Engine Connected",
                tone="ok",
                tooltip=f"Warm sysdoc-cli serve session active ({ver_str})",
            )
        else:
            self._conn_badge.set_badge(
                "Engine Disconnected",
                tone="crit",
                tooltip=state.error_message or "sysdoc-cli serve is not connected.",
            )

    def on_busy_changed(self, busy: bool, label: str) -> None:
        self._busy_badge.setVisible(busy)
        if busy and label:
            self._busy_badge.set_badge(label, tone="warn")
        self._refresh_btn.setEnabled(not busy)
        self._storage_view.set_busy(busy, label)
        self._cleanup_view.set_busy(busy, label)
        self._protection_view.set_busy(busy, label)
        self._settings_view.set_busy(busy)

    def on_live_tick(self, snap: LiveTickSnapshot) -> None:
        self._overview_view.update_live_tick(snap)
        self._performance_view.update_live_tick(snap)
        self._storage_view.update_live_tick(snap)
        for stub in self._stub_views.values():
            stub.update_live_tick(snap)

    def on_posture_updated(self, posture: SystemPostureSnapshot) -> None:
        if posture.guard_status is not None:
            self._apply_lock_mode_state(posture.guard_status.lock_mode)
        self._overview_view.update_posture(posture)
        self._cleanup_view.update_posture(posture)
        self._protection_view.update_posture(posture)
        self._settings_view.update_posture(posture)
        for stub in self._stub_views.values():
            stub.update_posture(posture)

    def on_deny_zones_updated(self, report: dict[str, Any]) -> None:
        self._settings_view.update_deny_zones_report(report)

    def on_workflow_error(self, domain: str, message: str) -> None:
        if domain == "storage":
            self._storage_view.show_workflow_error(message)
        elif domain == "cleanup":
            self._cleanup_view.show_workflow_error(message)
        elif domain == "protection":
            self._protection_view.show_workflow_error(message)

    def on_storage_tree_ready(self, data: StorageTreeData) -> None:
        self._storage_view.apply_storage_tree(data)

    def on_temp_junk_analyzed(self, summary: TempJunkAnalysisSummary) -> None:
        self._cleanup_view.apply_temp_analysis(summary)

    def on_bloat_analyzed(self, report: StorageAnalyzeData) -> None:
        self._cleanup_view.apply_bloat_analysis(report)

    def _confirm_review_spec(self, spec: ReviewConfirmSpec) -> bool:
        if self._confirm_handler is not None:
            return bool(self._confirm_handler(spec))
        dialog = ReviewConfirmDialog(spec, tokens=self._tokens, parent=self)
        return dialog.exec() == QDialog.DialogCode.Accepted

    def on_storage_preview_ready(self, preview: StoragePreviewData) -> None:
        if preview.total_candidates == 0 and not preview.matched_artifacts:
            self._cleanup_view.show_workflow_error(
                "No eligible files matched the cleanup criteria (0 items to clean)."
            )
            return
        spec = ReviewConfirmSpec.from_storage_preview(preview)
        if self._confirm_review_spec(spec):
            self._bridge.apply_storage_cleanup(preview.approval_token, preview.manifest_sha256)

    def on_storage_apply_completed(self, data: StorageApplyData) -> None:
        self._cleanup_view.apply_cleanup_completed(data)

    def on_security_scan_completed(self, report: SecurityScanData) -> None:
        self._protection_view.apply_scan_report(report)

    def on_quarantine_list_updated(self, qlist: QuarantineListData) -> None:
        self._protection_view.apply_quarantine_list(qlist)

    def on_quarantine_preview_ready(self, preview: QuarantinePreviewData) -> None:
        spec = ReviewConfirmSpec.from_quarantine_preview(preview)
        if self._confirm_review_spec(spec):
            self._bridge.apply_quarantine(preview.approval_token, preview.manifest_sha256)

    def on_quarantine_apply_completed(self, data: QuarantineApplyData) -> None:
        self._protection_view.apply_quarantine_completed(data)

    def closeEvent(self, event: QCloseEvent) -> None:
        self._bridge.shutdown()
        super().closeEvent(event)

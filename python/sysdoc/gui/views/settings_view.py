"""`App Settings` view: Appearance, Telemetry, Session `LockMode`, and `deny_zones.toml` editor."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QScrollArea,
    QSlider,
    QVBoxLayout,
    QWidget,
)

from sysdoc.gui.bridge import SystemPostureSnapshot
from sysdoc.gui.icons import load_svg_icon, load_svg_pixmap
from sysdoc.gui.settings import (
    ALLOWED_ACCENT_PRESETS,
    MAX_FONT_SCALE_PERCENT,
    MIN_FONT_SCALE_PERCENT,
    AccentPreset,
    DisplayMode,
    GuiPreferences,
    SpacingDensity,
    ThemeMode,
    sanitize_font_family,
)
from sysdoc.gui.theme import ACCENT_PRESETS, ThemeTokens
from sysdoc.gui.views._helpers import format_lock_mode_label, make_card, make_label
from sysdoc.gui.widgets import SegmentedToggle, StatusBadge

LOCK_MODE_DESCRIPTIONS: dict[str, str] = {
    "locked": (
        "Locked (Read-Only): Blocks all mutating operations fail-closed across both Simple and "
        "Advanced views. Recommended for strictly read-only telemetry and security inspection."
    ),
    "standard": (
        "Standard (Default): Permits token-gated temporary/cache and marker-verified developer "
        "bloat cleanup through Review & Confirm. Blocks .sdq Quarantine Vault mutations."
    ),
    "elevated_maintenance": (
        "Elevated Maintenance (Session-Only): Unlocks token-gated .sdq Quarantine Vault isolate, "
        "restore, and permanent delete actions for this session only. Never saved to disk and "
        "automatically relocks to Standard when System Doctor closes."
    ),
}


class AppSettingsView(QWidget):
    """Live customization, desktop shortcuts, polling, session `LockMode` & user deny zones."""

    preferences_changed = Signal(object)  # GuiPreferences
    lock_mode_requested = Signal(str)
    add_deny_zone_requested = Signal(str)
    remove_deny_zone_requested = Signal(str)
    install_shortcut_requested = Signal()
    remove_shortcut_requested = Signal()

    def __init__(
        self,
        *,
        preferences: GuiPreferences,
        tokens: ThemeTokens,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._prefs = preferences
        self._tokens = tokens
        self._accent_buttons: dict[AccentPreset, QPushButton] = {}
        self._last_posture: SystemPostureSnapshot | None = None
        self._last_dz_report: dict[str, Any] | None = None
        self._last_shortcut_report: dict[str, Any] | None = None

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        self._scroll_area = QScrollArea(self)
        self._scroll_area.setWidgetResizable(True)
        self._scroll_area.setFrameShape(QScrollArea.Shape.NoFrame)
        canvas = QWidget()
        canvas.setObjectName("ScrollCanvas")
        self._scroll_area.setWidget(canvas)
        outer.addWidget(self._scroll_area)

        margin = tokens.page_margin_px
        pad = tokens.card_pad_px
        gap = tokens.section_gap_px
        self._canvas_layout = QVBoxLayout(canvas)
        self._canvas_layout.setContentsMargins(margin, margin, margin, margin)
        self._canvas_layout.setSpacing(gap)
        root = self._canvas_layout

        # 1. Appearance & Personalization Card
        app_card = make_card(canvas)
        ap_lay = QVBoxLayout(app_card)
        ap_lay.setContentsMargins(pad, pad, pad, pad)
        ap_lay.setSpacing(10)
        ap_lay.addWidget(
            make_label("Appearance & Typography (Live Preview)", app_card, role="section")
        )
        ap_lay.addWidget(
            make_label(
                "Changes apply immediately without restarting and persist atomically to "
                "gui_settings.json.",
                app_card,
                role="secondary",
                word_wrap=True,
            )
        )

        form_grid = QGridLayout()
        form_grid.setHorizontalSpacing(16)
        form_grid.setVerticalSpacing(10)

        # Theme Mode
        form_grid.addWidget(make_label("Color Theme:", app_card), 0, 0)
        self._theme_toggle = SegmentedToggle(
            [("system", "System Auto"), ("dark", "Dark"), ("light", "Light")],
            initial_value=preferences.theme_mode,
            tokens=tokens,
            parent=app_card,
        )
        self._theme_toggle.value_changed.connect(self._on_theme_mode_selected)
        form_grid.addWidget(self._theme_toggle, 0, 1)

        # Curated Accent Swatches
        form_grid.addWidget(make_label("Accent Preset:", app_card), 1, 0)
        swatch_row = QHBoxLayout()
        swatch_row.setSpacing(8)
        for key in ALLOWED_ACCENT_PRESETS:
            adef = ACCENT_PRESETS[key]
            btn = QPushButton(adef.label, app_card)
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _c=False, k=key: self._on_accent_selected(k))
            swatch_row.addWidget(btn)
            self._accent_buttons[key] = btn
        swatch_row.addStretch(1)
        form_grid.addLayout(swatch_row, 1, 1)

        # UI Font Family & Monospace Font Family
        installed_families = self._collect_safe_font_families()

        form_grid.addWidget(make_label("UI Font Family:", app_card), 2, 0)
        self._ui_font_combo = QComboBox(app_card)
        self._ui_font_combo.addItem("System UI Default", "")
        for fam in installed_families:
            self._ui_font_combo.addItem(fam, fam)
        self._select_combo_data(self._ui_font_combo, preferences.ui_font_family)
        self._ui_font_combo.currentIndexChanged.connect(lambda _i: self._on_fonts_changed())
        form_grid.addWidget(self._ui_font_combo, 2, 1)

        form_grid.addWidget(make_label("Monospace Font:", app_card), 3, 0)
        self._mono_font_combo = QComboBox(app_card)
        self._mono_font_combo.addItem("System Monospace Default", "")
        for fam in installed_families:
            self._mono_font_combo.addItem(fam, fam)
        self._select_combo_data(self._mono_font_combo, preferences.mono_font_family)
        self._mono_font_combo.currentIndexChanged.connect(lambda _i: self._on_fonts_changed())
        form_grid.addWidget(self._mono_font_combo, 3, 1)

        # Font Scale (90% - 125%)
        form_grid.addWidget(make_label("UI Font Scale:", app_card), 4, 0)
        scale_row = QHBoxLayout()
        scale_row.setSpacing(10)
        self._scale_slider = QSlider(Qt.Orientation.Horizontal, app_card)
        self._scale_slider.setRange(MIN_FONT_SCALE_PERCENT, MAX_FONT_SCALE_PERCENT)
        self._scale_slider.setSingleStep(5)
        self._scale_slider.setPageStep(5)
        self._scale_slider.setValue(preferences.font_scale_percent)
        self._scale_slider.valueChanged.connect(self._on_scale_changed)
        self._scale_val_lbl = make_label(
            f"{preferences.font_scale_percent}%", app_card, role="mono"
        )
        reset_scale_btn = QPushButton("Reset 100%", app_card)
        reset_scale_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        reset_scale_btn.clicked.connect(lambda: self._scale_slider.setValue(100))
        scale_row.addWidget(self._scale_slider, 1)
        scale_row.addWidget(self._scale_val_lbl)
        scale_row.addWidget(reset_scale_btn)
        form_grid.addLayout(scale_row, 4, 1)

        # Spacing Density
        form_grid.addWidget(make_label("Spacing Density:", app_card), 5, 0)
        self._density_toggle = SegmentedToggle(
            [("comfortable", "Comfortable"), ("compact", "Compact")],
            initial_value=preferences.density,
            tokens=tokens,
            parent=app_card,
        )
        self._density_toggle.value_changed.connect(self._on_density_selected)
        form_grid.addWidget(self._density_toggle, 5, 1)

        form_grid.setColumnStretch(1, 1)
        ap_lay.addLayout(form_grid)
        root.addWidget(app_card)

        # 2. Telemetry & Startup Mode Card
        tel_card = make_card(canvas)
        tl_lay = QVBoxLayout(tel_card)
        tl_lay.setContentsMargins(pad, pad, pad, pad)
        tl_lay.setSpacing(10)
        tl_lay.addWidget(make_label("Live Telemetry & Startup Mode", tel_card, role="section"))

        tel_grid = QGridLayout()
        tel_grid.setHorizontalSpacing(16)
        tel_grid.setVerticalSpacing(10)

        tel_grid.addWidget(make_label("Live Polling Interval:", tel_card), 0, 0)
        self._poll_toggle = SegmentedToggle(
            [("1000", "1s (Fast)"), ("2000", "2s (Balanced)"), ("5000", "5s (Low Overhead)")],
            initial_value=str(preferences.poll_interval_ms),
            tokens=tokens,
            parent=tel_card,
        )
        self._poll_toggle.value_changed.connect(self._on_poll_interval_selected)
        tel_grid.addWidget(self._poll_toggle, 0, 1)

        tel_grid.addWidget(make_label("Default Startup Mode:", tel_card), 1, 0)
        self._startup_mode_toggle = SegmentedToggle(
            [("simple", "Simple"), ("advanced", "Advanced")],
            initial_value=preferences.startup_mode,
            tokens=tokens,
            parent=tel_card,
        )
        self._startup_mode_toggle.value_changed.connect(self._on_startup_mode_selected)
        tel_grid.addWidget(self._startup_mode_toggle, 1, 1)
        tel_grid.setColumnStretch(1, 1)
        tl_lay.addLayout(tel_grid)
        root.addWidget(tel_card)

        # 2.5 Opt-In User-Scoped Desktop Shortcut Card (`shortcuts.py`)
        self._shortcut_card = make_card(canvas)
        sc_lay = QVBoxLayout(self._shortcut_card)
        sc_lay.setContentsMargins(pad, pad, pad, pad)
        sc_lay.setSpacing(10)

        sc_hdr = QHBoxLayout()
        sc_hdr.setSpacing(10)
        self._sc_icon_lbl = make_label("", self._shortcut_card)
        self._sc_icon_lbl.setFixedSize(22, 22)
        sc_hdr.addWidget(self._sc_icon_lbl)
        sc_hdr.addWidget(
            make_label(
                "Desktop & App Launcher Shortcut",
                self._shortcut_card,
                role="section",
            )
        )
        sc_hdr.addStretch(1)
        self._shortcut_status_badge = StatusBadge(
            "Shortcut: Checking…",
            tone="neutral",
            tokens=tokens,
            parent=self._shortcut_card,
        )
        sc_hdr.addWidget(self._shortcut_status_badge)
        sc_lay.addLayout(sc_hdr)

        sc_lay.addWidget(
            make_label(
                "Creates an opt-in, user-scoped shortcut launching System Doctor directly without "
                "a console window (zero system-wide or registry changes).",
                self._shortcut_card,
                role="secondary",
                word_wrap=True,
            )
        )

        self._shortcut_detail_lbl = make_label(
            "Checking user shortcut status…",
            self._shortcut_card,
            role="mono",
            word_wrap=True,
        )
        sc_lay.addWidget(self._shortcut_detail_lbl)

        sc_btns = QHBoxLayout()
        sc_btns.setSpacing(10)
        self._create_shortcut_btn = QPushButton("Create Desktop Shortcut", self._shortcut_card)
        self._create_shortcut_btn.setProperty("btnRole", "primary")
        self._create_shortcut_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._create_shortcut_btn.clicked.connect(self.install_shortcut_requested.emit)
        sc_btns.addWidget(self._create_shortcut_btn)

        self._remove_shortcut_btn = QPushButton("Remove Shortcut", self._shortcut_card)
        self._remove_shortcut_btn.setProperty("btnRole", "dangerGhost")
        self._remove_shortcut_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._remove_shortcut_btn.clicked.connect(self.remove_shortcut_requested.emit)
        sc_btns.addWidget(self._remove_shortcut_btn)
        sc_btns.addStretch(1)
        sc_lay.addLayout(sc_btns)
        root.addWidget(self._shortcut_card)

        # 3. Session LockMode Card
        self._lock_card = make_card(canvas)
        lock_card = self._lock_card
        lk_lay = QVBoxLayout(lock_card)
        lk_lay.setContentsMargins(pad, pad, pad, pad)
        lk_lay.setSpacing(10)
        lk_head = QHBoxLayout()
        lk_head.setSpacing(10)
        self._lk_icon_lbl = make_label("", lock_card)
        self._lk_icon_lbl.setFixedSize(22, 22)
        lk_head.addWidget(self._lk_icon_lbl)
        lk_head.addWidget(make_label("Session Guard LockMode", lock_card, role="section"))
        lk_head.addStretch(1)
        self._lock_status_badge = StatusBadge(
            "Active: Standard", tone="info", tokens=tokens, parent=lock_card
        )
        lk_head.addWidget(self._lock_status_badge)
        lk_lay.addLayout(lk_head)

        self._lock_toggle = SegmentedToggle(
            [
                ("locked", "Locked (Read-Only)"),
                ("standard", "Standard (Default)"),
                ("elevated_maintenance", "Elevated Maintenance"),
            ],
            initial_value="standard",
            tokens=tokens,
            parent=lock_card,
        )
        self._lock_toggle.value_changed.connect(self._on_lock_mode_selected)
        lk_lay.addWidget(self._lock_toggle)

        self._lock_desc_lbl = make_label(
            LOCK_MODE_DESCRIPTIONS["standard"],
            lock_card,
            role="secondary",
            word_wrap=True,
        )
        lk_lay.addWidget(self._lock_desc_lbl)
        root.addWidget(lock_card)

        # 4. Monotonic User Deny Zones Card (`guard_config.py`)
        dz_card = make_card(canvas)
        dz_lay = QVBoxLayout(dz_card)
        dz_lay.setContentsMargins(pad, pad, pad, pad)
        dz_lay.setSpacing(10)

        dz_head = QHBoxLayout()
        dz_head.addWidget(
            make_label("Protected Deny Zones (Monotonic Guard Policy)", dz_card, role="section")
        )
        dz_head.addStretch(1)
        self._dz_status_badge = StatusBadge(
            "deny_zones.toml: Pending", tone="neutral", tokens=tokens, parent=dz_card
        )
        dz_head.addWidget(self._dz_status_badge)
        dz_lay.addLayout(dz_head)

        self._dz_file_lbl = make_label(
            "Inspecting <guard_data_dir>/deny_zones.toml…",
            dz_card,
            role="mono",
            word_wrap=True,
        )
        dz_lay.addWidget(self._dz_file_lbl)

        self._feedback_badge = StatusBadge("Ready", tone="info", tokens=tokens, parent=dz_card)
        self._feedback_badge.setVisible(False)
        dz_lay.addWidget(self._feedback_badge)

        split_dz = QHBoxLayout()
        split_dz.setSpacing(gap)

        # Left panel: Immutable Built-In Floor
        imm_box = make_card(dz_card, role="inset")
        im_lay = QVBoxLayout(imm_box)
        im_lay.setContentsMargins(pad - 2, pad - 2, pad - 2, pad - 2)
        im_lay.setSpacing(6)
        im_lay.addWidget(
            make_label("Immutable Built-In Deny Floor (Read-Only)", imm_box, role="section")
        )
        im_lay.addWidget(
            make_label(
                "System roots, user profile sensitive folders, protected patterns, and "
                "environment overrides can never be weakened or removed.",
                imm_box,
                role="muted",
                word_wrap=True,
            )
        )
        self._immutable_list = QListWidget(imm_box)
        self._immutable_list.setMinimumHeight(170)
        im_lay.addWidget(self._immutable_list)
        split_dz.addWidget(imm_box, 1)

        # Right panel: Editable User `deny_zones.toml`
        usr_box = make_card(dz_card, role="inset")
        us_lay = QVBoxLayout(usr_box)
        us_lay.setContentsMargins(pad - 2, pad - 2, pad - 2, pad - 2)
        us_lay.setSpacing(6)
        us_lay.addWidget(
            make_label("Editable User Deny Zones (deny_zones.toml)", usr_box, role="section")
        )
        us_lay.addWidget(
            make_label(
                "Add absolute directories or files to permanently block cleanup and mutations.",
                usr_box,
                role="muted",
                word_wrap=True,
            )
        )

        add_row = QHBoxLayout()
        add_row.setSpacing(6)
        self._dz_input = QLineEdit(usr_box)
        self._dz_input.setPlaceholderText(
            "Enter absolute path to protect (e.g. C:\\Projects\\Vault)…"
        )
        self._dz_input.returnPressed.connect(self._on_add_deny_zone_clicked)
        browse_btn = QPushButton("Browse…", usr_box)
        browse_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        browse_btn.clicked.connect(self._on_browse_deny_zone)
        self._add_dz_btn = QPushButton("Add Protected Path", usr_box)
        self._add_dz_btn.setProperty("btnRole", "primary")
        self._add_dz_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._add_dz_btn.clicked.connect(self._on_add_deny_zone_clicked)
        add_row.addWidget(self._dz_input, 1)
        add_row.addWidget(browse_btn)
        add_row.addWidget(self._add_dz_btn)
        us_lay.addLayout(add_row)

        self._user_dz_list = QListWidget(usr_box)
        self._user_dz_list.setMinimumHeight(130)
        us_lay.addWidget(self._user_dz_list)

        rem_row = QHBoxLayout()
        rem_row.addStretch(1)
        self._remove_dz_btn = QPushButton("Remove Selected Entry", usr_box)
        self._remove_dz_btn.setProperty("btnRole", "dangerGhost")
        self._remove_dz_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._remove_dz_btn.clicked.connect(self._on_remove_selected_deny_zone)
        rem_row.addWidget(self._remove_dz_btn)
        us_lay.addLayout(rem_row)

        split_dz.addWidget(usr_box, 1)
        dz_lay.addLayout(split_dz)
        root.addWidget(dz_card)
        root.addStretch(1)

        self._refresh_accent_swatch_styles()
        self._refresh_icons()

    @staticmethod
    def _collect_safe_font_families() -> list[str]:
        curated = [
            "Segoe UI",
            "Inter",
            "Arial",
            "Calibri",
            "Cascadia Mono",
            "Consolas",
            "JetBrains Mono",
            "Courier New",
        ]
        seen: set[str] = set()
        ordered: list[str] = []
        for candidate in [*curated, *QFontDatabase.families()]:
            try:
                clean = sanitize_font_family(candidate)
            except Exception:  # noqa: BLE001
                continue
            if clean and clean not in seen:
                seen.add(clean)
                ordered.append(clean)
        return ordered[:120]

    @staticmethod
    def _select_combo_data(combo: QComboBox, value: str) -> None:
        idx = combo.findData(value)
        if idx < 0 and value:
            combo.addItem(value, value)
            idx = combo.count() - 1
        combo.setCurrentIndex(max(0, idx))

    @property
    def preferences(self) -> GuiPreferences:
        return self._prefs

    @property
    def lock_mode_toggle(self) -> SegmentedToggle:
        return self._lock_toggle

    @property
    def scale_slider(self) -> QSlider:
        return self._scale_slider

    @property
    def create_shortcut_button(self) -> QPushButton:
        return self._create_shortcut_btn

    @property
    def remove_shortcut_button(self) -> QPushButton:
        return self._remove_shortcut_btn

    @property
    def user_deny_zones_list_widget(self) -> QListWidget:
        return self._user_dz_list

    @property
    def immutable_deny_zones_list_widget(self) -> QListWidget:
        return self._immutable_list

    def focus_guard_lock_mode_section(self) -> None:
        """Scroll directly to the Session Guard LockMode card from a gated action."""
        self._scroll_area.ensureWidgetVisible(self._lock_card, 0, 24)
        self._lock_toggle.setFocus()

    def set_busy(self, busy: bool) -> None:
        self._create_shortcut_btn.setEnabled(not busy)
        has_inst = bool(self._last_shortcut_report and self._last_shortcut_report.get("installed"))
        self._remove_shortcut_btn.setEnabled(not busy and has_inst)

    def sync_preferences(self, prefs: GuiPreferences) -> None:
        """Update controls without re-emitting `preferences_changed` (e.g. from header toggles)."""
        self._prefs = prefs
        self._theme_toggle.set_value(prefs.theme_mode, emit_signal=False)
        self._density_toggle.set_value(prefs.density, emit_signal=False)
        self._poll_toggle.set_value(str(prefs.poll_interval_ms), emit_signal=False)
        self._startup_mode_toggle.set_value(prefs.startup_mode, emit_signal=False)

        self._scale_slider.blockSignals(True)
        self._scale_slider.setValue(prefs.font_scale_percent)
        self._scale_slider.blockSignals(False)
        self._scale_val_lbl.setText(f"{prefs.font_scale_percent}%")

        self._ui_font_combo.blockSignals(True)
        self._select_combo_data(self._ui_font_combo, prefs.ui_font_family)
        self._ui_font_combo.blockSignals(False)

        self._mono_font_combo.blockSignals(True)
        self._select_combo_data(self._mono_font_combo, prefs.mono_font_family)
        self._mono_font_combo.blockSignals(False)

        self._refresh_accent_swatch_styles()

    def set_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        m = tokens.page_margin_px
        self._canvas_layout.setContentsMargins(m, m, m, m)
        self._canvas_layout.setSpacing(tokens.section_gap_px)
        for toggle in (
            self._theme_toggle,
            self._density_toggle,
            self._poll_toggle,
            self._startup_mode_toggle,
            self._lock_toggle,
        ):
            toggle.set_theme(tokens)
        for badge in (
            self._shortcut_status_badge,
            self._lock_status_badge,
            self._dz_status_badge,
            self._feedback_badge,
        ):
            badge.set_theme(tokens)
        self._refresh_accent_swatch_styles()
        self._refresh_icons()

    def _refresh_icons(self) -> None:
        t = self._tokens
        self._sc_icon_lbl.setPixmap(load_svg_pixmap("shortcut", t.accent, size_px=20))
        self._lk_icon_lbl.setPixmap(load_svg_pixmap("lock_closed", t.accent, size_px=20))
        self._create_shortcut_btn.setIcon(load_svg_icon("plus", t.on_accent, size_px=15))
        self._remove_shortcut_btn.setIcon(load_svg_icon("trash", t.crit_fg, size_px=15))
        self._add_dz_btn.setIcon(load_svg_icon("plus", t.on_accent, size_px=15))
        self._remove_dz_btn.setIcon(load_svg_icon("trash", t.crit_fg, size_px=15))

    def _refresh_accent_swatch_styles(self) -> None:
        t = self._tokens
        for key, btn in self._accent_buttons.items():
            adef = ACCENT_PRESETS[key]
            swatch_hex = adef.dark_primary if t.scheme == "dark" else adef.light_primary
            selected = key == self._prefs.accent_preset
            btn.blockSignals(True)
            btn.setChecked(selected)
            btn.blockSignals(False)
            prefix = "\u2713 " if selected else "\u25cf "
            btn.setText(f"{prefix}{adef.label}")
            border_w = "2px" if selected else "1px"
            border_c = swatch_hex if selected else t.border
            bg_c = (
                (adef.dark_soft_bg if t.scheme == "dark" else adef.light_soft_bg)
                if selected
                else t.card_alt_bg
            )
            btn.setStyleSheet(
                f"QPushButton {{"
                f" background-color: {bg_c};"
                f" color: {t.ink_primary};"
                f" border: {border_w} solid {border_c};"
                f" border-radius: {t.radius_control_px}px;"
                f" padding: {t.control_pad_v_px}px 10px;"
                f" font-weight: {'700' if selected else '500'};"
                f"}}"
            )

    def _emit_updated_prefs(self, updated: GuiPreferences) -> None:
        self._prefs = updated.validated()
        self._refresh_accent_swatch_styles()
        self.preferences_changed.emit(self._prefs)

    def _on_theme_mode_selected(self, mode: str) -> None:
        if mode in ("system", "dark", "light"):
            self._emit_updated_prefs(replace(self._prefs, theme_mode=mode))  # type: ignore[arg-type]

    def _on_accent_selected(self, preset: AccentPreset) -> None:
        self._emit_updated_prefs(replace(self._prefs, accent_preset=preset))

    def _on_fonts_changed(self) -> None:
        ui_fam = str(self._ui_font_combo.currentData() or "")
        mono_fam = str(self._mono_font_combo.currentData() or "")
        self._emit_updated_prefs(
            replace(self._prefs, ui_font_family=ui_fam, mono_font_family=mono_fam)
        )

    def _on_scale_changed(self, value: int) -> None:
        clamped = max(MIN_FONT_SCALE_PERCENT, min(MAX_FONT_SCALE_PERCENT, int(value)))
        self._scale_val_lbl.setText(f"{clamped}%")
        self._emit_updated_prefs(replace(self._prefs, font_scale_percent=clamped))

    def _on_density_selected(self, density: str) -> None:
        if density in ("comfortable", "compact"):
            self._emit_updated_prefs(replace(self._prefs, density=density))  # type: ignore[arg-type]

    def _on_poll_interval_selected(self, raw_ms: str) -> None:
        ms = int(raw_ms)
        if ms in (1000, 2000, 5000):
            self._emit_updated_prefs(replace(self._prefs, poll_interval_ms=ms))

    def _on_startup_mode_selected(self, mode: str) -> None:
        if mode in ("simple", "advanced"):
            self._emit_updated_prefs(replace(self._prefs, startup_mode=mode))  # type: ignore[arg-type]

    def _on_lock_mode_selected(self, mode: str) -> None:
        self._lock_desc_lbl.setText(LOCK_MODE_DESCRIPTIONS.get(mode, ""))
        self.lock_mode_requested.emit(mode)

    def _on_browse_deny_zone(self) -> None:
        chosen = QFileDialog.getExistingDirectory(
            self,
            "Select Directory to Protect in deny_zones.toml",
        )
        if chosen:
            self._dz_input.setText(chosen)

    def _on_add_deny_zone_clicked(self) -> None:
        candidate = self._dz_input.text().strip()
        if not candidate:
            self.show_operation_feedback(
                "deny_zones",
                "Enter an absolute directory or file path before clicking Add.",
                True,
            )
            return
        self.add_deny_zone_requested.emit(candidate)

    def _on_remove_selected_deny_zone(self) -> None:
        current = self._user_dz_list.currentItem()
        if current is None:
            self.show_operation_feedback(
                "deny_zones",
                "Select a user-configured deny zone entry to remove.",
                True,
            )
            return
        raw_path = str(current.data(Qt.ItemDataRole.UserRole) or current.text())
        self.remove_deny_zone_requested.emit(raw_path)

    def show_operation_feedback(self, kind: str, message: str, is_error: bool) -> None:
        if kind not in ("deny_zones", "lock_mode", "shortcut"):
            return
        self._feedback_badge.setVisible(True)
        self._feedback_badge.set_badge(
            message,
            tone="crit" if is_error else "ok",
            tooltip=message,
        )
        if kind == "deny_zones" and not is_error:
            self._dz_input.clear()

    def update_shortcut_status(self, report: dict[str, Any]) -> None:
        self._last_shortcut_report = report
        installed = bool(report.get("installed"))
        entries = report.get("shortcuts")
        target_exe = str(report.get("launcher_executable") or "")
        if installed:
            self._shortcut_status_badge.set_badge("Installed (User Scope)", tone="ok")
        else:
            self._shortcut_status_badge.set_badge("Not Installed", tone="neutral")
        parts: list[str] = []
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, dict) and entry.get("path"):
                    state = "installed" if entry.get("installed") else "absent"
                    parts.append(f"{entry.get('kind', 'shortcut')}: {entry['path']} ({state})")
        if target_exe:
            parts.append(f"Launcher: {target_exe}")
        self._shortcut_detail_lbl.setText(
            " \u2022 ".join(parts) if parts else "User-scoped shortcut ready"
        )
        self._remove_shortcut_btn.setEnabled(installed)

    def update_posture(self, posture: SystemPostureSnapshot) -> None:
        self._last_posture = posture
        if posture.guard_status is not None:
            gs = posture.guard_status
            mode = gs.lock_mode
            self._lock_toggle.set_value(mode, emit_signal=False)
            self._lock_desc_lbl.setText(
                LOCK_MODE_DESCRIPTIONS.get(mode, LOCK_MODE_DESCRIPTIONS["standard"])
            )
            tone = (
                "warn"
                if mode == "elevated_maintenance"
                else ("neutral" if mode == "locked" else "info")
            )
            self._lock_status_badge.set_badge(
                f"Active: {format_lock_mode_label(mode)} ({gs.lock_mode_source})",
                tone=tone,
                tooltip=f"Guard data dir: {gs.data_dir}",
            )

            self._immutable_list.clear()
            for sys_root in gs.deny_zones.system_roots:
                self._immutable_list.addItem(f"[System Root] {sys_root}")
            for usr_dir in gs.deny_zones.protected_user_dirs:
                self._immutable_list.addItem(f"[Protected User Dir] ~/{usr_dir}")
            for pat in gs.deny_zones.protected_patterns:
                self._immutable_list.addItem(f"[Protected Segment] {pat}")

        if posture.deny_zones_report is not None:
            self.update_deny_zones_report(posture.deny_zones_report)
        if posture.shortcut_status is not None:
            self.update_shortcut_status(posture.shortcut_status)

    def update_deny_zones_report(self, report: dict[str, Any]) -> None:
        self._last_dz_report = report
        file_path = str(report.get("file_path") or "")
        status = str(report.get("user_deny_zones_status") or "none")
        err = report.get("user_deny_zones_error")
        toml_entries = [str(p) for p in report.get("toml_entries", [])]
        active_all = [str(p) for p in report.get("user_deny_zones", [])]

        self._dz_file_lbl.setText(f"Config file: {file_path or 'Unavailable'}")
        if status == "error":
            self._dz_status_badge.set_badge(
                "deny_zones.toml: Error",
                tone="crit",
                tooltip=str(err or "Validation error"),
            )
        else:
            self._dz_status_badge.set_badge(
                f"deny_zones.toml: {len(toml_entries)} user entry(s)",
                tone="ok" if toml_entries else "neutral",
                tooltip=f"Status: {status}",
            )

        # Append any active SYSDOC_USER_DENY_ZONES env entries to immutable floor display
        toml_lower = {p.lower() for p in toml_entries}
        for active_path in active_all:
            if active_path.lower() not in toml_lower:
                tag = f"[Env Override] {active_path}"
                existing_texts = {
                    self._immutable_list.item(i).text() for i in range(self._immutable_list.count())
                }
                if tag not in existing_texts:
                    self._immutable_list.addItem(tag)

        self._user_dz_list.clear()
        for entry in toml_entries:
            item = QListWidgetItem(entry)
            item.setData(Qt.ItemDataRole.UserRole, entry)
            self._user_dz_list.addItem(item)
        self._remove_dz_btn.setEnabled(bool(toml_entries))


__all__ = ["AppSettingsView", "DisplayMode", "SpacingDensity", "ThemeMode"]

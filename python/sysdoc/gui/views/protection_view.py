"""Interactive `Protection` view: T1 Posture, T2 YARA-X & IOC Scanner, T3 `.sdq` Quarantine."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sysdoc.gui.bridge import SystemPostureSnapshot
from sysdoc.gui.icons import load_svg_icon, load_svg_pixmap
from sysdoc.gui.settings import DisplayMode
from sysdoc.gui.theme import ThemeTokens
from sysdoc.gui.views._helpers import (
    availability_tooltip_for,
    format_bytes,
    make_card,
    make_label,
    repolish_widget,
)
from sysdoc.gui.widgets import StatusBadge, ToggleSwitch
from sysdoc.protocol import (
    QuarantineApplyData,
    QuarantineListData,
    SecurityPostureData,
    SecurityScanData,
)


def _format_utc_ms(epoch_ms: int) -> str:
    if epoch_ms <= 0:
        return "Unknown"
    return datetime.fromtimestamp(epoch_ms / 1000.0, tz=UTC).strftime("%Y-%m-%d %H:%M UTC")


class ProtectionView(QWidget):
    """3-Tier defense posture, on-demand YARA-X/IOC scanner, and token-gated `.sdq` vault."""

    update_rules_requested = Signal()
    run_scan_requested = Signal(str, object, object, bool)  # (scope, paths, byor, offline)
    refresh_quarantine_requested = Signal()
    preview_quarantine_requested = Signal(str, object, object, object, object)
    open_guard_settings_requested = Signal()

    def __init__(
        self,
        *,
        tokens: ThemeTokens,
        initial_mode: DisplayMode = "simple",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._tokens = tokens
        self._mode: DisplayMode = initial_mode
        self._lock_mode = "standard"
        self._is_busy = False

        self._last_posture_data: SecurityPostureData | None = None
        self._last_rules_status: dict[str, Any] | None = None
        self._last_scan: SecurityScanData | None = None
        self._last_vault: QuarantineListData | None = None

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        canvas = QWidget()
        canvas.setObjectName("ScrollCanvas")
        scroll.setWidget(canvas)
        outer.addWidget(scroll)

        margin = tokens.page_margin_px
        pad = tokens.card_pad_px
        gap = tokens.section_gap_px
        self._canvas_layout = QVBoxLayout(canvas)
        self._canvas_layout.setContentsMargins(margin, margin, margin, margin)
        self._canvas_layout.setSpacing(gap)

        # Workflow Error & Receipt Banners
        self._error_badge = StatusBadge("", tone="crit", tokens=tokens, parent=canvas)
        self._error_badge.setVisible(False)
        self._canvas_layout.addWidget(self._error_badge)

        self._receipt_banner = make_card(canvas, role="successBanner")
        rec_lay = QHBoxLayout(self._receipt_banner)
        rec_lay.setContentsMargins(pad, 12, pad, 12)
        rec_lay.setSpacing(12)
        self._receipt_icon_lbl = make_label("", self._receipt_banner)
        self._receipt_icon_lbl.setFixedSize(22, 22)
        rec_lay.addWidget(self._receipt_icon_lbl)
        self._receipt_lbl = make_label("", self._receipt_banner, word_wrap=True)
        rec_lay.addWidget(self._receipt_lbl, 1)
        dismiss_btn = QPushButton("Dismiss", self._receipt_banner)
        dismiss_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        dismiss_btn.clicked.connect(lambda: self._receipt_banner.setVisible(False))
        rec_lay.addWidget(dismiss_btn)
        self._receipt_banner.setVisible(False)
        self._canvas_layout.addWidget(self._receipt_banner)

        # ------------------------------------------------------------------
        # Tier 1: OS Defense Posture & Startup Binary Hygiene
        # ------------------------------------------------------------------
        posture_card = make_card(canvas)
        p_lay = QVBoxLayout(posture_card)
        p_lay.setContentsMargins(pad, pad, pad, pad)
        p_lay.setSpacing(12)

        p_hdr = QHBoxLayout()
        p_hdr.setSpacing(10)
        self._t1_icon_lbl = make_label("", posture_card)
        self._t1_icon_lbl.setFixedSize(22, 22)
        p_hdr.addWidget(self._t1_icon_lbl)
        p_hdr.addWidget(
            make_label("System Defense Posture & Startup Hygiene", posture_card, role="section")
        )
        p_hdr.addStretch(1)
        self._t1_summary_badge = StatusBadge(
            "Inspecting defenses…", tone="neutral", tokens=tokens, parent=posture_card
        )
        p_hdr.addWidget(self._t1_summary_badge)
        p_lay.addLayout(p_hdr)

        cards_grid = QGridLayout()
        cards_grid.setSpacing(10)

        self._av_badge, self._av_detail = self._build_posture_tile(
            posture_card, cards_grid, 0, 0, "Antivirus Protection"
        )
        self._fw_badge, self._fw_detail = self._build_posture_tile(
            posture_card, cards_grid, 0, 1, "Network Firewall"
        )
        self._enc_badge, self._enc_detail = self._build_posture_tile(
            posture_card, cards_grid, 0, 2, "Disk Encryption"
        )
        self._reb_badge, self._reb_detail = self._build_posture_tile(
            posture_card, cards_grid, 1, 0, "Security Reboot State"
        )
        self._hyg_badge, self._hyg_detail = self._build_posture_tile(
            posture_card, cards_grid, 1, 1, "Startup Binary Hygiene"
        )
        self._mac_tile_frame, self._mac_badge, self._mac_detail = self._build_posture_tile_with_box(
            posture_card, cards_grid, 1, 2, "OS Access Policy"
        )

        for col in range(3):
            cards_grid.setColumnStretch(col, 1)
        p_lay.addLayout(cards_grid)

        self._hygiene_table = QTableWidget(0, 3, posture_card)
        self._hygiene_table.setHorizontalHeaderLabels(
            ["Startup / Task Origin", "Target Binary Path", "Detected Hygiene Anomalies"]
        )
        self._hygiene_table.verticalHeader().setVisible(False)
        self._hygiene_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._hygiene_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._hygiene_table.setAlternatingRowColors(True)
        self._hygiene_table.setMaximumHeight(150)
        hhdr = self._hygiene_table.horizontalHeader()
        hhdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hhdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hhdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self._hygiene_table.setVisible(False)
        p_lay.addWidget(self._hygiene_table)

        self._canvas_layout.addWidget(posture_card)

        # ------------------------------------------------------------------
        # Tier 2: On-Demand YARA-X & SHA-256 IOC Scanner
        # ------------------------------------------------------------------
        scan_card = make_card(canvas)
        s_lay = QVBoxLayout(scan_card)
        s_lay.setContentsMargins(pad, pad, pad, pad)
        s_lay.setSpacing(12)

        s_hdr = QHBoxLayout()
        s_hdr.setSpacing(10)
        self._t2_icon_lbl = make_label("", scan_card)
        self._t2_icon_lbl.setFixedSize(22, 22)
        s_hdr.addWidget(self._t2_icon_lbl)
        s_hdr.addWidget(
            make_label("On-Demand YARA-X & Threat Indicator Scanner", scan_card, role="section")
        )
        s_hdr.addStretch(1)
        self._rules_badge = StatusBadge(
            "Rules Pack: Checking…", tone="neutral", tokens=tokens, parent=scan_card
        )
        s_hdr.addWidget(self._rules_badge)
        self._update_rules_btn = QPushButton("Update Rules", scan_card)
        self._update_rules_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._update_rules_btn.setToolTip(
            "Fetch, SHA-256 verify, and compile-check the latest curated uvxv/SysDoc-Rules pack."
        )
        self._update_rules_btn.clicked.connect(self._on_update_rules_clicked)
        s_hdr.addWidget(self._update_rules_btn)
        s_lay.addLayout(s_hdr)

        s_lay.addWidget(
            make_label(
                "100% read-only local scan powered by pure-Rust YARA-X and SHA-256 indicators. "
                "Reports structured rule identifiers and file hashes — never raw file contents.",
                scan_card,
                role="secondary",
                word_wrap=True,
            )
        )

        # Quick Scan Action Strip
        q_row = QHBoxLayout()
        q_row.setSpacing(10)

        self._scan_startup_btn = QPushButton("Scan Startup Items", scan_card)
        self._scan_startup_btn.setProperty("btnRole", "primary")
        self._scan_startup_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._scan_startup_btn.clicked.connect(
            lambda: self._trigger_scan(scope="startup_targets", paths=None)
        )
        q_row.addWidget(self._scan_startup_btn)

        self._scan_downloads_btn = QPushButton("Scan Downloads", scan_card)
        self._scan_downloads_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._scan_downloads_btn.clicked.connect(
            lambda: self._trigger_scan(scope="user_downloads", paths=None)
        )
        q_row.addWidget(self._scan_downloads_btn)

        self._scan_file_btn = QPushButton("Scan File…", scan_card)
        self._scan_file_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._scan_file_btn.clicked.connect(self._on_scan_file_dialog)
        q_row.addWidget(self._scan_file_btn)

        self._scan_folder_btn = QPushButton("Scan Folder…", scan_card)
        self._scan_folder_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._scan_folder_btn.clicked.connect(self._on_scan_folder_dialog)
        q_row.addWidget(self._scan_folder_btn)

        q_row.addStretch(1)
        self._scan_status_badge = StatusBadge("Idle", tone="info", tokens=tokens, parent=scan_card)
        q_row.addWidget(self._scan_status_badge)
        s_lay.addLayout(q_row)

        # Advanced Scanner Controls (Offline toggle + Custom Rules --byor)
        self._adv_scan_box = make_card(scan_card, role="inset")
        adv_lay = QHBoxLayout(self._adv_scan_box)
        adv_lay.setContentsMargins(14, 10, 14, 10)
        adv_lay.setSpacing(10)

        self._offline_toggle = ToggleSwitch(
            "Offline Only",
            checked=False,
            tokens=tokens,
            parent=self._adv_scan_box,
        )
        self._offline_toggle.setToolTip(
            "Never initiate first-run network downloads during scans; fail closed if uncached."
        )
        adv_lay.addWidget(self._offline_toggle)

        adv_lay.addWidget(
            make_label("Custom Rules (--byor):", self._adv_scan_box, role="secondary")
        )
        self._byor_input = QLineEdit(self._adv_scan_box)
        self._byor_input.setPlaceholderText("Optional custom .yar / .yara file or rules directory…")
        self._byor_input.setClearButtonEnabled(True)
        adv_lay.addWidget(self._byor_input, 1)

        self._byor_file_btn = QPushButton("Rule File…", self._adv_scan_box)
        self._byor_file_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._byor_file_btn.clicked.connect(self._on_choose_byor_file)
        adv_lay.addWidget(self._byor_file_btn)

        self._byor_dir_btn = QPushButton("Rules Folder…", self._adv_scan_box)
        self._byor_dir_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._byor_dir_btn.clicked.connect(self._on_choose_byor_dir)
        adv_lay.addWidget(self._byor_dir_btn)
        s_lay.addWidget(self._adv_scan_box)

        # Scan Findings Table
        self._findings_table = QTableWidget(0, 5, scan_card)
        self._findings_table.setHorizontalHeaderLabels(
            ["Matched Rules / Indicators", "File Path", "Size", "Content SHA-256", "Action"]
        )
        self._findings_table.verticalHeader().setVisible(False)
        self._findings_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._findings_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._findings_table.setAlternatingRowColors(True)
        self._findings_table.setMinimumHeight(165)
        fhdr = self._findings_table.horizontalHeader()
        fhdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        fhdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        fhdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        fhdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        fhdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        self._findings_table.setColumnWidth(4, 224)
        s_lay.addWidget(self._findings_table)

        self._canvas_layout.addWidget(scan_card)

        # ------------------------------------------------------------------
        # Tier 3: HMAC-Authenticated `.sdq` Quarantine Vault
        # ------------------------------------------------------------------
        vault_card = make_card(canvas)
        v_lay = QVBoxLayout(vault_card)
        v_lay.setContentsMargins(pad, pad, pad, pad)
        v_lay.setSpacing(12)

        v_hdr = QHBoxLayout()
        v_hdr.setSpacing(10)
        self._t3_icon_lbl = make_label("", vault_card)
        self._t3_icon_lbl.setFixedSize(22, 22)
        v_hdr.addWidget(self._t3_icon_lbl)
        v_hdr.addWidget(make_label("Quarantine Vault (.sdq)", vault_card, role="section"))
        v_hdr.addStretch(1)
        self._vault_count_badge = StatusBadge(
            "0 items", tone="neutral", tokens=tokens, parent=vault_card
        )
        v_hdr.addWidget(self._vault_count_badge)
        self._refresh_vault_btn = QPushButton("Refresh Vault", vault_card)
        self._refresh_vault_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._refresh_vault_btn.clicked.connect(self.refresh_quarantine_requested.emit)
        v_hdr.addWidget(self._refresh_vault_btn)
        v_lay.addLayout(v_hdr)

        # Two-Axis Guard Callout for Tier 3 (requires ElevatedMaintenance)
        self._vault_guard_callout = make_card(vault_card, role="guardCallout")
        vg_lay = QHBoxLayout(self._vault_guard_callout)
        vg_lay.setContentsMargins(14, 10, 14, 10)
        vg_lay.setSpacing(10)
        self._vg_icon_lbl = make_label("", self._vault_guard_callout)
        self._vg_icon_lbl.setFixedSize(18, 18)
        vg_lay.addWidget(self._vg_icon_lbl)
        vg_lay.addWidget(
            make_label(
                "Quarantining, restoring, or permanently deleting vault items requires Session "
                "Guard LockMode set to Elevated Maintenance in App Settings.",
                self._vault_guard_callout,
                word_wrap=True,
            ),
            1,
        )
        self._open_guard_btn = QPushButton("Open Guard Settings", self._vault_guard_callout)
        self._open_guard_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._open_guard_btn.clicked.connect(self.open_guard_settings_requested.emit)
        vg_lay.addWidget(self._open_guard_btn)
        v_lay.addWidget(self._vault_guard_callout)

        self._vault_table = QTableWidget(0, 5, vault_card)
        self._vault_table.setHorizontalHeaderLabels(
            ["Original Path", "Quarantined At", "Size & Integrity", "Content SHA-256", "Actions"]
        )
        self._vault_table.verticalHeader().setVisible(False)
        self._vault_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._vault_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._vault_table.setAlternatingRowColors(True)
        self._vault_table.setMinimumHeight(165)
        vhdr = self._vault_table.horizontalHeader()
        vhdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        vhdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        vhdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        vhdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        vhdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        self._vault_table.setColumnWidth(4, 276)
        v_lay.addWidget(self._vault_table)

        self._canvas_layout.addWidget(vault_card)
        self._canvas_layout.addStretch(1)

        self.set_display_mode(initial_mode)
        self._refresh_guard_and_icons()

    def _build_posture_tile(
        self,
        parent: QWidget,
        grid: QGridLayout,
        row: int,
        col: int,
        title: str,
    ) -> tuple[StatusBadge, Any]:
        tile, badge, detail = self._build_posture_tile_with_box(parent, grid, row, col, title)
        _ = tile
        return badge, detail

    def _build_posture_tile_with_box(
        self,
        parent: QWidget,
        grid: QGridLayout,
        row: int,
        col: int,
        title: str,
    ) -> tuple[QFrame, StatusBadge, Any]:
        tile = make_card(parent, role="inset")
        lay = QVBoxLayout(tile)
        lay.setContentsMargins(14, 12, 14, 12)
        lay.setSpacing(6)
        lay.addWidget(make_label(title, tile, role="section"))
        badge = StatusBadge("Checking…", tone="neutral", tokens=self._tokens, parent=tile)
        lay.addWidget(badge)
        detail = make_label("—", tile, role="secondary", word_wrap=True)
        lay.addWidget(detail)
        grid.addWidget(tile, row, col)
        return tile, badge, detail

    @property
    def is_quarantine_gated_by_lock_mode(self) -> bool:
        return self._lock_mode != "elevated_maintenance"

    @property
    def offline_toggle(self) -> ToggleSwitch:
        return self._offline_toggle

    @property
    def byor_input(self) -> QLineEdit:
        return self._byor_input

    @property
    def findings_table(self) -> QTableWidget:
        return self._findings_table

    @property
    def vault_table(self) -> QTableWidget:
        return self._vault_table

    @property
    def vault_guard_callout(self) -> QFrame:
        return self._vault_guard_callout

    @property
    def open_guard_settings_button(self) -> QPushButton:
        return self._open_guard_btn

    @property
    def update_rules_button(self) -> QPushButton:
        return self._update_rules_btn

    @property
    def scan_startup_button(self) -> QPushButton:
        return self._scan_startup_btn

    def set_display_mode(self, mode: DisplayMode) -> None:
        self._mode = mode
        self._adv_scan_box.setVisible(mode == "advanced")
        self._mac_tile_frame.setVisible(mode == "advanced")
        if self._last_posture_data is not None:
            self._render_security_posture(self._last_posture_data)

    def set_lock_mode(self, lock_mode: str) -> None:
        cleaned = lock_mode.strip().lower()
        if cleaned == self._lock_mode:
            return
        self._lock_mode = cleaned
        self._refresh_guard_and_icons()
        if self._last_scan is not None:
            self.apply_scan_report(self._last_scan)
        if self._last_vault is not None:
            self.apply_quarantine_list(self._last_vault)

    def set_busy(self, busy: bool, label: str = "") -> None:
        self._is_busy = busy
        for btn in (
            self._update_rules_btn,
            self._scan_startup_btn,
            self._scan_downloads_btn,
            self._scan_file_btn,
            self._scan_folder_btn,
            self._refresh_vault_btn,
        ):
            btn.setEnabled(not busy)
        if busy and label:
            self._scan_status_badge.set_badge(label, tone="warn")

    def set_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        m = tokens.page_margin_px
        self._canvas_layout.setContentsMargins(m, m, m, m)
        self._canvas_layout.setSpacing(tokens.section_gap_px)
        for badge in (
            self._error_badge,
            self._t1_summary_badge,
            self._av_badge,
            self._fw_badge,
            self._enc_badge,
            self._reb_badge,
            self._hyg_badge,
            self._mac_badge,
            self._rules_badge,
            self._scan_status_badge,
            self._vault_count_badge,
        ):
            badge.set_theme(tokens)
        self._offline_toggle.set_theme(tokens)
        self._refresh_guard_and_icons()
        if self._last_scan is not None:
            self.apply_scan_report(self._last_scan)
        if self._last_vault is not None:
            self.apply_quarantine_list(self._last_vault)

    def _refresh_guard_and_icons(self) -> None:
        t = self._tokens
        self._vault_guard_callout.setVisible(self.is_quarantine_gated_by_lock_mode)

        self._receipt_icon_lbl.setPixmap(load_svg_pixmap("check", t.ok_fg, size_px=20))
        self._t1_icon_lbl.setPixmap(load_svg_pixmap("protection", t.accent, size_px=20))
        self._t2_icon_lbl.setPixmap(load_svg_pixmap("scan", t.accent, size_px=20))
        self._t3_icon_lbl.setPixmap(load_svg_pixmap("lock_closed", t.accent, size_px=20))
        self._vg_icon_lbl.setPixmap(load_svg_pixmap("lock_closed", t.warn_fg, size_px=16))

        self._update_rules_btn.setIcon(load_svg_icon("refresh", t.ink_primary, size_px=15))
        self._scan_startup_btn.setIcon(load_svg_icon("scan", t.on_accent, size_px=15))
        self._scan_downloads_btn.setIcon(load_svg_icon("scan", t.ink_primary, size_px=15))
        self._scan_file_btn.setIcon(load_svg_icon("scan", t.ink_primary, size_px=15))
        self._scan_folder_btn.setIcon(load_svg_icon("folder", t.ink_primary, size_px=15))
        self._refresh_vault_btn.setIcon(load_svg_icon("refresh", t.ink_primary, size_px=15))
        self._open_guard_btn.setIcon(load_svg_icon("settings", t.ink_primary, size_px=15))

    def scan_explicit_path(self, target_path: str) -> None:
        """Programmatic / UI helper to trigger an explicit file or folder YARA-X scan."""
        cleaned = target_path.strip()
        if not cleaned:
            return
        self._trigger_scan(scope="explicit_paths", paths=[cleaned])

    def _trigger_scan(self, *, scope: str, paths: list[str] | None) -> None:
        if self._is_busy:
            return
        self._error_badge.setVisible(False)
        byor_raw = self._byor_input.text().strip() if self._mode == "advanced" else ""
        byor_val: str | None = byor_raw if byor_raw else None
        offline_val = self._offline_toggle.isChecked() if self._mode == "advanced" else False
        self.run_scan_requested.emit(scope, paths, byor_val, offline_val)

    def _on_update_rules_clicked(self) -> None:
        if self._is_busy:
            return
        self._error_badge.setVisible(False)
        self.update_rules_requested.emit()

    def _on_scan_file_dialog(self) -> None:
        chosen, _flt = QFileDialog.getOpenFileName(self, "Select File to Scan", str(Path.home()))
        if chosen:
            self.scan_explicit_path(chosen)

    def _on_scan_folder_dialog(self) -> None:
        chosen = QFileDialog.getExistingDirectory(self, "Select Folder to Scan", str(Path.home()))
        if chosen:
            self.scan_explicit_path(chosen)

    def _on_choose_byor_file(self) -> None:
        chosen, _flt = QFileDialog.getOpenFileName(
            self,
            "Select Custom YARA Rule File",
            str(Path.home()),
            "YARA Rules (*.yar *.yara)",
        )
        if chosen:
            self._byor_input.setText(chosen)

    def _on_choose_byor_dir(self) -> None:
        chosen = QFileDialog.getExistingDirectory(
            self, "Select Custom YARA Rules Directory", str(Path.home())
        )
        if chosen:
            self._byor_input.setText(chosen)

    def update_posture(self, posture: SystemPostureSnapshot) -> None:
        if posture.guard_status is not None:
            self.set_lock_mode(posture.guard_status.lock_mode)
        if posture.security_posture is not None:
            self._render_security_posture(posture.security_posture)
        if posture.rules_status is not None:
            self.apply_rules_status(posture.rules_status)
        if posture.quarantine_list is not None:
            self.apply_quarantine_list(posture.quarantine_list)

    def _render_security_posture(self, sp: SecurityPostureData) -> None:
        self._last_posture_data = sp
        notes = sp.availability_notes

        # Antivirus
        av = sp.antivirus
        av_tip = availability_tooltip_for(
            notes, ("antivirus", "defender"), "Unprivileged antivirus query unavailable."
        )
        if av.realtime_protection_enabled is True:
            self._av_badge.set_badge("Active", tone="ok")
        elif av.realtime_protection_enabled is False:
            self._av_badge.set_badge("Turned Off", tone="crit")
        else:
            self._av_badge.set_badge("Unavailable", tone="neutral", tooltip=av_tip)
        av_prov = av.provider or "OS Antivirus"
        sig_age = (
            f" \u2022 Definitions {av.signature_age_hours}h old"
            if av.signature_age_hours is not None
            else ""
        )
        self._av_detail.setText(f"{av_prov}{sig_age}")
        self._av_detail.setToolTip(av_tip if av.realtime_protection_enabled is None else "")

        # Firewall
        fw = sp.firewall
        fw_st = fw.status.strip().lower()
        fw_tip = availability_tooltip_for(
            notes, ("firewall",), "Unprivileged firewall query unavailable."
        )
        if fw_st == "enabled":
            self._fw_badge.set_badge("Enabled", tone="ok")
        elif fw_st == "partial":
            self._fw_badge.set_badge("Partially Enabled", tone="warn")
        elif fw_st == "disabled":
            self._fw_badge.set_badge("Disabled", tone="crit")
        else:
            self._fw_badge.set_badge("Unavailable", tone="neutral", tooltip=fw_tip)
        self._fw_detail.setText(fw.provider or "Host Firewall")

        # Disk Encryption
        enc = sp.disk_encryption
        enc_st = enc.status.strip().lower()
        enc_tip = availability_tooltip_for(
            notes, ("encryption", "bitlocker", "filevault", "luks"), "Unprivileged status note."
        )
        if enc_st == "enabled":
            self._enc_badge.set_badge("Encrypted", tone="ok")
        elif enc_st == "partial":
            self._enc_badge.set_badge("Partial", tone="warn")
        elif enc_st == "disabled":
            self._enc_badge.set_badge("Not Encrypted", tone="warn")
        else:
            self._enc_badge.set_badge("Unavailable", tone="neutral", tooltip=enc_tip)
        vols = ", ".join(enc.protected_volumes) if enc.protected_volumes else ""
        enc_prov = enc.provider or "Volume Encryption"
        self._enc_detail.setText(f"{enc_prov} ({vols})" if vols else enc_prov)

        # Reboot Pending
        reb = sp.reboot_pending
        if reb.reboot_required is True:
            reasons = ", ".join(reb.reasons) or "Pending OS update"
            self._reb_badge.set_badge("Restart Needed", tone="warn", tooltip=reasons)
            self._reb_detail.setText(reasons)
        elif reb.reboot_required is False:
            self._reb_badge.set_badge("Up to Date", tone="ok")
            self._reb_detail.setText("No pending security restart detected.")
        else:
            reb_tip = availability_tooltip_for(notes, ("reboot",), "Reboot indicator unavailable.")
            self._reb_badge.set_badge("Unavailable", tone="neutral", tooltip=reb_tip)
            self._reb_detail.setText("Unprivileged reboot check unavailable.")

        # Startup & Task Binary Hygiene
        hyg = sp.hygiene_summary
        if hyg.anomaly_count == 0:
            self._hyg_badge.set_badge("Clean", tone="ok")
            self._hyg_detail.setText(
                f"0 anomalies across {hyg.inspected_targets} startup/task binary target(s)."
            )
        else:
            self._hyg_badge.set_badge(f"{hyg.anomaly_count} Flag(s)", tone="warn")
            self._hyg_detail.setText(
                f"{hyg.anomaly_count} anomaly(s) across {hyg.inspected_targets} target(s)."
            )

        # OS Access Policy (Advanced tile)
        mac = sp.mac_enforcement
        if mac.framework or mac.mode:
            self._mac_badge.set_badge(mac.mode or "Active", tone="info")
            self._mac_detail.setText(mac.framework or "Mandatory Access Control")
        else:
            mac_tip = availability_tooltip_for(
                notes, ("mac", "sip", "selinux", "apparmor"), "Not applicable on this OS."
            )
            self._mac_badge.set_badge("OS Default", tone="neutral", tooltip=mac_tip)
            self._mac_detail.setText("Standard user-space isolation active.")

        # Overall Summary Badge (Honest Evidence-Based Status — ZERO Percentage Scores)
        if av.realtime_protection_enabled is False or fw_st == "disabled":
            self._t1_summary_badge.set_badge("Action Recommended", tone="crit")
        elif hyg.anomaly_count > 0 or reb.reboot_required is True:
            self._t1_summary_badge.set_badge("Review Flags", tone="warn")
        else:
            self._t1_summary_badge.set_badge("Defenses Verified", tone="ok")

        # Hygiene Candidates Table
        cands = sp.hygiene_candidates
        self._hygiene_table.setVisible(bool(cands))
        self._hygiene_table.setRowCount(len(cands))
        for idx, cand in enumerate(cands):
            self._hygiene_table.setRowHeight(idx, self._tokens.table_row_height_px)
            self._hygiene_table.setItem(
                idx, 0, QTableWidgetItem(f"{cand.origin_name} ({cand.origin_kind})")
            )
            p_item = QTableWidgetItem(cand.target_path)
            p_item.setToolTip(cand.target_path)
            self._hygiene_table.setItem(idx, 1, p_item)
            self._hygiene_table.setItem(idx, 2, QTableWidgetItem(", ".join(cand.anomalies)))

    def apply_rules_status(self, status: dict[str, Any]) -> None:
        self._last_rules_status = status
        installed = bool(status.get("installed"))
        rules_n = int(status.get("rules_loaded") or 0)
        iocs_n = int(status.get("ioc_hashes_loaded") or 0)
        yara_ver = str(status.get("yara_x_version") or "")
        pack_sha = str(status.get("rule_pack_sha256") or "")
        manifest = status.get("manifest") if isinstance(status.get("manifest"), dict) else {}
        tag = manifest.get("release_tag") if isinstance(manifest, dict) else None

        if installed:
            tag_txt = f" ({tag})" if tag else ""
            tip = (
                f"Rules directory: {status.get('rules_dir')}\n"
                f"YARA-X engine: {yara_ver}\n"
                f"Pack SHA-256: {pack_sha or 'N/A'}"
            )
            self._rules_badge.set_badge(
                f"Rules Ready{tag_txt}: {rules_n} YARA + {iocs_n} IOCs",
                tone="ok",
                tooltip=tip,
            )
        else:
            self._rules_badge.set_badge(
                "Managed Rules: Not Cached Yet",
                tone="warn",
                tooltip=(
                    "Click 'Update Rules' or provide a custom --byor rule file in Advanced Mode."
                ),
            )

    def apply_rules_update_receipt(self, receipt: dict[str, Any]) -> None:
        tag = str(receipt.get("release_tag") or "latest")
        rules_n = int(receipt.get("rules_loaded") or 0)
        iocs_n = int(receipt.get("ioc_hashes_loaded") or 0)
        self._receipt_lbl.setText(
            f"Updated & verified curated rules pack ({tag}): {rules_n} YARA rule(s) and "
            f"{iocs_n} SHA-256 indicator(s) active."
        )
        self._receipt_banner.setVisible(True)

    def apply_scan_report(self, report: SecurityScanData) -> None:
        self._last_scan = report
        self._error_badge.setVisible(False)
        if report.finding_count == 0:
            self._scan_status_badge.set_badge(
                f"Clean — 0 matches across {report.files_scanned:,} scanned file(s)",
                tone="ok",
            )
        else:
            self._scan_status_badge.set_badge(
                f"{report.finding_count} finding(s) in {report.files_scanned:,} scanned file(s)",
                tone="crit",
            )

        gated = self.is_quarantine_gated_by_lock_mode
        t = self._tokens

        self._findings_table.setRowCount(len(report.findings))
        for idx, fnd in enumerate(report.findings):
            self._findings_table.setRowHeight(idx, t.table_row_height_px)
            rule_names = [r.identifier for r in fnd.matched_rules]
            ioc_labels = [f"IOC:{i.label or i.sha256[:12]}" for i in fnd.matched_iocs]
            indicators = ", ".join([*rule_names, *ioc_labels]) or fnd.finding_id

            ind_item = QTableWidgetItem(indicators)
            ind_item.setToolTip(f"Finding ID: {fnd.finding_id}")

            path_item = QTableWidgetItem(fnd.path)
            path_item.setToolTip(fnd.path)

            sz_item = QTableWidgetItem(format_bytes(fnd.file_size_bytes))
            sz_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            sha_item = QTableWidgetItem(f"{fnd.content_sha256[:16]}…")
            sha_item.setToolTip(fnd.content_sha256)

            self._findings_table.setItem(idx, 0, ind_item)
            self._findings_table.setItem(idx, 1, path_item)
            self._findings_table.setItem(idx, 2, sz_item)
            self._findings_table.setItem(idx, 3, sha_item)

            wrap = QWidget(self._findings_table)
            w_lay = QHBoxLayout(wrap)
            w_lay.setContentsMargins(4, 2, 4, 2)
            q_btn = QPushButton(
                "Locked — Guard Settings" if gated else "Quarantine…",
                wrap,
            )
            q_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            if gated:
                q_btn.setProperty("btnRole", "gatedLock")
                q_btn.setIcon(load_svg_icon("lock_closed", t.warn_fg, size_px=14))
                q_btn.setToolTip(
                    "Quarantine requires Elevated Maintenance in App Settings. Click to open."
                )
                q_btn.clicked.connect(self.open_guard_settings_requested.emit)
            else:
                q_btn.setProperty("btnRole", "primary")
                q_btn.setIcon(load_svg_icon("protection", t.on_accent, size_px=14))
                q_btn.clicked.connect(
                    lambda _c=False, p=fnd.path, fid=fnd.finding_id, sha=fnd.content_sha256: (
                        self.preview_quarantine_requested.emit("quarantine", p, fid, sha, None)
                    )
                )
            repolish_widget(q_btn)
            w_lay.addWidget(q_btn)
            self._findings_table.setCellWidget(idx, 4, wrap)

    def apply_quarantine_list(self, qlist: QuarantineListData) -> None:
        self._last_vault = qlist
        self._vault_count_badge.set_badge(
            f"{qlist.total_items} item(s)",
            tone="warn" if qlist.total_items > 0 else "ok",
            tooltip=f"Vault folder: {qlist.quarantine_dir}",
        )

        gated = self.is_quarantine_gated_by_lock_mode
        t = self._tokens

        self._vault_table.setRowCount(len(qlist.items))
        for idx, item in enumerate(qlist.items):
            self._vault_table.setRowHeight(idx, t.table_row_height_px)

            orig_cell = QTableWidgetItem(item.original_path)
            orig_cell.setToolTip(f"Vault ID: {item.quarantine_id}\nContainer: {item.vault_path}")

            ts_cell = QTableWidgetItem(_format_utc_ms(item.quarantined_epoch_ms))

            integrity = (
                "HMAC & SHA-256 Valid"
                if (item.hmac_valid and item.payload_valid)
                else f"Corrupt ({item.corrupt_reason or 'integrity check failed'})"
            )
            sz_cell = QTableWidgetItem(f"{format_bytes(item.file_size_bytes)} \u2022 {integrity}")

            sha_cell = QTableWidgetItem(f"{item.content_sha256[:16]}…")
            sha_cell.setToolTip(item.content_sha256)

            self._vault_table.setItem(idx, 0, orig_cell)
            self._vault_table.setItem(idx, 1, ts_cell)
            self._vault_table.setItem(idx, 2, sz_cell)
            self._vault_table.setItem(idx, 3, sha_cell)

            wrap = QWidget(self._vault_table)
            a_lay = QHBoxLayout(wrap)
            a_lay.setContentsMargins(4, 2, 4, 2)
            a_lay.setSpacing(6)

            res_btn = QPushButton("Restore…", wrap)
            res_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            del_btn = QPushButton("Delete Permanently…", wrap)
            del_btn.setCursor(Qt.CursorShape.PointingHandCursor)

            if gated:
                for b in (res_btn, del_btn):
                    b.setProperty("btnRole", "gatedLock")
                    b.setIcon(load_svg_icon("lock_closed", t.warn_fg, size_px=14))
                    b.setToolTip(
                        "Requires Session Guard LockMode: Elevated Maintenance. "
                        "Click to open App Settings."
                    )
                    b.clicked.connect(self.open_guard_settings_requested.emit)
                    repolish_widget(b)
            else:
                res_btn.setIcon(load_svg_icon("restore", t.ink_primary, size_px=14))
                res_btn.clicked.connect(
                    lambda _c=False, qid=item.quarantine_id: self.preview_quarantine_requested.emit(
                        "restore", None, None, None, qid
                    )
                )
                del_btn.setProperty("btnRole", "dangerGhost")
                del_btn.setIcon(load_svg_icon("trash", t.crit_fg, size_px=14))
                del_btn.clicked.connect(
                    lambda _c=False, qid=item.quarantine_id: self.preview_quarantine_requested.emit(
                        "purge", None, None, None, qid
                    )
                )
                repolish_widget(res_btn)
                repolish_widget(del_btn)

            a_lay.addWidget(res_btn)
            a_lay.addWidget(del_btn)
            self._vault_table.setCellWidget(idx, 4, wrap)

    def apply_quarantine_completed(self, data: QuarantineApplyData) -> None:
        self._error_badge.setVisible(False)
        act = data.action.strip().lower()
        if act == "quarantine":
            verb = "Quarantined into .sdq vault"
        elif act == "restore":
            verb = "Restored from .sdq vault"
        else:
            verb = "Permanently deleted from vault"
        self._receipt_lbl.setText(
            f"{verb}: {data.original_path} ({format_bytes(data.file_size_bytes)}) \u2022 "
            f"Audit #{data.audit_sequence}"
        )
        self._receipt_banner.setVisible(True)

    def show_workflow_error(self, message: str) -> None:
        self._error_badge.set_badge(message, tone="crit", tooltip=message)
        self._error_badge.setVisible(True)

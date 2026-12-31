"""Interactive `Clean Up` view: temp/cache cleanup & Advanced marker-verified dev bloat cleanup."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFileDialog,
    QFrame,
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

from sysdoc.gui.bridge import SystemPostureSnapshot, TempJunkAnalysisSummary
from sysdoc.gui.icons import load_svg_icon, load_svg_pixmap
from sysdoc.gui.settings import DisplayMode
from sysdoc.gui.theme import ThemeTokens
from sysdoc.gui.views._helpers import format_bytes, make_card, make_label, repolish_widget
from sysdoc.gui.widgets import SegmentedToggle, StatusBadge, ToggleSwitch
from sysdoc.protocol import CleanRootEntryData, StorageAnalyzeData, StorageApplyData

_DEV_PROFILE_NOTES: dict[str, str] = {
    "dev-all": (
        "Scans the chosen workspace for verified Rust (target/), Python (.venv, __pycache__, "
        ".pytest_cache, .ruff_cache, .mypy_cache), and Node (node_modules/) build artifacts."
    ),
    "dev-rust": (
        "Matches Cargo target/ directories ONLY when verified adjacent to a Cargo.toml marker."
    ),
    "dev-python": (
        "Matches virtual environments (verified via pyvenv.cfg) and Python bytecode/tool caches."
    ),
    "dev-node": (
        "Matches node_modules/ trees ONLY when verified adjacent to a package.json marker."
    ),
    "dev-caches": (
        "Inspects allowlisted global user package caches (pip, cargo, npm) — no workspace folder "
        "required."
    ),
}

_CATEGORY_FRIENDLY_LABELS: dict[str, str] = {
    "user_temp": "Temporary Files",
    "user_cache": "Application Caches",
    "custom_clean_root": "Custom Clean Roots",
}


class CleanUpView(QWidget):
    """Everyday temp/cache cleaner + Advanced workspace bloat cleaner with Two-Axis Guard gating."""

    analyze_temp_requested = Signal()
    analyze_bloat_requested = Signal(str, object)  # (profile, workspace_path_or_none)
    preview_cleanup_requested = Signal(object, int, object, object)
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

        self._last_temp_summary: TempJunkAnalysisSummary | None = None
        self._last_bloat_report: StorageAnalyzeData | None = None
        self._last_apply: StorageApplyData | None = None
        self._category_toggles: dict[str, ToggleSwitch] = {}
        self._active_profile = "dev-all"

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

        # Guard Read-Only Callout Banner (shown only when session LockMode == "locked")
        self._guard_callout = make_card(canvas, role="guardCallout")
        g_lay = QHBoxLayout(self._guard_callout)
        g_lay.setContentsMargins(pad, 12, pad, 12)
        g_lay.setSpacing(12)
        self._guard_icon_lbl = make_label("", self._guard_callout)
        self._guard_icon_lbl.setFixedSize(20, 20)
        g_lay.addWidget(self._guard_icon_lbl)
        self._guard_msg_lbl = make_label(
            "Session Guard is currently Locked (Read-Only). You can scan freely; switch Session "
            "Guard LockMode to Standard in App Settings to enable file cleanup.",
            self._guard_callout,
            word_wrap=True,
        )
        g_lay.addWidget(self._guard_msg_lbl, 1)
        self._open_guard_btn = QPushButton("Open Guard Settings", self._guard_callout)
        self._open_guard_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._open_guard_btn.clicked.connect(self.open_guard_settings_requested.emit)
        g_lay.addWidget(self._open_guard_btn)
        self._guard_callout.setVisible(False)
        self._canvas_layout.addWidget(self._guard_callout)

        # Verified Completion Receipt Banner (shown after storage.apply)
        self._receipt_banner = make_card(canvas, role="successBanner")
        r_lay = QHBoxLayout(self._receipt_banner)
        r_lay.setContentsMargins(pad, 12, pad, 12)
        r_lay.setSpacing(12)
        self._receipt_icon_lbl = make_label("", self._receipt_banner)
        self._receipt_icon_lbl.setFixedSize(22, 22)
        r_lay.addWidget(self._receipt_icon_lbl)
        self._receipt_lbl = make_label("", self._receipt_banner, word_wrap=True)
        r_lay.addWidget(self._receipt_lbl, 1)
        dismiss_btn = QPushButton("Dismiss", self._receipt_banner)
        dismiss_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        dismiss_btn.clicked.connect(lambda: self._receipt_banner.setVisible(False))
        r_lay.addWidget(dismiss_btn)
        self._receipt_banner.setVisible(False)
        self._canvas_layout.addWidget(self._receipt_banner)

        # Workflow Error Badge
        self._error_badge = StatusBadge("", tone="crit", tokens=tokens, parent=canvas)
        self._error_badge.setVisible(False)
        self._canvas_layout.addWidget(self._error_badge)

        # 1. Everyday Temporary & Cache Junk Cleanup Card
        temp_card = make_card(canvas)
        t_lay = QVBoxLayout(temp_card)
        t_lay.setContentsMargins(pad, pad, pad, pad)
        t_lay.setSpacing(12)

        t_hdr = QHBoxLayout()
        t_hdr.setSpacing(10)
        self._temp_icon_lbl = make_label("", temp_card)
        self._temp_icon_lbl.setFixedSize(22, 22)
        t_hdr.addWidget(self._temp_icon_lbl)
        t_hdr.addWidget(make_label("Temporary & Cache Files", temp_card, role="section"))
        t_hdr.addStretch(1)
        self._temp_status_badge = StatusBadge(
            "Not scanned yet", tone="info", tokens=tokens, parent=temp_card
        )
        t_hdr.addWidget(self._temp_status_badge)
        t_lay.addLayout(t_hdr)

        t_lay.addWidget(
            make_label(
                "Scans allowlisted temporary and application cache folders while protecting your "
                "Documents, Desktop, SSH keys, .git repositories, and custom deny zones.",
                temp_card,
                role="secondary",
                word_wrap=True,
            )
        )

        # Category Cards Container
        self._cats_wrap = QWidget(temp_card)
        self._cats_layout = QHBoxLayout(self._cats_wrap)
        self._cats_layout.setContentsMargins(0, 0, 0, 0)
        self._cats_layout.setSpacing(12)
        t_lay.addWidget(self._cats_wrap)
        self._populate_default_category_cards([])

        # Temp Controls Row
        t_ctrl = QHBoxLayout()
        t_ctrl.setSpacing(10)

        t_ctrl.addWidget(make_label("Safety Age Filter:", temp_card, role="secondary"))
        self._age_combo = QComboBox(temp_card)
        for label, secs in (
            ("Older than 1 hour (Recommended)", 3600),
            ("Older than 24 hours", 86_400),
            ("All eligible items (0s)", 0),
        ):
            self._age_combo.addItem(label, secs)
        t_ctrl.addWidget(self._age_combo)

        t_ctrl.addStretch(1)

        self._scan_temp_btn = QPushButton("Scan for Temporary Junk", temp_card)
        self._scan_temp_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._scan_temp_btn.clicked.connect(self._on_scan_temp_clicked)
        t_ctrl.addWidget(self._scan_temp_btn)

        self._clean_temp_btn = QPushButton("Review && Clean…", temp_card)
        self._clean_temp_btn.setProperty("btnRole", "primary")
        self._clean_temp_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._clean_temp_btn.clicked.connect(self._on_clean_temp_clicked)
        t_ctrl.addWidget(self._clean_temp_btn)
        t_lay.addLayout(t_ctrl)

        self._canvas_layout.addWidget(temp_card)

        # 2. Advanced Developer Bloat Cleanup Card (Visible only in Advanced Mode)
        self._bloat_card = make_card(canvas)
        b_lay = QVBoxLayout(self._bloat_card)
        b_lay.setContentsMargins(pad, pad, pad, pad)
        b_lay.setSpacing(12)

        b_hdr = QHBoxLayout()
        b_hdr.setSpacing(10)
        self._bloat_icon_lbl = make_label("", self._bloat_card)
        self._bloat_icon_lbl.setFixedSize(22, 22)
        b_hdr.addWidget(self._bloat_icon_lbl)
        b_hdr.addWidget(
            make_label("Developer Build & Cache Bloat Cleanup", self._bloat_card, role="section")
        )
        b_hdr.addStretch(1)
        self._bloat_status_badge = StatusBadge(
            "Select workspace", tone="neutral", tokens=tokens, parent=self._bloat_card
        )
        b_hdr.addWidget(self._bloat_status_badge)
        b_lay.addLayout(b_hdr)

        self._profile_toggle = SegmentedToggle(
            [
                ("dev-all", "All Stacks"),
                ("dev-rust", "Rust"),
                ("dev-python", "Python"),
                ("dev-node", "Node.js"),
                ("dev-caches", "Global Caches"),
            ],
            initial_value="dev-all",
            tokens=tokens,
            parent=self._bloat_card,
        )
        self._profile_toggle.value_changed.connect(self._on_profile_changed)
        b_lay.addWidget(self._profile_toggle)

        self._profile_note_lbl = make_label(
            _DEV_PROFILE_NOTES["dev-all"],
            self._bloat_card,
            role="secondary",
            word_wrap=True,
        )
        b_lay.addWidget(self._profile_note_lbl)

        ws_row = QHBoxLayout()
        ws_row.setSpacing(10)
        self._ws_input = QLineEdit(self._bloat_card)
        self._ws_input.setPlaceholderText("Select developer workspace directory…")
        self._ws_input.returnPressed.connect(self._on_analyze_bloat_clicked)
        ws_row.addWidget(self._ws_input, 2)

        self._choose_ws_btn = QPushButton("Choose Workspace…", self._bloat_card)
        self._choose_ws_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._choose_ws_btn.clicked.connect(self._on_choose_workspace)
        ws_row.addWidget(self._choose_ws_btn)

        self._analyze_bloat_btn = QPushButton("Analyze Bloat", self._bloat_card)
        self._analyze_bloat_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._analyze_bloat_btn.clicked.connect(self._on_analyze_bloat_clicked)
        ws_row.addWidget(self._analyze_bloat_btn)

        self._clean_bloat_btn = QPushButton("Review && Clean Bloat…", self._bloat_card)
        self._clean_bloat_btn.setProperty("btnRole", "primary")
        self._clean_bloat_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._clean_bloat_btn.clicked.connect(self._on_clean_bloat_clicked)
        ws_row.addWidget(self._clean_bloat_btn)
        b_lay.addLayout(ws_row)

        self._bloat_table = QTableWidget(0, 4, self._bloat_card)
        self._bloat_table.setHorizontalHeaderLabels(
            ["Artifact Directory", "Kind", "Safety Marker", "Size"]
        )
        self._bloat_table.verticalHeader().setVisible(False)
        self._bloat_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._bloat_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._bloat_table.setAlternatingRowColors(True)
        self._bloat_table.setMinimumHeight(185)
        bhdr = self._bloat_table.horizontalHeader()
        bhdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        bhdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        bhdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        bhdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        b_lay.addWidget(self._bloat_table)

        self._canvas_layout.addWidget(self._bloat_card)
        self._canvas_layout.addStretch(1)

        self.set_display_mode(initial_mode)
        self._refresh_guard_and_icons()

    @property
    def age_combo(self) -> QComboBox:
        return self._age_combo

    @property
    def scan_temp_button(self) -> QPushButton:
        return self._scan_temp_btn

    @property
    def clean_temp_button(self) -> QPushButton:
        return self._clean_temp_btn

    @property
    def workspace_input(self) -> QLineEdit:
        return self._ws_input

    @property
    def profile_toggle(self) -> SegmentedToggle:
        return self._profile_toggle

    @property
    def analyze_bloat_button(self) -> QPushButton:
        return self._analyze_bloat_btn

    @property
    def clean_bloat_button(self) -> QPushButton:
        return self._clean_bloat_btn

    @property
    def open_guard_settings_button(self) -> QPushButton:
        return self._open_guard_btn

    @property
    def guard_callout_frame(self) -> QFrame:
        return self._guard_callout

    @property
    def receipt_banner(self) -> QFrame:
        return self._receipt_banner

    @property
    def dev_bloat_card(self) -> QFrame:
        return self._bloat_card

    @property
    def bloat_table(self) -> QTableWidget:
        return self._bloat_table

    @property
    def is_clean_gated_by_lock_mode(self) -> bool:
        return self._lock_mode == "locked"

    def set_display_mode(self, mode: DisplayMode) -> None:
        self._mode = mode
        self._bloat_card.setVisible(mode == "advanced")
        if self._last_apply is not None:
            self._update_receipt_text(self._last_apply)

    def set_lock_mode(self, lock_mode: str) -> None:
        self._lock_mode = lock_mode.strip().lower()
        self._refresh_guard_and_icons()

    def set_busy(self, busy: bool, label: str = "") -> None:
        self._is_busy = busy
        self._scan_temp_btn.setEnabled(not busy)
        self._analyze_bloat_btn.setEnabled(not busy)
        self._choose_ws_btn.setEnabled(not busy and self._active_profile != "dev-caches")
        # Keep padlocked buttons clickable when gated so users can still jump to Guard Settings
        if not self.is_clean_gated_by_lock_mode:
            self._clean_temp_btn.setEnabled(not busy)
            self._clean_bloat_btn.setEnabled(not busy)
        else:
            self._clean_temp_btn.setEnabled(True)
            self._clean_bloat_btn.setEnabled(True)

        if busy and label:
            self._temp_status_badge.set_badge(label, tone="warn")

    def set_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        m = tokens.page_margin_px
        self._canvas_layout.setContentsMargins(m, m, m, m)
        self._canvas_layout.setSpacing(tokens.section_gap_px)
        self._profile_toggle.set_theme(tokens)
        for badge in (self._error_badge, self._temp_status_badge, self._bloat_status_badge):
            badge.set_theme(tokens)
        for tog in self._category_toggles.values():
            tog.set_theme(tokens)
        self._refresh_guard_and_icons()

    def _refresh_guard_and_icons(self) -> None:
        t = self._tokens
        gated = self.is_clean_gated_by_lock_mode
        self._guard_callout.setVisible(gated)

        self._guard_icon_lbl.setPixmap(load_svg_pixmap("lock_closed", t.warn_fg, size_px=18))
        self._receipt_icon_lbl.setPixmap(load_svg_pixmap("check", t.ok_fg, size_px=20))
        self._temp_icon_lbl.setPixmap(load_svg_pixmap("clean_up", t.accent, size_px=20))
        self._bloat_icon_lbl.setPixmap(load_svg_pixmap("software_stacks", t.accent, size_px=20))

        self._open_guard_btn.setIcon(load_svg_icon("settings", t.ink_primary, size_px=15))
        self._scan_temp_btn.setIcon(load_svg_icon("scan", t.ink_primary, size_px=16))
        self._choose_ws_btn.setIcon(load_svg_icon("folder", t.ink_primary, size_px=16))
        self._analyze_bloat_btn.setIcon(load_svg_icon("scan", t.ink_primary, size_px=16))

        for btn, unlocked_label in (
            (self._clean_temp_btn, "Review && Clean…"),
            (self._clean_bloat_btn, "Review && Clean Bloat…"),
        ):
            if gated:
                btn.setProperty("btnRole", "gatedLock")
                btn.setText("Locked — Open Guard Settings")
                btn.setIcon(load_svg_icon("lock_closed", t.warn_fg, size_px=16))
                btn.setToolTip(
                    "Session Guard is Locked (Read-Only). Click to open App Settings -> "
                    "Session Guard LockMode."
                )
            else:
                btn.setProperty("btnRole", "primary")
                btn.setText(unlocked_label)
                btn.setIcon(load_svg_icon("clean_up", t.on_accent, size_px=16))
                btn.setToolTip("Preview exact target files and confirm cleanup.")
            repolish_widget(btn)

    def _clear_cats_layout(self) -> None:
        while self._cats_layout.count():
            item = self._cats_layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()
        self._category_toggles.clear()

    def _populate_default_category_cards(self, roots: list[CleanRootEntryData]) -> None:
        if self._last_temp_summary is not None:
            return
        self._clear_cats_layout()
        grouped: dict[str, list[str]] = {}
        for r in roots:
            grouped.setdefault(r.category, []).append(r.path)
        if not grouped:
            grouped = {"user_temp": [], "user_cache": []}

        for cat_key, paths in grouped.items():
            card = QFrame(self._cats_wrap)
            card.setProperty("cardRole", "inset")
            lay = QVBoxLayout(card)
            lay.setContentsMargins(14, 12, 14, 12)
            lay.setSpacing(6)
            label = _CATEGORY_FRIENDLY_LABELS.get(cat_key, cat_key.replace("_", " ").title())
            tog = ToggleSwitch(label, checked=True, tokens=self._tokens, parent=card)
            self._category_toggles[cat_key] = tog
            lay.addWidget(tog)
            sub = (
                f"{len(paths)} allowlisted folder(s) — click Scan to inspect size"
                if paths
                else "Allowlisted clean root — click Scan to inspect size"
            )
            sub_lbl = make_label(sub, card, role="secondary", word_wrap=True)
            if paths:
                sub_lbl.setToolTip("\n".join(paths))
            lay.addWidget(sub_lbl)
            self._cats_layout.addWidget(card, 1)

    def update_posture(self, posture: SystemPostureSnapshot) -> None:
        if posture.guard_status is not None:
            self.set_lock_mode(posture.guard_status.lock_mode)
            if self._last_temp_summary is None:
                self._populate_default_category_cards(posture.guard_status.allowlisted_clean_roots)

    def apply_temp_analysis(self, summary: TempJunkAnalysisSummary) -> None:
        self._last_temp_summary = summary
        self._error_badge.setVisible(False)

        prev_checked = {k: tog.isChecked() for k, tog in self._category_toggles.items()}
        self._clear_cats_layout()

        for cat in summary.categories:
            card = QFrame(self._cats_wrap)
            card.setProperty("cardRole", "inset")
            lay = QVBoxLayout(card)
            lay.setContentsMargins(14, 12, 14, 12)
            lay.setSpacing(6)
            tog = ToggleSwitch(
                cat.label,
                checked=prev_checked.get(cat.category, True),
                tokens=self._tokens,
                parent=card,
            )
            self._category_toggles[cat.category] = tog
            lay.addWidget(tog)

            val_lbl = make_label(format_bytes(cat.total_bytes), card, role="title")
            meta_lbl = make_label(
                f"{cat.total_files:,} file(s) across {len(cat.roots)} folder(s)",
                card,
                role="secondary",
            )
            if cat.roots:
                card.setToolTip("\n".join(cat.roots))
            lay.addWidget(val_lbl)
            lay.addWidget(meta_lbl)
            self._cats_layout.addWidget(card, 1)

        self._temp_status_badge.set_badge(
            f"Discovered {format_bytes(summary.total_bytes)} ({summary.total_files:,} files)",
            tone="ok" if summary.total_files == 0 else "info",
        )

    def apply_bloat_analysis(self, report: StorageAnalyzeData) -> None:
        self._last_bloat_report = report
        self._error_badge.setVisible(False)
        arts = report.matched_artifacts
        total_b = sum(a.size_bytes for a in arts)

        self._bloat_status_badge.set_badge(
            f"{len(arts)} artifact(s) \u2022 {format_bytes(total_b)}",
            tone="info" if arts else "ok",
        )

        self._bloat_table.setRowCount(len(arts))
        for idx, art in enumerate(arts):
            self._bloat_table.setRowHeight(idx, self._tokens.table_row_height_px)
            p_cell = QTableWidgetItem(art.path)
            p_cell.setToolTip(art.path)
            k_cell = QTableWidgetItem(f"{art.category} ({art.artifact_kind})")
            m_cell = QTableWidgetItem(art.verification_marker or "Allowlisted Cache")
            s_cell = QTableWidgetItem(f"{format_bytes(art.size_bytes)} ({art.file_count:,} files)")
            s_cell.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self._bloat_table.setItem(idx, 0, p_cell)
            self._bloat_table.setItem(idx, 1, k_cell)
            self._bloat_table.setItem(idx, 2, m_cell)
            self._bloat_table.setItem(idx, 3, s_cell)

    def apply_cleanup_completed(self, data: StorageApplyData) -> None:
        self._last_apply = data
        self._error_badge.setVisible(False)
        self._update_receipt_text(data)
        self._receipt_banner.setVisible(True)
        self._temp_status_badge.set_badge(
            f"Cleaned {format_bytes(data.bytes_reclaimed)}",
            tone="ok",
        )

    def _update_receipt_text(self, data: StorageApplyData) -> None:
        reclaimed = format_bytes(data.bytes_reclaimed)
        if self._mode == "simple":
            self._receipt_lbl.setText(
                f"Cleanup complete: reclaimed {reclaimed} across {data.targets_deleted} item(s) "
                f"({data.targets_skipped} skipped for safety). Recorded in tamper-evident "
                f"audit log (#{data.audit_sequence})."
            )
        else:
            verified_str = "Verified" if data.post_check_verified else "Partial"
            self._receipt_lbl.setText(
                f"Cleanup verified: reclaimed {reclaimed} ({data.targets_deleted}/"
                f"{data.targets_attempted} deleted, {data.targets_skipped} skipped) \u2022 "
                f"Post-check: {verified_str} \u2022 Audit #{data.audit_sequence} "
                f"({data.audit_entry_hash[:12]}…)"
            )

    def show_workflow_error(self, message: str) -> None:
        self._error_badge.set_badge(message, tone="crit", tooltip=message)
        self._error_badge.setVisible(True)

    def _on_scan_temp_clicked(self) -> None:
        if self._is_busy:
            return
        self._error_badge.setVisible(False)
        self.analyze_temp_requested.emit()

    def _on_clean_temp_clicked(self) -> None:
        if self.is_clean_gated_by_lock_mode:
            self.open_guard_settings_requested.emit()
            return
        if self._is_busy:
            return
        self._error_badge.setVisible(False)
        selected_cats = [k for k, tog in self._category_toggles.items() if tog.isChecked()]
        if self._category_toggles and not selected_cats:
            self.show_workflow_error("Enable at least one category before reviewing cleanup.")
            return
        min_age = int(self._age_combo.currentData() or 0)
        self.preview_cleanup_requested.emit(selected_cats or None, min_age, None, None)

    def _on_profile_changed(self, profile: str) -> None:
        self._active_profile = profile
        self._profile_note_lbl.setText(_DEV_PROFILE_NOTES.get(profile, ""))
        needs_ws = profile != "dev-caches"
        self._ws_input.setEnabled(needs_ws)
        self._choose_ws_btn.setEnabled(needs_ws and not self._is_busy)
        if not needs_ws:
            self._ws_input.setPlaceholderText(
                "Global package caches selected — workspace folder not required."
            )
        else:
            self._ws_input.setPlaceholderText("Select developer workspace directory…")

    def _on_choose_workspace(self) -> None:
        start_dir = self._ws_input.text().strip() or str(Path.home())
        chosen = QFileDialog.getExistingDirectory(
            self, "Select Developer Workspace Root", start_dir
        )
        if chosen:
            self._ws_input.setText(chosen)

    def _resolve_workspace_or_error(self) -> tuple[bool, str | None]:
        if self._active_profile == "dev-caches":
            return (True, None)
        ws = self._ws_input.text().strip()
        if not ws:
            self.show_workflow_error(
                f"Choose a workspace folder before running profile '{self._active_profile}'."
            )
            return (False, None)
        return (True, ws)

    def _on_analyze_bloat_clicked(self) -> None:
        if self._is_busy:
            return
        ok, ws_path = self._resolve_workspace_or_error()
        if not ok:
            return
        self._error_badge.setVisible(False)
        self.analyze_bloat_requested.emit(self._active_profile, ws_path)

    def _on_clean_bloat_clicked(self) -> None:
        if self.is_clean_gated_by_lock_mode:
            self.open_guard_settings_requested.emit()
            return
        if self._is_busy:
            return
        ok, ws_path = self._resolve_workspace_or_error()
        if not ok:
            return
        self._error_badge.setVisible(False)
        self.preview_cleanup_requested.emit(None, 0, self._active_profile, ws_path)

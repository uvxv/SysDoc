"""Interactive `Storage Explorer` view: volumes, `storage.tree`, size bars & SHA-256 duplicates."""

from __future__ import annotations

import os
from pathlib import Path

from PySide6.QtCore import Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices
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
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sysdoc.fs_output import is_symlink_or_reparse_point
from sysdoc.gui.bridge import LiveTickSnapshot
from sysdoc.gui.icons import load_svg_icon, load_svg_pixmap
from sysdoc.gui.settings import DisplayMode
from sysdoc.gui.theme import ThemeTokens
from sysdoc.gui.views._helpers import format_bytes, make_card, make_label, repolish_widget
from sysdoc.gui.widgets import ProgressBarPill, StatusBadge, ToggleSwitch
from sysdoc.protocol import DiskSummary, StorageTreeData


def resolve_safe_open_folder(raw_path: str) -> Path | None:
    """Resolve an existing non-symlink directory to open safely in the OS file manager."""
    cleaned = raw_path.strip()
    if not cleaned or "\x00" in cleaned:
        return None
    candidate = Path(os.path.abspath(cleaned))
    if os.path.lexists(candidate) and is_symlink_or_reparse_point(candidate):
        return None
    folder = candidate if candidate.is_dir() else candidate.parent
    if not folder.is_dir() or is_symlink_or_reparse_point(folder):
        return None
    return folder


def open_path_in_file_manager(raw_path: str) -> bool:
    """Open the verified parent/target directory in the native desktop file manager."""
    folder = resolve_safe_open_folder(raw_path)
    if folder is None:
        return False
    return bool(QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder))))


class StorageExplorerView(QWidget):
    """Interactive disk volume picker, directory tree space analyzer, and duplicate finder."""

    scan_tree_requested = Signal(object, int, bool)  # (path_or_none, max_depth, find_duplicates)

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
        self._is_busy = False
        self._last_disks_key: tuple[tuple[str, int, int], ...] = ()
        self._last_tree: StorageTreeData | None = None
        self._volume_buttons: dict[str, QPushButton] = {}
        self._volume_pills: list[ProgressBarPill] = []
        self._share_pills: list[ProgressBarPill] = []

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

        # 1. Mounted Volumes & Target Folder Controls Card
        ctrl_card = make_card(canvas)
        c_lay = QVBoxLayout(ctrl_card)
        c_lay.setContentsMargins(pad, pad, pad, pad)
        c_lay.setSpacing(12)

        hdr_row = QHBoxLayout()
        hdr_row.setSpacing(10)
        self._hdr_icon_lbl = make_label("", ctrl_card)
        self._hdr_icon_lbl.setFixedSize(22, 22)
        hdr_row.addWidget(self._hdr_icon_lbl)
        hdr_row.addWidget(
            make_label("Mounted Volumes & Folder Space Scanner", ctrl_card, role="section")
        )
        hdr_row.addStretch(1)
        self._status_badge = StatusBadge(
            "Ready to scan", tone="info", tokens=tokens, parent=ctrl_card
        )
        hdr_row.addWidget(self._status_badge)
        c_lay.addLayout(hdr_row)

        c_lay.addWidget(
            make_label(
                "Click a mounted volume below or choose any folder to map largest directories, "
                "heaviest files, and byte-identical SHA-256 duplicates.",
                ctrl_card,
                role="secondary",
                word_wrap=True,
            )
        )

        self._volumes_wrap = QWidget(ctrl_card)
        self._volumes_layout = QHBoxLayout(self._volumes_wrap)
        self._volumes_layout.setContentsMargins(0, 0, 0, 0)
        self._volumes_layout.setSpacing(10)
        self._volumes_placeholder = make_label(
            "Waiting for live mounted volume telemetry…",
            self._volumes_wrap,
            role="muted",
        )
        self._volumes_layout.addWidget(self._volumes_placeholder)
        self._volumes_layout.addStretch(1)
        c_lay.addWidget(self._volumes_wrap)

        picker_row = QHBoxLayout()
        picker_row.setSpacing(10)

        self._path_input = QLineEdit(ctrl_card)
        self._path_input.setPlaceholderText("Folder or volume path to scan…")
        self._path_input.setText(str(Path.home()))
        self._path_input.returnPressed.connect(self._on_scan_clicked)
        picker_row.addWidget(self._path_input, 2)

        self._choose_btn = QPushButton("Choose Folder…", ctrl_card)
        self._choose_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._choose_btn.clicked.connect(self._on_choose_folder)
        picker_row.addWidget(self._choose_btn)

        self._depth_combo = QComboBox(ctrl_card)
        for label, depth_val in (
            ("Depth: 3 levels (Fast)", 3),
            ("Depth: 4 levels (Balanced)", 4),
            ("Depth: 5 levels (Deep)", 5),
        ):
            self._depth_combo.addItem(label, depth_val)
        self._depth_combo.setCurrentIndex(1)
        picker_row.addWidget(self._depth_combo)

        self._dup_toggle = ToggleSwitch(
            "Find Duplicates (SHA-256)",
            checked=False,
            tokens=tokens,
            parent=ctrl_card,
        )
        self._dup_toggle.setToolTip(
            "Run 3-stage size -> partial-hash -> full SHA-256 exact duplicate detection."
        )
        picker_row.addWidget(self._dup_toggle)

        self._scan_btn = QPushButton("Scan Space", ctrl_card)
        self._scan_btn.setProperty("btnRole", "primary")
        self._scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._scan_btn.clicked.connect(self._on_scan_clicked)
        picker_row.addWidget(self._scan_btn)
        c_lay.addLayout(picker_row)

        self._alert_badge = StatusBadge("", tone="crit", tokens=tokens, parent=ctrl_card)
        self._alert_badge.setVisible(False)
        c_lay.addWidget(self._alert_badge)

        self._canvas_layout.addWidget(ctrl_card)

        # 2. Scan Summary Metrics Strip
        summary_card = make_card(canvas, role="inset")
        s_lay = QHBoxLayout(summary_card)
        s_lay.setContentsMargins(pad, 12, pad, 12)
        s_lay.setSpacing(10)
        self._sum_root_lbl = make_label(
            "No folder scanned yet — choose a target above and click Scan Space.",
            summary_card,
            role="secondary",
            word_wrap=True,
        )
        s_lay.addWidget(self._sum_root_lbl, 1)
        self._sum_total_badge = StatusBadge(
            "Total: —", tone="neutral", tokens=tokens, parent=summary_card
        )
        self._sum_counts_badge = StatusBadge(
            "Items: —", tone="neutral", tokens=tokens, parent=summary_card
        )
        self._sum_dups_badge = StatusBadge(
            "Duplicates: Not scanned", tone="neutral", tokens=tokens, parent=summary_card
        )
        s_lay.addWidget(self._sum_total_badge)
        s_lay.addWidget(self._sum_counts_badge)
        s_lay.addWidget(self._sum_dups_badge)
        self._canvas_layout.addWidget(summary_card)

        # 3. Side-by-Side Proportional Size-Bar Tables (Top Directories & Largest Files)
        split_row = QHBoxLayout()
        split_row.setSpacing(gap)

        dirs_card = make_card(canvas)
        d_lay = QVBoxLayout(dirs_card)
        d_lay.setContentsMargins(pad, pad, pad, pad)
        d_lay.setSpacing(8)
        d_lay.addWidget(make_label("Largest Folders", dirs_card, role="section"))
        self._dirs_table = self._build_usage_table(
            dirs_card, ["Folder", "Share", "Size", "Location"]
        )
        d_lay.addWidget(self._dirs_table)
        split_row.addWidget(dirs_card, 1)

        files_card = make_card(canvas)
        f_lay = QVBoxLayout(files_card)
        f_lay.setContentsMargins(pad, pad, pad, pad)
        f_lay.setSpacing(8)
        f_lay.addWidget(make_label("Largest Files", files_card, role="section"))
        self._files_table = self._build_usage_table(
            files_card, ["File", "Share", "Size", "Location"]
        )
        f_lay.addWidget(self._files_table)
        split_row.addWidget(files_card, 1)

        self._canvas_layout.addLayout(split_row)

        # 4. Expandable Exact SHA-256 Duplicate Groups Card
        dup_card = make_card(canvas)
        dup_lay = QVBoxLayout(dup_card)
        dup_lay.setContentsMargins(pad, pad, pad, pad)
        dup_lay.setSpacing(8)

        dup_hdr = QHBoxLayout()
        dup_hdr.addWidget(
            make_label("Exact Duplicate Files (Verified SHA-256)", dup_card, role="section")
        )
        dup_hdr.addStretch(1)
        self._dup_hint_lbl = make_label(
            "Enable 'Find Duplicates (SHA-256)' before scanning to inspect wasted space.",
            dup_card,
            role="secondary",
        )
        dup_hdr.addWidget(self._dup_hint_lbl)
        dup_lay.addLayout(dup_hdr)

        self._dup_tree = QTreeWidget(dup_card)
        self._dup_tree.setColumnCount(4)
        self._dup_tree.setHeaderLabels(
            ["Duplicate Group / File Path", "Copy Size", "Reclaimable Space", "Digest / Location"]
        )
        self._dup_tree.setAlternatingRowColors(True)
        self._dup_tree.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._dup_tree.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._dup_tree.setMinimumHeight(190)
        dhdr = self._dup_tree.header()
        dhdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        dhdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        dhdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        dhdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        dup_lay.addWidget(self._dup_tree)

        self._canvas_layout.addWidget(dup_card)
        self._canvas_layout.addStretch(1)

        self._refresh_icons()

    @staticmethod
    def _build_usage_table(parent: QWidget, headers: list[str]) -> QTableWidget:
        table = QTableWidget(0, len(headers), parent)
        table.setHorizontalHeaderLabels(headers)
        table.verticalHeader().setVisible(False)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setAlternatingRowColors(True)
        table.setMinimumHeight(230)
        hdr = table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        table.setColumnWidth(1, 115)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        table.setColumnWidth(3, 152)
        return table

    @property
    def path_input(self) -> QLineEdit:
        return self._path_input

    @property
    def duplicates_toggle(self) -> ToggleSwitch:
        return self._dup_toggle

    @property
    def scan_button(self) -> QPushButton:
        return self._scan_btn

    @property
    def top_dirs_table(self) -> QTableWidget:
        return self._dirs_table

    @property
    def top_files_table(self) -> QTableWidget:
        return self._files_table

    @property
    def duplicates_tree(self) -> QTreeWidget:
        return self._dup_tree

    def set_display_mode(self, mode: DisplayMode) -> None:
        self._mode = mode

    def set_busy(self, busy: bool, label: str = "") -> None:
        self._is_busy = busy
        self._scan_btn.setEnabled(not busy)
        self._choose_btn.setEnabled(not busy)
        if busy:
            self._status_badge.set_badge(label or "Scanning space…", tone="warn")
        elif self._last_tree is not None:
            self._status_badge.set_badge("Scan complete", tone="ok")
        else:
            self._status_badge.set_badge("Ready to scan", tone="info")

    def set_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        m = tokens.page_margin_px
        self._canvas_layout.setContentsMargins(m, m, m, m)
        self._canvas_layout.setSpacing(tokens.section_gap_px)
        for badge in (
            self._status_badge,
            self._alert_badge,
            self._sum_total_badge,
            self._sum_counts_badge,
            self._sum_dups_badge,
        ):
            badge.set_theme(tokens)
        self._dup_toggle.set_theme(tokens)
        for pill in (*self._volume_pills, *self._share_pills):
            pill.set_theme(tokens)
        self._refresh_icons()
        if self._last_tree is not None:
            self.apply_storage_tree(self._last_tree)

    def _refresh_icons(self) -> None:
        t = self._tokens
        self._hdr_icon_lbl.setPixmap(load_svg_pixmap("storage_explorer", t.accent, size_px=20))
        self._choose_btn.setIcon(load_svg_icon("folder", t.ink_primary, size_px=16))
        self._scan_btn.setIcon(load_svg_icon("scan", t.on_accent, size_px=16))

    def _on_choose_folder(self) -> None:
        start_dir = self._path_input.text().strip() or str(Path.home())
        chosen = QFileDialog.getExistingDirectory(self, "Select Folder to Analyze", start_dir)
        if chosen:
            self._path_input.setText(chosen)
            self._highlight_selected_volume(chosen)

    def _on_volume_clicked(self, mount_point: str) -> None:
        self._path_input.setText(mount_point)
        self._highlight_selected_volume(mount_point)

    def _highlight_selected_volume(self, selected_path: str) -> None:
        norm = selected_path.strip().lower()
        for mount, btn in self._volume_buttons.items():
            btn.setChecked(mount.strip().lower() == norm)
            repolish_widget(btn)

    def _on_scan_clicked(self) -> None:
        if self._is_busy:
            return
        self._alert_badge.setVisible(False)
        raw_path = self._path_input.text().strip()
        target_path: str | None = raw_path if raw_path else None
        depth = int(self._depth_combo.currentData() or 4)
        find_dups = self._dup_toggle.isChecked()
        self.scan_tree_requested.emit(target_path, depth, find_dups)

    def show_workflow_error(self, message: str) -> None:
        self._alert_badge.set_badge(message, tone="crit", tooltip=message)
        self._alert_badge.setVisible(True)
        self._status_badge.set_badge("Scan error", tone="crit", tooltip=message)

    def update_live_tick(self, snap: LiveTickSnapshot) -> None:
        unique_disks: list[DiskSummary] = []
        seen: set[str] = set()
        for d in snap.system_info.disks:
            if d.total_bytes > 0 and d.mount_point not in seen:
                seen.add(d.mount_point)
                unique_disks.append(d)

        sig = tuple(
            (d.mount_point, d.total_bytes, d.available_bytes // (1024**2)) for d in unique_disks
        )
        if sig == self._last_disks_key:
            return
        self._last_disks_key = sig

        while self._volumes_layout.count():
            item = self._volumes_layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()
        self._volume_buttons.clear()
        self._volume_pills.clear()

        if not unique_disks:
            lbl = make_label(
                "No mounted local volumes reported by host telemetry.",
                self._volumes_wrap,
                role="muted",
            )
            self._volumes_layout.addWidget(lbl)
            self._volumes_layout.addStretch(1)
            return

        current_path = self._path_input.text().strip().lower()
        for disk in unique_disks[:6]:
            v_card = QFrame(self._volumes_wrap)
            v_card.setProperty("cardRole", "inset")
            v_lay = QVBoxLayout(v_card)
            v_lay.setContentsMargins(12, 10, 12, 10)
            v_lay.setSpacing(6)

            used_pct = (
                (disk.used_bytes / disk.total_bytes * 100.0) if disk.total_bytes > 0 else None
            )
            fs_tag = disk.file_system or disk.kind
            select_btn = QPushButton(f"{disk.mount_point}  ({fs_tag})", v_card)
            select_btn.setCheckable(True)
            select_btn.setChecked(disk.mount_point.strip().lower() == current_path)
            select_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            select_btn.setIcon(load_svg_icon("storage_explorer", self._tokens.accent, size_px=15))
            select_btn.clicked.connect(
                lambda _c=False, mp=disk.mount_point: self._on_volume_clicked(mp)
            )
            self._volume_buttons[disk.mount_point] = select_btn
            v_lay.addWidget(select_btn)

            cap_lbl = make_label(
                f"{format_bytes(disk.available_bytes)} free of {format_bytes(disk.total_bytes)}",
                v_card,
                role="secondary",
            )
            v_lay.addWidget(cap_lbl)

            pill = ProgressBarPill(tokens=self._tokens, parent=v_card)
            pill.set_percent(used_pct)
            self._volume_pills.append(pill)
            v_lay.addWidget(pill)

            self._volumes_layout.addWidget(v_card, 1)

    def _make_open_folder_button(self, target_path: str, parent: QWidget) -> QWidget:
        wrap = QWidget(parent)
        lay = QHBoxLayout(wrap)
        lay.setContentsMargins(4, 2, 4, 2)
        lay.setSpacing(0)
        btn = QPushButton("Open Folder", wrap)
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        btn.setIcon(load_svg_icon("external_link", self._tokens.ink_secondary, size_px=14))
        btn.setToolTip(f"Open containing folder for:\n{target_path}")
        safe_folder = resolve_safe_open_folder(target_path)
        btn.setEnabled(safe_folder is not None)
        btn.clicked.connect(lambda _c=False, p=target_path: self._on_open_in_folder(p))
        lay.addWidget(btn)
        return wrap

    def _on_open_in_folder(self, target_path: str) -> None:
        if not open_path_in_file_manager(target_path):
            self.show_workflow_error(
                f"Cannot open folder for '{target_path}' (missing or unsafe symlink)."
            )

    def _make_share_bar_cell(self, size_bytes: int, denom_bytes: int, parent: QWidget) -> QWidget:
        wrap = QWidget(parent)
        lay = QVBoxLayout(wrap)
        lay.setContentsMargins(6, 0, 6, 0)
        lay.setAlignment(Qt.AlignmentFlag.AlignVCenter)
        pct = (size_bytes / denom_bytes * 100.0) if denom_bytes > 0 else 0.0
        pill = ProgressBarPill(tokens=self._tokens, parent=wrap)
        pill.set_percent(max(0.0, min(100.0, pct)), tooltip=f"{pct:.1f}% of scanned space")
        self._share_pills.append(pill)
        lay.addWidget(pill)
        return wrap

    def apply_storage_tree(self, data: StorageTreeData) -> None:
        self._last_tree = data
        self._alert_badge.setVisible(False)
        self._share_pills.clear()

        skip_note = ""
        if data.skipped_symlinks or data.skipped_permission_denied:
            skip_note = (
                f" \u2022 Skipped {data.skipped_symlinks} symlink(s), "
                f"{data.skipped_permission_denied} restricted folder(s)"
            )
        self._sum_root_lbl.setText(f"Scanned: {data.root_path}{skip_note}")
        self._sum_total_badge.set_badge(
            f"Total: {format_bytes(data.total_bytes)}",
            tone="info",
            tooltip=f"Walked {data.walked_entries} entries up to depth {data.max_depth}",
        )
        self._sum_counts_badge.set_badge(
            f"{data.total_files:,} file(s) \u2022 {data.total_directories:,} folder(s)",
            tone="ok",
        )

        if data.truncated and data.truncation_reasons:
            trunc_msg = "; ".join(data.truncation_reasons)
            self._alert_badge.set_badge(
                f"Scan bounded for responsiveness: {trunc_msg}",
                tone="warn",
                tooltip=trunc_msg,
            )
            self._alert_badge.setVisible(True)

        # Populate Top Directories
        denom_dirs = max(
            data.total_bytes,
            max((d.size_bytes for d in data.top_directories), default=1),
            1,
        )
        self._dirs_table.setRowCount(len(data.top_directories))
        for idx, d_item in enumerate(data.top_directories):
            self._dirs_table.setRowHeight(idx, self._tokens.table_row_height_px)
            name = Path(d_item.path).name or d_item.path
            n_cell = QTableWidgetItem(f"{name} ({d_item.file_count:,} files)")
            n_cell.setToolTip(d_item.path)
            s_cell = QTableWidgetItem(format_bytes(d_item.size_bytes))
            s_cell.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self._dirs_table.setItem(idx, 0, n_cell)
            self._dirs_table.setCellWidget(
                idx, 1, self._make_share_bar_cell(d_item.size_bytes, denom_dirs, self._dirs_table)
            )
            self._dirs_table.setItem(idx, 2, s_cell)
            self._dirs_table.setCellWidget(
                idx, 3, self._make_open_folder_button(d_item.path, self._dirs_table)
            )

        # Populate Largest Files
        denom_files = max(
            data.total_bytes,
            max((f.size_bytes for f in data.top_files), default=1),
            1,
        )
        self._files_table.setRowCount(len(data.top_files))
        for idx, f_item in enumerate(data.top_files):
            self._files_table.setRowHeight(idx, self._tokens.table_row_height_px)
            name = Path(f_item.path).name or f_item.path
            n_cell = QTableWidgetItem(name)
            n_cell.setToolTip(f_item.path)
            s_cell = QTableWidgetItem(format_bytes(f_item.size_bytes))
            s_cell.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self._files_table.setItem(idx, 0, n_cell)
            self._files_table.setCellWidget(
                idx, 1, self._make_share_bar_cell(f_item.size_bytes, denom_files, self._files_table)
            )
            self._files_table.setItem(idx, 2, s_cell)
            self._files_table.setCellWidget(
                idx, 3, self._make_open_folder_button(f_item.path, self._files_table)
            )

        # Populate Exact SHA-256 Duplicate Groups
        self._dup_tree.clear()
        if not data.duplicate_scan_enabled:
            self._sum_dups_badge.set_badge("Duplicates: Off", tone="neutral")
            self._dup_hint_lbl.setText(
                "Turn on 'Find Duplicates (SHA-256)' above and re-scan to detect identical files."
            )
            return

        reclaim_txt = format_bytes(data.total_duplicate_reclaimable_bytes)
        group_n = len(data.duplicate_groups)
        self._sum_dups_badge.set_badge(
            f"Duplicates: {reclaim_txt} wasted ({group_n} group(s))",
            tone="warn" if group_n > 0 else "ok",
        )
        if group_n == 0:
            self._dup_hint_lbl.setText("Zero exact SHA-256 duplicate files detected in this scan.")
            return

        self._dup_hint_lbl.setText(
            f"Found {group_n} exact SHA-256 duplicate group(s) wasting {reclaim_txt}."
        )
        for g_idx, grp in enumerate(data.duplicate_groups):
            top = QTreeWidgetItem(
                [
                    f"Group #{g_idx + 1} — {len(grp.paths)} byte-identical copies",
                    format_bytes(grp.file_size_bytes),
                    f"{format_bytes(grp.reclaimable_bytes)} wasted",
                    f"SHA-256: {grp.sha256[:16]}…",
                ]
            )
            top.setToolTip(3, f"Full SHA-256: {grp.sha256}")
            self._dup_tree.addTopLevelItem(top)
            for p_str in grp.paths:
                child = QTreeWidgetItem([p_str, format_bytes(grp.file_size_bytes), "", ""])
                child.setToolTip(0, p_str)
                top.addChild(child)
                self._dup_tree.setItemWidget(
                    child, 3, self._make_open_folder_button(p_str, self._dup_tree)
                )
            if g_idx < 5:
                top.setExpanded(True)

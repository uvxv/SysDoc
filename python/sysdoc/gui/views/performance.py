"""Live searchable, filterable, sortable `Performance` view and Process Telemetry table."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from PySide6.QtCore import (
    QAbstractTableModel,
    QModelIndex,
    QPersistentModelIndex,
    QSortFilterProxyModel,
    Qt,
    Signal,
)
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QPushButton,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from sysdoc.gui.bridge import LiveTickSnapshot, ProcessQueryFilter
from sysdoc.gui.icons import load_svg_icon
from sysdoc.gui.settings import DisplayMode
from sysdoc.gui.theme import ThemeTokens
from sysdoc.gui.views._helpers import (
    availability_tooltip_for,
    format_bytes,
    format_rate_mbps,
    format_uptime_human,
    make_card,
    make_label,
)
from sysdoc.gui.widgets import (
    ChartSeries,
    MultiSeriesChartWidget,
    PillDoubleSpinBox,
    PillSpinBox,
    StatusBadge,
)
from sysdoc.protocol import AvailabilityNote, ProcessSummary

SORT_ROLE = Qt.ItemDataRole.UserRole + 1


class ProcessTableModel(QAbstractTableModel):
    """High-efficiency read-only table model for `ProcessSummary` rows."""

    COLUMNS: tuple[str, ...] = (
        "PID",
        "Process Name",
        "Status",
        "CPU %",
        "Memory (RSS)",
        "Virtual Mem",
        "Runtime",
        "Disk I/O",
        "Access",
        "Executable Path",
    )

    def __init__(self, tokens: ThemeTokens, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._tokens = tokens
        self._rows: list[ProcessSummary] = []
        self._cpu_unavail_tip = "CPU usage sample unavailable for this process."
        self._restricted_tip = "Unprivileged OS process boundary restricts full inspection."

    def set_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        if self._rows:
            top_left = self.index(0, 0)
            bot_right = self.index(len(self._rows) - 1, len(self.COLUMNS) - 1)
            self.dataChanged.emit(top_left, bot_right)

    def set_processes(
        self,
        processes: Sequence[ProcessSummary],
        notes: Sequence[AvailabilityNote],
    ) -> None:
        self.beginResetModel()
        self._rows = list(processes)
        self._cpu_unavail_tip = availability_tooltip_for(
            notes,
            ("cpu", "process"),
            "CPU usage was not reported on this sample.",
        )
        self._restricted_tip = availability_tooltip_for(
            notes,
            ("access", "restricted", "exe_path", "disk"),
            "Unprivileged OS security boundary restricts inspecting another user/system process.",
        )
        self.endResetModel()

    def rowCount(
        self,
        parent: QModelIndex | QPersistentModelIndex = QModelIndex(),  # noqa: B008
    ) -> int:
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(
        self,
        parent: QModelIndex | QPersistentModelIndex = QModelIndex(),  # noqa: B008
    ) -> int:
        return 0 if parent.isValid() else len(self.COLUMNS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if (
            orientation == Qt.Orientation.Horizontal
            and role == Qt.ItemDataRole.DisplayRole
            and 0 <= section < len(self.COLUMNS)
        ):
            return self.COLUMNS[section]
        return None

    def data(
        self,
        index: QModelIndex | QPersistentModelIndex,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if not index.isValid():
            return None
        r = index.row()
        c = index.column()
        if not (0 <= r < len(self._rows)):
            return None
        p = self._rows[r]

        if role == Qt.ItemDataRole.DisplayRole:
            if c == 0:
                return str(p.pid)
            if c == 1:
                return p.name
            if c == 2:
                return p.status
            if c == 3:
                return (
                    f"{p.cpu_usage_percent:.1f}%"
                    if p.cpu_usage_percent is not None
                    else "Unavailable"
                )
            if c == 4:
                return format_bytes(p.memory_rss_bytes)
            if c == 5:
                return format_bytes(p.memory_virtual_bytes)
            if c == 6:
                return format_uptime_human(p.run_time_seconds)
            if c == 7:
                if p.disk_read_bytes is None and p.disk_written_bytes is None:
                    return "Unavailable"
                rd = format_bytes(p.disk_read_bytes or 0)
                wr = format_bytes(p.disk_written_bytes or 0)
                return f"R {rd} / W {wr}"
            if c == 8:
                return "Restricted" if p.access_restricted else "User"
            if c == 9:
                return p.exe_path or "Unavailable"

        if role == SORT_ROLE:
            if c == 0:
                return p.pid
            if c == 1:
                return p.name.lower()
            if c == 2:
                return p.status.lower()
            if c == 3:
                return -1.0 if p.cpu_usage_percent is None else float(p.cpu_usage_percent)
            if c == 4:
                return p.memory_rss_bytes
            if c == 5:
                return p.memory_virtual_bytes
            if c == 6:
                return p.run_time_seconds
            if c == 7:
                if p.disk_read_bytes is None and p.disk_written_bytes is None:
                    return -1
                return (p.disk_read_bytes or 0) + (p.disk_written_bytes or 0)
            if c == 8:
                return 1 if p.access_restricted else 0
            if c == 9:
                return (p.exe_path or "").lower()

        if role == Qt.ItemDataRole.TextAlignmentRole and c in (0, 3, 4, 5, 6):
            return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

        if role == Qt.ItemDataRole.ForegroundRole:
            t = self._tokens
            if (
                (c == 3 and p.cpu_usage_percent is None)
                or (c == 7 and p.disk_read_bytes is None and p.disk_written_bytes is None)
                or (c == 9 and p.exe_path is None)
            ):
                return QColor(t.ink_muted)
            if c == 3 and p.cpu_usage_percent is not None and p.cpu_usage_percent >= 50.0:
                return QColor(t.warn_fg if p.cpu_usage_percent < 85.0 else t.crit_fg)
            if c == 8 and p.access_restricted:
                return QColor(t.warn_fg)

        if role == Qt.ItemDataRole.ToolTipRole:
            if c == 3 and p.cpu_usage_percent is None:
                return self._cpu_unavail_tip
            if c == 7 and p.disk_read_bytes is None and p.disk_written_bytes is None:
                return self._restricted_tip
            if c == 8:
                if p.access_restricted:
                    return (
                        f"{self._restricted_tip}\nOS Principal: {p.user_id}"
                        if p.user_id
                        else self._restricted_tip
                    )
                return (
                    f"User-accessible process (OS Principal: {p.user_id})"
                    if p.user_id
                    else "User-accessible process"
                )
            if c in (1, 9):
                return p.exe_path or self._restricted_tip

        return None


class NumericSortProxyModel(QSortFilterProxyModel):
    """Client-side numeric sorting and instant substring filtering over `ProcessTableModel`."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._quick_search = ""
        self.setSortRole(SORT_ROLE)

    def set_quick_search(self, query: str) -> None:
        cleaned = query.strip().lower()
        if cleaned == self._quick_search:
            return
        if hasattr(self, "beginFilterChange") and hasattr(self, "endFilterChange"):
            self.beginFilterChange()
            self._quick_search = cleaned
            self.endFilterChange()
        else:
            self._quick_search = cleaned
            self.invalidateFilter()

    def filterAcceptsRow(
        self,
        source_row: int,
        source_parent: QModelIndex | QPersistentModelIndex,
    ) -> bool:
        if not self._quick_search:
            return True
        model = self.sourceModel()
        if model is None:
            return True
        pid_txt = str(model.data(model.index(source_row, 0, source_parent)) or "").lower()
        name_txt = str(model.data(model.index(source_row, 1, source_parent)) or "").lower()
        path_txt = str(model.data(model.index(source_row, 9, source_parent)) or "").lower()
        return (
            self._quick_search in name_txt
            or self._quick_search in pid_txt
            or self._quick_search in path_txt
        )


class PerformanceView(QWidget):
    """Live multi-series system performance timeline and searchable Process Telemetry table."""

    filter_changed = Signal(object)  # ProcessQueryFilter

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
        self._paused = False
        self._last_tick: LiveTickSnapshot | None = None

        margin = tokens.page_margin_px
        pad = tokens.card_pad_px
        gap = tokens.section_gap_px
        self._root_layout = QVBoxLayout(self)
        self._root_layout.setContentsMargins(margin, margin, margin, margin)
        self._root_layout.setSpacing(gap)

        # Top KPI Summary Strip
        kpi_card = make_card(self)
        kpi_grid = QGridLayout(kpi_card)
        kpi_grid.setContentsMargins(pad, pad - 4, pad, pad - 4)
        kpi_grid.setSpacing(gap)

        self._kpi_procs = make_label("Processes: —", kpi_card, role="section")
        self._kpi_cpu = StatusBadge("CPU: —", tone="info", tokens=tokens, parent=kpi_card)
        self._kpi_mem = StatusBadge("RAM: —", tone="info", tokens=tokens, parent=kpi_card)
        self._kpi_temp = StatusBadge(
            "Thermals: Unavailable", tone="neutral", tokens=tokens, parent=kpi_card
        )
        self._kpi_net = StatusBadge(
            "Net: Warming up…", tone="neutral", tokens=tokens, parent=kpi_card
        )

        kpi_grid.addWidget(self._kpi_procs, 0, 0)
        badges_box = QHBoxLayout()
        badges_box.setSpacing(8)
        badges_box.addStretch(1)
        for b in (self._kpi_cpu, self._kpi_mem, self._kpi_temp, self._kpi_net):
            badges_box.addWidget(b)
        kpi_grid.addLayout(badges_box, 0, 1)
        self._root_layout.addWidget(kpi_card)

        # Multi-Series Live Chart Card
        chart_card = make_card(self)
        ch_lay = QVBoxLayout(chart_card)
        ch_lay.setContentsMargins(pad, pad - 2, pad, pad - 2)
        ch_lay.setSpacing(6)
        ch_lay.addWidget(
            make_label(
                "Live CPU %, Memory %, and Warm Network Throughput", chart_card, role="section"
            )
        )
        self._chart = MultiSeriesChartWidget(tokens=tokens, y_axis_unit="%", parent=chart_card)
        self._chart.setMinimumHeight(175)
        self._chart.setMaximumHeight(230)
        ch_lay.addWidget(self._chart)
        self._root_layout.addWidget(chart_card)

        # Filter & Table Card
        table_card = make_card(self)
        tb_lay = QVBoxLayout(table_card)
        tb_lay.setContentsMargins(pad, pad, pad, pad)
        tb_lay.setSpacing(10)

        filter_top = QHBoxLayout()
        filter_top.setSpacing(10)

        self._search_input = QLineEdit(table_card)
        self._search_input.setMinimumWidth(260)
        self._search_input.setClearButtonEnabled(True)
        self._search_input.setPlaceholderText("Filter by process name, PID, or executable path…")
        self._search_input.textChanged.connect(self._on_quick_search_changed)
        self._search_input.returnPressed.connect(self._emit_engine_filter)
        filter_top.addWidget(self._search_input, 1)

        self._status_combo = QComboBox(table_card)
        for label, val in (
            ("All Statuses", None),
            ("Running", "running"),
            ("Sleeping", "sleeping"),
            ("Idle", "idle"),
            ("Zombie", "zombie"),
            ("Unknown", "unknown"),
        ):
            self._status_combo.addItem(label, val)
        self._status_combo.currentIndexChanged.connect(lambda _i: self._emit_engine_filter())
        filter_top.addWidget(self._status_combo)

        self._sort_combo = QComboBox(table_card)
        for label, val in (
            ("Sort: CPU %", "cpu_desc"),
            ("Sort: Memory", "memory_desc"),
            ("Sort: PID", "pid_asc"),
            ("Sort: Name", "name_asc"),
        ):
            self._sort_combo.addItem(label, val)
        self._sort_combo.currentIndexChanged.connect(lambda _i: self._emit_engine_filter())
        filter_top.addWidget(self._sort_combo)

        self._limit_combo = QComboBox(table_card)
        for count in (50, 100, 250, 500):
            self._limit_combo.addItem(f"Top {count}", count)
        self._limit_combo.setCurrentIndex(1)  # Top 100
        self._limit_combo.currentIndexChanged.connect(lambda _i: self._emit_engine_filter())
        filter_top.addWidget(self._limit_combo)
        tb_lay.addLayout(filter_top)

        filter_bot = QHBoxLayout()
        filter_bot.setSpacing(10)

        filter_bot.addWidget(make_label("Min CPU:", table_card, role="secondary"))
        self._min_cpu_spin = PillDoubleSpinBox(
            tokens=tokens,
            minimum=0.0,
            maximum=100.0,
            step=1.0,
            decimals=1,
            suffix="%",
            parent=table_card,
        )
        self._min_cpu_spin.setMinimumWidth(128)
        self._min_cpu_spin.value_changed.connect(lambda _v: self._emit_engine_filter())
        filter_bot.addWidget(self._min_cpu_spin)

        filter_bot.addWidget(make_label("Min RAM:", table_card, role="secondary"))
        self._min_ram_spin = PillSpinBox(
            tokens=tokens,
            minimum=0,
            maximum=65_536,
            step=50,
            suffix=" MiB",
            parent=table_card,
        )
        self._min_ram_spin.setMinimumWidth(148)
        self._min_ram_spin.value_changed.connect(lambda _v: self._emit_engine_filter())
        filter_bot.addWidget(self._min_ram_spin)

        filter_bot.addStretch(1)

        self._pause_btn = QPushButton("Pause", table_card)
        self._pause_btn.setCheckable(True)
        self._pause_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._pause_btn.toggled.connect(self._on_pause_toggled)
        filter_bot.addWidget(self._pause_btn)

        self._reset_btn = QPushButton("Reset", table_card)
        self._reset_btn.setIcon(load_svg_icon("refresh", tokens.ink_primary, size_px=14))
        self._reset_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._reset_btn.clicked.connect(self.reset_filters)
        filter_bot.addWidget(self._reset_btn)

        tb_lay.addLayout(filter_bot)

        # Table View
        self._model = ProcessTableModel(tokens, self)
        self._proxy = NumericSortProxyModel(self)
        self._proxy.setSourceModel(self._model)

        self._table = QTableView(table_card)
        self._table.setModel(self._proxy)
        self._table.setSortingEnabled(True)
        self._table.sortByColumn(3, Qt.SortOrder.DescendingOrder)
        self._table.setAlternatingRowColors(True)
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.verticalHeader().setVisible(False)
        self._table.verticalHeader().setDefaultSectionSize(tokens.table_row_height_px)

        hdr = self._table.horizontalHeader()
        hdr.setMinimumSectionSize(72)
        for col in range(len(ProcessTableModel.COLUMNS)):
            if col == 1:
                hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.Interactive)
                self._table.setColumnWidth(col, 165)
            elif col == 9:
                hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.Stretch)
            else:
                hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)

        tb_lay.addWidget(self._table, 1)
        self._root_layout.addWidget(table_card, 1)
        self.set_display_mode(initial_mode)

    @property
    def process_model(self) -> ProcessTableModel:
        return self._model

    @property
    def proxy_model(self) -> NumericSortProxyModel:
        return self._proxy

    @property
    def search_input(self) -> QLineEdit:
        return self._search_input

    @property
    def min_cpu_spinbox(self) -> PillDoubleSpinBox:
        return self._min_cpu_spin

    @property
    def min_ram_spinbox(self) -> PillSpinBox:
        return self._min_ram_spin

    @property
    def table_view(self) -> QTableView:
        return self._table

    def set_display_mode(self, mode: DisplayMode) -> None:
        self._mode = mode
        hide_tech = mode == "simple"
        self._table.setColumnHidden(0, hide_tech)  # PID
        self._table.setColumnHidden(5, hide_tech)  # Virtual Mem

    def set_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        m = tokens.page_margin_px
        self._root_layout.setContentsMargins(m, m, m, m)
        self._root_layout.setSpacing(tokens.section_gap_px)
        for b in (self._kpi_cpu, self._kpi_mem, self._kpi_temp, self._kpi_net):
            b.set_theme(tokens)
        self._chart.set_theme(tokens)
        self._min_cpu_spin.set_theme(tokens)
        self._min_ram_spin.set_theme(tokens)
        self._reset_btn.setIcon(load_svg_icon("refresh", tokens.ink_primary, size_px=14))
        self._model.set_theme(tokens)
        self._table.verticalHeader().setDefaultSectionSize(tokens.table_row_height_px)
        if self._last_tick is not None:
            self.update_live_tick(self._last_tick)

    def set_external_search_query(self, query: str) -> None:
        if self._search_input.text() != query:
            self._search_input.setText(query)

    def _on_quick_search_changed(self, text: str) -> None:
        self._proxy.set_quick_search(text)

    def _on_pause_toggled(self, checked: bool) -> None:
        self._paused = checked
        self._pause_btn.setText("Resume" if checked else "Pause")
        if not checked and self._last_tick is not None:
            self._model.set_processes(
                self._last_tick.filtered_processes.processes,
                self._last_tick.availability_notes,
            )

    def current_query_filter(self) -> ProcessQueryFilter:
        raw_name = self._search_input.text().strip()
        # Only push name substring to engine if it is non-numeric (so PID searches work client-side)
        engine_name = raw_name if (raw_name and not raw_name.isdigit()) else None
        status_val = self._status_combo.currentData()
        sort_val = str(self._sort_combo.currentData() or "cpu_desc")
        min_cpu = float(self._min_cpu_spin.value())
        min_ram_mib = int(self._min_ram_spin.value())
        limit_val = int(self._limit_combo.currentData() or 100)
        return ProcessQueryFilter(
            limit=limit_val,
            sort_by=sort_val,
            name_contains=engine_name,
            status=status_val,
            min_cpu_percent=min_cpu if min_cpu > 0.0 else None,
            min_memory_bytes=(min_ram_mib * 1024 * 1024) if min_ram_mib > 0 else None,
        )

    def _emit_engine_filter(self) -> None:
        self.filter_changed.emit(self.current_query_filter())

    def reset_filters(self) -> None:
        for widget in (
            self._search_input,
            self._status_combo,
            self._sort_combo,
            self._min_cpu_spin,
            self._min_ram_spin,
            self._limit_combo,
        ):
            widget.blockSignals(True)
        self._search_input.clear()
        self._status_combo.setCurrentIndex(0)
        self._sort_combo.setCurrentIndex(0)
        self._min_cpu_spin.setValue(0.0)
        self._min_ram_spin.setValue(0)
        self._limit_combo.setCurrentIndex(1)
        for widget in (
            self._search_input,
            self._status_combo,
            self._sort_combo,
            self._min_cpu_spin,
            self._min_ram_spin,
            self._limit_combo,
        ):
            widget.blockSignals(False)
        self._proxy.set_quick_search("")
        self._emit_engine_filter()

    def update_live_tick(self, snap: LiveTickSnapshot) -> None:
        self._last_tick = snap
        t = self._tokens
        procs = snap.filtered_processes
        notes = snap.availability_notes

        if not self._paused:
            self._model.set_processes(procs.processes, notes)

        visible_rows = self._proxy.rowCount()
        pause_tag = " (Paused)" if self._paused else ""
        self._kpi_procs.setText(
            f"Processes: {procs.total_process_count} total \u2022 "
            f"{procs.matched_process_count} matched \u2022 {visible_rows} shown{pause_tag}"
        )

        cpu_pct = snap.system_info.cpu.global_usage_percent
        if cpu_pct is None:
            cpu_tip = availability_tooltip_for(
                notes, ("cpu",), "Global CPU percentage unavailable on this tick."
            )
            self._kpi_cpu.set_badge("CPU: Unavailable", tone="neutral", tooltip=cpu_tip)
        else:
            c_tone = "crit" if cpu_pct >= 90.0 else ("warn" if cpu_pct >= 75.0 else "info")
            self._kpi_cpu.set_badge(f"CPU: {cpu_pct:.1f}%", tone=c_tone)

        mem = snap.system_info.memory
        mem_pct = mem.usage_percent
        m_tone = (
            "crit"
            if (mem_pct is not None and mem_pct >= 92.0)
            else ("warn" if (mem_pct is not None and mem_pct >= 80.0) else "info")
        )
        m_pct_txt = f" ({mem_pct:.1f}%)" if mem_pct is not None else ""
        self._kpi_mem.set_badge(
            f"RAM: {format_bytes(mem.used_bytes)} / {format_bytes(mem.total_bytes)}{m_pct_txt}",
            tone=m_tone,
        )

        if snap.peak_temp_celsius is not None:
            t_tone = (
                "crit"
                if snap.peak_temp_celsius >= 90.0
                else ("warn" if snap.peak_temp_celsius >= 78.0 else "ok")
            )
            self._kpi_temp.set_badge(f"Thermals: {snap.peak_temp_celsius:.1f} \u00b0C", tone=t_tone)
        else:
            t_tip = availability_tooltip_for(
                notes,
                ("sensor", "temp", "thermal"),
                "Unprivileged user-space thermal sensors unavailable on this platform.",
            )
            self._kpi_temp.set_badge("Thermals: Unavailable", tone="neutral", tooltip=t_tip)

        rx_txt = format_rate_mbps(snap.current_net_rx_mbps, warming_up=snap.net_warming_up)
        tx_txt = format_rate_mbps(snap.current_net_tx_mbps, warming_up=snap.net_warming_up)
        if snap.current_net_rx_mbps is not None or snap.current_net_tx_mbps is not None:
            self._kpi_net.set_badge(f"Net: \u2193 {rx_txt} \u2191 {tx_txt}", tone="ok")
        else:
            n_tip = availability_tooltip_for(
                notes,
                ("network", "throughput"),
                "Warm throughput requires at least two serve samples.",
            )
            self._kpi_net.set_badge(f"Net: {rx_txt}", tone="neutral", tooltip=n_tip)

        net_note = "Warming up…" if snap.net_warming_up else "Unavailable"
        self._chart.set_series_list(
            [
                ChartSeries("cpu", "CPU", "%", t.chart_cpu, snap.cpu_history, fixed_max=100.0),
                ChartSeries(
                    "mem", "Memory", "%", t.chart_memory, snap.memory_history, fixed_max=100.0
                ),
                ChartSeries(
                    "rx",
                    "Net RX",
                    "Mbps",
                    t.chart_net_rx,
                    snap.net_rx_mbps_history,
                    fixed_max=None,
                    status_note=net_note,
                ),
                ChartSeries(
                    "tx",
                    "Net TX",
                    "Mbps",
                    t.chart_net_tx,
                    snap.net_tx_mbps_history,
                    fixed_max=None,
                    status_note=net_note,
                ),
            ]
        )

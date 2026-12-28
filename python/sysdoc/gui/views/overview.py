"""Dual-mode `Overview` view (`Simple` plain-English glance vs `Advanced` 5-card telemetry)."""

from __future__ import annotations

from datetime import UTC, datetime

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sysdoc.gui.bridge import LiveTickSnapshot, SystemPostureSnapshot
from sysdoc.gui.icons import load_svg_icon
from sysdoc.gui.settings import DisplayMode
from sysdoc.gui.theme import ThemeTokens
from sysdoc.gui.views._helpers import (
    availability_tooltip_for,
    format_bytes,
    format_lock_mode_label,
    format_rate_mbps,
    format_uptime_human,
    make_card,
    make_label,
)
from sysdoc.gui.widgets import (
    ChartSeries,
    MultiSeriesChartWidget,
    ProgressBarPill,
    SparklineWidget,
    StatusBadge,
)


class OverviewView(QWidget):
    """Evidence-based `Overview` view adapting between `Simple` and `Advanced` modes."""

    navigate_requested = Signal(str)
    refresh_requested = Signal(bool)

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
        self._last_tick: LiveTickSnapshot | None = None
        self._last_posture: SystemPostureSnapshot | None = None
        self._search_query = ""

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        self._stack = QStackedWidget(self)
        root_layout.addWidget(self._stack)

        self._simple_page = self._build_simple_page()
        self._advanced_page = self._build_advanced_page()
        self._stack.addWidget(self._simple_page)
        self._stack.addWidget(self._advanced_page)
        self.set_display_mode(initial_mode)

    @property
    def display_mode(self) -> DisplayMode:
        return self._mode

    def _wrap_scroll(self, content: QWidget) -> QScrollArea:
        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        content.setObjectName("ScrollCanvas")
        scroll.setWidget(content)
        return scroll

    def _build_simple_page(self) -> QScrollArea:
        page = QWidget()
        margin = self._tokens.page_margin_px
        pad = self._tokens.card_pad_px
        gap = self._tokens.section_gap_px
        self._simple_vbox = QVBoxLayout(page)
        self._simple_vbox.setContentsMargins(margin, margin, margin, margin)
        self._simple_vbox.setSpacing(gap)
        vbox = self._simple_vbox

        # Plain-English intro banner
        banner = make_card(page, role="elevated")
        b_lay = QHBoxLayout(banner)
        b_lay.setContentsMargins(pad, pad - 2, pad, pad - 2)
        b_text = QVBoxLayout()
        b_text.setSpacing(2)
        self._simple_headline = make_label("Your System, at a Glance", banner, role="title")
        self._simple_subline = make_label(
            "Live, read-only hardware and cryptographic guard indicators — no synthetic scores.",
            banner,
            role="secondary",
            word_wrap=True,
        )
        b_text.addWidget(self._simple_headline)
        b_text.addWidget(self._simple_subline)
        b_lay.addLayout(b_text, 1)
        self._simple_host_badge = StatusBadge(
            "Connecting to engine…", tone="info", tokens=self._tokens, parent=banner
        )
        b_lay.addWidget(self._simple_host_badge, 0, Qt.AlignmentFlag.AlignVCenter)
        vbox.addWidget(banner)

        # 2x2 Hero Glance Cards
        grid = QGridLayout()
        grid.setSpacing(gap)

        # 1. CPU Card
        cpu_card = make_card(page)
        c1 = QVBoxLayout(cpu_card)
        c1.setContentsMargins(pad, pad, pad, pad)
        c1.setSpacing(6)
        c1.addWidget(make_label("Processor Activity", cpu_card, role="section"))
        self._s_cpu_hero = make_label("—", cpu_card, role="hero")
        self._s_cpu_desc = make_label("Waiting for first CPU sample…", cpu_card, role="secondary")
        self._s_cpu_pill = ProgressBarPill(tokens=self._tokens, parent=cpu_card)
        self._s_cpu_spark = SparklineWidget(tokens=self._tokens, parent=cpu_card)
        c1.addWidget(self._s_cpu_hero)
        c1.addWidget(self._s_cpu_desc)
        c1.addWidget(self._s_cpu_pill)
        c1.addWidget(self._s_cpu_spark)
        grid.addWidget(cpu_card, 0, 0)

        # 2. Memory Headroom Card
        mem_card = make_card(page)
        c2 = QVBoxLayout(mem_card)
        c2.setContentsMargins(pad, pad, pad, pad)
        c2.setSpacing(6)
        c2.addWidget(make_label("Memory Headroom", mem_card, role="section"))
        self._s_mem_hero = make_label("—", mem_card, role="hero")
        self._s_mem_desc = make_label("Reading installed RAM…", mem_card, role="secondary")
        self._s_mem_pill = ProgressBarPill(tokens=self._tokens, parent=mem_card)
        self._s_mem_spark = SparklineWidget(
            tokens=self._tokens,
            line_color=self._tokens.chart_memory,
            parent=mem_card,
        )
        c2.addWidget(self._s_mem_hero)
        c2.addWidget(self._s_mem_desc)
        c2.addWidget(self._s_mem_pill)
        c2.addWidget(self._s_mem_spark)
        grid.addWidget(mem_card, 0, 1)

        # 3. Free Storage Card
        disk_card = make_card(page)
        c3 = QVBoxLayout(disk_card)
        c3.setContentsMargins(pad, pad, pad, pad)
        c3.setSpacing(6)
        c3.addWidget(make_label("Free Storage", disk_card, role="section"))
        self._s_disk_hero = make_label("—", disk_card, role="hero")
        self._s_disk_desc = make_label(
            "Inspecting local storage volumes…", disk_card, role="secondary", word_wrap=True
        )
        self._s_disk_pill = ProgressBarPill(tokens=self._tokens, parent=disk_card)
        c3.addWidget(self._s_disk_hero)
        c3.addWidget(self._s_disk_desc)
        c3.addStretch(1)
        c3.addWidget(self._s_disk_pill)
        grid.addWidget(disk_card, 1, 0)

        # 4. Evidence-Based System Status Card (Audit + Guard + Defense Posture)
        status_card = make_card(page)
        c4 = QVBoxLayout(status_card)
        c4.setContentsMargins(pad, pad, pad, pad)
        c4.setSpacing(8)
        c4.addWidget(make_label("Verified System Protection", status_card, role="section"))
        self._s_status_desc = make_label(
            "Verified directly from live OS defenses and SysDoc's tamper-evident safety log.",
            status_card,
            role="secondary",
            word_wrap=True,
        )
        c4.addWidget(self._s_status_desc)

        badges_wrap = QVBoxLayout()
        badges_wrap.setSpacing(6)
        self._s_audit_badge = StatusBadge(
            "Safety Log: Pending", tone="neutral", tokens=self._tokens, parent=status_card
        )
        self._s_guard_badge = StatusBadge(
            "Protection Guard: Standard", tone="info", tokens=self._tokens, parent=status_card
        )
        self._s_posture_badge = StatusBadge(
            "System Defenses: Pending", tone="neutral", tokens=self._tokens, parent=status_card
        )
        badges_wrap.addWidget(self._s_audit_badge)
        badges_wrap.addWidget(self._s_guard_badge)
        badges_wrap.addWidget(self._s_posture_badge)
        c4.addLayout(badges_wrap)
        c4.addStretch(1)
        grid.addWidget(status_card, 1, 1)

        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        vbox.addLayout(grid)

        # Live CPU & Memory Trend Chart Card
        trend_card = make_card(page)
        t_lay = QVBoxLayout(trend_card)
        t_lay.setContentsMargins(pad, pad, pad, pad)
        t_lay.setSpacing(6)
        t_lay.addWidget(make_label("Live Processor & Memory Activity", trend_card, role="section"))
        self._s_trend_chart = MultiSeriesChartWidget(
            tokens=self._tokens, y_axis_unit="%", parent=trend_card
        )
        t_lay.addWidget(self._s_trend_chart)
        vbox.addWidget(trend_card)

        # Friendly Quick Actions Card
        qa_card = make_card(page)
        qa_lay = QHBoxLayout(qa_card)
        qa_lay.setContentsMargins(pad, pad - 4, pad, pad - 4)
        qa_lay.setSpacing(8)
        qa_lay.addWidget(make_label("Quick Actions:", qa_card, role="secondary"))

        self._simple_qa_buttons: list[tuple[QPushButton, str]] = []
        for label, icon_name, target in (
            ("Clean Up", "clean_up", "clean_up"),
            ("Protection", "protection", "protection"),
            ("Running Apps", "performance", "performance"),
            ("Free Space", "storage_explorer", "storage_explorer"),
            ("Settings", "settings", "settings"),
        ):
            btn = QPushButton(label.replace("&", "&&"), qa_card)
            btn.setIcon(load_svg_icon(icon_name, self._tokens.ink_primary, size_px=15))
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(
                lambda _checked=False, dest=target: self.navigate_requested.emit(dest)
            )
            self._simple_qa_buttons.append((btn, icon_name))
            qa_lay.addWidget(btn)

        self._simple_refresh_btn = QPushButton("Refresh Snapshot", qa_card)
        self._simple_refresh_btn.setProperty("btnRole", "primary")
        self._simple_refresh_btn.setIcon(
            load_svg_icon("refresh", self._tokens.on_accent, size_px=15)
        )
        self._simple_refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._simple_refresh_btn.clicked.connect(lambda: self.refresh_requested.emit(False))
        qa_lay.addStretch(1)
        qa_lay.addWidget(self._simple_refresh_btn)
        vbox.addWidget(qa_card)
        vbox.addStretch(1)

        return self._wrap_scroll(page)

    def _build_advanced_page(self) -> QScrollArea:
        page = QWidget()
        margin = self._tokens.page_margin_px
        pad = self._tokens.card_pad_px
        gap = self._tokens.section_gap_px
        self._advanced_vbox = QVBoxLayout(page)
        self._advanced_vbox.setContentsMargins(margin, margin, margin, margin)
        self._advanced_vbox.setSpacing(gap)
        vbox = self._advanced_vbox

        # 5-Card High-Density Telemetry Strip
        strip_grid = QGridLayout()
        strip_grid.setSpacing(gap)

        # Card 1: CPU Usage & Thermals
        adv_cpu = make_card(page)
        ac_lay = QVBoxLayout(adv_cpu)
        ac_lay.setContentsMargins(pad - 2, pad - 2, pad - 2, pad - 2)
        ac_lay.setSpacing(5)
        ac_lay.addWidget(make_label("CPU Usage & Thermals", adv_cpu, role="section"))
        ac_val_row = QHBoxLayout()
        ac_val_row.setSpacing(6)
        self._a_cpu_val = make_label("—", adv_cpu, role="title")
        self._a_temp_badge = StatusBadge(
            "Temp: N/A", tone="neutral", tokens=self._tokens, parent=adv_cpu
        )
        ac_val_row.addWidget(self._a_cpu_val)
        ac_val_row.addStretch(1)
        ac_val_row.addWidget(self._a_temp_badge)
        ac_lay.addLayout(ac_val_row)
        self._a_cpu_meta = make_label("—", adv_cpu, role="secondary", word_wrap=True)
        self._a_cpu_spark = SparklineWidget(tokens=self._tokens, parent=adv_cpu)
        ac_lay.addWidget(self._a_cpu_meta)
        ac_lay.addWidget(self._a_cpu_spark)
        strip_grid.addWidget(adv_cpu, 0, 0)

        # Card 2: Memory & Swap Pressure
        adv_mem = make_card(page)
        am_lay = QVBoxLayout(adv_mem)
        am_lay.setContentsMargins(pad - 2, pad - 2, pad - 2, pad - 2)
        am_lay.setSpacing(5)
        am_lay.addWidget(make_label("Memory & Swap Pressure", adv_mem, role="section"))
        self._a_mem_val = make_label("—", adv_mem, role="title")
        self._a_mem_meta = make_label("—", adv_mem, role="secondary", word_wrap=True)
        self._a_mem_pill = ProgressBarPill(tokens=self._tokens, parent=adv_mem)
        self._a_mem_spark = SparklineWidget(
            tokens=self._tokens, line_color=self._tokens.chart_memory, parent=adv_mem
        )
        am_lay.addWidget(self._a_mem_val)
        am_lay.addWidget(self._a_mem_meta)
        am_lay.addWidget(self._a_mem_pill)
        am_lay.addWidget(self._a_mem_spark)
        strip_grid.addWidget(adv_mem, 0, 1)

        # Card 3: Storage Summary
        adv_disk = make_card(page)
        ad_lay = QVBoxLayout(adv_disk)
        ad_lay.setContentsMargins(pad - 2, pad - 2, pad - 2, pad - 2)
        ad_lay.setSpacing(5)
        ad_lay.addWidget(make_label("Storage Summary", adv_disk, role="section"))
        self._a_disk_val = make_label("—", adv_disk, role="title")
        self._a_disk_meta = make_label("—", adv_disk, role="secondary", word_wrap=True)
        self._a_disk_pill = ProgressBarPill(tokens=self._tokens, parent=adv_disk)
        ad_lay.addWidget(self._a_disk_val)
        ad_lay.addWidget(self._a_disk_meta)
        ad_lay.addStretch(1)
        ad_lay.addWidget(self._a_disk_pill)
        strip_grid.addWidget(adv_disk, 0, 2)

        # Card 4: Network & Active Listeners
        adv_net = make_card(page)
        an_lay = QVBoxLayout(adv_net)
        an_lay.setContentsMargins(pad - 2, pad - 2, pad - 2, pad - 2)
        an_lay.setSpacing(5)
        an_lay.addWidget(make_label("Network & Active Listeners", adv_net, role="section"))
        self._a_net_val = make_label("—", adv_net, role="title")
        self._a_net_meta = make_label("—", adv_net, role="secondary", word_wrap=True)
        self._a_net_spark = SparklineWidget(
            tokens=self._tokens,
            line_color=self._tokens.chart_net_rx,
            max_value=None,
            parent=adv_net,
        )
        an_lay.addWidget(self._a_net_val)
        an_lay.addWidget(self._a_net_meta)
        an_lay.addWidget(self._a_net_spark)
        strip_grid.addWidget(adv_net, 0, 3)

        # Card 5: Security & Posture
        adv_sec = make_card(page)
        as_lay = QVBoxLayout(adv_sec)
        as_lay.setContentsMargins(pad - 2, pad - 2, pad - 2, pad - 2)
        as_lay.setSpacing(5)
        as_lay.addWidget(make_label("Security & Posture", adv_sec, role="section"))
        self._a_sec_lock = StatusBadge(
            "Lock: Standard", tone="info", tokens=self._tokens, parent=adv_sec
        )
        self._a_sec_audit = StatusBadge(
            "Audit: Pending", tone="neutral", tokens=self._tokens, parent=adv_sec
        )
        self._a_sec_posture = StatusBadge(
            "Posture: Pending", tone="neutral", tokens=self._tokens, parent=adv_sec
        )
        self._a_sec_meta = make_label("—", adv_sec, role="secondary", word_wrap=True)
        as_lay.addWidget(self._a_sec_lock)
        as_lay.addWidget(self._a_sec_audit)
        as_lay.addWidget(self._a_sec_posture)
        as_lay.addWidget(self._a_sec_meta)
        as_lay.addStretch(1)
        strip_grid.addWidget(adv_sec, 0, 4)

        for col in range(5):
            strip_grid.setColumnStretch(col, 1)
        vbox.addLayout(strip_grid)

        # Middle Split Row: Top Process Telemetry Preview + Advanced Live Timeline
        mid_row = QHBoxLayout()
        mid_row.setSpacing(gap)

        proc_card = make_card(page)
        p_lay = QVBoxLayout(proc_card)
        p_lay.setContentsMargins(pad, pad, pad, pad)
        p_lay.setSpacing(8)
        p_head = QHBoxLayout()
        p_head.addWidget(make_label("Top Process Telemetry (Top 8)", proc_card, role="section"))
        p_head.addStretch(1)
        open_perf_btn = QPushButton("Full Process Table ->", proc_card)
        open_perf_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        open_perf_btn.clicked.connect(lambda: self.navigate_requested.emit("performance"))
        p_head.addWidget(open_perf_btn)
        p_lay.addLayout(p_head)

        self._a_proc_table = QTableWidget(0, 5, proc_card)
        self._a_proc_table.setHorizontalHeaderLabels(["PID", "Process", "State", "CPU %", "RSS"])
        self._a_proc_table.verticalHeader().setVisible(False)
        self._a_proc_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._a_proc_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._a_proc_table.setAlternatingRowColors(True)
        self._a_proc_table.setMinimumHeight(210)
        hdr = self._a_proc_table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        p_lay.addWidget(self._a_proc_table)
        mid_row.addWidget(proc_card, 5)

        chart_card = make_card(page)
        ch_lay = QVBoxLayout(chart_card)
        ch_lay.setContentsMargins(pad, pad, pad, pad)
        ch_lay.setSpacing(8)
        ch_lay.addWidget(
            make_label("Advanced Live Timeline (CPU, Memory & Network)", chart_card, role="section")
        )
        self._a_timeline_chart = MultiSeriesChartWidget(
            tokens=self._tokens, y_axis_unit="%", parent=chart_card
        )
        ch_lay.addWidget(self._a_timeline_chart)
        mid_row.addWidget(chart_card, 6)
        vbox.addLayout(mid_row)

        # Bottom Split Row: Recent Crash/Audit Feed + DEM Readiness & Quick Actions
        bot_row = QHBoxLayout()
        bot_row.setSpacing(gap)

        feed_card = make_card(page)
        f_lay = QVBoxLayout(feed_card)
        f_lay.setContentsMargins(pad, pad, pad, pad)
        f_lay.setSpacing(8)
        f_head = QHBoxLayout()
        f_head.addWidget(
            make_label("Recent OS Error, Crash & Audit Feed (24h)", feed_card, role="section")
        )
        f_head.addStretch(1)
        logs_btn = QPushButton("Diagnostics && Logs ->", feed_card)
        logs_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        logs_btn.clicked.connect(lambda: self.navigate_requested.emit("diagnostics_logs"))
        f_head.addWidget(logs_btn)
        f_lay.addLayout(f_head)
        self._a_feed_list = QListWidget(feed_card)
        self._a_feed_list.setMinimumHeight(140)
        self._a_feed_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._a_feed_list.setTextElideMode(Qt.TextElideMode.ElideRight)
        f_lay.addWidget(self._a_feed_list)
        bot_row.addWidget(feed_card, 6)

        dem_card = make_card(page)
        d_lay = QVBoxLayout(dem_card)
        d_lay.setContentsMargins(pad, pad, pad, pad)
        d_lay.setSpacing(10)
        d_head = QHBoxLayout()
        d_head.addWidget(
            make_label("Developer Environment Readiness (DEM)", dem_card, role="section")
        )
        d_head.addStretch(1)
        reprobe_btn = QPushButton("Re-probe Stacks", dem_card)
        reprobe_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        reprobe_btn.clicked.connect(lambda: self.refresh_requested.emit(True))
        d_head.addWidget(reprobe_btn)
        d_lay.addLayout(d_head)

        dem_badges = QGridLayout()
        dem_badges.setSpacing(8)
        self._dem_python = StatusBadge(
            "Python: Probing…", tone="neutral", tokens=self._tokens, parent=dem_card
        )
        self._dem_rust = StatusBadge(
            "Rust: Probing…", tone="neutral", tokens=self._tokens, parent=dem_card
        )
        self._dem_ccpp = StatusBadge(
            "C/C++ CMake: Probing…", tone="neutral", tokens=self._tokens, parent=dem_card
        )
        self._dem_git = StatusBadge(
            "Git: Probing…", tone="neutral", tokens=self._tokens, parent=dem_card
        )
        dem_badges.addWidget(self._dem_python, 0, 0)
        dem_badges.addWidget(self._dem_rust, 0, 1)
        dem_badges.addWidget(self._dem_ccpp, 1, 0)
        dem_badges.addWidget(self._dem_git, 1, 1)
        d_lay.addLayout(dem_badges)

        self._dem_summary_lbl = make_label(
            "Probing local developer toolchains (shell=False, read-only)…",
            dem_card,
            role="secondary",
            word_wrap=True,
        )
        d_lay.addWidget(self._dem_summary_lbl)

        adv_actions = QHBoxLayout()
        adv_actions.setSpacing(6)
        for label, dest in (
            ("Software & Stacks", "software_stacks"),
            ("Protection", "protection"),
            ("App Settings", "settings"),
        ):
            btn = QPushButton(label.replace("&", "&&"), dem_card)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _c=False, t=dest: self.navigate_requested.emit(t))
            adv_actions.addWidget(btn)
        adv_actions.addStretch(1)
        d_lay.addLayout(adv_actions)
        d_lay.addStretch(1)

        bot_row.addWidget(dem_card, 5)
        vbox.addLayout(bot_row)
        vbox.addStretch(1)

        return self._wrap_scroll(page)

    def set_display_mode(self, mode: DisplayMode) -> None:
        self._mode = mode
        self._stack.setCurrentIndex(0 if mode == "simple" else 1)

    def set_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        m = tokens.page_margin_px
        self._simple_vbox.setContentsMargins(m, m, m, m)
        self._simple_vbox.setSpacing(tokens.section_gap_px)
        self._advanced_vbox.setContentsMargins(m, m, m, m)
        self._advanced_vbox.setSpacing(tokens.section_gap_px)
        for btn, icon_name in self._simple_qa_buttons:
            btn.setIcon(load_svg_icon(icon_name, tokens.ink_primary, size_px=15))
        self._simple_refresh_btn.setIcon(load_svg_icon("refresh", tokens.on_accent, size_px=15))
        for badge in (
            self._simple_host_badge,
            self._s_audit_badge,
            self._s_guard_badge,
            self._s_posture_badge,
            self._a_temp_badge,
            self._a_sec_lock,
            self._a_sec_audit,
            self._a_sec_posture,
            self._dem_python,
            self._dem_rust,
            self._dem_ccpp,
            self._dem_git,
        ):
            badge.set_theme(tokens)

        for pill in (
            self._s_cpu_pill,
            self._s_mem_pill,
            self._s_disk_pill,
            self._a_mem_pill,
            self._a_disk_pill,
        ):
            pill.set_theme(tokens)

        self._s_cpu_spark.set_theme(tokens, line_color=tokens.chart_cpu)
        self._a_cpu_spark.set_theme(tokens, line_color=tokens.chart_cpu)
        self._s_mem_spark.set_theme(tokens, line_color=tokens.chart_memory)
        self._a_mem_spark.set_theme(tokens, line_color=tokens.chart_memory)
        self._a_net_spark.set_theme(tokens, line_color=tokens.chart_net_rx)
        self._s_trend_chart.set_theme(tokens)
        self._a_timeline_chart.set_theme(tokens)

        if self._last_tick is not None:
            self.update_live_tick(self._last_tick)
        if self._last_posture is not None:
            self.update_posture(self._last_posture)

    def set_search_query(self, query: str) -> None:
        self._search_query = query.strip().lower()
        if self._last_tick is not None:
            self._populate_top_processes(self._last_tick)

    def update_live_tick(self, snap: LiveTickSnapshot) -> None:
        self._last_tick = snap
        info = snap.system_info
        notes = snap.availability_notes
        t = self._tokens

        host_label = info.os.hostname or info.os.name or "Local Host"
        os_label = info.os.long_os_version or info.os.name or info.os.arch
        uptime_txt = format_uptime_human(info.os.uptime_seconds)
        self._simple_host_badge.set_badge(
            f"{host_label} \u2022 Up {uptime_txt}",
            tone="ok",
            tooltip=f"OS: {os_label}\nArchitecture: {info.os.arch}\nUptime: {uptime_txt}",
        )

        # CPU
        cpu_pct = info.cpu.global_usage_percent
        cpu_tip = availability_tooltip_for(
            notes, ("cpu", "load_average"), "CPU usage was not sampled on this tick."
        )
        if cpu_pct is None:
            self._s_cpu_hero.setText("Unavailable")
            self._s_cpu_hero.setToolTip(cpu_tip)
            self._s_cpu_desc.setText("CPU usage sample unavailable on this platform/tick.")
            self._s_cpu_pill.set_percent(None, tooltip=cpu_tip)
            self._a_cpu_val.setText("Unavailable")
            self._a_cpu_val.setToolTip(cpu_tip)
        else:
            self._s_cpu_hero.setText(f"{cpu_pct:.1f}%")
            self._s_cpu_hero.setToolTip("")
            if cpu_pct < 35.0:
                self._s_cpu_desc.setText("Light processor load — plenty of responsiveness.")
            elif cpu_pct < 75.0:
                self._s_cpu_desc.setText("Moderate processor workload active.")
            else:
                self._s_cpu_desc.setText("Heavy processor utilization detected.")
            self._s_cpu_pill.set_percent(cpu_pct)
            self._a_cpu_val.setText(f"{cpu_pct:.1f}%")
            self._a_cpu_val.setToolTip("")

        phys = info.cpu.physical_core_count
        cores_str = (
            f"{phys}P / {info.cpu.logical_core_count}L cores"
            if phys is not None
            else f"{info.cpu.logical_core_count} logical cores"
        )
        freq_str = (
            f"{info.cpu.frequency_mhz} MHz" if info.cpu.frequency_mhz is not None else "Freq N/A"
        )
        if info.cpu.load_average is not None:
            la = info.cpu.load_average
            load_str = f"Load {la.one_min:.2f}/{la.five_min:.2f}/{la.fifteen_min:.2f}"
        else:
            load_str = "Load avg N/A"
        self._a_cpu_meta.setText(
            f"{info.cpu.brand or 'CPU'} \u2022 {cores_str} \u2022 {freq_str} \u2022 {load_str}"
        )
        self._a_cpu_meta.setToolTip(cpu_tip if info.cpu.load_average is None else "")

        if snap.peak_temp_celsius is not None:
            temp_tone = (
                "crit"
                if snap.peak_temp_celsius >= 90.0
                else ("warn" if snap.peak_temp_celsius >= 78.0 else "ok")
            )
            self._a_temp_badge.set_badge(
                f"{snap.peak_temp_celsius:.1f} \u00b0C",
                tone=temp_tone,
                tooltip="Peak unprivileged user-space thermal sensor reading.",
            )
        else:
            temp_tip = availability_tooltip_for(
                notes,
                ("sensor", "temp", "thermal", "hwmon"),
                "Unprivileged user-space thermal sensors are unavailable on this host.",
            )
            self._a_temp_badge.set_badge("Temp: N/A", tone="neutral", tooltip=temp_tip)

        self._s_cpu_spark.set_series(
            snap.cpu_history,
            unavailable_reason=cpu_tip if not snap.cpu_history else None,
        )
        self._a_cpu_spark.set_series(
            snap.cpu_history,
            unavailable_reason=cpu_tip if not snap.cpu_history else None,
        )

        # Memory
        mem = info.memory
        mem_pct = mem.usage_percent
        if mem.available_bytes is not None:
            self._s_mem_hero.setText(f"{format_bytes(mem.available_bytes)} free")
        else:
            self._s_mem_hero.setText(f"{format_bytes(mem.used_bytes)} used")
        pct_str = f" ({mem_pct:.1f}%)" if mem_pct is not None else ""
        self._s_mem_desc.setText(
            f"Using {format_bytes(mem.used_bytes)} of {format_bytes(mem.total_bytes)}{pct_str}"
        )
        self._s_mem_pill.set_percent(mem_pct)
        self._s_mem_spark.set_series(snap.memory_history)

        self._a_mem_val.setText(f"{mem_pct:.1f}%" if mem_pct is not None else "Unavailable")
        swap_str = (
            f"Swap {format_bytes(mem.used_swap_bytes)} / {format_bytes(mem.total_swap_bytes)}"
            if mem.total_swap_bytes > 0
            else "Swap 0 B"
        )
        self._a_mem_meta.setText(
            f"RSS {format_bytes(mem.used_bytes)} / "
            f"{format_bytes(mem.total_bytes)} \u2022 {swap_str}"
        )
        self._a_mem_pill.set_percent(mem_pct)
        self._a_mem_spark.set_series(snap.memory_history)

        # Storage
        local_disks = [d for d in info.disks if d.total_bytes > 0]
        if local_disks:
            # Deduplicate identical mount points/devices conservatively by mount_point
            seen_mounts: set[str] = set()
            unique_disks = []
            for d in local_disks:
                if d.mount_point not in seen_mounts:
                    seen_mounts.add(d.mount_point)
                    unique_disks.append(d)
            tot_b = sum(d.total_bytes for d in unique_disks)
            avail_b = sum(d.available_bytes for d in unique_disks)
            used_b = sum(d.used_bytes for d in unique_disks)
            used_pct = (used_b / tot_b * 100.0) if tot_b > 0 else None
            primary = unique_disks[0]
            self._s_disk_hero.setText(f"{format_bytes(avail_b)} free")
            self._s_disk_desc.setText(
                f"{len(unique_disks)} volume(s) \u2022 Primary {primary.mount_point} "
                f"({format_bytes(primary.available_bytes)} free / "
                f"{format_bytes(primary.total_bytes)})"
            )
            self._s_disk_pill.set_percent(used_pct)
            self._a_disk_val.setText(f"{format_bytes(avail_b)} free")
            self._a_disk_meta.setText(
                f"Used {format_bytes(used_b)} / {format_bytes(tot_b)} across "
                f"{len(unique_disks)} mount(s) ({primary.file_system or primary.kind})"
            )
            self._a_disk_pill.set_percent(used_pct)
        else:
            self._s_disk_hero.setText("Unavailable")
            self._s_disk_desc.setText("No mounted local storage volumes reported.")
            self._s_disk_pill.set_percent(None)
            self._a_disk_val.setText("Unavailable")
            self._a_disk_meta.setText("No mounted local storage volumes reported.")
            self._a_disk_pill.set_percent(None)

        # Network & Listeners
        rx_txt = format_rate_mbps(snap.current_net_rx_mbps, warming_up=snap.net_warming_up)
        tx_txt = format_rate_mbps(snap.current_net_tx_mbps, warming_up=snap.net_warming_up)
        net_tip = availability_tooltip_for(
            notes,
            ("network", "throughput", "socket", "connection"),
            "Warm throughput requires at least two consecutive serve samples.",
        )
        if snap.current_net_rx_mbps is not None or snap.current_net_tx_mbps is not None:
            self._a_net_val.setText(f"\u2193 {rx_txt}  \u2191 {tx_txt}")
            self._a_net_val.setToolTip("")
        else:
            self._a_net_val.setText(rx_txt)
            self._a_net_val.setToolTip(net_tip)

        up_nics = (
            sum(
                1
                for nic in snap.network_interfaces.interfaces
                if nic.is_up and nic.interface_type.lower() != "loopback"
            )
            if snap.network_interfaces is not None
            else 0
        )
        gw = (
            snap.network_interfaces.default_gateway
            if snap.network_interfaces is not None and snap.network_interfaces.default_gateway
            else "N/A"
        )
        if snap.network_connections is not None:
            total_conn = snap.network_connections.total_connection_count
            listeners = sum(
                1
                for c in snap.network_connections.connections
                if c.state.upper() in ("LISTEN", "LISTENING", "UNCONN")
            )
            conn_summary = f"{total_conn} sockets ({listeners} listeners)"
        else:
            conn_summary = "Sockets unavailable"
        self._a_net_meta.setText(f"{up_nics} active NIC(s) \u2022 GW {gw} \u2022 {conn_summary}")
        self._a_net_spark.set_series(
            snap.net_rx_mbps_history,
            unavailable_reason=net_tip if not snap.net_rx_mbps_history else None,
        )

        # Charts
        net_status = "Warming up…" if snap.net_warming_up else "Unavailable"
        self._s_trend_chart.set_series_list(
            [
                ChartSeries(
                    key="cpu",
                    label="CPU",
                    unit="%",
                    color=t.chart_cpu,
                    values=snap.cpu_history,
                    fixed_max=100.0,
                ),
                ChartSeries(
                    key="mem",
                    label="Memory",
                    unit="%",
                    color=t.chart_memory,
                    values=snap.memory_history,
                    fixed_max=100.0,
                ),
            ]
        )
        self._a_timeline_chart.set_series_list(
            [
                ChartSeries(
                    key="cpu",
                    label="CPU",
                    unit="%",
                    color=t.chart_cpu,
                    values=snap.cpu_history,
                    fixed_max=100.0,
                ),
                ChartSeries(
                    key="mem",
                    label="Memory",
                    unit="%",
                    color=t.chart_memory,
                    values=snap.memory_history,
                    fixed_max=100.0,
                ),
                ChartSeries(
                    key="rx",
                    label="Net RX",
                    unit="Mbps",
                    color=t.chart_net_rx,
                    values=snap.net_rx_mbps_history,
                    fixed_max=None,
                    status_note=net_status,
                ),
                ChartSeries(
                    key="tx",
                    label="Net TX",
                    unit="Mbps",
                    color=t.chart_net_tx,
                    values=snap.net_tx_mbps_history,
                    fixed_max=None,
                    status_note=net_status,
                ),
            ]
        )

        self._populate_top_processes(snap)

    def _populate_top_processes(self, snap: LiveTickSnapshot) -> None:
        rows = snap.top_processes.processes[:8]
        if self._search_query:
            rows = [
                p
                for p in snap.filtered_processes.processes
                if self._search_query in p.name.lower() or self._search_query in str(p.pid)
            ][:8]

        proc_tip = availability_tooltip_for(
            snap.availability_notes,
            ("process", "cpu"),
            "Process field restricted by unprivileged OS boundary.",
        )

        self._a_proc_table.setRowCount(len(rows))
        for r_idx, proc in enumerate(rows):
            self._a_proc_table.setRowHeight(r_idx, self._tokens.table_row_height_px)
            pid_item = QTableWidgetItem(str(proc.pid))
            name_txt = f"{proc.name} [restricted]" if proc.access_restricted else proc.name
            name_item = QTableWidgetItem(name_txt)
            if proc.exe_path:
                name_item.setToolTip(proc.exe_path)
            elif proc.access_restricted:
                name_item.setToolTip(proc_tip)
            state_item = QTableWidgetItem(proc.status)

            if proc.cpu_usage_percent is None:
                cpu_item = QTableWidgetItem("Unavailable")
                cpu_item.setToolTip(proc_tip)
            else:
                cpu_item = QTableWidgetItem(f"{proc.cpu_usage_percent:.1f}%")
            cpu_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            rss_item = QTableWidgetItem(format_bytes(proc.memory_rss_bytes))
            rss_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            self._a_proc_table.setItem(r_idx, 0, pid_item)
            self._a_proc_table.setItem(r_idx, 1, name_item)
            self._a_proc_table.setItem(r_idx, 2, state_item)
            self._a_proc_table.setItem(r_idx, 3, cpu_item)
            self._a_proc_table.setItem(r_idx, 4, rss_item)

    def update_posture(self, posture: SystemPostureSnapshot) -> None:
        self._last_posture = posture

        # Guard LockMode
        if posture.guard_status is not None:
            gs = posture.guard_status
            lm_lbl = format_lock_mode_label(gs.lock_mode)
            lm_tone = (
                "warn"
                if gs.lock_mode == "elevated_maintenance"
                else ("neutral" if gs.lock_mode == "locked" else "info")
            )
            lm_tip = (
                f"Active LockMode: {gs.lock_mode} (source: {gs.lock_mode_source})\n"
                f"Guard data dir: {gs.data_dir}\n"
                f"User deny zones active: {len(gs.user_deny_zones)}"
            )
            self._s_guard_badge.set_badge(
                f"Protection Guard: {lm_lbl}", tone=lm_tone, tooltip=lm_tip
            )
            self._a_sec_lock.set_badge(f"Lock: {lm_lbl}", tone=lm_tone, tooltip=lm_tip)

        # Audit Chain
        if posture.audit_verify is not None:
            av = posture.audit_verify
            if av.valid:
                state_word = (
                    f"Verified ({av.entries_checked} entries)"
                    if av.file_exists
                    else "Verified (Fresh install)"
                )
                short_audit = f"Valid ({av.entries_checked})" if av.file_exists else "Valid (Fresh)"
                tip = f"Audit log: {av.audit_path}\nLast hash: {av.last_hash or 'genesis'}"
                self._s_audit_badge.set_badge(f"Safety Log: {state_word}", tone="ok", tooltip=tip)
                self._a_sec_audit.set_badge(f"Audit: {short_audit}", tone="ok", tooltip=tip)
            else:
                reason = av.failure_reason or "Hash chain verification failed"
                self._s_audit_badge.set_badge("Safety Log: Corrupted", tone="crit", tooltip=reason)
                self._a_sec_audit.set_badge("Audit: Corrupted", tone="crit", tooltip=reason)

        # Security Posture (Tier 1)
        if posture.security_posture is not None:
            sp = posture.security_posture
            av_on = sp.antivirus.realtime_protection_enabled
            fw_state = sp.firewall.status.lower()
            fde_state = sp.disk_encryption.status.lower()
            anomalies = sp.hygiene_summary.anomaly_count

            posture_tip_lines = [
                f"Antivirus: {sp.antivirus.provider or 'Unknown'} "
                f"(realtime={av_on if av_on is not None else 'Unavailable'})",
                f"Firewall: {sp.firewall.provider or 'OS'} ({sp.firewall.status})",
                f"Disk Encryption: {sp.disk_encryption.provider or 'OS'} "
                f"({sp.disk_encryption.status})",
                f"Startup/Task Hygiene: {anomalies} anomaly(s) across "
                f"{sp.hygiene_summary.inspected_targets} inspected target(s)",
            ]
            for note in sp.availability_notes:
                posture_tip_lines.append(f"Note ({note.field}): {note.reason}")
            p_tip = "\n".join(posture_tip_lines)

            if av_on is False or fw_state == "disabled":
                p_tone = "crit"
                p_txt = f"Defense Posture: Action Needed ({anomalies} hygiene flags)"
                p_short = "Posture: Action Needed"
            elif anomalies > 0 or sp.reboot_pending.reboot_required:
                p_tone = "warn"
                extra = (
                    "Reboot Pending"
                    if sp.reboot_pending.reboot_required
                    else f"{anomalies} hygiene anomaly"
                )
                p_txt = f"Defense Posture: Review ({extra})"
                p_short = f"Posture: Review ({anomalies})"
            elif av_on is True or fw_state == "enabled" or fde_state == "enabled":
                p_tone = "ok"
                p_txt = f"Defense Posture: Active ({anomalies} hygiene anomalies)"
                p_short = "Posture: Active"
            else:
                p_tone = "neutral"
                p_txt = "Defense Posture: Partial / Unprivileged"
                p_short = "Posture: Unprivileged"

            self._s_posture_badge.set_badge(p_txt, tone=p_tone, tooltip=p_tip)
            self._a_sec_posture.set_badge(p_short, tone=p_tone, tooltip=p_tip)
            self._a_sec_meta.setText(
                f"FW: {sp.firewall.status} \u2022 FDE: {sp.disk_encryption.status} \u2022 "
                f"Hygiene: {anomalies}/{sp.hygiene_summary.inspected_targets}"
            )
            self._a_sec_meta.setToolTip(p_tip)

        # Recent OS Error / Crash & Audit Feed
        self._a_feed_list.clear()
        feed_count = 0
        if posture.logs_recent is not None:
            for ev in posture.logs_recent.events[:8]:
                compact_summary = " ".join(ev.summary.split())
                if len(compact_summary) > 120:
                    compact_summary = compact_summary[:117] + "…"
                item = QListWidgetItem(
                    f"[{ev.severity.upper()}] {ev.timestamp_iso} \u2022 "
                    f"{ev.source}: {compact_summary}"
                )
                full_tip = ev.summary if not ev.details else f"{ev.summary}\n\n{ev.details}"
                item.setToolTip(full_tip)
                self._a_feed_list.addItem(item)
                feed_count += 1

        if posture.audit_recent is not None:
            for entry in posture.audit_recent.entries[:6]:
                ts = datetime.fromtimestamp(entry.timestamp_epoch_ms / 1000.0, tz=UTC).strftime(
                    "%Y-%m-%d %H:%M:%S UTC"
                )
                item = QListWidgetItem(
                    f"[AUDIT #{entry.sequence}] {ts} \u2022 {entry.operation} ({entry.status})"
                )
                item.setToolTip(f"Entry hash: {entry.entry_hash}\nLockMode: {entry.lock_mode}")
                self._a_feed_list.addItem(item)
                feed_count += 1

        if feed_count == 0:
            note_txt = (
                "No recent OS error/crash events or audit mutations recorded in the last 24h."
            )
            if posture.logs_recent is not None and posture.logs_recent.availability_notes:
                note_txt += f" ({posture.logs_recent.availability_notes[0].reason})"
            self._a_feed_list.addItem(QListWidgetItem(note_txt))

        # DEM Stack Readiness Badges (`Python`, `Rust`, `C/C++ CMake`, `Git`)
        if posture.env_report is not None:
            env = posture.env_report
            tools_by_name = {t.name: t for t in env.tools}

            py_st = env.stacks.get("python")
            py_tool = tools_by_name.get("python")
            if py_st is not None and py_st.ready:
                ver = f" {py_tool.version}" if py_tool and py_tool.version else ""
                self._dem_python.set_badge(
                    f"Python:{ver or ' Ready'}", tone="ok", tooltip=py_st.summary
                )
            else:
                self._dem_python.set_badge(
                    "Python: Missing",
                    tone="warn",
                    tooltip=py_st.summary if py_st else "Python toolchain missing",
                )

            rs_st = env.stacks.get("rust")
            rs_tool = tools_by_name.get("rustc")
            if rs_st is not None and rs_st.ready:
                ver = f" {rs_tool.version}" if rs_tool and rs_tool.version else ""
                self._dem_rust.set_badge(
                    f"Rust:{ver or ' Ready'}", tone="ok", tooltip=rs_st.summary
                )
            else:
                self._dem_rust.set_badge(
                    "Rust: Missing",
                    tone="warn",
                    tooltip=rs_st.summary if rs_st else "Rust toolchain missing",
                )

            c_st = env.stacks.get("c")
            cpp_st = env.stacks.get("cpp")
            cmake_tool = tools_by_name.get("cmake")
            c_ready = bool(c_st and c_st.ready and cpp_st and cpp_st.ready)
            c_partial = bool((c_st and c_st.ready) or (cpp_st and cpp_st.ready))
            ccpp_tip = "\n".join(s.summary for s in (c_st, cpp_st) if s is not None)
            if c_ready:
                ver = f" ({cmake_tool.version})" if cmake_tool and cmake_tool.version else ""
                self._dem_ccpp.set_badge(f"C/C++ CMake: Ready{ver}", tone="ok", tooltip=ccpp_tip)
            elif c_partial:
                self._dem_ccpp.set_badge("C/C++ CMake: Partial", tone="warn", tooltip=ccpp_tip)
            else:
                self._dem_ccpp.set_badge("C/C++ CMake: Missing", tone="neutral", tooltip=ccpp_tip)

            git_tool = tools_by_name.get("git")
            if git_tool is not None and git_tool.status == "available":
                ver = f" {git_tool.version}" if git_tool.version else " Ready"
                self._dem_git.set_badge(
                    f"Git:{ver}",
                    tone="ok",
                    tooltip=f"Path: {git_tool.path or 'PATH'}",
                )
            else:
                self._dem_git.set_badge(
                    "Git: Missing",
                    tone="warn",
                    tooltip=(
                        git_tool.remediation
                        if git_tool and git_tool.remediation
                        else "Git not found on PATH."
                    ),
                )

            ready_count = sum(1 for st in env.stacks.values() if st.ready)
            self._dem_summary_lbl.setText(
                f"{ready_count}/{len(env.stacks)} language stacks ready on "
                f"{env.os_name} ({env.arch}) \u2022 Python runtime {env.python_runtime}."
            )

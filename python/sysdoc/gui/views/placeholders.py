"""Live read-only inspection panels for Advanced secondary tabs (zero CLI command boxes)."""

from __future__ import annotations

from dataclasses import dataclass

from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sysdoc.gui.bridge import LiveTickSnapshot, SystemPostureSnapshot
from sysdoc.gui.icons import load_svg_pixmap
from sysdoc.gui.theme import ThemeTokens
from sysdoc.gui.views._helpers import make_card, make_label
from sysdoc.gui.widgets import StatusBadge


@dataclass(frozen=True)
class ReadOnlyStubSpec:
    view_key: str
    icon_name: str
    title: str
    subtitle: str


STUB_SPECS: dict[str, ReadOnlyStubSpec] = {
    "software_stacks": ReadOnlyStubSpec(
        view_key="software_stacks",
        icon_name="software_stacks",
        title="Software & Developer Stacks",
        subtitle=(
            "Live read-only toolchain readiness across Python, Rust, C, C++, CMake, and Git."
        ),
    ),
    "diagnostics_logs": ReadOnlyStubSpec(
        view_key="diagnostics_logs",
        icon_name="diagnostics_logs",
        title="Diagnostics & Recent OS Logs",
        subtitle=("Bounded 24-hour unprivileged OS warning, error, and crash dump metadata feed."),
    ),
    "tuning_baselines": ReadOnlyStubSpec(
        view_key="tuning_baselines",
        icon_name="tuning_baselines",
        title="Tuning Levers, Startup Items & Golden Baselines",
        subtitle=(
            "Live read-only summary of discovered startup entries and reversible power-plan "
            "tuning levers."
        ),
    ),
    "schedules_tasks": ReadOnlyStubSpec(
        view_key="schedules_tasks",
        icon_name="schedules_tasks",
        title="Schedules & Background Checks",
        subtitle=(
            "Live read-only status of opt-in SysDoc scheduled checks and background presets."
        ),
    ),
}


class ReadOnlyInspectionView(QWidget):
    """Themed read-only inspection view displaying live telemetry summaries (zero CLI walls)."""

    def __init__(
        self,
        spec: ReadOnlyStubSpec,
        *,
        tokens: ThemeTokens,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._spec = spec
        self._tokens = tokens
        self._last_tick: LiveTickSnapshot | None = None
        self._last_posture: SystemPostureSnapshot | None = None

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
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

        # Header Card
        hdr_card = make_card(canvas)
        h_lay = QVBoxLayout(hdr_card)
        h_lay.setContentsMargins(pad, pad, pad, pad)
        h_lay.setSpacing(8)
        top_row = QHBoxLayout()
        top_row.setSpacing(10)
        self._icon_lbl = make_label("", hdr_card)
        self._icon_lbl.setFixedSize(24, 24)
        self._icon_lbl.setPixmap(load_svg_pixmap(spec.icon_name, tokens.accent, size_px=22))
        top_row.addWidget(self._icon_lbl)
        top_row.addWidget(make_label(spec.title, hdr_card, role="title"))
        top_row.addStretch(1)
        self._mode_badge = StatusBadge(
            "Live Read-Only Status", tone="info", tokens=tokens, parent=hdr_card
        )
        top_row.addWidget(self._mode_badge)
        h_lay.addLayout(top_row)
        h_lay.addWidget(make_label(spec.subtitle, hdr_card, role="secondary", word_wrap=True))
        self._canvas_layout.addWidget(hdr_card)

        # Live Read-Only Data Table Card
        data_card = make_card(canvas)
        d_lay = QVBoxLayout(data_card)
        d_lay.setContentsMargins(pad, pad, pad, pad)
        d_lay.setSpacing(10)
        self._summary_lbl = make_label(
            "Collecting live read-only snapshot…",
            data_card,
            role="section",
            word_wrap=True,
        )
        d_lay.addWidget(self._summary_lbl)

        self._table = QTableWidget(0, 3, data_card)
        self._table.setHorizontalHeaderLabels(["Item / Source", "State / Value", "Details"])
        self._table.verticalHeader().setVisible(False)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setAlternatingRowColors(True)
        self._table.setMinimumHeight(240)
        hdr = self._table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        d_lay.addWidget(self._table)
        self._canvas_layout.addWidget(data_card)
        self._canvas_layout.addStretch(1)

    def set_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        m = tokens.page_margin_px
        self._canvas_layout.setContentsMargins(m, m, m, m)
        self._canvas_layout.setSpacing(tokens.section_gap_px)
        self._icon_lbl.setPixmap(load_svg_pixmap(self._spec.icon_name, tokens.accent, size_px=22))
        self._mode_badge.set_theme(tokens)
        self._refresh_table()

    def update_live_tick(self, snap: LiveTickSnapshot) -> None:
        self._last_tick = snap

    def update_posture(self, posture: SystemPostureSnapshot) -> None:
        self._last_posture = posture
        self._refresh_table()

    def _set_rows(self, rows: list[tuple[str, str, str]]) -> None:
        self._table.setRowCount(len(rows))
        for idx, (col0, col1, col2) in enumerate(rows):
            self._table.setRowHeight(idx, self._tokens.table_row_height_px)
            self._table.setItem(idx, 0, QTableWidgetItem(col0))
            self._table.setItem(idx, 1, QTableWidgetItem(col1))
            self._table.setItem(idx, 2, QTableWidgetItem(col2))

    def _refresh_table(self) -> None:
        key = self._spec.view_key
        posture = self._last_posture
        rows: list[tuple[str, str, str]] = []

        if key == "software_stacks":
            if posture and posture.env_report:
                for tool in posture.env_report.tools:
                    ver = tool.version or tool.status
                    det = tool.path or (tool.remediation or "")
                    rows.append((tool.name, f"{tool.status} ({ver})", det))
                ready_n = sum(1 for s in posture.env_report.stacks.values() if s.ready)
                self._summary_lbl.setText(
                    f"Developer Toolchains: {ready_n}/{len(posture.env_report.stacks)} stacks ready"
                )
            self._set_rows(rows)
            return

        if key == "diagnostics_logs":
            if posture and posture.logs_recent:
                for ev in posture.logs_recent.events[:25]:
                    rows.append(
                        (f"{ev.severity.upper()} \u2022 {ev.source}", ev.timestamp_iso, ev.summary)
                    )
                self._summary_lbl.setText(
                    f"Recent OS Events ({posture.logs_recent.returned_count} returned)"
                )
            self._set_rows(rows)
            return

        if key == "tuning_baselines":
            if posture and posture.tuning_list:
                for lv in posture.tuning_list.levers:
                    rows.append(
                        (lv.title, lv.current_label or "Unavailable", f"Backend: {lv.backend}")
                    )
            if posture and posture.startup_list:
                sl = posture.startup_list
                rows.append(
                    (
                        "Startup Entries",
                        f"{sl.total_count} discovered",
                        f"{sl.modifiable_count} user-modifiable entry(s)",
                    )
                )
            self._summary_lbl.setText("Discovered Reversible Tuning Levers & Startup Summary")
            self._set_rows(rows)
            return

        if key == "schedules_tasks":
            if posture and isinstance(posture.schedule_status, dict):
                presets = (
                    posture.schedule_status.get("schedules")
                    or posture.schedule_status.get("presets")
                    or []
                )
                if isinstance(presets, list):
                    for item in presets:
                        if isinstance(item, dict):
                            name = str(item.get("preset", "preset"))
                            inst = "Installed" if item.get("installed") else "Not Installed"
                            det = str(
                                item.get("artifact_path")
                                or item.get("backend")
                                or "Read-only preset"
                            )
                            rows.append((name, inst, det))
                self._summary_lbl.setText("Opt-In Read-Only SysDoc Schedule Presets")
            self._set_rows(rows)

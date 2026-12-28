"""Custom `QPainter` visualizations, tactile controls, and Guard review dialog for SysDoc GUI."""

from __future__ import annotations

from sysdoc.gui.widgets.charts import (
    ChartSeries,
    MultiSeriesChartWidget,
    ProgressBarPill,
    SegmentedToggle,
    SparklineWidget,
    StatusBadge,
    build_smooth_bezier_path,
)
from sysdoc.gui.widgets.confirm_dialog import (
    ReviewConfirmDialog,
    ReviewConfirmSpec,
    ReviewTargetRow,
)
from sysdoc.gui.widgets.controls import (
    PillDoubleSpinBox,
    PillSpinBox,
    ToggleSwitch,
)

__all__ = [
    "ChartSeries",
    "MultiSeriesChartWidget",
    "PillDoubleSpinBox",
    "PillSpinBox",
    "ProgressBarPill",
    "ReviewConfirmDialog",
    "ReviewConfirmSpec",
    "ReviewTargetRow",
    "SegmentedToggle",
    "SparklineWidget",
    "StatusBadge",
    "ToggleSwitch",
    "build_smooth_bezier_path",
]

"""Custom `QPainter` widgets (`SparklineWidget`, `MultiSeriesChartWidget`, `ProgressBarPill`)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import (
    QColor,
    QFont,
    QIcon,
    QLinearGradient,
    QMouseEvent,
    QPainter,
    QPainterPath,
    QPaintEvent,
    QPen,
)
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QToolTip,
    QWidget,
)

from sysdoc.gui.settings import GuiPreferences
from sysdoc.gui.theme import ThemeTokens, resolve_theme_tokens

BadgeTone = Literal["ok", "warn", "crit", "info", "neutral"]


def _default_tokens() -> ThemeTokens:
    return resolve_theme_tokens(GuiPreferences())


def build_smooth_bezier_path(
    points: Sequence[QPointF],
    *,
    min_y: float,
    max_y: float,
) -> QPainterPath:
    """Build a smooth Y-clamped cubic Bézier `QPainterPath` (`cubicTo`) without overshooting."""
    if not points:
        return QPainterPath()
    path = QPainterPath(points[0])
    n = len(points)
    if n == 1:
        return path
    if n == 2:
        p0, p1 = points[0], points[1]
        dx = (p1.x() - p0.x()) * 0.42
        cp1 = QPointF(p0.x() + dx, p0.y())
        cp2 = QPointF(p1.x() - dx, p1.y())
        path.cubicTo(cp1, cp2, p1)
        return path

    # Compute clamped secant slopes for smooth monotone cubic segments.
    tangents: list[float] = []
    for i in range(n):
        if i == 0:
            dx = max(points[1].x() - points[0].x(), 1e-6)
            m = (points[1].y() - points[0].y()) / dx
        elif i == n - 1:
            dx = max(points[n - 1].x() - points[n - 2].x(), 1e-6)
            m = (points[n - 1].y() - points[n - 2].y()) / dx
        else:
            dx_prev = max(points[i].x() - points[i - 1].x(), 1e-6)
            dx_next = max(points[i + 1].x() - points[i].x(), 1e-6)
            m_prev = (points[i].y() - points[i - 1].y()) / dx_prev
            m_next = (points[i + 1].y() - points[i].y()) / dx_next
            m = 0.0 if (m_prev * m_next <= 0.0) else (m_prev + m_next) * 0.5
        tangents.append(m)

    for i in range(n - 1):
        p0 = points[i]
        p1 = points[i + 1]
        seg_dx = p1.x() - p0.x()
        c1_y = max(min_y, min(max_y, p0.y() + tangents[i] * seg_dx / 3.0))
        c2_y = max(min_y, min(max_y, p1.y() - tangents[i + 1] * seg_dx / 3.0))
        cp1 = QPointF(p0.x() + seg_dx / 3.0, c1_y)
        cp2 = QPointF(p1.x() - seg_dx / 3.0, c2_y)
        path.cubicTo(cp1, cp2, p1)

    return path


class SparklineWidget(QWidget):
    """Antialiased cubic Bézier mini-trend sparkline with soft gradient fill."""

    def __init__(
        self,
        *,
        tokens: ThemeTokens | None = None,
        line_color: str | None = None,
        min_value: float = 0.0,
        max_value: float | None = 100.0,
        capacity: int = 60,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._tokens = tokens or _default_tokens()
        self._custom_color = line_color
        self._min_value = min_value
        self._max_value = max_value
        self._capacity = max(4, capacity)
        self._values: tuple[float, ...] = ()
        self._unavailable_label: str | None = None
        self.setMinimumHeight(42)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    @property
    def values(self) -> tuple[float, ...]:
        return self._values

    def set_theme(self, tokens: ThemeTokens, *, line_color: str | None = None) -> None:
        self._tokens = tokens
        if line_color is not None:
            self._custom_color = line_color
        self.update()

    def set_series(
        self,
        values: Sequence[float],
        *,
        unavailable_reason: str | None = None,
    ) -> None:
        trimmed = tuple(float(v) for v in values[-self._capacity :])
        self._values = trimmed
        self._unavailable_label = unavailable_reason
        if unavailable_reason:
            self.setToolTip(unavailable_reason)
        elif not trimmed:
            self.setToolTip("")
        self.update()

    def paintEvent(self, _event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        rect = QRectF(self.rect()).adjusted(2.0, 5.0, -5.0, -4.0)
        if rect.width() <= 4 or rect.height() <= 4:
            painter.end()
            return

        stroke_hex = self._custom_color or self._tokens.accent
        stroke_color = QColor(stroke_hex)

        if not self._values:
            pen = QPen(QColor(self._tokens.border), 1.2, Qt.PenStyle.DashLine)
            painter.setPen(pen)
            mid_y = rect.center().y()
            painter.drawLine(QPointF(rect.left(), mid_y), QPointF(rect.right(), mid_y))
            if self._unavailable_label:
                painter.setPen(QColor(self._tokens.ink_muted))
                font = QFont(self._tokens.ui_font_family_primary)
                font.setPixelSize(self._tokens.font_xs_px)
                painter.setFont(font)
                painter.drawText(
                    rect,
                    Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                    "Unavailable",
                )
            painter.end()
            return

        lo = self._min_value
        hi = (
            self._max_value
            if self._max_value is not None
            else max(max(self._values) * 1.15, lo + 1.0)
        )
        span = max(hi - lo, 1e-6)

        samples = self._values
        count = len(samples)
        points: list[QPointF] = []
        if count == 1:
            norm = max(0.0, min(1.0, (samples[0] - lo) / span))
            y = rect.bottom() - norm * rect.height()
            points = [QPointF(rect.left(), y), QPointF(rect.right(), y)]
        else:
            step_x = rect.width() / float(max(count - 1, 1))
            for idx, val in enumerate(samples):
                norm = max(0.0, min(1.0, (val - lo) / span))
                x = rect.left() + idx * step_x
                y = rect.bottom() - norm * rect.height()
                points.append(QPointF(x, y))

        line_path = build_smooth_bezier_path(points, min_y=rect.top(), max_y=rect.bottom())

        area_path = QPainterPath(line_path)
        area_path.lineTo(QPointF(points[-1].x(), rect.bottom()))
        area_path.lineTo(QPointF(points[0].x(), rect.bottom()))
        area_path.closeSubpath()

        grad = QLinearGradient(0.0, rect.top(), 0.0, rect.bottom())
        top_fill = QColor(stroke_color)
        top_fill.setAlpha(78 if self._tokens.scheme == "dark" else 56)
        bot_fill = QColor(stroke_color)
        bot_fill.setAlpha(4)
        grad.setColorAt(0.0, top_fill)
        grad.setColorAt(1.0, bot_fill)
        painter.fillPath(area_path, grad)

        pen = QPen(stroke_color, 2.1)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.setPen(pen)
        painter.drawPath(line_path)

        last_pt = points[-1]
        halo = QColor(stroke_color)
        halo.setAlpha(60)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(halo)
        painter.drawEllipse(last_pt, 5.5, 5.5)
        painter.setBrush(stroke_color)
        painter.drawEllipse(last_pt, 3.0, 3.0)
        painter.end()


@dataclass(frozen=True)
class ChartSeries:
    """Single plottable metric series for `MultiSeriesChartWidget`."""

    key: str
    label: str
    unit: str
    color: str
    values: tuple[float, ...]
    fixed_max: float | None = 100.0
    status_note: str | None = None


class MultiSeriesChartWidget(QWidget):
    """Custom `QPainter` cubic Bézier multi-series timeline with grid, legend & hover callout."""

    def __init__(
        self,
        *,
        tokens: ThemeTokens | None = None,
        capacity: int = 60,
        y_axis_unit: str = "%",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._tokens = tokens or _default_tokens()
        self._capacity = max(10, capacity)
        self._y_axis_unit = y_axis_unit
        self._series: tuple[ChartSeries, ...] = ()
        self._hover_pos: QPointF | None = None
        self._empty_message = "Collecting warm telemetry samples…"
        self.setMouseTracking(True)
        self.setMinimumHeight(195)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

    @property
    def series(self) -> tuple[ChartSeries, ...]:
        return self._series

    def set_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        self.update()

    def set_empty_message(self, message: str) -> None:
        self._empty_message = message
        self.update()

    def set_series_list(self, series_list: Sequence[ChartSeries]) -> None:
        normalized: list[ChartSeries] = []
        for item in series_list:
            normalized.append(
                ChartSeries(
                    key=item.key,
                    label=item.label,
                    unit=item.unit,
                    color=item.color,
                    values=tuple(float(v) for v in item.values[-self._capacity :]),
                    fixed_max=item.fixed_max,
                    status_note=item.status_note,
                )
            )
        self._series = tuple(normalized)
        self.update()

    def _plot_rect(self) -> QRectF:
        return QRectF(self.rect()).adjusted(46.0, 36.0, -16.0, -24.0)

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        pos = event.position()
        plot = self._plot_rect()
        if plot.contains(pos) and any(s.values for s in self._series):
            self._hover_pos = pos
            tooltip_lines = self._build_hover_lines(pos, plot)
            if tooltip_lines:
                QToolTip.showText(event.globalPosition().toPoint(), "\n".join(tooltip_lines), self)
        else:
            self._hover_pos = None
        self.update()
        super().mouseMoveEvent(event)

    def leaveEvent(self, event: object) -> None:
        self._hover_pos = None
        self.update()
        super().leaveEvent(event)  # type: ignore[arg-type]

    def _build_hover_lines(self, pos: QPointF, plot: QRectF) -> list[str]:
        if plot.width() <= 1:
            return []
        ratio = max(0.0, min(1.0, (pos.x() - plot.left()) / plot.width()))
        lines: list[str] = []
        for ser in self._series:
            if not ser.values:
                note = ser.status_note or "Unavailable"
                lines.append(f"{ser.label}: {note}")
                continue
            idx = min(len(ser.values) - 1, round(ratio * (len(ser.values) - 1)))
            val = ser.values[idx]
            precision = 2 if ser.unit == "Mbps" else 1
            lines.append(f"{ser.label}: {val:.{precision}f} {ser.unit}")
        return lines

    def paintEvent(self, _event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        t = self._tokens

        # Legend row at top
        legend_font = QFont(t.ui_font_family_primary)
        legend_font.setPixelSize(t.font_xs_px)
        legend_font.setWeight(QFont.Weight.DemiBold)
        painter.setFont(legend_font)

        cursor_x = 12.0
        for ser in self._series:
            dot_color = QColor(ser.color)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(dot_color)
            painter.drawEllipse(QPointF(cursor_x + 4.0, 14.0), 4.0, 4.0)

            if ser.values:
                latest = ser.values[-1]
                prec = 2 if ser.unit == "Mbps" else 1
                txt = f"{ser.label}: {latest:.{prec}f} {ser.unit}"
                painter.setPen(QColor(t.ink_primary))
            else:
                txt = f"{ser.label}: {ser.status_note or 'Unavailable'}"
                painter.setPen(QColor(t.ink_muted))

            metrics = painter.fontMetrics()
            text_w = float(metrics.horizontalAdvance(txt))
            painter.drawText(
                QRectF(cursor_x + 12.0, 4.0, text_w + 6.0, 20.0),
                Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                txt,
            )
            cursor_x += text_w + 30.0

        plot = self._plot_rect()
        if plot.width() <= 10 or plot.height() <= 10:
            painter.end()
            return

        fixed_series = [s for s in self._series if s.fixed_max is not None]
        if fixed_series:
            axis_max = max(float(s.fixed_max or 100.0) for s in fixed_series)
        else:
            max_observed = max(
                (max(s.values) for s in self._series if s.values),
                default=1.0,
            )
            axis_max = max(1.0, max_observed * 1.2)

        # Horizontal grid lines & Y-axis labels
        axis_font = QFont(t.mono_font_family_primary)
        axis_font.setPixelSize(max(9, t.font_xs_px - 1))
        painter.setFont(axis_font)

        grid_pen = QPen(QColor(t.chart_grid), 1.0, Qt.PenStyle.SolidLine)
        for step in range(5):
            frac = step / 4.0
            y = plot.bottom() - frac * plot.height()
            painter.setPen(grid_pen)
            painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))

            label_val = axis_max * frac
            y_txt = f"{label_val:.0f}%" if self._y_axis_unit == "%" else f"{label_val:.1f}"
            painter.setPen(QColor(t.ink_muted))
            painter.drawText(
                QRectF(2.0, y - 9.0, plot.left() - 6.0, 18.0),
                Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                y_txt,
            )

        painter.setPen(QColor(t.ink_muted))
        painter.drawText(
            QRectF(plot.left(), plot.bottom() + 4.0, plot.width(), 16.0),
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
            f"Rolling {self._capacity}-sample window (oldest -> live)",
        )

        if not any(s.values for s in self._series):
            painter.setPen(QColor(t.ink_muted))
            msg_font = QFont(t.ui_font_family_primary)
            msg_font.setPixelSize(t.font_sm_px)
            painter.setFont(msg_font)
            painter.drawText(plot, Qt.AlignmentFlag.AlignCenter, self._empty_message)
            painter.end()
            return

        # Plot each series with smooth clamped cubic Bézier curves
        for idx_s, ser in enumerate(self._series):
            if not ser.values:
                continue
            ser_max = (
                float(ser.fixed_max)
                if ser.fixed_max is not None
                else max(max(ser.values) * 1.2, 1.0)
            )
            ser_max = max(ser_max, 1e-6)
            vals = ser.values
            n = len(vals)
            pts: list[QPointF] = []
            if n == 1:
                norm = max(0.0, min(1.0, vals[0] / ser_max))
                y = plot.bottom() - norm * plot.height()
                pts = [QPointF(plot.left(), y), QPointF(plot.right(), y)]
            else:
                dx = plot.width() / float(max(n - 1, 1))
                for i, v in enumerate(vals):
                    norm = max(0.0, min(1.0, v / ser_max))
                    x = plot.left() + i * dx
                    y = plot.bottom() - norm * plot.height()
                    pts.append(QPointF(x, y))

            path = build_smooth_bezier_path(pts, min_y=plot.top(), max_y=plot.bottom())
            ser_color = QColor(ser.color)

            if idx_s < 2:
                area = QPainterPath(path)
                area.lineTo(QPointF(pts[-1].x(), plot.bottom()))
                area.lineTo(QPointF(pts[0].x(), plot.bottom()))
                area.closeSubpath()
                grad = QLinearGradient(0.0, plot.top(), 0.0, plot.bottom())
                c_top = QColor(ser_color)
                base_alpha = 52 if idx_s == 0 else 28
                c_top.setAlpha(base_alpha if t.scheme == "dark" else max(18, base_alpha - 12))
                c_bot = QColor(ser_color)
                c_bot.setAlpha(3)
                grad.setColorAt(0.0, c_top)
                grad.setColorAt(1.0, c_bot)
                painter.fillPath(area, grad)

            pen = QPen(ser_color, 2.2 if idx_s < 2 else 1.7)
            if ser.fixed_max is None and fixed_series:
                pen.setStyle(Qt.PenStyle.DashLine)
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.setPen(pen)
            painter.drawPath(path)

            halo = QColor(ser_color)
            halo.setAlpha(55)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(halo)
            painter.drawEllipse(pts[-1], 5.5, 5.5)
            painter.setBrush(ser_color)
            painter.drawEllipse(pts[-1], 3.0, 3.0)

        # Hover vertical crosshair & callout pill
        if self._hover_pos is not None and plot.contains(self._hover_pos):
            cross_pen = QPen(QColor(t.ink_muted), 1.0, Qt.PenStyle.DotLine)
            painter.setPen(cross_pen)
            hx = self._hover_pos.x()
            painter.drawLine(QPointF(hx, plot.top()), QPointF(hx, plot.bottom()))

            hover_lines = self._build_hover_lines(self._hover_pos, plot)
            if hover_lines:
                painter.setFont(legend_font)
                fm = painter.fontMetrics()
                box_w = max(float(fm.horizontalAdvance(ln)) for ln in hover_lines) + 18.0
                line_h = float(fm.height() + 3)
                box_h = line_h * len(hover_lines) + 10.0
                bx = hx + 10.0 if (hx + 10.0 + box_w <= plot.right()) else (hx - box_w - 10.0)
                by = max(
                    plot.top() + 4.0,
                    min(self._hover_pos.y() - box_h * 0.5, plot.bottom() - box_h),
                )
                callout_rect = QRectF(bx, by, box_w, box_h)
                bg = QColor(t.card_bg)
                bg.setAlpha(235)
                painter.setPen(QPen(QColor(t.accent_border), 1.0))
                painter.setBrush(bg)
                painter.drawRoundedRect(callout_rect, 8.0, 8.0)
                painter.setPen(QColor(t.ink_primary))
                for idx_ln, ln in enumerate(hover_lines):
                    painter.drawText(
                        QRectF(bx + 9.0, by + 5.0 + idx_ln * line_h, box_w - 14.0, line_h),
                        Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                        ln,
                    )

        painter.end()


class ProgressBarPill(QWidget):
    """Custom `QPainter` rounded utilization meter with semantic threshold coloring."""

    def __init__(
        self,
        *,
        tokens: ThemeTokens | None = None,
        height_px: int = 9,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._tokens = tokens or _default_tokens()
        self._percent: float | None = None
        self.setFixedHeight(height_px)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    @property
    def percent(self) -> float | None:
        return self._percent

    def set_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        self.update()

    def set_percent(self, percent: float | None, *, tooltip: str | None = None) -> None:
        self._percent = None if percent is None else max(0.0, min(100.0, float(percent)))
        if tooltip is not None:
            self.setToolTip(tooltip)
        self.update()

    def paintEvent(self, _event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        t = self._tokens

        rect = QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5)
        radius = rect.height() / 2.0

        painter.setPen(QPen(QColor(t.border_subtle), 1.0))
        painter.setBrush(QColor(t.card_alt_bg))
        painter.drawRoundedRect(rect, radius, radius)

        if self._percent is not None and self._percent > 0.0:
            if self._percent >= 92.0:
                fill_hex = t.crit_fg
            elif self._percent >= 80.0:
                fill_hex = t.warn_fg
            else:
                fill_hex = t.accent
            fill_w = max(rect.height(), rect.width() * (self._percent / 100.0))
            fill_w = min(fill_w, rect.width())
            fill_rect = QRectF(rect.left(), rect.top(), fill_w, rect.height())
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(fill_hex))
            painter.drawRoundedRect(fill_rect, radius, radius)

        painter.end()


class SegmentedToggle(QFrame):
    """Pill-styled segmented option toggle (e.g. `Simple` | `Advanced`)."""

    value_changed = Signal(str)

    def __init__(
        self,
        options: Sequence[tuple[str, str]],
        *,
        initial_value: str | None = None,
        tokens: ThemeTokens | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._tokens = tokens or _default_tokens()
        self._options = list(options)
        self._buttons: dict[str, QPushButton] = {}
        self._value = initial_value or (self._options[0][0] if self._options else "")

        self.setProperty("cardRole", "inset")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(3, 3, 3, 3)
        layout.setSpacing(4)

        for key, label in self._options:
            btn = QPushButton(label, self)
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _checked=False, k=key: self._on_button_clicked(k))
            layout.addWidget(btn)
            self._buttons[key] = btn

        self._refresh_button_styles()

    @property
    def value(self) -> str:
        return self._value

    def set_option_icon(self, key: str, icon: QIcon) -> None:
        btn = self._buttons.get(key)
        if btn is not None:
            btn.setIcon(icon)

    def set_option_label(self, key: str, label: str) -> None:
        btn = self._buttons.get(key)
        if btn is not None:
            btn.setText(label)

    def set_value(self, key: str, *, emit_signal: bool = False) -> None:
        if key not in self._buttons or key == self._value:
            self._refresh_button_styles()
            return
        self._value = key
        self._refresh_button_styles()
        if emit_signal:
            self.value_changed.emit(key)

    def set_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        self._refresh_button_styles()

    def _on_button_clicked(self, key: str) -> None:
        if key == self._value:
            self._buttons[key].setChecked(True)
            return
        self._value = key
        self._refresh_button_styles()
        self.value_changed.emit(key)

    def _refresh_button_styles(self) -> None:
        t = self._tokens
        pad_v = max(4, t.control_pad_v_px - 2)
        pad_h = t.control_pad_h_px
        rad = max(6, t.radius_control_px - 2)
        for key, btn in self._buttons.items():
            active = key == self._value
            btn.blockSignals(True)
            btn.setChecked(active)
            btn.blockSignals(False)
            if active:
                btn.setStyleSheet(
                    f"QPushButton {{"
                    f" background-color: {t.accent};"
                    f" color: {t.on_accent};"
                    f" border: 1px solid {t.accent};"
                    f" border-radius: {rad}px;"
                    f" padding: {pad_v}px {pad_h}px;"
                    f" font-weight: 700;"
                    f" font-size: {t.font_sm_px}px;"
                    f"}}"
                )
            else:
                btn.setStyleSheet(
                    f"QPushButton {{"
                    f" background-color: transparent;"
                    f" color: {t.ink_secondary};"
                    f" border: 1px solid transparent;"
                    f" border-radius: {rad}px;"
                    f" padding: {pad_v}px {pad_h}px;"
                    f" font-weight: 500;"
                    f" font-size: {t.font_sm_px}px;"
                    f"}}"
                    f"QPushButton:hover {{"
                    f" color: {t.ink_primary};"
                    f" background-color: {t.hover_bg};"
                    f"}}"
                )


class StatusBadge(QFrame):
    """Evidence-based semantic status pill with dot indicator and `AvailabilityNote` tooltip."""

    def __init__(
        self,
        text: str = "Unavailable",
        *,
        tone: BadgeTone = "neutral",
        tokens: ThemeTokens | None = None,
        tooltip: str | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._tokens = tokens or _default_tokens()
        self._tone: BadgeTone = tone

        layout = QHBoxLayout(self)
        layout.setContentsMargins(9, 4, 10, 4)
        layout.setSpacing(6)

        self._dot = QLabel("\u25cf", self)
        self._label = QLabel(text, self)
        layout.addWidget(self._dot)
        layout.addWidget(self._label)
        self.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)

        if tooltip:
            self.setToolTip(tooltip)
        self._apply_tone_style()

    @property
    def text(self) -> str:
        return self._label.text()

    @property
    def tone(self) -> BadgeTone:
        return self._tone

    def set_badge(
        self,
        text: str,
        *,
        tone: BadgeTone = "neutral",
        tooltip: str | None = None,
    ) -> None:
        self._label.setText(text)
        self._tone = tone
        self.setToolTip(tooltip or "")
        self._apply_tone_style()

    def set_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        self._apply_tone_style()

    def _apply_tone_style(self) -> None:
        t = self._tokens
        tone_map: dict[BadgeTone, tuple[str, str]] = {
            "ok": (t.ok_fg, t.ok_bg),
            "warn": (t.warn_fg, t.warn_bg),
            "crit": (t.crit_fg, t.crit_bg),
            "info": (t.info_fg, t.info_bg),
            "neutral": (t.neutral_fg, t.neutral_bg),
        }
        fg, bg = tone_map[self._tone]
        self.setStyleSheet(
            f"QFrame {{ background-color: {bg}; border: 1px solid {fg}; border-radius: 11px;}}"
        )
        self._dot.setStyleSheet(
            f"QLabel {{"
            f" color: {fg};"
            f" font-size: {max(8, t.font_xs_px - 2)}px;"
            f" border: none;"
            f" background: transparent;"
            f"}}"
        )
        self._label.setStyleSheet(
            f"QLabel {{"
            f" color: {fg};"
            f" font-size: {t.font_xs_px}px;"
            f" font-weight: 600;"
            f" border: none;"
            f" background: transparent;"
            f"}}"
        )

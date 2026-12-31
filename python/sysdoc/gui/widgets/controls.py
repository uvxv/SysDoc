"""Modern tactile custom controls (`ToggleSwitch`, `PillSpinBox`, `PillDoubleSpinBox`)."""

from __future__ import annotations

from PySide6.QtCore import QEasingCurve, QRectF, QSize, Qt, QVariantAnimation, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPaintEvent, QPen
from PySide6.QtWidgets import (
    QAbstractButton,
    QAbstractSpinBox,
    QDoubleSpinBox,
    QFrame,
    QHBoxLayout,
    QPushButton,
    QSizePolicy,
    QSpinBox,
    QWidget,
)

from sysdoc.gui.icons import load_svg_icon
from sysdoc.gui.settings import GuiPreferences
from sysdoc.gui.theme import ThemeTokens, resolve_theme_tokens


def _default_tokens() -> ThemeTokens:
    return resolve_theme_tokens(GuiPreferences())


class ToggleSwitch(QAbstractButton):
    """Custom tactile animated pill switch for boolean settings and options."""

    def __init__(
        self,
        label: str = "",
        *,
        checked: bool = False,
        tokens: ThemeTokens | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._tokens = tokens or _default_tokens()
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setText(label)
        self.setMinimumHeight(26)
        self.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self._thumb_progress: float = 1.0 if checked else 0.0

        self._anim = QVariantAnimation(self)
        self._anim.setDuration(140)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.valueChanged.connect(self._on_anim_value)

        super().setChecked(checked)
        self.toggled.connect(self._on_toggled)

    @property
    def thumb_progress(self) -> float:
        return self._thumb_progress

    def _label_font(self) -> QFont:
        f = QFont(self._tokens.ui_font_family_primary)
        f.setPixelSize(self._tokens.font_sm_px)
        f.setWeight(QFont.Weight.Medium)
        return f

    def sizeHint(self) -> QSize:
        txt = self.text().strip()
        if not txt:
            return QSize(46, 26)
        fm = self.fontMetrics()
        return QSize(46 + 10 + fm.horizontalAdvance(txt) + 6, 26)

    def minimumSizeHint(self) -> QSize:
        return self.sizeHint()

    def set_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        self.updateGeometry()
        self.update()

    def setChecked(self, checked: bool) -> None:  # noqa: N802
        self._anim.stop()
        self._thumb_progress = 1.0 if checked else 0.0
        super().setChecked(checked)
        self.update()

    def _on_toggled(self, checked: bool) -> None:
        target = 1.0 if checked else 0.0
        if abs(self._thumb_progress - target) < 1e-3:
            self.update()
            return
        self._anim.stop()
        self._anim.setStartValue(self._thumb_progress)
        self._anim.setEndValue(target)
        self._anim.start()

    def _on_anim_value(self, value: object) -> None:
        if isinstance(value, (int, float)):
            self._thumb_progress = float(value)
            self.update()

    def hitButton(self, pos: object) -> bool:  # noqa: N802
        return self.rect().contains(pos)  # type: ignore[arg-type]

    def paintEvent(self, _event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        t = self._tokens

        pill_w = 44.0
        pill_h = 22.0
        pill_y = (float(self.height()) - pill_h) / 2.0
        track_rect = QRectF(1.5, pill_y, pill_w, pill_h)
        radius = pill_h / 2.0

        off_bg = QColor(t.card_alt_bg)
        on_bg = QColor(t.accent)
        p = max(0.0, min(1.0, self._thumb_progress))
        blended_bg = QColor(
            round(off_bg.red() + (on_bg.red() - off_bg.red()) * p),
            round(off_bg.green() + (on_bg.green() - off_bg.green()) * p),
            round(off_bg.blue() + (on_bg.blue() - off_bg.blue()) * p),
        )
        if not self.isEnabled():
            blended_bg.setAlpha(120)

        border_hex = t.accent if (self.isChecked() or self.underMouse()) else t.border
        painter.setPen(QPen(QColor(border_hex), 1.2))
        painter.setBrush(blended_bg)
        painter.drawRoundedRect(track_rect, radius, radius)

        thumb_d = pill_h - 5.0
        min_x = track_rect.left() + 2.5
        max_x = track_rect.right() - 2.5 - thumb_d
        thumb_x = min_x + (max_x - min_x) * p
        thumb_y = track_rect.top() + 2.5

        thumb_color = QColor("#FFFFFF" if self.isEnabled() else t.ink_muted)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(thumb_color)
        painter.drawEllipse(QRectF(thumb_x, thumb_y, thumb_d, thumb_d))

        txt = self.text().strip()
        if txt:
            painter.setFont(self._label_font())
            painter.setPen(QColor(t.ink_primary if self.isEnabled() else t.ink_muted))
            text_rect = QRectF(
                track_rect.right() + 9.0,
                0.0,
                max(10.0, float(self.width()) - track_rect.right() - 10.0),
                float(self.height()),
            )
            painter.drawText(
                text_rect,
                int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter),
                txt,
            )
        painter.end()


class PillSpinBox(QFrame):
    """Flat inline rounded integer stepper eliminating legacy 3D `QSpinBox` arrow boxes."""

    valueChanged = Signal(int)  # noqa: N815

    def __init__(
        self,
        *,
        tokens: ThemeTokens | None = None,
        minimum: int | None = None,
        maximum: int | None = None,
        step: int | None = None,
        suffix: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._tokens = tokens or _default_tokens()
        self.setProperty("cardRole", "pillInput")

        lay = QHBoxLayout(self)
        lay.setContentsMargins(4, 2, 4, 2)
        lay.setSpacing(2)

        self._minus_btn = QPushButton(self)
        self._minus_btn.setProperty("btnRole", "stepper")
        self._minus_btn.setCursor(Qt.CursorShape.PointingHandCursor)

        self._spin = QSpinBox(self)
        self._spin.setProperty("flatEmbedded", True)
        self._spin.setButtonSymbols(QAbstractSpinBox.ButtonSymbols.NoButtons)
        self._spin.setAlignment(Qt.AlignmentFlag.AlignCenter)
        if minimum is not None and maximum is not None:
            self._spin.setRange(minimum, maximum)
        if step is not None:
            self._spin.setSingleStep(step)
        if suffix:
            self._spin.setSuffix(suffix)

        self._plus_btn = QPushButton(self)
        self._plus_btn.setProperty("btnRole", "stepper")
        self._plus_btn.setCursor(Qt.CursorShape.PointingHandCursor)

        self._minus_btn.clicked.connect(self._spin.stepDown)
        self._plus_btn.clicked.connect(self._spin.stepUp)
        self._spin.valueChanged.connect(self.valueChanged)

        lay.addWidget(self._minus_btn)
        lay.addWidget(self._spin, 1)
        lay.addWidget(self._plus_btn)
        self._refresh_icons()

    @property
    def value_changed(self) -> Signal:
        return self.valueChanged  # type: ignore[return-value]

    @property
    def inner_spinbox(self) -> QSpinBox:
        return self._spin

    def value(self) -> int:
        return int(self._spin.value())

    def setValue(self, val: int) -> None:  # noqa: N802
        self._spin.setValue(val)

    def setRange(self, minimum: int, maximum: int) -> None:  # noqa: N802
        self._spin.setRange(minimum, maximum)

    def setSingleStep(self, step: int) -> None:  # noqa: N802
        self._spin.setSingleStep(step)

    def setSuffix(self, suffix: str) -> None:  # noqa: N802
        self._spin.setSuffix(suffix)

    def blockSignals(self, block: bool) -> bool:  # noqa: N802
        self._spin.blockSignals(block)
        return super().blockSignals(block)

    def set_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        self._refresh_icons()

    def _refresh_icons(self) -> None:
        fg = self._tokens.ink_secondary
        self._minus_btn.setIcon(load_svg_icon("minus", fg, size_px=13))
        self._plus_btn.setIcon(load_svg_icon("plus", fg, size_px=13))


class PillDoubleSpinBox(QFrame):
    """Flat inline rounded float stepper eliminating legacy 3D `QDoubleSpinBox` arrow boxes."""

    valueChanged = Signal(float)  # noqa: N815

    def __init__(
        self,
        *,
        tokens: ThemeTokens | None = None,
        minimum: float | None = None,
        maximum: float | None = None,
        step: float | None = None,
        decimals: int | None = None,
        suffix: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._tokens = tokens or _default_tokens()
        self.setProperty("cardRole", "pillInput")

        lay = QHBoxLayout(self)
        lay.setContentsMargins(4, 2, 4, 2)
        lay.setSpacing(2)

        self._minus_btn = QPushButton(self)
        self._minus_btn.setProperty("btnRole", "stepper")
        self._minus_btn.setCursor(Qt.CursorShape.PointingHandCursor)

        self._spin = QDoubleSpinBox(self)
        self._spin.setProperty("flatEmbedded", True)
        self._spin.setButtonSymbols(QAbstractSpinBox.ButtonSymbols.NoButtons)
        self._spin.setAlignment(Qt.AlignmentFlag.AlignCenter)
        if decimals is not None:
            self._spin.setDecimals(decimals)
        if minimum is not None and maximum is not None:
            self._spin.setRange(minimum, maximum)
        if step is not None:
            self._spin.setSingleStep(step)
        if suffix:
            self._spin.setSuffix(suffix)

        self._plus_btn = QPushButton(self)
        self._plus_btn.setProperty("btnRole", "stepper")
        self._plus_btn.setCursor(Qt.CursorShape.PointingHandCursor)

        self._minus_btn.clicked.connect(self._spin.stepDown)
        self._plus_btn.clicked.connect(self._spin.stepUp)
        self._spin.valueChanged.connect(self.valueChanged)

        lay.addWidget(self._minus_btn)
        lay.addWidget(self._spin, 1)
        lay.addWidget(self._plus_btn)
        self._refresh_icons()

    @property
    def value_changed(self) -> Signal:
        return self.valueChanged  # type: ignore[return-value]

    @property
    def inner_spinbox(self) -> QDoubleSpinBox:
        return self._spin

    def value(self) -> float:
        return float(self._spin.value())

    def setValue(self, val: float) -> None:  # noqa: N802
        self._spin.setValue(val)

    def setRange(self, minimum: float, maximum: float) -> None:  # noqa: N802
        self._spin.setRange(minimum, maximum)

    def setDecimals(self, decimals: int) -> None:  # noqa: N802
        self._spin.setDecimals(decimals)

    def setSingleStep(self, step: float) -> None:  # noqa: N802
        self._spin.setSingleStep(step)

    def setSuffix(self, suffix: str) -> None:  # noqa: N802
        self._spin.setSuffix(suffix)

    def blockSignals(self, block: bool) -> bool:  # noqa: N802
        self._spin.blockSignals(block)
        return super().blockSignals(block)

    def set_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        self._refresh_icons()

    def _refresh_icons(self) -> None:
        fg = self._tokens.ink_secondary
        self._minus_btn.setIcon(load_svg_icon("minus", fg, size_px=13))
        self._plus_btn.setIcon(load_svg_icon("plus", fg, size_px=13))

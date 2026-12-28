"""Design-token theme engine (Dark, Light, System Auto, 5 accents, spacious modern QSS)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from sysdoc.gui.settings import (
    AccentPreset,
    GuiPreferences,
    SpacingDensity,
    sanitize_font_family,
)

if TYPE_CHECKING:
    from PySide6.QtWidgets import QApplication

ResolvedColorScheme = Literal["dark", "light"]

DEFAULT_UI_FONT_STACK = (
    '"Segoe UI Variable Text", "Segoe UI", "SF Pro Text", "Inter", "Noto Sans", sans-serif'
)
DEFAULT_MONO_FONT_STACK = (
    '"Cascadia Mono", "JetBrains Mono", "SF Mono", "Consolas", "DejaVu Sans Mono", monospace'
)


@dataclass(frozen=True)
class AccentDefinition:
    key: AccentPreset
    label: str
    dark_primary: str
    dark_hover: str
    dark_soft_bg: str
    dark_border: str
    light_primary: str
    light_hover: str
    light_soft_bg: str
    light_border: str
    on_accent: str = "#FFFFFF"


ACCENT_PRESETS: dict[AccentPreset, AccentDefinition] = {
    "crimson": AccentDefinition(
        key="crimson",
        label="SysDoc Crimson",
        dark_primary="#E14B5A",
        dark_hover="#EE606E",
        dark_soft_bg="#2E1820",
        dark_border="#7C2D38",
        light_primary="#E14B5A",
        light_hover="#C93B49",
        light_soft_bg="#FCECEF",
        light_border="#F4B8C0",
    ),
    "emerald": AccentDefinition(
        key="emerald",
        label="Emerald",
        dark_primary="#10B981",
        dark_hover="#34D399",
        dark_soft_bg="#122C25",
        dark_border="#1E6B54",
        light_primary="#059669",
        light_hover="#047857",
        light_soft_bg="#ECFDF5",
        light_border="#A7F3D0",
    ),
    "cobalt": AccentDefinition(
        key="cobalt",
        label="Cobalt",
        dark_primary="#3B82F6",
        dark_hover="#60A5FA",
        dark_soft_bg="#16253E",
        dark_border="#284E8A",
        light_primary="#2563EB",
        light_hover="#1D4ED8",
        light_soft_bg="#EFF6FF",
        light_border="#BFDBFE",
    ),
    "amber": AccentDefinition(
        key="amber",
        label="Amber",
        dark_primary="#F59E0B",
        dark_hover="#FBBF24",
        dark_soft_bg="#2F2412",
        dark_border="#855B18",
        light_primary="#D97706",
        light_hover="#B45309",
        light_soft_bg="#FFFBEB",
        light_border="#FDE68A",
    ),
    "graphite": AccentDefinition(
        key="graphite",
        label="Graphite",
        dark_primary="#94A3B8",
        dark_hover="#CBD5E1",
        dark_soft_bg="#232833",
        dark_border="#475569",
        light_primary="#475569",
        light_hover="#334155",
        light_soft_bg="#F1F5F9",
        light_border="#CBD5E1",
        on_accent="#FFFFFF",
    ),
}


@dataclass(frozen=True)
class ThemeTokens:
    """Complete resolved design tokens for QSS and custom `QPainter` rendering."""

    scheme: ResolvedColorScheme
    accent_key: AccentPreset
    accent_label: str
    density: SpacingDensity
    font_scale_percent: int
    ui_font_css: str
    mono_font_css: str
    ui_font_family_primary: str
    mono_font_family_primary: str

    # Surface & Border Tokens
    canvas_bg: str
    sidebar_bg: str
    header_bg: str
    card_bg: str
    card_alt_bg: str
    input_bg: str
    hover_bg: str
    border: str
    border_subtle: str

    # Ink Tokens
    ink_primary: str
    ink_secondary: str
    ink_muted: str

    # Accent Tokens
    accent: str
    accent_hover: str
    accent_soft_bg: str
    accent_border: str
    on_accent: str

    # Semantic Status Tokens
    ok_fg: str
    ok_bg: str
    warn_fg: str
    warn_bg: str
    crit_fg: str
    crit_bg: str
    info_fg: str
    info_bg: str
    neutral_fg: str
    neutral_bg: str

    # Chart Series Colors
    chart_cpu: str
    chart_memory: str
    chart_net_rx: str
    chart_net_tx: str
    chart_grid: str

    # Scaled Typography & Spacing Metrics (px)
    font_xs_px: int
    font_sm_px: int
    font_md_px: int
    font_lg_px: int
    font_xl_px: int
    font_hero_px: int
    mono_px: int
    page_margin_px: int
    card_pad_px: int
    section_gap_px: int
    control_pad_v_px: int
    control_pad_h_px: int
    table_row_height_px: int
    radius_card_px: int
    radius_control_px: int


def _scale_px(base: int, scale_percent: int) -> int:
    return max(9, round(base * (scale_percent / 100.0)))


def resolve_theme_tokens(
    prefs: GuiPreferences,
    *,
    system_scheme: ResolvedColorScheme = "dark",
) -> ThemeTokens:
    """Resolve concrete Light or Dark design tokens from `GuiPreferences`."""
    checked = prefs.validated()
    if checked.theme_mode == "system":
        scheme: ResolvedColorScheme = "light" if system_scheme == "light" else "dark"
    else:
        scheme = checked.theme_mode

    accent_def = ACCENT_PRESETS[checked.accent_preset]
    clean_ui = sanitize_font_family(checked.ui_font_family)
    clean_mono = sanitize_font_family(checked.mono_font_family)
    ui_css = f'"{clean_ui}", {DEFAULT_UI_FONT_STACK}' if clean_ui else DEFAULT_UI_FONT_STACK
    mono_css = (
        f'"{clean_mono}", {DEFAULT_MONO_FONT_STACK}' if clean_mono else DEFAULT_MONO_FONT_STACK
    )

    scale = checked.font_scale_percent
    compact = checked.density == "compact"

    page_margin = 16 if compact else 24
    card_pad = 14 if compact else 20
    section_gap = 10 if compact else 16
    control_pad_v = 6 if compact else 8
    control_pad_h = 10 if compact else 14
    row_height = 32 if compact else 40

    if scheme == "dark":
        return ThemeTokens(
            scheme="dark",
            accent_key=accent_def.key,
            accent_label=accent_def.label,
            density=checked.density,
            font_scale_percent=scale,
            ui_font_css=ui_css,
            mono_font_css=mono_css,
            ui_font_family_primary=clean_ui or "Segoe UI",
            mono_font_family_primary=clean_mono or "Consolas",
            canvas_bg="#13151A",
            sidebar_bg="#161920",
            header_bg="#161920",
            card_bg="#1B1E26",
            card_alt_bg="#222631",
            input_bg="#151820",
            hover_bg="#262B38",
            border="#2A2F3D",
            border_subtle="#232734",
            ink_primary="#F3F5F8",
            ink_secondary="#9BA3B5",
            ink_muted="#6E768A",
            accent=accent_def.dark_primary,
            accent_hover=accent_def.dark_hover,
            accent_soft_bg=accent_def.dark_soft_bg,
            accent_border=accent_def.dark_border,
            on_accent="#13151A" if accent_def.key in ("amber", "graphite") else "#FFFFFF",
            ok_fg="#34D399",
            ok_bg="#132A24",
            warn_fg="#FBBF24",
            warn_bg="#2E2312",
            crit_fg="#F87171",
            crit_bg="#2E161B",
            info_fg="#60A5FA",
            info_bg="#16233A",
            neutral_fg="#94A3B8",
            neutral_bg="#202531",
            chart_cpu=accent_def.dark_primary,
            chart_memory="#38BDF8",
            chart_net_rx="#34D399",
            chart_net_tx="#FBBF24",
            chart_grid="#282D3B",
            font_xs_px=_scale_px(11, scale),
            font_sm_px=_scale_px(12, scale),
            font_md_px=_scale_px(13, scale),
            font_lg_px=_scale_px(15, scale),
            font_xl_px=_scale_px(18, scale),
            font_hero_px=_scale_px(24, scale),
            mono_px=_scale_px(12, scale),
            page_margin_px=page_margin,
            card_pad_px=card_pad,
            section_gap_px=section_gap,
            control_pad_v_px=control_pad_v,
            control_pad_h_px=control_pad_h,
            table_row_height_px=row_height,
            radius_card_px=16,
            radius_control_px=10,
        )

    return ThemeTokens(
        scheme="light",
        accent_key=accent_def.key,
        accent_label=accent_def.label,
        density=checked.density,
        font_scale_percent=scale,
        ui_font_css=ui_css,
        mono_font_css=mono_css,
        ui_font_family_primary=clean_ui or "Segoe UI",
        mono_font_family_primary=clean_mono or "Consolas",
        canvas_bg="#F6F7F9",
        sidebar_bg="#EEF1F6",
        header_bg="#FFFFFF",
        card_bg="#FFFFFF",
        card_alt_bg="#F2F4F8",
        input_bg="#FFFFFF",
        hover_bg="#E9EDF4",
        border="#DCE1EB",
        border_subtle="#E7EBF2",
        ink_primary="#14171F",
        ink_secondary="#4F5668",
        ink_muted="#767E91",
        accent=accent_def.light_primary,
        accent_hover=accent_def.light_hover,
        accent_soft_bg=accent_def.light_soft_bg,
        accent_border=accent_def.light_border,
        on_accent=accent_def.on_accent,
        ok_fg="#047857",
        ok_bg="#ECFDF5",
        warn_fg="#B45309",
        warn_bg="#FFFBEB",
        crit_fg="#B91C1C",
        crit_bg="#FEF2F2",
        info_fg="#1D4ED8",
        info_bg="#EFF6FF",
        neutral_fg="#475569",
        neutral_bg="#EEF2F6",
        chart_cpu=accent_def.light_primary,
        chart_memory="#0284C7",
        chart_net_rx="#059669",
        chart_net_tx="#D97706",
        chart_grid="#E2E6EE",
        font_xs_px=_scale_px(11, scale),
        font_sm_px=_scale_px(12, scale),
        font_md_px=_scale_px(13, scale),
        font_lg_px=_scale_px(15, scale),
        font_xl_px=_scale_px(18, scale),
        font_hero_px=_scale_px(24, scale),
        mono_px=_scale_px(12, scale),
        page_margin_px=page_margin,
        card_pad_px=card_pad,
        section_gap_px=section_gap,
        control_pad_v_px=control_pad_v,
        control_pad_h_px=control_pad_h,
        table_row_height_px=row_height,
        radius_card_px=16,
        radius_control_px=10,
    )


def compile_stylesheet(t: ThemeTokens) -> str:
    """Compile the complete Qt Stylesheet (QSS) from resolved `ThemeTokens`."""
    return f"""
QWidget {{
    font-family: {t.ui_font_css};
    font-size: {t.font_md_px}px;
    color: {t.ink_primary};
}}
QMainWindow, QDialog, QWidget#CanvasRoot, QWidget#ScrollCanvas {{
    background-color: {t.canvas_bg};
}}
QScrollArea {{
    background-color: transparent;
    border: none;
}}
QFrame#SidebarRoot {{
    background-color: {t.sidebar_bg};
    border-right: 1px solid {t.border};
}}
QFrame#TopHeaderBar {{
    background-color: {t.header_bg};
    border-bottom: 1px solid {t.border};
}}
QFrame#EngineFooterCard {{
    background-color: {t.card_bg};
    border: 1px solid {t.border};
    border-radius: {t.radius_control_px}px;
}}
QFrame[cardRole="elevated"] {{
    background-color: {t.card_bg};
    border: 1px solid {t.border};
    border-radius: {t.radius_card_px}px;
}}
QFrame[cardRole="inset"] {{
    background-color: {t.card_alt_bg};
    border: 1px solid {t.border_subtle};
    border-radius: {t.radius_control_px}px;
}}
QFrame[cardRole="pillInput"] {{
    background-color: {t.input_bg};
    border: 1px solid {t.border};
    border-radius: {t.radius_control_px}px;
}}
QFrame[cardRole="guardCallout"] {{
    background-color: {t.warn_bg};
    border: 1px solid {t.warn_fg};
    border-radius: {t.radius_control_px}px;
}}
QFrame[cardRole="successBanner"] {{
    background-color: {t.ok_bg};
    border: 1px solid {t.ok_fg};
    border-radius: {t.radius_control_px}px;
}}
QLabel {{
    background-color: transparent;
}}
QLabel[textRole="hero"] {{
    font-size: {t.font_hero_px}px;
    font-weight: 700;
    color: {t.ink_primary};
}}
QLabel[textRole="title"] {{
    font-size: {t.font_xl_px}px;
    font-weight: 700;
    color: {t.ink_primary};
}}
QLabel[textRole="section"] {{
    font-size: {t.font_lg_px}px;
    font-weight: 600;
    color: {t.ink_primary};
}}
QLabel[textRole="secondary"] {{
    font-size: {t.font_sm_px}px;
    color: {t.ink_secondary};
}}
QLabel[textRole="muted"] {{
    font-size: {t.font_xs_px}px;
    color: {t.ink_muted};
}}
QLabel[textRole="navGroup"] {{
    font-size: {t.font_xs_px}px;
    font-weight: 700;
    color: {t.ink_muted};
    padding: 10px 12px 2px 12px;
}}
QLabel[textRole="mono"] {{
    font-family: {t.mono_font_css};
    font-size: {t.mono_px}px;
    color: {t.ink_primary};
}}
QPushButton {{
    background-color: {t.card_alt_bg};
    color: {t.ink_primary};
    border: 1px solid {t.border};
    border-radius: {t.radius_control_px}px;
    padding: {t.control_pad_v_px}px {t.control_pad_h_px}px;
    font-weight: 500;
}}
QPushButton:hover {{
    background-color: {t.hover_bg};
    border-color: {t.accent_border};
}}
QPushButton:pressed {{
    background-color: {t.accent_soft_bg};
}}
QPushButton:disabled {{
    color: {t.ink_muted};
    border-color: {t.border_subtle};
}}
QPushButton[btnRole="primary"] {{
    background-color: {t.accent};
    color: {t.on_accent};
    border: 1px solid {t.accent};
    font-weight: 600;
}}
QPushButton[btnRole="primary"]:hover {{
    background-color: {t.accent_hover};
    border-color: {t.accent_hover};
}}
QPushButton[btnRole="danger"] {{
    background-color: {t.crit_fg};
    color: #FFFFFF;
    border: 1px solid {t.crit_fg};
    font-weight: 600;
}}
QPushButton[btnRole="nav"] {{
    background-color: transparent;
    color: {t.ink_secondary};
    border: 1px solid transparent;
    border-radius: {t.radius_control_px}px;
    text-align: left;
    padding: {t.control_pad_v_px + 1}px 12px;
    font-weight: 500;
}}
QPushButton[btnRole="nav"]:hover {{
    background-color: {t.hover_bg};
    color: {t.ink_primary};
}}
QPushButton[btnRole="nav"]:checked {{
    background-color: {t.accent_soft_bg};
    color: {t.ink_primary};
    border: 1px solid {t.accent_border};
    font-weight: 600;
}}
QPushButton[btnRole="dangerGhost"] {{
    background-color: transparent;
    color: {t.crit_fg};
    border: 1px solid {t.border};
    padding: 6px 12px;
}}
QPushButton[btnRole="dangerGhost"]:hover {{
    background-color: {t.crit_bg};
    border-color: {t.crit_fg};
}}
QPushButton[btnRole="gatedLock"] {{
    background-color: {t.card_alt_bg};
    color: {t.ink_secondary};
    border: 1px dashed {t.warn_fg};
    font-weight: 600;
}}
QPushButton[btnRole="gatedLock"]:hover {{
    background-color: {t.warn_bg};
    color: {t.ink_primary};
}}
QPushButton[btnRole="stepper"] {{
    background-color: transparent;
    border: none;
    border-radius: 6px;
    padding: 2px 6px;
    min-width: 22px;
    max-width: 24px;
}}
QPushButton[btnRole="stepper"]:hover {{
    background-color: {t.hover_bg};
}}
QLineEdit, QComboBox {{
    background-color: {t.input_bg};
    color: {t.ink_primary};
    border: 1px solid {t.border};
    border-radius: {t.radius_control_px}px;
    padding: {t.control_pad_v_px}px {t.control_pad_h_px}px;
    selection-background-color: {t.accent};
    selection-color: {t.on_accent};
}}
QSpinBox, QDoubleSpinBox {{
    background-color: {t.input_bg};
    color: {t.ink_primary};
    border: 1px solid {t.border};
    border-radius: {t.radius_control_px}px;
    padding: {max(3, t.control_pad_v_px - 2)}px 8px;
    selection-background-color: {t.accent};
    selection-color: {t.on_accent};
}}
QSpinBox[flatEmbedded="true"], QDoubleSpinBox[flatEmbedded="true"] {{
    background-color: transparent;
    border: none;
    padding: 2px 4px;
}}
QSpinBox::up-button, QDoubleSpinBox::up-button,
QSpinBox::down-button, QDoubleSpinBox::down-button {{
    background: transparent;
    border: none;
    width: 0px;
    height: 0px;
}}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus {{
    border: 1px solid {t.accent};
}}
QSpinBox[flatEmbedded="true"]:focus, QDoubleSpinBox[flatEmbedded="true"]:focus {{
    border: none;
}}
QComboBox::drop-down {{
    border: none;
    width: 24px;
}}
QComboBox QAbstractItemView {{
    background-color: {t.card_bg};
    color: {t.ink_primary};
    border: 1px solid {t.border};
    selection-background-color: {t.accent_soft_bg};
    selection-color: {t.ink_primary};
}}
QTableView, QTableWidget, QListWidget, QTreeWidget {{
    background-color: {t.card_bg};
    alternate-background-color: {t.card_alt_bg};
    color: {t.ink_primary};
    border: 1px solid {t.border};
    border-radius: {t.radius_control_px}px;
    gridline-color: {t.border_subtle};
    selection-background-color: {t.accent_soft_bg};
    selection-color: {t.ink_primary};
}}
QTableView::item, QTableWidget::item, QListWidget::item, QTreeWidget::item {{
    padding: 4px 8px;
}}
QTableView::item:hover, QTableWidget::item:hover,
QListWidget::item:hover, QTreeWidget::item:hover {{
    background-color: {t.hover_bg};
}}
QHeaderView::section {{
    background-color: {t.card_alt_bg};
    color: {t.ink_secondary};
    font-size: {t.font_xs_px}px;
    font-weight: 600;
    padding: 8px 10px;
    border: none;
    border-bottom: 1px solid {t.border};
    border-right: 1px solid {t.border_subtle};
}}
QSlider:horizontal {{
    min-height: 28px;
    max-height: 28px;
}}
QSlider::groove:horizontal {{
    height: 6px;
    background: {t.card_alt_bg};
    border: none;
    border-radius: 3px;
}}
QSlider::sub-page:horizontal {{
    background: {t.accent};
    border-radius: 3px;
}}
QSlider::handle:horizontal {{
    background: #FFFFFF;
    border: 2px solid {t.accent};
    width: 14px;
    height: 14px;
    margin: -6px 0;
    border-radius: 9px;
}}
QScrollBar:vertical {{
    background: transparent;
    width: 10px;
    margin: 2px;
}}
QScrollBar::handle:vertical {{
    background: {t.border};
    min-height: 28px;
    border-radius: 4px;
}}
QScrollBar::handle:vertical:hover {{
    background: {t.ink_muted};
}}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
    height: 0px;
}}
QScrollBar:horizontal {{
    background: transparent;
    height: 10px;
    margin: 2px;
}}
QScrollBar::handle:horizontal {{
    background: {t.border};
    min-width: 28px;
    border-radius: 4px;
}}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
    width: 0px;
}}
QToolTip {{
    background-color: {t.card_bg};
    color: {t.ink_primary};
    border: 1px solid {t.accent_border};
    padding: 6px 8px;
    border-radius: 8px;
}}
"""


def detect_qt_system_scheme() -> ResolvedColorScheme:
    """Inspect `QGuiApplication.styleHints().colorScheme()`, defaulting cleanly to `'dark'`."""
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QGuiApplication

    hints = QGuiApplication.styleHints()
    if hints is not None and hints.colorScheme() == Qt.ColorScheme.Light:
        return "light"
    return "dark"


def apply_theme_to_app(app: QApplication, tokens: ThemeTokens) -> str:
    """Apply Fusion palette + compiled QSS design tokens to `QApplication`."""
    from PySide6.QtGui import QColor, QPalette

    palette = QPalette()
    palette.setColor(QPalette.ColorRole.Window, QColor(tokens.canvas_bg))
    palette.setColor(QPalette.ColorRole.WindowText, QColor(tokens.ink_primary))
    palette.setColor(QPalette.ColorRole.Base, QColor(tokens.card_bg))
    palette.setColor(QPalette.ColorRole.AlternateBase, QColor(tokens.card_alt_bg))
    palette.setColor(QPalette.ColorRole.ToolTipBase, QColor(tokens.card_bg))
    palette.setColor(QPalette.ColorRole.ToolTipText, QColor(tokens.ink_primary))
    palette.setColor(QPalette.ColorRole.Text, QColor(tokens.ink_primary))
    palette.setColor(QPalette.ColorRole.Button, QColor(tokens.card_alt_bg))
    palette.setColor(QPalette.ColorRole.ButtonText, QColor(tokens.ink_primary))
    palette.setColor(QPalette.ColorRole.BrightText, QColor("#FFFFFF"))
    palette.setColor(QPalette.ColorRole.Highlight, QColor(tokens.accent))
    palette.setColor(QPalette.ColorRole.HighlightedText, QColor(tokens.on_accent))
    palette.setColor(QPalette.ColorRole.PlaceholderText, QColor(tokens.ink_muted))
    palette.setColor(
        QPalette.ColorGroup.Disabled,
        QPalette.ColorRole.Text,
        QColor(tokens.ink_muted),
    )
    palette.setColor(
        QPalette.ColorGroup.Disabled,
        QPalette.ColorRole.ButtonText,
        QColor(tokens.ink_muted),
    )
    app.setPalette(palette)
    qss = compile_stylesheet(tokens)
    app.setStyleSheet(qss)
    return qss

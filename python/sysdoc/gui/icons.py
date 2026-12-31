"""Verified `SD` brand mark, light app window icon, and `assets/icons/` SVG UI icon loader."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from sysdoc.gui.theme import ResolvedColorScheme

if TYPE_CHECKING:
    from PySide6.QtGui import QIcon, QPixmap

WINDOW_ICON_REL_PATH = Path("light") / "sysdoc-app-icon-light-1024x1024.png"
WINDOW_ICON_SIZES: tuple[int, ...] = (16, 24, 32, 48, 64, 128, 256)

# Embedded copies of `assets/brand/sysdoc-icon-{dark,light}.svg` used strictly as wheel-install
# fallbacks for the sidebar brand mark when `<repo_root>/assets/` is absent.
_SVG_S_PATH = (
    b"M 84 104 L 241 104 Q 247 104 247 110 L 247 154 Q 247 160 241 160 "
    b"L 129 160 Q 124 160 124 165 L 124 191 Q 124 196 129 196 L 241 196 "
    b"Q 247 196 247 202 L 247 401.0 Q 247 408 240.4 405.7 L 77.2 348.6 "
    b"Q 64 344 64 330.0 L 64 294 Q 64 288 70 288 L 182 288 Q 187 288 187 283 "
    b"L 187 257 Q 187 252 182 252 L 80 252 Q 64 252 64 236 L 64 124 Q 64 104 84 104 Z"
)
_SVG_D_PATH = (
    b"M 271 104 L 360 104 C 410 104, 448 142, 448 192 L 448 330.0 "
    b"Q 448 344 434.8 348.6 L 271.6 405.7 Q 265 408 265 401.0 L 265 110 "
    b"Q 265 104 271 104 Z M 343 198 L 371 198 Q 375 198 375 202 L 375 228 "
    b"Q 375 232 379 232 L 405 232 Q 409 232 409 236 L 409 264 Q 409 268 405 268 "
    b"L 379 268 Q 375 268 375 272 L 375 298 Q 375 302 371 302 L 343 302 "
    b"Q 339 302 339 298 L 339 272 Q 339 268 335 268 L 309 268 Q 305 268 305 264 "
    b"L 305 236 Q 305 232 309 232 L 335 232 Q 339 232 339 228 L 339 202 Q 339 198 343 198 Z"
)


def _build_fallback_brand_svg(cobalt_start: bytes, cyan_start: bytes) -> bytes:
    return (
        b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" '
        b'width="512" height="512"><defs>'
        b'<linearGradient id="sys-cobalt" x1="0%" y1="0%" x2="100%" y2="100%">'
        b'<stop offset="0%" stop-color="' + cobalt_start + b'" />'
        b'<stop offset="100%" stop-color="#1D4ED8" /></linearGradient>'
        b'<linearGradient id="doc-cyan" x1="0%" y1="0%" x2="100%" y2="100%">'
        b'<stop offset="0%" stop-color="' + cyan_start + b'" />'
        b'<stop offset="100%" stop-color="#0891B2" /></linearGradient></defs>'
        b'<path fill="url(#sys-cobalt)" d="' + _SVG_S_PATH + b'" />'
        b'<path fill="url(#doc-cyan)" fill-rule="evenodd" d="' + _SVG_D_PATH + b'" />'
        b"</svg>"
    )


_FALLBACK_ICON_DARK_SVG = _build_fallback_brand_svg(b"#60A5FA", b"#22D3EE")
_FALLBACK_ICON_LIGHT_SVG = _build_fallback_brand_svg(b"#3B82F6", b"#06B6D4")

# Every GUI navigation, padlock, and action icon key mapped directly to a real SVG file in
# `<repo_root>/assets/icons/` (Material Symbols Rounded wght500 24px).
UI_ICON_FILES: dict[str, str] = {
    # Existing project icons in assets/icons/
    "overview": "overview.svg",
    "performance": "performance.svg",
    "clean_up": "cleanup.svg",
    "protection": "protection.svg",
    "storage_explorer": "storage.svg",
    "diagnostics_logs": "diagnostics.svg",
    "tuning_baselines": "tune.svg",
    "schedules_tasks": "schedule.svg",
    "settings": "settings_24dp_1F1F1F_FILL0_wght500_GRAD0_opsz24.svg",
    "refresh": "refresh.svg",
    "sun": "light_mode.svg",
    "moon": "dark_mode.svg",
    # Additional Google Fonts Material Symbols Rounded wght500 icons in assets/icons/
    "home": "home.svg",
    "software_stacks": "layers.svg",
    "lock_closed": "lock.svg",
    "lock_open": "lock_open.svg",
    "folder": "folder.svg",
    "scan": "search.svg",
    "trash": "delete.svg",
    "restore": "restore.svg",
    "external_link": "open_in_new.svg",
    "shortcut": "desktop_windows.svg",
    "plus": "add.svg",
    "minus": "remove.svg",
    "chevron_right": "chevron_right.svg",
    "chevron_down": "expand_more.svg",
    "check": "check_circle.svg",
    "alert": "warning.svg",
}

_RAW_SVG_BYTES_CACHE: dict[str, bytes] = {}
_PIXMAP_CACHE: dict[tuple[str, str, int], QPixmap] = {}
_WINDOW_ICON_CACHE: list[QIcon] = []


def resolve_assets_dir() -> Path | None:
    """Locate `<repo_root>/assets` when running from source or an editable install."""
    repo_assets = Path(__file__).resolve().parents[3] / "assets"
    if repo_assets.is_dir():
        return repo_assets
    return None


def resolve_icons_dir() -> Path | None:
    """Locate `<repo_root>/assets/icons` containing real Material Symbols SVG files."""
    assets_dir = resolve_assets_dir()
    if assets_dir is not None:
        icons_dir = assets_dir / "icons"
        if icons_dir.is_dir():
            return icons_dir
    return None


def resolve_ui_icon_path(name: str) -> Path | None:
    """Resolve a logical UI icon key to its concrete `.svg` file inside `assets/icons/`."""
    icons_dir = resolve_icons_dir()
    if icons_dir is None:
        return None
    filename = UI_ICON_FILES.get(name) or UI_ICON_FILES["overview"]
    candidate = icons_dir / filename
    return candidate if candidate.is_file() else None


def resolve_window_icon_source_path() -> Path | None:
    """Resolve `assets/light/sysdoc-app-icon-light-1024x1024.png` used for window/taskbar icons."""
    assets_dir = resolve_assets_dir()
    if assets_dir is None:
        return None
    candidate = assets_dir / WINDOW_ICON_REL_PATH
    return candidate if candidate.is_file() else None


def _render_svg_bytes(
    svg_bytes: bytes,
    size_px: int,
    *,
    tint_hex: str | None = None,
    dpr: float = 2.0,
) -> QPixmap:
    from PySide6.QtCore import QByteArray, QRectF, Qt
    from PySide6.QtGui import QColor, QImage, QPainter, QPixmap

    px_dim = max(12, round(size_px * dpr))
    image = QImage(px_dim, px_dim, QImage.Format.Format_ARGB32_Premultiplied)
    image.fill(Qt.GlobalColor.transparent)

    rendered_ok = False
    try:
        from PySide6.QtSvg import QSvgRenderer

        renderer = QSvgRenderer(QByteArray(svg_bytes))
        if renderer.isValid():
            painter = QPainter(image)
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
            painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
            renderer.render(painter, QRectF(0.0, 0.0, float(px_dim), float(px_dim)))
            if tint_hex is not None:
                painter.setCompositionMode(QPainter.CompositionMode.CompositionMode_SourceIn)
                painter.fillRect(image.rect(), QColor(tint_hex))
            painter.end()
            rendered_ok = True
    except ImportError:
        rendered_ok = False

    if not rendered_ok:
        painter = QPainter(image)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setBrush(QColor(tint_hex or "#1D4ED8"))
        painter.setPen(Qt.PenStyle.NoPen)
        inset = max(2, px_dim // 6)
        painter.drawRoundedRect(
            inset,
            inset,
            px_dim - inset * 2,
            px_dim - inset * 2,
            px_dim * 0.2,
            px_dim * 0.2,
        )
        painter.end()

    pixmap = QPixmap.fromImage(image)
    pixmap.setDevicePixelRatio(dpr)
    return pixmap


def _read_ui_icon_svg_bytes(name: str) -> bytes | None:
    filename = UI_ICON_FILES.get(name) or UI_ICON_FILES["overview"]
    cached = _RAW_SVG_BYTES_CACHE.get(filename)
    if cached is not None:
        return cached

    svg_path = resolve_ui_icon_path(name)
    if svg_path is None:
        return None
    raw = svg_path.read_bytes()
    _RAW_SVG_BYTES_CACHE[filename] = raw
    return raw


def load_svg_pixmap(name: str, color_hex: str, *, size_px: int = 18) -> QPixmap:
    """Load a real SVG from `assets/icons/` and tint it to `color_hex` at HiDPI resolution."""
    resolved_key = name if name in UI_ICON_FILES else "overview"
    cache_key = (resolved_key, color_hex, size_px)
    cached = _PIXMAP_CACHE.get(cache_key)
    if cached is not None and not cached.isNull():
        return cached

    svg_bytes = _read_ui_icon_svg_bytes(resolved_key)
    if svg_bytes is None:
        svg_bytes = (
            b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
            b'<circle cx="12" cy="12" r="8" fill="#1f1f1f"/></svg>'
        )
    pm = _render_svg_bytes(svg_bytes, size_px=size_px, tint_hex=color_hex)
    _PIXMAP_CACHE[cache_key] = pm
    return pm


def load_svg_icon(name: str, color_hex: str, *, size_px: int = 18) -> QIcon:
    """Wrap `load_svg_pixmap` into a `QIcon` for buttons and navigation controls."""
    from PySide6.QtGui import QIcon

    icon = QIcon()
    icon.addPixmap(load_svg_pixmap(name, color_hex, size_px=size_px))
    return icon


def load_brand_mark_pixmap(
    scheme: ResolvedColorScheme = "dark",
    *,
    size_px: int = 34,
) -> QPixmap:
    """Load the verified `SD` mark for the active color scheme from `assets/`."""
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QPixmap

    assets_dir = resolve_assets_dir()
    if assets_dir is not None:
        svg_name = "sysdoc-icon-light.svg" if scheme == "light" else "sysdoc-icon-dark.svg"
        svg_path = assets_dir / "brand" / svg_name
        if svg_path.is_file():
            return _render_svg_bytes(svg_path.read_bytes(), size_px)

        png_candidates = [
            assets_dir / scheme / f"sysdoc-mark-{scheme}-1024x1024.png",
            assets_dir / scheme / f"sysdoc-app-icon-{scheme}-1024x1024.png",
            assets_dir / "favicon-96x96.png",
            assets_dir / "favicon-48x48.png",
        ]
        for candidate in png_candidates:
            if candidate.is_file():
                raw = QPixmap(str(candidate))
                if not raw.isNull():
                    dpr = 2.0
                    scaled = raw.scaled(
                        round(size_px * dpr),
                        round(size_px * dpr),
                        Qt.AspectRatioMode.KeepAspectRatio,
                        Qt.TransformationMode.SmoothTransformation,
                    )
                    scaled.setDevicePixelRatio(dpr)
                    return scaled

    fallback_svg = _FALLBACK_ICON_LIGHT_SVG if scheme == "light" else _FALLBACK_ICON_DARK_SVG
    return _render_svg_bytes(fallback_svg, size_px)


def load_window_icon(scheme: ResolvedColorScheme = "dark") -> QIcon:
    """Build the multi-size taskbar & window `QIcon` from `sysdoc-app-icon-light-1024x1024.png`."""
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QIcon, QImage, QPixmap

    _ = scheme  # Consistently use the light rounded-squircle app icon across both themes.
    if _WINDOW_ICON_CACHE and not _WINDOW_ICON_CACHE[0].isNull():
        return _WINDOW_ICON_CACHE[0]

    icon = QIcon()
    src_path = resolve_window_icon_source_path()
    if src_path is not None:
        source_img = QImage(str(src_path))
        if not source_img.isNull():
            for sz in WINDOW_ICON_SIZES:
                scaled = source_img.scaled(
                    sz,
                    sz,
                    Qt.AspectRatioMode.KeepAspectRatio,
                    Qt.TransformationMode.SmoothTransformation,
                )
                pm = QPixmap.fromImage(scaled)
                if not pm.isNull():
                    icon.addPixmap(pm)

    if icon.isNull():
        for sz in WINDOW_ICON_SIZES:
            icon.addPixmap(load_brand_mark_pixmap("light", size_px=sz))

    if not icon.isNull():
        _WINDOW_ICON_CACHE.clear()
        _WINDOW_ICON_CACHE.append(icon)
    return icon

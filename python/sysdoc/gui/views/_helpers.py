"""Shared view formatting and AvailabilityNote tooltip helpers (zero duplicated OS logic)."""

from __future__ import annotations

from collections.abc import Sequence

from PySide6.QtWidgets import QFrame, QLabel, QStyle, QWidget

from sysdoc.formatters import format_bytes
from sysdoc.protocol import AvailabilityNote


def make_card(
    parent: QWidget | None = None,
    *,
    role: str = "elevated",
) -> QFrame:
    card = QFrame(parent)
    card.setProperty("cardRole", role)
    return card


def make_label(
    text: str = "",
    parent: QWidget | None = None,
    *,
    role: str | None = None,
    word_wrap: bool = False,
) -> QLabel:
    lbl = QLabel(text, parent)
    if role is not None:
        lbl.setProperty("textRole", role)
    lbl.setWordWrap(word_wrap)
    return lbl


def repolish_widget(widget: QWidget) -> None:
    style: QStyle | None = widget.style()
    if style is not None:
        style.unpolish(widget)
        style.polish(widget)
    widget.update()


def format_uptime_human(seconds: int) -> str:
    if seconds < 0:
        return "Unavailable"
    days, rem = divmod(int(seconds), 86_400)
    hours, rem = divmod(rem, 3_600)
    minutes, secs = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours}h {minutes}m"
    if hours > 0:
        return f"{hours}h {minutes}m"
    if minutes > 0:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def format_rate_mbps(mbps: float | None, *, warming_up: bool = False) -> str:
    if mbps is None:
        return "Warming up…" if warming_up else "Unavailable"
    if mbps >= 100.0:
        return f"{mbps:.1f} Mbps"
    return f"{mbps:.2f} Mbps"


def availability_tooltip_for(
    notes: Sequence[AvailabilityNote],
    keywords: Sequence[str],
    fallback: str,
) -> str:
    lowered = tuple(k.lower() for k in keywords)
    matched = [
        f"{note.field}: {note.reason}"
        for note in notes
        if any(kw in note.field.lower() or kw in note.reason.lower() for kw in lowered)
    ]
    if matched:
        return "\n".join(matched)
    return fallback


def format_lock_mode_label(lock_mode: str) -> str:
    mapping = {
        "locked": "Locked",
        "standard": "Standard",
        "elevated_maintenance": "Elevated Maintenance",
    }
    return mapping.get(lock_mode.strip().lower(), lock_mode)


__all__ = [
    "availability_tooltip_for",
    "format_bytes",
    "format_lock_mode_label",
    "format_rate_mbps",
    "format_uptime_human",
    "make_card",
    "make_label",
    "repolish_widget",
]

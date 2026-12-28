"""Optional PySide6 desktop GUI package for SysDoc (`sysdoc[gui]`).

Keep top-level imports 100% stdlib-only so importing `sysdoc.gui` or `sysdoc.gui.settings`
never loads `PySide6` unless `sysdoc.gui.app` is explicitly invoked.
"""

from __future__ import annotations

GUI_MISSING_DEPENDENCY_MESSAGE = (
    "sysdoc error: The SysDoc desktop GUI requires the optional 'PySide6-Essentials' package.\n"
    'Install it with: pip install ".[gui]"  (or: pip install "sysdoc[gui]")'
)

__all__ = ["GUI_MISSING_DEPENDENCY_MESSAGE"]

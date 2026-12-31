"""Cross-platform stdlib subprocess creation-flag helper suppressing Windows console pop-ups."""

from __future__ import annotations

import subprocess
import sys


def windows_no_window_kwargs() -> dict[str, int]:
    """Return `{'creationflags': CREATE_NO_WINDOW}` on `win32`, or `{}` on POSIX platforms."""
    if sys.platform == "win32":
        flag = int(getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if flag:
            return {"creationflags": flag}
    return {}

"""Desktop GUI views package for SysDoc."""

from __future__ import annotations

from sysdoc.gui.views.cleanup_view import CleanUpView
from sysdoc.gui.views.overview import OverviewView
from sysdoc.gui.views.performance import PerformanceView, ProcessTableModel
from sysdoc.gui.views.placeholders import STUB_SPECS, ReadOnlyInspectionView
from sysdoc.gui.views.protection_view import ProtectionView
from sysdoc.gui.views.settings_view import AppSettingsView
from sysdoc.gui.views.storage_view import (
    StorageExplorerView,
    open_path_in_file_manager,
    resolve_safe_open_folder,
)

__all__ = [
    "STUB_SPECS",
    "AppSettingsView",
    "CleanUpView",
    "OverviewView",
    "PerformanceView",
    "ProcessTableModel",
    "ProtectionView",
    "ReadOnlyInspectionView",
    "StorageExplorerView",
    "open_path_in_file_manager",
    "resolve_safe_open_folder",
]

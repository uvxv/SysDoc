"""Opt-in, user-scoped, 100% stdlib-only Desktop & Launcher Shortcut Manager (`shortcuts.py`).

Safety invariants:
- Strictly user-scoped and non-elevated; zero `PySide6` or third-party imports.
- Respects `SYSDOC_SHORTCUT_DIR` for isolated cross-OS testing.
- Rejects symlinks and Windows NTFS reparse points before creating or removing any shortcut.
- Windows invokes `%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe` with
  `shell=False`, explicit timeout, and a static script reading `$env:SYSDOC_SC_*` variables
  (zero string interpolation).
- Linux writes `.desktop` entries via `atomic_write_text` with `Terminal=false` and
  freedesktop-compliant `Exec=` quoting for paths with spaces.
- macOS writes a minimal `System Doctor.app` bundle (`Info.plist` + `shlex.quote` POSIX launcher)
  without symlinks and refuses removal if `.app` or any interior path is a symlink.
"""

from __future__ import annotations

import contextlib
import os
import plistlib
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sysdoc._subproc import windows_no_window_kwargs
from sysdoc.fs_output import (
    ArtifactOutputError,
    atomic_write_bytes,
    atomic_write_text,
    is_symlink_or_reparse_point,
)

ENV_SHORTCUT_DIR = "SYSDOC_SHORTCUT_DIR"
SHORTCUT_DISPLAY_NAME = "System Doctor"
DEFAULT_POWERSHELL_TIMEOUT_SECONDS = 15.0

# 100% static PowerShell script — zero Python string formatting or interpolation.
_WINDOWS_PS_CREATE_SHORTCUT_SCRIPT = (
    "$ErrorActionPreference = 'Stop'; "
    "$lnkPath = $env:SYSDOC_SC_LNK_PATH; "
    "$targetExe = $env:SYSDOC_SC_TARGET_EXE; "
    "$targetArgs = $env:SYSDOC_SC_ARGUMENTS; "
    "$workDir = $env:SYSDOC_SC_WORKING_DIR; "
    "$iconLoc = $env:SYSDOC_SC_ICON_PATH; "
    "$desc = $env:SYSDOC_SC_DESCRIPTION; "
    "if ([string]::IsNullOrWhiteSpace($lnkPath) -or [string]::IsNullOrWhiteSpace($targetExe)) { "
    "  throw 'Missing required SYSDOC_SC_LNK_PATH or SYSDOC_SC_TARGET_EXE environment variable.' "
    "}; "
    "$ws = New-Object -ComObject WScript.Shell; "
    "$sc = $ws.CreateShortcut($lnkPath); "
    "$sc.TargetPath = $targetExe; "
    "if (-not [string]::IsNullOrEmpty($targetArgs)) { $sc.Arguments = $targetArgs }; "
    "if (-not [string]::IsNullOrEmpty($workDir)) { $sc.WorkingDirectory = $workDir }; "
    "if (-not [string]::IsNullOrEmpty($iconLoc)) { $sc.IconLocation = $iconLoc }; "
    "if (-not [string]::IsNullOrEmpty($desc)) { $sc.Description = $desc }; "
    "$sc.Save()"
)

_FREEDESKTOP_SPECIAL_CHARS = frozenset(" \t\n\"'\\><~|&;$*?#()`")


class ShortcutError(Exception):
    """Raised when shortcut paths, sandbox bounds, or OS launcher creation fails."""

    def __init__(self, code: str, message: str, *, exit_code: int = 2) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code

    def to_error_envelope(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "status": "error",
            "error": {
                "code": self.code,
                "message": self.message,
            },
        }


@dataclass(frozen=True)
class LauncherTarget:
    """Resolved executable, arguments, working directory, and verified icon path."""

    executable: str
    arguments: tuple[str, ...]
    working_dir: str
    icon_path: str | None


def _normalize_platform(platform_override: str | None = None) -> str:
    plat = (platform_override or sys.platform).strip().lower()
    if plat == "win32" or plat.startswith("win"):
        return "windows"
    if plat == "darwin" or plat.startswith("mac"):
        return "macos"
    if plat.startswith("linux"):
        return "linux"
    return plat


def _ensure_safe_directory(target_dir: Path, *, create: bool = False) -> Path:
    """Validate that `target_dir` and its deepest existing ancestor are non-symlink directories."""
    raw_str = str(target_dir).strip()
    if not raw_str or "\x00" in raw_str:
        raise ShortcutError(
            "INVALID_SHORTCUT_PATH",
            "Shortcut directory path must be non-empty without null bytes.",
            exit_code=2,
        )

    abs_dir = Path(os.path.abspath(target_dir.expanduser()))
    probe = abs_dir
    while not os.path.lexists(probe):
        parent = probe.parent
        if parent == probe:
            break
        probe = parent

    if os.path.lexists(probe) and is_symlink_or_reparse_point(probe):
        raise ShortcutError(
            "SYMLINK_SHORTCUT_REJECTED",
            f"Refusing to operate inside symlink or reparse-point directory: '{probe}'.",
            exit_code=8,
        )
    if os.path.lexists(abs_dir):
        if is_symlink_or_reparse_point(abs_dir):
            raise ShortcutError(
                "SYMLINK_SHORTCUT_REJECTED",
                f"Shortcut directory must not be a symlink or reparse point: '{abs_dir}'.",
                exit_code=8,
            )
        if not abs_dir.is_dir():
            raise ShortcutError(
                "INVALID_SHORTCUT_PATH",
                f"Shortcut directory path exists and is not a directory: '{abs_dir}'.",
                exit_code=2,
            )
    elif create:
        try:
            abs_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise ShortcutError(
                "SHORTCUT_WRITE_FAILED",
                f"Failed creating shortcut directory '{abs_dir}': {exc}",
                exit_code=7,
            ) from exc
        if is_symlink_or_reparse_point(abs_dir):
            raise ShortcutError(
                "SYMLINK_SHORTCUT_REJECTED",
                f"Created shortcut directory became a symlink or reparse point: '{abs_dir}'.",
                exit_code=8,
            )

    return abs_dir


def _ensure_not_symlink_leaf(path: Path) -> None:
    if os.path.lexists(path) and is_symlink_or_reparse_point(path):
        raise ShortcutError(
            "SYMLINK_SHORTCUT_REJECTED",
            f"Refusing to read, overwrite, or remove symlink/reparse shortcut: '{path}'.",
            exit_code=8,
        )


def _resolve_sandbox_dir() -> Path | None:
    if ENV_SHORTCUT_DIR not in os.environ:
        return None
    raw = os.environ[ENV_SHORTCUT_DIR].strip()
    if not raw or "\x00" in raw:
        raise ShortcutError(
            "INVALID_SHORTCUT_SANDBOX",
            f"{ENV_SHORTCUT_DIR} must not be empty or contain null bytes.",
            exit_code=8,
        )
    return _ensure_safe_directory(Path(raw), create=False)


def _resolve_repo_assets_dir() -> Path | None:
    candidate = Path(__file__).resolve().parents[3] / "assets"
    if candidate.is_dir() and not is_symlink_or_reparse_point(candidate):
        return candidate
    return None


def resolve_gui_launcher(*, os_family: str | None = None) -> LauncherTarget:
    """Resolve `sysdoc-desktop` windowless launcher (or `pythonw`/`python -m sysdoc.gui.app`)."""
    fam = _normalize_platform(os_family)
    py_exe = Path(os.path.abspath(sys.executable))
    scripts_dir = py_exe.parent
    work_dir = str(Path.home())

    assets_dir = _resolve_repo_assets_dir()
    icon_path: str | None = None
    if assets_dir is not None:
        if fam == "windows":
            for win_rel in (
                "light/sysdoc-app-icon-light.ico",
                "light/favicon.ico",
                "favicon.ico",
            ):
                ico = assets_dir / Path(*win_rel.split("/"))
                if ico.is_file() and not is_symlink_or_reparse_point(ico):
                    icon_path = str(ico)
                    break
        else:
            icon_rels = (
                "light/sysdoc-app-icon-light-1024x1024.png",
                "android-chrome-192x192.png",
                "favicon-96x96.png",
                "brand/sysdoc-icon-light.svg",
            )
            for rel in icon_rels:
                cand = assets_dir / Path(*rel.split("/"))
                if cand.is_file() and not is_symlink_or_reparse_point(cand):
                    icon_path = str(cand)
                    break

    if fam == "windows":
        desktop_exe = scripts_dir / "sysdoc-desktop.exe"
        if desktop_exe.is_file() and not is_symlink_or_reparse_point(desktop_exe):
            return LauncherTarget(
                executable=str(desktop_exe),
                arguments=(),
                working_dir=work_dir,
                icon_path=icon_path,
            )
        which_desktop = shutil.which("sysdoc-desktop")
        if which_desktop:
            w_path = Path(os.path.abspath(which_desktop))
            if w_path.is_file() and not is_symlink_or_reparse_point(w_path):
                return LauncherTarget(
                    executable=str(w_path),
                    arguments=(),
                    working_dir=work_dir,
                    icon_path=icon_path,
                )
        pythonw_exe = scripts_dir / "pythonw.exe"
        fallback_exe = (
            pythonw_exe
            if (pythonw_exe.is_file() and not is_symlink_or_reparse_point(pythonw_exe))
            else py_exe
        )
        return LauncherTarget(
            executable=str(fallback_exe),
            arguments=("-m", "sysdoc.gui.app"),
            working_dir=work_dir,
            icon_path=icon_path,
        )

    # Linux / macOS
    desktop_bin = scripts_dir / "sysdoc-desktop"
    if desktop_bin.is_file() and not is_symlink_or_reparse_point(desktop_bin):
        return LauncherTarget(
            executable=str(desktop_bin),
            arguments=(),
            working_dir=work_dir,
            icon_path=icon_path,
        )
    which_posix = shutil.which("sysdoc-desktop")
    if which_posix:
        w_path = Path(os.path.abspath(which_posix))
        if w_path.is_file() and not is_symlink_or_reparse_point(w_path):
            return LauncherTarget(
                executable=str(w_path),
                arguments=(),
                working_dir=work_dir,
                icon_path=icon_path,
            )
    return LauncherTarget(
        executable=str(py_exe),
        arguments=("-m", "sysdoc.gui.app"),
        working_dir=work_dir,
        icon_path=icon_path,
    )


def _resolve_windows_user_desktop() -> Path:
    """Resolve the active Windows user's Desktop folder (supporting OneDrive Folder Redirection)."""
    if sys.platform == "win32":
        with contextlib.suppress(Exception):
            import ctypes
            from ctypes import wintypes

            # FOLDERID_Desktop = {B4BFCC3A-DB2C-424C-B029-7FE99A87C641}
            class GUID(ctypes.Structure):
                _fields_ = [
                    ("Data1", wintypes.DWORD),
                    ("Data2", wintypes.WORD),
                    ("Data3", wintypes.WORD),
                    ("Data4", ctypes.c_ubyte * 8),
                ]

            folder_id = GUID(
                0xB4BFCC3A,
                0xDB2C,
                0x424C,
                (ctypes.c_ubyte * 8)(0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41),
            )
            out_ptr = ctypes.c_wchar_p()
            hr = ctypes.windll.shell32.SHGetKnownFolderPath(
                ctypes.byref(folder_id), 0, None, ctypes.byref(out_ptr)
            )
            if hr == 0 and out_ptr.value:
                resolved = Path(out_ptr.value)
                ctypes.windll.ole32.CoTaskMemFree(out_ptr)
                return resolved
    return Path.home() / "Desktop"


def _resolve_shortcut_targets(
    *,
    os_family: str,
    include_desktop: bool = True,
    include_start_menu: bool = True,
) -> list[tuple[str, Path]]:
    """Return `[(kind, target_path), ...]` for the target OS and sandbox configuration."""
    sandbox = _resolve_sandbox_dir()
    targets: list[tuple[str, Path]] = []

    if os_family == "windows":
        if sandbox is not None:
            desktop_dir = sandbox / "Desktop"
            start_dir = sandbox / "StartMenu"
        else:
            desktop_dir = _resolve_windows_user_desktop()
            appdata = os.environ.get("APPDATA", "").strip()
            base_roaming = Path(appdata) if appdata else (Path.home() / "AppData" / "Roaming")
            start_dir = base_roaming / "Microsoft" / "Windows" / "Start Menu" / "Programs"

        if include_desktop:
            targets.append(("desktop_lnk", desktop_dir / f"{SHORTCUT_DISPLAY_NAME}.lnk"))
        if include_start_menu:
            targets.append(("start_menu_lnk", start_dir / f"{SHORTCUT_DISPLAY_NAME}.lnk"))
        return targets

    if os_family == "linux":
        if sandbox is not None:
            apps_dir = sandbox / "applications"
            desktop_dir = sandbox / "Desktop"
        else:
            xdg = os.environ.get("XDG_DATA_HOME", "").strip()
            base_data = Path(xdg) if xdg else (Path.home() / ".local" / "share")
            apps_dir = base_data / "applications"
            desktop_dir = Path.home() / "Desktop"

        if include_start_menu:
            targets.append(("xdg_application", apps_dir / "sysdoc.desktop"))
        if include_desktop and (sandbox is not None or desktop_dir.is_dir()):
            targets.append(("desktop_entry", desktop_dir / "sysdoc.desktop"))
        return targets

    if os_family == "macos":
        apps_dir = (
            (sandbox / "Applications") if sandbox is not None else (Path.home() / "Applications")
        )
        targets.append(("macos_app_bundle", apps_dir / f"{SHORTCUT_DISPLAY_NAME}.app"))
        return targets

    raise ShortcutError(
        "UNSUPPORTED_SHORTCUT_PLATFORM",
        f"Desktop shortcuts are not supported on platform '{os_family}'.",
        exit_code=7,
    )


def format_freedesktop_exec(executable: str, arguments: tuple[str, ...]) -> str:
    """Quote an executable + argv tuple per the freedesktop Desktop Entry Specification."""
    quoted_parts: list[str] = []
    for token in (executable, *arguments):
        if not token or any(ch in _FREEDESKTOP_SPECIAL_CHARS for ch in token):
            escaped = (
                token.replace("\\", "\\\\")
                .replace('"', '\\"')
                .replace("`", "\\`")
                .replace("$", "\\$")
            )
            quoted_parts.append(f'"{escaped}"')
        else:
            quoted_parts.append(token)
    return " ".join(quoted_parts)


def render_linux_desktop_entry(launcher: LauncherTarget) -> str:
    """Render a freedesktop `.desktop` file with `Terminal=false` and safe `Exec=` quoting."""
    exec_line = format_freedesktop_exec(launcher.executable, launcher.arguments)
    lines = [
        "[Desktop Entry]",
        "Version=1.0",
        "Type=Application",
        f"Name={SHORTCUT_DISPLAY_NAME}",
        "GenericName=System Diagnostics & Guard",
        "Comment=Local system telemetry, security diagnostics, and guarded maintenance",
        f"Exec={exec_line}",
        "Terminal=false",
        "Categories=System;Monitor;Security;Utility;",
        "StartupNotify=true",
        "StartupWMClass=SysDoc",
    ]
    if launcher.icon_path:
        lines.append(f"Icon={launcher.icon_path}")
    return "\n".join(lines) + "\n"


def render_macos_launcher_script(launcher: LauncherTarget) -> str:
    """Render a POSIX `#!/bin/sh` wrapper quoting all command components via `shlex.quote`."""
    cmd_str = " ".join(shlex.quote(part) for part in (launcher.executable, *launcher.arguments))
    return f'#!/bin/sh\nexec {cmd_str} "$@"\n'


def _quote_win32_arg(arg: str) -> str:
    if arg and not any(ch in arg for ch in (" ", "\t", '"')):
        return arg
    escaped = arg.replace('"', '\\"')
    return f'"{escaped}"'


def _create_windows_lnk(
    lnk_path: Path,
    launcher: LauncherTarget,
    *,
    timeout_seconds: float = DEFAULT_POWERSHELL_TIMEOUT_SECONDS,
) -> None:
    parent = _ensure_safe_directory(lnk_path.parent, create=True)
    final_lnk = parent / lnk_path.name
    _ensure_not_symlink_leaf(final_lnk)
    if final_lnk.exists() and final_lnk.is_dir():
        raise ShortcutError(
            "INVALID_SHORTCUT_PATH",
            f"Shortcut path already exists as a directory: '{final_lnk}'.",
            exit_code=2,
        )

    sys_root = os.environ.get("SYSTEMROOT") or r"C:\Windows"
    ps_exe = Path(sys_root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if not ps_exe.is_file():
        raise ShortcutError(
            "POWERSHELL_NOT_FOUND",
            f"Windows PowerShell executable not found at '{ps_exe}'.",
            exit_code=7,
        )

    args_str = " ".join(_quote_win32_arg(a) for a in launcher.arguments)
    icon_loc = f"{launcher.icon_path},0" if launcher.icon_path else f"{launcher.executable},0"

    child_env = os.environ.copy()
    child_env["SYSDOC_SC_LNK_PATH"] = str(final_lnk)
    child_env["SYSDOC_SC_TARGET_EXE"] = launcher.executable
    child_env["SYSDOC_SC_ARGUMENTS"] = args_str
    child_env["SYSDOC_SC_WORKING_DIR"] = launcher.working_dir
    child_env["SYSDOC_SC_ICON_PATH"] = icon_loc
    child_env["SYSDOC_SC_DESCRIPTION"] = (
        "System Doctor (SysDoc) — Local System Telemetry & Security Diagnostics"
    )

    try:
        proc = subprocess.run(
            [
                str(ps_exe),
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                _WINDOWS_PS_CREATE_SHORTCUT_SCRIPT,
            ],
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=child_env,
            timeout=timeout_seconds,
            check=False,
            **windows_no_window_kwargs(),
        )
    except subprocess.TimeoutExpired as exc:
        raise ShortcutError(
            "SHORTCUT_CREATION_TIMED_OUT",
            f"PowerShell shortcut creation timed out after {timeout_seconds}s.",
            exit_code=7,
        ) from exc
    except OSError as exc:
        raise ShortcutError(
            "SHORTCUT_WRITE_FAILED",
            f"Failed invoking Windows PowerShell for shortcut creation: {exc}",
            exit_code=7,
        ) from exc

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip() or f"exit code {proc.returncode}"
        raise ShortcutError(
            "SHORTCUT_WRITE_FAILED",
            f"Failed creating Windows shortcut '{final_lnk}': {detail}",
            exit_code=7,
        )

    _ensure_not_symlink_leaf(final_lnk)
    if not final_lnk.is_file():
        raise ShortcutError(
            "SHORTCUT_VERIFICATION_FAILED",
            f"Shortcut file was not created at '{final_lnk}'.",
            exit_code=7,
        )


def _create_macos_app_bundle(bundle_path: Path, launcher: LauncherTarget) -> None:
    apps_parent = _ensure_safe_directory(bundle_path.parent, create=True)
    app_dir = apps_parent / bundle_path.name
    _ensure_not_symlink_leaf(app_dir)
    if os.path.lexists(app_dir) and not app_dir.is_dir():
        raise ShortcutError(
            "INVALID_SHORTCUT_PATH",
            f"macOS bundle target exists and is not a directory: '{app_dir}'.",
            exit_code=2,
        )

    contents_dir = _ensure_safe_directory(app_dir / "Contents", create=True)
    macos_dir = _ensure_safe_directory(contents_dir / "MacOS", create=True)

    from sysdoc import get_package_version

    pkg_ver = get_package_version()
    plist_payload = plistlib.dumps(
        {
            "CFBundleName": SHORTCUT_DISPLAY_NAME,
            "CFBundleDisplayName": SHORTCUT_DISPLAY_NAME,
            "CFBundleIdentifier": "io.sysdoc.desktop",
            "CFBundleVersion": pkg_ver,
            "CFBundleShortVersionString": pkg_ver,
            "CFBundlePackageType": "APPL",
            "CFBundleExecutable": "sysdoc-launcher",
            "LSMinimumSystemVersion": "12.0",
            "NSHighResolutionCapable": True,
        }
    )
    script_text = render_macos_launcher_script(launcher)

    plist_path = contents_dir / "Info.plist"
    launcher_path = macos_dir / "sysdoc-launcher"
    try:
        atomic_write_bytes(plist_path, plist_payload)
        atomic_write_text(launcher_path, script_text)
        os.chmod(launcher_path, 0o755)
    except (ArtifactOutputError, OSError) as exc:
        code = (
            "SYMLINK_SHORTCUT_REJECTED"
            if isinstance(exc, ArtifactOutputError) and "SYMLINK" in exc.code
            else "SHORTCUT_WRITE_FAILED"
        )
        raise ShortcutError(code, str(exc), exit_code=8 if "SYMLINK" in code else 7) from exc


def _remove_macos_app_bundle_safely(app_dir: Path) -> bool:
    """Remove `System Doctor.app` without `shutil.rmtree`, failing closed on any symlink."""
    _ensure_safe_directory(app_dir.parent, create=False)
    if not os.path.lexists(app_dir):
        return False
    _ensure_not_symlink_leaf(app_dir)
    if not app_dir.is_dir():
        raise ShortcutError(
            "INVALID_SHORTCUT_PATH",
            f"Refusing to remove non-directory macOS bundle path: '{app_dir}'.",
            exit_code=2,
        )

    # Pre-scan every nested entry with followlinks=False so symlinks inside fail closed.
    dirs_bottom_up: list[Path] = []
    files_to_unlink: list[Path] = []
    for root_str, dirnames, filenames in os.walk(app_dir, topdown=False, followlinks=False):
        root_p = Path(root_str)
        _ensure_not_symlink_leaf(root_p)
        for fname in filenames:
            fp = root_p / fname
            _ensure_not_symlink_leaf(fp)
            files_to_unlink.append(fp)
        for dname in dirnames:
            dp = root_p / dname
            _ensure_not_symlink_leaf(dp)
        dirs_bottom_up.append(root_p)

    try:
        for fp in files_to_unlink:
            os.unlink(fp)
        for dp in dirs_bottom_up:
            os.rmdir(dp)
    except OSError as exc:
        raise ShortcutError(
            "SHORTCUT_REMOVE_FAILED",
            f"Failed removing macOS application bundle '{app_dir}': {exc}",
            exit_code=7,
        ) from exc
    return True


def get_shortcut_status(
    *,
    include_desktop: bool = True,
    include_start_menu: bool = True,
    platform_override: str | None = None,
) -> dict[str, Any]:
    """Inspect user-scoped shortcut installation state without mutating the filesystem."""
    os_family = _normalize_platform(platform_override)
    sandbox = _resolve_sandbox_dir()
    launcher = resolve_gui_launcher(os_family=os_family)
    targets = _resolve_shortcut_targets(
        os_family=os_family,
        include_desktop=include_desktop,
        include_start_menu=include_start_menu,
    )

    entries: list[dict[str, Any]] = []
    any_installed = False
    for kind, path in targets:
        _ensure_safe_directory(path.parent, create=False)
        _ensure_not_symlink_leaf(path)
        exists = path.is_dir() if kind == "macos_app_bundle" else path.is_file()
        if exists:
            any_installed = True
        entries.append(
            {
                "kind": kind,
                "path": str(path),
                "installed": exists,
            }
        )

    return {
        "schema_version": 1,
        "status": "success",
        "platform": os_family,
        "sandbox_active": sandbox is not None,
        "installed": any_installed,
        "launcher_executable": launcher.executable,
        "launcher_arguments": list(launcher.arguments),
        "icon_path": launcher.icon_path,
        "shortcuts": entries,
    }


def install_shortcuts(
    *,
    include_desktop: bool = True,
    include_start_menu: bool = True,
    timeout_seconds: float = DEFAULT_POWERSHELL_TIMEOUT_SECONDS,
    platform_override: str | None = None,
) -> dict[str, Any]:
    """Create opt-in user-scoped Desktop / Start Menu / Applications shortcuts safely."""
    os_family = _normalize_platform(platform_override)
    if not include_desktop and not include_start_menu and os_family != "macos":
        raise ShortcutError(
            "NO_SHORTCUT_TARGETS_SELECTED",
            "At least one shortcut location (Desktop or Start Menu / Applications) is required.",
            exit_code=2,
        )

    launcher = resolve_gui_launcher(os_family=os_family)
    targets = _resolve_shortcut_targets(
        os_family=os_family,
        include_desktop=include_desktop,
        include_start_menu=include_start_menu,
    )
    if not targets:
        raise ShortcutError(
            "NO_SHORTCUT_TARGETS_AVAILABLE",
            "No eligible user-scoped shortcut directories were found.",
            exit_code=7,
        )

    created_paths: list[str] = []
    for kind, path in targets:
        if os_family == "windows":
            _create_windows_lnk(path, launcher, timeout_seconds=timeout_seconds)
            created_paths.append(str(path))
        elif os_family == "linux":
            _ensure_safe_directory(path.parent, create=True)
            _ensure_not_symlink_leaf(path)
            content = render_linux_desktop_entry(launcher)
            try:
                written = atomic_write_text(path, content)
                if kind == "desktop_entry":
                    os.chmod(written, 0o755)
            except (ArtifactOutputError, OSError) as exc:
                code = (
                    "SYMLINK_SHORTCUT_REJECTED"
                    if isinstance(exc, ArtifactOutputError) and "SYMLINK" in exc.code
                    else "SHORTCUT_WRITE_FAILED"
                )
                raise ShortcutError(
                    code, str(exc), exit_code=8 if "SYMLINK" in code else 7
                ) from exc
            created_paths.append(str(path))
        elif os_family == "macos":
            _create_macos_app_bundle(path, launcher)
            created_paths.append(str(path))

    report = get_shortcut_status(
        include_desktop=include_desktop,
        include_start_menu=include_start_menu,
        platform_override=os_family,
    )
    report["action"] = "installed"
    report["created_paths"] = created_paths
    return report


def remove_shortcuts(
    *,
    include_desktop: bool = True,
    include_start_menu: bool = True,
    platform_override: str | None = None,
) -> dict[str, Any]:
    """Remove user-scoped SysDoc shortcuts safely without following symlinks."""
    os_family = _normalize_platform(platform_override)
    targets = _resolve_shortcut_targets(
        os_family=os_family,
        include_desktop=include_desktop,
        include_start_menu=include_start_menu,
    )

    removed_paths: list[str] = []
    for kind, path in targets:
        _ensure_safe_directory(path.parent, create=False)
        if not os.path.lexists(path):
            continue
        _ensure_not_symlink_leaf(path)

        if kind == "macos_app_bundle":
            if _remove_macos_app_bundle_safely(path):
                removed_paths.append(str(path))
        else:
            if path.is_dir():
                raise ShortcutError(
                    "INVALID_SHORTCUT_PATH",
                    f"Refusing to unlink directory at shortcut file path: '{path}'.",
                    exit_code=2,
                )
            try:
                os.unlink(path)
            except OSError as exc:
                raise ShortcutError(
                    "SHORTCUT_REMOVE_FAILED",
                    f"Failed removing shortcut '{path}': {exc}",
                    exit_code=7,
                ) from exc
            removed_paths.append(str(path))

    report = get_shortcut_status(
        include_desktop=include_desktop,
        include_start_menu=include_start_menu,
        platform_override=os_family,
    )
    report["action"] = "removed"
    report["removed_paths"] = removed_paths
    return report

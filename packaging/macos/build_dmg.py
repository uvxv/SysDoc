"""Stdlib-only macOS `.app` bundle & `hdiutil` `.dmg` builder (`shell=False`, 3-attempt retry)."""

from __future__ import annotations

import argparse
import contextlib
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PYTHON_SRC_DIR = REPO_ROOT / "python"
SCRIPTS_DIR = REPO_ROOT / "scripts"
for _path in (PYTHON_SRC_DIR, SCRIPTS_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from package_release import (  # noqa: E402
    PackagingError,
    read_project_version,
    stage_release_directory,
)
from sysdoc.engine_client import resolve_engine_binary  # noqa: E402
from sysdoc.engine_integrity import normalize_platform_key  # noqa: E402
from sysdoc.fs_output import is_symlink_or_reparse_point  # noqa: E402

APP_BUNDLE_NAME = "System Doctor.app"
APP_EXECUTABLE_NAME = "SystemDoctor"
ICONSET_SPECS: tuple[tuple[str, int], ...] = (
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
)


def _macos_app_launcher_bytes() -> bytes:
    return (
        b"#!/bin/sh\n"
        b"set -eu\n"
        b'MACOS_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)\n'
        b'RES_DIR=$(CDPATH= cd -- "$MACOS_DIR/../Resources" && pwd)\n'
        b'if [ -z "${SYSDOC_ENGINE_BIN:-}" ]; then\n'
        b'  SYSDOC_ENGINE_BIN="$RES_DIR/bin/sysdoc-cli"\n'
        b"  export SYSDOC_ENGINE_BIN\n"
        b"fi\n"
        b'if [ -n "${PYTHONPATH:-}" ]; then\n'
        b'  PYTHONPATH="$RES_DIR/python:$PYTHONPATH"\n'
        b"else\n"
        b'  PYTHONPATH="$RES_DIR/python"\n'
        b"fi\n"
        b"export PYTHONPATH\n"
        b'for CANDIDATE in "${SYSDOC_PYTHON:-}" '
        b"/opt/homebrew/bin/python3 /usr/local/bin/python3 python3; do\n"
        b'  if [ -n "$CANDIDATE" ] && command -v "$CANDIDATE" >/dev/null 2>&1; then\n'
        b'    exec "$CANDIDATE" -m sysdoc.gui.app "$@"\n'
        b"  fi\n"
        b"done\n"
        b'echo "System Doctor requires Python 3.11+ with PySide6-Essentials installed." >&2\n'
        b"exit 2\n"
    )


def _build_app_icon(
    *,
    source_png: Path,
    resources_dir: Path,
    stage_only: bool,
    timeout_seconds: float,
) -> str:
    """Compile `AppIcon.icns` via `sips` + `iconutil` on macOS, falling back cleanly to PNG."""
    sips_bin = shutil.which("sips")
    iconutil_bin = shutil.which("iconutil")
    if not stage_only and sys.platform == "darwin" and sips_bin and iconutil_bin:
        with tempfile.TemporaryDirectory(prefix="sysdoc-iconset-") as tmp_icon_dir:
            iconset_dir = Path(tmp_icon_dir) / "AppIcon.iconset"
            iconset_dir.mkdir(parents=True, exist_ok=True)
            ok = True
            for fname, px in ICONSET_SPECS:
                out_png = iconset_dir / fname
                proc = subprocess.run(
                    [
                        sips_bin,
                        "-z",
                        str(px),
                        str(px),
                        str(source_png),
                        "--out",
                        str(out_png),
                    ],
                    capture_output=True,
                    text=True,
                    shell=False,
                    timeout=timeout_seconds,
                    check=False,
                )
                if proc.returncode != 0 or not out_png.is_file():
                    ok = False
                    break
            if ok:
                icns_out = resources_dir / "AppIcon.icns"
                ic_proc = subprocess.run(
                    [iconutil_bin, "-c", "icns", str(iconset_dir), "-o", str(icns_out)],
                    capture_output=True,
                    text=True,
                    shell=False,
                    timeout=timeout_seconds,
                    check=False,
                )
                if ic_proc.returncode == 0 and icns_out.is_file():
                    return "AppIcon.icns"

    fallback_png = resources_dir / "AppIcon.png"
    shutil.copyfile(source_png, fallback_png)
    return "AppIcon.png"


def stage_macos_app_bundle(
    *,
    dmg_stage_root: Path,
    repo_root: Path,
    engine_bin: Path,
    version: str,
    arch_name: str | None = None,
    stage_only: bool = False,
    timeout_seconds: float = 60.0,
) -> tuple[Path, str]:
    """Assemble `System Doctor.app` inside `dmg_stage_root`."""
    _os_tag, arch_tag, _plat_key = normalize_platform_key(os_name="macos", arch_name=arch_name)

    if os.path.lexists(dmg_stage_root):
        if is_symlink_or_reparse_point(dmg_stage_root):
            raise PackagingError(f"Refusing symlink macOS staging directory: {dmg_stage_root}")
        shutil.rmtree(dmg_stage_root)
    dmg_stage_root.mkdir(parents=True, exist_ok=True)

    app_dir = dmg_stage_root / APP_BUNDLE_NAME
    contents_dir = app_dir / "Contents"
    macos_dir = contents_dir / "MacOS"
    resources_dir = contents_dir / "Resources"

    stage_release_directory(
        stage_root=resources_dir,
        repo_root=repo_root,
        engine_bin=engine_bin,
        version=version,
        os_name="macos",
        arch_name=arch_tag,
    )

    macos_dir.mkdir(parents=True, exist_ok=True)
    launcher_path = macos_dir / APP_EXECUTABLE_NAME
    launcher_path.write_bytes(_macos_app_launcher_bytes())
    with contextlib.suppress(OSError):
        os.chmod(launcher_path, 0o755)

    source_png = repo_root / "assets" / "light" / "sysdoc-app-icon-light-1024x1024.png"
    if is_symlink_or_reparse_point(source_png) or not source_png.is_file():
        raise PackagingError(f"Missing macOS icon source PNG: {source_png}")
    icon_filename = _build_app_icon(
        source_png=source_png,
        resources_dir=resources_dir,
        stage_only=stage_only,
        timeout_seconds=timeout_seconds,
    )

    info_plist = {
        "CFBundleDevelopmentRegion": "en",
        "CFBundleDisplayName": "System Doctor",
        "CFBundleExecutable": APP_EXECUTABLE_NAME,
        "CFBundleIconFile": icon_filename,
        "CFBundleIdentifier": "io.sysdoc.desktop",
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": "System Doctor",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": version,
        "CFBundleVersion": version,
        "LSMinimumSystemVersion": "12.0",
        "NSHighResolutionCapable": True,
    }
    with (contents_dir / "Info.plist").open("wb") as plist_fh:
        plistlib.dump(info_plist, plist_fh, sort_keys=True)

    return app_dir, arch_tag


def _codesign_bundle_preserving_pinned_engine(
    app_dir: Path,
    *,
    identity: str,
    timeout_seconds: float,
) -> None:
    """Sign launcher and `.app` bundle without `--deep` so pre-signed `sysdoc-cli` stays intact."""
    codesign_bin = shutil.which("codesign")
    if codesign_bin is None:
        raise PackagingError("codesign executable not found on PATH.")

    launcher = app_dir / "Contents" / "MacOS" / APP_EXECUTABLE_NAME
    for target in (launcher, app_dir):
        proc = subprocess.run(
            [
                codesign_bin,
                "--force",
                "--options",
                "runtime",
                "--timestamp",
                "--sign",
                identity,
                str(target),
            ],
            capture_output=True,
            text=True,
            shell=False,
            timeout=timeout_seconds,
            check=False,
        )
        if proc.returncode != 0:
            raise PackagingError(
                f"codesign failed on '{target}' (exit={proc.returncode}): {proc.stderr.strip()}"
            )


def _create_dmg_with_retries(
    *,
    hdiutil_bin: str,
    dmg_stage_root: Path,
    dmg_out: Path,
    max_attempts: int = 3,
    timeout_seconds: float = 180.0,
) -> None:
    """Run `hdiutil create` with a 3-attempt retry loop for transient macOS runner busy errors."""
    last_err = ""
    for attempt in range(1, max_attempts + 1):
        if dmg_out.exists():
            dmg_out.unlink()
        proc = subprocess.run(
            [
                hdiutil_bin,
                "create",
                "-volname",
                "System Doctor",
                "-srcfolder",
                str(dmg_stage_root),
                "-ov",
                "-format",
                "UDZO",
                str(dmg_out),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            shell=False,
            timeout=timeout_seconds,
            check=False,
        )
        if proc.returncode == 0 and dmg_out.is_file():
            return
        err_detail = proc.stderr.strip() or proc.stdout.strip()
        last_err = f"attempt {attempt}/{max_attempts} exit={proc.returncode}: {err_detail}"
        if attempt < max_attempts:
            time.sleep(2.0 * attempt)
    raise PackagingError(f"hdiutil create failed after {max_attempts} attempts ({last_err})")


def build_dmg_package(
    *,
    dist_dir: Path,
    repo_root: Path = REPO_ROOT,
    engine_bin: Path | None = None,
    version: str | None = None,
    arch_name: str | None = None,
    codesign_identity: str | None = None,
    stage_only: bool = False,
    stage_dir: Path | None = None,
    timeout_seconds: float = 180.0,
) -> Path:
    """Stage `System Doctor.app` and create `sysdoc-<version>-macos-<arch>.dmg`."""
    resolved_version = (version or read_project_version(repo_root)).strip().lstrip("v")
    resolved_engine = resolve_engine_binary(engine_bin)
    dist_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="sysdoc-dmg-") as tmp_dir:
        target_stage = stage_dir if stage_dir is not None else (Path(tmp_dir) / "dmg_root")
        app_dir, arch_tag = stage_macos_app_bundle(
            dmg_stage_root=target_stage,
            repo_root=repo_root,
            engine_bin=resolved_engine,
            version=resolved_version,
            arch_name=arch_name,
            stage_only=stage_only,
            timeout_seconds=min(timeout_seconds, 60.0),
        )
        if stage_only:
            return app_dir

        if codesign_identity:
            _codesign_bundle_preserving_pinned_engine(
                app_dir,
                identity=codesign_identity,
                timeout_seconds=timeout_seconds,
            )

        # Optional standard macOS drag-install `/Applications` link inside DMG root.
        apps_link = target_stage / "Applications"
        if not os.path.lexists(apps_link):
            with contextlib.suppress(OSError):
                os.symlink("/Applications", apps_link)

        hdiutil_bin = shutil.which("hdiutil")
        if hdiutil_bin is None:
            raise PackagingError("hdiutil executable not found on PATH.")

        dmg_out = dist_dir / f"sysdoc-{resolved_version}-macos-{arch_tag}.dmg"
        _create_dmg_with_retries(
            hdiutil_bin=hdiutil_bin,
            dmg_stage_root=target_stage,
            dmg_out=dmg_out,
            max_attempts=3,
            timeout_seconds=timeout_seconds,
        )
        return dmg_out


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="build_dmg.py",
        description="Build a macOS .app bundle and .dmg disk image for System Doctor (SysDoc).",
    )
    parser.add_argument("--dist-dir", default=str(REPO_ROOT / "dist"))
    parser.add_argument("--engine-bin", default=None)
    parser.add_argument("--version", default=None)
    parser.add_argument("--arch", default=None, help="Target architecture (x86_64 or arm64).")
    parser.add_argument(
        "--codesign-identity",
        default=None,
        help="Optional Apple Developer ID Application identity to sign launcher and .app bundle.",
    )
    parser.add_argument(
        "--stage-only",
        action="store_true",
        help="Assemble System Doctor.app without invoking hdiutil create.",
    )
    parser.add_argument(
        "--stage-dir",
        default=None,
        help="Explicit directory to write the staged DMG root into.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        out = build_dmg_package(
            dist_dir=Path(os.path.abspath(os.path.expanduser(args.dist_dir))),
            engine_bin=Path(args.engine_bin) if args.engine_bin else None,
            version=args.version,
            arch_name=args.arch,
            codesign_identity=args.codesign_identity,
            stage_only=args.stage_only,
            stage_dir=Path(os.path.abspath(os.path.expanduser(args.stage_dir)))
            if args.stage_dir
            else None,
        )
        print(f"[build_dmg] Ready: {out}")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"build_dmg error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

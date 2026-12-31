"""Stdlib-only Debian `.deb` packager for System Doctor (`dpkg-deb --build`, `shell=False`)."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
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

DEB_ARCH_MAP: dict[str, str] = {
    "x86_64": "amd64",
    "arm64": "arm64",
}


def map_debian_architecture(arch_name: str | None = None) -> str:
    """Map canonical CPU arch (`x86_64` / `arm64`) to Debian arch (`amd64` / `arm64`)."""
    _os_tag, arch_tag, _plat_key = normalize_platform_key(os_name="linux", arch_name=arch_name)
    return DEB_ARCH_MAP[arch_tag]


def _write_mode(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    with contextlib.suppress(OSError):
        os.chmod(path, mode)


def _usr_bin_wrapper(module_name: str) -> bytes:
    return (
        "#!/bin/sh\n"
        "set -eu\n"
        'if [ -z "${SYSDOC_ENGINE_BIN:-}" ]; then\n'
        '  SYSDOC_ENGINE_BIN="/usr/lib/sysdoc/bin/sysdoc-cli"\n'
        "  export SYSDOC_ENGINE_BIN\n"
        "fi\n"
        'if [ -n "${PYTHONPATH:-}" ]; then\n'
        '  PYTHONPATH="/usr/lib/sysdoc/python:$PYTHONPATH"\n'
        "else\n"
        '  PYTHONPATH="/usr/lib/sysdoc/python"\n'
        "fi\n"
        "export PYTHONPATH\n"
        f'exec "${{SYSDOC_PYTHON:-python3}}" -m {module_name} "$@"\n'
    ).encode()


def _desktop_entry_bytes() -> bytes:
    return (
        b"[Desktop Entry]\n"
        b"Type=Application\n"
        b"Version=1.0\n"
        b"Name=System Doctor\n"
        b"GenericName=System Health & Security Diagnostics\n"
        b"Comment=Local system health, preview-first cleanup, offline YARA-X security & dev tools\n"
        b"Exec=/usr/bin/sysdoc-gui\n"
        b"Icon=sysdoc\n"
        b"Terminal=false\n"
        b"Categories=System;Utility;Monitor;Security;\n"
        b"StartupNotify=true\n"
    )


def stage_deb_tree(
    *,
    deb_root: Path,
    repo_root: Path,
    engine_bin: Path,
    version: str,
    arch_name: str | None = None,
) -> tuple[str, Path]:
    """Populate a complete Debian package filesystem root inside `deb_root`."""
    deb_arch = map_debian_architecture(arch_name)
    canon_arch = "x86_64" if deb_arch == "amd64" else "arm64"

    if os.path.lexists(deb_root):
        if is_symlink_or_reparse_point(deb_root):
            raise PackagingError(f"Refusing symlink .deb staging directory: {deb_root}")
        shutil.rmtree(deb_root)

    usr_lib_sysdoc = deb_root / "usr" / "lib" / "sysdoc"
    stage_release_directory(
        stage_root=usr_lib_sysdoc,
        repo_root=repo_root,
        engine_bin=engine_bin,
        version=version,
        os_name="linux",
        arch_name=canon_arch,
    )

    # `/usr/bin/sysdoc*` regular-file wrappers pointing to `/usr/lib/sysdoc/bin/sysdoc-cli`.
    _write_mode(deb_root / "usr" / "bin" / "sysdoc", _usr_bin_wrapper("sysdoc.main"), 0o755)
    _write_mode(deb_root / "usr" / "bin" / "sysdoc-gui", _usr_bin_wrapper("sysdoc.gui.app"), 0o755)

    # `.desktop` entry and 512x512 SD PNG icon.
    _write_mode(
        deb_root / "usr" / "share" / "applications" / "sysdoc.desktop",
        _desktop_entry_bytes(),
        0o644,
    )
    icon_src = repo_root / "assets" / "android-chrome-512x512.png"
    if is_symlink_or_reparse_point(icon_src) or not icon_src.is_file():
        icon_src = repo_root / "assets" / "light" / "sysdoc-app-icon-light-1024x1024.png"
    _write_mode(
        deb_root / "usr" / "share" / "icons" / "hicolor" / "512x512" / "apps" / "sysdoc.png",
        icon_src.read_bytes(),
        0o644,
    )

    # `/usr/share/doc/sysdoc` copyright and documentation.
    doc_dir = deb_root / "usr" / "share" / "doc" / "sysdoc"
    _write_mode(doc_dir / "copyright", (repo_root / "LICENSE").read_bytes(), 0o644)
    _write_mode(doc_dir / "README.md", (repo_root / "README.md").read_bytes(), 0o644)
    _write_mode(doc_dir / "OWNER_MANUAL.md", (repo_root / "OWNER_MANUAL.md").read_bytes(), 0o644)

    # Compute Installed-Size (in KiB) and `DEBIAN/md5sums`.
    total_bytes = 0
    md5_lines: list[str] = []
    for file_path in sorted(p for p in deb_root.rglob("*") if p.is_file()):
        rel = file_path.relative_to(deb_root).as_posix()
        if rel.startswith("DEBIAN/"):
            continue
        raw = file_path.read_bytes()
        total_bytes += len(raw)
        md5_hex = hashlib.md5(raw).hexdigest()  # noqa: S324 - required Debian package index format
        md5_lines.append(f"{md5_hex}  {rel}")

    installed_kib = max(1, (total_bytes + 1023) // 1024)
    control_text = (
        "Package: sysdoc\n"
        f"Version: {version}\n"
        "Section: utils\n"
        "Priority: optional\n"
        f"Architecture: {deb_arch}\n"
        f"Installed-Size: {installed_kib}\n"
        "Depends: python3 (>= 3.11)\n"
        "Recommends: python3-pyside6.qtwidgets | python3-pip\n"
        "Maintainer: System Doctor Contributors <maintainers@sysdoc.local>\n"
        "Homepage: https://github.com/uvxv/SysDoc\n"
        "Description: System Doctor (SysDoc) local system health, security & developer suite\n"
        " Cross-platform system inspection, slowdown diagnostics, preview-first cleanup,\n"
        " offline YARA-X threat scanning, quarantine vault, and developer setup tools.\n"
    )

    debian_dir = deb_root / "DEBIAN"
    debian_dir.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(debian_dir, 0o755)
    _write_mode(debian_dir / "control", control_text.encode(), 0o644)
    _write_mode(debian_dir / "md5sums", ("\n".join(md5_lines) + "\n").encode(), 0o644)
    return deb_arch, debian_dir / "control"


def build_deb_package(
    *,
    dist_dir: Path,
    repo_root: Path = REPO_ROOT,
    engine_bin: Path | None = None,
    version: str | None = None,
    arch_name: str | None = None,
    stage_only: bool = False,
    stage_dir: Path | None = None,
    timeout_seconds: float = 120.0,
) -> Path:
    """Stage and build `sysdoc_<version>_<amd64|arm64>.deb` with `dpkg-deb --build`."""
    resolved_version = (version or read_project_version(repo_root)).strip().lstrip("v")
    resolved_engine = resolve_engine_binary(engine_bin)
    dist_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="sysdoc-deb-") as tmp_dir:
        target_stage = stage_dir if stage_dir is not None else (Path(tmp_dir) / "deb_root")
        deb_arch, _control_path = stage_deb_tree(
            deb_root=target_stage,
            repo_root=repo_root,
            engine_bin=resolved_engine,
            version=resolved_version,
            arch_name=arch_name,
        )
        if stage_only:
            return target_stage

        dpkg_deb = shutil.which("dpkg-deb")
        if dpkg_deb is None:
            raise PackagingError("dpkg-deb executable not found on PATH.")

        deb_out = dist_dir / f"sysdoc_{resolved_version}_{deb_arch}.deb"
        proc = subprocess.run(
            [dpkg_deb, "--root-owner-group", "--build", str(target_stage), str(deb_out)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            shell=False,
            timeout=timeout_seconds,
            check=False,
        )
        if proc.returncode != 0:
            err_msg = proc.stderr.strip() or proc.stdout.strip()
            raise PackagingError(f"dpkg-deb failed (exit={proc.returncode}): {err_msg}")
        return deb_out


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="build_deb.py",
        description="Build a Linux .deb installer package for System Doctor (SysDoc).",
    )
    parser.add_argument("--dist-dir", default=str(REPO_ROOT / "dist"))
    parser.add_argument("--engine-bin", default=None)
    parser.add_argument("--version", default=None)
    parser.add_argument("--arch", default=None, help="Target architecture (x86_64 or arm64).")
    parser.add_argument(
        "--stage-only",
        action="store_true",
        help="Assemble the Debian staging tree without invoking dpkg-deb.",
    )
    parser.add_argument(
        "--stage-dir",
        default=None,
        help="Explicit directory to write the staged Debian root into.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        out = build_deb_package(
            dist_dir=Path(os.path.abspath(os.path.expanduser(args.dist_dir))),
            engine_bin=Path(args.engine_bin) if args.engine_bin else None,
            version=args.version,
            arch_name=args.arch,
            stage_only=args.stage_only,
            stage_dir=Path(os.path.abspath(os.path.expanduser(args.stage_dir)))
            if args.stage_dir
            else None,
        )
        print(f"[build_deb] Ready: {out}")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"build_deb error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

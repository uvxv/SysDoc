"""Stdlib-only cross-OS release archive packager, `SHA256SUMS` verifier & tamper smoke tester."""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import hmac
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
PYTHON_SRC_DIR = REPO_ROOT / "python"
if str(PYTHON_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(PYTHON_SRC_DIR))

from sysdoc._subproc import windows_no_window_kwargs  # noqa: E402
from sysdoc.engine_client import resolve_engine_binary  # noqa: E402
from sysdoc.engine_integrity import (  # noqa: E402
    CO_LOCATED_MANIFEST_FILENAME,
    PACKAGE_MANIFEST_FILENAME,
    build_engine_manifest_payload,
    compute_file_sha256_no_symlink,
    normalize_platform_key,
)
from sysdoc.fs_output import is_symlink_or_reparse_point  # noqa: E402

FIXED_ZIP_DATE_TIME = (2026, 1, 1, 0, 0, 0)
FIXED_TAR_MTIME = 1_767_225_600  # 2026-01-01T00:00:00Z
SHA256SUMS_FILENAME = "SHA256SUMS"
_SUMS_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})  ([^\r\n/\\]+)$")

RELEASE_ARTIFACT_SUFFIXES = (
    ".zip",
    ".tar.gz",
    ".exe",
    ".deb",
    ".dmg",
    ".whl",
)


class PackagingError(Exception):
    """Raised when release staging, checksum verification, or smoke testing fails."""


def read_project_version(repo_root: Path = REPO_ROOT) -> str:
    """Read canonical package version from `pyproject.toml`."""
    pyproject_path = repo_root / "pyproject.toml"
    if is_symlink_or_reparse_point(pyproject_path) or not pyproject_path.is_file():
        raise PackagingError(f"Missing or unsafe pyproject.toml: {pyproject_path}")
    parsed = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    version = parsed.get("project", {}).get("version")
    if not isinstance(version, str) or not version.strip():
        raise PackagingError("pyproject.toml is missing a non-empty [project].version")
    return version.strip()


def _ensure_safe_source_file(path: Path) -> None:
    if is_symlink_or_reparse_point(path):
        raise PackagingError(f"Refusing to package symlink or reparse-point file: {path}")
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise PackagingError(f"Required source file cannot be inspected '{path}': {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise PackagingError(f"Required source path is not a regular file: {path}")


def _copy_regular_file(src: Path, dst: Path, *, executable: bool = False) -> None:
    _ensure_safe_source_file(src)
    dst.parent.mkdir(parents=True, exist_ok=True)
    if os.path.lexists(dst):
        if is_symlink_or_reparse_point(dst):
            raise PackagingError(f"Refusing to overwrite symlink destination: {dst}")
        dst.unlink()
    shutil.copyfile(src, dst)
    mode = 0o755 if executable else 0o644
    with _suppress_chmod_errors():
        os.chmod(dst, mode)


class _suppress_chmod_errors:
    def __enter__(self) -> None:
        return None

    def __exit__(self, exc_type: object, exc: object, tb: object) -> bool:
        return exc_type is not None and isinstance(exc, OSError)


def copy_clean_tree(
    src_root: Path,
    dst_root: Path,
    *,
    exclude_names: frozenset[str] = frozenset({"__pycache__", ".DS_Store", "Thumbs.db"}),
    exclude_suffixes: tuple[str, ...] = (".pyc", ".pyo"),
) -> list[Path]:
    """Recursively copy regular files while rejecting all symlinks and skipping bytecode caches."""
    if is_symlink_or_reparse_point(src_root) or not src_root.is_dir():
        raise PackagingError(f"Source tree directory is missing or a symlink: {src_root}")

    copied: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(src_root, followlinks=False):
        cur_dir = Path(dirpath)
        if is_symlink_or_reparse_point(cur_dir):
            raise PackagingError(f"Refusing symlinked directory in source tree: {cur_dir}")

        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if dname in exclude_names:
                continue
            dpath = cur_dir / dname
            if is_symlink_or_reparse_point(dpath):
                raise PackagingError(f"Refusing symlinked subdirectory in source tree: {dpath}")
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if fname in exclude_names or fname.endswith(exclude_suffixes):
                continue
            fpath = cur_dir / fname
            _ensure_safe_source_file(fpath)
            rel = fpath.relative_to(src_root)
            target = dst_root / rel
            _copy_regular_file(fpath, target, executable=False)
            copied.append(target)
    return copied


def _wheel_record_digest(data: bytes) -> tuple[str, int]:
    digest = hashlib.sha256(data).digest()
    b64 = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return f"sha256={b64}", len(data)


def _normalize_dist_info_version(version: str) -> str:
    cleaned = version.strip().lstrip("v")
    if not re.fullmatch(r"[0-9A-Za-z._+-]+", cleaned):
        raise PackagingError(f"Invalid package version for wheel metadata: {version!r}")
    return cleaned.replace("-", "_")


def build_stdlib_wheel(
    *,
    repo_root: Path,
    output_dir: Path,
    version: str,
    manifest_payload: dict[str, Any],
) -> Path:
    """Build a deterministic PEP 427 pure-Python `.whl` embedding `_engine_manifest.json`.

    Never writes `_engine_manifest.json` into the live `python/sysdoc/` source tree.
    """
    norm_ver = _normalize_dist_info_version(version)
    dist_info = f"sysdoc-{norm_ver}.dist-info"
    wheel_name = f"sysdoc-{norm_ver}-py3-none-any.whl"
    output_dir.mkdir(parents=True, exist_ok=True)
    wheel_path = output_dir / wheel_name

    pkg_src = repo_root / "python" / "sysdoc"
    if is_symlink_or_reparse_point(pkg_src) or not pkg_src.is_dir():
        raise PackagingError(f"Missing Python package source directory: {pkg_src}")

    readme_path = repo_root / "README.md"
    _ensure_safe_source_file(readme_path)
    readme_text = readme_path.read_text(encoding="utf-8")

    license_path = repo_root / "LICENSE"
    _ensure_safe_source_file(license_path)
    license_bytes = license_path.read_bytes()

    entries: dict[str, bytes] = {}
    for dirpath, dirnames, filenames in os.walk(pkg_src, followlinks=False):
        cur = Path(dirpath)
        if is_symlink_or_reparse_point(cur):
            raise PackagingError(f"Refusing symlink directory inside python/sysdoc: {cur}")
        dirnames[:] = [
            d
            for d in sorted(dirnames)
            if d != "__pycache__" and not is_symlink_or_reparse_point(cur / d)
        ]
        for d in dirnames:
            if is_symlink_or_reparse_point(cur / d):
                raise PackagingError(f"Refusing symlink directory inside python/sysdoc: {cur / d}")

        for fname in sorted(filenames):
            if fname in (PACKAGE_MANIFEST_FILENAME, ".DS_Store", "Thumbs.db") or fname.endswith(
                (".pyc", ".pyo")
            ):
                continue
            fpath = cur / fname
            _ensure_safe_source_file(fpath)
            arcname = "sysdoc/" + fpath.relative_to(pkg_src).as_posix()
            entries[arcname] = fpath.read_bytes()

    # Embed `_engine_manifest.json` strictly inside the wheel archive (never in repo source tree).
    manifest_bytes = (json.dumps(manifest_payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    entries[f"sysdoc/{PACKAGE_MANIFEST_FILENAME}"] = manifest_bytes

    metadata_lines = [
        "Metadata-Version: 2.1",
        "Name: sysdoc",
        f"Version: {norm_ver}",
        "Summary: System Doctor (SysDoc) cross-platform system health, security & developer tool",
        "License: MIT OR Apache-2.0",
        "Requires-Python: >=3.11",
        "Provides-Extra: gui",
        'Requires-Dist: PySide6-Essentials>=6.10,<7; extra == "gui"',
        "Description-Content-Type: text/markdown",
        "",
        readme_text.rstrip() + "\n",
    ]
    entries[f"{dist_info}/METADATA"] = "\n".join(metadata_lines).encode()
    entries[f"{dist_info}/WHEEL"] = (
        b"Wheel-Version: 1.0\n"
        b"Generator: sysdoc-package-release\n"
        b"Root-Is-Purelib: true\n"
        b"Tag: py3-none-any\n"
    )
    entries[f"{dist_info}/entry_points.txt"] = (
        b"[console_scripts]\n"
        b"sysdoc = sysdoc.main:main\n"
        b"sysdoc-gui = sysdoc.gui.app:main\n"
        b"\n"
        b"[gui_scripts]\n"
        b"sysdoc-desktop = sysdoc.gui.app:main\n"
    )
    entries[f"{dist_info}/LICENSE"] = license_bytes

    record_rows: list[str] = []
    ordered_names = sorted(entries.keys())
    for arcname in ordered_names:
        digest_token, byte_len = _wheel_record_digest(entries[arcname])
        record_rows.append(f"{arcname},{digest_token},{byte_len}")
    record_arcname = f"{dist_info}/RECORD"
    record_rows.append(f"{record_arcname},,")
    entries[record_arcname] = ("\n".join(record_rows) + "\n").encode("utf-8")

    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname in [*ordered_names, record_arcname]:
            zinfo = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DATE_TIME)
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zinfo.external_attr = (0o100644 & 0xFFFF) << 16
            zf.writestr(zinfo, entries[arcname])

    return wheel_path


def _posix_launcher_script(module_name: str, exe_name: str) -> str:
    return (
        "#!/bin/sh\n"
        "set -eu\n"
        'SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)\n'
        'ROOT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)\n'
        'if [ -z "${SYSDOC_ENGINE_BIN:-}" ]; then\n'
        f'  SYSDOC_ENGINE_BIN="$SCRIPT_DIR/{exe_name}"\n'
        "  export SYSDOC_ENGINE_BIN\n"
        "fi\n"
        'if [ -n "${PYTHONPATH:-}" ]; then\n'
        '  PYTHONPATH="$ROOT_DIR/python:$PYTHONPATH"\n'
        "else\n"
        '  PYTHONPATH="$ROOT_DIR/python"\n'
        "fi\n"
        "export PYTHONPATH\n"
        f'exec "${{SYSDOC_PYTHON:-python3}}" -m {module_name} "$@"\n'
    )


def _windows_launcher_script(module_name: str, exe_name: str) -> str:
    return (
        "@echo off\r\n"
        "setlocal\r\n"
        'set "SCRIPT_DIR=%~dp0"\r\n'
        'for %%I in ("%SCRIPT_DIR%..") do set "ROOT_DIR=%%~fI"\r\n'
        'if not defined SYSDOC_ENGINE_BIN set "SYSDOC_ENGINE_BIN=%SCRIPT_DIR%' + exe_name + '"\r\n'
        'if defined PYTHONPATH (set "PYTHONPATH=%ROOT_DIR%\\python;%PYTHONPATH%") '
        'else (set "PYTHONPATH=%ROOT_DIR%\\python")\r\n'
        'if defined SYSDOC_PYTHON ("%SYSDOC_PYTHON%" -m '
        + module_name
        + " %*) else (python -m "
        + module_name
        + " %*)\r\n"
        "exit /b %ERRORLEVEL%\r\n"
    )


def stage_release_directory(
    *,
    stage_root: Path,
    repo_root: Path,
    engine_bin: Path,
    version: str,
    os_name: str | None = None,
    arch_name: str | None = None,
) -> tuple[Path, dict[str, Any]]:
    """Assemble a verified cross-OS release tree in `stage_root` (never mutating `repo_root`)."""
    os_tag, arch_tag, platform_key = normalize_platform_key(os_name=os_name, arch_name=arch_name)
    exe_name = "sysdoc-cli.exe" if os_tag == "windows" else "sysdoc-cli"

    engine_sha256, engine_size = compute_file_sha256_no_symlink(
        engine_bin,
        pin_mode="release_manifest",
    )

    manifest_payload = build_engine_manifest_payload(
        package_version=version,
        platform_entries={
            platform_key: {
                "filename": exe_name,
                "sha256": engine_sha256,
                "size_bytes": engine_size,
            }
        },
    )

    if os.path.lexists(stage_root):
        if is_symlink_or_reparse_point(stage_root):
            raise PackagingError(f"Refusing symlink staging directory: {stage_root}")
        shutil.rmtree(stage_root)
    stage_root.mkdir(parents=True, exist_ok=True)

    bin_dir = stage_root / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    staged_engine = bin_dir / exe_name
    _copy_regular_file(engine_bin, staged_engine, executable=True)

    manifest_path = bin_dir / CO_LOCATED_MANIFEST_FILENAME
    manifest_path.write_text(
        json.dumps(manifest_payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    # Relative portable CLI/GUI launchers (`bin/sysdoc[.cmd]` and `bin/sysdoc-gui[.cmd]`).
    for script_stem, mod_name in (("sysdoc", "sysdoc.main"), ("sysdoc-gui", "sysdoc.gui.app")):
        sh_path = bin_dir / script_stem
        sh_path.write_bytes(_posix_launcher_script(mod_name, exe_name).encode("utf-8"))
        with _suppress_chmod_errors():
            os.chmod(sh_path, 0o755)

        cmd_path = bin_dir / f"{script_stem}.cmd"
        cmd_path.write_bytes(_windows_launcher_script(mod_name, exe_name).encode("utf-8"))

    # Copy stdlib Python package into staging `python/sysdoc/` (never modifying live repo tree).
    copy_clean_tree(
        repo_root / "python" / "sysdoc",
        stage_root / "python" / "sysdoc",
        exclude_names=frozenset(
            {"__pycache__", ".DS_Store", "Thumbs.db", PACKAGE_MANIFEST_FILENAME}
        ),
    )
    _copy_regular_file(repo_root / "pyproject.toml", stage_root / "pyproject.toml")

    # Build stdlib PEP 427 wheel inside `stage_root/wheels/`.
    build_stdlib_wheel(
        repo_root=repo_root,
        output_dir=stage_root / "wheels",
        version=version,
        manifest_payload=manifest_payload,
    )

    # Copy verified public assets, docs, LICENSE, and README.md (exclude private local files).
    copy_clean_tree(repo_root / "assets", stage_root / "assets")
    if (repo_root / "docs").is_dir():
        copy_clean_tree(repo_root / "docs", stage_root / "docs")

    for doc_name in ("LICENSE", "README.md"):
        doc_src = repo_root / doc_name
        _ensure_safe_source_file(doc_src)
        _copy_regular_file(doc_src, stage_root / doc_name)

    return staged_engine, manifest_payload


def _write_deterministic_zip(stage_root: Path, bundle_prefix: str, archive_path: Path) -> None:
    executable_names = {"sysdoc-cli", "sysdoc-cli.exe", "sysdoc", "sysdoc-gui"}
    files = sorted(p for p in stage_root.rglob("*") if p.is_file())
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in files:
            _ensure_safe_source_file(file_path)
            rel = file_path.relative_to(stage_root).as_posix()
            arcname = f"{bundle_prefix}/{rel}"
            mode = 0o100755 if file_path.name in executable_names else 0o100644
            zinfo = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DATE_TIME)
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zinfo.external_attr = (mode & 0xFFFF) << 16
            zf.writestr(zinfo, file_path.read_bytes())


def _write_deterministic_tar_gz(stage_root: Path, bundle_prefix: str, archive_path: Path) -> None:
    executable_names = {"sysdoc-cli", "sysdoc-cli.exe", "sysdoc", "sysdoc-gui"}
    files = sorted(p for p in stage_root.rglob("*") if p.is_file())
    with (
        archive_path.open("wb") as raw_fh,
        gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=FIXED_TAR_MTIME) as gz_fh,
        tarfile.open(mode="w", fileobj=gz_fh, format=tarfile.PAX_FORMAT) as tf,
    ):
        for file_path in files:
            _ensure_safe_source_file(file_path)
            rel = file_path.relative_to(stage_root).as_posix()
            arcname = f"{bundle_prefix}/{rel}"
            data = file_path.read_bytes()
            tinfo = tarfile.TarInfo(name=arcname)
            tinfo.size = len(data)
            tinfo.mtime = FIXED_TAR_MTIME
            tinfo.mode = 0o755 if file_path.name in executable_names else 0o644
            tinfo.uid = 0
            tinfo.gid = 0
            tinfo.uname = "root"
            tinfo.gname = "root"
            tinfo.type = tarfile.REGTYPE
            tf.addfile(tinfo, io.BytesIO(data))


def resolve_engine_bin_for_packaging(
    engine_bin: Path | str | None = None,
    *,
    platform_name: str | None = None,
) -> Path:
    """Resolve `--engine-bin`, appending `.exe` on `win32` when suffixless and absent as-is."""
    if engine_bin is None:
        return resolve_engine_binary(None)

    candidate = Path(engine_bin)
    if is_symlink_or_reparse_point(candidate) or os.path.lexists(candidate):
        return resolve_engine_binary(candidate)

    active_platform = sys.platform if platform_name is None else platform_name
    if active_platform == "win32" and candidate.suffix == "":
        exe_candidate = candidate.with_suffix(".exe")
        if is_symlink_or_reparse_point(exe_candidate):
            return exe_candidate
        if exe_candidate.is_file():
            return resolve_engine_binary(exe_candidate)

    return resolve_engine_binary(candidate)


def build_release_archive(
    *,
    dist_dir: Path,
    repo_root: Path = REPO_ROOT,
    engine_bin: Path | None = None,
    version: str | None = None,
    os_name: str | None = None,
    arch_name: str | None = None,
    archive_format: str = "auto",
    keep_stage_dir: Path | None = None,
) -> dict[str, Any]:
    """Build a deterministic `.zip` (Windows) or `.tar.gz` (Linux/macOS) portable archive."""
    resolved_version = (version or read_project_version(repo_root)).strip().lstrip("v")
    os_tag, arch_tag, platform_key = normalize_platform_key(os_name=os_name, arch_name=arch_name)
    resolved_engine = resolve_engine_bin_for_packaging(engine_bin)

    if archive_format == "auto":
        fmt = "zip" if os_tag == "windows" else "tar.gz"
    elif archive_format in ("zip", "tar.gz"):
        fmt = archive_format
    else:
        raise PackagingError(f"Unsupported archive format: {archive_format!r}")

    bundle_prefix = f"sysdoc-{resolved_version}-{os_tag}-{arch_tag}"
    suffix = ".zip" if fmt == "zip" else ".tar.gz"
    dist_dir.mkdir(parents=True, exist_ok=True)
    archive_path = dist_dir / f"{bundle_prefix}{suffix}"

    if os.path.lexists(archive_path) and is_symlink_or_reparse_point(archive_path):
        raise PackagingError(f"Refusing symlink output archive path: {archive_path}")

    with tempfile.TemporaryDirectory(prefix="sysdoc-pkg-stage-") as tmp_dir:
        stage_dir = keep_stage_dir if keep_stage_dir is not None else (Path(tmp_dir) / "stage")
        staged_engine, manifest_payload = stage_release_directory(
            stage_root=stage_dir,
            repo_root=repo_root,
            engine_bin=resolved_engine,
            version=resolved_version,
            os_name=os_tag,
            arch_name=arch_tag,
        )
        if fmt == "zip":
            _write_deterministic_zip(stage_dir, bundle_prefix, archive_path)
        else:
            _write_deterministic_tar_gz(stage_dir, bundle_prefix, archive_path)

        archive_sha, archive_size = compute_file_sha256_no_symlink(
            archive_path,
            pin_mode="release_manifest",
        )
        engine_entry = manifest_payload["platforms"][platform_key]
        return {
            "status": "success",
            "version": resolved_version,
            "platform_key": platform_key,
            "archive_format": fmt,
            "archive_path": str(archive_path),
            "archive_filename": archive_path.name,
            "archive_sha256": archive_sha,
            "archive_size_bytes": archive_size,
            "engine_source": str(resolved_engine),
            "staged_engine_filename": staged_engine.name,
            "engine_sha256": engine_entry["sha256"],
        }


def write_sha256sums(
    dist_dir: Path,
    *,
    sums_file: Path | None = None,
) -> Path:
    """Generate `<64-hex>  <filename>` `SHA256SUMS` for all release artifacts in `dist_dir`."""
    if is_symlink_or_reparse_point(dist_dir) or not dist_dir.is_dir():
        raise PackagingError(f"Distribution directory does not exist or is a symlink: {dist_dir}")

    target_sums = sums_file if sums_file is not None else (dist_dir / SHA256SUMS_FILENAME)
    if os.path.lexists(target_sums) and is_symlink_or_reparse_point(target_sums):
        raise PackagingError(f"Refusing symlink SHA256SUMS target: {target_sums}")

    artifacts: list[Path] = []
    for entry in sorted(dist_dir.iterdir(), key=lambda p: p.name):
        if entry.name.startswith(SHA256SUMS_FILENAME):
            continue
        if is_symlink_or_reparse_point(entry):
            raise PackagingError(f"Refusing symlink file inside dist directory: {entry}")
        if entry.is_file() and entry.name.endswith(RELEASE_ARTIFACT_SUFFIXES):
            artifacts.append(entry)

    if not artifacts:
        raise PackagingError(f"No release artifacts found in '{dist_dir}' to write SHA256SUMS.")

    lines: list[str] = []
    for art in artifacts:
        digest, _size = compute_file_sha256_no_symlink(art, pin_mode="release_manifest")
        lines.append(f"{digest}  {art.name}")

    target_sums.parent.mkdir(parents=True, exist_ok=True)
    target_sums.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    return target_sums


def verify_sha256sums(
    dist_dir: Path,
    *,
    sums_file: Path | None = None,
) -> list[dict[str, Any]]:
    """Strictly verify every `<64-hex>  <filename>` entry in `SHA256SUMS`."""
    target_sums = sums_file if sums_file is not None else (dist_dir / SHA256SUMS_FILENAME)
    if is_symlink_or_reparse_point(target_sums) or not target_sums.is_file():
        raise PackagingError(f"SHA256SUMS file is missing or a symlink: {target_sums}")

    raw_text = target_sums.read_text(encoding="utf-8", errors="strict")
    non_empty_lines = [ln for ln in raw_text.splitlines() if ln.strip()]
    if not non_empty_lines:
        raise PackagingError(f"SHA256SUMS file is empty: {target_sums}")

    verified: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for lineno, line in enumerate(non_empty_lines, start=1):
        match = _SUMS_LINE_RE.fullmatch(line)
        if match is None:
            raise PackagingError(f"Malformed SHA256SUMS line {lineno} in '{target_sums}': {line!r}")
        expected_hex = match.group(1).lower()
        filename = match.group(2)
        if filename in (".", "..") or ".." in filename:
            raise PackagingError(f"Unsafe filename in SHA256SUMS line {lineno}: {filename!r}")
        if filename in seen_names:
            raise PackagingError(f"Duplicate filename in SHA256SUMS line {lineno}: {filename!r}")
        seen_names.add(filename)

        artifact_path = dist_dir / filename
        if not os.path.lexists(artifact_path):
            raise PackagingError(f"Missing artifact listed in SHA256SUMS: {artifact_path}")
        actual_hex, size_bytes = compute_file_sha256_no_symlink(
            artifact_path,
            pin_mode="release_manifest",
        )
        if not hmac.compare_digest(actual_hex, expected_hex):
            raise PackagingError(
                f"SHA-256 mismatch for '{filename}': expected {expected_hex}, got {actual_hex}"
            )
        verified.append(
            {
                "filename": filename,
                "sha256": actual_hex,
                "size_bytes": size_bytes,
            }
        )
    return verified


def _safe_extract_archive(archive_path: Path, dest_dir: Path) -> Path:
    _ensure_safe_source_file(archive_path)
    dest_real = os.path.realpath(dest_dir)

    def _validate_target(rel_member: str) -> Path:
        if not rel_member or rel_member.startswith(("/", "\\")) or ":" in rel_member:
            raise PackagingError(f"Unsafe archive member path: {rel_member!r}")
        parts = Path(rel_member).parts
        if any(part in ("..", "") for part in parts):
            raise PackagingError(f"Path traversal detected in archive member: {rel_member!r}")
        out_path = dest_dir.joinpath(*parts)
        out_real = os.path.realpath(out_path.parent)
        if out_real != dest_real and not out_real.startswith(dest_real + os.sep):
            raise PackagingError(f"Archive member escaped destination root: {rel_member!r}")
        return out_path

    top_roots: set[str] = set()
    if archive_path.name.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for zinfo in zf.infolist():
                if zinfo.is_dir():
                    continue
                unix_mode = (zinfo.external_attr >> 16) & 0xFFFF
                if unix_mode and stat.S_ISLNK(unix_mode):
                    raise PackagingError(
                        f"Refusing symlink member in zip archive: {zinfo.filename}"
                    )
                out_path = _validate_target(zinfo.filename)
                top_roots.add(Path(zinfo.filename).parts[0])
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_bytes(zf.read(zinfo))
                if unix_mode & 0o111:
                    with _suppress_chmod_errors():
                        os.chmod(out_path, 0o755)
    elif archive_path.name.endswith(".tar.gz"):
        with tarfile.open(archive_path, "r:gz") as tf:
            for member in tf.getmembers():
                if member.isdir():
                    continue
                if not member.isfile():
                    raise PackagingError(
                        f"Refusing non-regular tar archive member '{member.name}' "
                        f"(type={member.type!r})"
                    )
                out_path = _validate_target(member.name)
                top_roots.add(Path(member.name).parts[0])
                extracted = tf.extractfile(member)
                if extracted is None:
                    raise PackagingError(f"Unable to read tar member: {member.name}")
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_bytes(extracted.read())
                if member.mode & 0o111:
                    with _suppress_chmod_errors():
                        os.chmod(out_path, 0o755)
    else:
        raise PackagingError(f"Unsupported archive extension for smoke test: {archive_path.name}")

    if len(top_roots) != 1:
        raise PackagingError(
            f"Expected single top-level directory in archive '{archive_path.name}', "
            f"got {sorted(top_roots)}"
        )
    return dest_dir / next(iter(top_roots))


def _find_default_archive(dist_dir: Path) -> Path:
    candidates = sorted(
        p
        for p in dist_dir.iterdir()
        if p.is_file()
        and not is_symlink_or_reparse_point(p)
        and (p.name.endswith(".zip") or p.name.endswith(".tar.gz"))
    )
    if not candidates:
        raise PackagingError(f"No .zip or .tar.gz release archive found in '{dist_dir}'.")
    return candidates[0]


def smoke_test_archive(
    archive_path: Path,
    *,
    sums_file: Path | None = None,
    timeout_seconds: float = 30.0,
) -> dict[str, Any]:
    """Extract `archive_path`, verify `SHA256SUMS` + `engine verify`, and run 1-byte tamper test."""
    dist_dir = archive_path.parent
    effective_sums = sums_file
    if effective_sums is None and (dist_dir / SHA256SUMS_FILENAME).is_file():
        effective_sums = dist_dir / SHA256SUMS_FILENAME

    sums_verified = False
    if effective_sums is not None:
        checked = verify_sha256sums(dist_dir, sums_file=effective_sums)
        if not any(item["filename"] == archive_path.name for item in checked):
            raise PackagingError(
                f"Archive '{archive_path.name}' was not listed in '{effective_sums}'."
            )
        sums_verified = True

    os_tag, _arch_tag, _plat_key = normalize_platform_key()
    exe_name = "sysdoc-cli.exe" if os_tag == "windows" else "sysdoc-cli"

    with tempfile.TemporaryDirectory(prefix="sysdoc-smoke-") as tmp_dir:
        tmp_root = Path(tmp_dir)
        bundle_root = _safe_extract_archive(archive_path, tmp_root / "extracted")
        staged_bin = bundle_root / "bin" / exe_name
        staged_manifest = bundle_root / "bin" / CO_LOCATED_MANIFEST_FILENAME
        staged_python = bundle_root / "python"
        staged_Guard = tmp_root / "guard_sandbox"
        staged_Guard.mkdir(parents=True, exist_ok=True)

        if not staged_bin.is_file() or not staged_manifest.is_file():
            raise PackagingError(
                f"Extracted archive missing bin/{exe_name} or bin/{CO_LOCATED_MANIFEST_FILENAME}"
            )

        child_env = os.environ.copy()
        child_env["PYTHONPATH"] = str(staged_python)
        child_env["SYSDOC_DATA_DIR"] = str(staged_Guard)
        child_env.pop("SYSDOC_ENGINE_SHA256", None)
        child_env.pop("SYSDOC_ALLOW_UNPINNED_ENGINE", None)
        child_env.pop("SYSDOC_ENGINE_BIN", None)

        # 1. Positive smoke test: `sysdoc engine verify --json` against packaged manifest.
        pos_proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "sysdoc.main",
                "--engine-bin",
                str(staged_bin),
                "engine",
                "verify",
                "--json",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            shell=False,
            timeout=timeout_seconds,
            env=child_env,
            check=False,
            **windows_no_window_kwargs(),
        )
        if pos_proc.returncode != 0:
            raise PackagingError(
                f"Positive packaged 'engine verify' failed (exit={pos_proc.returncode}):\n"
                f"stdout={pos_proc.stdout}\nstderr={pos_proc.stderr}"
            )
        verify_payload = json.loads(pos_proc.stdout)
        if (
            verify_payload.get("status") != "success"
            or verify_payload.get("verified") is not True
            or verify_payload.get("pin_mode") != "release_manifest"
            or verify_payload.get("pin_enforced") is not True
        ):
            raise PackagingError(f"Unexpected 'engine verify' payload: {verify_payload}")

        # 2. Negative tamper test: copy bin/ into isolated folder, flip 1 byte, assert exit 10.
        tamper_dir = tmp_root / "tampered_bin"
        tamper_dir.mkdir(parents=True, exist_ok=True)
        tampered_bin = tamper_dir / exe_name
        shutil.copyfile(staged_bin, tampered_bin)
        shutil.copyfile(staged_manifest, tamper_dir / CO_LOCATED_MANIFEST_FILENAME)

        raw = bytearray(tampered_bin.read_bytes())
        flip_idx = len(raw) // 2
        raw[flip_idx] ^= 0x01
        tampered_bin.write_bytes(bytes(raw))
        with _suppress_chmod_errors():
            os.chmod(tampered_bin, 0o755)

        neg_proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "sysdoc.main",
                "--engine-bin",
                str(tampered_bin),
                "capabilities",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            shell=False,
            timeout=timeout_seconds,
            env=child_env,
            check=False,
            **windows_no_window_kwargs(),
        )
        if neg_proc.returncode != 10:
            raise PackagingError(
                f"Tampered engine binary did NOT fail closed with exit code 10 "
                f"(got exit={neg_proc.returncode}):\n"
                f"stdout={neg_proc.stdout}\nstderr={neg_proc.stderr}"
            )
        if "SHA-256 mismatch" not in neg_proc.stderr:
            raise PackagingError(
                f"Tampered engine stderr missing 'SHA-256 mismatch': {neg_proc.stderr!r}"
            )

        return {
            "status": "success",
            "archive_path": str(archive_path),
            "sums_verified": sums_verified,
            "positive_verify": verify_payload,
            "tamper_rejected_exit_code": neg_proc.returncode,
        }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="package_release.py",
        description="Stdlib cross-OS SysDoc release packager, SHA256SUMS & tamper smoke tester.",
    )
    parser.add_argument(
        "--dist-dir",
        default=str(REPO_ROOT / "dist"),
        help="Output directory for archives and SHA256SUMS (default: ./dist).",
    )
    parser.add_argument(
        "--engine-bin",
        default=None,
        help="Optional explicit path to compiled sysdoc-cli binary.",
    )
    parser.add_argument(
        "--version",
        default=None,
        help="Override release version (defaults to pyproject.toml [project].version).",
    )
    parser.add_argument(
        "--archive-format",
        choices=("auto", "zip", "tar.gz"),
        default="auto",
        help="Archive format (auto selects .zip on Windows, .tar.gz on Linux/macOS).",
    )
    parser.add_argument(
        "--keep-stage-dir",
        default=None,
        help="Optional directory path to retain the staged tree for native installer builders.",
    )
    parser.add_argument(
        "--sums-file",
        default=None,
        help="Optional explicit SHA256SUMS file path.",
    )
    parser.add_argument(
        "--archive",
        default=None,
        help="Optional explicit archive path for --smoke-test-archive.",
    )
    parser.add_argument(
        "--build-archive",
        action="store_true",
        help="Build portable release archive containing pinned sysdoc-cli, wheel, assets & docs.",
    )
    parser.add_argument(
        "--write-sums",
        action="store_true",
        help="Generate SHA256SUMS for release artifacts in --dist-dir.",
    )
    parser.add_argument(
        "--verify-sums",
        action="store_true",
        help="Strictly verify SHA256SUMS against artifacts in --dist-dir.",
    )
    parser.add_argument(
        "--smoke-test-archive",
        action="store_true",
        help="Extract archive, verify engine pin, and assert 1-byte tamper exit-10 rejection.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured JSON summary.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not any(
        (
            args.build_archive,
            args.write_sums,
            args.verify_sums,
            args.smoke_test_archive,
        )
    ):
        parser.error(
            "Specify at least one action: --build-archive, --write-sums, "
            "--verify-sums, or --smoke-test-archive."
        )

    dist_dir = Path(os.path.abspath(os.path.expanduser(args.dist_dir)))
    sums_file = (
        Path(os.path.abspath(os.path.expanduser(args.sums_file)))
        if args.sums_file is not None
        else None
    )
    keep_stage = (
        Path(os.path.abspath(os.path.expanduser(args.keep_stage_dir)))
        if args.keep_stage_dir is not None
        else None
    )

    summary: dict[str, Any] = {"status": "success"}
    built_archive_path: Path | None = None

    try:
        if args.build_archive:
            build_res = build_release_archive(
                dist_dir=dist_dir,
                engine_bin=Path(args.engine_bin) if args.engine_bin else None,
                version=args.version,
                archive_format=args.archive_format,
                keep_stage_dir=keep_stage,
            )
            summary["build_archive"] = build_res
            built_archive_path = Path(build_res["archive_path"])

        if args.write_sums:
            written_sums = write_sha256sums(dist_dir, sums_file=sums_file)
            summary["sums_file"] = str(written_sums)

        if args.verify_sums:
            checked = verify_sha256sums(dist_dir, sums_file=sums_file)
            summary["verified_sums"] = checked

        if args.smoke_test_archive:
            target_archive = (
                Path(os.path.abspath(os.path.expanduser(args.archive)))
                if args.archive is not None
                else (built_archive_path or _find_default_archive(dist_dir))
            )
            smoke_res = smoke_test_archive(target_archive, sums_file=sums_file)
            summary["smoke_test"] = smoke_res
    except Exception as exc:  # noqa: BLE001
        if args.as_json:
            print(json.dumps({"status": "error", "message": str(exc)}, indent=2))
        else:
            print(f"package_release error: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(summary, indent=2))
    else:
        if "build_archive" in summary:
            b_info = summary["build_archive"]
            print(
                f"[package_release] Built {b_info['archive_filename']} "
                f"(sha256={b_info['archive_sha256']})"
            )
        if "sums_file" in summary:
            print(f"[package_release] Wrote {summary['sums_file']}")
        if "verified_sums" in summary:
            count = len(summary["verified_sums"])
            print(f"[package_release] Verified {count} SHA256SUMS entry/entries")
        if "smoke_test" in summary:
            print(
                "[package_release] Smoke test passed: packaged 'engine verify' OK & "
                "1-byte tampered binary refused with exit code 10."
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

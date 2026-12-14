"""Safe local artifact output validation and atomic file replacement helpers."""

from __future__ import annotations

import contextlib
import os
import secrets
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Any


class ArtifactOutputError(Exception):
    """Raised when a local artifact output path is unsafe, a symlink/reparse, or unwritable."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message

    def to_error_envelope(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "status": "error",
            "error": {
                "code": self.code,
                "message": self.message,
            },
        }


def is_symlink_or_reparse_point(path: Path) -> bool:
    """Return True if `path` is a symlink or Windows NTFS reparse point / junction."""
    try:
        if os.path.islink(path):
            return True
        st = os.lstat(path)
    except OSError:
        return False

    if getattr(st, "st_reparse_tag", 0) != 0:
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_mask = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(file_attrs & reparse_mask)


def validate_output_file_path(raw_path: str | Path) -> Path:
    """Validate that `raw_path` can be safely written as a regular non-symlink artifact file."""
    raw_str = str(raw_path)
    if not raw_str.strip() or "\x00" in raw_str:
        raise ArtifactOutputError(
            "INVALID_OUTPUT_PATH",
            "Output file path must be a non-empty string without null bytes.",
        )

    expanded = Path(raw_str).expanduser()
    # Keep final leaf un-resolved so os.lstat inspects symlinks/junctions directly.
    abs_path = Path(os.path.abspath(expanded))
    parent = abs_path.parent
    if parent == abs_path:
        raise ArtifactOutputError(
            "INVALID_OUTPUT_PATH",
            f"Output path '{abs_path}' refers to a filesystem root, not a file.",
        )

    # Walk up from `parent` only until the deepest existing ancestor so OS-level root symlinks
    # (such as macOS `/var -> /private/var`) remain valid while symlinked leaf parents fail closed.
    probe = parent
    while not os.path.lexists(probe):
        next_up = probe.parent
        if next_up == probe:
            raise ArtifactOutputError(
                "INVALID_OUTPUT_PATH",
                f"Cannot resolve existing parent directory for '{abs_path}'.",
            )
        probe = next_up

    if is_symlink_or_reparse_point(probe):
        raise ArtifactOutputError(
            "SYMLINK_OUTPUT_REJECTED",
            f"Refusing to write artifact under symlink or reparse-point directory: '{probe}'.",
        )
    if not probe.is_dir():
        raise ArtifactOutputError(
            "INVALID_OUTPUT_PATH",
            f"Output ancestor '{probe}' exists and is not a directory.",
        )

    if os.path.lexists(abs_path):
        if is_symlink_or_reparse_point(abs_path):
            raise ArtifactOutputError(
                "SYMLINK_OUTPUT_REJECTED",
                f"Refusing to overwrite symlink or reparse-point target: '{abs_path}'.",
            )
        try:
            st = os.lstat(abs_path)
        except OSError as exc:
            raise ArtifactOutputError(
                "INVALID_OUTPUT_PATH",
                f"Unable to inspect existing output path '{abs_path}': {exc}",
            ) from exc
        if stat.S_ISDIR(st.st_mode):
            raise ArtifactOutputError(
                "INVALID_OUTPUT_PATH",
                f"Output path '{abs_path}' already exists as a directory.",
            )
        if not stat.S_ISREG(st.st_mode):
            raise ArtifactOutputError(
                "INVALID_OUTPUT_PATH",
                f"Output path '{abs_path}' is not a regular file.",
            )

    return abs_path


def _reverify_destination_before_replace(dest: Path) -> None:
    if is_symlink_or_reparse_point(dest.parent):
        raise ArtifactOutputError(
            "SYMLINK_OUTPUT_REJECTED",
            f"Output parent directory became a symlink or reparse point: '{dest.parent}'.",
        )
    if os.path.lexists(dest):
        if is_symlink_or_reparse_point(dest):
            raise ArtifactOutputError(
                "SYMLINK_OUTPUT_REJECTED",
                f"Refusing to replace symlink or reparse-point target: '{dest}'.",
            )
        st = os.lstat(dest)
        if stat.S_ISDIR(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ArtifactOutputError(
                "INVALID_OUTPUT_PATH",
                f"Refusing to replace non-regular path: '{dest}'.",
            )


@contextlib.contextmanager
def atomic_output_temp_path(raw_path: str | Path) -> Iterator[tuple[Path, Path]]:
    """Yield `(temp_path, final_dest)` in the validated parent dir and atomically commit."""
    dest = validate_output_file_path(raw_path)
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ArtifactOutputError(
            "OUTPUT_WRITE_FAILED",
            f"Failed to create parent directory '{dest.parent}': {exc}",
        ) from exc

    if is_symlink_or_reparse_point(dest.parent):
        raise ArtifactOutputError(
            "SYMLINK_OUTPUT_REJECTED",
            f"Refusing to write inside symlink or reparse-point directory: '{dest.parent}'.",
        )

    tmp_name = f".sysdoc-tmp-{os.getpid()}-{secrets.token_hex(6)}"
    tmp_path = dest.parent / tmp_name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    try:
        fd = os.open(tmp_path, flags, 0o600)
        os.close(fd)
    except OSError as exc:
        raise ArtifactOutputError(
            "OUTPUT_WRITE_FAILED",
            f"Failed to allocate temporary artifact file in '{dest.parent}': {exc}",
        ) from exc

    committed = False
    try:
        yield tmp_path, dest
        _reverify_destination_before_replace(dest)
        os.replace(tmp_path, dest)
        committed = True
    except ArtifactOutputError:
        raise
    except OSError as exc:
        raise ArtifactOutputError(
            "OUTPUT_WRITE_FAILED",
            f"Failed writing artifact to '{dest}': {exc}",
        ) from exc
    finally:
        if not committed:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)


def atomic_write_bytes(raw_path: str | Path, payload: bytes) -> Path:
    """Atomically write `payload` bytes to a validated non-symlink artifact path."""
    with atomic_output_temp_path(raw_path) as (tmp_path, dest), open(tmp_path, "wb") as fh:
        fh.write(payload)
        fh.flush()
        os.fsync(fh.fileno())
    return dest


def atomic_write_text(raw_path: str | Path, text: str) -> Path:
    """Atomically write UTF-8 `text` to a validated non-symlink artifact path."""
    return atomic_write_bytes(raw_path, text.encode("utf-8"))

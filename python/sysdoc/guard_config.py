"""User-defined monotonic `deny_zones.toml` configuration helpers (`sysdoc guard deny-zones`)."""

from __future__ import annotations

import json
import os
import sys
import tomllib
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sysdoc.fs_output import atomic_write_text, is_symlink_or_reparse_point

if TYPE_CHECKING:
    from sysdoc.engine_client import EngineClient, SessionEngineClient

MAX_USER_DENY_ZONES_BYTES = 65_536


class GuardConfigError(Exception):
    """Base exception for `deny_zones.toml` management operations."""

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


class GuardConfigValidationError(GuardConfigError):
    """Raised when a user deny-zone path or `deny_zones.toml` violates safety rules."""


def _is_case_insensitive_host() -> bool:
    return os.name == "nt" or sys.platform == "darwin"


def _strip_verbatim_prefix(raw: str) -> str:
    if raw.startswith("\\\\?\\"):
        rest = raw[4:]
        if rest[:4].lower() == "unc\\":
            return "\\\\" + rest[4:]
        return rest
    return raw


def validate_user_deny_path(raw_path: str) -> Path:
    """Validate that `raw_path` is a non-empty, absolute, non-traversal path without controls."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise GuardConfigValidationError(
            "INVALID_DENY_ZONE_PATH",
            "User deny-zone path must be a non-empty absolute path.",
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_path):
        raise GuardConfigValidationError(
            "INVALID_DENY_ZONE_PATH",
            "User deny-zone path must not contain null bytes or control characters.",
        )

    cleaned_raw = _strip_verbatim_prefix(raw_path)
    candidate = Path(cleaned_raw)
    if not candidate.is_absolute():
        raise GuardConfigValidationError(
            "INVALID_DENY_ZONE_PATH",
            f"Relative path '{raw_path}' is forbidden; user deny zones must be absolute paths.",
        )
    if ".." in candidate.parts:
        raise GuardConfigValidationError(
            "INVALID_DENY_ZONE_PATH",
            f"Parent traversal ('..') is forbidden in user deny-zone path '{raw_path}'.",
        )
    return candidate


def normalize_longest_existing_ancestor(path: Path) -> Path:
    """Canonicalize the longest existing ancestor and append non-existent lexical tail segments."""
    cursor = Path(_strip_verbatim_prefix(os.path.normpath(str(path))))
    missing_tail: list[str] = []

    while True:
        if os.path.exists(cursor):
            try:
                resolved = Path(_strip_verbatim_prefix(str(cursor.resolve())))
            except OSError:
                resolved = cursor
            for seg in reversed(missing_tail):
                resolved = resolved / seg
            return resolved

        parent = cursor.parent
        name = cursor.name
        if not name or parent == cursor:
            return cursor
        missing_tail.append(name)
        cursor = parent


def _comparison_key(path: str | Path) -> tuple[str, ...]:
    norm = _strip_verbatim_prefix(os.path.normpath(str(path)))
    parts = Path(norm).parts
    if _is_case_insensitive_host():
        return tuple(p.lower() for p in parts)
    return tuple(parts)


def _paths_match(a: str | Path, b: str | Path) -> bool:
    return _comparison_key(a) == _comparison_key(b)


def _path_has_prefix(candidate: str | Path, prefix: str | Path) -> bool:
    cand_parts = _comparison_key(candidate)
    pref_parts = _comparison_key(prefix)
    if not pref_parts or len(cand_parts) < len(pref_parts):
        return False
    return cand_parts[: len(pref_parts)] == pref_parts


def read_deny_zones_toml_entries(toml_path: Path) -> list[str]:
    """Read and strictly validate `<guard_data_dir>/deny_zones.toml` if it exists."""
    if not os.path.lexists(toml_path):
        return []
    if is_symlink_or_reparse_point(toml_path):
        raise GuardConfigValidationError(
            "SYMLINK_DENY_ZONES_REJECTED",
            f"Refusing to read symlink or reparse-point deny_zones.toml: '{toml_path}'.",
        )
    if not toml_path.is_file():
        raise GuardConfigValidationError(
            "INVALID_DENY_ZONES_FILE",
            f"deny_zones.toml path is not a regular file: '{toml_path}'.",
        )
    size = toml_path.stat().st_size
    if size > MAX_USER_DENY_ZONES_BYTES:
        raise GuardConfigValidationError(
            "DENY_ZONES_FILE_TOO_LARGE",
            f"deny_zones.toml exceeds {MAX_USER_DENY_ZONES_BYTES} bytes (got {size} bytes).",
        )

    try:
        raw_text = toml_path.read_text(encoding="utf-8").lstrip("\ufeff")
        parsed = tomllib.loads(raw_text)
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise GuardConfigValidationError(
            "MALFORMED_DENY_ZONES_TOML",
            f"Failed to parse '{toml_path}': {exc}",
        ) from exc

    allowed_keys = {"version", "paths"}
    unknown_keys = set(parsed.keys()) - allowed_keys
    if unknown_keys:
        bad = ", ".join(sorted(unknown_keys))
        raise GuardConfigValidationError(
            "UNKNOWN_DENY_ZONES_KEYS",
            f"Unknown keys in '{toml_path}': {bad} (only 'version' and 'paths' are allowed).",
        )
    version_val = parsed.get("version")
    if type(version_val) is not int or version_val != 1:
        raise GuardConfigValidationError(
            "UNSUPPORTED_DENY_ZONES_VERSION",
            f"Expected 'version = 1' in '{toml_path}', got {version_val!r}.",
        )
    paths_val = parsed.get("paths")
    if not isinstance(paths_val, list) or not all(isinstance(x, str) for x in paths_val):
        raise GuardConfigValidationError(
            "INVALID_DENY_ZONES_PATHS",
            f"Expected 'paths' to be a list of strings in '{toml_path}'.",
        )

    validated: list[str] = []
    for entry in paths_val:
        p = validate_user_deny_path(entry)
        validated.append(str(normalize_longest_existing_ancestor(p)))
    return validated


def serialize_deny_zones_toml(paths: list[str]) -> str:
    """Serialize validated paths into canonical TOML v1.0 readable by both Rust and `tomllib`."""
    lines = [
        "# SysDoc monotonic user-defined deny zones (managed via `sysdoc guard deny-zones`)",
        "version = 1",
    ]
    if not paths:
        lines.append("paths = []")
    else:
        lines.append("paths = [")
        for item in paths:
            lines.append(f"  {json.dumps(item, ensure_ascii=False)},")
        lines.append("]")
    rendered = "\n".join(lines) + "\n"
    # Self-verify TOML v1.0 parseability before writing to disk.
    check = tomllib.loads(rendered)
    assert check["version"] == 1 and check["paths"] == paths
    return rendered


def list_user_deny_zones(client: EngineClient | SessionEngineClient) -> dict[str, Any]:
    """Inspect active user deny zones and `deny_zones.toml` status via `guard.status`."""
    status = client.get_guard_status()
    toml_path = Path(status.user_deny_zones_file)
    toml_entries: list[str] = []
    if status.user_deny_zones_status != "error" and os.path.lexists(toml_path):
        toml_entries = read_deny_zones_toml_entries(toml_path)

    return {
        "schema_version": 1,
        "status": "success",
        "file_path": status.user_deny_zones_file,
        "user_deny_zones_status": status.user_deny_zones_status,
        "user_deny_zones_error": status.user_deny_zones_error,
        "user_deny_zones": list(status.user_deny_zones),
        "toml_entries": toml_entries,
    }


def add_user_deny_zone(client: EngineClient | SessionEngineClient, raw_path: str) -> dict[str, Any]:
    """Validate and add an absolute path to `<guard_data_dir>/deny_zones.toml`."""
    validated = validate_user_deny_path(raw_path)
    normalized = str(normalize_longest_existing_ancestor(validated))

    status_before = client.get_guard_status()
    guard_dir = Path(status_before.data_dir)
    if os.path.lexists(guard_dir) and is_symlink_or_reparse_point(guard_dir):
        raise GuardConfigValidationError(
            "SYMLINK_GUARD_DIR_REJECTED",
            f"Refusing to modify deny_zones.toml inside symlinked guard dir: '{guard_dir}'.",
        )

    toml_path = Path(status_before.user_deny_zones_file)
    existing = read_deny_zones_toml_entries(toml_path)

    added = False
    if not any(_paths_match(item, normalized) for item in existing):
        existing.append(normalized)
        added = True

    atomic_write_text(toml_path, serialize_deny_zones_toml(existing))
    status_after = client.get_guard_status()
    if status_after.user_deny_zones_status == "error":
        raise GuardConfigError(
            "DENY_ZONES_ENGINE_VERIFICATION_FAILED",
            status_after.user_deny_zones_error
            or "Engine reported an error reloading deny_zones.toml.",
        )

    return {
        "schema_version": 1,
        "status": "success",
        "action": "added" if added else "already_present",
        "path": normalized,
        "file_path": status_after.user_deny_zones_file,
        "user_deny_zones": list(status_after.user_deny_zones),
    }


def remove_user_deny_zone(
    client: EngineClient | SessionEngineClient, raw_path: str
) -> dict[str, Any]:
    """Remove a user-configured path from `<guard_data_dir>/deny_zones.toml`."""
    validated = validate_user_deny_path(raw_path)
    normalized = str(normalize_longest_existing_ancestor(validated))

    status_before = client.get_guard_status()
    guard_dir = Path(status_before.data_dir)
    if os.path.lexists(guard_dir) and is_symlink_or_reparse_point(guard_dir):
        raise GuardConfigValidationError(
            "SYMLINK_GUARD_DIR_REJECTED",
            f"Refusing to modify deny_zones.toml inside symlinked guard dir: '{guard_dir}'.",
        )

    toml_path = Path(status_before.user_deny_zones_file)
    existing = read_deny_zones_toml_entries(toml_path)

    remaining = [
        item
        for item in existing
        if not (_paths_match(item, normalized) or _paths_match(item, validated))
    ]
    if len(remaining) == len(existing):
        # Check if the user attempted to remove an active SYSDOC_USER_DENY_ZONES env entry
        if any(_paths_match(active, normalized) for active in status_before.user_deny_zones):
            raise GuardConfigValidationError(
                "ENV_DENY_ZONE_IMMUTABLE_VIA_TOML",
                (
                    f"Path '{normalized}' is active via the SYSDOC_USER_DENY_ZONES environment "
                    f"variable, not '{toml_path}', and cannot be removed via deny_zones.toml."
                ),
            )
        # Check if the user attempted to weaken an embedded built-in deny zone
        home = Path.home()
        embedded_dirs = list(status_before.deny_zones.system_roots) + [
            str(normalize_longest_existing_ancestor(home / sub))
            for sub in status_before.deny_zones.protected_user_dirs
        ]
        if _paths_match(normalized, home) or any(
            _path_has_prefix(normalized, emb) for emb in embedded_dirs
        ):
            raise GuardConfigValidationError(
                "EMBEDDED_DENY_ZONE_IMMUTABLE",
                (
                    f"Path '{normalized}' is protected by SysDoc's immutable built-in "
                    "DenyZonePolicy floor and can never be weakened or removed."
                ),
            )
        raise GuardConfigValidationError(
            "DENY_ZONE_NOT_FOUND",
            f"Path '{normalized}' is not present in '{toml_path}'.",
        )

    atomic_write_text(toml_path, serialize_deny_zones_toml(remaining))
    status_after = client.get_guard_status()
    return {
        "schema_version": 1,
        "status": "success",
        "action": "removed",
        "path": normalized,
        "file_path": status_after.user_deny_zones_file,
        "user_deny_zones": list(status_after.user_deny_zones),
    }

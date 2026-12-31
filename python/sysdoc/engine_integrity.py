"""Stdlib-only fail-closed SHA-256 binary integrity verifier for `sysdoc-cli`."""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import hmac
import json
import os
import platform
import re
import stat
import sys
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from sysdoc.fs_output import is_symlink_or_reparse_point

ENGINE_MANIFEST_SCHEMA_VERSION = 1
MAX_ENGINE_MANIFEST_BYTES = 65_536  # 64 KiB hard cap
CO_LOCATED_MANIFEST_FILENAME = "engine_manifest.json"
PACKAGE_MANIFEST_FILENAME = "_engine_manifest.json"
STREAM_CHUNK_BYTES = 65_536

PinMode = Literal["explicit_flag", "env_var", "release_manifest", "unpinned_dev"]

CANONICAL_PLATFORM_KEYS: frozenset[str] = frozenset(
    {
        "windows-x86_64",
        "windows-arm64",
        "linux-x86_64",
        "linux-arm64",
        "macos-x86_64",
        "macos-arm64",
    }
)

_HEX64_ANY_CASE_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX64_LOWER_RE = re.compile(r"^[0-9a-f]{64}$")

_CLI_ENGINE_SHA256: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "_CLI_ENGINE_SHA256",
    default=None,
)


class SysDocEngineError(Exception):
    """Base error for all Python-to-Rust engine communication and integrity failures."""


class EnginePinConfigError(SysDocEngineError):
    """Raised when `--engine-sha256` or `SYSDOC_ENGINE_SHA256` is syntactically invalid (exit 2)."""

    exit_code: int = 2
    code: str = "INVALID_ENGINE_SHA256"

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message

    def to_error_envelope(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "status": "error",
            "error": {
                "code": self.code,
                "message": self.message,
                "exit_code": self.exit_code,
            },
        }


class EngineIntegrityError(SysDocEngineError):
    """Raised when `sysdoc-cli` fails symlink, manifest, or SHA-256 verification (exit 10)."""

    exit_code: int = 10
    code: str = "ENGINE_INTEGRITY_FAILED"

    def __init__(
        self,
        message: str,
        *,
        pin_mode: str | None = None,
        engine_path: str | None = None,
        expected_sha256: str | None = None,
        actual_sha256: str | None = None,
        manifest_path: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.pin_mode = pin_mode
        self.engine_path = engine_path
        self.expected_sha256 = expected_sha256
        self.actual_sha256 = actual_sha256
        self.manifest_path = manifest_path

    def to_error_envelope(self) -> dict[str, Any]:
        details: dict[str, Any] = {}
        if self.pin_mode is not None:
            details["pin_mode"] = self.pin_mode
        if self.engine_path is not None:
            details["engine_path"] = self.engine_path
        if self.expected_sha256 is not None:
            details["expected_sha256"] = self.expected_sha256
        if self.actual_sha256 is not None:
            details["actual_sha256"] = self.actual_sha256
        if self.manifest_path is not None:
            details["manifest_path"] = self.manifest_path
        return {
            "schema_version": 1,
            "status": "error",
            "error": {
                "code": self.code,
                "message": self.message,
                "exit_code": self.exit_code,
                "details": details or None,
            },
        }


@dataclass(frozen=True)
class ManifestPinSpec:
    """Validated platform pin entry loaded from `engine_manifest.json`."""

    manifest_path: Path
    package_version: str
    platform_key: str
    filename: str
    sha256: str


@dataclass(frozen=True)
class EngineVerificationResult:
    """Result of verifying a resolved `sysdoc-cli` binary prior to subprocess execution."""

    engine_path: str
    sha256: str
    expected_sha256: str | None
    size_bytes: int
    pin_mode: PinMode
    pin_enforced: bool
    verified: bool
    platform_key: str
    manifest_path: str | None = None
    manifest_package_version: str | None = None
    allow_unpinned_override: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "engine_path": self.engine_path,
            "sha256": self.sha256,
            "expected_sha256": self.expected_sha256,
            "size_bytes": self.size_bytes,
            "pin_mode": self.pin_mode,
            "pin_enforced": self.pin_enforced,
            "verified": self.verified,
            "platform_key": self.platform_key,
            "manifest_path": self.manifest_path,
            "manifest_package_version": self.manifest_package_version,
            "allow_unpinned_override": self.allow_unpinned_override,
        }


def normalize_platform_key(
    os_name: str | None = None,
    arch_name: str | None = None,
) -> tuple[str, str, str]:
    """Normalize `(os, arch)` into canonical `(os_tag, arch_tag, '<os_tag>-<arch_tag>')`.

    Supported canonical keys:
    - `windows-x86_64`, `windows-arm64`
    - `linux-x86_64`, `linux-arm64`
    - `macos-x86_64`, `macos-arm64`
    """
    raw_os = (sys.platform if os_name is None else os_name).strip().lower()
    if raw_os in ("win32", "windows", "nt", "cygwin", "msys"):
        os_tag = "windows"
    elif raw_os in ("darwin", "macos", "mac", "osx"):
        os_tag = "macos"
    elif raw_os == "linux" or raw_os.startswith("linux"):
        os_tag = "linux"
    else:
        raise ValueError(f"Unsupported operating system identifier: {os_name or sys.platform!r}")

    raw_arch = (platform.machine() if arch_name is None else arch_name).strip().lower()
    if raw_arch in ("x86_64", "amd64", "x64"):
        arch_tag = "x86_64"
    elif raw_arch in ("arm64", "aarch64", "armv8l", "armv8b"):
        arch_tag = "arm64"
    else:
        raise ValueError(
            f"Unsupported CPU architecture identifier: {arch_name or platform.machine()!r}"
        )

    platform_key = f"{os_tag}-{arch_tag}"
    assert platform_key in CANONICAL_PLATFORM_KEYS
    return os_tag, arch_tag, platform_key


def validate_sha256_hex(raw_value: str, *, source_label: str) -> str:
    """Validate a 64-character hexadecimal SHA-256 string and normalize to lowercase."""
    if not isinstance(raw_value, str):
        raise EnginePinConfigError(
            f"{source_label} must be a 64-character hexadecimal SHA-256 digest."
        )
    cleaned = raw_value.strip()
    if not cleaned or not _HEX64_ANY_CASE_RE.fullmatch(cleaned):
        raise EnginePinConfigError(
            f"Invalid {source_label}: expected exactly 64 hexadecimal characters "
            f"(got {len(cleaned)} character(s))."
        )
    return cleaned.lower()


def get_active_cli_engine_sha256() -> str | None:
    """Return the validated `--engine-sha256` digest active in the current execution context."""
    return _CLI_ENGINE_SHA256.get()


@contextlib.contextmanager
def cli_engine_sha256_scope(raw_sha256: str | None) -> Iterator[str | None]:
    """Bind `--engine-sha256` in a `ContextVar`; empty/malformed values fail closed (exit 2)."""
    if raw_sha256 is None:
        yield _CLI_ENGINE_SHA256.get()
        return

    normalized = validate_sha256_hex(raw_sha256, source_label="--engine-sha256")
    token = _CLI_ENGINE_SHA256.set(normalized)
    try:
        yield normalized
    finally:
        _CLI_ENGINE_SHA256.reset(token)


def discover_engine_manifest_path(
    engine_bin: Path,
    *,
    package_dir: Path | None = None,
) -> Path | None:
    """Locate a co-located `engine_manifest.json` or packaged `_engine_manifest.json`."""
    abs_bin = Path(os.path.abspath(os.path.expanduser(str(engine_bin))))
    pkg_root = (
        Path(os.path.abspath(os.path.expanduser(str(package_dir))))
        if package_dir is not None
        else Path(os.path.abspath(Path(__file__).parent))
    )
    candidates = (
        abs_bin.parent / CO_LOCATED_MANIFEST_FILENAME,
        pkg_root / PACKAGE_MANIFEST_FILENAME,
    )
    for candidate in candidates:
        if os.path.lexists(candidate):
            return candidate
    return None


def load_and_validate_engine_manifest(
    manifest_path: Path,
    *,
    expected_binary_name: str,
    platform_key: str,
) -> ManifestPinSpec:
    """Validate `engine_manifest.json` (`lstat`, `<= 64 KiB`, schema v1, and platform entry)."""
    abs_manifest = Path(os.path.abspath(os.path.expanduser(str(manifest_path))))
    manifest_str = str(abs_manifest)

    if is_symlink_or_reparse_point(abs_manifest):
        raise EngineIntegrityError(
            f"Refusing symlink or reparse-point engine manifest: {abs_manifest}",
            pin_mode="release_manifest",
            manifest_path=manifest_str,
        )

    try:
        st = os.lstat(abs_manifest)
    except OSError as exc:
        raise EngineIntegrityError(
            f"Unable to stat engine manifest '{abs_manifest}': {exc}",
            pin_mode="release_manifest",
            manifest_path=manifest_str,
        ) from exc

    if not stat.S_ISREG(st.st_mode):
        raise EngineIntegrityError(
            f"Engine manifest is not a regular file: {abs_manifest}",
            pin_mode="release_manifest",
            manifest_path=manifest_str,
        )

    if st.st_size <= 0 or st.st_size > MAX_ENGINE_MANIFEST_BYTES:
        raise EngineIntegrityError(
            f"Engine manifest '{abs_manifest}' size ({st.st_size} bytes) violates "
            f"1..{MAX_ENGINE_MANIFEST_BYTES} byte safety bound.",
            pin_mode="release_manifest",
            manifest_path=manifest_str,
        )

    try:
        raw_bytes = abs_manifest.read_bytes()
    except OSError as exc:
        raise EngineIntegrityError(
            f"Failed reading engine manifest '{abs_manifest}': {exc}",
            pin_mode="release_manifest",
            manifest_path=manifest_str,
        ) from exc

    if len(raw_bytes) > MAX_ENGINE_MANIFEST_BYTES:
        raise EngineIntegrityError(
            f"Engine manifest '{abs_manifest}' exceeded {MAX_ENGINE_MANIFEST_BYTES} bytes.",
            pin_mode="release_manifest",
            manifest_path=manifest_str,
        )

    try:
        parsed = json.loads(raw_bytes.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EngineIntegrityError(
            f"Corrupt JSON in engine manifest '{abs_manifest}': {exc}",
            pin_mode="release_manifest",
            manifest_path=manifest_str,
        ) from exc

    if not isinstance(parsed, dict):
        raise EngineIntegrityError(
            f"Engine manifest '{abs_manifest}' root must be a JSON object.",
            pin_mode="release_manifest",
            manifest_path=manifest_str,
        )

    schema_ver = parsed.get("schema_version")
    if isinstance(schema_ver, bool) or schema_ver != ENGINE_MANIFEST_SCHEMA_VERSION:
        raise EngineIntegrityError(
            f"Unsupported engine manifest schema_version {schema_ver!r} in '{abs_manifest}' "
            f"(expected {ENGINE_MANIFEST_SCHEMA_VERSION}).",
            pin_mode="release_manifest",
            manifest_path=manifest_str,
        )

    pkg_ver = parsed.get("package_version")
    if not isinstance(pkg_ver, str) or not pkg_ver.strip():
        raise EngineIntegrityError(
            f"Engine manifest '{abs_manifest}' is missing a non-empty 'package_version'.",
            pin_mode="release_manifest",
            manifest_path=manifest_str,
        )

    platforms = parsed.get("platforms")
    if not isinstance(platforms, dict):
        raise EngineIntegrityError(
            f"Engine manifest '{abs_manifest}' is missing a 'platforms' mapping.",
            pin_mode="release_manifest",
            manifest_path=manifest_str,
        )

    plat_entry = platforms.get(platform_key)
    if not isinstance(plat_entry, dict):
        raise EngineIntegrityError(
            f"Engine manifest '{abs_manifest}' has no pin entry for platform '{platform_key}'.",
            pin_mode="release_manifest",
            manifest_path=manifest_str,
        )

    filename = plat_entry.get("filename")
    if not isinstance(filename, str) or not filename.strip() or "/" in filename or "\\" in filename:
        raise EngineIntegrityError(
            f"Engine manifest '{abs_manifest}' has an invalid 'filename' for '{platform_key}'.",
            pin_mode="release_manifest",
            manifest_path=manifest_str,
        )

    names_match = (
        filename.lower() == expected_binary_name.lower()
        if os.name == "nt"
        else filename == expected_binary_name
    )
    if not names_match:
        raise EngineIntegrityError(
            f"Engine binary filename '{expected_binary_name}' does not match manifest expected "
            f"filename '{filename}' for platform '{platform_key}'.",
            pin_mode="release_manifest",
            manifest_path=manifest_str,
        )

    sha256_val = plat_entry.get("sha256")
    if not isinstance(sha256_val, str) or not _HEX64_LOWER_RE.fullmatch(sha256_val):
        raise EngineIntegrityError(
            f"Engine manifest '{abs_manifest}' has an invalid lowercase 64-hex 'sha256' "
            f"for platform '{platform_key}'.",
            pin_mode="release_manifest",
            manifest_path=manifest_str,
        )

    return ManifestPinSpec(
        manifest_path=abs_manifest,
        package_version=pkg_ver.strip(),
        platform_key=platform_key,
        filename=filename,
        sha256=sha256_val,
    )


def compute_file_sha256_no_symlink(
    target_path: Path,
    *,
    pin_mode: str,
) -> tuple[str, int]:
    """Reject symlinks/reparse points on `target_path` itself and stream its SHA-256 digest."""
    abs_target = Path(os.path.abspath(os.path.expanduser(str(target_path))))
    target_str = str(abs_target)

    if is_symlink_or_reparse_point(abs_target):
        raise EngineIntegrityError(
            f"Refusing to execute symlink or reparse-point engine binary: {abs_target}",
            pin_mode=pin_mode,
            engine_path=target_str,
        )

    try:
        st = os.lstat(abs_target)
    except OSError as exc:
        raise EngineIntegrityError(
            f"Unable to inspect engine binary '{abs_target}': {exc}",
            pin_mode=pin_mode,
            engine_path=target_str,
        ) from exc

    if not stat.S_ISREG(st.st_mode):
        raise EngineIntegrityError(
            f"Engine binary path is not a regular file: {abs_target}",
            pin_mode=pin_mode,
            engine_path=target_str,
        )

    if st.st_size <= 0:
        raise EngineIntegrityError(
            f"Engine binary is empty (0 bytes): {abs_target}",
            pin_mode=pin_mode,
            engine_path=target_str,
        )

    hasher = hashlib.sha256()
    total_read = 0
    open_flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(abs_target, open_flags)
        try:
            fd_st = os.fstat(fd)
            same_inode = not (fd_st.st_ino and st.st_ino and fd_st.st_ino != st.st_ino)
            if not stat.S_ISREG(fd_st.st_mode) or not same_inode:
                raise EngineIntegrityError(
                    f"Engine binary file identity changed during verification: {abs_target}",
                    pin_mode=pin_mode,
                    engine_path=target_str,
                )
            while True:
                chunk = os.read(fd, STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                hasher.update(chunk)
                total_read += len(chunk)
        finally:
            os.close(fd)
    except EngineIntegrityError:
        raise
    except OSError as exc:
        raise EngineIntegrityError(
            f"Failed reading engine binary '{abs_target}' for SHA-256 verification: {exc}",
            pin_mode=pin_mode,
            engine_path=target_str,
        ) from exc

    if total_read <= 0:
        raise EngineIntegrityError(
            f"Engine binary '{abs_target}' yielded 0 readable bytes.",
            pin_mode=pin_mode,
            engine_path=target_str,
        )

    return hasher.hexdigest(), total_read


def build_engine_manifest_payload(
    *,
    package_version: str,
    platform_entries: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    """Build a schema v1 `engine_manifest.json` dictionary with canonical platform keys."""
    if not package_version.strip():
        raise ValueError("package_version must be non-empty")
    normalized_platforms: dict[str, dict[str, Any]] = {}
    for plat_key in sorted(platform_entries.keys()):
        if plat_key not in CANONICAL_PLATFORM_KEYS:
            raise ValueError(f"Non-canonical platform key: {plat_key!r}")
        item = platform_entries[plat_key]
        filename = str(item["filename"]).strip()
        sha256_hex = validate_sha256_hex(str(item["sha256"]), source_label=f"manifest[{plat_key}]")
        entry_dict: dict[str, Any] = {
            "filename": filename,
            "sha256": sha256_hex,
        }
        if "size_bytes" in item and item["size_bytes"] is not None:
            entry_dict["size_bytes"] = int(item["size_bytes"])
        normalized_platforms[plat_key] = entry_dict

    return {
        "schema_version": ENGINE_MANIFEST_SCHEMA_VERSION,
        "package_version": package_version.strip(),
        "platforms": normalized_platforms,
    }


def verify_engine_binary(
    engine_bin: Path | str,
    *,
    explicit_sha256: str | None = None,
    env: Mapping[str, str] | None = None,
    package_dir: Path | None = None,
    os_name: str | None = None,
    arch_name: str | None = None,
) -> EngineVerificationResult:
    """Verify `engine_bin` before spawning `sysdoc-cli` according to the 4-tier pin precedence.

    Precedence:
    1. `explicit_sha256` argument or active `cli_engine_sha256_scope` (`explicit_flag`)
    2. Non-empty `SYSDOC_ENGINE_SHA256` env var (`env_var`; empty `""` treated as unset)
    3. Packaged `engine_manifest.json` (`release_manifest`, unless `SYSDOC_ALLOW_UNPINNED_ENGINE=1`)
    4. Unpackaged local developer build (`unpinned_dev`)
    """
    effective_env: Mapping[str, str] = os.environ if env is None else env
    abs_bin = Path(os.path.abspath(os.path.expanduser(str(engine_bin))))
    bin_str = str(abs_bin)

    try:
        _os_tag, _arch_tag, platform_key = normalize_platform_key(
            os_name=os_name,
            arch_name=arch_name,
        )
    except ValueError as exc:
        raise EngineIntegrityError(
            f"Cannot verify engine binary on unsupported platform: {exc}",
            engine_path=bin_str,
        ) from exc

    allow_unpinned_raw = effective_env.get("SYSDOC_ALLOW_UNPINNED_ENGINE", "")
    allow_unpinned_override = allow_unpinned_raw.strip() == "1"

    pin_mode: PinMode
    expected_sha: str | None = None
    manifest_path_str: str | None = None
    manifest_pkg_version: str | None = None

    # Tier 1: Explicit `--engine-sha256` flag / constructor argument / ContextVar scope.
    if explicit_sha256 is not None:
        expected_sha = validate_sha256_hex(explicit_sha256, source_label="--engine-sha256")
        pin_mode = "explicit_flag"
    elif (scoped_sha := _CLI_ENGINE_SHA256.get()) is not None:
        expected_sha = validate_sha256_hex(scoped_sha, source_label="--engine-sha256")
        pin_mode = "explicit_flag"
    else:
        # Tier 2: `SYSDOC_ENGINE_SHA256` env var (empty `""` is unset; non-empty validated).
        env_sha_raw = effective_env.get("SYSDOC_ENGINE_SHA256")
        if env_sha_raw is not None and env_sha_raw != "":
            expected_sha = validate_sha256_hex(env_sha_raw, source_label="SYSDOC_ENGINE_SHA256")
            pin_mode = "env_var"
        else:
            # Tier 3: Packaged `engine_manifest.json` (co-located or `_engine_manifest.json`).
            discovered_manifest = discover_engine_manifest_path(abs_bin, package_dir=package_dir)
            if discovered_manifest is not None:
                manifest_path_str = str(discovered_manifest)
                if allow_unpinned_override:
                    pin_mode = "unpinned_dev"
                else:
                    spec = load_and_validate_engine_manifest(
                        discovered_manifest,
                        expected_binary_name=abs_bin.name,
                        platform_key=platform_key,
                    )
                    expected_sha = spec.sha256
                    manifest_pkg_version = spec.package_version
                    pin_mode = "release_manifest"
            else:
                # Tier 4: Unpackaged developer build with no manifest and no explicit pin.
                pin_mode = "unpinned_dev"

    actual_sha, size_bytes = compute_file_sha256_no_symlink(abs_bin, pin_mode=pin_mode)
    pin_enforced = expected_sha is not None

    if expected_sha is not None and not hmac.compare_digest(actual_sha, expected_sha):
        raise EngineIntegrityError(
            f"Engine binary SHA-256 mismatch ({pin_mode}) for '{abs_bin}': "
            f"expected {expected_sha}, got {actual_sha}. Execution refused before launch.",
            pin_mode=pin_mode,
            engine_path=bin_str,
            expected_sha256=expected_sha,
            actual_sha256=actual_sha,
            manifest_path=manifest_path_str,
        )

    return EngineVerificationResult(
        engine_path=bin_str,
        sha256=actual_sha,
        expected_sha256=expected_sha,
        size_bytes=size_bytes,
        pin_mode=pin_mode,
        pin_enforced=pin_enforced,
        verified=True,
        platform_key=platform_key,
        manifest_path=manifest_path_str,
        manifest_package_version=manifest_pkg_version,
        allow_unpinned_override=allow_unpinned_override and manifest_path_str is not None,
    )

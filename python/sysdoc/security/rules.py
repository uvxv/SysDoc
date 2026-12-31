"""Stdlib-only curated rules pack lifecycle (`uvxv/SysDoc-Rules`) and scan mode orchestration."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import tarfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from sysdoc.engine_client import EngineClient, SessionEngineClient
from sysdoc.fs_output import is_symlink_or_reparse_point
from sysdoc.protocol import RulesVerifyData, SecurityScanData

EngineLike = EngineClient | SessionEngineClient

DEFAULT_RULES_REPO = "uvxv/SysDoc-Rules"
ENV_RULES_BASE_URL = "SYSDOC_RULES_BASE_URL"

MAX_RULES_ARCHIVE_BYTES = 16 * 1024 * 1024  # 16 MiB hard download cap
MAX_MANIFEST_BYTES = 1 * 1024 * 1024  # 1 MiB
MAX_SHA256SUMS_BYTES = 65_536  # 64 KiB
MAX_UNCOMPRESSED_PACK_BYTES = 64 * 1024 * 1024  # 64 MiB uncompressed cap
MAX_ARCHIVE_MEMBERS = 2048

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}/[A-Za-z0-9_.-]{1,100}$")
_TAG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_ARCHIVE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}\.tar\.gz$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ALLOWED_SCAN_SCOPES = (
    "startup_targets",
    "user_downloads",
    "hygiene_candidates",
    "explicit_paths",
)


class RulesLifecycleError(Exception):
    """Fail-closed error raised during rule pack fetching, verification, or scan validation."""

    def __init__(self, code: str, message: str, *, exit_code: int = 7) -> None:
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


def compute_rule_pack_sha256(pack_files: dict[str, bytes]) -> str:
    """Compute deterministic `rule_pack_sha256` matching `uvxv/SysDoc-Rules` & `sysdoc-scanner`."""
    hasher = hashlib.sha256()
    for rel_posix, raw_bytes in sorted(pack_files.items()):
        hasher.update(rel_posix.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(str(len(raw_bytes)).encode("ascii"))
        hasher.update(b"\x00")
        hasher.update(raw_bytes)
    return hasher.hexdigest()


class _SafeHttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Blocks redirects to non-HTTPS URLs (except loopback when `SYSDOC_RULES_BASE_URL` is set)."""

    def __init__(self, *, allow_loopback_http: bool) -> None:
        super().__init__()
        self._allow_loopback_http = allow_loopback_http

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        _validate_fetch_url(newurl, allow_loopback_http=self._allow_loopback_http)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _is_loopback_host(hostname: str | None) -> bool:
    return hostname in ("127.0.0.1", "localhost", "::1")


def _validate_fetch_url(url: str, *, allow_loopback_http: bool) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme == "https":
        if not parsed.hostname:
            raise RulesLifecycleError("INVALID_RULES_URL", f"Invalid HTTPS URL: {url!r}")
        return
    if parsed.scheme == "http" and allow_loopback_http and _is_loopback_host(parsed.hostname):
        return
    raise RulesLifecycleError(
        "INSECURE_RULES_URL_REJECTED",
        f"Refusing non-HTTPS rules download URL '{url}'.",
        exit_code=8,
    )


def _fetch_bounded_bytes(
    url: str,
    *,
    max_bytes: int,
    timeout_seconds: float,
    allow_loopback_http: bool,
) -> bytes:
    _validate_fetch_url(url, allow_loopback_http=allow_loopback_http)
    opener = urllib.request.build_opener(
        _SafeHttpsRedirectHandler(allow_loopback_http=allow_loopback_http)
    )
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "SysDoc-Rules-Client/1.0",
            "Accept": "application/octet-stream, application/json, text/plain",
        },
        method="GET",
    )
    try:
        with opener.open(req, timeout=timeout_seconds) as resp:
            _validate_fetch_url(resp.geturl(), allow_loopback_http=allow_loopback_http)
            content_len = resp.headers.get("Content-Length")
            if content_len is not None:
                try:
                    if int(content_len) > max_bytes:
                        raise RulesLifecycleError(
                            "RULES_DOWNLOAD_TOO_LARGE",
                            (
                                f"Remote asset '{url}' Content-Length ({content_len} bytes) "
                                f"exceeds cap ({max_bytes} bytes)."
                            ),
                            exit_code=8,
                        )
                except ValueError:
                    pass
            data = resp.read(max_bytes + 1)
    except RulesLifecycleError:
        raise
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RulesLifecycleError(
            "RULES_FETCH_FAILED",
            f"Failed downloading curated rules asset '{url}': {exc}",
        ) from exc

    if len(data) > max_bytes:
        raise RulesLifecycleError(
            "RULES_DOWNLOAD_TOO_LARGE",
            f"Remote asset '{url}' exceeds maximum permitted size ({max_bytes} bytes).",
            exit_code=8,
        )
    return data


def _parse_sha256sums(raw_bytes: bytes) -> dict[str, str]:
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RulesLifecycleError(
            "INVALID_SHA256SUMS",
            f"SHA256SUMS is not valid UTF-8: {exc}",
            exit_code=8,
        ) from exc

    mapping: dict[str, str] = {}
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise RulesLifecycleError(
                "INVALID_SHA256SUMS",
                f"Malformed line {line_no} in SHA256SUMS.",
                exit_code=8,
            )
        digest, fname = parts[0].strip().lower(), parts[1].strip().lstrip("*").strip()
        if not _HEX64_RE.match(digest) or "/" in fname or "\\" in fname or ".." in fname:
            raise RulesLifecycleError(
                "INVALID_SHA256SUMS",
                f"Invalid digest or filename on line {line_no} of SHA256SUMS.",
                exit_code=8,
            )
        mapping[fname] = digest
    if not mapping:
        raise RulesLifecycleError(
            "INVALID_SHA256SUMS", "SHA256SUMS contained no entries.", exit_code=8
        )
    return mapping


def _extract_and_validate_rules_tar_in_memory(archive_bytes: bytes) -> dict[str, bytes]:
    extracted: dict[str, bytes] = {}
    total_uncompressed = 0

    try:
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tf:
            members = tf.getmembers()
            if len(members) > MAX_ARCHIVE_MEMBERS:
                raise RulesLifecycleError(
                    "UNSAFE_RULES_ARCHIVE",
                    "Rules archive contains too many members "
                    f"({len(members)} > {MAX_ARCHIVE_MEMBERS}).",
                    exit_code=8,
                )
            for member in members:
                raw_name = member.name
                norm_name = raw_name.lstrip("./") if raw_name.startswith("./") else raw_name
                norm_name = norm_name.rstrip("/")
                if not norm_name:
                    continue
                if (
                    "\x00" in raw_name
                    or "\\" in raw_name
                    or ":" in raw_name
                    or raw_name.startswith("/")
                    or any(seg in ("", ".", "..") for seg in norm_name.split("/"))
                ):
                    raise RulesLifecycleError(
                        "UNSAFE_RULES_ARCHIVE",
                        f"Unsafe path '{raw_name}' inside rules archive.",
                        exit_code=8,
                    )
                if member.issym() or member.islnk():
                    raise RulesLifecycleError(
                        "UNSAFE_RULES_ARCHIVE",
                        f"Symlink or hardlink member '{raw_name}' in rules archive is forbidden.",
                        exit_code=8,
                    )
                if member.isdir():
                    if norm_name != "rules":
                        raise RulesLifecycleError(
                            "UNSAFE_RULES_ARCHIVE",
                            f"Unexpected directory '{norm_name}' inside rules archive.",
                            exit_code=8,
                        )
                    continue
                if not member.isfile():
                    raise RulesLifecycleError(
                        "UNSAFE_RULES_ARCHIVE",
                        f"Non-regular tar member '{raw_name}' in rules archive is forbidden.",
                        exit_code=8,
                    )
                if norm_name in extracted:
                    raise RulesLifecycleError(
                        "UNSAFE_RULES_ARCHIVE",
                        f"Duplicate tar member '{norm_name}' in rules archive.",
                        exit_code=8,
                    )
                is_allowed_file = norm_name in ("hashes.txt", "allowlist_sha256.txt") or (
                    norm_name.startswith("rules/")
                    and "/" not in norm_name[len("rules/") :]
                    and norm_name.lower().endswith((".yar", ".yara"))
                )
                if not is_allowed_file:
                    raise RulesLifecycleError(
                        "UNSAFE_RULES_ARCHIVE",
                        f"Disallowed file '{norm_name}' inside curated rules archive.",
                        exit_code=8,
                    )
                if (
                    member.size < 0
                    or (total_uncompressed + member.size) > MAX_UNCOMPRESSED_PACK_BYTES
                ):
                    raise RulesLifecycleError(
                        "UNSAFE_RULES_ARCHIVE",
                        "Uncompressed rules pack exceeds maximum permitted size (64 MiB).",
                        exit_code=8,
                    )
                reader = tf.extractfile(member)
                if reader is None:
                    raise RulesLifecycleError(
                        "UNSAFE_RULES_ARCHIVE",
                        f"Unable to read tar member '{norm_name}'.",
                        exit_code=8,
                    )
                content = reader.read(MAX_UNCOMPRESSED_PACK_BYTES - total_uncompressed + 1)
                total_uncompressed += len(content)
                if total_uncompressed > MAX_UNCOMPRESSED_PACK_BYTES:
                    raise RulesLifecycleError(
                        "UNSAFE_RULES_ARCHIVE",
                        "Uncompressed rules pack exceeds 64 MiB cap.",
                        exit_code=8,
                    )
                extracted[norm_name] = content
    except RulesLifecycleError:
        raise
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise RulesLifecycleError(
            "CORRUPT_RULES_ARCHIVE",
            f"Failed extracting rules tar.gz archive: {exc}",
            exit_code=8,
        ) from exc

    if not extracted:
        raise RulesLifecycleError(
            "EMPTY_RULES_ARCHIVE",
            "Rules archive contained zero rule or hash files.",
            exit_code=8,
        )
    return extracted


def _resolve_guard_rules_dir(client: EngineLike) -> tuple[Path, Path]:
    guard = client.get_guard_status()
    guard_dir = Path(os.path.abspath(guard.data_dir))
    if os.path.lexists(guard_dir) and is_symlink_or_reparse_point(guard_dir):
        raise RulesLifecycleError(
            "UNSAFE_GUARD_DIR",
            f"Guard data directory '{guard_dir}' must not be a symlink or reparse point.",
            exit_code=8,
        )
    rules_dir = guard_dir / "rules"
    if os.path.lexists(rules_dir) and is_symlink_or_reparse_point(rules_dir):
        raise RulesLifecycleError(
            "UNSAFE_RULES_DIR",
            f"Managed rules directory '{rules_dir}' must not be a symlink or reparse point.",
            exit_code=8,
        )
    return guard_dir, rules_dir


def get_managed_rules_status(
    *,
    engine_bin: str | Path | None = None,
    timeout_seconds: float = 15.0,
    client: EngineLike | None = None,
) -> dict[str, Any]:
    """Inspect the local managed rules pack in `<guard_data_dir>/rules/` 100% offline."""
    active_client: EngineLike = (
        client
        if client is not None
        else EngineClient(engine_bin=engine_bin, timeout_seconds=timeout_seconds)
    )
    _guard_dir, rules_dir = _resolve_guard_rules_dir(active_client)
    verify = active_client.verify_security_rules(rules_dir=str(rules_dir))

    manifest_meta: dict[str, Any] | None = None
    manifest_path = rules_dir / "manifest.json"
    if manifest_path.is_file() and not is_symlink_or_reparse_point(manifest_path):
        try:
            parsed = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                manifest_meta = {
                    "pack_name": parsed.get("pack_name"),
                    "tier": parsed.get("tier"),
                    "release_tag": parsed.get("release_tag"),
                    "generated_at_utc": parsed.get("generated_at_utc"),
                    "yara_x_version": parsed.get("yara_x_version"),
                    "rule_pack_sha256": parsed.get("rule_pack_sha256"),
                }
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            manifest_meta = None

    installed = verify.valid and (verify.rules_loaded > 0 or verify.ioc_hashes_loaded > 0)
    return {
        "schema_version": 1,
        "status": "success",
        "rules_dir": verify.rules_dir,
        "installed": installed,
        "valid": verify.valid,
        "yara_x_version": verify.yara_x_version,
        "rule_files_checked": verify.rule_files_checked,
        "rules_loaded": verify.rules_loaded,
        "ioc_hashes_loaded": verify.ioc_hashes_loaded,
        "allowlist_hashes_loaded": verify.allowlist_hashes_loaded,
        "rule_pack_sha256": verify.rule_pack_sha256,
        "manifest": manifest_meta,
        "compile_errors": verify.compile_errors,
        "availability_notes": [
            {"field": n.field, "reason": n.reason} for n in verify.availability_notes
        ],
    }


def verify_rules_pack(
    rules_dir: str | Path | None = None,
    *,
    engine_bin: str | Path | None = None,
    timeout_seconds: float = 15.0,
    client: EngineLike | None = None,
) -> RulesVerifyData:
    """Verify a managed rules directory, BYOR rules directory, or single `.yar`/`.yara` file."""
    active_client: EngineLike = (
        client
        if client is not None
        else EngineClient(engine_bin=engine_bin, timeout_seconds=timeout_seconds)
    )
    resolved: str | None = None
    if rules_dir is not None:
        raw_str = str(rules_dir).strip()
        if not raw_str or "\x00" in raw_str:
            raise RulesLifecycleError(
                "INVALID_RULES_PATH",
                "--rules-dir must be a non-empty path without null bytes.",
                exit_code=2,
            )
        abs_p = Path(os.path.abspath(Path(raw_str).expanduser()))
        if os.path.lexists(abs_p) and is_symlink_or_reparse_point(abs_p):
            raise RulesLifecycleError(
                "SYMLINK_RULES_REJECTED",
                f"Refusing to verify symlink or reparse-point rules path: '{abs_p}'.",
                exit_code=8,
            )
        resolved = str(abs_p)
    return active_client.verify_security_rules(rules_dir=resolved)


def update_managed_rules(
    *,
    repo: str = DEFAULT_RULES_REPO,
    version: str | None = None,
    expected_archive_sha256: str | None = None,
    engine_bin: str | Path | None = None,
    timeout_seconds: float = 20.0,
    client: EngineLike | None = None,
) -> dict[str, Any]:
    """Fail-closed fetch, verify, compile-test, and atomic swap of `uvxv/SysDoc-Rules`."""
    clean_repo = repo.strip()
    if not _REPO_RE.match(clean_repo):
        raise RulesLifecycleError(
            "INVALID_RULES_REPO",
            f"Invalid --repo {repo!r}; expected 'owner/name'.",
            exit_code=2,
        )

    clean_ver: str | None = None
    if version is not None and version.strip():
        clean_ver = version.strip()
        if not _TAG_RE.match(clean_ver) or clean_ver in (".", ".."):
            raise RulesLifecycleError(
                "INVALID_RULES_VERSION",
                f"Invalid --version tag {version!r}.",
                exit_code=2,
            )

    clean_expected_sha: str | None = None
    if expected_archive_sha256 is not None and expected_archive_sha256.strip():
        clean_expected_sha = expected_archive_sha256.strip().lower()
        if not _HEX64_RE.match(clean_expected_sha):
            raise RulesLifecycleError(
                "INVALID_SHA256_ARGUMENT",
                "--sha256 must be a 64-character hexadecimal SHA-256 digest.",
                exit_code=2,
            )

    base_override = os.environ.get(ENV_RULES_BASE_URL, "").strip().rstrip("/")
    allow_loopback_http = bool(base_override)
    if base_override:
        release_prefix = (
            f"{base_override}/releases/download/{clean_ver}"
            if clean_ver
            else f"{base_override}/releases/latest/download"
        )
    else:
        release_prefix = (
            f"https://github.com/{clean_repo}/releases/download/{clean_ver}"
            if clean_ver
            else f"https://github.com/{clean_repo}/releases/latest/download"
        )

    active_client: EngineLike = (
        client
        if client is not None
        else EngineClient(engine_bin=engine_bin, timeout_seconds=timeout_seconds)
    )
    guard_dir, rules_dir = _resolve_guard_rules_dir(active_client)
    guard_dir.mkdir(parents=True, exist_ok=True)
    if is_symlink_or_reparse_point(guard_dir):
        raise RulesLifecycleError(
            "UNSAFE_GUARD_DIR",
            f"Guard directory '{guard_dir}' must not be a symlink or reparse point.",
            exit_code=8,
        )

    sums_bytes = _fetch_bounded_bytes(
        f"{release_prefix}/SHA256SUMS",
        max_bytes=MAX_SHA256SUMS_BYTES,
        timeout_seconds=timeout_seconds,
        allow_loopback_http=allow_loopback_http,
    )
    sums_map = _parse_sha256sums(sums_bytes)

    manifest_bytes = _fetch_bounded_bytes(
        f"{release_prefix}/manifest.json",
        max_bytes=MAX_MANIFEST_BYTES,
        timeout_seconds=timeout_seconds,
        allow_loopback_http=allow_loopback_http,
    )
    expected_manifest_sha = sums_map.get("manifest.json")
    if not expected_manifest_sha:
        raise RulesLifecycleError(
            "MANIFEST_MISSING_FROM_SHA256SUMS",
            "SHA256SUMS does not contain an entry for manifest.json.",
            exit_code=8,
        )
    actual_manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
    if not hmac.compare_digest(actual_manifest_sha, expected_manifest_sha):
        raise RulesLifecycleError(
            "MANIFEST_SHA256_MISMATCH",
            (
                f"manifest.json SHA-256 mismatch: expected {expected_manifest_sha}, "
                f"computed {actual_manifest_sha}."
            ),
            exit_code=8,
        )

    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RulesLifecycleError(
            "MALFORMED_RULES_MANIFEST",
            f"manifest.json is not valid JSON: {exc}",
            exit_code=8,
        ) from exc

    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        bad_ver = manifest.get("schema_version") if isinstance(manifest, dict) else None
        raise RulesLifecycleError(
            "UNSUPPORTED_RULES_MANIFEST",
            f"Unsupported manifest schema_version: {bad_ver!r}.",
            exit_code=8,
        )

    archive_filename = str(manifest.get("archive_filename") or "").strip()
    archive_sha256 = str(manifest.get("archive_sha256") or "").strip().lower()
    expected_pack_sha = str(manifest.get("rule_pack_sha256") or "").strip().lower()
    release_tag = str(manifest.get("release_tag") or clean_ver or "latest").strip()

    if not _ARCHIVE_NAME_RE.match(archive_filename):
        raise RulesLifecycleError(
            "INVALID_ARCHIVE_FILENAME",
            f"Invalid archive_filename {archive_filename!r} in manifest.json.",
            exit_code=8,
        )
    if not _HEX64_RE.match(archive_sha256) or not _HEX64_RE.match(expected_pack_sha):
        raise RulesLifecycleError(
            "INVALID_MANIFEST_DIGEST",
            "manifest.json is missing valid 64-hex archive_sha256 or rule_pack_sha256.",
            exit_code=8,
        )
    sums_archive_sha = sums_map.get(archive_filename)
    if not sums_archive_sha or not hmac.compare_digest(sums_archive_sha, archive_sha256):
        raise RulesLifecycleError(
            "ARCHIVE_SUMS_MISMATCH",
            "manifest.json archive_sha256 does not match SHA256SUMS.",
            exit_code=8,
        )
    if clean_expected_sha and not hmac.compare_digest(archive_sha256, clean_expected_sha):
        raise RulesLifecycleError(
            "PINNED_SHA256_MISMATCH",
            f"Archive SHA-256 ({archive_sha256}) does not match "
            f"pinned --sha256 ({clean_expected_sha}).",
            exit_code=8,
        )

    archive_bytes = _fetch_bounded_bytes(
        f"{release_prefix}/{archive_filename}",
        max_bytes=MAX_RULES_ARCHIVE_BYTES,
        timeout_seconds=timeout_seconds,
        allow_loopback_http=allow_loopback_http,
    )
    actual_archive_sha = hashlib.sha256(archive_bytes).hexdigest()
    if not hmac.compare_digest(actual_archive_sha, archive_sha256):
        raise RulesLifecycleError(
            "ARCHIVE_SHA256_MISMATCH",
            f"Downloaded archive SHA-256 ({actual_archive_sha}) != expected ({archive_sha256}).",
            exit_code=8,
        )

    extracted_files = _extract_and_validate_rules_tar_in_memory(archive_bytes)
    computed_pack_sha = compute_rule_pack_sha256(extracted_files)
    if not hmac.compare_digest(computed_pack_sha, expected_pack_sha):
        raise RulesLifecycleError(
            "RULE_PACK_SHA256_MISMATCH",
            f"Extracted rule_pack_sha256 ({computed_pack_sha}) != manifest ({expected_pack_sha}).",
            exit_code=8,
        )

    token = secrets.token_hex(6)
    staging_dir = guard_dir / f".rules-staging-{os.getpid()}-{token}"
    backup_dir = guard_dir / f".rules-prev-{os.getpid()}-{token}"

    try:
        staging_dir.mkdir(mode=0o700, parents=False, exist_ok=False)
        for rel_posix, content in sorted(extracted_files.items()):
            dest_file = staging_dir / Path(*rel_posix.split("/"))
            dest_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            dest_file.write_bytes(content)
        (staging_dir / "manifest.json").write_bytes(manifest_bytes)

        # Rust `sysdoc-scanner` compile & hash verification BEFORE swapping into active rules dir!
        verify = active_client.verify_security_rules(rules_dir=str(staging_dir))
        if not verify.valid:
            err_detail = "; ".join(verify.compile_errors) or "unknown YARA-X compile error"
            raise RulesLifecycleError(
                "RULES_COMPILE_VERIFICATION_FAILED",
                f"Staging rule pack failed Rust YARA-X compilation: {err_detail}",
                exit_code=8,
            )
        if not verify.rule_pack_sha256 or not hmac.compare_digest(
            verify.rule_pack_sha256.lower(), expected_pack_sha
        ):
            raise RulesLifecycleError(
                "RUST_PACK_SHA256_MISMATCH",
                (
                    f"Rust rule_pack_sha256 ({verify.rule_pack_sha256!r}) did not match "
                    f"manifest ({expected_pack_sha})."
                ),
                exit_code=8,
            )

        # Safe atomic swap with rollback if final placement fails
        had_existing = rules_dir.exists()
        if had_existing:
            if is_symlink_or_reparse_point(rules_dir):
                raise RulesLifecycleError(
                    "UNSAFE_RULES_DIR",
                    f"Refusing to replace symlink/reparse rules dir '{rules_dir}'.",
                    exit_code=8,
                )
            os.replace(rules_dir, backup_dir)
        try:
            os.replace(staging_dir, rules_dir)
        except OSError as exc:
            if had_existing and backup_dir.exists() and not rules_dir.exists():
                os.replace(backup_dir, rules_dir)
            raise RulesLifecycleError(
                "RULES_SWAP_FAILED",
                f"Failed activating staged rules pack at '{rules_dir}': {exc}",
            ) from exc
    finally:
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)
        if backup_dir.exists():
            shutil.rmtree(backup_dir, ignore_errors=True)

    return {
        "schema_version": 1,
        "status": "success",
        "repo": clean_repo,
        "release_tag": release_tag,
        "rules_dir": str(rules_dir),
        "archive_filename": archive_filename,
        "archive_sha256": archive_sha256,
        "rule_pack_sha256": expected_pack_sha,
        "rules_loaded": verify.rules_loaded,
        "ioc_hashes_loaded": verify.ioc_hashes_loaded,
        "allowlist_hashes_loaded": verify.allowlist_hashes_loaded,
        "yara_x_version": verify.yara_x_version,
    }


def execute_security_scan(
    *,
    scope: str | None = None,
    paths: list[str] | None = None,
    byor_path: str | Path | None = None,
    offline: bool = False,
    refresh_rules: bool = False,
    max_files: int = 2500,
    max_file_bytes: int = 33_554_432,
    per_file_timeout_ms: int = 2000,
    repo: str = DEFAULT_RULES_REPO,
    engine_bin: str | Path | None = None,
    timeout_seconds: float = 30.0,
    client: EngineLike | None = None,
) -> tuple[SecurityScanData, dict[str, Any] | None]:
    """Orchestrate Mode 1 (managed offline/first-run pack) or Mode 2 (`--byor` dir/file) scan."""
    if byor_path is not None and refresh_rules:
        raise RulesLifecycleError(
            "INVALID_SCAN_ARGUMENTS",
            "--byor and --refresh-rules are mutually exclusive.",
            exit_code=2,
        )
    if offline and refresh_rules:
        raise RulesLifecycleError(
            "INVALID_SCAN_ARGUMENTS",
            "--offline and --refresh-rules are mutually exclusive.",
            exit_code=2,
        )

    clean_paths: list[str] | None = None
    if paths:
        resolved_paths: list[str] = []
        for raw_p in paths:
            if not str(raw_p).strip() or "\x00" in str(raw_p):
                raise RulesLifecycleError(
                    "INVALID_SCAN_PATH",
                    "--path entries must be non-empty strings without null bytes.",
                    exit_code=2,
                )
            abs_target = Path(os.path.abspath(Path(raw_p).expanduser()))
            if not os.path.lexists(abs_target):
                raise RulesLifecycleError(
                    "SCAN_PATH_NOT_FOUND",
                    f"Explicit scan path does not exist: '{abs_target}'.",
                    exit_code=6,
                )
            if is_symlink_or_reparse_point(abs_target):
                raise RulesLifecycleError(
                    "SYMLINK_SCAN_TARGET_REJECTED",
                    f"Explicit scan path must not be a symlink or reparse point: '{abs_target}'.",
                    exit_code=8,
                )
            resolved_paths.append(str(abs_target))
        clean_paths = resolved_paths

    # Default `--scope` to `"explicit_paths"` when `--path` is passed without `--scope`
    if scope is None:
        effective_scope = "explicit_paths" if clean_paths else "startup_targets"
    else:
        effective_scope = scope.strip().lower()
        if effective_scope not in _ALLOWED_SCAN_SCOPES:
            raise RulesLifecycleError(
                "INVALID_SCAN_SCOPE",
                f"Unsupported --scope {scope!r}; expected one of {_ALLOWED_SCAN_SCOPES}.",
                exit_code=2,
            )

    if effective_scope == "explicit_paths" and not clean_paths:
        raise RulesLifecycleError(
            "INVALID_SCAN_ARGUMENTS",
            "--path is required when --scope is 'explicit_paths'.",
            exit_code=2,
        )
    if effective_scope != "explicit_paths" and clean_paths:
        raise RulesLifecycleError(
            "INVALID_SCAN_ARGUMENTS",
            f"--path cannot be combined with --scope '{effective_scope}'.",
            exit_code=2,
        )

    active_client: EngineLike = (
        client
        if client is not None
        else EngineClient(engine_bin=engine_bin, timeout_seconds=timeout_seconds)
    )

    # Mode 2: Bring Your Own Rules (`--byor <dir_or_yar>`) — 100% offline, zero managed dir writes
    if byor_path is not None:
        raw_byor = str(byor_path).strip()
        if not raw_byor or "\x00" in raw_byor:
            raise RulesLifecycleError(
                "INVALID_BYOR_PATH",
                "--byor must be a non-empty path without null bytes.",
                exit_code=2,
            )
        abs_byor = Path(os.path.abspath(Path(raw_byor).expanduser()))
        if not os.path.lexists(abs_byor):
            raise RulesLifecycleError(
                "BYOR_NOT_FOUND",
                f"--byor rules target does not exist: '{abs_byor}'.",
                exit_code=6,
            )
        if is_symlink_or_reparse_point(abs_byor):
            raise RulesLifecycleError(
                "SYMLINK_BYOR_REJECTED",
                f"--byor rules target must not be a symlink or reparse point: '{abs_byor}'.",
                exit_code=8,
            )
        if abs_byor.is_file() and not abs_byor.name.lower().endswith((".yar", ".yara")):
            raise RulesLifecycleError(
                "INVALID_BYOR_FILE",
                f"Single-file --byor target '{abs_byor}' must end with '.yar' or '.yara'.",
                exit_code=2,
            )
        scan_rep = active_client.run_security_scan(
            scope=effective_scope,
            paths=clean_paths,
            rules_dir=str(abs_byor),
            max_files=max_files,
            max_file_bytes=max_file_bytes,
            per_file_timeout_ms=per_file_timeout_ms,
        )
        return scan_rep, None

    # Mode 1: Default Managed Offline Pack (`<guard_data_dir>/rules/`)
    _guard_dir, managed_rules_dir = _resolve_guard_rules_dir(active_client)
    rules_update_receipt: dict[str, Any] | None = None

    if refresh_rules:
        rules_update_receipt = update_managed_rules(
            repo=repo,
            engine_bin=engine_bin,
            timeout_seconds=timeout_seconds,
            client=active_client,
        )
    else:
        verify = active_client.verify_security_rules(rules_dir=str(managed_rules_dir))
        has_active_rules = verify.valid and (
            verify.rules_loaded > 0 or verify.ioc_hashes_loaded > 0
        )
        if not has_active_rules and not offline:
            rules_update_receipt = update_managed_rules(
                repo=repo,
                engine_bin=engine_bin,
                timeout_seconds=timeout_seconds,
                client=active_client,
            )

    scan_rep = active_client.run_security_scan(
        scope=effective_scope,
        paths=clean_paths,
        rules_dir=str(managed_rules_dir),
        max_files=max_files,
        max_file_bytes=max_file_bytes,
        per_file_timeout_ms=per_file_timeout_ms,
    )
    return scan_rep, rules_update_receipt

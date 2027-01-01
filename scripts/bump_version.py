"""Stdlib-only Rust/Python version parity verifier and single-command SemVer bumper."""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PYTHON_SRC_DIR = REPO_ROOT / "python"
if str(PYTHON_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(PYTHON_SRC_DIR))

from sysdoc._subproc import windows_no_window_kwargs  # noqa: E402
from sysdoc.fs_output import is_symlink_or_reparse_point  # noqa: E402

SEMVER_RE = re.compile(
    r"^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
INIT_VERSION_RE = re.compile(r'^(__version__\s*=\s*")([^"]+)("\s*)$', re.MULTILINE)
ISS_APP_VERSION_RE = re.compile(r'^(\s*#define\s+AppVersion\s+")([^"]+)("\s*)$', re.MULTILINE)


class VersionParityError(Exception):
    """Raised when workspace manifests fail validation or version parity checks."""


def validate_semver(raw_version: str) -> str:
    """Validate strict SemVer `X.Y.Z` (no leading `v` prefix or leading zeroes)."""
    cleaned = raw_version.strip()
    if not SEMVER_RE.fullmatch(cleaned):
        raise ValueError(
            f"Invalid SemVer version {raw_version!r}: expected strict 'X.Y.Z' "
            "(for example '1.0.0' or '1.2.0-rc.1', without a leading 'v')."
        )
    return cleaned


def _ensure_safe_regular_file(path: Path) -> None:
    if is_symlink_or_reparse_point(path) or not path.is_file():
        raise VersionParityError(f"Manifest file is missing or a symlink: {path}")


def read_manifest_versions(repo_root: Path = REPO_ROOT) -> dict[str, str]:
    """Read versions from `Cargo.toml`, `pyproject.toml`, and `python/sysdoc/__init__.py`."""
    cargo_path = repo_root / "Cargo.toml"
    pyproject_path = repo_root / "pyproject.toml"
    init_py_path = repo_root / "python" / "sysdoc" / "__init__.py"

    for p in (cargo_path, pyproject_path, init_py_path):
        _ensure_safe_regular_file(p)

    cargo_toml = tomllib.loads(cargo_path.read_text(encoding="utf-8"))
    cargo_ver = cargo_toml.get("workspace", {}).get("package", {}).get("version")
    if not isinstance(cargo_ver, str) or not cargo_ver.strip():
        raise VersionParityError("Cargo.toml is missing [workspace.package].version")

    # Verify member crates inherit `version.workspace = true` when crate manifests exist.
    members = cargo_toml.get("workspace", {}).get("members", [])
    if isinstance(members, list):
        for member_rel in members:
            crate_toml_path = repo_root / str(member_rel) / "Cargo.toml"
            if not crate_toml_path.exists():
                continue
            _ensure_safe_regular_file(crate_toml_path)
            crate_toml = tomllib.loads(crate_toml_path.read_text(encoding="utf-8"))
            ver_field = crate_toml.get("package", {}).get("version")
            if not (isinstance(ver_field, dict) and ver_field.get("workspace") is True):
                raise VersionParityError(
                    f"Crate manifest '{crate_toml_path}' must use 'version.workspace = true' "
                    f"(got {ver_field!r})."
                )

    pyproject_toml = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    pyproject_ver = pyproject_toml.get("project", {}).get("version")
    if not isinstance(pyproject_ver, str) or not pyproject_ver.strip():
        raise VersionParityError("pyproject.toml is missing [project].version")

    init_text = init_py_path.read_text(encoding="utf-8")
    match = INIT_VERSION_RE.search(init_text)
    if match is None:
        raise VersionParityError(
            "python/sysdoc/__init__.py is missing a top-level '__version__ = \"...\"' assignment"
        )
    init_ver = match.group(2).strip()

    return {
        "Cargo.toml": cargo_ver.strip(),
        "pyproject.toml": pyproject_ver.strip(),
        "python/sysdoc/__init__.py": init_ver,
    }


def check_version_parity(repo_root: Path = REPO_ROOT) -> str:
    """Assert all three manifests declare the exact same valid SemVer string."""
    versions = read_manifest_versions(repo_root)
    distinct = set(versions.values())
    if len(distinct) != 1:
        details = ", ".join(f"{k}={v!r}" for k, v in versions.items())
        raise VersionParityError(f"Version mismatch across manifests: {details}")

    unified = next(iter(distinct))
    try:
        validate_semver(unified)
    except ValueError as exc:
        raise VersionParityError(str(exc)) from exc
    return unified


def _replace_toml_section_version(toml_text: str, section_header: str, new_version: str) -> str:
    """Replace `version = "..."` strictly inside `[section_header]` without touching others."""
    header_re = re.compile(rf"(^\s*\[{re.escape(section_header)}\]\s*$)", re.MULTILINE)
    header_match = header_re.search(toml_text)
    if header_match is None:
        raise VersionParityError(f"Missing [{section_header}] section header")

    start_idx = header_match.end()
    next_sec = re.search(r"^\s*\[[^\]]+\]\s*$", toml_text[start_idx:], re.MULTILINE)
    end_idx = (start_idx + next_sec.start()) if next_sec is not None else len(toml_text)

    section_body = toml_text[start_idx:end_idx]
    ver_line_re = re.compile(r'^(\s*version\s*=\s*")([^"]+)("\s*)$', re.MULTILINE)
    updated_body, count = ver_line_re.subn(rf"\g<1>{new_version}\3", section_body, count=1)
    if count != 1:
        raise VersionParityError(f"Could not locate 'version = \"...\"' inside [{section_header}]")
    return toml_text[:start_idx] + updated_body + toml_text[end_idx:]


def bump_workspace_version(
    new_version: str,
    *,
    repo_root: Path = REPO_ROOT,
    run_cargo_check: bool = True,
    cargo_timeout_seconds: float = 300.0,
) -> str:
    """Validate `new_version`, update all workspace manifests, and refresh `Cargo.lock`."""
    validated = validate_semver(new_version)
    # Ensure all files exist and are non-symlink regular files before writing anything.
    read_manifest_versions(repo_root)

    cargo_path = repo_root / "Cargo.toml"
    pyproject_path = repo_root / "pyproject.toml"
    init_py_path = repo_root / "python" / "sysdoc" / "__init__.py"
    iss_path = repo_root / "packaging" / "windows" / "sysdoc.iss"

    new_cargo = _replace_toml_section_version(
        cargo_path.read_text(encoding="utf-8"),
        "workspace.package",
        validated,
    )
    new_pyproject = _replace_toml_section_version(
        pyproject_path.read_text(encoding="utf-8"),
        "project",
        validated,
    )
    init_raw = init_py_path.read_text(encoding="utf-8")
    new_init, init_count = INIT_VERSION_RE.subn(rf"\g<1>{validated}\3", init_raw, count=1)
    if init_count != 1:
        raise VersionParityError("Failed updating __version__ in python/sysdoc/__init__.py")

    cargo_path.write_text(new_cargo, encoding="utf-8")
    pyproject_path.write_text(new_pyproject, encoding="utf-8")
    init_py_path.write_text(new_init, encoding="utf-8")

    if iss_path.is_file() and not is_symlink_or_reparse_point(iss_path):
        iss_raw = iss_path.read_text(encoding="utf-8")
        new_iss, iss_count = ISS_APP_VERSION_RE.subn(rf"\g<1>{validated}\3", iss_raw, count=1)
        if iss_count == 1:
            iss_path.write_text(new_iss, encoding="utf-8")

    verified = check_version_parity(repo_root)
    if verified != validated:
        raise VersionParityError(
            f"Post-write parity check returned {verified!r}, expected {validated!r}"
        )

    if run_cargo_check:
        cargo_bin = shutil.which("cargo")
        if cargo_bin is None:
            raise VersionParityError("'cargo' executable not found on PATH to refresh Cargo.lock")
        proc = subprocess.run(
            [cargo_bin, "check", "--workspace"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            shell=False,
            timeout=cargo_timeout_seconds,
            check=False,
            **windows_no_window_kwargs(),
        )
        if proc.returncode != 0:
            raise VersionParityError(
                f"'cargo check --workspace' failed (exit={proc.returncode}):\n"
                f"{proc.stderr.strip() or proc.stdout.strip()}"
            )

    return verified


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bump_version.py",
        description="Verify or bump SysDoc Rust/Python workspace version parity.",
    )
    parser.add_argument(
        "new_version",
        nargs="?",
        default=None,
        help="Target SemVer version (for example: 1.0.0).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Read-only check verifying Cargo.toml, pyproject.toml, and sysdoc.__version__ match.",
    )
    parser.add_argument(
        "--repo-root",
        default=str(REPO_ROOT),
        help="Workspace root directory (default: repository root).",
    )
    parser.add_argument(
        "--no-cargo-check",
        action="store_true",
        help="Skip running 'cargo check --workspace' after updating manifests.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.check and args.new_version is not None:
        print("bump_version error: cannot combine --check with a target version.", file=sys.stderr)
        return 2
    if not args.check and args.new_version is None:
        print(
            "bump_version error: pass either --check or a target <X.Y.Z> version.", file=sys.stderr
        )
        return 2

    repo_root = Path(os.path.abspath(os.path.expanduser(args.repo_root)))

    try:
        if args.check:
            ver = check_version_parity(repo_root)
            print(
                f"[bump_version] OK: Cargo.toml, pyproject.toml, and "
                f"python/sysdoc/__init__.py are in parity at version {ver}."
            )
            return 0

        assert args.new_version is not None
        updated = bump_workspace_version(
            args.new_version,
            repo_root=repo_root,
            run_cargo_check=not args.no_cargo_check,
        )
        print(f"[bump_version] Bumped workspace manifests to {updated}.")
        return 0
    except ValueError as exc:
        print(f"bump_version error: {exc}", file=sys.stderr)
        return 2
    except VersionParityError as exc:
        print(f"bump_version error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

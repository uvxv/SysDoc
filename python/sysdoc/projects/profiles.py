"""Setup profile registry, `.toml`/`.json` loader, and strict allowlist schema validator."""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sysdoc.projects.errors import ProjectValidationError
from sysdoc.projects.toolchain import SUPPORTED_STACKS

MAX_PROFILE_FILE_BYTES = 64 * 1024

ALLOWED_PROFILE_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "description",
        "stack",
        "git",
        "venv",
        "cargo_init",
        "python_requires",
        "c_standard",
        "cpp_standard",
        "license",
        "author",
    }
)

ALLOWED_C_STANDARDS: tuple[str, ...] = ("99", "11", "17", "23")
ALLOWED_CPP_STANDARDS: tuple[str, ...] = ("14", "17", "20", "23")

_PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_CMAKE_EXPANSION_RE = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\{")
_PEP440_CLAUSE_RE = re.compile(
    r"^\s*(~=|==|!=|<=|>=|<|>|===)\s*\d+(?:\.\d+)*(?:(?:a|b|rc|\.post|\.dev)\d+|\.\*)?\s*$"
)


@dataclass(frozen=True)
class ProjectProfile:
    """Validated, shell-free project setup profile."""

    name: str
    description: str
    stack: str | None = None
    git: bool = True
    venv: bool = True
    cargo_init: bool = True
    python_requires: str = ">=3.11"
    c_standard: str = "17"
    cpp_standard: str = "20"
    license: str = "MIT"
    author: str | None = None
    source: str = "builtin"
    source_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "source": self.source,
            "source_path": self.source_path,
            "stack": self.stack,
            "description": self.description,
            "git": self.git,
            "venv": self.venv,
            "cargo_init": self.cargo_init,
            "python_requires": self.python_requires,
            "c_standard": self.c_standard,
            "cpp_standard": self.cpp_standard,
            "license": self.license,
            "author": self.author,
        }


BUILTIN_PROFILES: dict[str, ProjectProfile] = {
    "standard": ProjectProfile(
        name="standard",
        description=(
            "Default batteries-included offline scaffold with Git and stack environment setup."
        ),
        stack=None,
        git=True,
        venv=True,
        cargo_init=True,
        python_requires=">=3.11",
        c_standard="17",
        cpp_standard="20",
        license="MIT",
        author=None,
    ),
    "minimal": ProjectProfile(
        name="minimal",
        description="Source and build manifest files only (skips Git, .venv, and cargo init).",
        stack=None,
        git=False,
        venv=False,
        cargo_init=False,
        python_requires=">=3.11",
        c_standard="17",
        cpp_standard="20",
        license="MIT",
        author=None,
    ),
    "python-lib": ProjectProfile(
        name="python-lib",
        description=(
            "Python src-layout package with pyproject.toml, smoke test, Git, and local .venv."
        ),
        stack="python",
        git=True,
        venv=True,
        cargo_init=False,
        python_requires=">=3.11",
        c_standard="17",
        cpp_standard="20",
        license="MIT",
        author=None,
    ),
    "rust-bin": ProjectProfile(
        name="rust-bin",
        description=(
            "Rust binary crate initialized with Cargo (or offline template fallback) and Git."
        ),
        stack="rust",
        git=True,
        venv=False,
        cargo_init=True,
        python_requires=">=3.11",
        c_standard="17",
        cpp_standard="20",
        license="MIT OR Apache-2.0",
        author=None,
    ),
    "c-cmake": ProjectProfile(
        name="c-cmake",
        description="Portable C17 CMake executable project with include/ and src/ layout.",
        stack="c",
        git=True,
        venv=False,
        cargo_init=False,
        python_requires=">=3.11",
        c_standard="17",
        cpp_standard="20",
        license="MIT",
        author=None,
    ),
    "cpp-cmake": ProjectProfile(
        name="cpp-cmake",
        description="Modern C++20 CMake executable project with include/ and src/ layout.",
        stack="cpp",
        git=True,
        venv=False,
        cargo_init=False,
        python_requires=">=3.11",
        c_standard="17",
        cpp_standard="20",
        license="MIT",
        author=None,
    ),
}


def list_builtin_profiles() -> list[ProjectProfile]:
    """Return all built-in profiles in canonical display order."""
    return list(BUILTIN_PROFILES.values())


def _validate_safe_single_line_text(
    field_name: str,
    value: Any,
    *,
    max_len: int,
    allow_empty: bool = False,
) -> str:
    if not isinstance(value, str):
        raise ProjectValidationError(
            "INVALID_PROFILE",
            f"Profile field '{field_name}' must be a string.",
        )
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ProjectValidationError(
            "INVALID_PROFILE",
            f"Profile field '{field_name}' must be single-line and free of control characters.",
        )
    if _CMAKE_EXPANSION_RE.search(value):
        raise ProjectValidationError(
            "INVALID_PROFILE",
            (
                f"Profile field '{field_name}' must not contain '${{...}}' or '$ENV{{...}}' "
                "interpolation sequences."
            ),
        )
    if len(value) > max_len:
        raise ProjectValidationError(
            "INVALID_PROFILE",
            f"Profile field '{field_name}' exceeds maximum length ({max_len} characters).",
        )
    if not allow_empty and not value.strip():
        raise ProjectValidationError(
            "INVALID_PROFILE",
            f"Profile field '{field_name}' must not be empty.",
        )
    return value


def _validate_python_requires(value: Any) -> str:
    text = _validate_safe_single_line_text("python_requires", value, max_len=64, allow_empty=False)
    if '"' in text or "'" in text or "\\" in text:
        raise ProjectValidationError(
            "INVALID_PROFILE",
            "Profile field 'python_requires' must not contain quotes or backslashes.",
        )
    clauses = text.split(",")
    if not clauses or not all(_PEP440_CLAUSE_RE.match(clause) for clause in clauses):
        raise ProjectValidationError(
            "INVALID_PROFILE",
            (
                f"Profile field 'python_requires' ('{text}') is not a valid PEP 440 version "
                "specifier (example: '>=3.11' or '>=3.11,<4.0')."
            ),
        )
    return text.strip()


def _validate_standard(
    field_name: str,
    value: Any,
    allowed: tuple[str, ...],
) -> str:
    if isinstance(value, bool):
        raise ProjectValidationError(
            "INVALID_PROFILE",
            f"Profile field '{field_name}' must be one of {list(allowed)}, got boolean.",
        )
    if isinstance(value, int):
        normalized = str(value)
    elif isinstance(value, str):
        normalized = value.strip()
    else:
        raise ProjectValidationError(
            "INVALID_PROFILE",
            f"Profile field '{field_name}' must be one of {list(allowed)}.",
        )
    if normalized not in allowed:
        raise ProjectValidationError(
            "INVALID_PROFILE",
            f"Profile field '{field_name}' must be one of {list(allowed)}, got '{value}'.",
        )
    return normalized


def validate_profile_mapping(
    raw: Any,
    *,
    default_name: str | None = None,
    source: str = "file",
    source_path: str | None = None,
) -> ProjectProfile:
    """Validate a raw parsed `.toml` or `.json` dictionary against the strict profile allowlist."""
    if not isinstance(raw, dict):
        raise ProjectValidationError(
            "INVALID_PROFILE",
            "Profile root document must be a JSON object or TOML table.",
        )

    unknown_keys = set(raw.keys()) - ALLOWED_PROFILE_KEYS
    if unknown_keys:
        joined = ", ".join(sorted(str(k) for k in unknown_keys))
        raise ProjectValidationError(
            "INVALID_PROFILE",
            (
                f"Profile contains unsupported or disallowed field(s): {joined}. "
                f"Allowed fields: {', '.join(sorted(ALLOWED_PROFILE_KEYS))}."
            ),
        )

    raw_name = raw.get("name", default_name)
    name = _validate_safe_single_line_text("name", raw_name, max_len=64, allow_empty=False)
    if not _PROFILE_NAME_RE.match(name):
        raise ProjectValidationError(
            "INVALID_PROFILE",
            (
                f"Profile 'name' ('{name}') must start with an ASCII letter or digit and "
                "contain only ASCII letters, digits, hyphens, or underscores."
            ),
        )

    description = _validate_safe_single_line_text(
        "description",
        raw.get("description", f"Custom profile '{name}'."),
        max_len=240,
        allow_empty=True,
    )

    raw_stack = raw.get("stack")
    if raw_stack is not None and (
        not isinstance(raw_stack, str) or raw_stack not in SUPPORTED_STACKS
    ):
        raise ProjectValidationError(
            "INVALID_PROFILE",
            (
                f"Profile field 'stack' must be one of {list(SUPPORTED_STACKS)} or omitted, "
                f"got '{raw_stack}'."
            ),
        )
    stack: str | None = raw_stack

    bool_fields: dict[str, bool] = {}
    for b_key in ("git", "venv", "cargo_init"):
        val = raw.get(b_key, True)
        if not isinstance(val, bool):
            raise ProjectValidationError(
                "INVALID_PROFILE",
                f"Profile field '{b_key}' must be a boolean (true/false).",
            )
        bool_fields[b_key] = val

    python_requires = _validate_python_requires(raw.get("python_requires", ">=3.11"))
    c_standard = _validate_standard("c_standard", raw.get("c_standard", "17"), ALLOWED_C_STANDARDS)
    cpp_standard = _validate_standard(
        "cpp_standard", raw.get("cpp_standard", "20"), ALLOWED_CPP_STANDARDS
    )
    license_id = _validate_safe_single_line_text(
        "license",
        raw.get("license", "MIT"),
        max_len=64,
        allow_empty=False,
    )

    raw_author = raw.get("author")
    author: str | None = None
    if raw_author is not None:
        author = _validate_safe_single_line_text(
            "author",
            raw_author,
            max_len=120,
            allow_empty=False,
        )

    return ProjectProfile(
        name=name,
        description=description,
        stack=stack,
        git=bool_fields["git"],
        venv=bool_fields["venv"],
        cargo_init=bool_fields["cargo_init"],
        python_requires=python_requires,
        c_standard=c_standard,
        cpp_standard=cpp_standard,
        license=license_id,
        author=author,
        source=source,
        source_path=source_path,
    )


def load_profile_file(path: str | Path) -> ProjectProfile:
    """Load and validate a user `.toml` or `.json` profile file."""
    file_path = Path(path).expanduser()
    suffix = file_path.suffix.lower()
    if suffix not in (".toml", ".json"):
        raise ProjectValidationError(
            "INVALID_PROFILE",
            f"Profile file '{file_path}' must use a '.toml' or '.json' extension.",
        )

    if not file_path.exists():
        raise ProjectValidationError(
            "INVALID_PROFILE",
            f"Profile file does not exist: '{file_path}'.",
        )
    if not file_path.is_file():
        raise ProjectValidationError(
            "INVALID_PROFILE",
            f"Profile path is not a regular file: '{file_path}'.",
        )

    try:
        size_bytes = file_path.stat().st_size
    except OSError as exc:
        raise ProjectValidationError(
            "INVALID_PROFILE",
            f"Unable to read profile file '{file_path}': {exc}",
        ) from exc

    if size_bytes > MAX_PROFILE_FILE_BYTES:
        raise ProjectValidationError(
            "INVALID_PROFILE",
            f"Profile file '{file_path}' exceeds maximum size ({MAX_PROFILE_FILE_BYTES} bytes).",
        )

    try:
        raw_text = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ProjectValidationError(
            "INVALID_PROFILE",
            f"Failed to read UTF-8 profile file '{file_path}': {exc}",
        ) from exc

    try:
        parsed = tomllib.loads(raw_text) if suffix == ".toml" else json.loads(raw_text)
    except (tomllib.TOMLDecodeError, json.JSONDecodeError) as exc:
        raise ProjectValidationError(
            "INVALID_PROFILE",
            f"Malformed {suffix.lstrip('.').upper()} in profile '{file_path}': {exc}",
        ) from exc

    default_stem = file_path.stem if _PROFILE_NAME_RE.match(file_path.stem) else None
    return validate_profile_mapping(
        parsed,
        default_name=default_stem,
        source="file",
        source_path=str(file_path.resolve()),
    )


def resolve_profile(spec: str | None) -> ProjectProfile:
    """Resolve a built-in profile name or a `.toml`/`.json` profile path."""
    if spec is None:
        return BUILTIN_PROFILES["standard"]

    trimmed = spec.strip()
    if not trimmed:
        raise ProjectValidationError("INVALID_PROFILE", "Profile name or path must not be empty.")

    looks_like_path = (
        trimmed.lower().endswith((".toml", ".json"))
        or "/" in trimmed
        or "\\" in trimmed
        or (trimmed not in BUILTIN_PROFILES and Path(trimmed).expanduser().exists())
    )
    if looks_like_path:
        return load_profile_file(trimmed)

    builtin = BUILTIN_PROFILES.get(trimmed)
    if builtin is not None:
        return builtin

    available = ", ".join(BUILTIN_PROFILES.keys())
    raise ProjectValidationError(
        "INVALID_PROFILE",
        (
            f"Unknown profile '{trimmed}'. Expected a built-in profile ({available}) "
            "or a valid '.toml'/'.json' file path."
        ),
    )


def validate_profile_for_stack(profile: ProjectProfile, stack: str) -> None:
    """Ensure a stack-specific profile is not applied to an incompatible target stack."""
    if profile.stack is not None and profile.stack != stack:
        raise ProjectValidationError(
            "PROFILE_STACK_MISMATCH",
            (
                f"Profile '{profile.name}' targets stack '{profile.stack}' and cannot be used "
                f"with requested stack '{stack}'."
            ),
        )

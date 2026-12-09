"""Strict project name, identifier derivation, path traversal, and symlink/reparse guards."""

from __future__ import annotations

import keyword
import os
import re
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from sysdoc.projects.errors import ProjectValidationError

MAX_PROJECT_NAME_LENGTH = 64
_PROJECT_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$")
_MULTI_UNDERSCORE_RE = re.compile(r"_+")

_WINDOWS_RESERVED_DEVICE_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(10)),
        *(f"LPT{i}" for i in range(10)),
        "COM\u00b9",
        "COM\u00b2",
        "COM\u00b3",
        "LPT\u00b9",
        "LPT\u00b2",
        "LPT\u00b3",
    }
)

_RUST_RESERVED_KEYWORDS: frozenset[str] = frozenset(
    {
        "as",
        "async",
        "await",
        "break",
        "const",
        "continue",
        "crate",
        "dyn",
        "else",
        "enum",
        "extern",
        "false",
        "fn",
        "for",
        "if",
        "impl",
        "in",
        "let",
        "loop",
        "match",
        "mod",
        "move",
        "mut",
        "pub",
        "ref",
        "return",
        "self",
        "static",
        "struct",
        "super",
        "trait",
        "true",
        "type",
        "unsafe",
        "use",
        "where",
        "while",
        "abstract",
        "become",
        "box",
        "do",
        "final",
        "gen",
        "macro",
        "override",
        "priv",
        "try",
        "typeof",
        "unsized",
        "virtual",
        "yield",
    }
)

_C_CPP_RESERVED_KEYWORDS: frozenset[str] = frozenset(
    {
        "alignas",
        "alignof",
        "auto",
        "bool",
        "break",
        "case",
        "catch",
        "char",
        "class",
        "const",
        "constexpr",
        "consteval",
        "constinit",
        "continue",
        "default",
        "delete",
        "do",
        "double",
        "else",
        "enum",
        "explicit",
        "export",
        "extern",
        "false",
        "float",
        "for",
        "friend",
        "goto",
        "if",
        "inline",
        "int",
        "long",
        "mutable",
        "namespace",
        "new",
        "noexcept",
        "nullptr",
        "operator",
        "private",
        "protected",
        "public",
        "register",
        "reinterpret_cast",
        "requires",
        "return",
        "short",
        "signed",
        "sizeof",
        "static",
        "static_assert",
        "static_cast",
        "struct",
        "switch",
        "template",
        "this",
        "thread_local",
        "throw",
        "true",
        "try",
        "typedef",
        "typeid",
        "typename",
        "union",
        "unsigned",
        "using",
        "virtual",
        "void",
        "volatile",
        "wchar_t",
        "while",
    }
)


@dataclass(frozen=True)
class ValidatedProjectNames:
    """Validated project name and safe derived identifiers across all stacks."""

    project_name: str
    slug: str
    crate_name: str
    package_name: str
    cmake_target: str
    header_guard: str


def is_symlink_or_reparse_point(path: Path) -> bool:
    """Return True if `path` is a POSIX/Windows symlink or NTFS junction/reparse point."""
    try:
        if path.is_symlink():
            return True
        st = os.lstat(path)
    except OSError:
        return False

    if getattr(st, "st_reparse_tag", 0) != 0:
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(file_attrs & reparse_flag)


def validate_project_name(name: str, *, stack: str) -> ValidatedProjectNames:
    """Validate `<name>` strictly and derive stack-safe package/crate/CMake identifiers."""
    if not isinstance(name, str) or name == "":
        raise ProjectValidationError("INVALID_PROJECT_NAME", "Project name must not be empty.")

    if name != name.strip():
        raise ProjectValidationError(
            "INVALID_PROJECT_NAME",
            f"Project name '{name}' must not have leading or trailing whitespace.",
        )

    if any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise ProjectValidationError(
            "INVALID_PROJECT_NAME",
            "Project name must not contain control characters.",
        )

    if "/" in name or "\\" in name or ":" in name:
        raise ProjectValidationError(
            "INVALID_PROJECT_NAME",
            f"Project name '{name}' must not contain path separators ('/', '\\', or ':').",
        )

    if ".." in name or name.startswith(".") or name.endswith("."):
        raise ProjectValidationError(
            "INVALID_PROJECT_NAME",
            f"Project name '{name}' must not contain '..' or leading/trailing dots.",
        )

    if len(name) > MAX_PROJECT_NAME_LENGTH:
        raise ProjectValidationError(
            "INVALID_PROJECT_NAME",
            f"Project name '{name}' exceeds maximum length ({MAX_PROJECT_NAME_LENGTH} characters).",
        )

    stem_upper = name.split(".", 1)[0].upper()
    if stem_upper in _WINDOWS_RESERVED_DEVICE_NAMES:
        raise ProjectValidationError(
            "INVALID_PROJECT_NAME",
            f"Project name '{name}' is a reserved Windows device name.",
        )

    if not _PROJECT_NAME_RE.match(name):
        raise ProjectValidationError(
            "INVALID_PROJECT_NAME",
            (
                f"Project name '{name}' must start with an ASCII letter and contain only "
                "ASCII letters, digits, hyphens ('-'), or underscores ('_')."
            ),
        )

    slug = name.lower().replace("_", "-")
    snake = _MULTI_UNDERSCORE_RE.sub("_", name.lower().replace("-", "_")).strip("_")

    if stack == "python" and keyword.iskeyword(snake):
        raise ProjectValidationError(
            "INVALID_PROJECT_NAME",
            f"Project name '{name}' derives to reserved Python keyword '{snake}'.",
        )

    if stack == "rust" and snake in _RUST_RESERVED_KEYWORDS:
        raise ProjectValidationError(
            "INVALID_PROJECT_NAME",
            f"Project name '{name}' derives to reserved Rust keyword '{snake}'.",
        )

    cmake_target = f"{snake}_app" if snake in _C_CPP_RESERVED_KEYWORDS else snake
    header_guard = cmake_target.upper()

    return ValidatedProjectNames(
        project_name=name,
        slug=slug,
        crate_name=slug,
        package_name=snake,
        cmake_target=cmake_target,
        header_guard=header_guard,
    )


def validate_target_directory(
    project_name: str,
    *,
    base_dir: str | Path | None = None,
    force: bool = False,
) -> Path:
    """Validate parent directory and target root against traversal, symlinks, and overwrites."""
    if isinstance(base_dir, str) and not base_dir.strip():
        raise ProjectValidationError(
            "UNSAFE_TARGET_PATH",
            "Parent directory (--dir) must not be empty.",
        )

    raw_parent = Path(base_dir).expanduser() if base_dir is not None else Path.cwd()
    # Make absolute without collapsing final symlink component so we can inspect lstat directly
    abs_parent = Path(os.path.abspath(raw_parent))

    if os.path.lexists(abs_parent):
        if is_symlink_or_reparse_point(abs_parent):
            raise ProjectValidationError(
                "SYMLINK_TARGET_REJECTED",
                f"Refusing to scaffold inside symlink or reparse-point directory: '{abs_parent}'.",
            )
        if not abs_parent.is_dir():
            raise ProjectValidationError(
                "UNSAFE_TARGET_PATH",
                f"Parent path '{abs_parent}' exists and is not a directory.",
            )

    # Walk up from abs_parent to the deepest existing ancestor and ensure it is a real directory
    deepest_existing = abs_parent
    missing_parts: list[str] = []
    while not os.path.lexists(deepest_existing):
        parent_up = deepest_existing.parent
        if parent_up == deepest_existing:
            raise ProjectValidationError(
                "UNSAFE_TARGET_PATH",
                f"Cannot resolve root ancestor for target directory '{abs_parent}'.",
            )
        missing_parts.append(deepest_existing.name)
        deepest_existing = parent_up

    if is_symlink_or_reparse_point(deepest_existing):
        raise ProjectValidationError(
            "SYMLINK_TARGET_REJECTED",
            (
                "Refusing to scaffold under symlink or reparse-point ancestor: "
                f"'{deepest_existing}'."
            ),
        )
    if not deepest_existing.is_dir():
        raise ProjectValidationError(
            "UNSAFE_TARGET_PATH",
            f"Ancestor path '{deepest_existing}' exists and is not a directory.",
        )

    resolved_ancestor = deepest_existing.resolve()
    reconstructed_parent = resolved_ancestor
    for comp in reversed(missing_parts):
        reconstructed_parent = reconstructed_parent / comp

    target_dir = reconstructed_parent / project_name
    if not target_dir.is_relative_to(resolved_ancestor):
        raise ProjectValidationError(
            "UNSAFE_TARGET_PATH",
            f"Target directory '{target_dir}' escapes parent ancestor '{resolved_ancestor}'.",
        )

    raw_target = abs_parent / project_name
    if os.path.lexists(raw_target):
        if is_symlink_or_reparse_point(raw_target):
            raise ProjectValidationError(
                "SYMLINK_TARGET_REJECTED",
                f"Target directory '{raw_target}' is a symlink or reparse point.",
            )
        if not raw_target.is_dir():
            raise ProjectValidationError(
                "UNSAFE_TARGET_PATH",
                f"Target path '{raw_target}' already exists and is not a directory.",
            )
        if not force:
            try:
                has_entries = any(raw_target.iterdir())
            except OSError as exc:
                raise ProjectValidationError(
                    "UNSAFE_TARGET_PATH",
                    f"Unable to inspect existing target directory '{raw_target}': {exc}",
                ) from exc
            if has_entries:
                raise ProjectValidationError(
                    "TARGET_ALREADY_EXISTS",
                    (
                        f"Target directory '{raw_target}' already exists and is not empty "
                        "(pass --force to allow writing into an existing directory)."
                    ),
                )

    return target_dir


def preflight_verify_planned_destinations(
    target_dir: Path,
    relative_files: Sequence[str],
) -> None:
    """Ensure no planned file, intermediate directory, `.venv`, or `.git` traverses a symlink."""
    if not os.path.lexists(target_dir):
        return

    if is_symlink_or_reparse_point(target_dir):
        raise ProjectValidationError(
            "SYMLINK_TARGET_REJECTED",
            f"Target directory '{target_dir}' is a symlink or reparse point.",
        )

    resolved_root = target_dir.resolve()

    # 1. Inspect every planned relative file and its parent directory chain
    for rel in relative_files:
        rel_path = Path(rel)
        curr = target_dir
        parts = rel_path.parts
        for idx, part in enumerate(parts):
            curr = curr / part
            is_leaf = idx == len(parts) - 1
            if not os.path.lexists(curr):
                continue
            if is_symlink_or_reparse_point(curr):
                raise ProjectValidationError(
                    "SYMLINK_TARGET_REJECTED",
                    f"Refusing to traverse or overwrite symlink/reparse point: '{curr}'.",
                )
            if not is_leaf and not curr.is_dir():
                raise ProjectValidationError(
                    "UNSAFE_TARGET_PATH",
                    f"Planned parent path '{curr}' exists and is not a directory.",
                )
            if is_leaf and curr.is_dir():
                raise ProjectValidationError(
                    "UNSAFE_TARGET_PATH",
                    f"Planned file path '{curr}' already exists as a directory.",
                )
            if not curr.resolve().is_relative_to(resolved_root):
                raise ProjectValidationError(
                    "SYMLINK_TARGET_REJECTED",
                    f"Path '{curr}' resolves outside target root '{resolved_root}'.",
                )

    # 2. Unconditionally inspect `<target_dir>/.venv` and `<target_dir>/.git` before tools run
    _verify_special_tool_dir_venv(target_dir / ".venv", resolved_root)
    _verify_special_tool_dir_git(target_dir / ".git", resolved_root)


def _verify_special_tool_dir_venv(venv_dir: Path, resolved_root: Path) -> None:
    if not os.path.lexists(venv_dir):
        return
    if is_symlink_or_reparse_point(venv_dir):
        raise ProjectValidationError(
            "SYMLINK_TARGET_REJECTED",
            f"Refusing to use symlink or reparse-point virtual environment path: '{venv_dir}'.",
        )
    if not venv_dir.is_dir():
        raise ProjectValidationError(
            "UNSAFE_TARGET_PATH",
            f"Virtual environment path '{venv_dir}' exists and is not a directory.",
        )
    if not venv_dir.resolve().is_relative_to(resolved_root):
        raise ProjectValidationError(
            "SYMLINK_TARGET_REJECTED",
            f"Virtual environment path '{venv_dir}' resolves outside '{resolved_root}'.",
        )

    # Top-level structural directories/files inside .venv must not be symlinks escaping .venv
    # (note: on Linux/macOS PEP 405 venvs, `.venv/bin/python` is a symlink to the interpreter
    # and `.venv/lib64 -> lib` stays inside `.venv`, so we check structural entries directly).
    for child_name in ("pyvenv.cfg", "bin", "Scripts", "lib", "Lib", "include", "Include"):
        child = venv_dir / child_name
        if os.path.lexists(child) and is_symlink_or_reparse_point(child):
            raise ProjectValidationError(
                "SYMLINK_TARGET_REJECTED",
                f"Refusing to traverse symlink/reparse point inside .venv: '{child}'.",
            )


def _verify_special_tool_dir_git(git_dir: Path, resolved_root: Path) -> None:
    if not os.path.lexists(git_dir):
        return
    if is_symlink_or_reparse_point(git_dir):
        raise ProjectValidationError(
            "SYMLINK_TARGET_REJECTED",
            f"Refusing to use symlink or reparse-point Git directory: '{git_dir}'.",
        )
    if not git_dir.is_dir():
        raise ProjectValidationError(
            "UNSAFE_TARGET_PATH",
            f"Git metadata path '{git_dir}' exists and is not a directory.",
        )
    if not git_dir.resolve().is_relative_to(resolved_root):
        raise ProjectValidationError(
            "SYMLINK_TARGET_REJECTED",
            f"Git metadata path '{git_dir}' resolves outside '{resolved_root}'.",
        )

    for walk_root, dirnames, filenames in os.walk(git_dir, topdown=True, followlinks=False):
        root_path = Path(walk_root)
        for entry_name in (*dirnames, *filenames):
            candidate = root_path / entry_name
            if is_symlink_or_reparse_point(candidate):
                raise ProjectValidationError(
                    "SYMLINK_TARGET_REJECTED",
                    f"Refusing to traverse symlink/reparse point inside .git: '{candidate}'.",
                )

"""Offline, safety-first cross-platform project scaffolding (`sysdoc project create`)."""

from __future__ import annotations

import importlib.resources
import json
import os
import re
import shutil
import subprocess
import sys
import venv
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from sysdoc._subproc import windows_no_window_kwargs
from sysdoc.projects.errors import ProjectError, ProjectValidationError
from sysdoc.projects.profiles import (
    ProjectProfile,
    resolve_profile,
    validate_profile_for_stack,
)
from sysdoc.projects.toolchain import SUPPORTED_STACKS
from sysdoc.projects.validation import (
    ValidatedProjectNames,
    is_symlink_or_reparse_point,
    preflight_verify_planned_destinations,
    validate_project_name,
    validate_target_directory,
)

FileAction = Literal["planned", "created", "overwritten"]
StepStatus = Literal["planned", "executed", "skipped", "warning"]

_PLACEHOLDER_RE = re.compile(r"\{\{([A-Z0-9_]+)\}\}")
_CARGO_INIT_TIMEOUT_SECONDS = 15.0
_GIT_INIT_TIMEOUT_SECONDS = 10.0
_VENV_SUBPROCESS_TIMEOUT_SECONDS = 30.0


@dataclass(frozen=True)
class ScaffoldFileRecord:
    """Record of a single planned or written project file (relative to `target_dir`)."""

    path: str
    action: FileAction

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "action": self.action,
        }


@dataclass(frozen=True)
class ToolStepRecord:
    """Record of an external/stdlib initialization step (`cargo_init`, `venv`, `git_init`)."""

    name: str
    status: StepStatus
    command: tuple[str, ...] | None
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "command": list(self.command) if self.command is not None else None,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class ScaffoldResult:
    """Complete deterministic result of `scaffold_project` (`--dry-run` or live)."""

    dry_run: bool
    stack: str
    project_name: str
    package_name: str
    crate_name: str
    cmake_target: str
    target_dir: str
    profile: str
    force: bool
    directories: tuple[str, ...]
    files: tuple[ScaffoldFileRecord, ...]
    steps: tuple[ToolStepRecord, ...]
    warnings: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "status": "success",
            "dry_run": self.dry_run,
            "stack": self.stack,
            "project_name": self.project_name,
            "package_name": self.package_name,
            "crate_name": self.crate_name,
            "cmake_target": self.cmake_target,
            "target_dir": self.target_dir,
            "profile": self.profile,
            "force": self.force,
            "directories": list(self.directories),
            "files": [f.to_dict() for f in self.files],
            "steps": [s.to_dict() for s in self.steps],
            "warnings": list(self.warnings),
        }


def load_template_text(stack: str, template_filename: str) -> str:
    """Load a bundled `.tmpl` asset strictly via `importlib.resources`."""
    res_root = importlib.resources.files("sysdoc.templates")
    resource = res_root.joinpath(stack, template_filename)
    try:
        return resource.read_text(encoding="utf-8")
    except (FileNotFoundError, OSError) as exc:
        raise ProjectError(
            "TEMPLATE_LOAD_ERROR",
            f"Unable to load bundled template '{stack}/{template_filename}': {exc}",
        ) from exc


def render_template_text(template_text: str, context: Mapping[str, str]) -> str:
    """Render `{{TOKEN}}` placeholders in a single non-recursive pass."""

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in context:
            raise ProjectError(
                "TEMPLATE_RENDER_ERROR",
                f"Template references unknown placeholder '{{{{{key}}}}}'.",
            )
        return context[key]

    return _PLACEHOLDER_RE.sub(_replace, template_text)


def _toml_quote(value: str) -> str:
    """Format a validated single-line string as a TOML basic string literal."""
    return json.dumps(value, ensure_ascii=False)


def _build_template_context(
    names: ValidatedProjectNames,
    profile: ProjectProfile,
) -> dict[str, str]:
    desc = profile.description or f"{names.project_name} project."
    toml_authors_line = ""
    toml_rust_authors_line = ""
    if profile.author is not None:
        quoted_author = _toml_quote(profile.author)
        toml_authors_line = f"authors = [{{ name = {quoted_author} }}]\n"
        toml_rust_authors_line = f"authors = [{quoted_author}]\n"

    return {
        "PROJECT_NAME": names.project_name,
        "SLUG": names.slug,
        "CRATE_NAME": names.crate_name,
        "PACKAGE_NAME": names.package_name,
        "CMAKE_TARGET": names.cmake_target,
        "HEADER_GUARD": names.header_guard,
        "DESCRIPTION": desc,
        "C_STANDARD": profile.c_standard,
        "CPP_STANDARD": profile.cpp_standard,
        "TOML_SLUG": _toml_quote(names.slug),
        "TOML_CRATE_NAME": _toml_quote(names.crate_name),
        "TOML_DESCRIPTION": _toml_quote(desc),
        "TOML_PYTHON_REQUIRES": _toml_quote(profile.python_requires),
        "TOML_LICENSE": _toml_quote(profile.license),
        "TOML_AUTHORS_LINE": toml_authors_line,
        "TOML_RUST_AUTHORS_LINE": toml_rust_authors_line,
    }


def _plan_stack_templates(
    stack: str,
    names: ValidatedProjectNames,
    context: Mapping[str, str],
) -> tuple[list[str], list[tuple[str, str]]]:
    """Return `(relative_subdirs, [(relative_posix_path, rendered_content), ...])`."""
    if stack == "python":
        pkg = names.package_name
        subdirs = [f"src/{pkg}", "tests"]
        mappings = [
            ("pyproject.toml", "pyproject.toml.tmpl"),
            ("README.md", "README.md.tmpl"),
            (".gitignore", "gitignore.tmpl"),
            (f"src/{pkg}/__init__.py", "pkg_init.py.tmpl"),
            (f"src/{pkg}/main.py", "pkg_main.py.tmpl"),
            ("tests/test_smoke.py", "test_smoke.py.tmpl"),
        ]
    elif stack == "rust":
        subdirs = ["src"]
        mappings = [
            ("Cargo.toml", "Cargo.toml.tmpl"),
            ("src/main.rs", "main.rs.tmpl"),
            (".gitignore", "gitignore.tmpl"),
            ("README.md", "README.md.tmpl"),
        ]
    elif stack == "c":
        subdirs = ["include", "src"]
        mappings = [
            ("CMakeLists.txt", "CMakeLists.txt.tmpl"),
            (f"include/{names.cmake_target}.h", "header.h.tmpl"),
            ("src/main.c", "main.c.tmpl"),
            (".gitignore", "gitignore.tmpl"),
            ("README.md", "README.md.tmpl"),
        ]
    elif stack == "cpp":
        subdirs = ["include", "src"]
        mappings = [
            ("CMakeLists.txt", "CMakeLists.txt.tmpl"),
            (f"include/{names.cmake_target}.hpp", "header.hpp.tmpl"),
            ("src/main.cpp", "main.cpp.tmpl"),
            (".gitignore", "gitignore.tmpl"),
            ("README.md", "README.md.tmpl"),
        ]
    else:
        raise ProjectValidationError(
            "INVALID_STACK",
            f"Unsupported stack '{stack}'. Expected one of: {', '.join(SUPPORTED_STACKS)}.",
        )

    rendered: list[tuple[str, str]] = []
    for rel_dest, tmpl_file in mappings:
        raw_tmpl = load_template_text(stack, tmpl_file)
        rendered.append((rel_dest, render_template_text(raw_tmpl, context)))
    return subdirs, rendered


def _ensure_safe_directory(path: Path, resolved_root: Path) -> None:
    if os.path.lexists(path):
        if is_symlink_or_reparse_point(path):
            raise ProjectValidationError(
                "SYMLINK_TARGET_REJECTED",
                f"Refusing to traverse symlink or reparse-point directory: '{path}'.",
            )
        if not path.is_dir():
            raise ProjectValidationError(
                "UNSAFE_TARGET_PATH",
                f"Expected directory at '{path}', found non-directory.",
            )
    else:
        path.mkdir(parents=False, exist_ok=False)

    if not path.resolve().is_relative_to(resolved_root):
        raise ProjectValidationError(
            "SYMLINK_TARGET_REJECTED",
            f"Directory '{path}' resolved outside target root '{resolved_root}'.",
        )


def _ensure_safe_subdir_chain(target_dir: Path, rel_dir: str, resolved_root: Path) -> None:
    curr = target_dir
    for part in Path(rel_dir).parts:
        curr = curr / part
        _ensure_safe_directory(curr, resolved_root)


def _safe_write_file(
    target_dir: Path,
    rel_posix_path: str,
    content: str,
    *,
    resolved_root: Path,
    allow_overwrite: bool,
    preexisting_before_run: bool,
) -> ScaffoldFileRecord:
    dest = target_dir / Path(rel_posix_path)
    if dest.parent != target_dir:
        rel_parent = str(Path(rel_posix_path).parent)
        _ensure_safe_subdir_chain(target_dir, rel_parent, resolved_root)

    if os.path.lexists(dest):
        if is_symlink_or_reparse_point(dest):
            raise ProjectValidationError(
                "SYMLINK_TARGET_REJECTED",
                f"Refusing to overwrite symlink or reparse-point file: '{dest}'.",
            )
        if dest.is_dir():
            raise ProjectValidationError(
                "UNSAFE_TARGET_PATH",
                f"Cannot write file '{dest}': a directory already exists at that path.",
            )
        if not allow_overwrite:
            raise ProjectValidationError(
                "TARGET_ALREADY_EXISTS",
                f"Refusing to overwrite existing file '{dest}' without --force.",
            )

    encoded = content.encode("utf-8")
    mode = "wb" if allow_overwrite else "xb"
    try:
        with open(dest, mode) as fh:
            fh.write(encoded)
    except FileExistsError as exc:
        raise ProjectValidationError(
            "TARGET_ALREADY_EXISTS",
            f"Refusing to overwrite existing file '{dest}' without --force.",
        ) from exc

    action: FileAction = "overwritten" if preexisting_before_run else "created"
    return ScaffoldFileRecord(path=rel_posix_path, action=action)


def _enrich_cargo_toml(
    cargo_toml_path: Path,
    profile: ProjectProfile,
    names: ValidatedProjectNames,
) -> None:
    """Inject profile `description`, `license`, and `authors` into a `cargo init` Cargo.toml."""
    if is_symlink_or_reparse_point(cargo_toml_path) or not cargo_toml_path.is_file():
        return
    text = cargo_toml_path.read_text(encoding="utf-8")
    lines = text.splitlines()
    has_license = any(ln.strip().startswith("license") for ln in lines)
    has_desc = any(ln.strip().startswith("description") for ln in lines)
    has_authors = any(ln.strip().startswith("authors") for ln in lines)

    desc = profile.description or f"{names.project_name} project."
    extra_lines: list[str] = []
    if not has_desc:
        extra_lines.append(f"description = {_toml_quote(desc)}")
    if not has_license:
        extra_lines.append(f"license = {_toml_quote(profile.license)}")
    if profile.author is not None and not has_authors:
        extra_lines.append(f"authors = [{_toml_quote(profile.author)}]")

    if not extra_lines:
        return

    out_lines: list[str] = []
    inserted = False
    for ln in lines:
        if not inserted and ln.strip().startswith("[dependencies]"):
            out_lines.extend(extra_lines)
            out_lines.append("")
            inserted = True
        out_lines.append(ln)
    if not inserted:
        out_lines.extend(extra_lines)

    cargo_toml_path.write_text("\n".join(out_lines) + "\n", encoding="utf-8")


def _run_venv_step(target_dir: Path, warnings: list[str]) -> ToolStepRecord:
    venv_dir = target_dir / ".venv"
    cmd_repr = (sys.executable or "python", "-m", "venv", "--without-pip", str(venv_dir))
    try:
        builder = venv.EnvBuilder(with_pip=False, clear=False)
        builder.create(venv_dir)
        return ToolStepRecord(
            name="venv",
            status="executed",
            command=cmd_repr,
            detail="Created local virtual environment at .venv (offline, with_pip=False).",
        )
    except Exception as builder_exc:
        if sys.executable and Path(sys.executable).is_file():
            try:
                proc = subprocess.run(
                    list(cmd_repr),
                    shell=False,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=_VENV_SUBPROCESS_TIMEOUT_SECONDS,
                    check=False,
                    **windows_no_window_kwargs(),
                )
                if proc.returncode == 0 and (venv_dir / "pyvenv.cfg").is_file():
                    return ToolStepRecord(
                        name="venv",
                        status="executed",
                        command=cmd_repr,
                        detail="Created local virtual environment at .venv via subprocess.",
                    )
            except (OSError, subprocess.TimeoutExpired):
                pass

        msg = f"Failed to create `.venv` ({builder_exc}); project files were still created."
        warnings.append(msg)
        return ToolStepRecord(
            name="venv",
            status="warning",
            command=cmd_repr,
            detail=msg,
        )


def _run_git_init_step(target_dir: Path, warnings: list[str]) -> ToolStepRecord:
    git_exe = shutil.which("git")
    if git_exe is None:
        msg = "`git` executable not found on PATH; skipped repository initialization."
        warnings.append(msg)
        return ToolStepRecord(
            name="git_init",
            status="skipped",
            command=None,
            detail=msg,
        )

    cmd = (git_exe, "init")
    try:
        proc = subprocess.run(
            list(cmd),
            cwd=str(target_dir),
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_GIT_INIT_TIMEOUT_SECONDS,
            check=False,
            **windows_no_window_kwargs(),
        )
    except subprocess.TimeoutExpired:
        msg = f"`git init` timed out after {_GIT_INIT_TIMEOUT_SECONDS:.1f}s; skipped Git setup."
        warnings.append(msg)
        return ToolStepRecord(name="git_init", status="warning", command=cmd, detail=msg)
    except OSError as exc:
        msg = f"`git init` could not be executed ({exc}); skipped Git setup."
        warnings.append(msg)
        return ToolStepRecord(name="git_init", status="warning", command=cmd, detail=msg)

    if proc.returncode != 0:
        err_line = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        first_line = err_line.splitlines()[0][:120]
        msg = f"`git init` exited with code {proc.returncode} ({first_line})."
        warnings.append(msg)
        return ToolStepRecord(name="git_init", status="warning", command=cmd, detail=msg)

    return ToolStepRecord(
        name="git_init",
        status="executed",
        command=cmd,
        detail="Initialized Git repository (`git init`).",
    )


def scaffold_project(
    *,
    stack: str,
    name: str,
    base_dir: str | Path | None = None,
    profile_spec: str | None = None,
    no_git: bool = False,
    no_venv: bool = False,
    no_cargo_init: bool = False,
    dry_run: bool = False,
    force: bool = False,
) -> ScaffoldResult:
    """Validate inputs and execute (or `--dry-run` preview) offline project scaffolding."""
    if stack not in SUPPORTED_STACKS:
        raise ProjectValidationError(
            "INVALID_STACK",
            f"Unsupported stack '{stack}'. Expected one of: {', '.join(SUPPORTED_STACKS)}.",
        )

    profile = resolve_profile(profile_spec)
    validate_profile_for_stack(profile, stack)

    names = validate_project_name(name, stack=stack)
    target_dir = validate_target_directory(names.project_name, base_dir=base_dir, force=force)

    context = _build_template_context(names, profile)
    subdirs, rendered_templates = _plan_stack_templates(stack, names, context)
    planned_rel_paths = [rel for rel, _ in rendered_templates]

    preflight_verify_planned_destinations(target_dir, planned_rel_paths)

    if not force and os.path.lexists(target_dir):
        for rel in planned_rel_paths:
            candidate = target_dir / Path(rel)
            if os.path.lexists(candidate):
                raise ProjectValidationError(
                    "TARGET_ALREADY_EXISTS",
                    f"Target file '{candidate}' already exists (pass --force to overwrite).",
                )

    use_git = False if no_git else profile.git
    use_venv = False if no_venv else (profile.venv if stack == "python" else False)
    use_cargo_init = False if no_cargo_init else (profile.cargo_init if stack == "rust" else False)

    planned_dirs = (
        str(target_dir),
        *(str(target_dir / Path(sd)) for sd in subdirs),
    )

    warnings: list[str] = []
    steps: list[ToolStepRecord] = []

    if dry_run:
        if stack == "rust":
            if not use_cargo_init:
                steps.append(
                    ToolStepRecord(
                        name="cargo_init",
                        status="skipped",
                        command=None,
                        detail="Disabled by flag/profile; will use built-in Rust template.",
                    )
                )
            else:
                cargo_exe = shutil.which("cargo")
                if cargo_exe is not None:
                    steps.append(
                        ToolStepRecord(
                            name="cargo_init",
                            status="planned",
                            command=(
                                cargo_exe,
                                "init",
                                "--vcs",
                                "none",
                                "--bin",
                                "--name",
                                names.crate_name,
                                str(target_dir),
                            ),
                            detail="Will initialize crate via `cargo init --vcs none`.",
                        )
                    )
                else:
                    msg = (
                        "`cargo` executable not found on PATH; will fall back to built-in "
                        "offline Rust template."
                    )
                    warnings.append(msg)
                    steps.append(
                        ToolStepRecord(
                            name="cargo_init",
                            status="skipped",
                            command=None,
                            detail=msg,
                        )
                    )

        if stack == "python":
            if use_venv:
                steps.append(
                    ToolStepRecord(
                        name="venv",
                        status="planned",
                        command=(
                            sys.executable or "python",
                            "-m",
                            "venv",
                            "--without-pip",
                            str(target_dir / ".venv"),
                        ),
                        detail="Will create offline virtual environment (.venv).",
                    )
                )
            else:
                steps.append(
                    ToolStepRecord(
                        name="venv",
                        status="skipped",
                        command=None,
                        detail="Skipped (`--no-venv` or profile `venv=false`).",
                    )
                )

        if use_git:
            git_exe = shutil.which("git")
            if git_exe is not None:
                steps.append(
                    ToolStepRecord(
                        name="git_init",
                        status="planned",
                        command=(git_exe, "init"),
                        detail="Will initialize Git repository (`git init`).",
                    )
                )
            else:
                msg = "`git` executable not found on PATH; `git init` will be skipped."
                warnings.append(msg)
                steps.append(
                    ToolStepRecord(
                        name="git_init",
                        status="skipped",
                        command=None,
                        detail=msg,
                    )
                )
        else:
            steps.append(
                ToolStepRecord(
                    name="git_init",
                    status="skipped",
                    command=None,
                    detail="Skipped (`--no-git` or profile `git=false`).",
                )
            )

        return ScaffoldResult(
            dry_run=True,
            stack=stack,
            project_name=names.project_name,
            package_name=names.package_name,
            crate_name=names.crate_name,
            cmake_target=names.cmake_target,
            target_dir=str(target_dir),
            profile=profile.name,
            force=force,
            directories=planned_dirs,
            files=tuple(
                ScaffoldFileRecord(path=rel, action="planned") for rel in planned_rel_paths
            ),
            steps=tuple(steps),
            warnings=tuple(warnings),
        )

    # --- Live Execution (dry_run=False) ---
    preexisting_files: set[str] = {
        rel for rel in planned_rel_paths if os.path.lexists(target_dir / Path(rel))
    }

    target_dir.parent.mkdir(parents=True, exist_ok=True)
    if is_symlink_or_reparse_point(target_dir.parent):
        raise ProjectValidationError(
            "SYMLINK_TARGET_REJECTED",
            f"Parent directory '{target_dir.parent}' is a symlink or reparse point.",
        )

    if not os.path.lexists(target_dir):
        target_dir.mkdir(parents=False, exist_ok=False)
    elif is_symlink_or_reparse_point(target_dir) or not target_dir.is_dir():
        raise ProjectValidationError(
            "SYMLINK_TARGET_REJECTED",
            f"Target path '{target_dir}' is not a safe real directory.",
        )

    resolved_root = target_dir.resolve()
    for sd in subdirs:
        _ensure_safe_subdir_chain(target_dir, sd, resolved_root)

    file_records: list[ScaffoldFileRecord] = []

    if stack == "rust" and use_cargo_init:
        cargo_exe = shutil.which("cargo")
        if cargo_exe is None:
            msg = (
                "`cargo` executable not found on PATH; generated built-in offline Rust "
                "template instead."
            )
            warnings.append(msg)
            steps.append(
                ToolStepRecord(
                    name="cargo_init",
                    status="skipped",
                    command=None,
                    detail=msg,
                )
            )
            for rel_path, content in rendered_templates:
                file_records.append(
                    _safe_write_file(
                        target_dir,
                        rel_path,
                        content,
                        resolved_root=resolved_root,
                        allow_overwrite=force,
                        preexisting_before_run=rel_path in preexisting_files,
                    )
                )
        else:
            cargo_cmd = (
                cargo_exe,
                "init",
                "--vcs",
                "none",
                "--bin",
                "--name",
                names.crate_name,
                str(target_dir),
            )
            cargo_succeeded = False
            cargo_fail_reason = ""
            try:
                proc = subprocess.run(
                    list(cargo_cmd),
                    shell=False,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=_CARGO_INIT_TIMEOUT_SECONDS,
                    check=False,
                    **windows_no_window_kwargs(),
                )
                cargo_toml_p = target_dir / "Cargo.toml"
                main_rs_p = target_dir / "src" / "main.rs"
                if (
                    proc.returncode == 0
                    and cargo_toml_p.is_file()
                    and not is_symlink_or_reparse_point(cargo_toml_p)
                    and main_rs_p.is_file()
                    and not is_symlink_or_reparse_point(main_rs_p)
                ):
                    cargo_succeeded = True
                else:
                    raw_err = (
                        proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
                    )
                    cargo_fail_reason = raw_err.splitlines()[0][:120]
            except subprocess.TimeoutExpired:
                cargo_fail_reason = f"timed out after {_CARGO_INIT_TIMEOUT_SECONDS:.1f}s"
            except OSError as exc:
                cargo_fail_reason = str(exc)

            if cargo_succeeded:
                _enrich_cargo_toml(target_dir / "Cargo.toml", profile, names)
                for rel_cargo in ("Cargo.toml", "src/main.rs"):
                    act: FileAction = "overwritten" if rel_cargo in preexisting_files else "created"
                    file_records.append(ScaffoldFileRecord(path=rel_cargo, action=act))
                for rel_path, content in rendered_templates:
                    if rel_path in ("Cargo.toml", "src/main.rs"):
                        continue
                    file_records.append(
                        _safe_write_file(
                            target_dir,
                            rel_path,
                            content,
                            resolved_root=resolved_root,
                            allow_overwrite=force,
                            preexisting_before_run=rel_path in preexisting_files,
                        )
                    )
                steps.append(
                    ToolStepRecord(
                        name="cargo_init",
                        status="executed",
                        command=cargo_cmd,
                        detail="Initialized crate via `cargo init --vcs none`.",
                    )
                )
            else:
                # Re-verify symlink invariants before overwriting partial cargo init files
                preflight_verify_planned_destinations(target_dir, planned_rel_paths)
                msg = (
                    f"`cargo init` failed ({cargo_fail_reason}); fell back to built-in "
                    "offline Rust template."
                )
                warnings.append(msg)
                steps.append(
                    ToolStepRecord(
                        name="cargo_init",
                        status="warning",
                        command=cargo_cmd,
                        detail=msg,
                    )
                )
                for rel_path, content in rendered_templates:
                    # Allow overwriting partial Cargo.toml / src/main.rs left by failed cargo init
                    # if those files did not exist prior to this scaffold_project invocation.
                    can_overwrite = force or (
                        rel_path in ("Cargo.toml", "src/main.rs")
                        and rel_path not in preexisting_files
                    )
                    file_records.append(
                        _safe_write_file(
                            target_dir,
                            rel_path,
                            content,
                            resolved_root=resolved_root,
                            allow_overwrite=can_overwrite,
                            preexisting_before_run=rel_path in preexisting_files,
                        )
                    )
    else:
        if stack == "rust":
            steps.append(
                ToolStepRecord(
                    name="cargo_init",
                    status="skipped",
                    command=None,
                    detail=(
                        "Skipped (`--no-cargo-init` or profile `cargo_init=false`); "
                        "used built-in Rust template."
                    ),
                )
            )
        for rel_path, content in rendered_templates:
            file_records.append(
                _safe_write_file(
                    target_dir,
                    rel_path,
                    content,
                    resolved_root=resolved_root,
                    allow_overwrite=force,
                    preexisting_before_run=rel_path in preexisting_files,
                )
            )

    if stack == "python":
        if use_venv:
            preflight_verify_planned_destinations(target_dir, ())
            steps.append(_run_venv_step(target_dir, warnings))
        else:
            steps.append(
                ToolStepRecord(
                    name="venv",
                    status="skipped",
                    command=None,
                    detail="Skipped (`--no-venv` or profile `venv=false`).",
                )
            )

    if use_git:
        preflight_verify_planned_destinations(target_dir, ())
        steps.append(_run_git_init_step(target_dir, warnings))
    else:
        steps.append(
            ToolStepRecord(
                name="git_init",
                status="skipped",
                command=None,
                detail="Skipped (`--no-git` or profile `git=false`).",
            )
        )

    return ScaffoldResult(
        dry_run=False,
        stack=stack,
        project_name=names.project_name,
        package_name=names.package_name,
        crate_name=names.crate_name,
        cmake_target=names.cmake_target,
        target_dir=str(target_dir),
        profile=profile.name,
        force=force,
        directories=planned_dirs,
        files=tuple(file_records),
        steps=tuple(steps),
        warnings=tuple(warnings),
    )

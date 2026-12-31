"""Cross-platform developer toolchain diagnostics (`sysdoc env check`)."""

from __future__ import annotations

import platform
import re
import shutil
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from sysdoc._subproc import windows_no_window_kwargs
from sysdoc.projects.errors import ProjectValidationError

SUPPORTED_STACKS: tuple[str, ...] = ("python", "rust", "c", "cpp")
ToolStatus = Literal["available", "missing", "error"]
DEFAULT_PROBE_TIMEOUT_SECONDS = 5.0

_RE_PARENS = re.compile(r"\([^)]*\)")
_RE_SEMVER = re.compile(r"\b(\d+\.\d+(?:\.\d+)*(?:-[0-9A-Za-z.-]+)?)\b")
_RE_GIT_VER = re.compile(r"git\s+version\s+([^\s]+)", re.IGNORECASE)
_RE_RUST_VER = re.compile(r"(?:rustc|cargo)\s+(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)", re.IGNORECASE)
_RE_CMAKE_VER = re.compile(r"cmake\s+version\s+(\d+(?:\.\d+)+(?:-[0-9A-Za-z.-]+)?)", re.IGNORECASE)
_RE_PYTHON_VER = re.compile(r"Python\s+(\d+(?:\.\d+)+[0-9A-Za-z.-]*)", re.IGNORECASE)
_RE_MSVC_VER = re.compile(r"Version\s+(\d+(?:\.\d+)+)", re.IGNORECASE)


@dataclass(frozen=True)
class ToolProbeResult:
    """Result of probing a single developer executable or stdlib capability."""

    name: str
    status: ToolStatus
    path: str | None
    version: str | None
    required_for: tuple[str, ...]
    detail: str | None = None
    remediation: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "path": self.path,
            "version": self.version,
            "required_for": list(self.required_for),
            "detail": self.detail,
            "remediation": self.remediation,
        }


@dataclass(frozen=True)
class StackReadiness:
    """Aggregated readiness summary for a single development stack."""

    stack: str
    ready: bool
    required_tools: tuple[str, ...]
    available_tools: tuple[str, ...]
    missing_tools: tuple[str, ...]
    compiler_found: str | None
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "stack": self.stack,
            "ready": self.ready,
            "required_tools": list(self.required_tools),
            "available_tools": list(self.available_tools),
            "missing_tools": list(self.missing_tools),
            "compiler_found": self.compiler_found,
            "summary": self.summary,
        }


@dataclass(frozen=True)
class EnvCheckReport:
    """Structured diagnostic report returned by `check_environment`."""

    os_name: str
    arch: str
    python_runtime: str
    stack_filter: str | None
    tools: tuple[ToolProbeResult, ...]
    stacks: dict[str, StackReadiness]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "status": "success",
            "platform": {
                "os": self.os_name,
                "arch": self.arch,
                "python_runtime": self.python_runtime,
            },
            "stack_filter": self.stack_filter,
            "tools": [tool.to_dict() for tool in self.tools],
            "stacks": {name: readiness.to_dict() for name, readiness in self.stacks.items()},
        }


def detect_os_family(sys_platform: str | None = None) -> str:
    plat = sys.platform if sys_platform is None else sys_platform
    if plat == "win32":
        return "windows"
    if plat == "darwin":
        return "macos"
    if plat.startswith("linux"):
        return "linux"
    return plat


def remediation_hint(tool_name: str, os_name: str) -> str:
    """Return a concise OS-aware remediation hint for a missing or failing tool."""
    hints: dict[str, dict[str, str]] = {
        "python": {
            "windows": (
                "Install Python 3.11+ via `winget install Python.Python.3.12` or python.org."
            ),
            "macos": "Install Python 3.11+ via `brew install python` or python.org.",
            "linux": (
                "Install Python 3.11+ via your package manager (e.g. `sudo apt install python3`)."
            ),
        },
        "venv": {
            "windows": "Reinstall Python with standard library `venv` support enabled.",
            "macos": "Install full Python 3 (`brew install python`) including stdlib `venv`.",
            "linux": "Install the venv module (e.g. `sudo apt install python3-venv`).",
        },
        "git": {
            "windows": "Install Git via `winget install Git.Git` and ensure `git` is on PATH.",
            "macos": "Run `xcode-select --install` or `brew install git`.",
            "linux": "Install Git via your package manager (e.g. `sudo apt install git`).",
        },
        "rustc": {
            "windows": (
                "Install Rust via rustup (`winget install Rustlang.Rustup` or https://rustup.rs)."
            ),
            "macos": (
                "Install Rust via rustup "
                "(`curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`)."
            ),
            "linux": (
                "Install Rust via rustup "
                "(`curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`)."
            ),
        },
        "cargo": {
            "windows": (
                "Install Rust/Cargo via rustup (`winget install Rustlang.Rustup` or "
                "https://rustup.rs)."
            ),
            "macos": (
                "Install Rust/Cargo via rustup (https://rustup.rs) and add `~/.cargo/bin` to PATH."
            ),
            "linux": (
                "Install Rust/Cargo via rustup (https://rustup.rs) and add `~/.cargo/bin` to PATH."
            ),
        },
        "cmake": {
            "windows": "Install CMake via `winget install Kitware.CMake`.",
            "macos": "Install CMake via `brew install cmake` or https://cmake.org.",
            "linux": "Install CMake via your package manager (e.g. `sudo apt install cmake`).",
        },
        "gcc": {
            "windows": (
                "Install MinGW-w64/MSYS2 (`winget install MSYS2.MSYS2`), LLVM Clang, or "
                "MSVC Build Tools."
            ),
            "macos": "Run `xcode-select --install` or `brew install gcc`.",
            "linux": "Install GCC via `sudo apt install build-essential` (or `dnf install gcc`).",
        },
        "g++": {
            "windows": "Install MinGW-w64/MSYS2, LLVM Clang, or MSVC Build Tools.",
            "macos": "Run `xcode-select --install` or `brew install gcc`.",
            "linux": (
                "Install G++ via `sudo apt install build-essential` (or `dnf install gcc-c++`)."
            ),
        },
        "clang": {
            "windows": "Install LLVM via `winget install LLVM.LLVM` or Visual Studio Clang tools.",
            "macos": "Install Xcode Command Line Tools via `xcode-select --install`.",
            "linux": "Install Clang via `sudo apt install clang` (or `dnf install clang`).",
        },
        "clang++": {
            "windows": "Install LLVM via `winget install LLVM.LLVM` or Visual Studio Clang tools.",
            "macos": "Install Xcode Command Line Tools via `xcode-select --install`.",
            "linux": "Install Clang++ via `sudo apt install clang` (or `dnf install clang`).",
        },
        "cl": {
            "windows": (
                "Install Visual Studio C++ Build Tools and launch from a Developer PowerShell / "
                "vcvars64 environment."
            ),
            "macos": "MSVC `cl` is Windows-only; use `clang` / `clang++`.",
            "linux": "MSVC `cl` is Windows-only; use `gcc` / `g++` or `clang` / `clang++`.",
        },
    }
    per_os = hints.get(tool_name, {})
    return per_os.get(os_name) or f"Install `{tool_name}` and ensure it is available on PATH."


def parse_tool_version(tool_name: str, stdout: str, stderr: str) -> str | None:
    """Extract a clean version token from tool output without raising on unusual formats."""
    combined = "\n".join(part for part in (stdout.strip(), stderr.strip()) if part)
    if not combined:
        return None

    specific_patterns: dict[str, re.Pattern[str]] = {
        "git": _RE_GIT_VER,
        "rustc": _RE_RUST_VER,
        "cargo": _RE_RUST_VER,
        "cmake": _RE_CMAKE_VER,
        "python": _RE_PYTHON_VER,
        "cl": _RE_MSVC_VER,
    }
    pattern = specific_patterns.get(tool_name)
    if pattern is not None:
        match = pattern.search(combined)
        if match:
            return match.group(1)

    lines = [ln.strip() for ln in combined.splitlines() if ln.strip()]
    for line in lines[:2]:
        stripped_parens = _RE_PARENS.sub(" ", line)
        match = _RE_SEMVER.search(stripped_parens)
        if match:
            return match.group(1)
        fallback_match = _RE_SEMVER.search(line)
        if fallback_match:
            return fallback_match.group(1)

    first = lines[0]
    return first[:80] if first else None


def _probe_command(
    *,
    name: str,
    executable: str | None,
    args: Sequence[str],
    required_for: tuple[str, ...],
    os_name: str,
    timeout_seconds: float,
    fixed_version: str | None = None,
) -> ToolProbeResult:
    if not executable:
        return ToolProbeResult(
            name=name,
            status="missing",
            path=None,
            version=None,
            required_for=required_for,
            detail=None,
            remediation=remediation_hint(name, os_name),
        )

    cmd = [executable, *args]
    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
            **windows_no_window_kwargs(),
        )
    except FileNotFoundError:
        return ToolProbeResult(
            name=name,
            status="missing",
            path=None,
            version=None,
            required_for=required_for,
            detail=None,
            remediation=remediation_hint(name, os_name),
        )
    except subprocess.TimeoutExpired:
        return ToolProbeResult(
            name=name,
            status="error",
            path=executable,
            version=None,
            required_for=required_for,
            detail=f"Timed out after {timeout_seconds:.1f}s while probing `{name}`.",
            remediation=remediation_hint(name, os_name),
        )
    except OSError as exc:
        return ToolProbeResult(
            name=name,
            status="error",
            path=executable,
            version=None,
            required_for=required_for,
            detail=f"OS error probing `{name}`: {exc}",
            remediation=remediation_hint(name, os_name),
        )

    stdout = proc.stdout or ""
    stderr = proc.stderr or ""
    combined_lower = f"{stdout}\n{stderr}".lower()

    # macOS xcrun shim without Xcode Command Line Tools installed
    if (
        proc.returncode != 0
        and "xcode-select" in combined_lower
        and "no developer tools" in combined_lower
    ):
        return ToolProbeResult(
            name=name,
            status="missing",
            path=executable,
            version=None,
            required_for=required_for,
            detail="macOS shim present, but Xcode Command Line Tools are not installed.",
            remediation=remediation_hint(name, os_name),
        )

    # MSVC cl.exe invoked with no args exits 0 (or non-zero if flags differ) while printing banner
    if name == "cl" and "optimizing compiler" in combined_lower:
        ver = parse_tool_version("cl", stdout, stderr)
        return ToolProbeResult(
            name=name,
            status="available",
            path=executable,
            version=ver,
            required_for=required_for,
        )

    if proc.returncode != 0:
        snippet = (stderr.strip() or stdout.strip()).splitlines()
        first_err = snippet[0][:120] if snippet else f"exit code {proc.returncode}"
        return ToolProbeResult(
            name=name,
            status="error",
            path=executable,
            version=None,
            required_for=required_for,
            detail=f"Exited with code {proc.returncode}: {first_err}",
            remediation=remediation_hint(name, os_name),
        )

    version = (
        fixed_version if fixed_version is not None else parse_tool_version(name, stdout, stderr)
    )
    return ToolProbeResult(
        name=name,
        status="available",
        path=executable,
        version=version,
        required_for=required_for,
    )


def _resolve_python_executable() -> str | None:
    if sys.executable and Path(sys.executable).is_file():
        return sys.executable
    return shutil.which("python3") or shutil.which("python")


def _evaluate_stack(
    stack: str,
    by_name: dict[str, ToolProbeResult],
    os_name: str,
) -> StackReadiness:
    def is_avail(tool_id: str) -> bool:
        item = by_name.get(tool_id)
        return item is not None and item.status == "available"

    if stack == "python":
        req = ("python", "venv")
        opt = ("git",)
        avail = tuple(t for t in (*req, *opt) if is_avail(t))
        missing = tuple(t for t in req if not is_avail(t))
        ready = len(missing) == 0
        summary = (
            "Ready (Python runtime and stdlib venv available)."
            if ready
            else f"Missing required Python tools: {', '.join(missing)}."
        )
        return StackReadiness(
            stack="python",
            ready=ready,
            required_tools=req,
            available_tools=avail,
            missing_tools=missing,
            compiler_found=None,
            summary=summary,
        )

    if stack == "rust":
        req = ("rustc", "cargo")
        opt = ("git",)
        avail = tuple(t for t in (*req, *opt) if is_avail(t))
        missing = tuple(t for t in req if not is_avail(t))
        ready = len(missing) == 0
        summary = (
            "Ready (rustc and cargo available)."
            if ready
            else (
                f"Missing {', '.join(missing)} (offline Rust template scaffolding still works, "
                "but building requires rustup/cargo)."
            )
        )
        return StackReadiness(
            stack="rust",
            ready=ready,
            required_tools=req,
            available_tools=avail,
            missing_tools=missing,
            compiler_found="rustc" if is_avail("rustc") else None,
            summary=summary,
        )

    if stack == "c":
        compilers = ("gcc", "clang", "cl") if os_name == "windows" else ("gcc", "clang")
        found_compilers = [c for c in compilers if is_avail(c)]
        compiler_found = found_compilers[0] if found_compilers else None
        cmake_ok = is_avail("cmake")
        missing_list: list[str] = []
        if not cmake_ok:
            missing_list.append("cmake")
        if compiler_found is None:
            missing_list.append("c_compiler(" + "|".join(compilers) + ")")
        avail_list = [t for t in ("cmake", *compilers, "git") if is_avail(t)]
        ready = cmake_ok and compiler_found is not None
        summary = (
            f"Ready (cmake + {compiler_found} available)."
            if ready
            else f"Incomplete C toolchain: missing {', '.join(missing_list)}."
        )
        return StackReadiness(
            stack="c",
            ready=ready,
            required_tools=("cmake", "c_compiler"),
            available_tools=tuple(avail_list),
            missing_tools=tuple(missing_list),
            compiler_found=compiler_found,
            summary=summary,
        )

    if stack == "cpp":
        compilers = ("g++", "clang++", "cl") if os_name == "windows" else ("g++", "clang++")
        found_compilers = [c for c in compilers if is_avail(c)]
        compiler_found = found_compilers[0] if found_compilers else None
        cmake_ok = is_avail("cmake")
        missing_list = []
        if not cmake_ok:
            missing_list.append("cmake")
        if compiler_found is None:
            missing_list.append("cpp_compiler(" + "|".join(compilers) + ")")
        avail_list = [t for t in ("cmake", *compilers, "git") if is_avail(t)]
        ready = cmake_ok and compiler_found is not None
        summary = (
            f"Ready (cmake + {compiler_found} available)."
            if ready
            else f"Incomplete C++ toolchain: missing {', '.join(missing_list)}."
        )
        return StackReadiness(
            stack="cpp",
            ready=ready,
            required_tools=("cmake", "cpp_compiler"),
            available_tools=tuple(avail_list),
            missing_tools=tuple(missing_list),
            compiler_found=compiler_found,
            summary=summary,
        )

    raise ProjectValidationError(
        "INVALID_STACK",
        f"Unsupported stack '{stack}'. Expected one of: {', '.join(SUPPORTED_STACKS)}.",
    )


def check_environment(
    *,
    stack: str | None = None,
    timeout_seconds: float = DEFAULT_PROBE_TIMEOUT_SECONDS,
) -> EnvCheckReport:
    """Probe local developer tools and compute stack readiness without raising on missing tools."""
    if stack is not None and stack not in SUPPORTED_STACKS:
        raise ProjectValidationError(
            "INVALID_STACK",
            f"Unsupported stack '{stack}'. Expected one of: {', '.join(SUPPORTED_STACKS)}.",
        )

    os_name = detect_os_family()
    arch = platform.machine() or "unknown"
    py_runtime = platform.python_version()

    specs: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = [
        ("git", ("--version",), ("python", "rust", "c", "cpp")),
        ("rustc", ("--version",), ("rust",)),
        ("cargo", ("--version",), ("rust",)),
        ("cmake", ("--version",), ("c", "cpp")),
        ("gcc", ("--version",), ("c",)),
        ("g++", ("--version",), ("cpp",)),
        ("clang", ("--version",), ("c",)),
        ("clang++", ("--version",), ("cpp",)),
    ]
    if os_name == "windows":
        specs.append(("cl", (), ("c", "cpp")))

    results: list[ToolProbeResult] = []

    need_python = stack in (None, "python")
    if need_python:
        py_exe = _resolve_python_executable()
        py_res = _probe_command(
            name="python",
            executable=py_exe,
            args=("--version",),
            required_for=("python",),
            os_name=os_name,
            timeout_seconds=timeout_seconds,
        )
        results.append(py_res)
        venv_res = _probe_command(
            name="venv",
            executable=py_res.path if py_res.status == "available" else None,
            args=("-m", "venv", "--help"),
            required_for=("python",),
            os_name=os_name,
            timeout_seconds=timeout_seconds,
            fixed_version=py_res.version or "stdlib",
        )
        results.append(venv_res)

    for tool_name, args, req_for in specs:
        if stack is not None and stack not in req_for:
            continue
        resolved = shutil.which(tool_name)
        results.append(
            _probe_command(
                name=tool_name,
                executable=resolved,
                args=args,
                required_for=req_for,
                os_name=os_name,
                timeout_seconds=timeout_seconds,
            )
        )

    by_name = {res.name: res for res in results}
    target_stacks = (stack,) if stack is not None else SUPPORTED_STACKS
    stacks_summary = {st: _evaluate_stack(st, by_name, os_name) for st in target_stacks}

    return EnvCheckReport(
        os_name=os_name,
        arch=arch,
        python_runtime=py_runtime,
        stack_filter=stack,
        tools=tuple(results),
        stacks=stacks_summary,
    )

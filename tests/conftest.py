"""Shared pytest fixtures for SysDoc Python unit and integration tests."""

from __future__ import annotations

import os
from pathlib import Path

import pytest


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


@pytest.fixture(scope="session")
def compiled_engine_bin(repo_root: Path) -> Path:
    exe_name = "sysdoc-cli.exe" if os.name == "nt" else "sysdoc-cli"
    candidates = [
        repo_root / "target" / profile / exe_name
        for profile in ("release", "debug")
        if (repo_root / "target" / profile / exe_name).is_file()
    ]
    if candidates:
        return max(candidates, key=lambda p: p.stat().st_mtime)
    pytest.fail(
        "Compiled sysdoc-cli binary not found in target/debug or target/release. "
        "Run `cargo build --workspace` before pytest."
    )

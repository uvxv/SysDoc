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
    for profile in ("debug", "release"):
        candidate = repo_root / "target" / profile / exe_name
        if candidate.is_file():
            return candidate
    pytest.fail(
        "Compiled sysdoc-cli binary not found in target/debug or target/release. "
        "Run `cargo build --workspace` before pytest."
    )

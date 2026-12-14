"""Typed error hierarchy for the `sysdoc.projects` Developer Environment Manager."""

from __future__ import annotations

from typing import Any


class ProjectError(Exception):
    """Base exception for Developer Environment Manager errors."""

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


class ProjectValidationError(ProjectError, ValueError):
    """Raised on invalid project names, unsafe target paths, symlinks, or invalid profiles."""

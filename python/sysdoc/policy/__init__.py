"""Declarative stdlib-only governance & security policy checker (`sysdoc policy check`)."""

from sysdoc.policy.checker import (
    MAX_POLICY_FILE_BYTES,
    PolicyCheckReport,
    PolicyValidationError,
    evaluate_policy_file,
    load_and_validate_policy_file,
)

__all__ = [
    "MAX_POLICY_FILE_BYTES",
    "PolicyCheckReport",
    "PolicyValidationError",
    "evaluate_policy_file",
    "load_and_validate_policy_file",
]

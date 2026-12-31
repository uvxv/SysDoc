"""SysDoc Python CLI and protocol client."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _metadata_version

from sysdoc.engine_client import (
    EngineAuditError,
    EngineBinaryNotFoundError,
    EngineClient,
    EngineCommandError,
    EngineIntegrityError,
    EnginePinConfigError,
    EnginePolicyDeniedError,
    EngineProtocolError,
    EngineTimeoutError,
    EngineTokenInvalidError,
    EngineTransportError,
    ExitCode,
    SessionEngineClient,
    SysDocEngineError,
    resolve_engine_binary,
)

__version__ = "0.1.0"


def get_package_version() -> str:
    """Return installed `sysdoc` distribution version, falling back to `__version__`."""
    try:
        resolved = _metadata_version("sysdoc")
        if resolved and resolved.strip():
            return resolved.strip()
    except PackageNotFoundError:
        pass
    return __version__


__all__ = [
    "EngineAuditError",
    "EngineBinaryNotFoundError",
    "EngineClient",
    "EngineCommandError",
    "EngineIntegrityError",
    "EnginePinConfigError",
    "EnginePolicyDeniedError",
    "EngineProtocolError",
    "EngineTimeoutError",
    "EngineTokenInvalidError",
    "EngineTransportError",
    "ExitCode",
    "SessionEngineClient",
    "SysDocEngineError",
    "__version__",
    "get_package_version",
    "resolve_engine_binary",
]

"""SysDoc Python CLI and protocol client."""

from sysdoc.engine_client import (
    EngineAuditError,
    EngineBinaryNotFoundError,
    EngineClient,
    EngineCommandError,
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

__all__ = [
    "EngineAuditError",
    "EngineBinaryNotFoundError",
    "EngineClient",
    "EngineCommandError",
    "EnginePolicyDeniedError",
    "EngineProtocolError",
    "EngineTimeoutError",
    "EngineTokenInvalidError",
    "EngineTransportError",
    "ExitCode",
    "SessionEngineClient",
    "SysDocEngineError",
    "resolve_engine_binary",
]

__version__ = "0.1.0"

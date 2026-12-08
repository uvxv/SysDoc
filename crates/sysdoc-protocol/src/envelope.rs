//! Protocol v1 request and response envelope types.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::exit_codes::ProtocolErrorCode;

/// Active Protocol v1 version number.
pub const PROTOCOL_VERSION: u32 = 1;

/// Maximum incoming request size in bytes (1 MiB).
pub const MAX_REQUEST_BYTES: usize = 1_048_576;

/// Maximum allowed length in Unicode scalar characters for `request_id`.
pub const MAX_REQUEST_ID_CHARS: usize = 128;

/// Canonical response status discriminator (`"success"` or `"error"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResponseStatus {
    Success,
    Error,
}

/// Incoming Protocol v1 request envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestEnvelope {
    pub protocol_version: u32,
    pub request_id: String,
    pub command: String,
    #[serde(default = "default_empty_object")]
    pub arguments: serde_json::Value,
}

/// Structured error payload included when `status == "error"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProtocolErrorPayload {
    pub code: ProtocolErrorCode,
    pub message: String,
    pub details: Option<serde_json::Value>,
    pub retryable: bool,
}

/// Canonical Protocol v1 response envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    pub protocol_version: u32,
    pub request_id: Option<String>,
    pub status: ResponseStatus,
    pub timestamp_epoch_ms: u64,
    pub duration_ms: u64,
    pub data: Option<serde_json::Value>,
    pub error: Option<ProtocolErrorPayload>,
}

impl ResponseEnvelope {
    /// Constructs a successful Protocol v1 response envelope.
    pub fn success(request_id: String, duration_ms: u64, data: serde_json::Value) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            request_id: Some(request_id),
            status: ResponseStatus::Success,
            timestamp_epoch_ms: current_epoch_ms(),
            duration_ms,
            data: Some(data),
            error: None,
        }
    }

    /// Constructs an error Protocol v1 response envelope.
    pub fn error(
        request_id: Option<String>,
        duration_ms: u64,
        code: ProtocolErrorCode,
        message: impl Into<String>,
        details: Option<serde_json::Value>,
        retryable: bool,
    ) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            request_id,
            status: ResponseStatus::Error,
            timestamp_epoch_ms: current_epoch_ms(),
            duration_ms,
            data: None,
            error: Some(ProtocolErrorPayload {
                code,
                message: message.into(),
                details,
                retryable,
            }),
        }
    }
}

fn default_empty_object() -> serde_json::Value {
    serde_json::Value::Object(serde_json::Map::new())
}

/// Returns current Unix epoch time in milliseconds.
pub fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

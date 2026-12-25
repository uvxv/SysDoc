//! Persistent session-scoped NDJSON worker loop (`sysdoc-cli serve`).

use std::io::{self, BufRead, BufReader, Write};
use std::time::Instant;

use sysdoc_platform::PlatformRuntime;
use sysdoc_protocol::{ExitCode, ProtocolErrorCode, ResponseEnvelope, MAX_REQUEST_BYTES};
use tracing::{debug, warn};

use crate::dispatch::{handle_raw_bytes_with_session_and_scanner, ScannerSession};

/// Outcome of reading one `\n`-delimited frame from `stdin` with a strict per-line byte ceiling.
#[derive(Debug, PartialEq, Eq)]
pub enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    Oversized { total_bytes: usize },
}

/// Reads a single `\n`-delimited NDJSON line with `O(max_bytes)` bounded memory.
///
/// Strips trailing `\n` and optional `\r` (`\r\n` safe). If a line exceeds `max_bytes`,
/// drains remaining bytes up to `\n` (or EOF) without allocating so subsequent lines stay aligned.
pub fn read_bounded_ndjson_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<BoundedLine> {
    let mut buf: Vec<u8> = Vec::new();
    let mut total_bytes: usize = 0;
    let mut oversized = false;

    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if total_bytes == 0 {
                return Ok(BoundedLine::Eof);
            }
            break;
        }

        if let Some(newline_pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..newline_pos];
            // Strip optional `\r` immediately preceding `\n` before measuring payload length.
            let payload_chunk = chunk.strip_suffix(b"\r").unwrap_or(chunk);
            if !oversized {
                if total_bytes.saturating_add(payload_chunk.len()) <= max_bytes {
                    buf.extend_from_slice(payload_chunk);
                } else {
                    oversized = true;
                    buf.clear();
                }
            }
            total_bytes = total_bytes.saturating_add(payload_chunk.len());
            reader.consume(newline_pos + 1);
            break;
        } else {
            let chunk_len = available.len();
            if !oversized {
                if total_bytes.saturating_add(chunk_len) <= max_bytes {
                    buf.extend_from_slice(available);
                } else {
                    oversized = true;
                    buf.clear();
                }
            }
            total_bytes = total_bytes.saturating_add(chunk_len);
            reader.consume(chunk_len);
        }
    }

    if !oversized && buf.last() == Some(&b'\r') {
        buf.pop();
        total_bytes = total_bytes.saturating_sub(1);
    }

    if oversized || total_bytes > max_bytes {
        Ok(BoundedLine::Oversized { total_bytes })
    } else {
        Ok(BoundedLine::Line(buf))
    }
}

/// Runs the session-scoped `serve` NDJSON loop over `stdin`/`stdout` keeping `runtime` warm in memory.
pub fn run_serve_loop(runtime: &dyn PlatformRuntime) -> ExitCode {
    debug!("starting session-scoped serve loop (max line bytes: {MAX_REQUEST_BYTES})");
    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let scanner_session = ScannerSession::default();

    loop {
        let frame_started = Instant::now();
        match read_bounded_ndjson_line(&mut reader, MAX_REQUEST_BYTES) {
            Ok(BoundedLine::Eof) => {
                debug!("stdin EOF reached; terminating serve loop cleanly");
                return ExitCode::Ok;
            }
            Ok(BoundedLine::Oversized { total_bytes }) => {
                let duration_ms = frame_started.elapsed().as_millis() as u64;
                warn!(
                    received_bytes = total_bytes,
                    max_bytes = MAX_REQUEST_BYTES,
                    "oversized NDJSON request line drained and rejected in serve mode"
                );
                let resp = ResponseEnvelope::error(
                    None,
                    duration_ms,
                    ProtocolErrorCode::PayloadTooLarge,
                    format!(
                        "Request payload exceeds maximum size of {MAX_REQUEST_BYTES} bytes (received {total_bytes} bytes)"
                    ),
                    Some(serde_json::json!({
                        "max_bytes": MAX_REQUEST_BYTES,
                        "received_bytes": total_bytes,
                    })),
                    false,
                );
                if let Err(err) = write_compact_ndjson_line(&resp) {
                    eprintln!("Failed to write response in serve mode: {err}");
                    return ExitCode::ExecutionError;
                }
            }
            Ok(BoundedLine::Line(raw_bytes)) => {
                let (resp, _code, should_shutdown) = handle_raw_bytes_with_session_and_scanner(
                    runtime,
                    &raw_bytes,
                    Some(&scanner_session),
                );
                if let Err(err) = write_compact_ndjson_line(&resp) {
                    eprintln!("Failed to write response in serve mode: {err}");
                    return ExitCode::ExecutionError;
                }
                if should_shutdown {
                    debug!("session.shutdown processed; exiting serve loop cleanly");
                    return ExitCode::Ok;
                }
            }
            Err(err) => {
                eprintln!("Failed to read stdin in serve mode: {err}");
                return ExitCode::ExecutionError;
            }
        }
    }
}

fn write_compact_ndjson_line(response: &ResponseEnvelope) -> io::Result<()> {
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    serde_json::to_writer(&mut handle, response).map_err(io::Error::other)?;
    writeln!(handle)?;
    handle.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn bounded_reader_handles_crlf_oversized_drain_and_eof() {
        let mut stream = Vec::new();
        stream.extend_from_slice(b"{\"id\":1}\r\n");
        stream.extend_from_slice(&[b'x'; 64]);
        stream.extend_from_slice(b"\r\n");
        stream.extend_from_slice(b"{\"id\":2}\n");

        let mut reader = BufReader::new(Cursor::new(stream));
        assert_eq!(
            read_bounded_ndjson_line(&mut reader, 32).unwrap(),
            BoundedLine::Line(b"{\"id\":1}".to_vec())
        );
        assert_eq!(
            read_bounded_ndjson_line(&mut reader, 32).unwrap(),
            BoundedLine::Oversized { total_bytes: 64 }
        );
        assert_eq!(
            read_bounded_ndjson_line(&mut reader, 32).unwrap(),
            BoundedLine::Line(b"{\"id\":2}".to_vec())
        );
        assert_eq!(
            read_bounded_ndjson_line(&mut reader, 32).unwrap(),
            BoundedLine::Eof
        );
    }
}

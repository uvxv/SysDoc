//! Entry point for `sysdoc-cli`, maintaining strict stdout/stderr separation.

mod cli;
mod dispatch;
mod serve;

use std::io::{self, IsTerminal, Read, Write};
use std::process::ExitCode as StdExitCode;

use clap::error::ErrorKind;
use clap::Parser;
use sysdoc_platform::default_runtime;
use sysdoc_protocol::{ExitCode, ProtocolErrorCode, ResponseEnvelope, MAX_REQUEST_BYTES};
use tracing::debug;
use tracing_subscriber::EnvFilter;

use crate::cli::{Cli, CliSubcommand};
use crate::dispatch::handle_raw_bytes;
use crate::serve::run_serve_loop;

/// Explicit 8 MiB engine thread stack matching Unix defaults so unoptimized Windows debug builds
/// have ample stack headroom for clap command construction and YARA-X AST compilation.
const ENGINE_STACK_BYTES: usize = 8 * 1024 * 1024;

fn main() -> StdExitCode {
    match std::thread::Builder::new()
        .name("sysdoc-engine".to_string())
        .stack_size(ENGINE_STACK_BYTES)
        .spawn(run_main)
    {
        Ok(handle) => match handle.join() {
            Ok(code) => code,
            Err(_) => {
                eprintln!("Internal panic inside sysdoc-engine worker thread");
                StdExitCode::from(ExitCode::ExecutionError.as_u8())
            }
        },
        Err(_) => run_main(),
    }
}

fn run_main() -> StdExitCode {
    let cli = match Cli::try_parse() {
        Ok(parsed) => parsed,
        Err(err) => {
            if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                let _ = err.print();
                return StdExitCode::from(ExitCode::Ok.as_u8());
            }

            eprintln!("{err}");
            let resp = ResponseEnvelope::error(
                None,
                0,
                ProtocolErrorCode::InvalidCliArgs,
                err.to_string().trim().to_string(),
                None,
                false,
            );
            let _ = write_response(&resp, false);
            return StdExitCode::from(ExitCode::InvalidCliUsage.as_u8());
        }
    };

    init_stderr_tracing(&cli.log_level);

    if cli.command.is_some() && (cli.stdin || cli.request_json.is_some()) {
        let msg = "Subcommands cannot be combined with --stdin or --request-json";
        eprintln!("{msg}");
        let resp =
            ResponseEnvelope::error(None, 0, ProtocolErrorCode::InvalidCliArgs, msg, None, false);
        let _ = write_response(&resp, cli.pretty);
        return StdExitCode::from(ExitCode::InvalidCliUsage.as_u8());
    }

    if matches!(cli.command, Some(CliSubcommand::Serve)) {
        if cli.pretty {
            let msg = "--pretty cannot be used with 'serve' mode (strict NDJSON framing required)";
            eprintln!("{msg}");
            let resp = ResponseEnvelope::error(
                None,
                0,
                ProtocolErrorCode::InvalidCliArgs,
                msg,
                None,
                false,
            );
            let _ = write_response(&resp, false);
            return StdExitCode::from(ExitCode::InvalidCliUsage.as_u8());
        }
        let runtime = default_runtime();
        let exit_code = run_serve_loop(runtime.as_ref());
        return StdExitCode::from(exit_code.as_u8());
    }

    let raw_bytes: Vec<u8> = if let Some(json) = cli.request_json {
        debug!("reading request from --request-json");
        json.into_bytes()
    } else if let Some(subcmd) = cli.command {
        debug!("normalizing subcommand into Protocol v1 RequestEnvelope");
        let envelope = subcmd.into_request_envelope();
        match serde_json::to_vec(&envelope) {
            Ok(bytes) => bytes,
            Err(err) => {
                let resp = ResponseEnvelope::error(
                    Some(envelope.request_id),
                    0,
                    ProtocolErrorCode::InternalError,
                    format!("Failed to serialize subcommand envelope: {err}"),
                    None,
                    false,
                );
                let _ = write_response(&resp, cli.pretty);
                return StdExitCode::from(ExitCode::ExecutionError.as_u8());
            }
        }
    } else if cli.stdin || !io::stdin().is_terminal() {
        debug!(
            "reading request from stdin (cap: {} + 1 bytes)",
            MAX_REQUEST_BYTES
        );
        match read_bounded_stdin() {
            Ok(bytes) => bytes,
            Err(err) => {
                eprintln!("Failed to read stdin: {err}");
                let resp = ResponseEnvelope::error(
                    None,
                    0,
                    ProtocolErrorCode::InternalError,
                    format!("Failed to read stdin: {err}"),
                    None,
                    true,
                );
                let _ = write_response(&resp, cli.pretty);
                return StdExitCode::from(ExitCode::ExecutionError.as_u8());
            }
        }
    } else {
        let msg = "No input provided: pass --stdin, --request-json, or a subcommand";
        eprintln!("{msg}");
        let resp =
            ResponseEnvelope::error(None, 0, ProtocolErrorCode::InvalidCliArgs, msg, None, false);
        let _ = write_response(&resp, cli.pretty);
        return StdExitCode::from(ExitCode::InvalidCliUsage.as_u8());
    };

    let runtime = default_runtime();
    let (response, exit_code) = handle_raw_bytes(runtime.as_ref(), &raw_bytes);

    if let Err(err) = write_response(&response, cli.pretty) {
        eprintln!("Failed to write response to stdout: {err}");
        return StdExitCode::from(ExitCode::ExecutionError.as_u8());
    }

    StdExitCode::from(exit_code.as_u8())
}

fn init_stderr_tracing(log_level: &str) {
    let filter = EnvFilter::try_new(log_level).unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .with_ansi(false)
        .try_init();
}

/// Reads at most `MAX_REQUEST_BYTES + 1` bytes from `stdin` so oversized payloads
/// are detected explicitly instead of being truncated into `MALFORMED_JSON`.
fn read_bounded_stdin() -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let limit = (MAX_REQUEST_BYTES + 1) as u64;
    io::stdin().lock().take(limit).read_to_end(&mut buf)?;
    Ok(buf)
}

fn write_response(response: &ResponseEnvelope, pretty: bool) -> io::Result<()> {
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    if pretty {
        serde_json::to_writer_pretty(&mut handle, response).map_err(io::Error::other)?;
    } else {
        serde_json::to_writer(&mut handle, response).map_err(io::Error::other)?;
    }
    writeln!(handle)?;
    handle.flush()
}

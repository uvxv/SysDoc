# SysDoc

Cross-platform system utility and developer-environment manager built with a **headless Rust engine** (`crates/`) and a **Python CLI/orchestration layer** (`python/sysdoc/`), communicating strictly via versioned NDJSON ([Protocol v1](docs/protocol-v1.md)) over `stdin`/`stdout`.

## Architecture (5-Crate Graph + Python CLI)

1. `crates/sysdoc-core`: Platform-independent domain models, traits, errors, and bounds policies (zero crypto dependencies).
2. `crates/sysdoc-guard`: Security gate — sealed `VerifiedExecutionToken`, lock modes (`Locked`, `Standard`, `ElevatedMaintenance`), immutable deny-zones, HMAC-SHA256 Preview -> Apply tokens, atomic replay ledger, and `File::lock`-guarded hash-chained JSONL audit log.
3. `crates/sysdoc-platform`: OS adapters isolated behind `#[cfg(target_os = "...")]` (`windows/`, `linux/`, `macos/`), read-only `walkdir` storage analyzer, and TOCTOU-revalidating token-gated storage cleaner.
4. `crates/sysdoc-protocol`: Protocol v1 envelopes (`"status": "success" | "error"`), strict validation, and exit codes (`0`, `2..=10`).
5. `crates/sysdoc-cli`: Headless Protocol v1 binary (`--stdin`, `--request-json`, subcommands, `stderr`-only logs).
6. `python/sysdoc/`: Standard-library `engine_client.py` subprocess wrapper and `sysdoc` CLI.

## Build & Run

```bash
# Build Rust workspace
cargo build --workspace

# Create virtual environment and install Python package + dev tools
python -m venv .venv
# Windows: .venv\Scripts\python -m pip install -e ".[dev]"
# Linux/macOS: .venv/bin/python -m pip install -e ".[dev]"

# Phase 1 System Intelligence
sysdoc capabilities
sysdoc system info
sysdoc system processes --limit 10 --sort cpu

# Phase 2 Guard, Audit & Safe Storage Maintenance
sysdoc guard status
sysdoc audit verify
sysdoc audit list --limit 20
sysdoc storage analyze . --max-depth 4 --top 10
sysdoc storage clean --dry-run
sysdoc storage clean --apply
```

## Verification Gates

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace --release
ruff check python tests
ruff format --check python tests
pytest -v
```

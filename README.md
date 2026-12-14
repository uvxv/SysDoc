# SysDoc

Cross-platform system utility and developer-environment manager built with a **headless Rust engine** (`crates/`) and a **Python CLI/orchestration layer** (`python/sysdoc/`), communicating strictly via versioned NDJSON ([Protocol v1](docs/protocol-v1.md)) over `stdin`/`stdout`.

## Architecture (5-Crate Graph + Python CLI)

1. `crates/sysdoc-core`: Platform-independent domain models, traits, errors, and bounds policies (zero crypto dependencies).
2. `crates/sysdoc-guard`: Security gate — sealed `VerifiedExecutionToken` & `BackupReceipt`, lock modes (`Locked`, `Standard`, `ElevatedMaintenance`), immutable deny-zones, HMAC-SHA256 Preview -> Apply `sd2.` tokens, atomic replay ledger, HMAC-authenticated startup backup snapshots, and `File::lock`-guarded hash-chained JSONL audit log.
3. `crates/sysdoc-platform`: OS adapters isolated behind `#[cfg(target_os = "...")]` (`windows/`, `linux/`, `macos/`), warm session telemetry (`WarmTelemetrySession`), read-only `walkdir` storage analyzer + bounded `storage.tree` explorer with 3-stage SHA-256 duplicate detection, unprivileged hardware/sensor/power/network collectors, TOCTOU-revalidating storage cleaner, and cross-OS startup discovery + reversible user-scoped startup mutators.
4. `crates/sysdoc-protocol`: Protocol v1 envelopes (`"status": "success" | "error"`), strict validation across 20 commands, and canonical exit codes (`0`, `2..=10`).
5. `crates/sysdoc-cli`: Headless Protocol v1 binary supporting one-shot (`--stdin`, `--request-json`, subcommands) and session-scoped `serve` worker modes (`stderr`-only logs).
6. `python/sysdoc/`: Standard-library `EngineClient` & `SessionEngineClient` subprocess wrappers, Developer Environment Manager (`projects/`, `templates/` via `importlib.resources`), and `sysdoc` CLI.

## Build & Run

```bash
# Build Rust workspace
cargo build --workspace

# Create virtual environment and install Python package + dev tools
python -m venv .venv
# Windows: .venv\Scripts\python -m pip install -e ".[dev]"
# Linux/macOS: .venv/bin/python -m pip install -e ".[dev]"

# Phase 1 & 3A System Intelligence + Live Monitor
sysdoc capabilities
sysdoc system info
sysdoc system processes --limit 10 --sort cpu --status running
sysdoc system monitor --interval 1.0 --iterations 5 --limit 10 --sort cpu

# Phase 2 Guard, Audit & Safe Storage Maintenance
sysdoc guard status
sysdoc audit verify
sysdoc audit list --limit 20
sysdoc storage analyze . --max-depth 4 --top 10
sysdoc storage clean --dry-run
sysdoc storage clean --apply

# Phase 3B/3C Startup Inspection & Reversible User-Scoped Edits (ElevatedMaintenance required for --apply)
sysdoc startup list
sysdoc startup disable <entry_id> --dry-run
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc startup disable <entry_id> --apply
sysdoc startup enable <entry_id> --dry-run
sysdoc startup backups
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc startup restore <backup_id> --apply

# Phase 4 Developer Environment Manager (Toolchain Diagnostics, Offline Scaffolding & Setup Profiles)
sysdoc env check
sysdoc env check --stack rust --json
sysdoc project profiles list
sysdoc project profiles show cpp-cmake
sysdoc project create python my-service --dry-run
sysdoc project create python my-service --dir ./workspace
sysdoc project create rust fast-cli --profile rust-bin
sysdoc project create c core-lib --profile c-cmake --no-git
sysdoc project create cpp render-engine --profile ./team-profile.toml

# Phase 5A Read-Only Hardware Telemetry, Disk Space Explorer & Network Visibility
sysdoc hardware inventory
sysdoc hardware sensors
sysdoc hardware power
sysdoc storage tree . --max-depth 4 --top-dirs 15 --top-files 15
sysdoc storage tree ./workspace --duplicates --min-duplicate-bytes 1048576
sysdoc network interfaces
sysdoc network connections --protocol tcp --listening --limit 25
```

See [`docs/protocol-v1.md`](docs/protocol-v1.md), [`docs/platform-notes.md`](docs/platform-notes.md), and [`docs/sysdoc-system-guide.md`](docs/sysdoc-system-guide.md) for complete protocol schemas, OS security boundaries, and operational workflows.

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

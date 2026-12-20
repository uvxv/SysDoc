# SysDoc

Cross-platform system utility and developer-environment manager built with a **headless Rust engine** (`crates/`) and a **Python CLI/orchestration layer** (`python/sysdoc/`), communicating strictly via versioned NDJSON ([Protocol v1](docs/protocol-v1.md)) over `stdin`/`stdout`.

## Architecture (5-Crate Graph + Python CLI)

1. `crates/sysdoc-core`: Platform-independent domain models, traits, errors, and bounds policies (zero crypto dependencies).
2. `crates/sysdoc-guard`: Security gate — sealed `VerifiedExecutionToken` & `BackupReceipt` / `TuningBackupReceipt`, lock modes (`Locked`, `Standard`, `ElevatedMaintenance`), immutable embedded `DenyZonePolicy` floor + monotonic user-defined `deny_zones.toml` extensions, HMAC-SHA256 Preview -> Apply `sd2.` tokens, atomic replay ledger, HMAC-authenticated startup & tuning backup snapshots, and `File::lock`-guarded hash-chained JSONL audit log.
3. `crates/sysdoc-platform`: OS adapters isolated behind `#[cfg(target_os = "...")]` (`windows/`, `linux/`, `macos/`), warm session telemetry (`WarmTelemetrySession`), read-only `walkdir` storage analyzer + marker-verified developer bloat cleanup profiles + bounded `storage.tree` explorer with 3-stage SHA-256 duplicate detection, unprivileged hardware/sensor/power/network/crash-log collectors, TOCTOU-revalidating storage cleaner, cross-OS startup discovery + reversible user-scoped startup mutators, and unprivileged reversible OS power-plan tuning levers.
4. `crates/sysdoc-protocol`: Protocol v1 envelopes (`"status": "success" | "error"`), strict validation across 25 commands, and canonical exit codes (`0`, `2..=10`).
5. `crates/sysdoc-cli`: Headless Protocol v1 binary supporting one-shot (`--stdin`, `--request-json`, subcommands) and session-scoped `serve` worker modes (`stderr`-only logs).
6. `python/sysdoc/`: Standard-library `EngineClient` & `SessionEngineClient` subprocess wrappers, monotonic `deny_zones.toml` manager (`guard_config.py`), Developer Environment Manager (`projects/`, `templates/` via `importlib.resources`), Workload Diagnostics Recorder, Evidence-Based Analyzers & Controlled A/B Comparator (`diagnostics/`), Reversible Startup-Set Orchestrator (`tuning/`), SHA-256 Golden Baselines (`baseline/`), Health Report Generator (`reports/`), Privacy-Safe Redacted Support Bundles (`bundle/`), and `sysdoc` CLI.

## Build & Run

```bash
# Build Rust workspace
cargo build --workspace

# Create virtual environment and install Python package + dev tools
python -m venv .venv
# Windows: .venv\Scripts\python -m pip install -e ".[dev]"
# Linux/macOS: .venv/bin/python -m pip install -e ".[dev]"

# System Intelligence & Warm Session Monitor (sysdoc-platform / WarmTelemetrySession)
sysdoc capabilities
sysdoc system info
sysdoc system processes --limit 10 --sort cpu --status running
sysdoc system monitor --interval 1.0 --iterations 5 --limit 10 --sort cpu

# Security Guard, Monotonic User Deny Zones, Audit & Storage Maintenance (sysdoc-guard + sysdoc-platform)
sysdoc guard status
sysdoc guard deny-zones list
sysdoc guard deny-zones add /absolute/path/to/protected-project
sysdoc guard deny-zones remove /absolute/path/to/protected-project
sysdoc audit verify
sysdoc audit list --limit 20
sysdoc storage analyze . --max-depth 4 --top 10
sysdoc storage clean --dry-run
sysdoc storage clean --apply
sysdoc storage bloat profiles
sysdoc storage bloat analyze ./workspace --profile dev-all
sysdoc storage bloat clean ./workspace --profile dev-rust --dry-run
sysdoc storage bloat clean ./workspace --profile dev-rust --apply

# Cross-OS Startup Discovery & Backup-First User-Scoped Edits (sysdoc-platform + sysdoc-guard; ElevatedMaintenance required for --apply)
sysdoc startup list
sysdoc startup disable <entry_id> --dry-run
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc startup disable <entry_id> --apply
sysdoc startup enable <entry_id> --dry-run
sysdoc startup backups
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc startup restore <backup_id> --apply

# Developer Environment Manager (sysdoc.projects & Bundled Templates)
sysdoc env check
sysdoc env check --stack rust --json
sysdoc project profiles list
sysdoc project profiles show cpp-cmake
sysdoc project create python my-service --dry-run
sysdoc project create python my-service --dir ./workspace
sysdoc project create rust fast-cli --profile rust-bin
sysdoc project create c core-lib --profile c-cmake --no-git
sysdoc project create cpp render-engine --profile ./team-profile.toml

# Unprivileged Hardware Telemetry, Disk Space Explorer & Network Visibility (sysdoc-platform)
sysdoc hardware inventory
sysdoc hardware sensors
sysdoc hardware power
sysdoc storage tree . --max-depth 4 --top-dirs 15 --top-files 15
sysdoc storage tree ./workspace --duplicates --min-duplicate-bytes 1048576
sysdoc network interfaces
sysdoc network connections --protocol tcp --listening --limit 25

# Crash & Boot Timeline, Workload Diagnostics, Golden Baselines, Reports & Redacted Support Bundles
sysdoc logs recent --since-hours 24 --severity error
sysdoc diag record --output ./trace.jsonl --duration 10.0 --interval 1.0
sysdoc diag record --output ./build-trace.jsonl -- python -m pytest -q
sysdoc diag analyze ./trace.jsonl
sysdoc diag compare ./before-trace.jsonl ./after-trace.jsonl
sysdoc diag compare ./before-trace.jsonl ./after-trace.jsonl --metric-name "Build Time (s)" --baseline-metric 42.1 --candidate-metric 31.4 --lower-is-better
sysdoc baseline capture --output ./golden-baseline.json --label clean-workstation
sysdoc baseline diff ./golden-baseline.json
sysdoc report generate --output ./health-report.md --trace ./trace.jsonl --baseline ./golden-baseline.json
sysdoc bundle export --output ./support-bundle.zip --trace ./trace.jsonl --baseline ./golden-baseline.json
sysdoc bundle verify ./support-bundle.zip

# Guarded Reversible Tuning Levers & Startup Sets (sysdoc-platform + sysdoc-guard; ElevatedMaintenance required for --apply)
sysdoc tuning list
sysdoc tuning power set <plan_id> --dry-run
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc tuning power set <plan_id> --apply
sysdoc tuning backups
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc tuning restore <backup_id> --apply
sysdoc tuning startup-set preview --entry <entry_id_1> --entry <entry_id_2>
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc tuning startup-set apply --entry <entry_id_1> --entry <entry_id_2> --output ./startup-rollback.json --yes
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc tuning startup-set restore ./startup-rollback.json --yes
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

# SysDoc

Cross-platform system utility, security posture & scanning engine, and developer-environment manager built with a **headless 6-crate Rust engine** (`crates/`) and a **stdlib-only Python CLI/orchestration layer** (`python/sysdoc/`), communicating strictly via versioned NDJSON ([Protocol v1](docs/protocol-v1.md), frozen at **34 commands**) over `stdin`/`stdout`.

## Architecture (6-Crate One-Way Graph + Python CLI)

1. `crates/sysdoc-core`: Platform-independent domain models, read-only traits (including `PathSafetyProbe`), errors, and bounds policies (zero internal or crypto dependencies).
2. `crates/sysdoc-guard`: Security gate — sealed `VerifiedExecutionToken`, lock modes (`Locked`, `Standard`, `ElevatedMaintenance`), immutable embedded `DenyZonePolicy` floor + monotonic user-defined `deny_zones.toml` extensions, HMAC-SHA256 Preview -> Apply `sd2.` tokens, atomic replay ledger, HMAC-authenticated startup & tuning backups, `.sdq` SHA-256-CTR quarantine vault (`QuarantineVaultManager`), and `File::lock`-guarded hash-chained JSONL audit log.
3. `crates/sysdoc-platform`: OS adapters isolated behind `#[cfg(target_os = "...")]` (`windows/`, `linux/`, `macos/`), `PathSafetyProbe`, warm session telemetry (`WarmTelemetrySession`), read-only storage analyzer + marker-verified developer bloat cleanup profiles + `storage.tree` explorer with 3-stage SHA-256 duplicate detection, unprivileged hardware/sensor/power/network/crash-log/inventory/security-posture collectors, TOCTOU-revalidating storage cleaner, and token-gated reversible startup, tuning, & quarantine mutators.
4. `crates/sysdoc-scanner`: Dedicated **100% read-only, 100% offline, 100% OS-agnostic** YARA-X (`yara-x v1.25.0`) & SHA-256 IOC scanner depending **only** on `sysdoc-core` (`#![forbid(unsafe_code)]`, `WarmRuleCache` in `serve` mode, wired behind default-on optional `yara-scan` feature).
5. `crates/sysdoc-protocol`: Frozen Protocol v1 envelopes (`"status": "success" | "error"`), strict validation across all **34 commands**, and canonical exit codes (`0`, `2..=10`).
6. `crates/sysdoc-cli`: Headless Protocol v1 binary supporting one-shot (`--stdin`, `--request-json`, subcommands) and session-scoped `serve` worker modes (`stderr`-only logs; clean `--no-default-features` degradation).
7. `python/sysdoc/`: Standard-library `EngineClient` & `SessionEngineClient`, monotonic `deny_zones.toml` manager (`guard_config.py`), Developer Environment Manager (`projects/`, `templates/`), Workload Diagnostics & Controlled A/B Comparator (`diagnostics/`), Reversible Startup-Set Orchestrator (`tuning/`), Curated Rules Lifecycle (`security/` fetching `uvxv/SysDoc-Rules` over HTTPS + `--byor`), Declarative Governance Policy Checker (`policy/`), Opt-In Read-Only Scheduler (`schedule/`), SHA-256 Golden Baselines (`baseline/`), Health Report Generator (`reports/`), Privacy-Safe Redacted Support Bundles (`bundle/`), and `sysdoc` CLI.

## Build & Run

```bash
# Build Rust workspace
cargo build --workspace

# Create virtual environment and install Python package + dev tools
python -m venv .venv
# Windows: .venv\Scripts\python -m pip install -e ".[dev]"
# Linux/macOS: .venv/bin/python -m pip install -e ".[dev]"

# System Intelligence, Hardware, Network & Software Inventory (sysdoc-platform)
sysdoc capabilities
sysdoc system info
sysdoc system processes --limit 10 --sort cpu --status running
sysdoc system monitor --interval 1.0 --iterations 5 --limit 10 --sort cpu
sysdoc hardware inventory
sysdoc hardware sensors
sysdoc hardware power
sysdoc storage tree . --max-depth 4 --duplicates --min-duplicate-bytes 1048576
sysdoc network interfaces
sysdoc network connections --protocol tcp --listening --limit 25
sysdoc inventory services --state running
sysdoc inventory tasks --scope user
sysdoc inventory packages --limit 50

# Security Posture, YARA-X / IOC Scanning (`uvxv/SysDoc-Rules` + `--byor`) & Guarded `.sdq` Quarantine
sysdoc security posture
sysdoc security rules status
sysdoc security rules update
sysdoc security rules verify
sysdoc security scan --scope startup_targets
sysdoc security scan --path ./suspect.bin
sysdoc security scan --byor ./custom_rule.yar --path ./suspect.bin
sysdoc quarantine list
sysdoc quarantine add ~/Downloads/suspect.bin --dry-run
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc quarantine add ~/Downloads/suspect.bin --apply
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc quarantine restore <quarantine_id> --apply
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc quarantine purge <quarantine_id> --apply

# Declarative Policy Checks & Opt-In Read-Only Scheduled Checks
sysdoc policy check ./workstation-policy.toml --offline
sysdoc schedule status
sysdoc schedule preview --preset health-report --interval daily --at 09:00
sysdoc schedule install --preset health-report --interval daily --at 09:00
sysdoc schedule remove --preset health-report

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

# Startup Discovery, Reversible Tuning Levers & Startup Sets (ElevatedMaintenance required for --apply)
sysdoc startup list
sysdoc startup disable <entry_id> --dry-run
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc startup disable <entry_id> --apply
sysdoc startup backups
sysdoc tuning list
sysdoc tuning power set <plan_id> --dry-run
sysdoc tuning backups
sysdoc tuning startup-set preview --entry <entry_id_1> --entry <entry_id_2>

# Crash Timeline, Workload Diagnostics, A/B Comparison, Baselines, Reports & Redacted Bundles
sysdoc logs recent --since-hours 24 --severity error
sysdoc diag record --output ./trace.jsonl --duration 10.0 --interval 1.0
sysdoc diag analyze ./trace.jsonl
sysdoc diag compare ./before-trace.jsonl ./after-trace.jsonl
sysdoc baseline capture --output ./golden-baseline.json --label clean-workstation
sysdoc baseline diff ./golden-baseline.json
sysdoc report generate --output ./health-report.md --trace ./trace.jsonl --baseline ./golden-baseline.json
sysdoc bundle export --output ./support-bundle.zip --trace ./trace.jsonl --baseline ./golden-baseline.json
sysdoc bundle verify ./support-bundle.zip

# Developer Environment Manager (sysdoc.projects & Bundled Templates)
sysdoc env check
sysdoc project profiles list
sysdoc project create python my-service --dry-run
sysdoc project create rust fast-cli --profile rust-bin
sysdoc project create cpp render-engine --profile cpp-cmake
```

See [`docs/protocol-v1.md`](docs/protocol-v1.md), [`docs/platform-notes.md`](docs/platform-notes.md), and [`docs/sysdoc-system-guide.md`](docs/sysdoc-system-guide.md) for complete protocol schemas, OS security boundaries, and operational workflows.

## Verification Gates

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo check -p sysdoc-cli --no-default-features
cargo test --workspace
cargo build --workspace --release
ruff check python tests
ruff format --check python tests
pytest -v
```

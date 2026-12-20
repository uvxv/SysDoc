# SysDoc System & Architecture Guide

SysDoc is a cross-platform local System Management & Developer Environment Management utility combining a **memory-safe headless Rust engine (`sysdoc-cli`)** with an **ergonomic zero-dependency Python CLI (`sysdoc`)** over **Protocol v1 NDJSON**.

---

## 1. Layered Workspace Architecture

SysDoc enforces a strict one-way 5-crate Rust dependency graph (`unsafe_code = "forbid"` in all crates) paired with a standard-library-only Python frontend:

1. **`crates/sysdoc-core`** *(zero internal crate deps)* — Platform-independent domain models (`SystemInfoReport`, `ProcessSnapshotReport`, `StorageAnalyzeReport`, `BloatProfile`, `StartupEntry`, `StartupListReport`, `StartupPreviewReport`, `StartupApplyReport`, `StartupBackupsReport`, `TuningListReport`, `TuningPreviewReport`, `TuningApplyReport`, `TuningBackupsReport`), input bounds policies, and read-only provider traits.
2. **`crates/sysdoc-guard`** *(depends on `sysdoc-core`)* — Central security boundary enforcing:
   - **`LockMode`:** `Locked` (all mutations blocked), `Standard` (default; permits allowlisted `storage.apply` and bloat profile cleanup only), and `ElevatedMaintenance` (required for reversible user-scoped `startup.apply` and `tuning.apply` mutations).
   - **`DenyZonePolicy` & Monotonic `deny_zones.toml`:** Longest-existing-ancestor canonicalization protecting filesystem roots, `$HOME` / `%USERPROFILE%`, `Documents`/`Desktop`/`Downloads`, `.ssh`/`.git`/`.gnupg`/`.aws`, system OS directories, and `<guard_data_dir>` itself, plus strictly monotonic user-defined extensions in `<guard_data_dir>/deny_zones.toml` and `SYSDOC_USER_DENY_ZONES` (corrupted or symlinked files fail closed with `POLICY_DENIED`, exit `8`).
   - **HMAC-SHA256 `sd2.` Tokens & Replay Ledger:** Constant-time verified Preview -> Apply tokens bound to canonical `CleanupManifest`, `StartupMutationManifest`, or `TuningMutationManifest` SHA-256 digests and consumed once via kernel-atomic `create_new(true)` markers (`<guard_dir>/consumed/<token_id>.used`).
   - **HMAC-Authenticated Backups (`StartupBackupManager` & `TuningBackupManager`):** Writes `<guard_dir>/backups/{startup,tuning}/<backup_id>.json` containing verbatim raw payload bytes (`payload_hex`), `payload_sha256`, and `snapshot_hmac_sha256` over all backup metadata, returning a sealed move-only `BackupReceipt` / `TuningBackupReceipt` before any OS mutation can execute.
   - **Hash-Chained Audit Log (`audit.jsonl`):** `std::fs::File::lock()`-protected append-only SHA-256 hash chain verified **before** every `storage.apply`, `startup.apply`, or `tuning.apply` mutation (failing closed with exit code `10` if tampered).
3. **`crates/sysdoc-platform`** *(depends on `sysdoc-core`, `sysdoc-guard`)* — **Sole crate allowed to contain `#[cfg(target_os = "...")]` (`src/lib.rs`)** and OS modules (`windows/`, `linux/`, `macos/`). Hosts `WarmTelemetrySession` (warm `sysinfo::System` + warm `network.interfaces` throughput baselines), read-only storage analysis, marker-verified developer bloat scanners, & `storage.tree` explorer (with 3-stage SHA-256 duplicate finder), unprivileged hardware/sensor/power/socket/crash-log collectors, TOCTOU-safe storage cleanup, cross-platform startup discovery, and token + backup-gated `SafeStartupMutator` & `SafeTuningMutator` adapters.
4. **`crates/sysdoc-protocol`** *(depends on `sysdoc-core`, `sysdoc-guard`)* — Strict `#[serde(deny_unknown_fields)]` request parsing across 25 Protocol v1 commands, `1 MiB` frame cap, and canonical exit codes (`0, 2..=10`).
5. **`crates/sysdoc-cli`** *(depends on all four)* — Headless binary supporting one-shot execution (`--stdin`, `--request-json`, subcommands) and persistent session-scoped `sysdoc-cli serve` mode (`stdout` = NDJSON only; `stderr` = `tracing` diagnostics).
6. **`python/sysdoc/`** — Installable Python 3.11+ package (`shell=False`, explicit per-request timeouts, `EngineClient` for one-shot commands, `SessionEngineClient` for warm `serve` sessions, `fs_output` atomic non-symlink artifact writer, `guard_config` monotonic `deny_zones.toml` helpers, terminal/JSON formatters, the **Developer Environment Manager (`sysdoc.projects`)** under `projects/` + `templates/`, **Workload Diagnostics & Controlled A/B Comparator (`sysdoc.diagnostics`)**, **Reversible Startup-Set Orchestrator (`sysdoc.tuning`)**, **Golden Baselines (`sysdoc.baseline`)**, **Health Reports (`sysdoc.reports`)**, and **Privacy-Safe Support Bundles (`sysdoc.bundle`)**).

---

## 2. Operational Workflows

### Read-Only System Telemetry & Live Process Monitoring
```bash
# Hardware, OS, memory, disk, and WSL/container environment summary
sysdoc system info

# Filtered process snapshot (read-only; no kill/signal operations exist)
sysdoc system processes --limit 15 --sort cpu --status running --min-memory 10485760

# Live polling over a single warm `sysdoc-cli serve` worker (Ctrl+C or finite --iterations)
sysdoc system monitor --interval 1.0 --limit 15 --sort cpu
sysdoc system monitor --interval 0.5 --iterations 3 --json

# Unprivileged Hardware Telemetry, Disk Space Explorer & Network Visibility (sysdoc-platform — 100% Read-Only)
sysdoc hardware inventory
sysdoc hardware sensors
sysdoc hardware power
sysdoc storage tree ~/Projects --max-depth 4 --top-dirs 15 --top-files 15
sysdoc storage tree ~/Projects --duplicates --min-duplicate-bytes 1048576
sysdoc network interfaces
sysdoc network connections --protocol tcp --listening --limit 25
sysdoc logs recent --since-hours 24 --severity error
```

### Workload Diagnostics, Golden Baselines, Health Reports & Privacy-Safe Support Bundles
All local artifact commands (`sysdoc.diagnostics`, `sysdoc.baseline`, `sysdoc.reports`, `sysdoc.bundle`) write strictly through validated non-symlink atomic output helpers (`sysdoc.fs_output`) and perform zero OS mutations:

```bash
# Record warm time-series JSONL telemetry standalone or while wrapping a workload (shell=False)
sysdoc diag record --output ./trace.jsonl --duration 10.0 --interval 1.0
sysdoc diag record --output ./workload.jsonl -- python -m pytest -q

# Run evidence-based analyzers (memory pressure, thermal throttling, power behavior, bottlenecks)
sysdoc diag analyze ./trace.jsonl

# Controlled A/B workload trace comparison with automated environmental validity checks
sysdoc diag compare ./before.jsonl ./after.jsonl
sysdoc diag compare ./before.jsonl ./after.jsonl --metric-name "1% Low FPS" --baseline-metric 88.5 --candidate-metric 110.2 --higher-is-better

# Capture a SHA-256-sealed golden baseline and detect configuration drift
sysdoc baseline capture --output ./golden-baseline.json --label workstation-v1
sysdoc baseline diff ./golden-baseline.json

# Generate a consolidated Markdown or JSON health report
sysdoc report generate --output ./health-report.md --trace ./trace.jsonl --baseline ./golden-baseline.json

# Export and verify a privacy-safe support bundle (--redact is ON by default)
sysdoc bundle export --output ./support-bundle.zip --trace ./trace.jsonl --baseline ./golden-baseline.json
sysdoc bundle verify ./support-bundle.zip
```

### Safe Storage Analysis & Temp/Cache Cleanup (`LockMode::Standard` or `ElevatedMaintenance`)
```bash
# Read-only bounded directory size rollup
sysdoc storage analyze ~/Projects --max-depth 4 --top 20

# Dry-run preview (mints single-use sd2. token, mutates nothing)
sysdoc storage clean --dry-run

# Interactive confirmation + token-gated cleanup + audit record
sysdoc storage clean --apply

# Monotonic user-defined deny zones (`<guard_data_dir>/deny_zones.toml`, zero shell hooks)
sysdoc guard deny-zones list
sysdoc guard deny-zones add ~/Projects/frozen-vendor-monorepo
sysdoc guard deny-zones remove ~/Projects/frozen-vendor-monorepo

# Marker-verified developer bloat cleanup (`dev-node`, `dev-rust`, `dev-python`, `dev-caches`, `dev-all`)
sysdoc storage bloat profiles
sysdoc storage bloat analyze ~/Projects --profile dev-all
sysdoc storage bloat clean ~/Projects --profile dev-rust --dry-run
sysdoc storage bloat clean ~/Projects --profile dev-rust --apply
```

### Startup Discovery & Reversible User-Scoped Startup Edits (`LockMode::ElevatedMaintenance`)
```bash
# Inspect both user-scoped (modifiable) and system-wide (read-only) startup entries
sysdoc startup list
sysdoc startup list --scope user --state enabled

# Preview disabling a user startup entry (read-only; fails closed on system/symlink entries)
sysdoc startup disable <entry_id> --dry-run

# Apply disable under ElevatedMaintenance (creates & verifies HMAC backup first, then edits & audits)
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc startup disable <entry_id> --apply

# Inspect verified startup backup snapshots
sysdoc startup backups

# Restore exact original bytes/registry value from a verified backup_id
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc startup restore <backup_id> --apply

# Verify full hash-chained audit trail
sysdoc audit verify
sysdoc audit list --limit 20
```

### Guarded Reversible Power-Plan Tuning & Startup Sets (`LockMode::ElevatedMaintenance`)
```bash
# Inspect unprivileged OS power-plan levers (`powercfg.exe` on Windows, `powerprofilesctl` on Linux, read-only `pmset` on macOS)
sysdoc tuning list

# Preview switching the active power plan/profile (mints single-use sd2. token, mutates nothing)
sysdoc tuning power set <plan_id> --dry-run

# Apply under ElevatedMaintenance (verifies audit chain, saves HMAC prior-state backup, applies, post-verifies, audits)
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc tuning power set <plan_id> --apply

# Inspect verified tuning backups and roll back in one command
sysdoc tuning backups
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc tuning restore <backup_id> --apply

# Preview, apply, and roll back a reversible set of user-scoped startup items via SHA-256-sealed receipt
sysdoc tuning startup-set preview --entry <entry_id_1> --entry <entry_id_2>
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc tuning startup-set apply --entry <entry_id_1> --entry <entry_id_2> --output ./startup-set-receipt.json --yes
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc tuning startup-set restore ./startup-set-receipt.json --yes
```

### Developer Environment Management (`sysdoc env` & `sysdoc project`)
The Developer Environment Manager (`python/sysdoc/projects/` and `python/sysdoc/templates/`) runs purely in the standard-library Python layer (`shell=False`, 100% offline, no-overwrite by default, symlink/reparse-point safe):

```bash
# Probe local Python, venv, Git, Rust (rustc/cargo), CMake, and C/C++ compilers
sysdoc env check
sysdoc env check --stack cpp --json

# Inspect built-in setup profiles (standard, minimal, python-lib, rust-bin, c-cmake, cpp-cmake)
sysdoc project profiles list
sysdoc project profiles show python-lib

# Preview planned directory tree, files, and tool steps with zero filesystem writes
sysdoc project create python demo-service --dry-run

# Scaffold Python, Rust, C, and C++ projects offline
sysdoc project create python demo-service --dir ~/Projects
sysdoc project create rust cli-worker --profile rust-bin
sysdoc project create c embedded-util --profile c-cmake --no-git
sysdoc project create cpp math-core --profile ./my-profile.toml
```

#### Custom Setup Profile Format (`.toml` or `.json`)
Custom profile files enforce a strict allowlist schema (no arbitrary shell hooks or post-create scripts are permitted):

```toml
name = "team-cpp23"
description = "Offline C++23 CMake executable scaffold"
stack = "cpp"                # Optional: "python" | "rust" | "c" | "cpp" (omit for any stack)
git = true                   # Run `git init` (overridden by --no-git)
venv = false                 # Create offline `.venv` for Python projects (overridden by --no-venv)
cargo_init = false           # Run `cargo init --vcs none` for Rust projects (overridden by --no-cargo-init)
python_requires = ">=3.11"   # Validated PEP 440 version specifier
c_standard = "17"            # Allowed: "99", "11", "17", "23"
cpp_standard = "23"          # Allowed: "14", "17", "20", "23"
license = "MIT OR Apache-2.0"
author = "Platform Team"
```

---

## 3. Environment Overrides & Sandboxed Testing

| Variable | Purpose |
| :--- | :--- |
| `SYSDOC_ENGINE_BIN` | Explicit path override for the `sysdoc-cli` Rust binary. |
| `SYSDOC_LOG` | `tracing` stderr verbosity (`error`, `warn`, `info`, `debug`, `trace`). |
| `SYSDOC_DATA_DIR` | Redirects guard state (`signing.key`, `config.json`, `manifests/`, `startup_manifests/`, `consumed/`, `backups/startup/`, `audit.jsonl`). |
| `SYSDOC_LOCK_MODE` | Overrides `<guard_dir>/config.json` (`locked`, `standard`, `elevated_maintenance`); invalid values fail closed (`LOCK_MODE_BLOCKED`, exit `8`). |
| `SYSDOC_CUSTOM_CLEAN_ROOTS` | Replaces default OS temp/cache roots for isolated `storage.preview`/`storage.apply` testing (validated against `DenyZonePolicy`). |
| `SYSDOC_CUSTOM_STARTUP_DIR` | Isolates `startup.*` commands strictly to a `DenyZonePolicy`-validated sandbox directory (`<dir>/user/*.desktop` and `<dir>/system/*.desktop`) for deterministic cross-OS CI testing. |
| `SYSDOC_CUSTOM_LOGS_DIR` | Redirects `logs.recent` strictly to a validated non-symlink fixture directory (`*.wevt.xml`, `*.journal.jsonl`, `*.ips`, `*.crash`, `*.dmp`, `*.core`) for deterministic cross-OS testing. |
| `SYSDOC_USER_DENY_ZONES` | Appends OS-path-separated (`;` on Windows, `:` on Unix) monotonic protected directories on top of `<guard_dir>/deny_zones.toml` and the embedded `DenyZonePolicy` floor. |
| `SYSDOC_CUSTOM_TUNING_DIR` | Isolates `tuning.{list,preview,apply,backups}` to a `DenyZonePolicy`-validated non-symlink sandbox directory (`power_plan.json`) for deterministic cross-OS CI verification. |

# SysDoc System & Architecture Guide

SysDoc is a cross-platform local System Management & Developer Environment Management utility combining a **memory-safe headless Rust engine (`sysdoc-cli`)** with an **ergonomic zero-dependency Python CLI (`sysdoc`)** over **Protocol v1 NDJSON**.

---

## 1. Layered Workspace Architecture

SysDoc enforces a strict one-way 5-crate Rust dependency graph (`unsafe_code = "forbid"` in all crates) paired with a standard-library-only Python frontend:

1. **`crates/sysdoc-core`** *(zero internal crate deps)* — Platform-independent domain models (`SystemInfoReport`, `ProcessSnapshotReport`, `StorageAnalyzeReport`, `StartupEntry`, `StartupListReport`, `StartupPreviewReport`, `StartupApplyReport`, `StartupBackupsReport`), input bounds policies, and read-only provider traits.
2. **`crates/sysdoc-guard`** *(depends on `sysdoc-core`)* — Central security boundary enforcing:
   - **`LockMode`:** `Locked` (all mutations blocked), `Standard` (default; permits allowlisted `storage.apply` only), and `ElevatedMaintenance` (required for reversible user-scoped `startup.apply` mutations).
   - **`DenyZonePolicy`:** Deepest-existing-ancestor canonicalization protecting filesystem roots, `$HOME` / `%USERPROFILE%`, `Documents`/`Desktop`/`Downloads`, `.ssh`/`.git`/`.gnupg`/`.aws`, system OS directories, and `<guard_data_dir>` itself.
   - **HMAC-SHA256 `sd2.` Tokens & Replay Ledger:** Constant-time verified Preview -> Apply tokens bound to canonical `CleanupManifest` or `StartupMutationManifest` SHA-256 digests and consumed once via kernel-atomic `create_new(true)` markers (`<guard_dir>/consumed/<token_id>.used`).
   - **HMAC-Authenticated Startup Backups (`StartupBackupManager`):** Writes `<guard_dir>/backups/startup/<backup_id>.json` containing verbatim raw payload bytes (`payload_hex`), `payload_sha256`, and `snapshot_hmac_sha256` over all backup metadata, returning a sealed move-only `BackupReceipt` before any OS mutation can execute.
   - **Hash-Chained Audit Log (`audit.jsonl`):** `std::fs::File::lock()`-protected append-only SHA-256 hash chain verified **before** every `storage.apply` or `startup.apply` mutation (failing closed with exit code `10` if tampered).
3. **`crates/sysdoc-platform`** *(depends on `sysdoc-core`, `sysdoc-guard`)* — **Sole crate allowed to contain `#[cfg(target_os = "...")]` (`src/lib.rs`)** and OS modules (`windows/`, `linux/`, `macos/`). Hosts `WarmTelemetrySession` (warm `sysinfo::System`), read-only storage analysis, TOCTOU-safe storage cleanup, cross-platform startup discovery, and token + backup-gated `SafeStartupMutator` adapters.
4. **`crates/sysdoc-protocol`** *(depends on `sysdoc-core`, `sysdoc-guard`)* — Strict `#[serde(deny_unknown_fields)]` request parsing across 14 Protocol v1 commands, `1 MiB` frame cap, and canonical exit codes (`0, 2..=10`).
5. **`crates/sysdoc-cli`** *(depends on all four)* — Headless binary supporting one-shot execution (`--stdin`, `--request-json`, subcommands) and persistent session-scoped `sysdoc-cli serve` mode (`stdout` = NDJSON only; `stderr` = `tracing` diagnostics).
6. **`python/sysdoc/`** — Installable Python 3.11+ package (`shell=False`, explicit per-request timeouts, `EngineClient` for one-shot commands, `SessionEngineClient` for warm `serve` sessions, and terminal/JSON formatters).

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
```

### Safe Storage Analysis & Temp/Cache Cleanup (`LockMode::Standard` or `ElevatedMaintenance`)
```bash
# Read-only bounded directory size rollup
sysdoc storage analyze ~/Projects --max-depth 4 --top 20

# Dry-run preview (mints single-use sd2. token, mutates nothing)
sysdoc storage clean --dry-run

# Interactive confirmation + token-gated cleanup + audit record
sysdoc storage clean --apply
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

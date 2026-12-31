# SysDoc System & Architecture Guide

SysDoc is a cross-platform local System Management, Security Posture & Developer Environment Management utility combining a **memory-safe headless Rust engine (`sysdoc-cli`)** with an **ergonomic zero-dependency Python CLI (`sysdoc`)** and an **optional PySide6 desktop GUI (`sysdoc-desktop` / `sysdoc gui` / `sysdoc-gui`)** over the frozen **34-command Protocol v1 NDJSON** contract.

---

## 1. Layered 6-Crate Workspace Architecture

SysDoc enforces a strict one-way 6-crate Rust dependency graph (`unsafe_code = "forbid"` in all 6 crates) paired with a standard-library-only Python frontend:

1. **`crates/sysdoc-core`** *(zero internal crate deps)* — Platform-independent domain models (`SystemInfoReport`, `ProcessSnapshotReport`, `StorageAnalyzeReport`, `BloatProfile`, `StartupEntry`, `TuningListReport`, `ServicesListReport`, `TasksListReport`, `PackagesListReport`, `SecurityPostureReport`, `RulesVerifyReport`, `SecurityScanReport`, `QuarantineListReport`, `QuarantinePreviewReport`, `QuarantineApplyReport`), input bounds policies, and read-only provider traits (including `PathSafetyProbe`).
2. **`crates/sysdoc-guard`** *(depends on `sysdoc-core`)* — Central security boundary enforcing:
   - **`LockMode`:** `Locked` (all mutations blocked), `Standard` (default; permits allowlisted `storage.apply` and bloat profile cleanup only), and `ElevatedMaintenance` (required for reversible user-scoped `startup.apply`, `tuning.apply`, and `.sdq` `quarantine.apply` operations).
   - **`DenyZonePolicy` & Monotonic `deny_zones.toml`:** Longest-existing-ancestor canonicalization protecting filesystem roots, `$HOME` / `%USERPROFILE%`, `Documents`/`Desktop`/`Downloads` (with a dedicated `validate_quarantine_target` boundary allowing single-regular-file `.sdq` quarantine/restore inside `~/Downloads` under `ElevatedMaintenance` while never weakening `validate_not_in_deny_zone`), `.ssh`/`.git`/`.gnupg`/`.aws`, system OS directories, and `<guard_data_dir>` itself, plus strictly monotonic user-defined extensions in `<guard_data_dir>/deny_zones.toml` and `SYSDOC_USER_DENY_ZONES`.
   - **HMAC-SHA256 `sd2.` Tokens & Replay Ledger:** Constant-time verified Preview -> Apply tokens bound to canonical `CleanupManifest`, `StartupMutationManifest`, `TuningMutationManifest`, or `QuarantineMutationManifest` SHA-256 digests and consumed once via kernel-atomic `create_new(true)` markers (`<guard_dir>/consumed/<token_id>.used`).
   - **HMAC-Authenticated Backups & `.sdq` Quarantine Vault (`StartupBackupManager`, `TuningBackupManager`, `QuarantineVaultManager`):** Writes authenticated pre-mutation backups under `<guard_dir>/backups/{startup,tuning}/<backup_id>.json` and neutralized `.sdq` quarantine containers (`SDQVLT01` magic + HMAC-SHA256 header + per-block SHA-256-CTR keystream neutralization + locked-file rollback + atomic no-overwrite restore) under `<guard_dir>/quarantine/<quarantine_id>.sdq`.
   - **Hash-Chained Audit Log (`audit.jsonl`):** `std::fs::File::lock()`-protected append-only SHA-256 hash chain verified **before** every `storage.apply`, `startup.apply`, `tuning.apply`, or `quarantine.apply` mutation (failing closed with exit code `10` if tampered).
3. **`crates/sysdoc-platform`** *(depends on `sysdoc-core`, `sysdoc-guard`)* — **Sole crate allowed to contain `#[cfg(target_os = "...")]` (`src/lib.rs`)** and OS modules (`windows/`, `linux/`, `macos/`). Implements `PathSafetyProbe`, `WarmTelemetrySession`, read-only storage analysis, marker-verified developer bloat scanners, `storage.tree` explorer (with 3-stage SHA-256 duplicate finder), unprivileged hardware/sensor/power/socket/crash-log/inventory/security-posture collectors, TOCTOU-safe storage cleanup, and token-gated `SafeStartupMutator`, `SafeTuningMutator`, & `PlatformQuarantineMutator` adapters.
4. **`crates/sysdoc-scanner`** *(depends ONLY on `sysdoc-core`)* — **100% read-only, 100% offline, 100% OS-agnostic** YARA-X (`yara-x v1.25.0`) and SHA-256 IOC scanning engine. Compile-time guarantee of zero mutation and zero network authority (never depends on `sysdoc-guard`, `sysdoc-platform`, or any HTTP crate). Consumes `PathSafetyProbe` from `sysdoc-core`, supports rule directories and standalone `.yar`/`.yara` files alongside directory and single-file scan targets, honors `hashes.txt` (`<64-hex> [label]`) and `allowlist_sha256.txt`, caches compiled rules in `WarmRuleCache` during `serve` sessions, never emits raw matched file bytes in JSON output, and is wired into `sysdoc-cli` behind the default-on optional Cargo feature `yara-scan`.
5. **`crates/sysdoc-protocol`** *(depends on `sysdoc-core`, `sysdoc-guard`)* — Strict `#[serde(deny_unknown_fields)]` request parsing across all **34 frozen Protocol v1 commands**, `1 MiB` frame cap, and canonical exit codes (`0, 2..=10`).
6. **`crates/sysdoc-cli`** *(depends on `sysdoc-core`, `sysdoc-guard`, `sysdoc-platform`, `sysdoc-protocol`, and optional `sysdoc-scanner` via `yara-scan`)* — Headless binary supporting one-shot execution (`--stdin`, `--request-json`, subcommands) and persistent session-scoped `sysdoc-cli serve` mode (`stdout` = NDJSON only; `stderr` = `tracing` diagnostics); degrades cleanly when built with `--no-default-features`.
7. **`python/sysdoc/`** — Installable Python 3.11+ package (`shell=False`, stdlib-only core runtime): `EngineClient` & `SessionEngineClient`, `fs_output` atomic non-symlink writer, `guard_config` (`deny_zones.toml`), **Developer Environment Manager (`sysdoc.projects` + `templates/`)**, **Workload Diagnostics & Controlled A/B Comparator (`sysdoc.diagnostics`)**, **Reversible Startup-Set Orchestrator (`sysdoc.tuning`)**, **Curated Rules Lifecycle (`sysdoc.security` fetching `uvxv/SysDoc-Rules` fail-closed over HTTPS + `--byor`)**, **Declarative Governance Policy Checker (`sysdoc.policy`)**, **Opt-In Read-Only Scheduler (`sysdoc.schedule`)**, **Golden Baselines (`sysdoc.baseline`)**, **Health Reports (`sysdoc.reports`)**, and **Privacy-Safe Support Bundles (`sysdoc.bundle`, permanently excluding `.sdq` payloads)**.
8. **`python/sysdoc/gui/`** — Optional **PySide6 (`PySide6-Essentials`)** desktop graphical interface exposed via `pip install -e ".[gui]"` alongside the stdlib-only user-scoped launcher shortcut manager (`python/sysdoc/gui/shortcuts.py`). Communicates strictly through a dedicated non-blocking `QThread` worker (`EngineBridgeWorker`) owning a single warm `SessionEngineClient` (`sysdoc-cli serve` with clean `session.shutdown` on window close) and existing Python controllers (`guard_config.py`, `sysdoc.projects`, `sysdoc.security`) with zero duplicated OS logic and zero fabricated health percentage scores.

---

## 2. Operational Workflows

### Read-Only System Telemetry, Software Inventory & Live Process Monitoring
```bash
# Hardware, OS, memory, disk, and WSL/container environment summary
sysdoc system info

# Filtered process snapshot (read-only; no kill/signal operations exist)
sysdoc system processes --limit 15 --sort cpu --status running --min-memory 10485760

# Live polling over a single warm `sysdoc-cli serve` worker (Ctrl+C or finite --iterations)
sysdoc system monitor --interval 1.0 --limit 15 --sort cpu

# Unprivileged Hardware Telemetry, Disk Space Explorer & Network Visibility (100% Read-Only)
sysdoc hardware inventory
sysdoc hardware sensors
sysdoc hardware power
sysdoc storage tree ~/Projects --max-depth 4 --duplicates --min-duplicate-bytes 1048576
sysdoc network interfaces
sysdoc network connections --protocol tcp --listening --limit 25
sysdoc logs recent --since-hours 24 --severity error

# Cross-OS Read-Only Services, Scheduled Tasks & Installed Packages Inventory
sysdoc inventory services --state running
sysdoc inventory tasks --scope user
sysdoc inventory packages --filter git
```

### Layered Security Pipeline (Posture, Offline YARA-X / IOC Scanning & `.sdq` Quarantine Vault)
```bash
# Tier 1: Unprivileged native AV/MAC/encryption/firewall posture & startup/task binary hygiene
sysdoc security posture

# Tier 2: Curated `uvxv/SysDoc-Rules` lifecycle & bounded read-only YARA-X + SHA-256 IOC scanning
sysdoc security rules status
sysdoc security rules update
sysdoc security rules verify

# Mode 1 (Default Managed Pack): uses verified `<guard_dir>/rules/` 100% offline when cached (auto-fetches on first run unless --offline)
sysdoc security scan --scope startup_targets
sysdoc security scan --path ~/Downloads/suspect_installer.bin
sysdoc security scan --scope hygiene_candidates --offline

# Mode 2 (BYOR — Bring Your Own Rules directory or standalone `.yar`/`.yara` file; 100% offline)
sysdoc security scan --byor ./custom-rules-dir --path ./artifacts
sysdoc security scan --byor ./single_rule.yar --path ./sample.bin

# Tier 3: Guarded `.sdq` SHA-256-CTR Quarantine Vault (`ElevatedMaintenance` required for --apply)
sysdoc quarantine list
sysdoc quarantine add ~/Downloads/suspect_installer.bin --dry-run
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc quarantine add ~/Downloads/suspect_installer.bin --apply
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc quarantine restore <quarantine_id> --apply
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc quarantine purge <quarantine_id> --apply
```

### Declarative Governance Policy Checks & Opt-In Read-Only Scheduling
```bash
# Evaluate a declarative `.toml` or `.json` host policy (zero shell hooks; fails closed on unknown posture when required)
sysdoc policy check ./workstation-policy.toml --offline
sysdoc policy check ./workstation-policy.toml --baseline ./golden-baseline.json --byor ./team-rules

# Opt-in, user-scoped, strictly read-only scheduled checks (`health-report`, `security-posture`, `baseline-diff`)
sysdoc schedule status
sysdoc schedule preview --preset health-report --interval daily --at 09:00
sysdoc schedule install --preset health-report --interval daily --at 09:00
sysdoc schedule remove --preset health-report
```

### Workload Diagnostics, Golden Baselines, Health Reports & Privacy-Safe Support Bundles
All local artifact commands (`sysdoc.diagnostics`, `sysdoc.baseline`, `sysdoc.reports`, `sysdoc.bundle`) write strictly through validated non-symlink atomic output helpers (`sysdoc.fs_output`), perform zero OS mutations, and exclude raw `.sdq` quarantine vault files from exported bundles:

```bash
# Record warm time-series JSONL telemetry standalone or while wrapping a workload (shell=False)
sysdoc diag record --output ./trace.jsonl --duration 10.0 --interval 1.0
sysdoc diag record --output ./workload.jsonl -- python -m pytest -q
sysdoc diag analyze ./trace.jsonl

# Controlled A/B workload trace comparison with automated environmental validity checks
sysdoc diag compare ./before.jsonl ./after.jsonl
sysdoc diag compare ./before.jsonl ./after.jsonl --metric-name "1% Low FPS" --baseline-metric 88.5 --candidate-metric 110.2 --higher-is-better

# Capture a SHA-256-sealed golden baseline (including services & security posture) and detect drift
sysdoc baseline capture --output ./golden-baseline.json --label workstation-v1
sysdoc baseline diff ./golden-baseline.json

# Generate a consolidated Markdown or JSON health report
sysdoc report generate --output ./health-report.md --trace ./trace.jsonl --baseline ./golden-baseline.json

# Export and verify a privacy-safe support bundle (--redact is ON by default; raw `.sdq` files never exported)
sysdoc bundle export --output ./support-bundle.zip --trace ./trace.jsonl --baseline ./golden-baseline.json
sysdoc bundle verify ./support-bundle.zip
```

### Safe Storage Maintenance, Startup Edits & Reversible Power-Plan Tuning
```bash
# Safe storage analysis, monotonic user deny zones, & marker-verified developer bloat cleanup
sysdoc storage analyze ~/Projects --max-depth 4 --top 20
sysdoc storage clean --dry-run
sysdoc storage clean --apply
sysdoc guard deny-zones list
sysdoc guard deny-zones add ~/Projects/frozen-vendor-monorepo
sysdoc storage bloat profiles
sysdoc storage bloat analyze ~/Projects --profile dev-all
sysdoc storage bloat clean ~/Projects --profile dev-rust --dry-run

# User-scoped startup discovery & backup-first reversible toggles (`ElevatedMaintenance` for --apply)
sysdoc startup list
sysdoc startup disable <entry_id> --dry-run
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc startup disable <entry_id> --apply
sysdoc startup backups
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc startup restore <backup_id> --apply

# Reversible power-plan tuning & SHA-256-sealed startup sets (`ElevatedMaintenance` for --apply)
sysdoc tuning list
sysdoc tuning power set <plan_id> --dry-run
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc tuning power set <plan_id> --apply
sysdoc tuning backups
SYSDOC_LOCK_MODE=elevated_maintenance sysdoc tuning restore <backup_id> --apply
sysdoc tuning startup-set preview --entry <entry_id_1> --entry <entry_id_2>
```

### Developer Environment Management (`sysdoc env` & `sysdoc project`)
The Developer Environment Manager (`python/sysdoc/projects/` and `python/sysdoc/templates/`) runs purely in the standard-library Python layer (`shell=False`, 100% offline, no-overwrite by default, symlink/reparse-point safe):

```bash
sysdoc env check
sysdoc project profiles list
sysdoc project create python demo-service --dry-run
sysdoc project create python demo-service --dir ~/Projects
sysdoc project create rust cli-worker --profile rust-bin
sysdoc project create c embedded-util --profile c-cmake --no-git
sysdoc project create cpp math-core --profile ./my-profile.toml
```

### Optional Desktop Graphical Interface (`sysdoc[gui]`) & Opt-In User Shortcuts
The core `sysdoc` CLI and `sysdoc gui shortcut` manager remain 100% standard-library-only (`dependencies = []`). When the optional `gui` extra (`PySide6-Essentials>=6.10,<7`) is installed, `sysdoc-desktop` (windowless GUI entrypoint), `sysdoc gui`, and `sysdoc-gui` launch the cross-platform desktop interface without running any background daemon or system-tray persistence:

```bash
# Install optional desktop GUI support
python -m pip install -e ".[gui]"

# Launch desktop GUI (windowless `sysdoc-desktop`, or CLI launchers; shuts down `serve` on close)
sysdoc-desktop
sysdoc gui
sysdoc-gui --mode advanced --theme dark

# Opt-in, user-scoped Desktop / Start Menu / Applications shortcuts (100% stdlib-only)
sysdoc gui shortcut status
sysdoc gui shortcut install
sysdoc gui shortcut remove
```

Key desktop architecture guarantees:
- **Two-Axis Guard & Navigation Model:**
  - *Axis 1 — Feature Grouping (`Simple` | `Advanced`):* Freely switchable in the top bar without a modal unlock gate so users can safely inspect any view read-only. `Simple` mode presents a calm 6-item everyday sidebar (`Home`, `Clean Up`, `Protection`, `Performance`, `Storage`, `Settings`), while `Advanced` mode unlocks the full 10-item technical workbench.
  - *Axis 2 — Execution Authority (`Session Guard LockMode` in `App Settings`):* Every session starts on `Standard` (`Locked` available as opt-in strict read-only across all views; `Elevated Maintenance` selectable strictly inside `App Settings -> Session Guard LockMode` for the active session only, never persisted to `gui_settings.json` or `<guard_dir>/config.json`, and auto-relocking on window close). Any mutating button requiring a higher `LockMode` renders with a padlock indicator and jumps directly to `App Settings` with zero inline elevation shortcuts.
- **Interactive Everyday Actionable Core & `ReviewConfirmDialog`:**
  - *Storage Explorer:* Clickable mounted volumes, folder picker, proportional directory/file usage bars, 3-stage SHA-256 exact duplicate groups, and symlink-safe **Open Folder**.
  - *Clean Up:* One-click temporary/cache junk scanner in `Simple` mode plus marker-verified developer bloat cleanup (`dev-all`, `dev-rust`, `dev-python`, `dev-node`, `dev-caches`) in `Advanced` mode.
  - *Protection:* Tier 1 OS defense posture & startup binary hygiene cards, Tier 2 pure-Rust YARA-X & SHA-256 IOC scanner (`uvxv/SysDoc-Rules` cache status, explicit **Update Rules**, `--offline`, and `--byor`), and Tier 3 `.sdq` Quarantine Vault isolate, restore, and permanent delete controls.
  - *Token-Gated Review Modal (`ReviewConfirmDialog`):* Every mutating `storage.apply` and `quarantine.apply` routes through Discover -> Preview (`sd2.` token) -> `ReviewConfirmDialog` (plain-English impact summary + collapsed-by-default `"Technical & Guard Details"` drawer) -> Apply -> Post-Verify -> `audit.jsonl`.
- **Evidence-Based Telemetry & Theme Engine:** Displays verifiable cryptographic and OS posture indicators (`Guard LockMode`, `audit.jsonl` hash-chain verification, Defense Posture, smooth cubic Bézier `QPainter` timelines, and explicit `Unavailable` tooltips sourced from `AvailabilityNote`) with zero synthetic percentage health scores and zero terminal command walls, across `Dark`, `Light`, and `System Auto` themes with five accent presets persisted atomically to `<gui_config_dir>/gui_settings.json`.

### Engine Binary SHA-256 Pinning & Release Archive Verification (`sysdoc engine verify`)
Both `EngineClient` (oneshot) and `SessionEngineClient` (warm `serve`, including the Desktop App's `EngineBridgeWorker`) verify the resolved `sysdoc-cli` executable through `python/sysdoc/engine_integrity.py` **before every subprocess launch**:

1. **Symlink & Reparse Rejection:** Inspects the target `sysdoc-cli` binary and any active `engine_manifest.json` via `os.lstat` / Windows `FILE_ATTRIBUTE_REPARSE_POINT` checks, refusing symlinks or junctions with `EngineIntegrityError` (exit code `10`) before spawning.
2. **4-Tier Pin Precedence:**
   - `--engine-sha256 <64-hex>` CLI option (`pin_mode = "explicit_flag"`).
   - `SYSDOC_ENGINE_SHA256` environment variable (`pin_mode = "env_var"`; malformed hex values fail closed with exit code `2`, while empty `""` is treated as unset).
   - Packaged `engine_manifest.json` co-located beside `sysdoc-cli` or embedded as `_engine_manifest.json` inside built release wheels (`pin_mode = "release_manifest"`, size-bounded `<= 64 KiB`, schema v1, canonical `<os>-<arch>` key—enforced unless `SYSDOC_ALLOW_UNPINNED_ENGINE=1` is set for local unpackaged Rust rebuilds).
   - Unpackaged source checkouts without a manifest or explicit pin (`pin_mode = "unpinned_dev"`).
3. **Constant-Time Digest Check & Release Packaging:** Streams binary bytes in 64 KiB chunks, compares digests via `hmac.compare_digest`, and refuses tampered binaries with exit code `10` prior to `subprocess.run` / `subprocess.Popen`. Cross-OS release archives, `SHA256SUMS`, and post-package 1-byte tamper smoke tests are orchestrated via `scripts/package_release.py` alongside native definitions under `packaging/{windows,linux,macos}/`.

```bash
# Inspect resolved binary path, SHA-256 digest, active pin mode, and live Protocol v1 handshake
sysdoc --version
sysdoc engine verify
sysdoc engine verify --json
sysdoc --engine-sha256 <64-char-sha256> engine verify

# Build portable release archive, write & verify SHA256SUMS, and run valid + 1-byte tamper smoke tests
python scripts/package_release.py --dist-dir dist --build-archive --write-sums --verify-sums --smoke-test-archive
```

---

## 3. Environment Overrides & Sandboxed Testing

| Variable | Purpose |
| :--- | :--- |
| `SYSDOC_ENGINE_BIN` | Explicit path override for the `sysdoc-cli` Rust binary (symlinks/reparse points fail closed with exit `10`). |
| `SYSDOC_ENGINE_SHA256` | Enforces an explicit 64-character hexadecimal SHA-256 digest before every `sysdoc-cli` launch (malformed syntax exits `2`; digest mismatch exits `10`). |
| `SYSDOC_ALLOW_UNPINNED_ENGINE` | When set to `1`, bypasses packaged `engine_manifest.json` enforcement for local developer Rust rebuilds (never bypasses explicit `--engine-sha256` or `SYSDOC_ENGINE_SHA256`). |
| `SYSDOC_LOG` | `tracing` stderr verbosity (`error`, `warn`, `info`, `debug`, `trace`). |
| `SYSDOC_DATA_DIR` | Redirects guard state (`signing.key`, `config.json`, `deny_zones.toml`, `rules/`, `quarantine/`, `manifests/`, `consumed/`, `backups/`, `audit.jsonl`). |
| `SYSDOC_LOCK_MODE` | Overrides `<guard_dir>/config.json` (`locked`, `standard`, `elevated_maintenance`); invalid values fail closed (`LOCK_MODE_BLOCKED`, exit `8`). |
| `SYSDOC_CUSTOM_CLEAN_ROOTS` | Replaces default OS temp/cache roots for isolated `storage.preview`/`storage.apply` testing (validated against `DenyZonePolicy`). |
| `SYSDOC_CUSTOM_STARTUP_DIR` | Isolates `startup.*` commands strictly to a `DenyZonePolicy`-validated sandbox directory (`<dir>/user/*.desktop` and `<dir>/system/*.desktop`). |
| `SYSDOC_CUSTOM_LOGS_DIR` | Redirects `logs.recent` strictly to a validated non-symlink fixture directory (`*.wevt.xml`, `*.journal.jsonl`, `*.ips`, `*.crash`, `*.dmp`, `*.core`). |
| `SYSDOC_USER_DENY_ZONES` | Appends OS-path-separated (`;` on Windows, `:` on Unix) monotonic protected directories on top of `<guard_dir>/deny_zones.toml` and the embedded `DenyZonePolicy` floor. |
| `SYSDOC_CUSTOM_TUNING_DIR` | Isolates `tuning.{list,preview,apply,backups}` to a `DenyZonePolicy`-validated non-symlink sandbox directory (`power_plan.json`). |
| `SYSDOC_CUSTOM_INVENTORY_DIR` | Isolates `services.list`, `tasks.list`, `packages.list`, and `security.posture` OS posture fields to a `DenyZonePolicy`-validated non-symlink sandbox directory (`services.json`, `tasks.json`, `packages.json`, `posture.json`). |
| `SYSDOC_CUSTOM_SCHEDULE_DIR` | Isolates `sysdoc schedule {status,preview,install,remove}` to a validated non-symlink sandbox directory for deterministic cross-OS CI verification. |
| `SYSDOC_RULES_BASE_URL` | Overrides the curated YARA-X rules release base URL (`https://github.com/uvxv/SysDoc-Rules` by default; enforces HTTPS except loopback `127.0.0.1`/`localhost`/`::1` test servers). |
| `SYSDOC_GUI_CONFIG_DIR` | Redirects atomic GUI preferences persistence (`gui_settings.json`) to a validated non-symlink directory for isolated testing. |
| `SYSDOC_SHORTCUT_DIR` | Redirects opt-in user-scoped Desktop / Start Menu / Applications shortcut creation and removal (`sysdoc gui shortcut`) to a validated non-symlink sandbox directory. |

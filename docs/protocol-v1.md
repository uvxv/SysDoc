# SysDoc Protocol v1 Specification (Frozen 34-Command Contract)

SysDoc splits its runtime into a **headless 6-crate Rust system engine (`sysdoc-cli`)** and a **stdlib-only Python orchestration/CLI layer (`sysdoc`)**. All communication between Python and Rust uses **Protocol v1** JSON over `stdin`/`stdout` subprocess pipes (`shell=False`). Protocol v1 is frozen at **34 commands** with strict backward compatibility.

---

## 1. Stream & Transport Invariants

1. **Strict stream separation:**
   - `stdout` emits **protocol JSON only** (one NDJSON line terminated by `\n` per request in standard mode).
   - `stderr` receives all `tracing` logs, warnings, and CLI diagnostics.
2. **Maximum payload size (`1 MiB`):**
   - `MAX_REQUEST_BYTES` is `1_048_576` bytes (1 MiB).
   - `--stdin` reads `1_048_576 + 1` bytes (`take(MAX_REQUEST_BYTES + 1)`). If input exceeds `1_048_576` bytes, the engine returns `error.code = "PAYLOAD_TOO_LARGE"` with exit code `3` rather than truncating into `MALFORMED_JSON`.
3. **Additive-only evolution:**
   - Clients must tolerate unknown additive fields on responses.
   - Incoming request envelopes and command `arguments` reject unknown fields strictly (`deny_unknown_fields`).
4. **Explicit units & honest `null`s:**
   - Measurements declare explicit units in field names (`_bytes`, `_bytes_per_sec`, `_percent`, `_mhz`, `_ms`, `_seconds`, `_celsius`, `_rpm`, `_mwh`, `_mbps`).
   - Unavailable metrics serialize explicitly as `null` with an entry in `availability[]` / `availability_notes[]` — never placeholder zeros.

---

## 2. Engine Invocation Modes (`sysdoc-cli`)

All invocation modes normalize into a canonical `RequestEnvelope` and execute through the same dispatcher (`dispatch::handle_raw_bytes`), supporting both stateless one-shot execution and a warm session-scoped `serve` worker loop over NDJSON pipes.

1. **Session-scoped NDJSON worker mode (`WarmTelemetrySession` + `ScannerSession` / `sysdoc-cli serve`):**
   ```text
   sysdoc-cli serve
   ```
   - Keeps `sysinfo::System` and `WarmRuleCache` (compiled YARA-X rules + IOC/allowlist tables keyed by `rule_pack_sha256`) warm in memory across requests so consecutive polls avoid repeated ~200 ms cold-start CPU sampling sleeps and repeated YARA compilation.
   - Reads `\n` / `\r\n`-delimited NDJSON frames up to `MAX_REQUEST_BYTES` (`1_048_576` bytes) per line; oversized or malformed lines return structured errors and drain cleanly without crashing the session.
   - Flushes one compact NDJSON `ResponseEnvelope` line per request and exits `0` cleanly on `session.shutdown` or `stdin` EOF. (`--pretty` is rejected in `serve` mode with exit code `2`.)
2. **Pipe NDJSON one-shot mode:**
   ```text
   sysdoc-cli --stdin
   ```
   *(Also selected automatically when `stdin` is non-interactive and no `--request-json` or subcommand is passed.)*
3. **Inline JSON mode:**
   ```text
   sysdoc-cli --request-json '{"protocol_version":1,"request_id":"req-1","command":"capabilities","arguments":{}}'
   ```
4. **Subcommand-to-request adapters:**
   - `sysdoc-cli capabilities [--request-id <ID>]`
   - `sysdoc-cli system-info [--request-id <ID>] [--no-cpu-sample]`
   - `sysdoc-cli system-processes [--request-id <ID>] [--limit <N>] [--sort-by <SORT>] [--name-contains <STR>] [--status <STATUS>] [--min-cpu-percent <PCT>] [--min-memory-bytes <BYTES>] [--no-cpu-sample]`
   - `sysdoc-cli guard-status [--request-id <ID>]`
   - `sysdoc-cli audit-verify [--request-id <ID>]`
   - `sysdoc-cli audit-list [--limit <N>] [--request-id <ID>]`
   - `sysdoc-cli storage-analyze [--path <DIR>] [--profile <dev-node|dev-rust|dev-python|dev-caches|dev-all>] [--max-depth <N>] [--top-n <N>] [--max-entries <N>] [--request-id <ID>]`
   - `sysdoc-cli storage-preview [--category <CAT>] [--profile <dev-node|dev-rust|dev-python|dev-caches|dev-all>] [--root-path <DIR>] [--min-age-seconds <S>] [--max-candidates <N>] [--ttl-seconds <S>] [--request-id <ID>]`
   - `sysdoc-cli storage-apply --approval-token <TOK> --manifest-sha256 <HASH> [--confirm] [--request-id <ID>]`
   - `sysdoc-cli startup-list [--scope <user|system|all>] [--state <enabled|disabled|unknown|all>] [--modifiable-only] [--request-id <ID>]`
   - `sysdoc-cli startup-preview --action <disable|enable|restore> [--entry-id <ID>] [--backup-id <ID>] [--ttl-seconds <S>] [--request-id <ID>]`
   - `sysdoc-cli startup-apply --approval-token <TOK> --manifest-sha256 <HASH> [--confirm] [--request-id <ID>]`
   - `sysdoc-cli startup-backups [--limit <N>] [--entry-id <ID>] [--request-id <ID>]`
   - `sysdoc-cli storage-tree [--path <DIR>] [--max-depth <N>] [--top-dirs <N>] [--top-files <N>] [--max-entries <N>] [--find-duplicates] [--min-duplicate-bytes <BYTES>] [--max-duplicate-groups <N>] [--request-id <ID>]`
   - `sysdoc-cli hardware-inventory [--request-id <ID>]`
   - `sysdoc-cli hardware-sensors [--request-id <ID>]`
   - `sysdoc-cli hardware-power-state [--request-id <ID>]`
   - `sysdoc-cli network-interfaces [--request-id <ID>]`
   - `sysdoc-cli network-connections [--protocol <tcp|udp|all>] [--listening-only] [--port <PORT>] [--pid <PID>] [--limit <N>] [--request-id <ID>]`
   - `sysdoc-cli logs-recent [--limit <N>] [--since-hours <H>] [--severity <critical|error|warning|all>] [--no-crash-dumps] [--request-id <ID>]`
   - `sysdoc-cli tuning-list [--request-id <ID>]`
   - `sysdoc-cli tuning-preview --action <apply|restore> [--lever-id <ID>] [--target-value-id <VAL>] [--backup-id <ID>] [--ttl-seconds <S>] [--request-id <ID>]`
   - `sysdoc-cli tuning-apply --approval-token <TOK> --manifest-sha256 <HASH> [--confirm] [--request-id <ID>]`
   - `sysdoc-cli tuning-backups [--limit <N>] [--lever-id <ID>] [--request-id <ID>]`
   - `sysdoc-cli services-list [--scope <user|system|all>] [--state <running|stopped|disabled|unknown|all>] [--start-mode <auto|manual|disabled|static|unknown|all>] [--name-contains <STR>] [--limit <N>] [--request-id <ID>]`
   - `sysdoc-cli tasks-list [--scope <user|system|all>] [--state <enabled|disabled|running|unknown|all>] [--name-contains <STR>] [--limit <N>] [--request-id <ID>]`
   - `sysdoc-cli packages-list [--source <SRC>] [--name-contains <STR>] [--limit <N>] [--request-id <ID>]`
   - `sysdoc-cli security-posture [--no-hygiene] [--request-id <ID>]`
   - `sysdoc-cli security-rules-verify [--rules-dir <DIR_OR_YAR_FILE>] [--request-id <ID>]`
   - `sysdoc-cli security-scan --scope <startup_targets|user_downloads|hygiene_candidates|explicit_paths> [--path <P>] [--rules-dir <DIR_OR_YAR_FILE>] [--max-files <N>] [--max-file-bytes <BYTES>] [--per-file-timeout-ms <MS>] [--request-id <ID>]`
   - `sysdoc-cli quarantine-list [--limit <N>] [--request-id <ID>]`
   - `sysdoc-cli quarantine-preview --action <quarantine|restore|purge> [--path <FILE>] [--finding-id <ID>] [--expected-sha256 <HEX>] [--quarantine-id <ID>] [--ttl-seconds <S>] [--request-id <ID>]`
   - `sysdoc-cli quarantine-apply --approval-token <TOK> --manifest-sha256 <HASH> [--confirm] [--request-id <ID>]`
5. **Debugging flags (manual one-shot inspection only):**
   - `--pretty`: Pretty-prints JSON output on `stdout` (Python clients must not use `--pretty`).
   - `--log-level <error|warn|info|debug|trace>` (or `SYSDOC_LOG`): Controls `stderr` logging verbosity.

---

## 3. Canonical Envelopes

### Request Envelope
```json
{
  "protocol_version": 1,
  "request_id": "req-001",
  "command": "system.info",
  "arguments": {}
}
```
- `protocol_version` (`u32`, required): Must be `1`.
- `request_id` (`string`, required): Non-empty correlation ID, max 128 Unicode scalar characters.
- `command` (`string`, required): One of the **34 frozen Protocol v1 commands** (`"capabilities"`, `"system.info"`, `"system.processes"`, `"session.shutdown"`, `"guard.status"`, `"audit.verify"`, `"audit.list"`, `"storage.analyze"`, `"storage.preview"`, `"storage.apply"`, `"storage.tree"`, `"startup.list"`, `"startup.preview"`, `"startup.apply"`, `"startup.backups"`, `"hardware.inventory"`, `"hardware.sensors"`, `"hardware.power_state"`, `"network.interfaces"`, `"network.connections"`, `"logs.recent"`, `"tuning.list"`, `"tuning.preview"`, `"tuning.apply"`, `"tuning.backups"`, `"services.list"`, `"tasks.list"`, `"packages.list"`, `"security.posture"`, `"security.rules.verify"`, `"security.scan"`, `"quarantine.list"`, `"quarantine.preview"`, or `"quarantine.apply"`).
- `arguments` (`object`, optional, defaults to `{}`): Command-specific parameters.

### Success Response Envelope
Every Protocol v1 response uses `"status": "success" | "error"` as its canonical status discriminator.
```json
{
  "protocol_version": 1,
  "request_id": "req-001",
  "status": "success",
  "timestamp_epoch_ms": 1796553518000,
  "duration_ms": 208,
  "data": {},
  "error": null
}
```

### Error Response Envelope
```json
{
  "protocol_version": 1,
  "request_id": "req-001",
  "status": "error",
  "timestamp_epoch_ms": 1796553518000,
  "duration_ms": 1,
  "data": null,
  "error": {
    "code": "INVALID_ARGUMENTS",
    "message": "Invalid arguments for command 'system.processes': limit must be between 1 and 1000, got 0",
    "details": {
      "command": "system.processes"
    },
    "retryable": false
  }
}
```
*(When the input is malformed JSON or lacks a valid string `request_id`, `request_id` is `null`.)*

---

## 4. Core System Intelligence Commands (`sysdoc-platform`)

### A. `capabilities`
- **Arguments:** `{}` (no fields permitted)
- **`data` Schema:**
```json
{
  "engine_name": "sysdoc-cli",
  "engine_version": "0.1.0",
  "protocol_version": 1,
  "supported_protocol_versions": [1],
  "platform": {
    "os": "windows",
    "arch": "x86_64",
    "family": "windows"
  },
  "execution_modes": ["oneshot", "serve"],
  "supported_commands": [
    "capabilities",
    "system.info",
    "system.processes",
    "session.shutdown",
    "guard.status",
    "audit.verify",
    "audit.list",
    "storage.analyze",
    "storage.preview",
    "storage.apply",
    "storage.tree",
    "startup.list",
    "startup.preview",
    "startup.apply",
    "startup.backups",
    "hardware.inventory",
    "hardware.sensors",
    "hardware.power_state",
    "network.interfaces",
    "network.connections",
    "logs.recent",
    "tuning.list",
    "tuning.preview",
    "tuning.apply",
    "tuning.backups",
    "services.list",
    "tasks.list",
    "packages.list",
    "security.posture",
    "security.rules.verify",
    "security.scan",
    "quarantine.list",
    "quarantine.preview",
    "quarantine.apply"
  ],
  "feature_flags": {
    "system_info": true,
    "system_processes": true,
    "serve_mode": true,
    "guard_foundation": true,
    "storage_analyze": true,
    "storage_clean": true,
    "audit_chain": true,
    "startup_inspection": true,
    "startup_management": true,
    "hardware_telemetry": true,
    "storage_tree": true,
    "network_visibility": true,
    "logs_inspection": true,
    "user_deny_zones": true,
    "dev_bloat_cleanup": true,
    "tuning_management": true,
    "inventory_inspection": true,
    "security_posture": true,
    "yara_scan": true,
    "quarantine_management": true
  },
  "requires_elevation": false
}
```

### B. `system.info`
- **Arguments:**
  - `sample_cpu_usage` (`bool`, optional, default `true`): Performs a two-snapshot CPU refresh separated by `sysinfo::MINIMUM_CPU_UPDATE_INTERVAL` (~200 ms). When `false`, `cpu.global_usage_percent` is `null` with `availability` note `"not_sampled"`.
- **`data` Schema:**
```json
{
  "os": {
    "name": "Windows",
    "os_version": "10 (19045)",
    "long_os_version": "Windows 10 Pro",
    "kernel_version": "19045",
    "hostname": "WORKSTATION",
    "arch": "x86_64",
    "uptime_seconds": 84210,
    "boot_time_epoch_seconds": 1796469308,
    "environment": {
      "is_wsl": false,
      "is_container": false
    }
  },
  "cpu": {
    "brand": "Intel(R) Core(TM) i5-6300U CPU @ 2.40GHz",
    "vendor_id": "GenuineIntel",
    "physical_core_count": 2,
    "logical_core_count": 4,
    "frequency_mhz": 2496,
    "global_usage_percent": 14.2,
    "load_average": null
  },
  "memory": {
    "total_bytes": 8468254720,
    "available_bytes": 2147483648,
    "used_bytes": 6320771072,
    "usage_percent": 74.64,
    "total_swap_bytes": 10737418240,
    "used_swap_bytes": 1048576000
  },
  "disks": [
    {
      "name": "OS",
      "mount_point": "C:\\",
      "file_system": "NTFS",
      "kind": "ssd",
      "is_removable": false,
      "is_read_only": false,
      "total_bytes": 255000000000,
      "available_bytes": 95000000000,
      "used_bytes": 160000000000,
      "usage_percent": 62.75
    }
  ],
  "availability": [
    {
      "field": "cpu.load_average",
      "reason": "unsupported_on_windows"
    }
  ]
}
```
*(In minimal containers or environments with no visible mounted block devices, `disks` is `[]` and `availability` includes `{"field": "disks", "reason": "none_detected"}`.)*

### C. `system.processes`
- **Arguments:**
  - `limit` (`u32`, optional, default `50`, valid range `1..=1000`)
  - `sort_by` (`string`, optional, default `"memory_desc"`; one of `"memory_desc"`, `"cpu_desc"`, `"pid_asc"`, `"name_asc"`)
  - `name_contains` (`string | null`, optional, default `null`; case-insensitive Unicode substring filter, max 256 Unicode scalar characters)
  - `status` (`string | null`, optional, default `null`; case-insensitive status filter: `"running"`/`"run"`, `"sleeping"`/`"sleep"`/`"disk_sleep"`, `"idle"`, `"stopped"`/`"stop"`/`"suspended"`, `"zombie"`, `"dead"`, `"tracing"`, `"parked"`, `"lock_blocked"`, `"wakekill"`, `"waking"`, `"unknown"`)
  - `min_cpu_percent` (`f32 | null`, optional, default `null`; finite value in `0.0..=100.0`)
  - `min_memory_bytes` (`u64 | null`, optional, default `null`; filters `memory_rss_bytes >= min_memory_bytes`)
  - `sample_cpu_usage` (`bool`, optional, default `true`): When `true`, performs a two-snapshot refresh separated by `sysinfo::MINIMUM_CPU_UPDATE_INTERVAL` (~200 ms) on cold start or reuses the warm `serve` session baseline immediately.
- **Per-process field semantics:**
  - `cpu_usage_percent`: Normalized to **`0.0..=100.0` across all logical cores** (`(raw_sysinfo_cpu / logical_core_count.max(1)).clamp(0.0, 100.0)`), matching the `0.0..=100.0` scale of `cpu.global_usage_percent`. Serialized as `null` when `sample_cpu_usage: false`.
  - `user_id`: OS-native user identifier string — a Windows Security Identifier (SID, e.g., `"S-1-5-21-..."`) on Windows, or a numeric UID string (e.g., `"1000"`) on Linux and macOS. Serialized as `null` when restricted or unavailable.
  - `access_restricted`: `true` when OS security boundaries prevent unprivileged inspection of `exe_path` or `cwd`.
- **`data` Schema:**
```json
{
  "total_process_count": 184,
  "matched_process_count": 42,
  "returned_process_count": 1,
  "processes": [
    {
      "pid": 4120,
      "parent_pid": 1024,
      "name": "python.exe",
      "status": "run",
      "cpu_usage_percent": 1.5,
      "memory_rss_bytes": 48234496,
      "memory_virtual_bytes": 134217728,
      "run_time_seconds": 320,
      "start_time_epoch_seconds": 1796553198,
      "exe_path": "C:\\Python313\\python.exe",
      "cwd": "C:\\Users\\hi\\Desktop\\SysDoc",
      "user_id": "S-1-5-21-...",
      "disk_read_bytes": 1048576,
      "disk_written_bytes": 4096,
      "access_restricted": false
    }
  ],
  "availability": []
}
```

---

## 5. Documented Exit Codes

Defined identically in `crates/sysdoc-protocol/src/exit_codes.rs` and `python/sysdoc/engine_client.py`:

| Exit Code | Constant | Protocol Error Code(s) | Meaning |
| :---: | :--- | :--- | :--- |
| `0` | `OK` | *(none)* | Command succeeded (`status == "success"`). |
| `2` | `INVALID_CLI_USAGE` | `INVALID_CLI_ARGS` | Invalid CLI flags, conflicting options, or interactive TTY invocation without input. |
| `3` | `PROTOCOL_PARSE_ERROR` | `PAYLOAD_TOO_LARGE`, `MALFORMED_JSON`, `INVALID_REQUEST` | Input exceeds 1 MiB, is not valid UTF-8 JSON, or is missing required envelope fields. |
| `4` | `UNSUPPORTED_VERSION` | `UNSUPPORTED_PROTOCOL_VERSION` | `protocol_version` is not `1`. |
| `5` | `UNKNOWN_COMMAND` | `UNKNOWN_COMMAND` | `command` is not a recognized Protocol v1 command. |
| `6` | `INVALID_ARGUMENTS` | `INVALID_ARGUMENTS` | Command `arguments` violate type, unknown-field, or range constraints. |
| `7` | `EXECUTION_ERROR` | `PROVIDER_ERROR`, `INTERNAL_ERROR`, `UNSUPPORTED_FEATURE` | Runtime inspection failure inside the platform provider, I/O transport error, or invoking `security.rules.verify` / `security.scan` when `sysdoc-cli` was compiled with `--no-default-features` (`yara_scan: false`). |
| `8` | `POLICY_DENIED` | `LOCK_MODE_BLOCKED`, `POLICY_DENIED`, `DENY_ZONE_VIOLATION`, `UNSAFE_TARGET`, `CONFIRMATION_REQUIRED` | Guard blocked operation due to lock mode, non-user/read-only startup scope, deny-zone boundary, symlink/reparse target, TOCTOU/backup integrity failure, or missing confirmation. |
| `9` | `TOKEN_INVALID` | `TOKEN_MALFORMED`, `TOKEN_SIGNATURE_INVALID`, `TOKEN_EXPIRED`, `TOKEN_REPLAYED`, `MANIFEST_MISMATCH` | Approval token failed structure, constant-time HMAC-SHA256, TTL, single-use replay, or manifest digest verification. |
| `10` | `AUDIT_ERROR` | `AUDIT_CHAIN_CORRUPTED`, `AUDIT_WRITE_FAILED` | Hash-chained JSONL audit log failed integrity verification or atomic append. |

---

## 6. Security Guard, Audit & Safe Storage Maintenance Commands (`sysdoc-guard` & `sysdoc-platform`)

### A. `guard.status`
- **Arguments:** `{}` (`deny_unknown_fields`)
- **Returns:** `lock_mode` (`"locked" | "standard" | "elevated_maintenance"`), `lock_mode_source` (`"env" | "config_file" | "default" | "invalid_config_fail_closed"`), `config_valid`, `config_error`, `mutations_permitted`, `custom_clean_roots_active`, `custom_clean_roots_error`, `data_dir`, `keystore`, `audit_log`, `deny_zones`, `allowlisted_clean_roots`, and monotonic user deny-zone status fields (`user_deny_zones`, `user_deny_zones_file`, `user_deny_zones_status`: `"none" | "loaded" | "error"`, `user_deny_zones_error`).
- **Monotonic User-Defined Deny Zones (`<guard_dir>/deny_zones.toml` & `SYSDOC_USER_DENY_ZONES`):** Appended strictly on top of the immutable embedded `DenyZonePolicy` floor (can never weaken or remove built-in rules). Rejects symlinks/NTFS reparse points, files `> 64 KiB`, unknown keys, relative paths, and `..` traversal; invalid configuration sets `user_deny_zones_status: "error"`, `mutations_permitted: false`, and fails closed with `POLICY_DENIED` (exit `8`) on every mutating command (`storage.{preview,apply}`, `startup.{preview,apply}`, `tuning.{preview,apply}`).

### B. `audit.verify`
- **Arguments:** `{}` (`deny_unknown_fields`)
- **Returns:** `{ audit_path, file_exists, valid, entries_checked, last_sequence, last_hash, first_invalid_sequence, failure_reason }`.
- Fresh installs without `audit.jsonl` return `valid: true, file_exists: false, entries_checked: 0` (exit `0`). Existing empty/truncated `audit.jsonl` returns `valid: false, first_invalid_sequence: 0`.

### C. `audit.list`
- **Arguments:** `{ "limit"?: 1..=200 (default 50) }` (`deny_unknown_fields`)
- **Returns:** `{ audit_path, total_entries, returned_entries, entries }` (newest first). Each entry includes `schema_version: 1`, `sequence`, `entry_id`, `timestamp_epoch_ms`, `request_id`, `operation`, `lock_mode`, `custom_clean_roots_active`, `token_id`, `manifest_sha256`, `targets_attempted`, `targets_deleted`, `targets_skipped`, `bytes_reclaimed`, `status` (`"applied" | "partial" | "denied" | "failed"`), `prev_hash` (`"GENESIS"` for `0`), and `entry_hash` (SHA-256 hex of deterministic fixed-field preimage).

### D. `storage.analyze`
- **Arguments:** `{ "path"?: string, "profile"?: "dev-node" | "dev-rust" | "dev-python" | "dev-caches" | "dev-all", "max_depth"?: 1..=32 (default 4), "top_n"?: 1..=200 (default 20), "max_entries"?: 100..=500000 (default 200000) }` (`deny_unknown_fields`)
- **Behavior:** Read-only bounded traversal (`follow_links(false)`). Never mutates files. Returns `root_path`, `total_bytes`, `total_files`, `total_directories`, `total_symlinks_skipped`, `permission_denied_count`, `other_error_count`, `truncated`, `truncation_reasons`, `largest_directories`, `largest_files`, and (when `profile` is specified) `profile` + `matched_artifacts[]` (`{ path, category, artifact_kind, verification_marker, size_bytes, file_count }`). Passing `path` alongside `profile: "dev-caches"` is rejected with `INVALID_ARGUMENTS` (exit `6`).

### E. `storage.preview`
- **Arguments:** `{ "categories"?: ["user_temp" | "user_cache"], "profile"?: "dev-node" | "dev-rust" | "dev-python" | "dev-caches" | "dev-all", "root_path"?: string, "min_age_seconds"?: 0..=31536000 (default 3600), "max_candidates"?: 1..=100000 (default 5000), "ttl_seconds"?: 1..=900 (default 300) }` (`deny_unknown_fields`)
- **Behavior:** Never mutates files. Discovers eligible regular files and empty subdirectories inside allowlisted roots (`SYSDOC_CUSTOM_CLEAN_ROOTS` replaces OS defaults when set) or marker-verified developer bloat artifacts under `profile` (`dev-rust` requires a sibling regular-file `Cargo.toml`; `dev-python` requires an inner regular-file `pyvenv.cfg` for `.venv`/`venv`; `dev-caches` forbids `root_path` and scans allowlisted user dev-cache roots only; `.git` is never entered). Persists canonical sorted `CleanupManifest` (binding `profile` and `workspace_root`) and returns signed token `sd2.<claims_hex>.<hmac_sha256_hex>` alongside `token_id`, `manifest_sha256`, `issued_at_epoch_ms`, `expires_at_epoch_ms`, `custom_clean_roots_active`, `candidates[]`, `skipped` counters, and optional `profile` / `workspace_root` / `matched_artifacts[]`.

### F. `storage.apply`
- **Arguments:** `{ "approval_token": string, "manifest_sha256": string, "confirm": bool, "targets"?: ManifestTarget[] }` (`deny_unknown_fields`)
- **Behavior:** Fails closed unless `confirm == true`, lock mode permits mutations, existing audit chain passes verification, constant-time HMAC-SHA256 verification succeeds, token is unexpired, manifest SHA-256 matches, all targets pass `DenyZonePolicy`, and kernel-atomic `create_new(true)` replay marker `<guard_dir>/consumed/<token_id>.used` succeeds. Performs component-wise pre-delete symlink/reparse & `size_bytes`/`modified_epoch_ms` TOCTOU re-validation, deletes regular files first and empty directories deepest-first (never `remove_dir_all`), post-verifies deletion, and appends a file-locked (`std::fs::File::lock`) hash-chained audit record.

---

## 7. Warm Session Control & User-Scoped Startup Management Commands (`sysdoc-cli serve`, `sysdoc-platform` & `sysdoc-guard`)

### A. `session.shutdown`
- **Arguments:** `{}` (`deny_unknown_fields`)
- **Returns:** `{ "shutting_down": true }` and terminates the active `sysdoc-cli serve` session cleanly with exit code `0`.

### B. `startup.list`
- **Arguments:** `{ "scope"?: "user" | "system" | "all", "state"?: "enabled" | "disabled" | "unknown" | "all", "modifiable_only"?: bool }` (`deny_unknown_fields`)
- **Returns:** `{ sandbox_active, total_count, returned_count, modifiable_count, entries: StartupEntry[], availability_notes: AvailabilityNote[] }`.
- Every `StartupEntry` exposes `entry_id` (`st-<16_hex>`), `name`, `scope` (`"user" | "system"`), `kind`, `state` (`"enabled" | "disabled" | "unknown"`), `command`, `location`, `modifiable`, `unmodifiable_reason` (e.g. `"system_scoped_read_only"`, `"symlink_target_read_only"`, `"systemd_unit_read_only"`, `"scheduled_task_read_only"`), `source_description`, `effect_summary`, and `content_sha256`.

### C. `startup.preview`
- **Arguments:** `{ "action": "disable" | "enable" | "restore", "entry_id"?: string, "backup_id"?: string, "ttl_seconds"?: 1..=900 (default 300) }` (`deny_unknown_fields`)
- **Behavior:** Read-only. Rejects `StartupScope::System`, `modifiable == false`, symlink/reparse targets, or corrupted backups fail-closed with `POLICY_DENIED` (exit `8`) **without** minting a token. Mints `sd2.<claims_hex>.<hmac_sha256_hex>` bound to canonical `StartupMutationManifest` SHA-256 and reports `lock_mode_allows_apply` (`true` only when `lock_mode == "elevated_maintenance"`).

### D. `startup.apply`
- **Arguments:** `{ "approval_token": string, "manifest_sha256": string, "confirm"?: bool (default true) }` (`deny_unknown_fields`)
- **Behavior:** Requires `LockMode::ElevatedMaintenance` (`Locked` and `Standard` fail closed with `LOCK_MODE_BLOCKED`, exit `8`), verifies `audit.jsonl` integrity chain before mutating (exit `10`), verifies constant-time `sd2.` HMAC-SHA256 + TTL + single-use replay marker (exit `9`), re-verifies TOCTOU `content_sha256` and symlink/deny-zone safety, writes and reads back an HMAC-SHA256 + SHA-256 authenticated backup snapshot under `<guard_dir>/backups/startup/<backup_id>.json` (`BackupReceipt`) **before** any OS edit (or verifies `VerifiedBackupSnapshot` and writes verbatim raw bytes on `restore`), post-verifies resulting state, and appends a hash-chained `audit.jsonl` record binding `target_id` and `backup_id`.

### E. `startup.backups`
- **Arguments:** `{ "limit"?: 1..=200 (default 50), "entry_id"?: string }` (`deny_unknown_fields`)
- **Returns:** `{ backups_dir, total_backups, returned_backups, backups }` (newest first), verifying both `snapshot_hmac_sha256` and `payload_sha256` on each snapshot (`checksum_valid: bool`, `corrupt_reason: string | null`).

---

## 8. Read-Only Hardware Telemetry, Disk Space Explorer & Network Visibility Commands (`sysdoc-platform`)

All `sysdoc-platform` hardware telemetry, `storage.tree` explorer, and network visibility commands are **100% read-only and unprivileged** (zero ring-0 drivers, zero OS mutations).

### A. `hardware.inventory`
- **Arguments:** `{}` (`deny_unknown_fields`)
- **Returns:** `{ cpu, memory, board, gpus: HardwareGpuEntry[], storage_devices: HardwareStorageDeviceEntry[], availability_notes: AvailabilityNote[] }`.
  - `cpu`: `{ brand, vendor_id, arch, physical_core_count, logical_core_count, base_frequency_mhz }`.
  - `memory`: `{ total_bytes, total_swap_bytes, populated_slots, total_slots, memory_type, speed_mts }` (SMBIOS DIMM slot details serialize as `null` + `AvailabilityNote` when elevation is required).
  - `board`: `{ system_vendor, product_name, product_version, board_vendor, board_name, board_version, bios_version }`.
  - `gpus[]`: `{ name, vendor, pci_address, vram_bytes, driver_version }` (unified memory or headless VMs emit `null` / `[]` + `AvailabilityNote`).
  - `storage_devices[]`: `{ name, mount_point, model, kind, file_system, capacity_bytes, available_bytes, is_removable, is_read_only }`.

### B. `hardware.sensors`
- **Arguments:** `{}` (`deny_unknown_fields`)
- **Returns:** `{ readings: SensorReading[], availability_notes: AvailabilityNote[] }`.
  - Each `SensorReading` contains `{ label, category ("temperature" | "fan"), temperature_celsius, max_celsius, critical_celsius, rpm, source }`.
  - Never loads ring-0 kernel drivers; headless VMs or unprivileged Windows hosts without user-space WMI thermal zones return `readings: []` with an explicit `AvailabilityNote`.

### C. `hardware.power_state`
- **Arguments:** `{}` (`deny_unknown_fields`)
- **Returns:** `{ power_source ("ac" | "battery" | "unknown"), active_power_plan, batteries: BatteryHealthEntry[], recent_wake_events: WakeEventEntry[], availability_notes: AvailabilityNote[] }`.
  - Each `BatteryHealthEntry` exposes `{ name, vendor, model, state, charge_percent, design_capacity_mwh, full_charge_capacity_mwh, current_energy_mwh, wear_percent, cycle_count, time_to_empty_seconds, time_to_full_seconds }`.
  - Desktops and headless CI VMs return `batteries: []` accompanied by an explicit `AvailabilityNote`.

### D. `storage.tree`
- **Arguments:** `{ "path"?: string, "max_depth"?: 1..=16 (default 4), "top_dirs"?: 1..=200 (default 20), "top_files"?: 1..=200 (default 20), "max_entries"?: 100..=500000 (default 200000), "find_duplicates"?: bool (default false), "min_duplicate_bytes"?: >= 1 (default 1048576), "max_duplicate_groups"?: 1..=200 (default 50) }` (`deny_unknown_fields`)
- **Behavior:** Strictly read-only bounded walk (`follow_links(false)`). Rejects symlink or NTFS junction root targets (`INVALID_ARGUMENTS`, exit `6`) while allowing OS ancestor symlinks (e.g., macOS `/var -> /private/var`), skips internal symlinks/reparse points (`skipped_symlinks`), tolerates `PermissionDenied` (`skipped_permission_denied`), and sets `truncated: true` with `"max_depth_reached"` or `"max_entries_reached"` (`max_entries_reached: true`) when bounded.
- **Opt-In 3-Stage Duplicate Pipeline (`find_duplicates: true`):** Groups regular files `>= min_duplicate_bytes` by exact byte size -> computes partial `4 KiB` head + `4 KiB` tail SHA-256 -> computes full streaming `64 KiB` SHA-256 (bounded by a `2 GiB` total I/O budget) -> returns `duplicate_groups[]` (`{ sha256, file_size_bytes, reclaimable_bytes, paths }`) and `total_duplicate_reclaimable_bytes`.

### E. `network.interfaces`
- **Arguments:** `{}` (`deny_unknown_fields`)
- **Returns:** `{ interfaces: NetworkInterfaceEntry[], dns_servers: string[], default_gateway: string | null, warm_throughput_sampled: bool, availability_notes: AvailabilityNote[] }`.
  - Cold `oneshot` calls (and the first baseline poll in `sysdoc-cli serve`) return `warm_throughput_sampled: false`, `rx_bytes_per_sec: null`, `tx_bytes_per_sec: null`, and `AvailabilityNote` `"throughput_requires_warm_session"`.
  - Subsequent warm polls in `sysdoc-cli serve` compute live `rx_bytes_per_sec` / `tx_bytes_per_sec` deltas from `WarmTelemetrySession`.

### F. `network.connections`
- **Arguments:** `{ "protocol"?: "tcp" | "udp" | "all", "listening_only"?: bool (default false), "port"?: 1..=65535, "pid"?: u32, "limit"?: 1..=2000 (default 100) }` (`deny_unknown_fields`)
- **Semantics:** Unprivileged active TCP/UDP sockets and listeners (`{ protocol, ip_version, local_addr, local_port, remote_addr, remote_port, state, pid, process_name }`).
  - Cross-OS `listening_only: true` matches TCP sockets with `state == "listen"` and unbound UDP sockets with `remote_port == null`.
  - Restricted foreign/kernel sockets emit `pid: null, process_name: null` with an `AvailabilityNote` rather than requiring elevation.

### G. `logs.recent`
- **Arguments:** `{ "limit"?: 1..=500 (default 50), "since_hours"?: 1..=720 (default 24), "severity"?: "critical" | "error" | "warning" | "all" (default "error"), "include_crash_dumps"?: bool (default true) }` (`deny_unknown_fields`)
- **Returns:** `{ sandbox_active, since_hours, cutoff_epoch_ms, severity_filter, include_crash_dumps, total_matched_count, returned_count, events: LogEventEntry[], availability_notes: AvailabilityNote[] }`.
  - Each `LogEventEntry` exposes `{ timestamp_epoch_ms, timestamp_iso, severity ("critical" | "error" | "warning" | "info"), source, event_id, category ("os_error" | "boot_warning" | "crash_dump"), summary, details, artifact_path }`.
  - `severity` threshold semantics: `"critical"` matches `"critical"` only; `"error"` matches `"critical"` + `"error"`; `"warning"` matches `"critical"` + `"error"` + `"warning"`; `"all"` matches all severities.
  - Strictly read-only and unprivileged: inspects Windows Event Log (`System` & `Application` via fixed `%SystemRoot%\System32\wevtutil.exe`) + `%LOCALAPPDATA%\CrashDumps` metadata, Linux `journalctl -o json --since @<epoch>` + accessible crash dump metadata, and macOS `DiagnosticReports` `.ips`/`.crash` headers (reading at most a `64 KiB` prefix for text/JSON reports and zero payload bytes for binary `.dmp`/`.core` crash dumps).

---

## 9. Guarded Reversible Tuning Commands (`sysdoc-guard` & `sysdoc-platform`)

### A. `tuning.list`
- **Arguments:** `{}` (`deny_unknown_fields`)
- **Returns:** `{ sandbox_active, lock_mode, lock_mode_allows_apply, total_count, modifiable_count, levers: TuningLeverEntry[], availability_notes: AvailabilityNote[] }`.
- Each `TuningLeverEntry` exposes `{ lever_id ("power.active_plan"), kind ("power_plan"), backend ("windows_powercfg" | "linux_powerprofilesctl" | "macos_pmset_readonly" | "sandbox"), title, current_value_id, current_label, options: [{ value_id, label, is_active }], modifiable, unmodifiable_reason, requires_lock_mode ("elevated_maintenance"), state_sha256 }`.

### B. `tuning.preview`
- **Arguments:** `{ "action": "apply" | "restore", "lever_id"?: string, "target_value_id"?: string, "backup_id"?: string, "ttl_seconds"?: 10..=3600 (default 300) }` (`deny_unknown_fields`)
- **Behavior:** Read-only. Rejects `modifiable == false` levers, unknown/unsafe option IDs, invalid `deny_zones.toml`, or tampered/corrupted backups (`snapshot_hmac_sha256` + `payload_sha256` verified on `restore`) fail-closed with `POLICY_DENIED` (exit `8`). Mints single-use `sd2.` HMAC-SHA256 token bound to canonical `TuningMutationManifest` SHA-256.

### C. `tuning.apply`
- **Arguments:** `{ "approval_token": string, "manifest_sha256": string, "confirm"?: bool (default true) }` (`deny_unknown_fields`)
- **Behavior:** Requires `LockMode::ElevatedMaintenance` (`Locked` and `Standard` fail closed with `LOCK_MODE_BLOCKED`, exit `8`), verifies `audit.jsonl` integrity chain before creating backups or mutating state (exit `10`), verifies constant-time `sd2.` HMAC-SHA256 + TTL + single-use replay marker (exit `9`), re-verifies TOCTOU `state_sha256`, writes and verifies an HMAC-SHA256 + SHA-256 prior-state backup snapshot under `<guard_dir>/backups/tuning/<backup_id>.json` (`TuningBackupReceipt`) before mutating (or consumes `VerifiedTuningBackupSnapshot` on `restore`), post-verifies the active OS/sandbox power scheme, and appends a hash-chained `audit.jsonl` record binding `target_id` and `backup_id`.

### D. `tuning.backups`
- **Arguments:** `{ "limit"?: 1..=200 (default 50), "lever_id"?: string }` (`deny_unknown_fields`)
- **Returns:** `{ backups_dir, total_backups, returned_backups, backups }` (newest first), verifying both `snapshot_hmac_sha256` and `payload_sha256` on every snapshot (`checksum_valid: bool`, `corrupt_reason: string | null`).

---

## 10. Cross-OS Read-Only Inventory Commands (`sysdoc-platform`)

All inventory commands are 100% read-only and unprivileged, and honor `SYSDOC_CUSTOM_INVENTORY_DIR` (`services.json`, `tasks.json`, `packages.json`) for deterministic cross-OS verification.

### A. `services.list`
- **Arguments:** `{ "scope"?: "user" | "system" | "all", "state"?: "running" | "stopped" | "disabled" | "unknown" | "all", "start_mode"?: "auto" | "manual" | "disabled" | "static" | "unknown" | "all", "name_contains"?: string (max 256 chars), "limit"?: 1..=2000 (default 200) }` (`deny_unknown_fields`)
- **Returns:** `{ sandbox_active, total_count, matched_count, returned_count, services: ServiceEntry[], availability_notes: AvailabilityNote[] }`.
- Each `ServiceEntry` exposes `{ service_id ("svc-<16_hex>"), name, display_name, scope, state, start_mode, binary_path, raw_command, account, pid, source }`.

### B. `tasks.list`
- **Arguments:** `{ "scope"?: "user" | "system" | "all", "state"?: "enabled" | "disabled" | "running" | "unknown" | "all", "name_contains"?: string (max 256 chars), "limit"?: 1..=2000 (default 200) }` (`deny_unknown_fields`)
- **Returns:** `{ sandbox_active, total_count, matched_count, returned_count, tasks: ScheduledTaskEntry[], availability_notes: AvailabilityNote[] }`.
- Each `ScheduledTaskEntry` exposes `{ task_id ("tsk-<16_hex>"), name, scope, state, schedule_summary, command, target_binary_path, location, run_as, source }`.

### C. `packages.list`
- **Arguments:** `{ "source"?: "windows_registry" | "dpkg" | "rpm" | "flatpak" | "macos_applications" | "homebrew" | "sandbox" | "all", "name_contains"?: string (max 256 chars), "limit"?: 1..=5000 (default 500) }` (`deny_unknown_fields`)
- **Returns:** `{ sandbox_active, total_count, matched_count, returned_count, packages: InstalledPackageEntry[], availability_notes: AvailabilityNote[] }`.
- Each `InstalledPackageEntry` exposes `{ package_id ("pkg-<16_hex>"), name, version, publisher, architecture, source, scope, install_location, install_date }`.

---

## 11. Security Posture & Offline YARA-X / IOC Scanning Commands (`sysdoc-platform` & `sysdoc-scanner`)

### A. `security.posture`
- **Arguments:** `{ "include_hygiene"?: bool (default true) }` (`deny_unknown_fields`)
- **Returns:** `{ sandbox_active, antivirus, mac_enforcement, disk_encryption, firewall, reboot_pending, hygiene_summary, hygiene_candidates: HygieneCandidateEntry[], availability_notes: AvailabilityNote[] }`.
  - `antivirus`: `{ provider, installed, realtime_protection_enabled, tamper_protection_enabled, engine_version, signature_version, signatures_updated_epoch_ms, signature_age_hours }` (returns `installed: null` + `"clamav_not_installed"` note on Linux without ClamAV — never scareware).
  - `mac_enforcement`: `{ framework, mode, sip_enabled, gatekeeper_enabled }`.
  - `disk_encryption`: `{ provider, status ("enabled" | "disabled" | "unknown"), protected_volumes }`.
  - `firewall`: `{ provider, status ("enabled" | "disabled" | "unknown"), profiles }`.
  - `reboot_pending`: `{ reboot_required, reasons }`.
  - `hygiene_candidates[]`: `{ candidate_id ("hyg-<16_hex>"), origin_kind ("startup_entry" | "scheduled_task"), origin_id, origin_name, target_path, anomalies ("runs_from_temp" | "runs_from_downloads" | "dangling_target_path" | "symlink_or_reparse_binary" | "world_writable_binary"), target_exists, is_symlink_or_reparse, is_world_writable }`.

### B. `security.rules.verify`
- **Arguments:** `{ "rules_dir"?: string }` (`deny_unknown_fields`; defaults to `<guard_dir>/rules` and accepts **either a rules directory OR a standalone `.yar`/`.yara` regular file** validated via `PathSafetyProbe`).
- **Returns:** `{ rules_dir, directory_exists, target_kind ("directory" | "single_file" | "missing"), valid, yara_x_version ("1.25.0"), rule_files_checked, rules_loaded, ioc_hashes_loaded, allowlist_hashes_loaded, rule_pack_sha256, compile_errors, availability_notes }`.
- `rule_pack_sha256` is computed deterministically over sorted pack files as `SHA256(<posix_rel_path>\0<byte_length_ascii>\0<raw_file_bytes>...)` (using `<basename>` when `rules_dir` points to a single `.yar`/`.yara` file). When `rules_loaded == 0 && ioc_hashes_loaded == 0`, emits `AvailabilityNote` `"no_rules_configured"`.

### C. `security.scan`
- **Arguments:** `{ "scope": "startup_targets" | "user_downloads" | "hygiene_candidates" | "explicit_paths", "paths"?: string[] (required for explicit_paths; accepts regular files and/or directories), "rules_dir"?: string (directory or standalone .yar/.yara file), "max_files"?: 1..=50000 (default 2500), "max_file_bytes"?: 1024..=268435456 (default 33554432), "per_file_timeout_ms"?: 100..=30000 (default 2000) }` (`deny_unknown_fields`)
- **Behavior:** 100% read-only, 100% offline bounded scan (`follow_links(false)` + `PathSafetyProbe` symlink/NTFS reparse rejection). Reuses `WarmRuleCache` in `sysdoc-cli serve` when `rule_pack_sha256` matches (`warm_cache_hit: true`), suppresses SHA-256 digests listed in `allowlist_sha256.txt` (`files_allowlisted`), matches `hashes.txt` (`<64-hex> [label]`) and compiled `yara-x` rules, and **never** includes raw matched file bytes in stdout JSON (`MatchedYaraRule` exposes `identifier`, `namespace`, `tags`, `match_count`, and bounded `match_offsets` only).
- **Returns:** `{ scope, rules_dir, rule_pack_sha256, rules_loaded, ioc_hashes_loaded, allowlist_hashes_loaded, warm_cache_hit, scan_status ("completed" | "no_rules_configured"), files_discovered, files_scanned, files_allowlisted, files_skipped_oversized, files_skipped_symlink, files_skipped_permission_denied, files_timed_out, truncated, total_bytes_scanned, finding_count, findings: ScanFinding[], availability_notes }`.

---

## 12. Guarded `.sdq` Quarantine Vault Commands (`sysdoc-guard` & `sysdoc-platform`)

### A. `quarantine.list`
- **Arguments:** `{ "limit"?: 1..=500 (default 50) }` (`deny_unknown_fields`)
- **Returns:** `{ quarantine_dir, total_items, returned_items, items: QuarantineVaultItem[] }` (newest first), verifying `hmac_valid` and `payload_valid` on every `<quarantine_id>.sdq` container without exposing neutralized payload bytes.

### B. `quarantine.preview`
- **Arguments:** `{ "action": "quarantine" | "restore" | "purge", "path"?: string, "finding_id"?: string, "expected_sha256"?: string, "quarantine_id"?: string, "ttl_seconds"?: 1..=3600 (default 300) }` (`deny_unknown_fields`)
- **Behavior:** Read-only. Enforces `DenyZonePolicy::validate_quarantine_target` (rejecting symlinks/reparse points, directories, system roots, `$HOME`, `<guard_dir>`, Keychains/Credentials, `PROTECTED_PATH_SEGMENTS`, `Documents`/`Desktop`/`Pictures`/`Music`/`Videos`, and user-defined `deny_zones.toml` / `SYSDOC_USER_DENY_ZONES`, while permitting single regular files inside `~/Downloads`), verifies `.sdq` HMAC + payload SHA-256 and non-collision on `restore`, and mints a single-use `sd2.` HMAC-SHA256 token bound to `QuarantineMutationManifest`.

### C. `quarantine.apply`
- **Arguments:** `{ "approval_token": string, "manifest_sha256": string, "confirm"?: bool (default true) }` (`deny_unknown_fields`)
- **Behavior:** Requires `LockMode::ElevatedMaintenance` (`Locked` and `Standard` fail closed with `LOCK_MODE_BLOCKED`, exit `8`), verifies `audit.jsonl` integrity chain before mutating (exit `10`), verifies constant-time `sd2.` HMAC-SHA256 + TTL + single-use replay marker (exit `9`), and consumes a move-only `VerifiedExecutionToken`:
  - **`quarantine`:** Re-verifies non-symlink target + TOCTOU `content_sha256`, writes `<guard_dir>/quarantine/<quarantine_id>.sdq` (`SDQVLT01` magic + HMAC-SHA256 header + per-32-byte-block SHA-256-CTR neutralized payload, `0600` mode on Unix), reads back and verifies `.sdq` integrity **before** calling `fs::remove_file`, immediately deletes the new `.sdq` container if unlinking the source file fails (zero split-brain duplicates), and appends `audit.jsonl`.
  - **`restore`:** Verifies `.sdq` HMAC + payload SHA-256, refuses to overwrite any existing destination file (using kernel-atomic `fs::hard_link` placement), verifies restored SHA-256 before unlinking `.sdq`, and appends `audit.jsonl`.
  - **`purge`:** Verifies `.sdq` HMAC, permanently deletes `<quarantine_id>.sdq`, post-verifies removal, and appends `audit.jsonl`.

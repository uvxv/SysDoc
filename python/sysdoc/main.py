"""CLI entrypoint for `sysdoc` (`EngineClient`, `SessionEngineClient` & `sysdoc.projects`)."""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time
from collections.abc import Sequence

from sysdoc import get_package_version
from sysdoc.baseline import (
    BaselineError,
    BaselineIntegrityError,
    capture_baseline,
    diff_baseline,
)
from sysdoc.bundle import (
    BundleError,
    export_support_bundle,
    verify_support_bundle,
)
from sysdoc.diagnostics import (
    DEFAULT_MAX_STARTING_CPU_DELTA_PERCENT,
    DEFAULT_MAX_STARTING_TEMP_DELTA_CELSIUS,
    DiagnosticsError,
    DiagnosticsValidationError,
    analyze_trace_file,
    compare_trace_files,
    record_workload_trace,
)
from sysdoc.engine_client import (
    EngineAuditError,
    EngineBinaryNotFoundError,
    EngineClient,
    EngineIntegrityError,
    EnginePinConfigError,
    EnginePolicyDeniedError,
    EngineTokenInvalidError,
    ExitCode,
    SessionEngineClient,
    SysDocEngineError,
    resolve_engine_binary,
)
from sysdoc.engine_integrity import (
    cli_engine_sha256_scope,
    verify_engine_binary,
)
from sysdoc.formatters import (
    format_audit_list,
    format_audit_verify,
    format_baseline_capture_receipt,
    format_baseline_diff,
    format_bloat_profiles,
    format_bundle_export_receipt,
    format_bundle_verify_report,
    format_bytes,
    format_capabilities,
    format_diag_analysis,
    format_diag_compare,
    format_diag_record_receipt,
    format_engine_verify,
    format_env_check,
    format_guard_deny_zones,
    format_guard_status,
    format_hardware_inventory,
    format_hardware_power_state,
    format_hardware_sensors,
    format_logs_recent,
    format_monitor_tick,
    format_network_connections,
    format_network_interfaces,
    format_packages_list,
    format_policy_check,
    format_profile_detail,
    format_profiles_list,
    format_project_create,
    format_quarantine_apply,
    format_quarantine_list,
    format_quarantine_preview,
    format_report_write_receipt,
    format_rules_status,
    format_rules_update,
    format_rules_verify,
    format_schedule_report,
    format_security_posture,
    format_security_scan,
    format_services_list,
    format_startup_apply,
    format_startup_backups,
    format_startup_list,
    format_startup_preview,
    format_startup_set_apply,
    format_startup_set_preview,
    format_startup_set_restore,
    format_storage_analyze,
    format_storage_apply,
    format_storage_preview,
    format_storage_tree,
    format_system_info,
    format_system_processes,
    format_tasks_list,
    format_tuning_apply,
    format_tuning_backups,
    format_tuning_list,
    format_tuning_preview,
)
from sysdoc.fs_output import ArtifactOutputError
from sysdoc.guard_config import (
    GuardConfigError,
    GuardConfigValidationError,
    add_user_deny_zone,
    list_user_deny_zones,
    remove_user_deny_zone,
)
from sysdoc.gui.shortcuts import ShortcutError
from sysdoc.policy import (
    PolicyValidationError,
    evaluate_policy_file,
)
from sysdoc.projects import (
    SUPPORTED_STACKS,
    ProjectError,
    ProjectValidationError,
    check_environment,
    list_builtin_profiles,
    resolve_profile,
    scaffold_project,
)
from sysdoc.protocol import SystemInfoData, SystemProcessesData
from sysdoc.reports import (
    ReportError,
    collect_health_report_data,
    render_health_report_markdown,
    write_health_report_file,
)
from sysdoc.schedule import (
    ALLOWED_INTERVALS,
    ALLOWED_SCHEDULE_PRESETS,
    ScheduleError,
    get_schedule_status,
    install_schedule,
    preview_schedule,
    remove_schedule,
)
from sysdoc.security import (
    DEFAULT_RULES_REPO,
    RulesLifecycleError,
    execute_security_scan,
    get_managed_rules_status,
    update_managed_rules,
    verify_rules_pack,
)
from sysdoc.tuning import (
    TuningSetError,
    TuningSetValidationError,
    apply_startup_set,
    load_and_verify_startup_set_receipt,
    preview_startup_set,
    restore_startup_set,
)

BLOAT_PROFILE_NAMES = ("dev-node", "dev-rust", "dev-python", "dev-caches", "dev-all")

BUILTIN_BLOAT_PROFILES: tuple[dict[str, object], ...] = (
    {
        "name": "dev-node",
        "requires_workspace_root": True,
        "description": (
            "Reproducible Node.js dependency directories (`node_modules`; skips nested "
            "`node_modules` inside matched roots to avoid double-counting)."
        ),
        "verification_rule": "Directory named `node_modules` outside `.git` and deny zones.",
    },
    {
        "name": "dev-rust",
        "requires_workspace_root": True,
        "description": "Reproducible Rust Cargo build output directories (`target/`).",
        "verification_rule": "Strictly requires a sibling regular-file `Cargo.toml` in parent dir.",
    },
    {
        "name": "dev-python",
        "requires_workspace_root": True,
        "description": (
            "Reproducible Python virtual environments (`.venv`, `venv`) and tool/bytecode "
            "caches (`__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`)."
        ),
        "verification_rule": (
            "Virtualenvs strictly require an inner regular-file `pyvenv.cfg`; caches match exact "
            "directory names outside `.git` and deny zones."
        ),
    },
    {
        "name": "dev-caches",
        "requires_workspace_root": False,
        "description": (
            "Allowlisted user-scoped package manager and tool caches (npm, pip, Cargo "
            "registry/git, Ruff, pytest, mypy)."
        ),
        "verification_rule": (
            "Scans allowlisted OS user cache directories (or `SYSDOC_CUSTOM_CLEAN_ROOTS`) only; "
            "`root_path` is forbidden."
        ),
    },
    {
        "name": "dev-all",
        "requires_workspace_root": True,
        "description": "Workspace-scoped union of `dev-node`, `dev-rust`, and `dev-python`.",
        "verification_rule": "Enforces all marker checks of `dev-node`, `dev-rust`, `dev-python`.",
    },
)

POWER_ACTIVE_PLAN_LEVER_ID = "power.active_plan"

SORT_ALIASES = {
    "memory": "memory_desc",
    "cpu": "cpu_desc",
    "pid": "pid_asc",
    "name": "name_asc",
}


TOP_LEVEL_HELP_EPILOG = """\
Command Groups:
  Monitor & Hardware:
    system        System summary, running processes, and live monitor
    hardware      CPU, RAM, GPU, storage, temperature sensors, and battery/power
    network       Network interfaces, addresses, and active TCP/UDP connections
    logs          Recent OS critical/error events and user crash dump timeline

  Storage & Safe Cleanup:
    storage       Disk space analyzer, duplicate file finder, temp & dev-bloat cleanup

  Startup, Tuning & Inventory:
    startup       Inspect and reversibly toggle user-scoped startup apps
    tuning        Reversible OS power plans and batch user startup sets
    inventory     Read-only OS services, scheduled tasks, and installed packages

  Security, Quarantine & Governance:
    security      OS defense posture, YARA-X rules packs, and offline threat scanning
    quarantine    Neutralized .sdq quarantine vault preview, restore, and purge
    policy        Evaluate declarative .toml/.json host security & drift policies
    schedule      Opt-in, user-scoped, strictly read-only scheduled checks

  Diagnostics, Baselines, Reports & Support:
    diag          Record workload traces, diagnose slowdowns, and compare A/B runs
    baseline      Capture SHA-256 system baselines and check configuration drift
    report        Generate plain-English Markdown or JSON health reports
    bundle        Export and verify privacy-redacted diagnostic support bundles

  Developer Environment & Projects:
    env           Check local Python, Git, Rust, CMake, and C/C++ toolchains
    project       Scaffold offline Python, Rust, C, and C++ starter projects

  Guard, Audit, Desktop App & Engine:
    guard         Inspect active LockMode and manage protected user deny zones
    audit         Verify and list the tamper-evident hash-chained audit log
    gui           Launch the Desktop App or manage Desktop/Start Menu shortcuts
    engine        Verify sysdoc-cli binary SHA-256 integrity and protocol handshake
    capabilities  Display raw engine protocol capabilities

Examples:
  sysdoc system info
  sysdoc storage clean --dry-run
  sysdoc security posture
  sysdoc diag record --output trace.jsonl --duration 10
  sysdoc report generate --output health-report.md
  sysdoc engine verify
  sysdoc gui
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sysdoc",
        description=(
            "System Doctor (SysDoc) — local cross-platform system health, slowdown "
            "diagnostics, preview-first safe cleanup, offline YARA-X security scanning, "
            "and developer environment manager. Read-only by default."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=TOP_LEVEL_HELP_EPILOG,
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {get_package_version()}",
    )
    parser.add_argument(
        "--engine-bin",
        default=None,
        help="Optional explicit path to the sysdoc-cli engine binary.",
    )
    parser.add_argument(
        "--engine-sha256",
        default=None,
        metavar="HEX64",
        help=(
            "Enforce an explicit 64-character hexadecimal SHA-256 pin before launching sysdoc-cli."
        ),
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Subprocess timeout in seconds (default: 15.0).",
    )

    subparsers = parser.add_subparsers(dest="top_command", required=True)

    # capabilities
    cap_parser = subparsers.add_parser(
        "capabilities",
        help="Inspect engine capabilities.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n  sysdoc capabilities\n  sysdoc capabilities --json",
    )
    cap_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit raw Protocol v1 JSON response envelope.",
    )

    # engine {verify}
    eng_parser = subparsers.add_parser(
        "engine",
        help="Verify sysdoc-cli binary SHA-256 integrity, pin mode, and Protocol v1 handshake.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sysdoc engine verify\n"
            "  sysdoc engine verify --json\n"
            "  sysdoc --engine-sha256 <64-char-sha256> engine verify"
        ),
    )
    eng_sub = eng_parser.add_subparsers(dest="engine_command", required=True)
    eng_ver = eng_sub.add_parser(
        "verify",
        help="Inspect resolved sysdoc-cli path, SHA-256 digest, pin mode, and live capabilities.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=("Examples:\n  sysdoc engine verify\n  sysdoc engine verify --json"),
    )
    eng_ver.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured JSON verification report.",
    )

    # system {info, processes, monitor}
    sys_parser = subparsers.add_parser(
        "system",
        help="Read-only system inspection and live monitoring commands.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sysdoc system info\n"
            "  sysdoc system processes --sort cpu --limit 15\n"
            "  sysdoc system monitor --interval 1.0 --iterations 10"
        ),
    )
    sys_sub = sys_parser.add_subparsers(dest="system_command", required=True)

    info_parser = sys_sub.add_parser("info", help="Display OS, CPU, memory, and disk summaries.")
    info_parser.add_argument(
        "--no-cpu-sample",
        action="store_true",
        help="Skip the ~200 ms CPU sampling interval (reports CPU usage as null/N/A).",
    )
    info_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit raw Protocol v1 JSON response envelope.",
    )

    proc_parser = sys_sub.add_parser("processes", help="Display a snapshot of running processes.")
    proc_parser.add_argument(
        "--limit",
        type=int,
        default=50,
        help="Maximum processes to return (1..1000, default: 50).",
    )
    proc_parser.add_argument(
        "--sort",
        choices=tuple(SORT_ALIASES.keys()),
        default="memory",
        help="Sort order (default: memory).",
    )
    proc_parser.add_argument(
        "--filter",
        "--name",
        dest="name_contains",
        default=None,
        help="Case-insensitive substring filter on process name.",
    )
    proc_parser.add_argument(
        "--status",
        default=None,
        help="Filter by process status (e.g., running, sleeping, idle, zombie, unknown).",
    )
    proc_parser.add_argument(
        "--min-cpu",
        type=float,
        dest="min_cpu_percent",
        default=None,
        help="Minimum normalized CPU usage percentage (0.0..100.0).",
    )
    proc_parser.add_argument(
        "--min-memory",
        type=int,
        dest="min_memory_bytes",
        default=None,
        help="Minimum resident memory (RSS) in bytes.",
    )
    proc_parser.add_argument(
        "--no-cpu-sample",
        action="store_true",
        help="Skip the ~200 ms CPU sampling interval (reports process CPU%% as null/N/A).",
    )
    proc_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit raw Protocol v1 JSON response envelope.",
    )

    mon_parser = sys_sub.add_parser(
        "monitor",
        help="Poll live read-only CPU, memory, and process telemetry via a warm serve session.",
    )
    mon_parser.add_argument(
        "--interval",
        type=float,
        default=1.0,
        help="Polling interval in seconds (>= 0.2, default: 1.0).",
    )
    mon_parser.add_argument(
        "--iterations",
        type=int,
        default=None,
        help="Optional finite number of polling ticks (omit to run until Ctrl+C).",
    )
    mon_parser.add_argument(
        "--limit",
        type=int,
        default=20,
        help="Maximum processes per tick (1..1000, default: 20).",
    )
    mon_parser.add_argument(
        "--sort",
        choices=tuple(SORT_ALIASES.keys()),
        default="cpu",
        help="Sort order (default: cpu).",
    )
    mon_parser.add_argument(
        "--name",
        "--filter",
        dest="name_contains",
        default=None,
        help="Case-insensitive substring filter on process name.",
    )
    mon_parser.add_argument("--status", default=None, help="Filter by process status.")
    mon_parser.add_argument(
        "--min-cpu",
        type=float,
        dest="min_cpu_percent",
        default=None,
        help="Minimum normalized CPU usage percentage.",
    )
    mon_parser.add_argument(
        "--min-memory",
        type=int,
        dest="min_memory_bytes",
        default=None,
        help="Minimum resident memory (RSS) in bytes.",
    )
    mon_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit one compact NDJSON snapshot line per tick.",
    )

    # guard {status, deny-zones}
    guard_parser = subparsers.add_parser(
        "guard",
        help="Inspect security guard status and manage monotonic user deny zones.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sysdoc guard status\n"
            "  sysdoc guard deny-zones list\n"
            '  sysdoc guard deny-zones add "/path/to/important-records"'
        ),
    )
    guard_sub = guard_parser.add_subparsers(dest="guard_command", required=True)
    guard_status_parser = guard_sub.add_parser(
        "status", help="Display lock mode, keystore, deny-zones, and audit status."
    )
    guard_status_parser.add_argument("--json", action="store_true", dest="as_json")

    guard_dz_parser = guard_sub.add_parser(
        "deny-zones",
        help="Manage monotonic user-defined deny zones (`<guard_data_dir>/deny_zones.toml`).",
    )
    guard_dz_sub = guard_dz_parser.add_subparsers(dest="deny_zones_command", required=True)
    dz_list = guard_dz_sub.add_parser("list", help="List active user-defined deny zones.")
    dz_list.add_argument("--json", action="store_true", dest="as_json")
    dz_add = guard_dz_sub.add_parser(
        "add", help="Add an absolute protected path to `deny_zones.toml`."
    )
    dz_add.add_argument("path", help="Absolute directory or file path to protect.")
    dz_add.add_argument("--json", action="store_true", dest="as_json")
    dz_rem = guard_dz_sub.add_parser(
        "remove", help="Remove a user-added entry from `deny_zones.toml`."
    )
    dz_rem.add_argument("path", help="Absolute path previously added to `deny_zones.toml`.")
    dz_rem.add_argument("--json", action="store_true", dest="as_json")

    # audit {verify, list}
    audit_parser = subparsers.add_parser(
        "audit",
        help="Inspect and verify the hash-chained audit.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=("Examples:\n  sysdoc audit verify\n  sysdoc audit list --limit 20"),
    )
    audit_sub = audit_parser.add_subparsers(dest="audit_command", required=True)
    audit_verify_parser = audit_sub.add_parser("verify", help="Verify audit log hash chain.")
    audit_verify_parser.add_argument("--json", action="store_true", dest="as_json")
    audit_list_parser = audit_sub.add_parser("list", help="List recent audit log entries.")
    audit_list_parser.add_argument("--limit", type=int, default=50)
    audit_list_parser.add_argument("--json", action="store_true", dest="as_json")

    # storage {analyze|analyse, clean}
    storage_parser = subparsers.add_parser(
        "storage",
        help="Read-only storage analysis and guarded temp/cache cleanup.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sysdoc storage tree . --max-depth 3 --duplicates\n"
            "  sysdoc storage clean --dry-run\n"
            "  sysdoc storage clean --apply\n"
            "  sysdoc storage bloat analyze ~/projects --profile dev-all\n"
            "  sysdoc storage bloat clean ~/projects --profile dev-rust --dry-run"
        ),
    )
    storage_sub = storage_parser.add_subparsers(dest="storage_command", required=True)

    analyze_parser = storage_sub.add_parser(
        "analyze",
        aliases=["analyse"],
        help="Analyze directory usage without mutating any files.",
    )
    analyze_parser.add_argument("path", nargs="?", default=None, help="Directory path to analyze.")
    analyze_parser.add_argument("--max-depth", type=int, default=4)
    analyze_parser.add_argument("--top", type=int, default=20)
    analyze_parser.add_argument("--max-entries", type=int, default=200_000)
    analyze_parser.add_argument("--json", action="store_true", dest="as_json")

    tree_parser = storage_sub.add_parser(
        "tree",
        help="Explore hierarchical directory space usage and opt-in SHA-256 duplicate files.",
    )
    tree_parser.add_argument("path", nargs="?", default=None, help="Target directory to explore.")
    tree_parser.add_argument("--max-depth", type=int, default=4)
    tree_parser.add_argument("--top-dirs", type=int, default=20)
    tree_parser.add_argument("--top-files", type=int, default=20)
    tree_parser.add_argument("--max-entries", type=int, default=200_000)
    tree_parser.add_argument(
        "--duplicates",
        action="store_true",
        dest="find_duplicates",
        help="Enable read-only 3-stage SHA-256 duplicate file detection.",
    )
    tree_parser.add_argument("--min-duplicate-bytes", type=int, default=1_048_576)
    tree_parser.add_argument("--max-duplicate-groups", type=int, default=50)
    tree_parser.add_argument("--json", action="store_true", dest="as_json")

    clean_parser = storage_sub.add_parser(
        "clean", help="Preview or apply allowlisted temp/cache cleanup."
    )
    mode_group = clean_parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument(
        "--dry-run", action="store_true", help="Preview candidates and mint token."
    )
    mode_group.add_argument("--apply", action="store_true", help="Apply cleanup after approval.")
    clean_parser.add_argument(
        "--category",
        action="append",
        dest="categories",
        default=None,
        help="Filter category (user_temp or user_cache). May be repeated.",
    )
    clean_parser.add_argument("--min-age-seconds", type=int, default=3600)
    clean_parser.add_argument("--max-candidates", type=int, default=5000)
    clean_parser.add_argument("--ttl-seconds", type=int, default=300)
    clean_parser.add_argument("--approval-token", default=None)
    clean_parser.add_argument("--manifest-sha256", default=None)
    clean_parser.add_argument(
        "--yes",
        action="store_true",
        help="Confirm applying an explicit --approval-token in non-interactive mode.",
    )
    clean_parser.add_argument("--json", action="store_true", dest="as_json")

    bloat_parser = storage_sub.add_parser(
        "bloat",
        help="Inspect and clean marker-verified reproducible developer bloat artifacts.",
    )
    bloat_sub = bloat_parser.add_subparsers(dest="bloat_command", required=True)
    bloat_prof = bloat_sub.add_parser(
        "profiles", help="List built-in developer bloat cleanup profiles and verification rules."
    )
    bloat_prof.add_argument("--json", action="store_true", dest="as_json")

    bloat_an = bloat_sub.add_parser(
        "analyze",
        aliases=["analyse"],
        help="Analyze reproducible developer bloat artifacts read-only under a profile.",
    )
    bloat_an.add_argument(
        "path",
        nargs="?",
        default=None,
        help="Workspace root directory (omit for `dev-caches`).",
    )
    bloat_an.add_argument(
        "--profile",
        required=True,
        choices=BLOAT_PROFILE_NAMES,
        help="Developer bloat profile to scan.",
    )
    bloat_an.add_argument("--max-depth", type=int, default=6)
    bloat_an.add_argument("--top", type=int, default=20)
    bloat_an.add_argument("--max-entries", type=int, default=200_000)
    bloat_an.add_argument("--json", action="store_true", dest="as_json")

    bloat_cl = bloat_sub.add_parser(
        "clean",
        help="Preview or apply guarded developer bloat cleanup under a profile.",
    )
    bloat_cl.add_argument(
        "path",
        nargs="?",
        default=None,
        help="Workspace root directory (omit for `dev-caches`).",
    )
    bloat_cl.add_argument(
        "--profile",
        required=True,
        choices=BLOAT_PROFILE_NAMES,
        help="Developer bloat profile to preview/clean.",
    )
    bloat_mode = bloat_cl.add_mutually_exclusive_group(required=False)
    bloat_mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview candidates and mint an `sd2.` token (default when `--apply` is omitted).",
    )
    bloat_mode.add_argument(
        "--apply",
        action="store_true",
        help="Apply cleanup after explicit confirmation or signed `--approval-token`.",
    )
    bloat_cl.add_argument("--min-age-seconds", type=int, default=0)
    bloat_cl.add_argument("--max-candidates", type=int, default=20_000)
    bloat_cl.add_argument("--ttl-seconds", type=int, default=300)
    bloat_cl.add_argument("--approval-token", default=None)
    bloat_cl.add_argument("--manifest-sha256", default=None)
    bloat_cl.add_argument(
        "--yes",
        action="store_true",
        help="Confirm applying an explicit --approval-token in non-interactive mode.",
    )
    bloat_cl.add_argument("--json", action="store_true", dest="as_json")

    # startup {list, disable, enable, backups, restore}
    startup_parser = subparsers.add_parser(
        "startup",
        help="Inspect startup items and perform backup-first, reversible user-scoped edits.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sysdoc startup list --modifiable-only\n"
            "  sysdoc startup disable <entry_id> --dry-run\n"
            "  sysdoc startup backups\n"
            "  sysdoc startup restore <backup_id> --dry-run"
        ),
    )
    startup_sub = startup_parser.add_subparsers(dest="startup_command", required=True)

    st_list = startup_sub.add_parser("list", help="List user-scoped and system startup entries.")
    st_list.add_argument(
        "--scope",
        choices=("user", "system", "all"),
        default="all",
        help="Filter by entry scope (default: all).",
    )
    st_list.add_argument(
        "--state",
        choices=("enabled", "disabled", "unknown", "all"),
        default="all",
        help="Filter by entry state (default: all).",
    )
    st_list.add_argument(
        "--modifiable-only",
        action="store_true",
        help="Only include user-scoped modifiable entries.",
    )
    st_list.add_argument("--json", action="store_true", dest="as_json")

    for toggle_cmd in ("disable", "enable"):
        t_parser = startup_sub.add_parser(
            toggle_cmd,
            help=f"Preview or apply reversible user-scoped startup {toggle_cmd}.",
        )
        t_parser.add_argument("entry_id", help="Target startup entry_id from `startup list`.")
        _add_startup_mutation_flags(t_parser)

    st_backups = startup_sub.add_parser(
        "backups", help="List startup backup snapshots and verify HMAC/SHA-256 integrity."
    )
    st_backups.add_argument("--limit", type=int, default=50)
    st_backups.add_argument("--entry-id", default=None)
    st_backups.add_argument("--json", action="store_true", dest="as_json")

    st_restore = startup_sub.add_parser(
        "restore", help="Preview or restore a user startup entry from a verified backup_id."
    )
    st_restore.add_argument("backup_id", help="Target backup_id from `startup backups`.")
    _add_startup_mutation_flags(st_restore)

    # env {check}
    env_parser = subparsers.add_parser(
        "env",
        help="Inspect local developer toolchains and language stack readiness.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sysdoc env check\n"
            "  sysdoc env check --stack rust\n"
            "  sysdoc env check --json"
        ),
    )
    env_sub = env_parser.add_subparsers(dest="env_command", required=True)
    env_check = env_sub.add_parser(
        "check",
        help="Probe Python, Git, Rust, CMake, and C/C++ compilers without modifying the system.",
    )
    env_check.add_argument(
        "--stack",
        choices=SUPPORTED_STACKS,
        default=None,
        help="Filter diagnostics to a single stack (python, rust, c, or cpp).",
    )
    env_check.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured JSON diagnostic report.",
    )

    # project {create, profiles}
    proj_parser = subparsers.add_parser(
        "project",
        help="Scaffold cross-platform projects and inspect repeatable setup profiles.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sysdoc project profiles list\n"
            "  sysdoc project create python my-service --dry-run\n"
            "  sysdoc project create rust fast-cli --dir ./projects"
        ),
    )
    proj_sub = proj_parser.add_subparsers(dest="project_command", required=True)

    proj_create = proj_sub.add_parser(
        "create",
        help="Create a new offline Python, Rust, C, or C++ project safely.",
    )
    proj_create.add_argument(
        "stack",
        choices=SUPPORTED_STACKS,
        help="Target project stack (python, rust, c, or cpp).",
    )
    proj_create.add_argument(
        "name",
        help="Project name (safe ASCII identifier, e.g. my-app or demo_service).",
    )
    proj_create.add_argument(
        "--dir",
        dest="base_dir",
        default=None,
        help="Parent workspace directory in which to create <name> (default: current directory).",
    )
    proj_create.add_argument(
        "--profile",
        dest="profile_spec",
        default=None,
        help="Built-in profile name or path to a .toml/.json profile file (default: standard).",
    )
    proj_create.add_argument(
        "--no-git",
        action="store_true",
        help="Skip Git repository initialization (`git init`).",
    )
    proj_create.add_argument(
        "--no-venv",
        action="store_true",
        help="Skip local `.venv` creation (Python stack).",
    )
    proj_create.add_argument(
        "--no-cargo-init",
        action="store_true",
        help="Skip `cargo init` and use the built-in offline Rust template (Rust stack).",
    )
    proj_create.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview planned directory tree, files, and tool steps with zero writes.",
    )
    proj_create.add_argument(
        "--force",
        action="store_true",
        help="Allow scaffolding into an existing non-empty directory (still rejects symlinks).",
    )
    proj_create.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured JSON scaffolding result.",
    )

    proj_profiles = proj_sub.add_parser(
        "profiles",
        help="List built-in project setup profiles or inspect a profile.",
    )
    prof_sub = proj_profiles.add_subparsers(dest="profiles_command", required=True)
    prof_list = prof_sub.add_parser("list", help="List built-in setup profiles.")
    prof_list.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured JSON profile list.",
    )
    prof_show = prof_sub.add_parser(
        "show",
        help="Inspect a built-in profile or validate and display a .toml/.json profile file.",
    )
    prof_show.add_argument(
        "profile_spec",
        metavar="name_or_path",
        help="Built-in profile name or path to a .toml/.json profile file.",
    )
    prof_show.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured JSON profile definition.",
    )

    # hardware {inventory, sensors, power}
    hw_parser = subparsers.add_parser(
        "hardware",
        help="Read-only unprivileged hardware inventory, user-space sensors, and power state.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sysdoc hardware inventory\n"
            "  sysdoc hardware sensors\n"
            "  sysdoc hardware power"
        ),
    )
    hw_sub = hw_parser.add_subparsers(dest="hardware_command", required=True)
    hw_inv = hw_sub.add_parser(
        "inventory",
        help="Display CPU, RAM, motherboard/BIOS, GPU, and storage device inventory.",
    )
    hw_inv.add_argument("--json", action="store_true", dest="as_json")
    hw_sens = hw_sub.add_parser(
        "sensors",
        help="Display unprivileged user-space temperature and fan sensor readings.",
    )
    hw_sens.add_argument("--json", action="store_true", dest="as_json")
    hw_pwr = hw_sub.add_parser(
        "power",
        help="Display power source, active OS power plan, battery health, and wake history.",
    )
    hw_pwr.add_argument("--json", action="store_true", dest="as_json")

    # network {interfaces, connections}
    net_parser = subparsers.add_parser(
        "network",
        help="Read-only network interface inventory and active TCP/UDP socket visibility.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sysdoc network interfaces\n"
            "  sysdoc network connections --listening\n"
            "  sysdoc network connections --protocol tcp --port 443"
        ),
    )
    net_sub = net_parser.add_subparsers(dest="network_command", required=True)
    net_if = net_sub.add_parser(
        "interfaces",
        help="Display network interfaces, addresses, counters, and DNS/gateway hints.",
    )
    net_if.add_argument("--json", action="store_true", dest="as_json")

    net_conn = net_sub.add_parser(
        "connections",
        help="Display active TCP/UDP sockets, listeners, and accessible owning PIDs.",
    )
    net_conn.add_argument(
        "--protocol",
        choices=("tcp", "udp"),
        default=None,
        help="Filter by transport protocol (tcp or udp).",
    )
    net_conn.add_argument(
        "--listening",
        action="store_true",
        dest="listening_only",
        help="Only show TCP LISTEN sockets and unbound UDP sockets.",
    )
    net_conn.add_argument("--port", type=int, default=None, help="Filter by local or remote port.")
    net_conn.add_argument("--pid", type=int, default=None, help="Filter by owning process PID.")
    net_conn.add_argument(
        "--limit",
        type=int,
        default=100,
        help="Maximum connections to return (1..2000, default: 100).",
    )
    net_conn.add_argument("--json", action="store_true", dest="as_json")

    # logs {recent}
    logs_parser = subparsers.add_parser(
        "logs",
        help="Read-only OS error, boot warning, and user crash dump timeline.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sysdoc logs recent\n"
            "  sysdoc logs recent --since-hours 72 --severity warning"
        ),
    )
    logs_sub = logs_parser.add_subparsers(dest="logs_command", required=True)
    logs_rec = logs_sub.add_parser(
        "recent",
        help="Inspect bounded recent OS critical/error events and crash dump metadata.",
    )
    logs_rec.add_argument(
        "--since-hours",
        type=int,
        default=24,
        help="Lookback window in hours (1..720, default: 24).",
    )
    logs_rec.add_argument(
        "--severity",
        choices=("critical", "error", "warning", "all"),
        default="error",
        help="Minimum severity filter (default: error).",
    )
    logs_rec.add_argument(
        "--limit",
        type=int,
        default=50,
        help="Maximum events to return (1..500, default: 50).",
    )
    logs_rec.add_argument(
        "--no-crash-dumps",
        action="store_true",
        help="Exclude user crash dump file metadata entries.",
    )
    logs_rec.add_argument("--json", action="store_true", dest="as_json")

    # diag {record, analyze, compare}
    diag_parser = subparsers.add_parser(
        "diag",
        help="Record warm workload telemetry traces and run evidence-based diagnostic analyzers.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sysdoc diag record --output trace.jsonl --duration 15\n"
            "  sysdoc diag analyze trace.jsonl\n"
            "  sysdoc diag compare before.jsonl after.jsonl"
        ),
    )
    diag_sub = diag_parser.add_subparsers(dest="diag_command", required=True)
    diag_rec = diag_sub.add_parser(
        "record",
        help="Record time-series JSONL telemetry via a warm serve session.",
    )
    diag_rec.add_argument(
        "--output",
        required=True,
        help="Destination `.jsonl` trace file path.",
    )
    diag_rec.add_argument(
        "--duration",
        type=float,
        default=None,
        help="Recording duration / max workload timeout in seconds (default: 5.0s or 60.0s).",
    )
    diag_rec.add_argument(
        "--interval",
        type=float,
        default=1.0,
        help="Sampling interval in seconds (>= 0.2, default: 1.0).",
    )
    diag_rec.add_argument(
        "--max-samples",
        type=int,
        default=600,
        help="Maximum telemetry samples to capture (1..3600, default: 600).",
    )
    diag_rec.add_argument(
        "--process-limit",
        type=int,
        default=25,
        help="Top processes captured per sample (1..200, default: 25).",
    )
    diag_rec.add_argument("--json", action="store_true", dest="as_json")
    diag_rec.add_argument(
        "workload_remainder",
        nargs=argparse.REMAINDER,
        help="Optional wrapped workload command after `--` (`shell=False`).",
    )

    diag_an = diag_sub.add_parser(
        "analyze",
        help="Analyze a recorded `.jsonl` workload trace across memory, thermal, power, and CPU.",
    )
    diag_an.add_argument("trace_path", help="Path to a recorded `.jsonl` trace file.")
    diag_an.add_argument("--json", action="store_true", dest="as_json")

    diag_cmp = diag_sub.add_parser(
        "compare",
        help="Run controlled A/B workload comparison between baseline and candidate traces.",
    )
    diag_cmp.add_argument("baseline_path", help="Baseline (`A`) `.jsonl` trace file path.")
    diag_cmp.add_argument("candidate_path", help="Candidate (`B`) `.jsonl` trace file path.")
    diag_cmp.add_argument(
        "--metric-name",
        default=None,
        help="Optional external benchmark metric label (e.g. 'FPS' or 'Build Time (s)').",
    )
    diag_cmp.add_argument(
        "--baseline-metric",
        type=float,
        default=None,
        help="Optional external benchmark metric measured during baseline (`A`).",
    )
    diag_cmp.add_argument(
        "--candidate-metric",
        type=float,
        default=None,
        help="Optional external benchmark metric measured during candidate (`B`).",
    )
    pol_grp = diag_cmp.add_mutually_exclusive_group(required=False)
    pol_grp.add_argument(
        "--higher-is-better",
        dest="higher_is_better",
        action="store_const",
        const=True,
        default=None,
        help="Declare higher external metric values as better (e.g. FPS, throughput).",
    )
    pol_grp.add_argument(
        "--lower-is-better",
        dest="higher_is_better",
        action="store_const",
        const=False,
        default=None,
        help="Declare lower external metric values as better (e.g. build seconds, frame time).",
    )
    diag_cmp.add_argument(
        "--max-cpu-delta",
        type=float,
        default=DEFAULT_MAX_STARTING_CPU_DELTA_PERCENT,
        help="Maximum starting background CPU delta in percentage points (default: 15.0).",
    )
    diag_cmp.add_argument(
        "--max-temp-delta",
        type=float,
        default=DEFAULT_MAX_STARTING_TEMP_DELTA_CELSIUS,
        help="Maximum starting temperature delta in Celsius when sensors exist (default: 8.0).",
    )
    diag_cmp.add_argument("--json", action="store_true", dest="as_json")

    # baseline {capture, diff}
    base_parser = subparsers.add_parser(
        "baseline",
        help="Capture SHA-256-sealed golden baselines and detect configuration drift.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            '  sysdoc baseline capture --output golden.json --label "fresh-install"\n'
            "  sysdoc baseline diff golden.json"
        ),
    )
    base_sub = base_parser.add_subparsers(dest="baseline_command", required=True)
    base_cap = base_sub.add_parser(
        "capture",
        help="Capture normalized hardware, startup, port, and toolchain baseline.",
    )
    base_cap.add_argument(
        "--output",
        required=True,
        help="Destination `.json` baseline file path.",
    )
    base_cap.add_argument(
        "--label",
        default=None,
        help="Optional human-readable label for the baseline snapshot.",
    )
    base_cap.add_argument("--json", action="store_true", dest="as_json")

    base_diff = base_sub.add_parser(
        "diff",
        help="Verify baseline SHA-256 integrity and compute drift against live or saved state.",
    )
    base_diff.add_argument("baseline_path", help="Path to the golden baseline `.json` file.")
    base_diff.add_argument(
        "--against",
        dest="against_path",
        default=None,
        help="Optional second baseline `.json` file to compare against instead of live state.",
    )
    base_diff.add_argument("--json", action="store_true", dest="as_json")

    # report {generate}
    rep_parser = subparsers.add_parser(
        "report",
        help="Generate consolidated Markdown and JSON system health reports.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sysdoc report generate --output health-report.md\n"
            "  sysdoc report generate --trace trace.jsonl --baseline golden.json"
        ),
    )
    rep_sub = rep_parser.add_subparsers(dest="report_command", required=True)
    rep_gen = rep_sub.add_parser(
        "generate",
        help="Consolidate telemetry, crash timeline, verified audit log, and optional trace/drift.",
    )
    rep_gen.add_argument(
        "--output",
        default=None,
        help="Optional output file path (prints report to stdout when omitted).",
    )
    rep_gen.add_argument(
        "--format",
        dest="report_format",
        choices=("markdown", "json"),
        default="markdown",
        help="Report format to generate (default: markdown).",
    )
    rep_gen.add_argument(
        "--trace",
        dest="trace_path",
        default=None,
        help="Optional recorded `.jsonl` workload trace to analyze and include.",
    )
    rep_gen.add_argument(
        "--baseline",
        dest="baseline_path",
        default=None,
        help="Optional golden baseline `.json` to verify and diff against live state.",
    )
    rep_gen.add_argument(
        "--since-hours",
        type=int,
        default=24,
        help="Crash & boot timeline lookback window in hours (1..720, default: 24).",
    )
    rep_gen.add_argument("--json", action="store_true", dest="as_json")

    # bundle {export, verify}
    bun_parser = subparsers.add_parser(
        "bundle",
        help="Export and verify privacy-safe redacted diagnostic support bundles.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sysdoc bundle export --output support-bundle.zip\n"
            "  sysdoc bundle verify support-bundle.zip"
        ),
    )
    bun_sub = bun_parser.add_subparsers(dest="bundle_command", required=True)
    bun_exp = bun_sub.add_parser(
        "export",
        help="Export telemetry, audit log, crash timeline, and manifest into `.zip` or `.tar.gz`.",
    )
    bun_exp.add_argument(
        "--output",
        required=True,
        help="Destination archive path ending in `.zip` or `.tar.gz`.",
    )
    redact_grp = bun_exp.add_mutually_exclusive_group()
    redact_grp.add_argument(
        "--redact",
        dest="redact",
        action="store_true",
        default=True,
        help="Redact usernames, home paths, hostnames, private IPs, MACs, SIDs, and secrets.",
    )
    redact_grp.add_argument(
        "--no-redact",
        dest="redact",
        action="store_false",
        help="Explicitly disable privacy redaction (`redacted: false` recorded in manifest).",
    )
    bun_exp.add_argument(
        "--archive-format",
        choices=("zip", "tar.gz"),
        default=None,
        help="Optional explicit archive format (inferred from `--output` suffix by default).",
    )
    bun_exp.add_argument("--trace", dest="trace_path", default=None)
    bun_exp.add_argument("--baseline", dest="baseline_path", default=None)
    bun_exp.add_argument("--since-hours", type=int, default=24)
    bun_exp.add_argument("--json", action="store_true", dest="as_json")

    bun_ver = bun_sub.add_parser(
        "verify",
        help="Verify archive member safety and `manifest.json` SHA-256 digests in memory.",
    )
    bun_ver.add_argument("bundle_path", help="Path to a `.zip` or `.tar.gz` support bundle.")
    bun_ver.add_argument("--json", action="store_true", dest="as_json")

    # tuning {list, power, backups, restore, startup-set}
    tun_parser = subparsers.add_parser(
        "tuning",
        help="Inspect and apply guarded, backup-first reversible tuning levers and startup sets.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sysdoc tuning list\n"
            "  sysdoc tuning power set balanced --dry-run\n"
            "  sysdoc tuning backups\n"
            "  sysdoc tuning startup-set preview --entry <entry_id>"
        ),
    )
    tun_sub = tun_parser.add_subparsers(dest="tuning_command", required=True)

    tun_list = tun_sub.add_parser(
        "list", help="List reversible unprivileged OS/sandbox tuning levers and active options."
    )
    tun_list.add_argument("--json", action="store_true", dest="as_json")

    tun_pwr = tun_sub.add_parser(
        "power", help="Preview or switch the active unprivileged OS power plan/profile."
    )
    tun_pwr_sub = tun_pwr.add_subparsers(dest="tuning_power_command", required=True)
    tun_pwr_set = tun_pwr_sub.add_parser(
        "set", help="Preview (default) or apply (`--apply`) an allowlisted OS power plan."
    )
    tun_pwr_set.add_argument(
        "plan_id", help="Target power plan/profile value_id from `tuning list`."
    )
    _add_tuning_mutation_flags(tun_pwr_set)

    tun_bak = tun_sub.add_parser(
        "backups", help="List authenticated tuning backup snapshots with HMAC/SHA-256 verification."
    )
    tun_bak.add_argument("--limit", type=int, default=50)
    tun_bak.add_argument("--lever-id", default=None)
    tun_bak.add_argument("--json", action="store_true", dest="as_json")

    tun_res = tun_sub.add_parser(
        "restore", help="Preview (default) or restore (`--apply`) a tuning lever from a backup_id."
    )
    tun_res.add_argument("backup_id", help="Target backup_id from `tuning backups`.")
    _add_tuning_mutation_flags(tun_res)

    tun_ss = tun_sub.add_parser(
        "startup-set",
        help="Preview, apply, or roll back a reversible set of user-scoped startup entries.",
    )
    tun_ss_sub = tun_ss.add_subparsers(dest="startup_set_command", required=True)

    ss_prev = tun_ss_sub.add_parser(
        "preview", help="Preview a batch of user-scoped startup toggles read-only."
    )
    ss_prev.add_argument(
        "--entry",
        action="append",
        dest="entry_ids",
        default=None,
        required=True,
        help="Target user startup entry_id (may be repeated).",
    )
    ss_prev.add_argument(
        "--action",
        choices=("disable", "enable"),
        default="disable",
        help="Target startup action (default: disable).",
    )
    ss_prev.add_argument("--ttl-seconds", type=int, default=300)
    ss_prev.add_argument("--json", action="store_true", dest="as_json")

    ss_app = tun_ss_sub.add_parser(
        "apply",
        help="Apply a reversible user startup set and write a SHA-256-sealed rollback receipt.",
    )
    ss_app.add_argument(
        "--entry",
        action="append",
        dest="entry_ids",
        default=None,
        required=True,
        help="Target user startup entry_id (may be repeated).",
    )
    ss_app.add_argument(
        "--output",
        required=True,
        help="Destination `.json` rollback receipt file path.",
    )
    ss_app.add_argument(
        "--action",
        choices=("disable", "enable"),
        default="disable",
        help="Target startup action (default: disable).",
    )
    ss_app.add_argument("--ttl-seconds", type=int, default=300)
    ss_app.add_argument(
        "--yes",
        action="store_true",
        help="Confirm applying the startup set in non-interactive mode.",
    )
    ss_app.add_argument("--json", action="store_true", dest="as_json")

    ss_res = tun_ss_sub.add_parser(
        "restore",
        help="Verify a startup-set rollback receipt and restore every backed-up entry in reverse.",
    )
    ss_res.add_argument("receipt_path", help="Path to a startup-set rollback receipt `.json` file.")
    ss_res.add_argument("--ttl-seconds", type=int, default=300)
    ss_res.add_argument(
        "--yes",
        action="store_true",
        help="Confirm restoring the startup set in non-interactive mode.",
    )
    ss_res.add_argument("--json", action="store_true", dest="as_json")

    # inventory {services, tasks, packages}
    inv_parser = subparsers.add_parser(
        "inventory",
        help="Read-only cross-platform OS services, scheduled tasks, and packages inventory.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sysdoc inventory services --state running\n"
            "  sysdoc inventory tasks --scope user\n"
            "  sysdoc inventory packages --filter python"
        ),
    )
    inv_sub = inv_parser.add_subparsers(dest="inventory_command", required=True)

    inv_svc = inv_sub.add_parser("services", help="List OS services read-only.")
    inv_svc.add_argument("--scope", choices=("user", "system", "all"), default=None)
    inv_svc.add_argument(
        "--state", choices=("running", "stopped", "disabled", "unknown", "all"), default=None
    )
    inv_svc.add_argument(
        "--start-mode",
        choices=("auto", "manual", "disabled", "static", "unknown", "all"),
        default=None,
    )
    inv_svc.add_argument("--name", "--filter", dest="name_contains", default=None)
    inv_svc.add_argument("--limit", type=int, default=200)
    inv_svc.add_argument("--json", action="store_true", dest="as_json")

    inv_tsk = inv_sub.add_parser(
        "tasks", help="List scheduled tasks, systemd timers, launchd jobs, and cron entries."
    )
    inv_tsk.add_argument("--scope", choices=("user", "system", "all"), default=None)
    inv_tsk.add_argument(
        "--state", choices=("enabled", "disabled", "running", "unknown", "all"), default=None
    )
    inv_tsk.add_argument("--name", "--filter", dest="name_contains", default=None)
    inv_tsk.add_argument("--limit", type=int, default=200)
    inv_tsk.add_argument("--json", action="store_true", dest="as_json")

    inv_pkg = inv_sub.add_parser("packages", help="List installed software packages read-only.")
    inv_pkg.add_argument(
        "--source",
        choices=(
            "windows_registry",
            "dpkg",
            "rpm",
            "flatpak",
            "macos_applications",
            "homebrew",
            "sandbox",
            "all",
        ),
        default=None,
    )
    inv_pkg.add_argument("--name", "--filter", dest="name_contains", default=None)
    inv_pkg.add_argument("--limit", type=int, default=500)
    inv_pkg.add_argument("--json", action="store_true", dest="as_json")

    # security {posture, rules, scan}
    sec_parser = subparsers.add_parser(
        "security",
        help="Read-only Tier 1 OS security posture and Tier 2 YARA-X / IOC scanning.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sysdoc security posture\n"
            "  sysdoc security rules status\n"
            "  sysdoc security scan --scope startup_targets\n"
            "  sysdoc security scan --byor ./custom-rules.yar --path ./Downloads"
        ),
    )
    sec_sub = sec_parser.add_subparsers(dest="security_command", required=True)

    sec_post = sec_sub.add_parser(
        "posture", help="Inspect OS AV/MAC/encryption/firewall posture and binary hygiene."
    )
    sec_post.add_argument("--no-hygiene", action="store_true")
    sec_post.add_argument("--json", action="store_true", dest="as_json")

    sec_rules = sec_sub.add_parser(
        "rules", help="Inspect, verify, or update curated `uvxv/SysDoc-Rules` YARA-X packs."
    )
    sec_rules_sub = sec_rules.add_subparsers(dest="security_rules_command", required=True)
    sr_stat = sec_rules_sub.add_parser("status", help="Inspect local managed rules cache offline.")
    sr_stat.add_argument("--json", action="store_true", dest="as_json")

    sr_ver = sec_rules_sub.add_parser(
        "verify", help="Verify and compile a rules directory or standalone `.yar`/`.yara` file."
    )
    sr_ver.add_argument("--rules-dir", default=None)
    sr_ver.add_argument("--json", action="store_true", dest="as_json")

    sr_upd = sec_rules_sub.add_parser(
        "update", help="Fetch, SHA-256 verify, compile-check, and swap curated `uvxv/SysDoc-Rules`."
    )
    sr_upd.add_argument("--repo", default=DEFAULT_RULES_REPO)
    sr_upd.add_argument("--version", default=None)
    sr_upd.add_argument("--sha256", dest="expected_sha256", default=None)
    sr_upd.add_argument("--json", action="store_true", dest="as_json")

    sec_scan = sec_sub.add_parser(
        "scan",
        help="Run a bounded read-only YARA-X and SHA-256 IOC scan (managed cache or `--byor`).",
    )
    sec_scan.add_argument(
        "--scope",
        choices=("startup_targets", "user_downloads", "hygiene_candidates", "explicit_paths"),
        default=None,
    )
    sec_scan.add_argument(
        "--path",
        action="append",
        dest="paths",
        default=None,
        help="Explicit file or directory to scan (defaults --scope to explicit_paths).",
    )
    sec_scan.add_argument(
        "--byor",
        dest="byor_path",
        default=None,
        help="Bring-your-own-rules directory or standalone `.yar`/`.yara` file (100%% offline).",
    )
    sec_scan.add_argument(
        "--offline",
        action="store_true",
        help="Forbid network fetches even if the managed rules directory is empty.",
    )
    sec_scan.add_argument(
        "--refresh-rules",
        action="store_true",
        help="Refresh curated `uvxv/SysDoc-Rules` before scanning (incompatible with --byor).",
    )
    sec_scan.add_argument("--max-files", type=int, default=2500)
    sec_scan.add_argument("--max-file-bytes", type=int, default=33_554_432)
    sec_scan.add_argument("--per-file-timeout-ms", type=int, default=2000)
    sec_scan.add_argument("--repo", default=DEFAULT_RULES_REPO)
    sec_scan.add_argument("--json", action="store_true", dest="as_json")

    # quarantine {list, add, restore, purge}
    qrn_parser = subparsers.add_parser(
        "quarantine",
        help="Manage neutralized HMAC-authenticated `.sdq` quarantine vault items.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sysdoc quarantine list\n"
            "  sysdoc quarantine add ./suspicious.bin --dry-run\n"
            "  sysdoc quarantine restore <quarantine_id> --dry-run"
        ),
    )
    qrn_sub = qrn_parser.add_subparsers(dest="quarantine_command", required=True)

    qrn_list = qrn_sub.add_parser("list", help="List `.sdq` quarantine vault metadata read-only.")
    qrn_list.add_argument("--limit", type=int, default=50)
    qrn_list.add_argument("--json", action="store_true", dest="as_json")

    qrn_add = qrn_sub.add_parser(
        "add", help="Preview or neutralize a file into the `.sdq` quarantine vault."
    )
    qrn_add.add_argument("path", help="Regular file path to quarantine.")
    qrn_add.add_argument("--finding-id", default=None)
    qrn_add.add_argument("--expected-sha256", default=None)
    _add_startup_mutation_flags(qrn_add)

    qrn_res = qrn_sub.add_parser(
        "restore", help="Preview or restore a verified `.sdq` vault item without overwriting."
    )
    qrn_res.add_argument("quarantine_id", help="Target quarantine_id from `quarantine list`.")
    _add_startup_mutation_flags(qrn_res)

    qrn_prg = qrn_sub.add_parser(
        "purge", help="Preview or permanently delete a verified `.sdq` quarantine container."
    )
    qrn_prg.add_argument("quarantine_id", help="Target quarantine_id from `quarantine list`.")
    _add_startup_mutation_flags(qrn_prg)

    # policy {check}
    pol_parser = subparsers.add_parser(
        "policy",
        help="Evaluate declarative `.toml`/`.json` governance and security policies.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sysdoc policy check ./host-policy.toml\n"
            "  sysdoc policy check ./host-policy.toml --baseline golden.json --offline"
        ),
    )
    pol_sub = pol_parser.add_subparsers(dest="policy_command", required=True)
    pol_chk = pol_sub.add_parser(
        "check", help="Evaluate declarative host posture, guard, scan, and drift rules."
    )
    pol_chk.add_argument("policy_path", help="Path to declarative `.toml` or `.json` policy file.")
    pol_chk.add_argument("--baseline", dest="baseline_path", default=None)
    pol_chk.add_argument(
        "--scan-scope",
        choices=("startup_targets", "user_downloads", "hygiene_candidates"),
        default="startup_targets",
    )
    pol_chk.add_argument("--byor", dest="byor_path", default=None)
    pol_chk.add_argument("--offline", action="store_true")
    pol_chk.add_argument("--json", action="store_true", dest="as_json")

    # schedule {status, preview, install, remove}
    sch_parser = subparsers.add_parser(
        "schedule",
        help="Manage opt-in, user-scoped, strictly read-only scheduled checks.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sysdoc schedule status\n"
            "  sysdoc schedule preview --preset health-report --interval daily --at 09:00\n"
            "  sysdoc schedule install --preset health-report"
        ),
    )
    sch_sub = sch_parser.add_subparsers(dest="schedule_command", required=True)

    sch_stat = sch_sub.add_parser("status", help="Inspect installed SysDoc read-only schedules.")
    sch_stat.add_argument("--json", action="store_true", dest="as_json")

    sch_prev = sch_sub.add_parser(
        "preview", help="Preview a read-only OS scheduled task/timer/agent definition."
    )
    sch_prev.add_argument("--preset", choices=ALLOWED_SCHEDULE_PRESETS, required=True)
    sch_prev.add_argument("--interval", choices=ALLOWED_INTERVALS, default="daily")
    sch_prev.add_argument("--at", dest="at_time", default="09:00")
    sch_prev.add_argument("--output-dir", default=None)
    sch_prev.add_argument("--baseline", dest="baseline_path", default=None)
    sch_prev.add_argument("--json", action="store_true", dest="as_json")

    sch_inst = sch_sub.add_parser(
        "install", help="Install an opt-in user-scoped read-only scheduled check."
    )
    sch_inst.add_argument("--preset", choices=ALLOWED_SCHEDULE_PRESETS, required=True)
    sch_inst.add_argument("--interval", choices=ALLOWED_INTERVALS, default="daily")
    sch_inst.add_argument("--at", dest="at_time", default="09:00")
    sch_inst.add_argument("--output-dir", default=None)
    sch_inst.add_argument("--baseline", dest="baseline_path", default=None)
    sch_inst.add_argument("--yes", action="store_true")
    sch_inst.add_argument("--json", action="store_true", dest="as_json")

    sch_rem = sch_sub.add_parser(
        "remove", help="Remove an installed user-scoped SysDoc scheduled check."
    )
    sch_rem.add_argument("--preset", choices=ALLOWED_SCHEDULE_PRESETS, required=True)
    sch_rem.add_argument("--yes", action="store_true")
    sch_rem.add_argument("--json", action="store_true", dest="as_json")

    # gui (optional PySide6 desktop interface & stdlib shortcut manager)
    gui_parser = subparsers.add_parser(
        "gui",
        help="Launch the optional SysDoc desktop GUI or manage user-scoped desktop shortcuts.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sysdoc gui\n"
            "  sysdoc gui --mode advanced --theme dark\n"
            "  sysdoc gui shortcut status\n"
            "  sysdoc gui shortcut install"
        ),
    )
    gui_parser.add_argument(
        "--mode",
        choices=("simple", "advanced"),
        default=None,
        help="Override initial display mode (`simple` or `advanced`).",
    )
    gui_parser.add_argument(
        "--theme",
        choices=("system", "dark", "light"),
        default=None,
        help="Override initial color theme (`system`, `dark`, or `light`).",
    )
    gui_sub = gui_parser.add_subparsers(dest="gui_command", required=False)
    gui_sc = gui_sub.add_parser(
        "shortcut",
        help="Manage opt-in, user-scoped System Doctor desktop and launcher shortcuts.",
    )
    gui_sc_sub = gui_sc.add_subparsers(dest="shortcut_action", required=True)
    for sc_act, sc_help in (
        ("status", "Inspect user-scoped System Doctor desktop/launcher shortcut status."),
        ("install", "Create opt-in user-scoped System Doctor desktop/launcher shortcuts."),
        ("remove", "Remove user-scoped System Doctor desktop/launcher shortcuts."),
    ):
        sc_p = gui_sc_sub.add_parser(sc_act, help=sc_help)
        sc_p.add_argument(
            "--no-desktop",
            action="store_true",
            help="Skip user Desktop shortcut target.",
        )
        sc_p.add_argument(
            "--no-start-menu",
            action="store_true",
            help="Skip user Start Menu / Applications menu target.",
        )
        sc_p.add_argument("--json", action="store_true", dest="as_json")

    return parser


def _add_tuning_mutation_flags(sub_parser: argparse.ArgumentParser) -> None:
    grp = sub_parser.add_mutually_exclusive_group(required=False)
    grp.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview change and mint an `sd2.` token (default when `--apply` is omitted).",
    )
    grp.add_argument(
        "--apply",
        action="store_true",
        help="Apply reversible tuning mutation (requires elevated_maintenance lock mode).",
    )
    sub_parser.add_argument("--ttl-seconds", type=int, default=300)
    sub_parser.add_argument("--approval-token", default=None)
    sub_parser.add_argument("--manifest-sha256", default=None)
    sub_parser.add_argument(
        "--yes",
        action="store_true",
        help="Confirm applying an explicit --approval-token in non-interactive mode.",
    )
    sub_parser.add_argument("--json", action="store_true", dest="as_json")


def _add_startup_mutation_flags(sub_parser: argparse.ArgumentParser) -> None:
    grp = sub_parser.add_mutually_exclusive_group(required=True)
    grp.add_argument("--dry-run", action="store_true", help="Preview change and mint sd2. token.")
    grp.add_argument(
        "--apply",
        action="store_true",
        help="Apply startup mutation (requires elevated_maintenance lock mode).",
    )
    sub_parser.add_argument("--ttl-seconds", type=int, default=300)
    sub_parser.add_argument("--approval-token", default=None)
    sub_parser.add_argument("--manifest-sha256", default=None)
    sub_parser.add_argument(
        "--yes",
        action="store_true",
        help="Confirm applying an explicit --approval-token in non-interactive mode.",
    )
    sub_parser.add_argument("--json", action="store_true", dest="as_json")


def _format_cli_error_hint(exc: BaseException) -> str | None:
    """Return plain-English recovery guidance for common failure modes without altering schemas."""
    if isinstance(exc, EnginePinConfigError):
        return (
            "Hint: Provide a 64-character hexadecimal SHA-256 digest (for example from "
            "SHA256SUMS or 'sysdoc engine verify'), or unset SYSDOC_ENGINE_SHA256."
        )
    if isinstance(exc, EngineIntegrityError):
        return (
            "Hint: Verify your installation against SHA256SUMS or run 'sysdoc engine verify'. "
            "If you rebuilt sysdoc-cli locally beside a packaged engine_manifest.json, set "
            "SYSDOC_ALLOW_UNPINNED_ENGINE=1 for local testing."
        )
    if isinstance(exc, EngineBinaryNotFoundError):
        return (
            "Hint: Pass '--engine-bin <path>', set SYSDOC_ENGINE_BIN to your sysdoc-cli binary, "
            "or build the Rust engine from source with 'cargo build --release'."
        )
    if isinstance(exc, EnginePolicyDeniedError):
        if exc.code == "LOCK_MODE_BLOCKED":
            return (
                "Hint: Check 'sysdoc guard status'. Cleanup requires at least 'standard' guard "
                "mode, while startup/tuning/quarantine changes require 'elevated_maintenance' "
                "(set SYSDOC_LOCK_MODE=elevated_maintenance for one CLI session, or switch "
                "Session Guard LockMode in Desktop App -> Settings)."
            )
        if exc.code in ("DENY_ZONE_VIOLATION", "UNSAFE_TARGET"):
            return (
                "Hint: Protected system/user directories and symlinks cannot be modified. "
                "Run 'sysdoc guard status' or 'sysdoc guard deny-zones list' to inspect "
                "protected paths."
            )
        return (
            "Hint: Inspect active guard restrictions with 'sysdoc guard status' and verify "
            "your session LockMode configuration."
        )
    if isinstance(exc, EngineTokenInvalidError):
        return (
            "Hint: Approval tokens (sd2.) are single-use and expire automatically. Re-run with "
            "--dry-run (or interactive --apply) to generate a fresh preview token."
        )
    if isinstance(exc, EngineAuditError):
        return (
            "Hint: SysDoc refuses mutations when the audit log cannot be verified. Run "
            "'sysdoc audit verify' to inspect '<guard_dir>/audit.jsonl'."
        )
    return None


def _print_stderr_error_with_hint(message: str, exc: BaseException) -> None:
    print(f"sysdoc error: {message}", file=sys.stderr)
    hint = _format_cli_error_hint(exc)
    if hint:
        print(hint, file=sys.stderr)


def _handle_engine(args: argparse.Namespace) -> int:
    if args.engine_command == "verify":
        bin_path = resolve_engine_binary(args.engine_bin)
        ver = verify_engine_binary(bin_path)
        client = EngineClient(
            engine_bin=bin_path,
            timeout_seconds=args.timeout,
        )
        caps = client.get_capabilities()
        report: dict[str, object] = {
            "schema_version": 1,
            "status": "success",
            **ver.to_dict(),
            "capabilities": {
                "engine_name": caps.engine_name,
                "engine_version": caps.engine_version,
                "protocol_version": caps.protocol_version,
                "os": caps.platform.os,
                "arch": caps.platform.arch,
                "command_count": len(caps.supported_commands),
            },
        }
        if args.as_json:
            _print_json_envelope(report)
        else:
            print(format_engine_verify(report))
        return 0
    return 2


def main(argv: Sequence[str] | None = None) -> int:
    _ensure_utf8_streams()
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    parser = build_parser()
    args = parser.parse_args(raw_argv)

    try:
        with cli_engine_sha256_scope(args.engine_sha256):
            if args.top_command == "engine":
                return _handle_engine(args)

            if args.top_command == "gui":
                return _handle_gui(args)

            if args.top_command == "env":
                return _handle_env(args)

            if args.top_command == "project":
                return _handle_project(args)

            if args.top_command == "diag":
                return _handle_diag(args, raw_argv)

            if args.top_command == "baseline":
                return _handle_baseline(args)

            if args.top_command == "report":
                return _handle_report(args)

            if args.top_command == "bundle":
                return _handle_bundle(args)

            if args.top_command == "policy":
                return _handle_policy(args)

            if args.top_command == "schedule":
                return _handle_schedule(args)

            if args.top_command == "security" and args.security_command in ("rules", "scan"):
                return _handle_security_lifecycle(args)

            if args.top_command == "system" and args.system_command == "monitor":
                return _handle_system_monitor(args)

            client = EngineClient(
                engine_bin=args.engine_bin,
                timeout_seconds=args.timeout,
            )

            if args.top_command == "capabilities":
                if args.as_json:
                    _print_json_envelope(client.call("capabilities", {}))
                else:
                    print(format_capabilities(client.get_capabilities()))
                return 0

            if args.top_command == "system" and args.system_command == "info":
                sample_cpu = not args.no_cpu_sample
                if args.as_json:
                    _print_json_envelope(
                        client.call("system.info", {"sample_cpu_usage": sample_cpu})
                    )
                else:
                    print(format_system_info(client.get_system_info(sample_cpu_usage=sample_cpu)))
                return 0

            if args.top_command == "system" and args.system_command == "processes":
                return _handle_system_processes(client, args)

            if args.top_command == "guard":
                return _handle_guard(client, args)

            if args.top_command == "audit":
                return _handle_audit(client, args)

            if args.top_command == "storage":
                return _handle_storage(client, args)

            if args.top_command == "startup":
                return _handle_startup(client, args)

            if args.top_command == "hardware":
                return _handle_hardware(client, args)

            if args.top_command == "network":
                return _handle_network(client, args)

            if args.top_command == "logs":
                return _handle_logs(client, args)

            if args.top_command == "tuning":
                return _handle_tuning(client, args)

            if args.top_command == "inventory":
                return _handle_inventory(client, args)

            if args.top_command == "security":
                return _handle_security_posture(client, args)

            if args.top_command == "quarantine":
                return _handle_quarantine(client, args)

            parser.error("Unknown command")
            return 2
    except (
        ProjectValidationError,
        ArtifactOutputError,
        DiagnosticsValidationError,
        BaselineIntegrityError,
        GuardConfigValidationError,
        TuningSetValidationError,
        PolicyValidationError,
    ) as exc:
        if getattr(args, "as_json", False):
            _print_json_envelope(exc.to_error_envelope())
        else:
            print(f"sysdoc error: {exc.message}", file=sys.stderr)
        return 2
    except (
        ProjectError,
        DiagnosticsError,
        BaselineError,
        ReportError,
        BundleError,
        GuardConfigError,
        TuningSetError,
        RulesLifecycleError,
        ScheduleError,
        ShortcutError,
    ) as exc:
        if getattr(args, "as_json", False):
            _print_json_envelope(exc.to_error_envelope())
        else:
            print(f"sysdoc error: {exc.message}", file=sys.stderr)
        explicit_rc = getattr(exc, "exit_code", None)
        if isinstance(explicit_rc, int) and explicit_rc != 0:
            return explicit_rc
        return 2 if exc.code.startswith("INVALID_") else 1
    except EnginePinConfigError as exc:
        if args.top_command == "engine" and getattr(args, "as_json", False):
            _print_json_envelope(exc.to_error_envelope())
        else:
            _print_stderr_error_with_hint(exc.message, exc)
        return int(exc.exit_code)
    except EngineIntegrityError as exc:
        if args.top_command == "engine" and getattr(args, "as_json", False):
            _print_json_envelope(exc.to_error_envelope())
        else:
            _print_stderr_error_with_hint(exc.message, exc)
        return int(exc.exit_code)
    except (
        EnginePolicyDeniedError,
        EngineTokenInvalidError,
        EngineAuditError,
    ) as exc:
        _print_stderr_error_with_hint(str(exc), exc)
        return int(exc.exit_code)
    except EngineBinaryNotFoundError as exc:
        _print_stderr_error_with_hint(str(exc), exc)
        return 1
    except SysDocEngineError as exc:
        _print_stderr_error_with_hint(str(exc), exc)
        return 1
    except ValueError as exc:
        print(f"sysdoc error: {exc}", file=sys.stderr)
        return 2


def _build_process_query_args(args: argparse.Namespace, *, sample_cpu: bool) -> dict[str, object]:
    proc_args: dict[str, object] = {
        "limit": args.limit,
        "sort_by": SORT_ALIASES[args.sort],
        "sample_cpu_usage": sample_cpu,
    }
    if args.name_contains is not None:
        proc_args["name_contains"] = args.name_contains
    if args.status is not None:
        proc_args["status"] = args.status
    if args.min_cpu_percent is not None:
        proc_args["min_cpu_percent"] = args.min_cpu_percent
    if args.min_memory_bytes is not None:
        proc_args["min_memory_bytes"] = args.min_memory_bytes
    return proc_args


def _handle_system_processes(client: EngineClient, args: argparse.Namespace) -> int:
    sample_cpu = not args.no_cpu_sample
    proc_args = _build_process_query_args(args, sample_cpu=sample_cpu)
    if args.as_json:
        _print_json_envelope(client.call("system.processes", proc_args))
    else:
        snapshot = client.get_system_processes(
            limit=args.limit,
            sort_by=SORT_ALIASES[args.sort],
            name_contains=args.name_contains,
            status=args.status,
            min_cpu_percent=args.min_cpu_percent,
            min_memory_bytes=args.min_memory_bytes,
            sample_cpu_usage=sample_cpu,
        )
        print(format_system_processes(snapshot))
    return 0


def _handle_system_monitor(args: argparse.Namespace) -> int:
    if not math.isfinite(args.interval) or args.interval < 0.2:
        print("sysdoc error: --interval must be >= 0.2 seconds.", file=sys.stderr)
        return 2
    if args.iterations is not None and args.iterations < 1:
        print("sysdoc error: --iterations must be >= 1 when specified.", file=sys.stderr)
        return 2

    proc_args = _build_process_query_args(args, sample_cpu=True)

    try:
        with SessionEngineClient(
            engine_bin=args.engine_bin,
            timeout_seconds=args.timeout,
        ) as session:
            iteration = 0
            while True:
                iteration += 1
                info_env = session.call("system.info", {"sample_cpu_usage": True})
                proc_env = session.call("system.processes", proc_args)
                assert info_env.data is not None and proc_env.data is not None

                if args.as_json:
                    tick_obj = {
                        "protocol_version": 1,
                        "status": "success",
                        "iteration": iteration,
                        "timestamp_epoch_ms": proc_env.timestamp_epoch_ms,
                        "system": info_env.data,
                        "processes": proc_env.data,
                    }
                    print(
                        json.dumps(tick_obj, separators=(",", ":"), ensure_ascii=False),
                        flush=True,
                    )
                else:
                    if iteration > 1:
                        print()
                    info_model = SystemInfoData.from_dict(info_env.data)
                    proc_model = SystemProcessesData.from_dict(proc_env.data)
                    print(format_monitor_tick(iteration, info_model, proc_model), flush=True)

                if args.iterations is not None and iteration >= args.iterations:
                    break
                time.sleep(args.interval)
    except KeyboardInterrupt:
        return 0
    return 0


def _handle_audit(client: EngineClient, args: argparse.Namespace) -> int:
    if args.audit_command == "verify":
        if args.as_json:
            envelope = client.call("audit.verify", {})
            _print_json_envelope(envelope)
            if envelope.data and not envelope.data.get("valid", False):
                return int(ExitCode.AUDIT_ERROR)
            return 0
        report = client.verify_audit()
        print(format_audit_verify(report))
        return 0 if report.valid else int(ExitCode.AUDIT_ERROR)

    if args.audit_command == "list":
        if args.as_json:
            _print_json_envelope(client.call("audit.list", {"limit": args.limit}))
        else:
            print(format_audit_list(client.list_audit(limit=args.limit)))
        return 0

    return 2


def _handle_storage(client: EngineClient, args: argparse.Namespace) -> int:
    if args.storage_command in ("analyze", "analyse"):
        req_args: dict[str, object] = {
            "max_depth": args.max_depth,
            "top_n": args.top,
            "max_entries": args.max_entries,
        }
        if args.path is not None:
            req_args["path"] = args.path
        if args.as_json:
            _print_json_envelope(client.call("storage.analyze", req_args))
        else:
            data = client.analyze_storage(
                path=args.path,
                max_depth=args.max_depth,
                top_n=args.top,
                max_entries=args.max_entries,
            )
            print(format_storage_analyze(data))
        return 0

    if args.storage_command == "tree":
        tree_args: dict[str, object] = {
            "max_depth": args.max_depth,
            "top_dirs": args.top_dirs,
            "top_files": args.top_files,
            "max_entries": args.max_entries,
            "find_duplicates": args.find_duplicates,
            "min_duplicate_bytes": args.min_duplicate_bytes,
            "max_duplicate_groups": args.max_duplicate_groups,
        }
        if args.path is not None:
            tree_args["path"] = args.path
        if args.as_json:
            _print_json_envelope(client.call("storage.tree", tree_args))
        else:
            tree_data = client.get_storage_tree(
                path=args.path,
                max_depth=args.max_depth,
                top_dirs=args.top_dirs,
                top_files=args.top_files,
                max_entries=args.max_entries,
                find_duplicates=args.find_duplicates,
                min_duplicate_bytes=args.min_duplicate_bytes,
                max_duplicate_groups=args.max_duplicate_groups,
            )
            print(format_storage_tree(tree_data))
        return 0

    if args.storage_command == "clean":
        if args.dry_run:
            preview_args: dict[str, object] = {
                "min_age_seconds": args.min_age_seconds,
                "max_candidates": args.max_candidates,
                "ttl_seconds": args.ttl_seconds,
            }
            if args.categories:
                preview_args["categories"] = args.categories
            if args.as_json:
                _print_json_envelope(client.call("storage.preview", preview_args))
            else:
                preview = client.preview_storage_clean(
                    categories=args.categories,
                    min_age_seconds=args.min_age_seconds,
                    max_candidates=args.max_candidates,
                    ttl_seconds=args.ttl_seconds,
                )
                print(format_storage_preview(preview))
            return 0

        if args.apply:
            return _handle_storage_apply(client, args)

    if args.storage_command == "bloat":
        return _handle_storage_bloat(client, args)

    return 2


def _resolve_bloat_workspace_path(profile: str, raw_path: str | None) -> str | None:
    if profile == "dev-caches":
        # Preserve raw_path when explicitly provided so the engine rejects it per Adjustment #1.
        return raw_path
    target = raw_path if raw_path is not None else "."
    return os.path.abspath(os.path.expanduser(target))


def _handle_storage_bloat(client: EngineClient, args: argparse.Namespace) -> int:
    sub = args.bloat_command
    if sub == "profiles":
        if args.as_json:
            _print_json_envelope(
                {
                    "schema_version": 1,
                    "status": "success",
                    "profiles": list(BUILTIN_BLOAT_PROFILES),
                }
            )
        else:
            print(format_bloat_profiles(BUILTIN_BLOAT_PROFILES))
        return 0

    if sub in ("analyze", "analyse"):
        resolved_path = _resolve_bloat_workspace_path(args.profile, args.path)
        req_args: dict[str, object] = {
            "max_depth": args.max_depth,
            "top_n": args.top,
            "max_entries": args.max_entries,
            "profile": args.profile,
        }
        if resolved_path is not None:
            req_args["path"] = resolved_path
        if args.as_json:
            _print_json_envelope(client.call("storage.analyze", req_args))
        else:
            data = client.analyze_storage(
                path=resolved_path,
                max_depth=args.max_depth,
                top_n=args.top,
                max_entries=args.max_entries,
                profile=args.profile,
            )
            print(format_storage_analyze(data))
        return 0

    if sub == "clean":
        resolved_root = _resolve_bloat_workspace_path(args.profile, args.path)
        if args.apply:
            return _handle_storage_apply(
                client,
                args,
                profile=args.profile,
                root_path=resolved_root,
            )
        # Default to safe read-only preview when `--apply` is omitted or `--dry-run` is passed.
        preview_args: dict[str, object] = {
            "min_age_seconds": args.min_age_seconds,
            "max_candidates": args.max_candidates,
            "ttl_seconds": args.ttl_seconds,
            "profile": args.profile,
        }
        if resolved_root is not None:
            preview_args["root_path"] = resolved_root
        if args.as_json:
            _print_json_envelope(client.call("storage.preview", preview_args))
        else:
            preview = client.preview_storage_clean(
                min_age_seconds=args.min_age_seconds,
                max_candidates=args.max_candidates,
                ttl_seconds=args.ttl_seconds,
                profile=args.profile,
                root_path=resolved_root,
            )
            print(format_storage_preview(preview))
        return 0

    return 2


def _handle_storage_apply(
    client: EngineClient,
    args: argparse.Namespace,
    *,
    profile: str | None = None,
    root_path: str | None = None,
) -> int:
    if args.approval_token is not None:
        if not args.manifest_sha256:
            print(
                "sysdoc error: --manifest-sha256 is required when --approval-token is passed.",
                file=sys.stderr,
            )
            return 2
        if not args.yes:
            if not sys.stdin.isatty():
                print(
                    "sysdoc error: non-interactive --apply requires --yes alongside "
                    "--approval-token and --manifest-sha256.",
                    file=sys.stderr,
                )
                return 2
            reply = _prompt_confirmation(
                f"Type 'yes' to apply cleanup manifest {args.manifest_sha256}: "
            )
            if reply != "yes":
                print("Cleanup aborted; no files were modified.")
                return 1

        if args.as_json:
            envelope = client.call(
                "storage.apply",
                {
                    "approval_token": args.approval_token,
                    "manifest_sha256": args.manifest_sha256,
                    "confirm": True,
                },
            )
            _print_json_envelope(envelope)
        else:
            applied = client.apply_storage_clean(
                approval_token=args.approval_token,
                manifest_sha256=args.manifest_sha256,
                confirm=True,
            )
            print(format_storage_apply(applied))
        return 0

    if not sys.stdin.isatty():
        print(
            "sysdoc error: --apply in non-interactive mode requires --approval-token, "
            "--manifest-sha256, and --yes (run --dry-run first to inspect candidates).",
            file=sys.stderr,
        )
        return 2

    preview = client.preview_storage_clean(
        categories=getattr(args, "categories", None),
        min_age_seconds=args.min_age_seconds,
        max_candidates=args.max_candidates,
        ttl_seconds=args.ttl_seconds,
        profile=profile,
        root_path=root_path,
    )

    if preview.total_candidates == 0:
        if args.as_json:
            _print_json_envelope(
                {
                    "status": "no_op",
                    "total_candidates": 0,
                    "estimated_reclaimable_bytes": 0,
                    "message": "No eligible temporary or cache items found to clean.",
                }
            )
        else:
            print("No eligible temporary or cache items found to clean (0 B reclaimable).")
        return 0

    if not preview.lock_mode_allows_apply:
        print(
            f"sysdoc error: lock mode '{preview.lock_mode}' blocks storage cleanup apply.",
            file=sys.stderr,
        )
        print(
            "Hint: Run 'sysdoc guard status'. Cleanup requires 'standard' or "
            "'elevated_maintenance' guard mode (set SYSDOC_LOCK_MODE=standard or update "
            "Desktop App -> Settings -> Session Guard LockMode).",
            file=sys.stderr,
        )
        return int(ExitCode.POLICY_DENIED)

    print(format_storage_preview(preview))
    print()
    reclaim_fmt = format_bytes(preview.estimated_reclaimable_bytes)
    reply = _prompt_confirmation(
        f"Type 'yes' to permanently delete {preview.total_candidates} items ({reclaim_fmt}): "
    )
    if reply != "yes":
        print("Cleanup aborted; no files were modified.")
        return 1

    if args.as_json:
        envelope = client.call(
            "storage.apply",
            {
                "approval_token": preview.approval_token,
                "manifest_sha256": preview.manifest_sha256,
                "confirm": True,
            },
        )
        _print_json_envelope(envelope)
    else:
        applied = client.apply_storage_clean(
            approval_token=preview.approval_token,
            manifest_sha256=preview.manifest_sha256,
            confirm=True,
        )
        print(format_storage_apply(applied))
    return 0


def _handle_startup(client: EngineClient, args: argparse.Namespace) -> int:
    cmd = args.startup_command
    if cmd == "list":
        req_args: dict[str, object] = {
            "scope": args.scope,
            "state": args.state,
            "modifiable_only": args.modifiable_only,
        }
        if args.as_json:
            _print_json_envelope(client.call("startup.list", req_args))
        else:
            report = client.list_startup(
                scope=args.scope,
                state=args.state,
                modifiable_only=args.modifiable_only,
            )
            print(format_startup_list(report))
        return 0

    if cmd == "backups":
        b_args: dict[str, object] = {"limit": args.limit}
        if args.entry_id is not None:
            b_args["entry_id"] = args.entry_id
        if args.as_json:
            _print_json_envelope(client.call("startup.backups", b_args))
        else:
            backups = client.list_startup_backups(limit=args.limit, entry_id=args.entry_id)
            print(format_startup_backups(backups))
        return 0

    if cmd in ("disable", "enable", "restore"):
        entry_id = getattr(args, "entry_id", None)
        backup_id = getattr(args, "backup_id", None)
        if args.dry_run:
            p_args: dict[str, object] = {
                "action": cmd,
                "ttl_seconds": args.ttl_seconds,
            }
            if entry_id is not None:
                p_args["entry_id"] = entry_id
            if backup_id is not None:
                p_args["backup_id"] = backup_id
            if args.as_json:
                _print_json_envelope(client.call("startup.preview", p_args))
            else:
                preview = client.preview_startup(
                    action=cmd,
                    entry_id=entry_id,
                    backup_id=backup_id,
                    ttl_seconds=args.ttl_seconds,
                )
                print(format_startup_preview(preview))
            return 0

        if args.apply:
            return _handle_startup_apply(client, args, action=cmd)

    return 2


def _handle_startup_apply(
    client: EngineClient,
    args: argparse.Namespace,
    *,
    action: str,
) -> int:
    if args.approval_token is not None:
        if not args.manifest_sha256:
            print(
                "sysdoc error: --manifest-sha256 is required when --approval-token is passed.",
                file=sys.stderr,
            )
            return 2
        if not args.yes:
            if not sys.stdin.isatty():
                print(
                    "sysdoc error: non-interactive --apply requires --yes alongside "
                    "--approval-token and --manifest-sha256.",
                    file=sys.stderr,
                )
                return 2
            reply = _prompt_confirmation(
                f"Type 'yes' to apply startup {action} manifest {args.manifest_sha256}: "
            )
            if reply != "yes":
                print("Startup mutation aborted; no changes were applied.")
                return 1

        if args.as_json:
            envelope = client.call(
                "startup.apply",
                {
                    "approval_token": args.approval_token,
                    "manifest_sha256": args.manifest_sha256,
                    "confirm": True,
                },
            )
            _print_json_envelope(envelope)
        else:
            applied = client.apply_startup(
                approval_token=args.approval_token,
                manifest_sha256=args.manifest_sha256,
                confirm=True,
            )
            print(format_startup_apply(applied))
        return 0

    if not sys.stdin.isatty():
        print(
            "sysdoc error: --apply in non-interactive mode requires --approval-token, "
            "--manifest-sha256, and --yes (run --dry-run first to inspect changes).",
            file=sys.stderr,
        )
        return 2

    entry_id = getattr(args, "entry_id", None)
    backup_id = getattr(args, "backup_id", None)
    preview = client.preview_startup(
        action=action,
        entry_id=entry_id,
        backup_id=backup_id,
        ttl_seconds=args.ttl_seconds,
    )

    if not preview.lock_mode_allows_apply:
        print(
            f"sysdoc error: lock mode '{preview.lock_mode}' blocks startup mutations "
            "(elevated_maintenance required).",
            file=sys.stderr,
        )
        print(
            "Hint: Set SYSDOC_LOCK_MODE=elevated_maintenance for this CLI session or switch "
            "Desktop App -> Settings -> Session Guard LockMode.",
            file=sys.stderr,
        )
        return int(ExitCode.POLICY_DENIED)

    print(format_startup_preview(preview))
    print()
    reply = _prompt_confirmation(
        f"Type 'yes' to {action} user startup entry '{preview.name}' ({preview.entry_id}): "
    )
    if reply != "yes":
        print("Startup mutation aborted; no changes were applied.")
        return 1

    if args.as_json:
        envelope = client.call(
            "startup.apply",
            {
                "approval_token": preview.approval_token,
                "manifest_sha256": preview.manifest_sha256,
                "confirm": True,
            },
        )
        _print_json_envelope(envelope)
    else:
        applied = client.apply_startup(
            approval_token=preview.approval_token,
            manifest_sha256=preview.manifest_sha256,
            confirm=True,
        )
        print(format_startup_apply(applied))
    return 0


def _handle_env(args: argparse.Namespace) -> int:
    if args.env_command == "check":
        report = check_environment(stack=args.stack)
        if args.as_json:
            _print_json_envelope(report.to_dict())
        else:
            print(format_env_check(report))
        return 0
    return 2


def _handle_hardware(client: EngineClient, args: argparse.Namespace) -> int:
    cmd = args.hardware_command
    if cmd == "inventory":
        if args.as_json:
            _print_json_envelope(client.call("hardware.inventory", {}))
        else:
            print(format_hardware_inventory(client.get_hardware_inventory()))
        return 0

    if cmd == "sensors":
        if args.as_json:
            _print_json_envelope(client.call("hardware.sensors", {}))
        else:
            print(format_hardware_sensors(client.get_hardware_sensors()))
        return 0

    if cmd == "power":
        if args.as_json:
            _print_json_envelope(client.call("hardware.power_state", {}))
        else:
            print(format_hardware_power_state(client.get_hardware_power_state()))
        return 0

    return 2


def _handle_network(client: EngineClient, args: argparse.Namespace) -> int:
    cmd = args.network_command
    if cmd == "interfaces":
        if args.as_json:
            _print_json_envelope(client.call("network.interfaces", {}))
        else:
            print(format_network_interfaces(client.get_network_interfaces()))
        return 0

    if cmd == "connections":
        conn_args: dict[str, object] = {
            "listening_only": args.listening_only,
            "limit": args.limit,
        }
        if args.protocol is not None:
            conn_args["protocol"] = args.protocol
        if args.port is not None:
            conn_args["port"] = args.port
        if args.pid is not None:
            conn_args["pid"] = args.pid

        if args.as_json:
            _print_json_envelope(client.call("network.connections", conn_args))
        else:
            data = client.get_network_connections(
                protocol=args.protocol,
                listening_only=args.listening_only,
                port=args.port,
                pid=args.pid,
                limit=args.limit,
            )
            print(format_network_connections(data))
        return 0

    return 2


def _handle_logs(client: EngineClient, args: argparse.Namespace) -> int:
    if args.logs_command == "recent":
        include_dumps = not args.no_crash_dumps
        req_args: dict[str, object] = {
            "limit": args.limit,
            "since_hours": args.since_hours,
            "severity": args.severity,
            "include_crash_dumps": include_dumps,
        }
        if args.as_json:
            _print_json_envelope(client.call("logs.recent", req_args))
        else:
            data = client.get_logs_recent(
                limit=args.limit,
                since_hours=args.since_hours,
                severity=args.severity,
                include_crash_dumps=include_dumps,
            )
            print(format_logs_recent(data))
        return 0
    return 2


def _extract_diag_workload_command(
    raw_argv: Sequence[str],
    remainder: Sequence[str],
) -> list[str] | None:
    has_dash_sep = "--" in raw_argv
    rem = list(remainder)
    if rem and rem[0] == "--":
        rem = rem[1:]
    if has_dash_sep:
        if not rem:
            raise DiagnosticsValidationError(
                "EMPTY_WORKLOAD_COMMAND",
                "Expected a workload command after `--`, got nothing.",
            )
        return rem
    if rem:
        return rem
    return None


def _handle_diag(args: argparse.Namespace, raw_argv: Sequence[str]) -> int:
    if args.diag_command == "record":
        workload_cmd = _extract_diag_workload_command(raw_argv, args.workload_remainder)
        receipt = record_workload_trace(
            args.output,
            duration_seconds=args.duration,
            interval_seconds=args.interval,
            max_samples=args.max_samples,
            process_limit=args.process_limit,
            workload_command=workload_cmd,
            engine_bin=args.engine_bin,
            engine_timeout_seconds=args.timeout,
        )
        if args.as_json:
            _print_json_envelope(receipt.to_dict())
        else:
            print(format_diag_record_receipt(receipt))
        return 0

    if args.diag_command == "analyze":
        report = analyze_trace_file(args.trace_path)
        if args.as_json:
            _print_json_envelope(report.to_dict())
        else:
            print(format_diag_analysis(report))
        return 0

    if args.diag_command == "compare":
        cmp_report = compare_trace_files(
            args.baseline_path,
            args.candidate_path,
            metric_name=args.metric_name,
            baseline_metric=args.baseline_metric,
            candidate_metric=args.candidate_metric,
            higher_is_better=args.higher_is_better,
            max_cpu_delta=args.max_cpu_delta,
            max_temp_delta=args.max_temp_delta,
        )
        if args.as_json:
            _print_json_envelope(cmp_report.to_dict())
        else:
            print(format_diag_compare(cmp_report))
        return 0

    return 2


def _handle_baseline(args: argparse.Namespace) -> int:
    if args.baseline_command == "capture":
        receipt = capture_baseline(
            args.output,
            label=args.label,
            engine_bin=args.engine_bin,
            timeout_seconds=args.timeout,
        )
        if args.as_json:
            _print_json_envelope(receipt.to_dict())
        else:
            print(format_baseline_capture_receipt(receipt))
        return 0

    if args.baseline_command == "diff":
        diff_rep = diff_baseline(
            args.baseline_path,
            against_path=args.against_path,
            engine_bin=args.engine_bin,
            timeout_seconds=args.timeout,
        )
        if args.as_json:
            _print_json_envelope(diff_rep.to_dict())
        else:
            print(format_baseline_diff(diff_rep))
        return 0

    return 2


def _handle_report(args: argparse.Namespace) -> int:
    if args.report_command == "generate":
        report_data = collect_health_report_data(
            since_hours=args.since_hours,
            trace_path=args.trace_path,
            baseline_path=args.baseline_path,
            engine_bin=args.engine_bin,
            timeout_seconds=args.timeout,
        )
        # Adjustment #6: consistent `--output` + `--json` semantics
        if args.output is None:
            if args.as_json or args.report_format == "json":
                _print_json_envelope(report_data)
            else:
                print(render_health_report_markdown(report_data))
            return 0

        receipt = write_health_report_file(
            report_data,
            args.output,
            report_format=args.report_format,
        )
        if args.as_json:
            _print_json_envelope(receipt.to_dict())
        else:
            print(format_report_write_receipt(receipt))
        return 0

    return 2


def _handle_bundle(args: argparse.Namespace) -> int:
    if args.bundle_command == "export":
        receipt = export_support_bundle(
            args.output,
            redact=args.redact,
            archive_format=args.archive_format,
            since_hours=args.since_hours,
            trace_path=args.trace_path,
            baseline_path=args.baseline_path,
            engine_bin=args.engine_bin,
            timeout_seconds=args.timeout,
        )
        if args.as_json:
            _print_json_envelope(receipt.to_dict())
        else:
            print(format_bundle_export_receipt(receipt))
        return 0

    if args.bundle_command == "verify":
        ver_report = verify_support_bundle(args.bundle_path)
        if args.as_json:
            _print_json_envelope(ver_report.to_dict())
        else:
            print(format_bundle_verify_report(ver_report))
        return 0 if ver_report.valid else 1

    return 2


def _handle_project(args: argparse.Namespace) -> int:
    try:
        if args.project_command == "create":
            result = scaffold_project(
                stack=args.stack,
                name=args.name,
                base_dir=args.base_dir,
                profile_spec=args.profile_spec,
                no_git=args.no_git,
                no_venv=args.no_venv,
                no_cargo_init=args.no_cargo_init,
                dry_run=args.dry_run,
                force=args.force,
            )
            if args.as_json:
                _print_json_envelope(result.to_dict())
            else:
                print(format_project_create(result))
            return 0

        if args.project_command == "profiles":
            if args.profiles_command == "list":
                profiles = list_builtin_profiles()
                if args.as_json:
                    _print_json_envelope(
                        {
                            "schema_version": 1,
                            "status": "success",
                            "profiles": [p.to_dict() for p in profiles],
                        }
                    )
                else:
                    print(format_profiles_list(profiles))
                return 0

            if args.profiles_command == "show":
                profile = resolve_profile(args.profile_spec)
                if args.as_json:
                    _print_json_envelope(
                        {
                            "schema_version": 1,
                            "status": "success",
                            "profile": profile.to_dict(),
                        }
                    )
                else:
                    print(format_profile_detail(profile))
                return 0
    except ProjectError:
        raise
    except OSError as exc:
        raise ProjectError("FILESYSTEM_ERROR", str(exc)) from exc

    return 2


def _handle_guard(client: EngineClient, args: argparse.Namespace) -> int:
    if args.guard_command == "status":
        if args.as_json:
            _print_json_envelope(client.call("guard.status", {}))
        else:
            print(format_guard_status(client.get_guard_status()))
        return 0

    if args.guard_command == "deny-zones":
        dz_cmd = args.deny_zones_command
        if dz_cmd == "list":
            rep = list_user_deny_zones(client)
        elif dz_cmd == "add":
            rep = add_user_deny_zone(client, args.path)
        elif dz_cmd == "remove":
            rep = remove_user_deny_zone(client, args.path)
        else:
            return 2

        if args.as_json:
            _print_json_envelope(rep)
        else:
            print(format_guard_deny_zones(rep))
        return 0

    return 2


def _handle_tuning(client: EngineClient, args: argparse.Namespace) -> int:
    cmd = args.tuning_command
    if cmd == "list":
        if args.as_json:
            _print_json_envelope(client.call("tuning.list", {}))
        else:
            print(format_tuning_list(client.list_tuning()))
        return 0

    if cmd == "backups":
        b_args: dict[str, object] = {"limit": args.limit}
        if args.lever_id is not None:
            b_args["lever_id"] = args.lever_id
        if args.as_json:
            _print_json_envelope(client.call("tuning.backups", b_args))
        else:
            print(
                format_tuning_backups(
                    client.list_tuning_backups(limit=args.limit, lever_id=args.lever_id)
                )
            )
        return 0

    if cmd == "power" and args.tuning_power_command == "set":
        if args.apply:
            return _handle_tuning_mutation_apply(
                client,
                args,
                action="apply",
                lever_id=POWER_ACTIVE_PLAN_LEVER_ID,
                target_value_id=args.plan_id,
                backup_id=None,
            )
        p_args: dict[str, object] = {
            "action": "apply",
            "lever_id": POWER_ACTIVE_PLAN_LEVER_ID,
            "target_value_id": args.plan_id,
            "ttl_seconds": args.ttl_seconds,
        }
        if args.as_json:
            _print_json_envelope(client.call("tuning.preview", p_args))
        else:
            preview = client.preview_tuning(
                action="apply",
                lever_id=POWER_ACTIVE_PLAN_LEVER_ID,
                target_value_id=args.plan_id,
                ttl_seconds=args.ttl_seconds,
            )
            print(format_tuning_preview(preview))
        return 0

    if cmd == "restore":
        if args.apply:
            return _handle_tuning_mutation_apply(
                client,
                args,
                action="restore",
                lever_id=None,
                target_value_id=None,
                backup_id=args.backup_id,
            )
        r_args: dict[str, object] = {
            "action": "restore",
            "backup_id": args.backup_id,
            "ttl_seconds": args.ttl_seconds,
        }
        if args.as_json:
            _print_json_envelope(client.call("tuning.preview", r_args))
        else:
            preview = client.preview_tuning(
                action="restore",
                backup_id=args.backup_id,
                ttl_seconds=args.ttl_seconds,
            )
            print(format_tuning_preview(preview))
        return 0

    if cmd == "startup-set":
        return _handle_startup_set(client, args)

    return 2


def _handle_tuning_mutation_apply(
    client: EngineClient,
    args: argparse.Namespace,
    *,
    action: str,
    lever_id: str | None,
    target_value_id: str | None,
    backup_id: str | None,
) -> int:
    if args.approval_token is not None:
        if not args.manifest_sha256:
            print(
                "sysdoc error: --manifest-sha256 is required when --approval-token is passed.",
                file=sys.stderr,
            )
            return 2
        if not args.yes:
            if not sys.stdin.isatty():
                print(
                    "sysdoc error: non-interactive --apply requires --yes alongside "
                    "--approval-token and --manifest-sha256.",
                    file=sys.stderr,
                )
                return 2
            reply = _prompt_confirmation(
                f"Type 'yes' to apply tuning {action} manifest {args.manifest_sha256}: "
            )
            if reply != "yes":
                print("Tuning mutation aborted; no changes were applied.")
                return 1

        if args.as_json:
            envelope = client.call(
                "tuning.apply",
                {
                    "approval_token": args.approval_token,
                    "manifest_sha256": args.manifest_sha256,
                    "confirm": True,
                },
            )
            _print_json_envelope(envelope)
        else:
            applied = client.apply_tuning(
                approval_token=args.approval_token,
                manifest_sha256=args.manifest_sha256,
                confirm=True,
            )
            print(format_tuning_apply(applied))
        return 0

    if not sys.stdin.isatty():
        print(
            "sysdoc error: --apply in non-interactive mode requires --approval-token, "
            "--manifest-sha256, and --yes (run --dry-run first to inspect changes).",
            file=sys.stderr,
        )
        return 2

    preview = client.preview_tuning(
        action=action,
        lever_id=lever_id,
        target_value_id=target_value_id,
        backup_id=backup_id,
        ttl_seconds=args.ttl_seconds,
    )
    if not preview.lock_mode_allows_apply:
        print(
            f"sysdoc error: lock mode '{preview.lock_mode}' blocks tuning mutations "
            "(elevated_maintenance required).",
            file=sys.stderr,
        )
        print(
            "Hint: Set SYSDOC_LOCK_MODE=elevated_maintenance for this CLI session or switch "
            "Desktop App -> Settings -> Session Guard LockMode.",
            file=sys.stderr,
        )
        return int(ExitCode.POLICY_DENIED)

    print(format_tuning_preview(preview))
    print()
    reply = _prompt_confirmation(
        f"Type 'yes' to {action} tuning lever '{preview.lever_id}' -> "
        f"'{preview.proposed_value_id}': "
    )
    if reply != "yes":
        print("Tuning mutation aborted; no changes were applied.")
        return 1

    if args.as_json:
        envelope = client.call(
            "tuning.apply",
            {
                "approval_token": preview.approval_token,
                "manifest_sha256": preview.manifest_sha256,
                "confirm": True,
            },
        )
        _print_json_envelope(envelope)
    else:
        applied = client.apply_tuning(
            approval_token=preview.approval_token,
            manifest_sha256=preview.manifest_sha256,
            confirm=True,
        )
        print(format_tuning_apply(applied))
    return 0


def _handle_startup_set(client: EngineClient, args: argparse.Namespace) -> int:
    sub = args.startup_set_command
    if sub == "preview":
        rep = preview_startup_set(
            client,
            entry_ids=args.entry_ids,
            action=args.action,
            ttl_seconds=args.ttl_seconds,
        )
        if args.as_json:
            _print_json_envelope(rep.to_dict())
        else:
            print(format_startup_set_preview(rep))
        return 0

    if sub == "apply":
        if not args.yes:
            if not sys.stdin.isatty():
                print(
                    "sysdoc error: non-interactive `tuning startup-set apply` requires --yes.",
                    file=sys.stderr,
                )
                return 2
            reply = _prompt_confirmation(
                f"Type 'yes' to {args.action} {len(args.entry_ids)} user startup entry/entries "
                f"(rollback receipt -> {args.output}): "
            )
            if reply != "yes":
                print("Startup-set apply aborted; no changes were applied.")
                return 1

        result = apply_startup_set(
            client,
            entry_ids=args.entry_ids,
            output_manifest_path=args.output,
            action=args.action,
            ttl_seconds=args.ttl_seconds,
        )
        if args.as_json:
            _print_json_envelope(result.to_dict())
        else:
            print(format_startup_set_apply(result))
            if result.status == "partial_failure":
                print(
                    f"sysdoc error: startup-set apply failed on '{result.failed_entry_id}'; "
                    f"partial rollback receipt saved to '{result.output_path}'.",
                    file=sys.stderr,
                )
        return result.exit_code

    if sub == "restore":
        verified_path, parsed = load_and_verify_startup_set_receipt(args.receipt_path)
        count = len(parsed.get("applied_entries", []))
        if not args.yes:
            if not sys.stdin.isatty():
                print(
                    "sysdoc error: non-interactive `tuning startup-set restore` requires --yes.",
                    file=sys.stderr,
                )
                return 2
            reply = _prompt_confirmation(
                f"Type 'yes' to restore {count} user startup entry/entries from '{verified_path}': "
            )
            if reply != "yes":
                print("Startup-set restore aborted; no changes were applied.")
                return 1

        res = restore_startup_set(client, verified_path, ttl_seconds=args.ttl_seconds)
        if args.as_json:
            _print_json_envelope(res.to_dict())
        else:
            print(format_startup_set_restore(res))
        return 0

    return 2


def _handle_inventory(client: EngineClient, args: argparse.Namespace) -> int:
    sub = args.inventory_command
    if sub == "services":
        req: dict[str, object] = {"limit": args.limit}
        if args.scope is not None:
            req["scope"] = args.scope
        if args.state is not None:
            req["state"] = args.state
        if args.start_mode is not None:
            req["start_mode"] = args.start_mode
        if args.name_contains is not None:
            req["name_contains"] = args.name_contains
        if args.as_json:
            _print_json_envelope(client.call("services.list", req))
        else:
            print(
                format_services_list(
                    client.list_services(
                        scope=args.scope,
                        state=args.state,
                        start_mode=args.start_mode,
                        name_contains=args.name_contains,
                        limit=args.limit,
                    )
                )
            )
        return 0

    if sub == "tasks":
        req_t: dict[str, object] = {"limit": args.limit}
        if args.scope is not None:
            req_t["scope"] = args.scope
        if args.state is not None:
            req_t["state"] = args.state
        if args.name_contains is not None:
            req_t["name_contains"] = args.name_contains
        if args.as_json:
            _print_json_envelope(client.call("tasks.list", req_t))
        else:
            print(
                format_tasks_list(
                    client.list_tasks(
                        scope=args.scope,
                        state=args.state,
                        name_contains=args.name_contains,
                        limit=args.limit,
                    )
                )
            )
        return 0

    if sub == "packages":
        req_p: dict[str, object] = {"limit": args.limit}
        if args.source is not None:
            req_p["source"] = args.source
        if args.name_contains is not None:
            req_p["name_contains"] = args.name_contains
        if args.as_json:
            _print_json_envelope(client.call("packages.list", req_p))
        else:
            print(
                format_packages_list(
                    client.list_packages(
                        source=args.source,
                        name_contains=args.name_contains,
                        limit=args.limit,
                    )
                )
            )
        return 0

    return 2


def _handle_security_posture(client: EngineClient, args: argparse.Namespace) -> int:
    if args.security_command == "posture":
        inc_hygiene = not args.no_hygiene
        if args.as_json:
            _print_json_envelope(client.call("security.posture", {"include_hygiene": inc_hygiene}))
        else:
            print(format_security_posture(client.get_security_posture(include_hygiene=inc_hygiene)))
        return 0
    return 2


def _handle_security_lifecycle(args: argparse.Namespace) -> int:
    if args.security_command == "rules":
        rcmd = args.security_rules_command
        if rcmd == "status":
            stat_obj = get_managed_rules_status(
                engine_bin=args.engine_bin,
                timeout_seconds=args.timeout,
            )
            if args.as_json:
                _print_json_envelope(stat_obj)
            else:
                print(format_rules_status(stat_obj))
            return 0

        if rcmd == "verify":
            rep = verify_rules_pack(
                args.rules_dir,
                engine_bin=args.engine_bin,
                timeout_seconds=args.timeout,
            )
            if args.as_json:
                _print_json_envelope(
                    {
                        "schema_version": 1,
                        "status": "success" if rep.valid else "error",
                        "data": rep,
                    }
                )
            else:
                print(format_rules_verify(rep))
            return 0 if rep.valid else 1

        if rcmd == "update":
            upd = update_managed_rules(
                repo=args.repo,
                version=args.version,
                expected_archive_sha256=args.expected_sha256,
                engine_bin=args.engine_bin,
                timeout_seconds=max(args.timeout, 25.0),
            )
            if args.as_json:
                _print_json_envelope(upd)
            else:
                print(format_rules_update(upd))
            return 0

    if args.security_command == "scan":
        scan_rep, upd_receipt = execute_security_scan(
            scope=args.scope,
            paths=args.paths,
            byor_path=args.byor_path,
            offline=args.offline,
            refresh_rules=args.refresh_rules,
            max_files=args.max_files,
            max_file_bytes=args.max_file_bytes,
            per_file_timeout_ms=args.per_file_timeout_ms,
            repo=args.repo,
            engine_bin=args.engine_bin,
            timeout_seconds=max(args.timeout, 30.0),
        )
        if args.as_json:
            _print_json_envelope(
                {
                    "schema_version": 1,
                    "status": "success",
                    "rules_updated": upd_receipt is not None,
                    "rules_update": upd_receipt,
                    "data": scan_rep,
                }
            )
        else:
            if upd_receipt is not None:
                print(format_rules_update(upd_receipt))
                print()
            print(format_security_scan(scan_rep))
        return 0

    return 2


def _handle_quarantine(client: EngineClient, args: argparse.Namespace) -> int:
    sub = args.quarantine_command
    if sub == "list":
        if args.as_json:
            _print_json_envelope(client.call("quarantine.list", {"limit": args.limit}))
        else:
            print(format_quarantine_list(client.list_quarantine(limit=args.limit)))
        return 0

    if sub in ("add", "restore", "purge"):
        action = "quarantine" if sub == "add" else sub
        raw_path = os.path.abspath(os.path.expanduser(args.path)) if sub == "add" else None
        finding_id = getattr(args, "finding_id", None)
        expected_sha = getattr(args, "expected_sha256", None)
        quarantine_id = getattr(args, "quarantine_id", None)

        if args.dry_run:
            p_args: dict[str, object] = {
                "action": action,
                "ttl_seconds": args.ttl_seconds,
            }
            if raw_path is not None:
                p_args["path"] = raw_path
            if finding_id is not None:
                p_args["finding_id"] = finding_id
            if expected_sha is not None:
                p_args["expected_sha256"] = expected_sha
            if quarantine_id is not None:
                p_args["quarantine_id"] = quarantine_id
            if args.as_json:
                _print_json_envelope(client.call("quarantine.preview", p_args))
            else:
                preview = client.preview_quarantine(
                    action=action,
                    path=raw_path,
                    finding_id=finding_id,
                    expected_sha256=expected_sha,
                    quarantine_id=quarantine_id,
                    ttl_seconds=args.ttl_seconds,
                )
                print(format_quarantine_preview(preview))
            return 0

        if args.apply:
            return _handle_quarantine_apply(
                client,
                args,
                action=action,
                path=raw_path,
                finding_id=finding_id,
                expected_sha256=expected_sha,
                quarantine_id=quarantine_id,
            )

    return 2


def _handle_quarantine_apply(
    client: EngineClient,
    args: argparse.Namespace,
    *,
    action: str,
    path: str | None,
    finding_id: str | None,
    expected_sha256: str | None,
    quarantine_id: str | None,
) -> int:
    if args.approval_token is not None:
        if not args.manifest_sha256:
            print(
                "sysdoc error: --manifest-sha256 is required when --approval-token is passed.",
                file=sys.stderr,
            )
            return 2
        if not args.yes:
            if not sys.stdin.isatty():
                print(
                    "sysdoc error: non-interactive --apply requires --yes alongside "
                    "--approval-token and --manifest-sha256.",
                    file=sys.stderr,
                )
                return 2
            reply = _prompt_confirmation(
                f"Type 'yes' to apply quarantine {action} manifest {args.manifest_sha256}: "
            )
            if reply != "yes":
                print("Quarantine action aborted; no changes were applied.")
                return 1

        if args.as_json:
            _print_json_envelope(
                client.call(
                    "quarantine.apply",
                    {
                        "approval_token": args.approval_token,
                        "manifest_sha256": args.manifest_sha256,
                        "confirm": True,
                    },
                )
            )
        else:
            applied = client.apply_quarantine(
                approval_token=args.approval_token,
                manifest_sha256=args.manifest_sha256,
                confirm=True,
            )
            print(format_quarantine_apply(applied))
        return 0

    if not sys.stdin.isatty():
        print(
            "sysdoc error: --apply in non-interactive mode requires --approval-token, "
            "--manifest-sha256, and --yes (run --dry-run first to inspect changes).",
            file=sys.stderr,
        )
        return 2

    preview = client.preview_quarantine(
        action=action,
        path=path,
        finding_id=finding_id,
        expected_sha256=expected_sha256,
        quarantine_id=quarantine_id,
        ttl_seconds=args.ttl_seconds,
    )
    if not preview.lock_mode_allows_apply:
        print(
            f"sysdoc error: lock mode '{preview.lock_mode}' blocks quarantine operations "
            "(elevated_maintenance required).",
            file=sys.stderr,
        )
        print(
            "Hint: Set SYSDOC_LOCK_MODE=elevated_maintenance for this CLI session or switch "
            "Desktop App -> Settings -> Session Guard LockMode.",
            file=sys.stderr,
        )
        return int(ExitCode.POLICY_DENIED)

    print(format_quarantine_preview(preview))
    print()
    reply = _prompt_confirmation(
        f"Type 'yes' to execute quarantine '{action}' on '{preview.target_path}': "
    )
    if reply != "yes":
        print("Quarantine action aborted; no changes were applied.")
        return 1

    if args.as_json:
        _print_json_envelope(
            client.call(
                "quarantine.apply",
                {
                    "approval_token": preview.approval_token,
                    "manifest_sha256": preview.manifest_sha256,
                    "confirm": True,
                },
            )
        )
    else:
        applied = client.apply_quarantine(
            approval_token=preview.approval_token,
            manifest_sha256=preview.manifest_sha256,
            confirm=True,
        )
        print(format_quarantine_apply(applied))
    return 0


def _format_shortcut_report(report: dict[str, object]) -> str:
    action = report.get("action")
    header = f"SysDoc Desktop Shortcuts ({action})" if action else "SysDoc Desktop Shortcuts Status"
    lines = [
        header,
        f"  Platform       : {report.get('platform')}",
        f"  Installed      : {'yes' if report.get('installed') else 'no'}",
        f"  Launcher       : {report.get('launcher_executable')}",
    ]
    shortcuts = report.get("shortcuts")
    if isinstance(shortcuts, list):
        for entry in shortcuts:
            if isinstance(entry, dict):
                state = "installed" if entry.get("installed") else "absent"
                lines.append(f"  [{state}] {entry.get('kind')}: {entry.get('path')}")
    return "\n".join(lines)


def _handle_gui(args: argparse.Namespace) -> int:
    if getattr(args, "gui_command", None) == "shortcut":
        from sysdoc.gui.shortcuts import (
            get_shortcut_status,
            install_shortcuts,
            remove_shortcuts,
        )

        inc_desktop = not getattr(args, "no_desktop", False)
        inc_start = not getattr(args, "no_start_menu", False)
        act = args.shortcut_action
        if act == "status":
            rep = get_shortcut_status(
                include_desktop=inc_desktop,
                include_start_menu=inc_start,
            )
        elif act == "install":
            rep = install_shortcuts(
                include_desktop=inc_desktop,
                include_start_menu=inc_start,
                timeout_seconds=max(args.timeout, 15.0),
            )
        elif act == "remove":
            rep = remove_shortcuts(
                include_desktop=inc_desktop,
                include_start_menu=inc_start,
            )
        else:
            return 2

        if args.as_json:
            _print_json_envelope(rep)
        else:
            print(_format_shortcut_report(rep))
        return 0

    from sysdoc.gui import GUI_MISSING_DEPENDENCY_MESSAGE

    try:
        from sysdoc.gui.app import launch_gui
    except ImportError:
        print(GUI_MISSING_DEPENDENCY_MESSAGE, file=sys.stderr)
        return int(ExitCode.INVALID_CLI_USAGE)

    return launch_gui(
        engine_bin=args.engine_bin,
        expected_engine_sha256=args.engine_sha256,
        timeout_seconds=args.timeout,
        mode_override=args.mode,
        theme_override=args.theme,
    )


def _handle_policy(args: argparse.Namespace) -> int:
    if args.policy_command == "check":
        report = evaluate_policy_file(
            args.policy_path,
            baseline_path=args.baseline_path,
            scan_scope=args.scan_scope,
            byor_path=args.byor_path,
            offline=args.offline,
            engine_bin=args.engine_bin,
            timeout_seconds=max(args.timeout, 25.0),
        )
        if args.as_json:
            _print_json_envelope(report.to_dict())
        else:
            print(format_policy_check(report))
        return 0 if report.compliant else 1
    return 2


def _handle_schedule(args: argparse.Namespace) -> int:
    sub = args.schedule_command
    if sub == "status":
        rep = get_schedule_status()
        if args.as_json:
            _print_json_envelope(rep)
        else:
            print(format_schedule_report(rep))
        return 0

    if sub == "preview":
        rep = preview_schedule(
            args.preset,
            interval=args.interval,
            at_time=args.at_time,
            output_dir=args.output_dir,
            baseline_path=args.baseline_path,
        )
        if args.as_json:
            _print_json_envelope(rep)
        else:
            print(format_schedule_report(rep))
        return 0

    if sub == "install":
        prev = preview_schedule(
            args.preset,
            interval=args.interval,
            at_time=args.at_time,
            output_dir=args.output_dir,
            baseline_path=args.baseline_path,
        )
        if not args.yes:
            if not sys.stdin.isatty():
                print(
                    "sysdoc error: non-interactive `schedule install` requires --yes.",
                    file=sys.stderr,
                )
                return 2
            print(format_schedule_report(prev))
            print()
            reply = _prompt_confirmation(
                f"Type 'yes' to install read-only schedule '{args.preset}' "
                f"({args.interval} @ {args.at_time}): "
            )
            if reply != "yes":
                print("Schedule installation aborted.")
                return 1

        rep = install_schedule(
            args.preset,
            interval=args.interval,
            at_time=args.at_time,
            output_dir=args.output_dir,
            baseline_path=args.baseline_path,
        )
        if args.as_json:
            _print_json_envelope(rep)
        else:
            print(format_schedule_report(rep))
        return 0

    if sub == "remove":
        if not args.yes:
            if not sys.stdin.isatty():
                print(
                    "sysdoc error: non-interactive `schedule remove` requires --yes.",
                    file=sys.stderr,
                )
                return 2
            reply = _prompt_confirmation(
                f"Type 'yes' to remove scheduled SysDoc check '{args.preset}': "
            )
            if reply != "yes":
                print("Schedule removal aborted.")
                return 1

        rep = remove_schedule(args.preset)
        if args.as_json:
            _print_json_envelope(rep)
        else:
            print(format_schedule_report(rep))
        return 0

    return 2


def _prompt_confirmation(prompt: str) -> str:
    sys.stdout.write(prompt)
    sys.stdout.flush()
    line = sys.stdin.readline()
    return line.strip()


def _print_json_envelope(envelope: object) -> None:
    from dataclasses import asdict, is_dataclass

    def _default_serializer(obj: object) -> object:
        if is_dataclass(obj) and not isinstance(obj, type):
            return asdict(obj)
        raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")

    payload = (
        asdict(envelope)
        if (is_dataclass(envelope) and not isinstance(envelope, type))
        else envelope
    )
    print(json.dumps(payload, indent=2, ensure_ascii=False, default=_default_serializer))


def _ensure_utf8_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8", errors="replace")


if __name__ == "__main__":
    raise SystemExit(main())

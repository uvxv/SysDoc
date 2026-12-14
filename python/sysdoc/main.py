"""CLI entrypoint for `sysdoc` (Phases 1–4)."""

from __future__ import annotations

import argparse
import json
import math
import sys
import time
from collections.abc import Sequence

from sysdoc.engine_client import (
    EngineClient,
    ExitCode,
    SessionEngineClient,
    SysDocEngineError,
)
from sysdoc.formatters import (
    format_audit_list,
    format_audit_verify,
    format_bytes,
    format_capabilities,
    format_env_check,
    format_guard_status,
    format_hardware_inventory,
    format_hardware_power_state,
    format_hardware_sensors,
    format_monitor_tick,
    format_network_connections,
    format_network_interfaces,
    format_profile_detail,
    format_profiles_list,
    format_project_create,
    format_startup_apply,
    format_startup_backups,
    format_startup_list,
    format_startup_preview,
    format_storage_analyze,
    format_storage_apply,
    format_storage_preview,
    format_storage_tree,
    format_system_info,
    format_system_processes,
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

SORT_ALIASES = {
    "memory": "memory_desc",
    "cpu": "cpu_desc",
    "pid": "pid_asc",
    "name": "name_asc",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sysdoc",
        description="SysDoc cross-platform system utility CLI.",
    )
    parser.add_argument(
        "--engine-bin",
        default=None,
        help="Optional explicit path to the sysdoc-cli engine binary.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Subprocess timeout in seconds (default: 15.0).",
    )

    subparsers = parser.add_subparsers(dest="top_command", required=True)

    # capabilities
    cap_parser = subparsers.add_parser("capabilities", help="Inspect engine capabilities.")
    cap_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit raw Protocol v1 JSON response envelope.",
    )

    # system {info, processes, monitor}
    sys_parser = subparsers.add_parser(
        "system", help="Read-only system inspection and live monitoring commands."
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

    # guard {status}
    guard_parser = subparsers.add_parser("guard", help="Inspect security guard status.")
    guard_sub = guard_parser.add_subparsers(dest="guard_command", required=True)
    guard_status_parser = guard_sub.add_parser(
        "status", help="Display lock mode, keystore, deny-zones, and audit status."
    )
    guard_status_parser.add_argument("--json", action="store_true", dest="as_json")

    # audit {verify, list}
    audit_parser = subparsers.add_parser("audit", help="Inspect and verify the hash-chained audit.")
    audit_sub = audit_parser.add_subparsers(dest="audit_command", required=True)
    audit_verify_parser = audit_sub.add_parser("verify", help="Verify audit log hash chain.")
    audit_verify_parser.add_argument("--json", action="store_true", dest="as_json")
    audit_list_parser = audit_sub.add_parser("list", help="List recent audit log entries.")
    audit_list_parser.add_argument("--limit", type=int, default=50)
    audit_list_parser.add_argument("--json", action="store_true", dest="as_json")

    # storage {analyze|analyse, clean}
    storage_parser = subparsers.add_parser(
        "storage", help="Read-only storage analysis and guarded temp/cache cleanup."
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

    # startup {list, disable, enable, backups, restore}
    startup_parser = subparsers.add_parser(
        "startup",
        help="Inspect startup items and perform backup-first, reversible user-scoped edits.",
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

    # env {check} (Phase 4A)
    env_parser = subparsers.add_parser(
        "env",
        help="Inspect local developer toolchains and language stack readiness.",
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

    # project {create, profiles} (Phase 4B & 4C)
    proj_parser = subparsers.add_parser(
        "project",
        help="Scaffold cross-platform projects and inspect repeatable setup profiles.",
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

    # hardware {inventory, sensors, power} (Phase 5A)
    hw_parser = subparsers.add_parser(
        "hardware",
        help="Read-only unprivileged hardware inventory, user-space sensors, and power state.",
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

    # network {interfaces, connections} (Phase 5A)
    net_parser = subparsers.add_parser(
        "network",
        help="Read-only network interface inventory and active TCP/UDP socket visibility.",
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

    return parser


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


def main(argv: Sequence[str] | None = None) -> int:
    _ensure_utf8_streams()
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        if args.top_command == "env":
            return _handle_env(args)

        if args.top_command == "project":
            return _handle_project(args)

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
                _print_json_envelope(client.call("system.info", {"sample_cpu_usage": sample_cpu}))
            else:
                print(format_system_info(client.get_system_info(sample_cpu_usage=sample_cpu)))
            return 0

        if args.top_command == "system" and args.system_command == "processes":
            return _handle_system_processes(client, args)

        if args.top_command == "guard" and args.guard_command == "status":
            if args.as_json:
                _print_json_envelope(client.call("guard.status", {}))
            else:
                print(format_guard_status(client.get_guard_status()))
            return 0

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

        parser.error("Unknown command")
        return 2
    except ProjectValidationError as exc:
        if getattr(args, "as_json", False):
            _print_json_envelope(exc.to_error_envelope())
        else:
            print(f"sysdoc error: {exc.message}", file=sys.stderr)
        return 2
    except ProjectError as exc:
        if getattr(args, "as_json", False):
            _print_json_envelope(exc.to_error_envelope())
        else:
            print(f"sysdoc error: {exc.message}", file=sys.stderr)
        return 1
    except SysDocEngineError as exc:
        print(f"sysdoc error: {exc}", file=sys.stderr)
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

    return 2


def _handle_storage_apply(client: EngineClient, args: argparse.Namespace) -> int:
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
        categories=args.categories,
        min_age_seconds=args.min_age_seconds,
        max_candidates=args.max_candidates,
        ttl_seconds=args.ttl_seconds,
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


def _prompt_confirmation(prompt: str) -> str:
    sys.stdout.write(prompt)
    sys.stdout.flush()
    line = sys.stdin.readline()
    return line.strip()


def _print_json_envelope(envelope: object) -> None:
    from dataclasses import asdict, is_dataclass

    payload = asdict(envelope) if is_dataclass(envelope) else envelope
    print(json.dumps(payload, indent=2, ensure_ascii=False))


def _ensure_utf8_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8", errors="replace")


if __name__ == "__main__":
    raise SystemExit(main())

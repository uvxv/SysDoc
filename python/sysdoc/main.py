"""CLI entrypoint for `sysdoc` (Phase 1 + Phase 2)."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from sysdoc.engine_client import EngineClient, ExitCode, SysDocEngineError
from sysdoc.formatters import (
    format_audit_list,
    format_audit_verify,
    format_bytes,
    format_capabilities,
    format_guard_status,
    format_storage_analyze,
    format_storage_apply,
    format_storage_preview,
    format_system_info,
    format_system_processes,
)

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

    # system {info, processes}
    sys_parser = subparsers.add_parser("system", help="Read-only system inspection commands.")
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
        dest="name_contains",
        default=None,
        help="Case-insensitive substring filter on process name.",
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

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _ensure_utf8_streams()
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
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
            sample_cpu = not args.no_cpu_sample
            sort_by = SORT_ALIASES[args.sort]
            proc_args: dict[str, object] = {
                "limit": args.limit,
                "sort_by": sort_by,
                "sample_cpu_usage": sample_cpu,
            }
            if args.name_contains is not None:
                proc_args["name_contains"] = args.name_contains

            if args.as_json:
                _print_json_envelope(client.call("system.processes", proc_args))
            else:
                snapshot = client.get_system_processes(
                    limit=args.limit,
                    sort_by=sort_by,
                    name_contains=args.name_contains,
                    sample_cpu_usage=sample_cpu,
                )
                print(format_system_processes(snapshot))
            return 0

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

        parser.error("Unknown command")
        return 2
    except SysDocEngineError as exc:
        print(f"sysdoc error: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"sysdoc error: {exc}", file=sys.stderr)
        return 2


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

    # Interactive two-step flow without pre-supplied --approval-token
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

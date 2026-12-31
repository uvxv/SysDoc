"""Offscreen PySide6 renderer capturing privacy-clean GUI screenshots into `assets/screenshots/`."""

from __future__ import annotations

import argparse
import dataclasses
import getpass
import os
import re
import socket
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if sys.platform == "win32" and "QT_QPA_FONTDIR" not in os.environ:
    _win_fonts = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
    if _win_fonts.is_dir():
        os.environ["QT_QPA_FONTDIR"] = str(_win_fonts)

REPO_ROOT = Path(__file__).resolve().parents[1]
PYTHON_SRC_DIR = REPO_ROOT / "python"
if str(PYTHON_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(PYTHON_SRC_DIR))

from PySide6.QtCore import QEventLoop, QTimer  # noqa: E402
from PySide6.QtGui import QFontDatabase  # noqa: E402
from PySide6.QtWidgets import (  # noqa: E402
    QApplication,
    QLabel,
    QLineEdit,
    QListWidget,
    QPushButton,
    QTableWidget,
    QTreeWidget,
    QWidget,
)

from sysdoc.gui.bridge import (  # noqa: E402
    EngineBridgeController,
    LiveTickSnapshot,
    SystemPostureSnapshot,
    TempCategoryAnalysis,
    TempJunkAnalysisSummary,
)
from sysdoc.gui.icons import load_window_icon  # noqa: E402
from sysdoc.gui.main_window import MainWindow  # noqa: E402
from sysdoc.gui.settings import GuiPreferences  # noqa: E402
from sysdoc.gui.theme import apply_theme_to_app, resolve_theme_tokens  # noqa: E402
from sysdoc.protocol import (  # noqa: E402
    BloatArtifactData,
    LogEventEntryData,
    LogsRecentData,
    MatchedYaraRuleData,
    ProcessSummary,
    QuarantineListData,
    QuarantineVaultItemData,
    ScanFindingData,
    SecurityScanData,
    StorageAnalyzeData,
    SystemProcessesData,
)

DEFAULT_OUTPUT_DIR = REPO_ROOT / "assets" / "screenshots"
FAKE_SCORE_RE = re.compile(
    r"(?:\b(?:health|system|security|tuneup|optimization)\s+score\b|\bscore\s*:\s*\d{1,3}\s*%|\b\d{2,3}\s*/\s*100\b)",
    re.IGNORECASE,
)
PHASE_LABEL_RE = re.compile(r"\bPhase\s+[1-6][A-Z]?\b", re.IGNORECASE)


def _spin_until(predicate: Any, *, timeout_seconds: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout_seconds
    app = QApplication.instance()
    assert app is not None
    while time.monotonic() < deadline:
        app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 50)
        if predicate():
            return True
        time.sleep(0.03)
    return bool(predicate())


def _pump_paint_events(rounds: int = 8) -> None:
    app = QApplication.instance()
    assert app is not None
    for _ in range(rounds):
        app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 40)
        time.sleep(0.02)


def _collect_forbidden_tokens(extra_paths: list[Path]) -> list[str]:
    tokens: set[str] = set()
    for candidate in (
        getpass.getuser(),
        os.environ.get("USERNAME", ""),
        os.environ.get("USER", ""),
        socket.gethostname(),
        os.environ.get("COMPUTERNAME", ""),
        str(Path.home()),
    ):
        cleaned = candidate.strip()
        if len(cleaned) >= 3 and cleaned.lower() not in {"alex", "workstation-01", "sysdoc"}:
            tokens.add(cleaned)
    for p in extra_paths:
        s = str(p).strip()
        if len(s) >= 4:
            tokens.add(s)
    return sorted(tokens, key=len, reverse=True)


def _scrub_string(value: str, forbidden: list[str]) -> str:
    out = value
    home_str = str(Path.home())
    demo_home = "C:\\Users\\alex" if os.name == "nt" else "/home/alex"
    if home_str:
        out = re.sub(re.escape(home_str), lambda _m: demo_home, out, flags=re.IGNORECASE)
    for tok in forbidden:
        if tok.lower() in out.lower():
            replacement = demo_home if ("\\" in tok or "/" in tok) else "alex"
            out = re.sub(
                re.escape(tok),
                lambda _m, rep=replacement: rep,
                out,
                flags=re.IGNORECASE,
            )
    return out


def _build_privacy_clean_tick(
    raw_tick: LiveTickSnapshot,
    forbidden: list[str],
) -> LiveTickSnapshot:
    """Normalize host/network/process fields to privacy-safe demo values."""
    os_clean = dataclasses.replace(
        raw_tick.system_info.os,
        hostname="workstation-01",
    )
    clean_disks = [
        dataclasses.replace(
            d,
            name="System NVMe" if idx == 0 else f"Volume {idx + 1}",
            mount_point=(
                "C:\\" if (os.name == "nt" and idx == 0) else ("/" if idx == 0 else d.mount_point)
            ),
        )
        for idx, d in enumerate(raw_tick.system_info.disks[:2])
    ]
    base_cpu = float(raw_tick.system_info.cpu.global_usage_percent or 21.4)
    base_cpu = max(14.0, min(62.0, base_cpu))
    base_mem = float(raw_tick.system_info.memory.usage_percent or 54.2)
    base_mem = max(32.0, min(74.0, base_mem))

    sys_info = dataclasses.replace(
        raw_tick.system_info,
        os=os_clean,
        cpu=dataclasses.replace(raw_tick.system_info.cpu, global_usage_percent=round(base_cpu, 1)),
        disks=clean_disks,
    )

    net_if = raw_tick.network_interfaces
    if net_if is not None:
        net_if = dataclasses.replace(
            net_if,
            default_gateway="192.0.2.1",
            dns_servers=["198.51.100.53"],
            warm_throughput_sampled=True,
        )

    demo_procs = [
        ProcessSummary(
            pid=4120,
            parent_pid=1040,
            name="sysdoc-cli",
            status="running",
            cpu_usage_percent=1.8,
            memory_rss_bytes=28 * 1024 * 1024,
            memory_virtual_bytes=92 * 1024 * 1024,
            run_time_seconds=3840,
            start_time_epoch_seconds=None,
            exe_path=None,
            cwd=None,
            user_id=None,
            disk_read_bytes=None,
            disk_written_bytes=None,
            access_restricted=False,
        ),
        ProcessSummary(
            pid=6284,
            parent_pid=1040,
            name="python",
            status="running",
            cpu_usage_percent=4.6,
            memory_rss_bytes=118 * 1024 * 1024,
            memory_virtual_bytes=310 * 1024 * 1024,
            run_time_seconds=3838,
            start_time_epoch_seconds=None,
            exe_path=None,
            cwd=None,
            user_id=None,
            disk_read_bytes=None,
            disk_written_bytes=None,
            access_restricted=False,
        ),
        ProcessSummary(
            pid=8912,
            parent_pid=1420,
            name="rust-analyzer",
            status="sleeping",
            cpu_usage_percent=6.4,
            memory_rss_bytes=642 * 1024 * 1024,
            memory_virtual_bytes=1520 * 1024 * 1024,
            run_time_seconds=14200,
            start_time_epoch_seconds=None,
            exe_path=None,
            cwd=None,
            user_id=None,
            disk_read_bytes=None,
            disk_written_bytes=None,
            access_restricted=False,
        ),
        ProcessSummary(
            pid=5510,
            parent_pid=1420,
            name="code",
            status="running",
            cpu_usage_percent=3.9,
            memory_rss_bytes=486 * 1024 * 1024,
            memory_virtual_bytes=1240 * 1024 * 1024,
            run_time_seconds=19500,
            start_time_epoch_seconds=None,
            exe_path=None,
            cwd=None,
            user_id=None,
            disk_read_bytes=None,
            disk_written_bytes=None,
            access_restricted=False,
        ),
        ProcessSummary(
            pid=2304,
            parent_pid=1,
            name="cargo",
            status="sleeping",
            cpu_usage_percent=2.1,
            memory_rss_bytes=194 * 1024 * 1024,
            memory_virtual_bytes=440 * 1024 * 1024,
            run_time_seconds=920,
            start_time_epoch_seconds=None,
            exe_path=None,
            cwd=None,
            user_id=None,
            disk_read_bytes=None,
            disk_written_bytes=None,
            access_restricted=False,
        ),
        ProcessSummary(
            pid=1180,
            parent_pid=1,
            name="system-compositor",
            status="running",
            cpu_usage_percent=1.5,
            memory_rss_bytes=156 * 1024 * 1024,
            memory_virtual_bytes=520 * 1024 * 1024,
            run_time_seconds=44100,
            start_time_epoch_seconds=None,
            exe_path=None,
            cwd=None,
            user_id=None,
            disk_read_bytes=None,
            disk_written_bytes=None,
            access_restricted=True,
        ),
    ]
    clean_procs = SystemProcessesData(
        total_process_count=raw_tick.top_processes.total_process_count or 148,
        returned_process_count=len(demo_procs),
        processes=demo_procs,
        availability=[],
        matched_process_count=len(demo_procs),
    )

    cpu_curve = tuple(
        round(max(6.0, min(92.0, base_cpu + delta)), 1)
        for delta in (-5.2, -3.8, -1.4, 2.6, 5.8, 3.1, -0.9, -2.4, 1.7, 4.2, 1.1, 0.0)
    )
    mem_curve = tuple(
        round(max(15.0, min(92.0, base_mem + delta)), 1)
        for delta in (-1.6, -1.4, -1.1, -0.8, -0.4, -0.2, 0.1, 0.3, 0.5, 0.4, 0.2, 0.0)
    )
    rx_curve = (1.8, 2.4, 4.9, 8.6, 12.4, 9.1, 5.3, 3.7, 6.2, 10.8, 7.4, 6.8)
    tx_curve = (0.4, 0.6, 1.1, 1.9, 2.4, 1.7, 1.0, 0.8, 1.3, 2.1, 1.5, 1.4)

    _ = forbidden
    return dataclasses.replace(
        raw_tick,
        system_info=sys_info,
        top_processes=clean_procs,
        filtered_processes=clean_procs,
        network_interfaces=net_if,
        cpu_history=cpu_curve,
        memory_history=mem_curve,
        net_rx_mbps_history=rx_curve,
        net_tx_mbps_history=tx_curve,
        current_net_rx_mbps=6.8,
        current_net_tx_mbps=1.4,
        net_warming_up=False,
        peak_temp_celsius=(
            raw_tick.peak_temp_celsius if raw_tick.peak_temp_celsius is not None else 49.0
        ),
    )


def _build_privacy_clean_posture(
    raw_posture: SystemPostureSnapshot,
    forbidden: list[str],
) -> SystemPostureSnapshot:
    demo_home = "C:\\Users\\alex" if os.name == "nt" else "/home/alex"
    gs = raw_posture.guard_status
    if gs is not None:
        gs = dataclasses.replace(
            gs,
            data_dir=(
                f"{demo_home}\\AppData\\Local\\SysDoc\\guard"
                if os.name == "nt"
                else f"{demo_home}/.local/share/sysdoc/guard"
            ),
            allowlisted_clean_roots=[
                dataclasses.replace(r, path=_scrub_string(r.path, forbidden))
                for r in gs.allowlisted_clean_roots
            ],
            user_deny_zones=[_scrub_string(z, forbidden) for z in gs.user_deny_zones],
        )

    av = raw_posture.audit_verify
    if av is not None:
        av = dataclasses.replace(av, audit_path=_scrub_string(av.audit_path, forbidden))

    sp = raw_posture.security_posture
    if sp is not None:
        sp = dataclasses.replace(
            sp,
            hygiene_candidates=[
                dataclasses.replace(c, target_path=_scrub_string(c.target_path, forbidden))
                for c in sp.hygiene_candidates
            ],
        )

    clean_logs = LogsRecentData(
        sandbox_active=False,
        since_hours=24,
        cutoff_epoch_ms=1_798_622_400_000,
        severity_filter="warning",
        include_crash_dumps=True,
        total_matched_count=2,
        returned_count=2,
        events=[
            LogEventEntryData(
                timestamp_epoch_ms=1_798_708_500_000,
                timestamp_iso="2026-12-31T09:15:00Z",
                severity="warning",
                source="ServiceControl",
                event_id="7031",
                category="os_log",
                summary="Background search indexer restarted cleanly after scheduled maintenance.",
                details=None,
                artifact_path=None,
            ),
            LogEventEntryData(
                timestamp_epoch_ms=1_798_706_530_000,
                timestamp_iso="2026-12-31T08:42:10Z",
                severity="info",
                source="PowerManager",
                event_id="42",
                category="os_log",
                summary="System resumed from low-power sleep state with zero crash dumps.",
                details=None,
                artifact_path=None,
            ),
        ],
        availability_notes=[],
    )

    return dataclasses.replace(
        raw_posture,
        guard_status=gs,
        audit_verify=av,
        security_posture=sp,
        logs_recent=clean_logs,
    )


def _audit_visible_widgets_for_privacy_and_honesty(
    window: MainWindow,
    forbidden: list[str],
    screenshot_name: str,
) -> None:
    """Fail closed if any visible widget leaks personal strings, fake % scores, or phase labels."""
    collected_texts: list[str] = [window.windowTitle()]

    for widget in window.findChildren(QWidget):
        if not widget.isVisible():
            continue
        if isinstance(widget, (QLabel, QPushButton)):
            txt = widget.text().strip()
            if txt:
                collected_texts.append(txt)
        elif isinstance(widget, QLineEdit):
            for txt in (widget.text().strip(), widget.placeholderText().strip()):
                if txt:
                    collected_texts.append(txt)
        elif isinstance(widget, QListWidget):
            for idx in range(widget.count()):
                item = widget.item(idx)
                if item is not None and item.text().strip():
                    collected_texts.append(item.text().strip())
        elif isinstance(widget, QTableWidget):
            for r in range(widget.rowCount()):
                for c in range(widget.columnCount()):
                    cell = widget.item(r, c)
                    if cell is not None and cell.text().strip():
                        collected_texts.append(cell.text().strip())
        elif isinstance(widget, QTreeWidget):
            stack = [widget.topLevelItem(i) for i in range(widget.topLevelItemCount())]
            while stack:
                node = stack.pop()
                if node is None:
                    continue
                for c in range(widget.columnCount()):
                    if node.text(c).strip():
                        collected_texts.append(node.text(c).strip())
                for child_i in range(node.childCount()):
                    stack.append(node.child(child_i))

    for text in collected_texts:
        if FAKE_SCORE_RE.search(text):
            raise RuntimeError(
                f"[{screenshot_name}] Fabricated percentage health score detected in UI: {text!r}"
            )
        if PHASE_LABEL_RE.search(text):
            raise RuntimeError(
                f"[{screenshot_name}] Build-tracking phase label detected in UI: {text!r}"
            )
        lowered = text.lower()
        for secret_tok in forbidden:
            if secret_tok.lower() in lowered:
                raise RuntimeError(
                    f"[{screenshot_name}] Privacy hygiene failure — host/user token "
                    f"{secret_tok!r} leaked in visible text: {text!r}"
                )


def _grab_and_verify_png(
    window: MainWindow,
    output_path: Path,
    forbidden: list[str],
) -> dict[str, Any]:
    _pump_paint_events()
    _audit_visible_widgets_for_privacy_and_honesty(window, forbidden, output_path.name)

    pixmap = window.grab()
    image = pixmap.toImage()
    if image.isNull() or image.width() < 1200 or image.height() < 760:
        raise RuntimeError(
            f"Captured image '{output_path.name}' has invalid dimensions "
            f"({image.width()}x{image.height()})."
        )

    distinct_colors: set[int] = set()
    step_x = max(1, image.width() // 24)
    step_y = max(1, image.height() // 24)
    for x in range(0, image.width(), step_x):
        for y in range(0, image.height(), step_y):
            distinct_colors.add(image.pixel(x, y))
    if len(distinct_colors) < 8:
        raise RuntimeError(
            f"Captured image '{output_path.name}' appears blank "
            f"(only {len(distinct_colors)} colors)."
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    if not pixmap.save(str(output_path), "PNG"):
        raise RuntimeError(f"Failed saving screenshot PNG: {output_path}")

    return {
        "filename": output_path.name,
        "path": str(output_path),
        "width": image.width(),
        "height": image.height(),
        "distinct_sampled_colors": len(distinct_colors),
        "size_bytes": output_path.stat().st_size,
    }


def capture_all_screenshots(output_dir: Path = DEFAULT_OUTPUT_DIR) -> list[dict[str, Any]]:
    """Launch offscreen `MainWindow`, await telemetry, sanitize fields, and capture 5 PNGs."""
    with tempfile.TemporaryDirectory(prefix="sysdoc-screenshots-") as sandbox_raw:
        sandbox = Path(sandbox_raw)
        guard_dir = sandbox / "guard"
        clean_dir = sandbox / "clean_cache"
        inv_dir = sandbox / "inventory"
        logs_dir = sandbox / "logs"
        shortcut_dir = sandbox / "shortcuts"
        config_dir = sandbox / "gui_cfg"
        for d in (guard_dir, clean_dir, inv_dir, logs_dir, shortcut_dir, config_dir):
            d.mkdir(parents=True, exist_ok=True)

        (clean_dir / "old_crash_report.tmp").write_bytes(b"temp-cache-" * 2048)
        (inv_dir / "posture.json").write_text(
            '{"antivirus":{"provider":"OS Endpoint Defense","installed":true,'
            '"realtime_protection_enabled":true},'
            '"firewall":{"provider":"Host Firewall","status":"enabled","profiles":{}},'
            '"disk_encryption":{"provider":"Full-Disk Encryption","status":"enabled",'
            '"protected_volumes":["/"]},'
            '"reboot_pending":{"reboot_required":false,"reasons":[]}}',
            encoding="utf-8",
        )

        prev_env = os.environ.copy()
        os.environ["SYSDOC_DATA_DIR"] = str(guard_dir)
        os.environ["SYSDOC_CUSTOM_CLEAN_ROOTS"] = str(clean_dir)
        os.environ["SYSDOC_CUSTOM_INVENTORY_DIR"] = str(inv_dir)
        os.environ["SYSDOC_CUSTOM_LOGS_DIR"] = str(logs_dir)
        os.environ["SYSDOC_SHORTCUT_DIR"] = str(shortcut_dir)

        forbidden = _collect_forbidden_tokens([sandbox])

        existing = QApplication.instance()
        app = existing if isinstance(existing, QApplication) else QApplication([sys.argv[0]])
        if sys.platform == "win32":
            win_fonts_dir = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
            for font_file in (
                "segoeui.ttf",
                "segoeuib.ttf",
                "seguisb.ttf",
                "consola.ttf",
                "consolab.ttf",
                "arial.ttf",
                "arialbd.ttf",
            ):
                candidate_font = win_fonts_dir / font_file
                if candidate_font.is_file():
                    QFontDatabase.addApplicationFont(str(candidate_font))
        app.setApplicationName("SysDoc")
        app.setApplicationDisplayName("System Doctor (SysDoc)")
        app.setStyle("Fusion")

        prefs = GuiPreferences(startup_mode="simple", theme_mode="light", poll_interval_ms=1000)
        tokens = resolve_theme_tokens(prefs, system_scheme="light")
        apply_theme_to_app(app, tokens)
        win_icon = load_window_icon(tokens.scheme)
        app.setWindowIcon(win_icon)

        bridge = EngineBridgeController(timeout_seconds=20.0, poll_interval_ms=1000)
        received: dict[str, Any] = {"tick": None, "posture": None}

        def _capture_tick(snap: LiveTickSnapshot) -> None:
            received["tick"] = snap

        def _capture_posture(pos: SystemPostureSnapshot) -> None:
            received["posture"] = pos

        bridge.tick_updated.connect(_capture_tick)
        bridge.posture_updated.connect(_capture_posture)

        window = MainWindow(
            bridge=bridge,
            initial_preferences=prefs,
            initial_tokens=tokens,
            config_dir=config_dir,
        )
        window.setWindowIcon(win_icon)
        window.resize(1640, 980)
        window.show()

        results: list[dict[str, Any]] = []
        try:
            bridge.start()
            if not _spin_until(
                lambda: received["tick"] is not None and received["posture"] is not None,
                timeout_seconds=15.0,
            ):
                raise RuntimeError(
                    "Timed out waiting for initial telemetry/posture from EngineBridgeController."
                )

            # Stop background polling ticks while staging deterministic privacy-clean frames.
            bridge.shutdown()
            _pump_paint_events()

            clean_tick = _build_privacy_clean_tick(received["tick"], forbidden)
            clean_posture = _build_privacy_clean_posture(received["posture"], forbidden)
            window.on_live_tick(clean_tick)
            window.on_posture_updated(clean_posture)

            demo_root = "C:\\Users\\alex" if os.name == "nt" else "/home/alex"

            # 1. Simple Mode — Light Theme (`overview-simple-light.png`)
            window.set_display_mode("simple", persist=False)
            window.navigate_to("overview")
            results.append(
                _grab_and_verify_png(
                    window,
                    output_dir / "overview-simple-light.png",
                    forbidden,
                )
            )

            # 2. Simple Mode — Dark Theme (`overview-simple-dark.png`)
            window.toggle_light_dark_theme()
            window.on_live_tick(clean_tick)
            window.on_posture_updated(clean_posture)
            results.append(
                _grab_and_verify_png(
                    window,
                    output_dir / "overview-simple-dark.png",
                    forbidden,
                )
            )

            # 3. Advanced Mode (10-item Workbench) — Dark Theme (`overview-advanced-dark.png`)
            window.set_display_mode("advanced", persist=False)
            window.navigate_to("overview")
            window.on_live_tick(clean_tick)
            window.on_posture_updated(clean_posture)
            results.append(
                _grab_and_verify_png(
                    window,
                    output_dir / "overview-advanced-dark.png",
                    forbidden,
                )
            )

            finding_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            vault_sha = "4a7d1ed414474e4033ac29ccb8653d9b4a7d1ed414474e4033ac29ccb8653d9b"
            window.navigate_to("protection")
            pack_sha = "9c74e0b1a23f45c67890d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2"
            window._protection_view.apply_rules_status(
                {
                    "installed": True,
                    "rules_loaded": 42,
                    "ioc_hashes_loaded": 128,
                    "yara_x_version": "1.25.0",
                    "rule_pack_sha256": pack_sha,
                    "rules_dir": f"{demo_root}/guard/rules/current",
                    "manifest": {"release_tag": "v2026.12"},
                }
            )
            window.on_security_scan_completed(
                SecurityScanData(
                    scope="user_downloads",
                    rules_dir=f"{demo_root}/guard/rules/current",
                    rule_pack_sha256=pack_sha,
                    rules_loaded=42,
                    ioc_hashes_loaded=128,
                    allowlist_hashes_loaded=16,
                    warm_cache_hit=True,
                    scan_status="completed",
                    files_discovered=324,
                    files_scanned=318,
                    files_allowlisted=4,
                    files_skipped_oversized=0,
                    files_skipped_symlink=2,
                    files_skipped_permission_denied=0,
                    files_timed_out=0,
                    truncated=False,
                    total_bytes_scanned=184 * 1024 * 1024,
                    finding_count=1,
                    findings=[
                        ScanFindingData(
                            finding_id="fnd-7a3e91c40001",
                            path=(
                                f"{demo_root}\\Downloads\\unsigned-updater-helper.bin"
                                if os.name == "nt"
                                else f"{demo_root}/Downloads/unsigned-updater-helper.bin"
                            ),
                            file_size_bytes=248_320,
                            modified_epoch_ms=1_798_705_800_000,
                            content_sha256=finding_sha,
                            matched_rules=[
                                MatchedYaraRuleData(
                                    identifier="Suspicious_Persistence_Dropper",
                                    namespace="sysdoc_curated",
                                    tags=["persistence", "dropper"],
                                    match_count=2,
                                    match_offsets=[64, 512],
                                )
                            ],
                            matched_iocs=[],
                        )
                    ],
                    availability_notes=[],
                )
            )
            window.on_quarantine_list_updated(
                QuarantineListData(
                    quarantine_dir=f"{demo_root}/guard/quarantine",
                    total_items=1,
                    returned_items=1,
                    items=[
                        QuarantineVaultItemData(
                            quarantine_id="qrn-20261231-0042",
                            quarantined_epoch_ms=1_798_705_200_000,
                            original_path=(
                                f"{demo_root}\\Downloads\\legacy-macro-sample.bin"
                                if os.name == "nt"
                                else f"{demo_root}/Downloads/legacy-macro-sample.bin"
                            ),
                            file_size_bytes=94_208,
                            content_sha256=vault_sha,
                            finding_id="fnd-41c8a001",
                            vault_path=f"{demo_root}/guard/quarantine/qrn-20261231-0042.sdq",
                            hmac_valid=True,
                            payload_valid=True,
                            corrupt_reason=None,
                        )
                    ],
                )
            )
            results.append(
                _grab_and_verify_png(
                    window,
                    output_dir / "protection-dark.png",
                    forbidden,
                )
            )

            # 5. Clean Up & Developer Bloat Discovery — Dark Theme (`cleanup-dark.png`)
            window.navigate_to("clean_up")
            window.on_temp_junk_analyzed(
                TempJunkAnalysisSummary(
                    total_files=1_428,
                    total_bytes=842 * 1024 * 1024,
                    custom_roots_active=False,
                    categories=(
                        TempCategoryAnalysis(
                            category="user_temp",
                            label="Temporary Files",
                            roots=(f"{demo_root}/Temp",),
                            total_files=612,
                            total_bytes=318 * 1024 * 1024,
                        ),
                        TempCategoryAnalysis(
                            category="user_cache",
                            label="Application Caches",
                            roots=(f"{demo_root}/Cache",),
                            total_files=816,
                            total_bytes=524 * 1024 * 1024,
                        ),
                    ),
                )
            )
            ws_sep = "\\" if os.name == "nt" else "/"
            ws_root = f"{demo_root}{ws_sep}Projects"
            window.on_bloat_analyzed(
                StorageAnalyzeData(
                    root_path=ws_root,
                    total_bytes=3_840 * 1024 * 1024,
                    total_files=24_610,
                    total_directories=3_120,
                    total_symlinks_skipped=0,
                    permission_denied_count=0,
                    other_error_count=0,
                    truncated=False,
                    truncation_reasons=[],
                    largest_directories=[],
                    largest_files=[],
                    profile="dev-all",
                    matched_artifacts=[
                        BloatArtifactData(
                            path=f"{ws_root}{ws_sep}telemetry-engine{ws_sep}target",
                            category="dev-rust",
                            artifact_kind="cargo_target",
                            verification_marker="Cargo.toml",
                            size_bytes=2_350 * 1024 * 1024,
                            file_count=8_420,
                        ),
                        BloatArtifactData(
                            path=f"{ws_root}{ws_sep}dashboard-web{ws_sep}node_modules",
                            category="dev-node",
                            artifact_kind="node_modules",
                            verification_marker="node_modules",
                            size_bytes=1_120 * 1024 * 1024,
                            file_count=12_850,
                        ),
                        BloatArtifactData(
                            path=f"{ws_root}{ws_sep}ml-pipeline{ws_sep}.venv",
                            category="dev-python",
                            artifact_kind="python_venv",
                            verification_marker="pyvenv.cfg",
                            size_bytes=370 * 1024 * 1024,
                            file_count=3_340,
                        ),
                    ],
                )
            )
            results.append(
                _grab_and_verify_png(
                    window,
                    output_dir / "cleanup-dark.png",
                    forbidden,
                )
            )
        finally:
            bridge.shutdown()
            window.close()
            QTimer.singleShot(0, app.quit)
            _pump_paint_events(rounds=3)
            os.environ.clear()
            os.environ.update(prev_env)

        return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="capture_gui_screenshots.py",
        description="Render privacy-clean offscreen GUI screenshots into assets/screenshots/.",
    )
    parser.add_argument(
        "--output-dir",
        default=str(DEFAULT_OUTPUT_DIR),
        help="Destination folder for PNG screenshots (default: assets/screenshots).",
    )
    args = parser.parse_args(argv)
    out_dir = Path(os.path.abspath(os.path.expanduser(args.output_dir)))
    captured = capture_all_screenshots(out_dir)
    for item in captured:
        print(
            f"[screenshots] {item['filename']} ({item['width']}x{item['height']}, "
            f"{item['size_bytes']:,} bytes, {item['distinct_sampled_colors']} sampled colors)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

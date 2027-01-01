"""Desktop GUI tests: stdlib boundary, settings, themes, QPainter, QThread bridge & views."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from sysdoc.engine_client import EngineClient, SessionEngineClient
from sysdoc.gui.settings import (
    ALLOWED_ACCENT_PRESETS,
    ENV_GUI_CONFIG_DIR,
    GUI_SETTINGS_FILENAME,
    MAX_GUI_SETTINGS_BYTES,
    GuiPreferences,
    GuiSettingsError,
    load_gui_preferences,
    save_gui_preferences,
)
from sysdoc.gui.theme import ACCENT_PRESETS, compile_stylesheet, resolve_theme_tokens
from sysdoc.projects.toolchain import EnvCheckReport, StackReadiness, ToolProbeResult
from sysdoc.protocol import (
    AntivirusPostureData,
    AuditLogSummaryData,
    AuditVerifyData,
    AvailabilityNote,
    CapabilitiesData,
    CpuSummary,
    DenyZonesSummaryData,
    DiskEncryptionPostureData,
    DiskSummary,
    EnvironmentHints,
    FeatureFlags,
    FirewallPostureData,
    GuardStatusData,
    HardwareSensorsData,
    HygieneSummaryData,
    KeyStoreStatusData,
    LogsRecentData,
    MacEnforcementPostureData,
    MemorySummary,
    NetworkConnectionsData,
    NetworkInterfaceEntryData,
    NetworkInterfacesData,
    OsSummary,
    PlatformDescriptor,
    ProcessSummary,
    RebootPendingPostureData,
    SecurityPostureData,
    SystemInfoData,
    SystemProcessesData,
)

HAS_PYSIDE6 = importlib.util.find_spec("PySide6") is not None

FORBIDDEN_FAKE_SCORE_TERMS: tuple[str, ...] = (
    "care score",
    "optimization score",
    "pc health %",
    "pc health:",
    "health score",
    "system score",
)


def _create_directory_alias(alias: Path, target: Path) -> None:
    if os.name == "nt":
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(alias), str(target)],
            capture_output=True,
            text=True,
            shell=False,
            check=False,
        )
    else:
        proc = subprocess.run(
            ["ln", "-s", str(target), str(alias)],
            capture_output=True,
            text=True,
            shell=False,
            check=False,
        )
    assert proc.returncode == 0, f"Failed creating dir alias: {proc.stderr}"


# ---------------------------------------------------------------------------
# 1. Always-On Stdlib Boundary, Lazy CLI & Settings Security Tests
# ---------------------------------------------------------------------------


def test_require_gui_tests_env_enforces_pyside6_presence() -> None:
    if os.environ.get("SYSDOC_REQUIRE_GUI_TESTS") == "1":
        assert HAS_PYSIDE6, (
            "SYSDOC_REQUIRE_GUI_TESTS=1 is set, so PySide6-Essentials MUST be installed."
        )


def test_core_and_gui_settings_imports_never_load_pyside6() -> None:
    code = (
        "import sys, sysdoc, sysdoc.main, sysdoc.engine_client, "
        "sysdoc.guard_config, sysdoc.gui, sysdoc.gui.settings, "
        "sysdoc.gui.shortcuts, sysdoc.gui.theme; "
        "loaded = [m for m in sys.modules if m == 'PySide6' or m.startswith('PySide6.')]; "
        "assert not loaded, f'Unexpected PySide6 modules loaded: {loaded}'"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        shell=False,
        check=False,
    )
    assert proc.returncode == 0, f"Stdlib boundary violated: {proc.stderr}"


def test_sysdoc_gui_missing_pyside6_exits_code_2_with_clean_hint(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import sysdoc.gui.app as gui_app
    import sysdoc.main as cli_main

    for mod_name in list(sys.modules):
        if mod_name == "PySide6" or mod_name.startswith("PySide6."):
            monkeypatch.setitem(sys.modules, mod_name, None)  # type: ignore[arg-type]
    monkeypatch.setitem(sys.modules, "PySide6", None)  # type: ignore[arg-type]
    monkeypatch.setitem(sys.modules, "PySide6.QtWidgets", None)  # type: ignore[arg-type]

    rc_cli = cli_main.main(["gui"])
    captured_cli = capsys.readouterr()
    assert rc_cli == 2
    assert "PySide6-Essentials" in captured_cli.err
    assert 'pip install ".[gui]"' in captured_cli.err
    assert "Traceback" not in captured_cli.err

    rc_direct = gui_app.main([])
    captured_direct = capsys.readouterr()
    assert rc_direct == 2
    assert "PySide6-Essentials" in captured_direct.err
    assert "Traceback" not in captured_direct.err


def test_engine_client_env_overrides_merges_without_clobbering_host_env(
    tmp_path: Path,
    compiled_engine_bin: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_dir = tmp_path / "guard_env_merge"
    guard_dir.mkdir()
    monkeypatch.setenv("SYSDOC_DATA_DIR", str(guard_dir))
    monkeypatch.delenv("SYSDOC_LOCK_MODE", raising=False)

    oneshot = EngineClient(
        engine_bin=compiled_engine_bin,
        env_overrides={"SYSDOC_LOCK_MODE": "locked"},
    )
    gs_locked = oneshot.get_guard_status()
    assert gs_locked.lock_mode == "locked"
    assert gs_locked.lock_mode_source == "env"
    assert Path(gs_locked.data_dir).resolve() == guard_dir.resolve()

    with SessionEngineClient(
        engine_bin=compiled_engine_bin,
        env_overrides={"SYSDOC_LOCK_MODE": "elevated_maintenance"},
    ) as session:
        gs_elev = session.get_guard_status()
        assert gs_elev.lock_mode == "elevated_maintenance"
        assert gs_elev.lock_mode_source == "env"
        assert Path(gs_elev.data_dir).resolve() == guard_dir.resolve()


def test_engine_and_session_clients_pass_create_no_window_on_win32(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sysdoc._subproc as subproc_helper
    import sysdoc.engine_client as ec_mod

    fake_bin = tmp_path / "fake-sysdoc-cli.exe"
    fake_bin.write_bytes(b"stub")

    monkeypatch.setattr(subproc_helper.sys, "platform", "win32")
    monkeypatch.setattr(subproc_helper.subprocess, "CREATE_NO_WINDOW", 0x08000000, raising=False)
    assert subproc_helper.windows_no_window_kwargs() == {"creationflags": 0x08000000}

    captured_run_kwargs: dict[str, Any] = {}

    def _fake_run(*_args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured_run_kwargs.update(kwargs)
        req_line = str(kwargs.get("input") or "{}").strip()
        import json as _json

        req_id = _json.loads(req_line).get("request_id", "req-1")
        out_line = (
            _json.dumps(
                {
                    "protocol_version": 1,
                    "request_id": req_id,
                    "status": "success",
                    "timestamp_epoch_ms": 1,
                    "duration_ms": 0,
                    "data": {"ok": True},
                    "error": None,
                }
            )
            + "\n"
        )
        return subprocess.CompletedProcess(["fake"], 0, stdout=out_line, stderr="")

    monkeypatch.setattr(ec_mod.subprocess, "run", _fake_run)
    client = EngineClient(engine_bin=fake_bin)
    resp = client.call("capabilities")
    assert resp.status == "success"
    assert captured_run_kwargs.get("creationflags") == 0x08000000

    captured_popen_kwargs: dict[str, Any] = {}

    class _DummyStream:
        def readline(self) -> str:
            return ""

        def __iter__(self) -> Any:
            return iter(())

        def close(self) -> None:
            pass

    class _DummyPopen:
        def __init__(self, *_args: Any, **kwargs: Any) -> None:
            captured_popen_kwargs.update(kwargs)
            self.stdin = _DummyStream()
            self.stdout = _DummyStream()
            self.stderr = _DummyStream()
            self.returncode = 0

        def poll(self) -> int | None:
            return 0

        def wait(self, timeout: float | None = None) -> int:
            _ = timeout
            return 0

    monkeypatch.setattr(ec_mod.subprocess, "Popen", _DummyPopen)
    sess = SessionEngineClient(engine_bin=fake_bin)
    sess.start()
    sess.close(force=True)
    assert captured_popen_kwargs.get("creationflags") == 0x08000000

    monkeypatch.setattr(subproc_helper.sys, "platform", "linux")
    assert subproc_helper.windows_no_window_kwargs() == {}


def test_gui_preferences_roundtrip_validation_and_qss_font_sanitization(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg_dir = tmp_path / "gui_cfg"
    monkeypatch.setenv(ENV_GUI_CONFIG_DIR, str(cfg_dir))

    # Missing file returns defaults cleanly
    defaults = load_gui_preferences()
    assert defaults == GuiPreferences()

    for accent in ALLOWED_ACCENT_PRESETS:
        prefs = GuiPreferences(
            theme_mode="light",
            accent_preset=accent,
            ui_font_family="Segoe UI",
            mono_font_family="Cascadia Mono",
            font_scale_percent=115,
            density="compact",
            startup_mode="advanced",
            poll_interval_ms=1000,
        )
        written = save_gui_preferences(prefs)
        assert written == cfg_dir / GUI_SETTINGS_FILENAME
        reloaded = load_gui_preferences()
        assert reloaded == prefs

    with pytest.raises(GuiSettingsError) as exc_scale:
        GuiPreferences(font_scale_percent=140).validated()
    assert exc_scale.value.code == "INVALID_FONT_SCALE"

    with pytest.raises(GuiSettingsError) as exc_poll:
        GuiPreferences(poll_interval_ms=750).validated()
    assert exc_poll.value.code == "INVALID_POLL_INTERVAL"

    with pytest.raises(GuiSettingsError) as exc_inject:
        GuiPreferences(ui_font_family='Arial"; background: red; } * {').validated()
    assert exc_inject.value.code == "INVALID_FONT_FAMILY"

    with pytest.raises(GuiSettingsError) as exc_unknown:
        GuiPreferences.from_dict({"schema_version": 1, "rogue_key": True})
    assert exc_unknown.value.code == "UNKNOWN_SETTINGS_KEYS"


def test_gui_preferences_rejects_symlink_dir_and_oversized_file(tmp_path: Path) -> None:
    real_dir = tmp_path / "real_cfg"
    real_dir.mkdir()
    alias_dir = tmp_path / "alias_cfg"
    _create_directory_alias(alias_dir, real_dir)

    with pytest.raises(GuiSettingsError) as exc_sym_save:
        save_gui_preferences(GuiPreferences(), config_dir=alias_dir)
    assert "SYMLINK" in exc_sym_save.value.code

    with pytest.raises(GuiSettingsError) as exc_sym_load:
        load_gui_preferences(config_dir=alias_dir)
    assert "SYMLINK" in exc_sym_load.value.code

    oversized_path = real_dir / GUI_SETTINGS_FILENAME
    oversized_path.write_text(" " * (MAX_GUI_SETTINGS_BYTES + 128), encoding="utf-8")
    with pytest.raises(GuiSettingsError) as exc_big:
        load_gui_preferences(config_dir=real_dir)
    assert exc_big.value.code == "SETTINGS_FILE_TOO_LARGE"


def test_theme_tokens_and_qss_compile_for_dark_light_system_and_all_accents() -> None:
    dark_tokens = resolve_theme_tokens(GuiPreferences(theme_mode="dark", accent_preset="crimson"))
    assert dark_tokens.scheme == "dark"
    assert dark_tokens.canvas_bg == "#13151A"
    assert dark_tokens.card_bg == "#1B1E26"
    assert dark_tokens.accent == "#E14B5A"

    light_tokens = resolve_theme_tokens(GuiPreferences(theme_mode="light", accent_preset="crimson"))
    assert light_tokens.scheme == "light"
    assert light_tokens.canvas_bg == "#F6F7F9"
    assert light_tokens.card_bg == "#FFFFFF"

    sys_light = resolve_theme_tokens(GuiPreferences(theme_mode="system"), system_scheme="light")
    sys_dark = resolve_theme_tokens(GuiPreferences(theme_mode="system"), system_scheme="dark")
    assert sys_light.scheme == "light"
    assert sys_dark.scheme == "dark"

    for preset_key, preset_def in ACCENT_PRESETS.items():
        tok = resolve_theme_tokens(
            GuiPreferences(
                theme_mode="dark",
                accent_preset=preset_key,
                font_scale_percent=120,
                density="compact",
            )
        )
        qss = compile_stylesheet(tok)
        assert preset_def.dark_primary in qss
        assert "#13151A" in qss


# ---------------------------------------------------------------------------
# 2. Headless Offscreen Qt Tests (`QT_QPA_PLATFORM=offscreen`)
# ---------------------------------------------------------------------------


def _get_qapp() -> Any:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    inst = QApplication.instance()
    app = inst if isinstance(inst, QApplication) else QApplication(["sysdoc-gui-test"])
    app.setStyle("Fusion")
    return app


def _build_mock_snapshots(tmp_path: Path) -> tuple[Any, Any]:
    from sysdoc.gui.bridge import LiveTickSnapshot, SystemPostureSnapshot

    notes = (
        AvailabilityNote(
            field="hardware.sensors",
            reason="Unprivileged user-space thermal zone unavailable on virtualized runner.",
        ),
        AvailabilityNote(
            field="processes.cpu_usage_percent",
            reason="Kernel worker CPU delta restricted without elevation.",
        ),
    )
    sys_info = SystemInfoData(
        os=OsSummary(
            name="TestOS",
            os_version="10.0",
            long_os_version="TestOS 10.0 x86_64",
            kernel_version="6.8.0",
            hostname="sysdoc-workstation",
            arch="x86_64",
            uptime_seconds=90_125,
            boot_time_epoch_seconds=1_700_000_000,
            environment=EnvironmentHints(is_wsl=False, is_container=False),
        ),
        cpu=CpuSummary(
            brand="Test 8-Core Processor",
            vendor_id="GenuineTest",
            physical_core_count=4,
            logical_core_count=8,
            frequency_mhz=3200,
            global_usage_percent=27.4,
            load_average=None,
        ),
        memory=MemorySummary(
            total_bytes=16 * 1024**3,
            available_bytes=10 * 1024**3,
            used_bytes=6 * 1024**3,
            usage_percent=37.5,
            total_swap_bytes=4 * 1024**3,
            used_swap_bytes=512 * 1024**2,
        ),
        disks=[
            DiskSummary(
                name="System",
                mount_point="C:\\" if os.name == "nt" else "/",
                file_system="NTFS" if os.name == "nt" else "ext4",
                kind="SSD",
                is_removable=False,
                is_read_only=False,
                total_bytes=512 * 1024**3,
                available_bytes=310 * 1024**3,
                used_bytes=202 * 1024**3,
                usage_percent=39.45,
            )
        ],
        availability=list(notes),
    )
    procs = SystemProcessesData(
        total_process_count=142,
        returned_process_count=3,
        matched_process_count=3,
        processes=[
            ProcessSummary(
                pid=101,
                parent_pid=1,
                name="python",
                status="running",
                cpu_usage_percent=14.2,
                memory_rss_bytes=180 * 1024**2,
                memory_virtual_bytes=420 * 1024**2,
                run_time_seconds=420,
                start_time_epoch_seconds=1_700_080_000,
                exe_path="/usr/bin/python3",
                cwd=str(tmp_path),
                user_id="user",
                disk_read_bytes=1024 * 64,
                disk_written_bytes=1024 * 16,
                access_restricted=False,
            ),
            ProcessSummary(
                pid=202,
                parent_pid=1,
                name="cargo",
                status="sleeping",
                cpu_usage_percent=3.5,
                memory_rss_bytes=95 * 1024**2,
                memory_virtual_bytes=250 * 1024**2,
                run_time_seconds=85,
                start_time_epoch_seconds=1_700_085_000,
                exe_path="/usr/bin/cargo",
                cwd=str(tmp_path),
                user_id="user",
                disk_read_bytes=2048,
                disk_written_bytes=512,
                access_restricted=False,
            ),
            ProcessSummary(
                pid=4,
                parent_pid=0,
                name="kworker_guard",
                status="idle",
                cpu_usage_percent=None,
                memory_rss_bytes=12 * 1024**2,
                memory_virtual_bytes=24 * 1024**2,
                run_time_seconds=90_000,
                start_time_epoch_seconds=1_700_000_005,
                exe_path=None,
                cwd=None,
                user_id=None,
                disk_read_bytes=None,
                disk_written_bytes=None,
                access_restricted=True,
            ),
        ],
        availability=list(notes),
    )
    net_if = NetworkInterfacesData(
        interfaces=[
            NetworkInterfaceEntryData(
                name="eth0",
                is_up=True,
                operational_state="up",
                interface_type="ethernet",
                mac_address="00:11:22:33:44:55",
                mtu=1500,
                ipv4_addresses=["192.168.1.20"],
                ipv6_addresses=[],
                rx_bytes_total=50_000_000,
                tx_bytes_total=12_000_000,
                rx_packets_total=40_000,
                tx_packets_total=15_000,
                rx_bytes_per_sec=250_000.0,
                tx_bytes_per_sec=62_500.0,
                link_speed_mbps=1000,
                wifi_ssid=None,
                wifi_link_speed_mbps=None,
            )
        ],
        dns_servers=["1.1.1.1"],
        default_gateway="192.168.1.1",
        warm_throughput_sampled=True,
        availability_notes=[],
    )
    tick = LiveTickSnapshot(
        timestamp_epoch_ms=1_700_090_000_000,
        system_info=sys_info,
        top_processes=procs,
        filtered_processes=procs,
        sensors=HardwareSensorsData(readings=[], availability_notes=[notes[0]]),
        power_state=None,
        network_interfaces=net_if,
        network_connections=NetworkConnectionsData(
            total_connection_count=18,
            matched_connection_count=18,
            returned_connection_count=0,
            connections=[],
            availability_notes=[],
        ),
        cpu_history=(18.0, 22.5, 25.0, 27.4),
        memory_history=(36.0, 36.8, 37.1, 37.5),
        net_rx_mbps_history=(1.2, 1.8, 2.0),
        net_tx_mbps_history=(0.3, 0.4, 0.5),
        current_net_rx_mbps=2.0,
        current_net_tx_mbps=0.5,
        net_warming_up=False,
        peak_temp_celsius=None,
        availability_notes=notes,
    )

    guard_dir = tmp_path / "mock_guard"
    toml_file = guard_dir / "deny_zones.toml"
    user_protected = str(tmp_path / "protected_repo")

    from sysdoc import get_package_version

    caps = CapabilitiesData(
        engine_name="sysdoc-cli",
        engine_version=get_package_version(),
        protocol_version=1,
        supported_protocol_versions=[1],
        platform=PlatformDescriptor(os="windows", arch="x86_64", family="windows"),
        execution_modes=["oneshot", "serve"],
        supported_commands=["capabilities", "system.info", "system.processes"],
        feature_flags=FeatureFlags(system_info=True, system_processes=True, serve_mode=True),
        requires_elevation=False,
    )
    guard_status = GuardStatusData(
        lock_mode="standard",
        lock_mode_source="env",
        config_valid=True,
        config_error=None,
        mutations_permitted=True,
        custom_clean_roots_active=False,
        custom_clean_roots_error=None,
        data_dir=str(guard_dir),
        keystore=KeyStoreStatusData(
            backend="os_keystore",
            key_path=str(guard_dir / "signing.key"),
            key_present=True,
            permissions_valid=True,
            detail=None,
        ),
        audit_log=AuditLogSummaryData(
            path=str(guard_dir / "audit.jsonl"),
            exists=True,
            chain_valid=True,
            entry_count=4,
            last_sequence=3,
            failure_reason=None,
        ),
        deny_zones=DenyZonesSummaryData(
            system_roots=["C:\\Windows" if os.name == "nt" else "/etc"],
            protected_user_dirs=["Documents", "Desktop"],
            protected_patterns=[".ssh", ".git"],
        ),
        allowlisted_clean_roots=[],
        user_deny_zones=[user_protected],
        user_deny_zones_file=str(toml_file),
        user_deny_zones_status="loaded",
        user_deny_zones_error=None,
    )
    audit_verify = AuditVerifyData(
        audit_path=str(guard_dir / "audit.jsonl"),
        file_exists=True,
        valid=True,
        entries_checked=4,
        last_sequence=3,
        last_hash="a" * 64,
        first_invalid_sequence=None,
        failure_reason=None,
    )
    sec_posture = SecurityPostureData(
        sandbox_active=False,
        antivirus=AntivirusPostureData(
            provider="OS Defender",
            installed=True,
            realtime_protection_enabled=True,
        ),
        mac_enforcement=MacEnforcementPostureData(),
        disk_encryption=DiskEncryptionPostureData(
            provider="FDE", status="enabled", protected_volumes=["/"]
        ),
        firewall=FirewallPostureData(provider="OS Firewall", status="enabled", profiles={}),
        reboot_pending=RebootPendingPostureData(reboot_required=False, reasons=[]),
        hygiene_summary=HygieneSummaryData(inspected_targets=12, anomaly_count=0),
        hygiene_candidates=[],
        availability_notes=[],
    )
    env_rep = EnvCheckReport(
        os_name="windows",
        arch="x86_64",
        python_runtime="3.13.9",
        stack_filter=None,
        tools=(
            ToolProbeResult("python", "available", sys.executable, "3.13.9", ("python",)),
            ToolProbeResult("git", "available", "git", "2.47.0", ("python", "rust", "c", "cpp")),
            ToolProbeResult("rustc", "available", "rustc", "1.85.0", ("rust",)),
            ToolProbeResult("cmake", "available", "cmake", "3.30.0", ("c", "cpp")),
        ),
        stacks={
            "python": StackReadiness(
                "python", True, ("python", "venv"), ("python", "venv"), (), None, "Ready"
            ),
            "rust": StackReadiness(
                "rust", True, ("rustc", "cargo"), ("rustc", "cargo"), (), "rustc", "Ready"
            ),
            "c": StackReadiness(
                "c", True, ("cmake", "c_compiler"), ("cmake",), (), "clang", "Ready"
            ),
            "cpp": StackReadiness(
                "cpp", True, ("cmake", "cpp_compiler"), ("cmake",), (), "clang++", "Ready"
            ),
        },
    )
    dz_rep = {
        "schema_version": 1,
        "status": "success",
        "file_path": str(toml_file),
        "user_deny_zones_status": "loaded",
        "user_deny_zones_error": None,
        "user_deny_zones": [user_protected],
        "toml_entries": [user_protected],
    }
    posture = SystemPostureSnapshot(
        capabilities=caps,
        guard_status=guard_status,
        audit_verify=audit_verify,
        security_posture=sec_posture,
        logs_recent=LogsRecentData(
            sandbox_active=False,
            since_hours=24,
            cutoff_epoch_ms=0,
            severity_filter="warning",
            include_crash_dumps=True,
            total_matched_count=0,
            returned_count=0,
            events=[],
            availability_notes=[],
        ),
        env_report=env_rep,
        deny_zones_report=dz_rep,
    )
    return tick, posture


@pytest.mark.skipif(not HAS_PYSIDE6, reason="PySide6-Essentials not installed")
def test_network_throughput_helper_honest_warmup_and_warm_rates() -> None:
    from sysdoc.gui.bridge import compute_network_throughput_mbps

    cold_if = NetworkInterfacesData(
        interfaces=[
            NetworkInterfaceEntryData(
                name="eth0",
                is_up=True,
                operational_state="up",
                interface_type="ethernet",
                mac_address=None,
                mtu=1500,
                ipv4_addresses=[],
                ipv6_addresses=[],
                rx_bytes_total=1000,
                tx_bytes_total=500,
                rx_packets_total=10,
                tx_packets_total=5,
                rx_bytes_per_sec=None,
                tx_bytes_per_sec=None,
                link_speed_mbps=1000,
                wifi_ssid=None,
                wifi_link_speed_mbps=None,
            )
        ],
        dns_servers=[],
        default_gateway=None,
        warm_throughput_sampled=False,
        availability_notes=[],
    )
    assert compute_network_throughput_mbps(None) == (None, None)
    assert compute_network_throughput_mbps(cold_if) == (None, None)

    warm_if = NetworkInterfacesData(
        interfaces=[
            NetworkInterfaceEntryData(
                name="lo",
                is_up=True,
                operational_state="up",
                interface_type="loopback",
                mac_address=None,
                mtu=65536,
                ipv4_addresses=["127.0.0.1"],
                ipv6_addresses=[],
                rx_bytes_total=999_999,
                tx_bytes_total=999_999,
                rx_packets_total=100,
                tx_packets_total=100,
                rx_bytes_per_sec=5_000_000.0,
                tx_bytes_per_sec=5_000_000.0,
                link_speed_mbps=None,
                wifi_ssid=None,
                wifi_link_speed_mbps=None,
            ),
            NetworkInterfaceEntryData(
                name="wlan0",
                is_up=True,
                operational_state="up",
                interface_type="wifi",
                mac_address=None,
                mtu=1500,
                ipv4_addresses=["10.0.0.5"],
                ipv6_addresses=[],
                rx_bytes_total=2_000_000,
                tx_bytes_total=1_000_000,
                rx_packets_total=200,
                tx_packets_total=150,
                rx_bytes_per_sec=1_250_000.0,  # 10.0 Mbps
                tx_bytes_per_sec=250_000.0,  # 2.0 Mbps
                link_speed_mbps=300,
                wifi_ssid="Lab",
                wifi_link_speed_mbps=300,
            ),
        ],
        dns_servers=[],
        default_gateway="10.0.0.1",
        warm_throughput_sampled=True,
        availability_notes=[],
    )
    rx, tx = compute_network_throughput_mbps(warm_if)
    assert rx == pytest.approx(10.0)
    assert tx == pytest.approx(2.0)


@pytest.mark.skipif(not HAS_PYSIDE6, reason="PySide6-Essentials not installed")
def test_custom_qpainter_widgets_and_icons_render_offscreen() -> None:
    app = _get_qapp()
    from sysdoc.gui.icons import (
        WINDOW_ICON_SIZES,
        load_brand_mark_pixmap,
        load_window_icon,
        resolve_window_icon_source_path,
    )
    from sysdoc.gui.theme import apply_theme_to_app
    from sysdoc.gui.widgets import (
        ChartSeries,
        MultiSeriesChartWidget,
        ProgressBarPill,
        SparklineWidget,
        StatusBadge,
    )

    win_src = resolve_window_icon_source_path()
    assert win_src is not None
    assert win_src.as_posix().endswith("assets/light/sysdoc-app-icon-light-1024x1024.png")

    for mode in ("dark", "light"):
        tokens = resolve_theme_tokens(GuiPreferences(theme_mode=mode))  # type: ignore[arg-type]
        apply_theme_to_app(app, tokens)

        mark = load_brand_mark_pixmap(tokens.scheme, size_px=36)
        assert not mark.isNull()
        win_icon = load_window_icon(tokens.scheme)
        assert not win_icon.isNull()
        avail_sizes = {(s.width(), s.height()) for s in win_icon.availableSizes()}
        for expected_sz in WINDOW_ICON_SIZES:
            assert (expected_sz, expected_sz) in avail_sizes

        spark = SparklineWidget(tokens=tokens)
        spark.resize(220, 48)
        spark.set_series((), unavailable_reason="Sensor unavailable")
        assert spark.toolTip() == "Sensor unavailable"
        assert not spark.grab().isNull()

        spark.set_series([12.0, 28.5, 44.0, 31.2, 19.8])
        assert len(spark.values) == 5
        assert not spark.grab().isNull()

        chart = MultiSeriesChartWidget(tokens=tokens)
        chart.resize(480, 210)
        assert not chart.grab().isNull()  # Empty state
        chart.set_series_list(
            [
                ChartSeries("cpu", "CPU", "%", tokens.chart_cpu, (15.0, 32.0, 29.5)),
                ChartSeries("mem", "Memory", "%", tokens.chart_memory, (40.0, 41.0, 41.2)),
                ChartSeries(
                    "rx",
                    "Net RX",
                    "Mbps",
                    tokens.chart_net_rx,
                    (),
                    fixed_max=None,
                    status_note="Warming up…",
                ),
            ]
        )
        assert not chart.grab().isNull()

        pill = ProgressBarPill(tokens=tokens)
        pill.resize(200, 10)
        for val in (None, 35.0, 84.0, 96.0):
            pill.set_percent(val)
            assert not pill.grab().isNull()

        badge = StatusBadge("Audit Chain: Valid", tone="ok", tokens=tokens, tooltip="SHA-256 OK")
        assert badge.text == "Audit Chain: Valid"
        assert not badge.grab().isNull()


@pytest.mark.skipif(not HAS_PYSIDE6, reason="PySide6-Essentials not installed")
def test_main_window_dual_mode_views_filters_themes_and_zero_fake_scores(
    tmp_path: Path,
) -> None:
    app = _get_qapp()
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QLabel, QPushButton

    from sysdoc.gui.bridge import EngineBridgeController, EngineConnectionState
    from sysdoc.gui.main_window import MainWindow
    from sysdoc.gui.theme import apply_theme_to_app

    cfg_dir = tmp_path / "gui_win_cfg"
    prefs = GuiPreferences(theme_mode="dark", accent_preset="crimson", startup_mode="simple")
    tokens = resolve_theme_tokens(prefs)
    apply_theme_to_app(app, tokens)

    # Do not call bridge.start() for pure deterministic UI/view snapshot testing
    bridge = EngineBridgeController(poll_interval_ms=2000)
    window = MainWindow(
        bridge=bridge,
        initial_preferences=prefs,
        initial_tokens=tokens,
        config_dir=cfg_dir,
    )
    window.resize(1280, 820)

    from sysdoc import get_package_version

    tick, posture = _build_mock_snapshots(tmp_path)
    window.on_connection_changed(
        EngineConnectionState(
            connected=True,
            engine_version=get_package_version(),
            lock_mode="standard",
            lock_mode_source="env",
        )
    )
    window.on_posture_updated(posture)
    window.on_live_tick(tick)

    # 1. Verify Simple Mode <-> Advanced Mode switching & persistence
    assert window.active_mode == "simple"
    assert window.overview_view.display_mode == "simple"
    assert not window.grab().isNull()

    window.set_display_mode("advanced", persist=True)
    assert window.active_mode == "advanced"
    assert window.overview_view.display_mode == "advanced"
    assert load_gui_preferences(config_dir=cfg_dir).startup_mode == "advanced"
    assert not window.grab().isNull()

    # 2. Verify live theme switching (Dark -> Light -> System) & accent presets
    window.toggle_light_dark_theme()
    assert window.tokens.scheme == "light"
    assert load_gui_preferences(config_dir=cfg_dir).theme_mode == "light"

    window.settings_view._on_accent_selected("emerald")
    assert window.preferences.accent_preset == "emerald"
    window.settings_view._on_scale_changed(110)
    assert window.preferences.font_scale_percent == 110
    window.settings_view._on_density_selected("compact")
    assert window.preferences.density == "compact"

    # 3. Verify PerformanceView process table, search filtering, and AvailabilityNote tooltips
    window.navigate_to("performance")
    assert window.active_view_key == "performance"
    perf = window.performance_view
    assert perf.proxy_model.rowCount() == 3

    # Row with `cpu_usage_percent=None` (kworker_guard) must show honest "Unavailable" + tooltip
    source_model = perf.process_model
    unavail_idx = source_model.index(2, 3)
    assert source_model.data(unavail_idx, Qt.ItemDataRole.DisplayRole) == "Unavailable"
    tip_text = str(source_model.data(unavail_idx, Qt.ItemDataRole.ToolTipRole) or "")
    assert "CPU" in tip_text or "restricted" in tip_text.lower()

    perf.set_external_search_query("cargo")
    assert perf.proxy_model.rowCount() == 1
    perf.reset_filters()
    assert perf.proxy_model.rowCount() == 3

    # 4. Visit every single sidebar view and audit ALL visible/rendered widget text for fake scores
    for mode in ("simple", "advanced"):
        window.set_display_mode(mode, persist=False)
        for nav_key in window.nav_buttons:
            window.navigate_to(nav_key)
            assert window.active_view_key == nav_key
            pix = window.grab()
            assert not pix.isNull()

            for lbl in window.findChildren(QLabel):
                lower_txt = lbl.text().lower()
                for forbidden in FORBIDDEN_FAKE_SCORE_TERMS:
                    assert forbidden not in lower_txt, (
                        f"Forbidden fake score term {forbidden!r} found in QLabel on {nav_key}: "
                        f"{lbl.text()!r}"
                    )
            for btn in window.findChildren(QPushButton):
                lower_btn = btn.text().lower()
                for forbidden in FORBIDDEN_FAKE_SCORE_TERMS:
                    assert forbidden not in lower_btn

    window.close()
    bridge.shutdown()


@pytest.mark.skipif(not HAS_PYSIDE6, reason="PySide6-Essentials not installed")
def test_nonblocking_qthread_bridge_live_serve_lockmode_and_deny_zones(
    tmp_path: Path,
    compiled_engine_bin: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _get_qapp()
    from PySide6.QtCore import QEventLoop, QTimer

    from sysdoc.gui.bridge import (
        EngineBridgeController,
        LiveTickSnapshot,
        SystemPostureSnapshot,
    )

    guard_dir = tmp_path / "live_bridge_guard"
    guard_dir.mkdir()
    protected_target = tmp_path / "user_vault_folder"
    protected_target.mkdir()

    monkeypatch.setenv("SYSDOC_DATA_DIR", str(guard_dir))
    monkeypatch.delenv("SYSDOC_LOCK_MODE", raising=False)

    ticks: list[LiveTickSnapshot] = []
    postures: list[SystemPostureSnapshot] = []
    feedbacks: list[tuple[str, str, bool]] = []

    bridge = EngineBridgeController(
        engine_bin=compiled_engine_bin,
        timeout_seconds=15.0,
        poll_interval_ms=300,
    )
    bridge.tick_updated.connect(ticks.append)
    bridge.posture_updated.connect(postures.append)
    bridge.operation_feedback.connect(
        lambda kind, msg, is_err: feedbacks.append((kind, msg, is_err))
    )

    def _wait_until(predicate: Any, timeout_ms: int = 12_000) -> None:
        if predicate():
            return
        loop = QEventLoop()
        poll = QTimer()
        poll.setInterval(40)

        def _check() -> None:
            if predicate():
                poll.stop()
                loop.quit()

        poll.timeout.connect(_check)
        fail_timer = QTimer()
        fail_timer.setSingleShot(True)
        fail_timer.timeout.connect(loop.quit)

        poll.start()
        fail_timer.start(timeout_ms)
        loop.exec()
        poll.stop()
        fail_timer.stop()
        assert predicate(), f"Condition timed out after {timeout_ms} ms"

    try:
        bridge.start()
        # Wait for initial posture + at least 2 live ticks so ring buffers accumulate
        _wait_until(lambda: len(postures) >= 1 and len(ticks) >= 2, timeout_ms=15_000)

        assert postures[-1].capabilities is not None
        assert postures[-1].guard_status is not None
        assert postures[-1].guard_status.lock_mode == "standard"
        assert len(ticks[-1].memory_history) >= 2

        # Switch session LockMode live -> locked
        feedbacks.clear()
        bridge.set_session_lock_mode("locked")
        _wait_until(
            lambda: any(k == "lock_mode" and not err for k, _m, err in feedbacks),
            timeout_ms=10_000,
        )
        assert postures[-1].guard_status is not None
        assert postures[-1].guard_status.lock_mode == "locked"

        # Add user deny zone via worker thread (`guard_config.py`)
        feedbacks.clear()
        bridge.add_deny_zone(str(protected_target))
        _wait_until(
            lambda: any(k == "deny_zones" and not err for k, _m, err in feedbacks),
            timeout_ms=10_000,
        )
        assert postures[-1].guard_status is not None
        assert any(
            Path(p).resolve() == protected_target.resolve()
            for p in postures[-1].guard_status.user_deny_zones
        )

        # Attempting to add/remove a relative path fails closed with validation error feedback
        feedbacks.clear()
        bridge.add_deny_zone("relative/unsafe/path")
        _wait_until(
            lambda: any(k == "deny_zones" and err for k, _m, err in feedbacks),
            timeout_ms=8_000,
        )
        assert "INVALID_DENY_ZONE_PATH" in feedbacks[-1][1]

        # Remove the user deny zone cleanly
        feedbacks.clear()
        bridge.remove_deny_zone(str(protected_target))
        _wait_until(
            lambda: any(k == "deny_zones" and not err for k, _m, err in feedbacks),
            timeout_ms=10_000,
        )
        assert postures[-1].guard_status is not None
        assert not any(
            Path(p).resolve() == protected_target.resolve()
            for p in postures[-1].guard_status.user_deny_zones
        )
    finally:
        bridge.shutdown()

    assert not bridge.is_running

# SysDoc Platform Notes & Security Boundaries

All platform-specific branching (`#[cfg(target_os = "...")]`) lives strictly inside `crates/sysdoc-platform/src/lib.rs`, and `MetadataExt` / OS permission primitives live strictly inside `crates/sysdoc-platform/src/{windows,linux,macos}/`. Read-only inspection commands **never** require Administrator or `root` privileges.

---

## Platform Feature & Security Matrix

| Capability / Control | Windows 10/11 | Linux (Native / WSL / Container) | macOS |
| :--- | :--- | :--- | :--- |
| `os.*` & `cpu.load_average` | `load_average: null` (`unsupported_on_windows`) | Supported (1/5/15m) + `/proc` WSL/container hints | Supported (1/5/15m) |
| `processes[].user_id` | Windows SID (`S-1-5-...`) | Numeric UID string (`1000`) | Numeric UID string (`501`) |
| **Guard Data Directory** | `%LOCALAPPDATA%\SysDoc\guard` | `$XDG_DATA_HOME/sysdoc/guard` or `~/.local/share/sysdoc/guard` | `~/Library/Application Support/SysDoc/guard` |
| **Signing Key Store** | User-profile ACL directory keyfile (`signing.key`) | `0700` dir + `0600` keyfile (`(mode & 0o077) == 0` verified on load) | `0700` dir + `0600` keyfile (`(mode & 0o077) == 0` verified on load) |
| **Default Clean Allowlist** | `%TEMP%` (`user_temp`), `%LOCALAPPDATA%\SysDoc\cache` (`user_cache`) | `/tmp` (strict UID-owned only, `user_temp`), `$XDG_CACHE_HOME/{thumbnails,sysdoc}` (`user_cache`) | `std::env::temp_dir()` (`/private/var/folders/...`, `user_temp`), `~/Library/Caches/com.sysdoc.cache` (`user_cache`) |
| **Symlink / Reparse Defense** | `file_type().is_symlink()` **plus** `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0400`) covering NTFS junctions & mount points | `symlink_metadata().file_type().is_symlink()` on every path prefix | `symlink_metadata().file_type().is_symlink()` on every path prefix |
| **System Deny-Zones** | Drive roots, `C:\Windows`, `Program Files`, `Program Files (x86)`, `ProgramData`, `Boot`, `EFI`, `Recovery`, `$Recycle.Bin` | `/`, `/bin`, `/sbin`, `/usr`, `/etc`, `/lib*`, `/boot`, `/dev`, `/proc`, `/sys`, `/run`, `/var/{lib,log}`, `/root`, `/snap`, `/opt` | `/`, `/System`, `/Library`, `/Applications`, `/usr`, `/bin`, `/sbin`, `/etc`, `/private/{etc,var/db}`, `/Volumes`, `/cores`, `/dev` |
| **User Startup (Modifiable)** | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (paired with `StartupApproved\Run` or `SysDocDisabled\Run` fallback) & `%APPDATA%\...\Start Menu\Programs\Startup` (`.sysdoc_disabled` suffix toggle) | `$XDG_CONFIG_HOME/autostart/*.desktop` or `~/.config/autostart/*.desktop` (`Hidden=true/false` lossless edit) | `~/Library/LaunchAgents/*.plist` (`Disabled` boolean preserving XML vs `bplist00` binary encoding) |
| **Read-Only Startup Discovery** | `HKCU\...\RunOnce`, `HKLM\...\Run` & `RunOnce` (+ `WOW6432Node`), `%ProgramData%\...\Startup`, readable Task Scheduler logon/boot XMLs (`C:\Windows\System32\Tasks`) | `/etc/xdg/autostart/*.desktop`, `~/.config/systemd/user/*.service` (+ `*.wants/`), `/etc/systemd/system/*.service` | `/Library/LaunchAgents/*.plist`, `/Library/LaunchDaemons/*.plist`, plus `macos.login_items` availability note |
| **Hardware Inventory (`hardware.inventory`)** | `sysinfo` + `HKLM\HARDWARE\DESCRIPTION\System\BIOS` + Win32 DXGI / Display Class registry fallback | `sysinfo` + `/sys/class/dmi/id/*` + `/sys/class/drm` + `/sys/block/*/device/model` | `sysinfo` (`sysctl`, `IOPlatformExpertDevice`, `IOKit` GPUs & disks; unified memory `vram_bytes: null`) |
| **User-Space Sensors (`hardware.sensors`)** | `sysinfo::Components` (COM WMI) + battery thermistor; **zero ring-0 drivers** (`[]` + note when restricted) | `/sys/class/hwmon` & `/sys/class/thermal` temperatures + `hwmon` `fan*_input` RPMs | `IOKit` Apple Silicon HID / Intel SMC temperatures via `sysinfo` + battery thermistor |
| **Power & Battery (`hardware.power_state`)** | `starship-battery` (`IOCTL_BATTERY_QUERY_*`) + `winreg` `ActivePowerScheme` + `%SystemRoot%\System32\powercfg.exe /lastwake` | `starship-battery` + `/sys/class/power_supply/*` + `/sys/firmware/acpi/platform_profile` / `cpufreq` + `/sys/class/wakeup/*` | `starship-battery` + `/usr/sbin/ioreg -rc AppleSmartBattery -a` & `IOPMrootDomain` XML plists + `/usr/bin/pmset -g` |
| **Network Interfaces (`network.interfaces`)** | `sysinfo::Networks` + `winreg` `Tcpip\Parameters\Interfaces` DNS/gateway + warm `serve` throughput deltas | `sysinfo::Networks` + `/etc/resolv.conf` + `/proc/net/route` + `/sys/class/net/*` + warm `serve` deltas | `sysinfo::Networks` + `/etc/resolv.conf` / `/usr/sbin/scutil --dns` + `/sbin/route -n get default` + warm `serve` deltas |
| **Active Sockets (`network.connections`)** | `netstat2` Win32 IP Helper (`GetExtendedTcpTable` / `GetExtendedUdpTable`) + `sysinfo` PID name join | Pure-Rust `/proc/net/{tcp,tcp6,udp,udp6}` (4 host-endian 32-bit IPv6 words) + `/proc/<pid>/fd` inode scan | Fixed `/usr/sbin/lsof -n -P -iTCP -iUDP -F pcnPtT` (owned PIDs, partial stdout preserved) + `/usr/sbin/netstat -an` |
| **Crash & Boot Timeline (`logs.recent`)** | Fixed `%SystemRoot%\System32\wevtutil.exe` (`System` & `Application` `RenderedXml`/`xml`) + `%LOCALAPPDATA%\CrashDumps\*.dmp` metadata | Fixed `/usr/bin/journalctl` / `/bin/journalctl` (`-o json --since @<epoch>`, default + `--user`) + accessible crash dir metadata | `~/Library/Logs/DiagnosticReports` & readable `/Library/Logs/DiagnosticReports` (`.ips` line-1 JSON + `64 KiB` best-effort body & `.crash` headers) |

---

## Keystore, Startup Backup & Privilege Notes

1. **Windows vs. Unix Key-File Permissions:**
   - **Linux & macOS:** `crates/sysdoc-platform/src/{linux,macos}/mod.rs` create the guard directory with mode `0700` and `signing.key` via `OpenOptionsExt::mode(0o600)`. Before signing or verifying tokens, `check_key_permissions` rejects any key file whose permissions expose group or world bits (`(mode & 0o077) != 0`).
   - **Windows:** `%LOCALAPPDATA%\SysDoc\guard` inherits the current user's Windows NTFS user-profile ACLs without requiring native keyring/DPAPI C-FFI or elevated rights; `windows/mod.rs` verifies `signing.key` is a regular non-reparse file.
2. **Linux Safe Effective UID Lookup (No `unsafe`):**
   - Because the workspace enforces `#![forbid(unsafe_code)]`, `linux/mod.rs` reads `/proc/self/status` and parses the second whitespace column of the `Uid:` line (`effective UID`), falling back to `std::fs::metadata("/proc/self")?.uid()`.
   - When cleaning `/tmp`, only entries owned by that effective UID are eligible, and system session/socket prefixes (`.X11-unix`, `.ICE-unix`, `.XIM-unix`, `.font-unix`, `.Test-unix`, `systemd-private-*`, `ssh-*`, `tmux-*`) are always excluded.
3. **macOS `/var/folders` Canonicalization:**
   - macOS symlinks `/var` to `/private/var`. `storage_clean` canonicalizes allowlisted roots at scan start (`/private/var/folders/...`) so prefix containment matches reliably while still rejecting any symlink created inside the root.
4. **Startup Mutation Guardrails & Authenticated Backups (`sysdoc-guard` + `sysdoc-platform`):**
   - All startup mutations (`disable`, `enable`, `restore`) require **`LockMode::ElevatedMaintenance`** (`Locked` and `Standard` fail closed with `POLICY_DENIED`, exit code `8`) and `StartupScope::User` (`modifiable == true`).
   - Symlinks and NTFS reparse points discovered inside startup folders are marked `modifiable: false` (`"symlink_target_read_only"`), and every file write uses a sibling temp file + `sync_data()` + atomic `fs::rename` after component-wise symlink/reparse verification.
   - Pre-mutation backup snapshots under `<guard_dir>/backups/startup/<backup_id>.json` authenticate both raw payload bytes (`payload_sha256`) and full target metadata (`entry_id`, `scope`, `kind`, `location`, `original_state`, `format`, `reg_value_type`) via `snapshot_hmac_sha256` signed with the guard signing key.
5. **Isolated Testing Overrides:**
   - `SYSDOC_DATA_DIR` redirects the guard state directory (`signing.key`, `config.json`, `manifests/`, `consumed/`, `backups/startup/`, `audit.jsonl`, `audit.lock`).
   - `SYSDOC_CUSTOM_CLEAN_ROOTS` **replaces** (never unions with) default OS allowlist roots, still enforcing `DenyZonePolicy` (rejecting filesystem roots, `$HOME` / `%USERPROFILE%`, `guard_data_dir`, and protected folders).
   - `SYSDOC_CUSTOM_STARTUP_DIR` isolates startup discovery and user-scoped mutations to a `DenyZonePolicy`-validated sandbox directory (`<dir>/user/*.desktop` modifiable, `<dir>/system/*.desktop` read-only) so cross-OS CI tests never touch live host startup state.
   - `SYSDOC_LOCK_MODE` overrides `<guard_dir>/config.json` (`locked | standard | elevated_maintenance`) and fails closed on invalid values.
   - `SYSDOC_CUSTOM_LOGS_DIR` redirects `logs.recent` to a validated non-symlink fixture directory (`*.wevt.xml`, `*.journal.jsonl`, `*.ips`, `*.crash`, `*.dmp`, `*.core`) for deterministic cross-OS parser verification.

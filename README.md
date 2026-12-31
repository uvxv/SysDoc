<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/sysdoc-logo-dark.svg">
    <img alt="System Doctor (SysDoc)" src="assets/brand/sysdoc-logo-light.svg" width="640">
  </picture>
  <p><strong>Honest, local system health, safe cleanup, offline threat scanning, and developer setup for Windows, Linux, and macOS.</strong></p>
  <p>
    <a href="https://github.com/uvxv/SysDoc/releases"><img alt="Version v0.1.0" src="https://img.shields.io/badge/version-v0.1.0-2563eb"></a>
    <a href="https://github.com/uvxv/SysDoc/actions/workflows/ci.yml"><img alt="CI Status" src="https://github.com/uvxv/SysDoc/actions/workflows/ci.yml/badge.svg"></a>
    <a href="docs/platform-notes.md"><img alt="Platforms: Windows | Linux | macOS" src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-0f172a"></a>
    <a href="pyproject.toml"><img alt="Python 3.11+ (stdlib core)" src="https://img.shields.io/badge/python-3.11%2B%20(stdlib%20core)-3776ab?logo=python&logoColor=white"></a>
    <a href="Cargo.toml"><img alt="Rust 1.95+ (unsafe forbid)" src="https://img.shields.io/badge/rust-1.95%2B%20(unsafe%20forbid)-b7410e?logo=rust&logoColor=white"></a>
    <a href="docs/sysdoc-system-guide.md"><img alt="YARA-X 1.25.0 Offline" src="https://img.shields.io/badge/YARA--X-1.25.0%20offline-0d9488"></a>
    <a href="LICENSE"><img alt="License: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-16a34a"></a>
  </p>
</div>

System Doctor tools are built to help you understand how your computer is really doing, fix slowdowns and clutter safely, check your local security defenses offline, and set up clean developer workspaces—without background bloatware, cloud accounts, or made-up "optimization scores."

Whether you prefer a calm **Desktop App** or a scriptable **Command Line (`sysdoc`)**, every tool runs locally on your machine and stays **read-only by default**:

- **Everyday System Health & Live Performance:** See real processor load, memory headroom, free disk space, hardware temperatures, battery wear, active network connections, and running apps—reported with honest evidence-based badges instead of fake percentage ratings.
- **Slowdown & Battery-Drain Diagnosis:** Record short telemetry traces while your computer feels sluggish, pinpoint CPU, memory, thermal, or battery bottlenecks, and compare before-and-after (`A/B`) runs objectively.
- **Safe, Preview-First Cleanup:** Reclaim disk space from temporary files, application caches, exact SHA-256 duplicate files, and reproducible developer build folders (`target/`, `node_modules/`, `.venv/`, package caches) while automatically protecting your personal folders, SSH keys, and Git repositories.
- **Local Security Checks, Offline YARA-X Scanning & Quarantine:** Verify antivirus, firewall, disk encryption, and startup binary hygiene, scan folders 100% offline with pure-Rust **YARA-X** and SHA-256 threat indicators (`uvxv/SysDoc-Rules` or your own `--byor` rules), and isolate suspicious files into a neutralized `.sdq` quarantine vault with one-click restore.
- **Developer Environment Setup:** Check whether Python, Rust, Git, CMake, and C/C++ compilers are ready, and scaffold clean offline starter projects in seconds.
- **Baselines, Health Reports & Privacy-Redacted Support Bundles:** Capture SHA-256-sealed golden baselines to spot configuration drift, generate readable Markdown health reports, and export diagnostic `.zip`/`.tar.gz` bundles that redact usernames, home paths, hostnames, private IPs, and MAC addresses automatically.

---

## Visual Tour — Desktop App

SysDoc includes a clean cross-platform desktop interface with **Light**, **Dark**, and **System Auto** themes. Switch freely between **Simple Mode** (6 calm everyday views) and **Advanced Mode** (the full 10-view technical workbench) at any time without unlocking destructive permissions.

### Simple Mode (Light & Dark)
<p align="center">
  <img alt="SysDoc Desktop Simple Mode — Light Theme" src="assets/screenshots/overview-simple-light.png" width="49%">
  <img alt="SysDoc Desktop Simple Mode — Dark Theme" src="assets/screenshots/overview-simple-dark.png" width="49%">
</p>

### Advanced Workbench, Protection & Safe Clean Up
<p align="center">
  <img alt="SysDoc Desktop Advanced Overview — Dark Theme" src="assets/screenshots/overview-advanced-dark.png" width="99%">
</p>
<p align="center">
  <img alt="SysDoc Protection — OS Defense Posture, YARA-X Scanner & Quarantine Vault" src="assets/screenshots/protection-dark.png" width="49%">
  <img alt="SysDoc Clean Up — Allowlisted Temp Junk & Marker-Verified Developer Bloat" src="assets/screenshots/cleanup-dark.png" width="49%">
</p>

---

## Quick Start — Desktop App

### Option 1: Install a Prebuilt Release Package
Download the installer or portable archive for your operating system from **GitHub Releases** (and verify `SHA256SUMS` below):
- **Windows (`x86_64`):** Run the user-scoped installer `sysdoc-<version>-windows-x86_64-setup.exe` (installs under `%LOCALAPPDATA%\Programs\SysDoc` with **no Administrator UAC required**), or extract `sysdoc-<version>-windows-x86_64.zip` and run `bin\sysdoc-gui.cmd`.
- **Linux (`amd64` / `arm64`):** Install `sudo dpkg -i sysdoc_<version>_amd64.deb` and launch **System Doctor** from your Applications menu (or run `sysdoc-gui`), or extract `sysdoc-<version>-linux-x86_64.tar.gz` and run `./bin/sysdoc-gui`.
- **macOS (`arm64` / `x86_64`):** Open `sysdoc-<version>-macos-arm64.dmg`, drag **System Doctor.app** to Applications, or extract the `.tar.gz` archive and run `./bin/sysdoc-gui`.

### Option 2: Run from a Local Source Checkout
Requires **Python 3.11+** and **Rust (stable)** to build the local `sysdoc-cli` engine:

```bash
# 1. Build the memory-safe Rust engine
cargo build --workspace --release

# 2. Install the Python CLI + optional PySide6 desktop interface
python -m pip install -e ".[gui]"

# 3. Launch the Desktop App (shuts down cleanly on close — zero background daemons)
sysdoc-desktop
# or launch with explicit mode/theme flags:
sysdoc gui --mode simple --theme system

# Optional: create or remove a user-scoped Desktop / Start Menu shortcut
sysdoc gui shortcut install
sysdoc gui shortcut status
sysdoc gui shortcut remove
```

---

## Quick Start — Command Line (CLI)

The core `sysdoc` CLI runs on **100% Python standard library** (`dependencies = []`—zero third-party runtime packages required):

```bash
# Install the lightweight stdlib-only CLI (without PySide6)
python -m pip install -e .

# Check CLI version and verify the sysdoc-cli engine binary + Protocol v1 handshake
sysdoc --version
sysdoc engine verify

# Explore grouped commands and copy-pasteable examples on any topic
sysdoc --help
sysdoc storage --help
sysdoc security --help
```

---

## Release Downloads & SHA-256 Verification

Every SysDoc release publishes a unified `SHA256SUMS` manifest covering all portable archives and native installers, plus an internal `engine_manifest.json` so Python verifies the exact `sysdoc-cli` SHA-256 digest before every launch.

### 1. Verify Your Downloaded Archive or Installer

**Windows (PowerShell):**
```powershell
# Compare your downloaded file's SHA-256 hash against SHA256SUMS
Get-FileHash .\sysdoc-0.1.0-windows-x86_64.zip -Algorithm SHA256
Get-Content .\SHA256SUMS | Select-String "sysdoc-0.1.0-windows-x86_64.zip"
```

**Linux:**
```bash
sha256sum --ignore-missing -c SHA256SUMS
```

**macOS:**
```bash
shasum -a 256 --ignore-missing -c SHA256SUMS
```

*(When GPG release signing is present, you can also verify the detached signature with `gpg --verify SHA256SUMS.asc SHA256SUMS`.)*

### 2. Verify & Pin the Engine Binary at Runtime

SysDoc verifies `sysdoc-cli` automatically whenever a packaged `engine_manifest.json` is present—refusing execution with exit code `10` before launching the binary if even a single byte is altered or replaced by a symlink. You can inspect or explicitly pin a SHA-256 digest at any time:

```bash
# Inspect resolved binary path, SHA-256 digest, active pin mode, and protocol handshake
sysdoc engine verify
sysdoc engine verify --json

# Enforce an explicit 64-character SHA-256 pin for one command or an entire session
sysdoc --engine-sha256 <64-char-sha256> system info
export SYSDOC_ENGINE_SHA256="<64-char-sha256>"   # PowerShell: $env:SYSDOC_ENGINE_SHA256="..."
```

---

## Everyday Copy-Pasteable Commands

### Check System Health, Hardware & Live Processes
```bash
sysdoc system info
sysdoc system processes --sort cpu --limit 15
sysdoc system monitor --interval 1.0 --iterations 10
sysdoc hardware inventory
sysdoc hardware sensors
sysdoc hardware power
sysdoc network interfaces
sysdoc network connections --listening
```

### Find Disk Hogs, Exact Duplicates & Clean Up Safely
```bash
# Read-only folder space breakdown + 3-stage SHA-256 exact duplicate detection
sysdoc storage tree ~/Downloads --max-depth 3 --duplicates

# Preview temporary & cache files before deleting anything
sysdoc storage clean --dry-run
sysdoc storage clean --apply

# Preview reproducible developer build bloat (requires Cargo.toml / pyvenv.cfg / node_modules markers)
sysdoc storage bloat analyze ~/Projects --profile dev-all
sysdoc storage bloat clean ~/Projects --profile dev-rust --dry-run
```

### Check Security Defenses, Scan Offline with YARA-X & Manage Quarantine
```bash
# Check OS antivirus, firewall, disk encryption, pending reboots, and startup binary hygiene
sysdoc security posture

# Fetch & verify curated YARA-X rules, or scan 100% offline with your own .yar file
sysdoc security rules status
sysdoc security rules update
sysdoc security scan --scope startup_targets --offline
sysdoc security scan --byor ./custom-rules.yar --path ~/Downloads

# Preview or manage neutralized .sdq quarantine vault items
sysdoc quarantine list
sysdoc quarantine add ./suspicious-file.bin --dry-run
```

### Diagnose Slowdowns, Track Drift & Export Redacted Support Bundles
```bash
# Record a 15-second workload trace and run slowdown/thermal/battery analyzers
sysdoc diag record --output trace.jsonl --duration 15
sysdoc diag analyze trace.jsonl
sysdoc diag compare before.jsonl after.jsonl

# Capture a golden baseline, generate a readable health report, and export a redacted bundle
sysdoc baseline capture --output golden-baseline.json --label "clean-workstation"
sysdoc baseline diff golden-baseline.json
sysdoc report generate --output health-report.md --trace trace.jsonl --baseline golden-baseline.json
sysdoc bundle export --output support-bundle.zip
sysdoc bundle verify support-bundle.zip
```

### Check Developer Toolchains & Create Starter Projects
```bash
sysdoc env check
sysdoc project profiles list
sysdoc project create python my-api --dry-run
sysdoc project create rust fast-tool --dir ~/Projects
```

## Documentation & License

- **[System Architecture & Operations Guide](docs/sysdoc-system-guide.md)** — Subsystem overview, Two-Axis Desktop App architecture, engine SHA-256 pinning, and environment variables.
- **[Protocol v1 Specification](docs/protocol-v1.md)** — Wire contract, NDJSON schemas, and canonical exit codes (`0, 2..=10`).
- **[Cross-Platform Capability Matrix](docs/platform-notes.md)** — Windows, Linux, and macOS provider details and unprivileged OS boundaries.
- **[License](LICENSE)** — Dual-licensed under **MIT OR Apache-2.0** at your option.

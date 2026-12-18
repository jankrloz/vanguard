# Vanguard (`vg` / `up`)

<p align="center">
  <img src="assets/vanguard-social-preview.svg" alt="Vanguard — Vulnerability Shield & Package Orchestrator" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/jankrloz/vanguard/releases"><img src="https://img.shields.io/github/v/release/jankrloz/vanguard?style=flat-square&color=00F0FF&label=Release" alt="Release" /></a>
  <a href="https://github.com/jankrloz/vanguard/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-00FF9D?style=flat-square" alt="License" /></a>
  <img src="https://img.shields.io/badge/Security-OSV.dev%20%C2%B7%20Trivy%20%C2%B7%20osv--scanner-FF2E93?style=flat-square" alt="Security Intelligence" />
  <img src="https://img.shields.io/badge/Ecosystems-35%2B%20Package%20Managers-00F0FF?style=flat-square" alt="Package Managers" />
</p>

> **Vanguard is a unified vulnerability shield, background daemon, macOS menu bar app, and package update orchestrator for macOS and Linux.**  
> Scans 35+ system, language, and application package managers, correlates outdated dependencies against authoritative vulnerability databases and native security scanners, classifies updates by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) and SemVer risk (`Safe Minor/Patch` vs. `Major Breaking`), and executes upgrades through an interactive Web Dashboard, Tauri v2 desktop app, `launchd` daemon, or headless CLI.

---

## Key Capabilities

- **Authoritative Multi-Engine Vulnerability Detection**
  - Queries **OSV.dev** and **GitHub Security Advisories (GHSA)** in real time for every outdated package.
  - Synthesizes CycloneDX SBOM scans through **Google `osv-scanner`** and **Aqua `trivy`**.
  - Executes native package manager security audits (**`npm audit`**, **`pip-audit`** / `uvx pip-audit`) and deduplicates CVE/GHSA identifiers across sources.
  - Displays inline vulnerability summaries, upstream advisory links, and exact remediation targets (`Fixed >= X.Y.Z` or `Zero-Day`).

- **Severity & SemVer Risk Triage**
  - **Vulnerability Advisories (`CRITICAL` / `HIGH` / `MEDIUM` / `LOW`):** Ranked first by CVSS v3.1 score and vector severity, honoring configurable `min_severity` and `auto_select_cve` policies.
  - **Safe Updates (`Minor` & `Patch`):** Non-breaking SemVer updates pre-selected for one-click or automated batch execution.
  - **Major Breaking Updates (`Major`):** Isolated and unselected by default to prevent accidental breaking upgrades across toolchains.
  - **Package Pinning:** Pin or unpin specific packages via CLI or Web UI to lock versions while upgrading everything else.

- **Background Daemon, Tauri v2 Menu Bar App, Web Dashboard & Headless CLI**
  - **LaunchAgent Daemon (`vg daemon`):** Runs a persistent `127.0.0.1` HTTP/SSE server and periodic scanner (`1h` default), caches scan state, and sends deduplicated native notifications for new CVEs and outdated packages.
  - **macOS Menu Bar App (`vg app` / `Vanguard.app`):** Tauri v2 desktop & tray app with live status badge counts, one-click Scan/Upgrade/Daemon controls, Launch at Login, native notifications, and the full React dashboard.
  - **Web Dashboard (`vg`):** Filter by `All Updates`, `Vulnerabilities`, `Safe (Minor/Patch)`, `Major Breaking`, `Pinned`, or `Queued`, manage settings, inspect failure reasons in history, abort active runs, and stream live logs.
  - **Headless CLI (`vg check`, `vg apply`, `vg status`, `vg sweep`, `vg history`):** Supports `--json` security gates, non-interactive batch upgrades with per-package fault isolation, and system sweeps.

- **35+ Supported Package Ecosystems**
  - Unifies **Homebrew** (`brew` & `cask`), **Node.js** (`npm`, `pnpm`, `yarn`, `bun`), **Python** (`pip`, `pipx`, `uv`, `uvx`, `poetry`), **Rust** (`cargo`, `rustup`), **Go**, **RubyGems** (`gem`), **Google Cloud SDK** (`gcloud`), **PHP** (`composer`), **Mac App Store** (`mas`), **Skills & APM**, **APT / APK / DNF**, **Mole** (`mo`), and **Topgrade** sweeps.

---

## Vulnerability Severity & Update Classification

```
┌──────────────────────┬───────────────────────┬──────────────────────────────────────────────────────────┐
│ Classification       │ Criteria              │ Triage & Default Behavior                                │
├──────────────────────┼───────────────────────┼──────────────────────────────────────────────────────────┤
│ CRITICAL             │ CVSS 9.0 – 10.0       │ Ranked #1 · Auto-queued · Blocks `vg check` (exit 1)     │
│ HIGH                 │ CVSS 7.0 – 8.9        │ Ranked #2 · Auto-queued · Blocks `vg check` (exit 1)     │
│ MEDIUM               │ CVSS 4.0 – 6.9        │ Ranked #3 · Policy-controlled · Inline advisory summary  │
│ LOW                  │ CVSS 0.1 – 3.9        │ Ranked #4 · Policy-controlled · Inline remediation info  │
├──────────────────────┼───────────────────────┼──────────────────────────────────────────────────────────┤
│ SAFE (MINOR / PATCH) │ SemVer < next major   │ Pre-selected for safe batch execution                    │
│ MAJOR BREAKING       │ SemVer major bump     │ Unselected by default to guard against breaking changes  │
│ PINNED               │ User-locked package   │ Excluded from upgrades until explicitly unpinned         │
└──────────────────────┴───────────────────────┴──────────────────────────────────────────────────────────┘
```

---

## Installation

### Homebrew (macOS & Linux)

```bash
brew install jankrloz/tap/vanguard
```

Installing via Homebrew provisions `vanguard` (`vg` and `up` aliases) alongside its companion security and package orchestration tools (`meta-package-manager`, `osv-scanner`, and `trivy`).

### Build from Source (CLI + Tauri v2 Mac App)

```bash
git clone https://github.com/jankrloz/vanguard.git
cd vanguard
task setup
task build && task install
task build:mac && task install:mac
```

---

## Usage & CLI Reference

### Background Daemon & macOS Menu Bar App

```bash
# Install and start the macOS LaunchAgent daemon (runs on 127.0.0.1:9099)
vg daemon install && vg daemon start

# Check cached status instantly without rescanning
vg status
vg status --json
vg daemon status --json
vg daemon logs --lines 50

# Launch the Tauri v2 macOS menu bar & desktop app
vg app
```

### Launch the Web Dashboard

```bash
# Start the local server and open the Web Dashboard in your browser
vg

# Run the server in headless background mode without opening a browser window
vg -no-web -port 9099
```

### Headless Vulnerability & Update Audit (`vg check`)

```bash
# Scan all active package managers and print categorized vulnerability & update report
vg check

# Emit machine-readable JSON for CI/scripts (exits 1 if CVEs meet min_severity)
vg check --json
vg check --security-only --json

# Filter by a specific package manager or limit rows
vg check --manager brew --limit 20
```

### Non-Interactive Terminal Upgrades (`vg apply`)

```bash
# Upgrade all safe (minor/patch) and security-fix packages interactively
vg apply
vg apply --all -y

# Auto-confirm and apply only security vulnerability fixes
vg apply --security-only --yes

# Upgrade packages for a single package manager
vg apply --manager pnpm -y

# Explicitly include major breaking version upgrades (--major or --force)
vg apply --major -y
vg apply --force -y
```

### Pinning, Configuration & Audit History

```bash
# Pin or unpin packages
vg pin npm:typescript
vg unpin npm:typescript

# View or update security and daemon configuration
vg config
vg config --min-severity HIGH --auto-select-cve=true --interval 1h --port 9099

# Inspect the persistent upgrade audit trail (includes failure reasons)
vg history --limit 30
```

### Downstream Orchestration & System Diagnostics

Vanguard orchestrates authoritative downstream sub-binaries (`mpm`, `topgrade`, `rcc`, `mo`) for sweeps, diagnostics, security posture, disk cleanup, and inventory:

```bash
# Run a full-system Topgrade maintenance sweep
vg sweep

# Diagnostic health checks across all package managers via MPM doctor
vg doctor

# Run macOS security posture audit via Raccoon (SIP, Gatekeeper, FileVault, firewall)
vg audit
vg audit --deep

# Reclaim disk space across package managers and system caches via MPM, Topgrade & Mole
vg clean

# Export & restore multi-ecosystem package manifests via MPM dump/restore
vg snapshot packages.toml
vg restore packages.toml

# Generate CycloneDX or SPDX Software Bill of Materials via MPM
vg sbom --cyclonedx
vg sbom --spdx

# Inspect all detected package managers across the host
vg managers
```

### Dashboard Flags

| Flag | Default | Description |
|---|---|---|
| `-port <int>` | `9099` | Local HTTP server port (falls back to an available port if busy) |
| `-no-web` | `false` | Run the local server in headless mode without launching a browser |
| `-no-sudo` | `false` | Skip privilege pre-flight checks on startup |
| `-dev` | `false` | Reverse proxy frontend requests to the Vite dev server |

---

## Monorepo Layout

```text
vanguard/
├── apps/
│   ├── cli/          # CLI entrypoint, composition root, LaunchAgent & terminal UI
│   ├── web/          # React 19 + Vite+ SPA (modularized under src/modules/ & src/shared/)
│   └── desktop/      # Tauri v2 macOS menu bar & desktop app (src-tauri/)
├── src/
│   ├── shared/       # Shared domain entities, SemVer/severity, ports, config, privilege
│   ├── inventory/    # Parallel 4-tier package discovery & registry metadata adapters
│   ├── security/     # OSV.dev, osv-scanner, Trivy, npm audit, pip-audit adapters
│   ├── orchestration/# Upgrade executor, native fallbacks, JSONL history repository
│   └── daemon/       # Background scheduler, LaunchAgent manager, HTTP/SSE server
├── architecture_test.go
├── pnpm-workspace.yaml
└── Taskfile.yml
```

---

## Configuration & Audit Trail

- **Configuration (`~/.config/vanguard/config.toml`):** Stores `[security]` (`min_severity`, `auto_select_cve`), `[packages]` (`pinned`, `ignored_managers`), and `[daemon]` (`interval`, `port`, `notify_on_cves`, `notify_on_outdated`).
- **Audit Log (`~/.local/state/vanguard/history.jsonl`):** Records every package upgrade and system sweep with timestamp, package manager, version transition (`from` → `to`), status, and failure reason.
- **Daemon State & Logs:** Cached daemon snapshot at `~/.local/state/vanguard/daemon_state.json`; LaunchAgent logs under `~/Library/Logs/vanguard/`.

---

## License

MIT © Juan Carlos Navarrete Gordillo

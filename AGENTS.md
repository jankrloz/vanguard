# AGENTS.md — Project Guide for Vanguard

> **Single source of truth** for AI coding agents working on the Vanguard codebase.

---

## 1. Project Purpose & Philosophy

**Vanguard** (`vg` / `up`) is a unified vulnerability shield, background daemon, desktop menu bar app, and package update orchestrator for macOS and Linux.

### Incremental Philosophy (Layered Orchestration with Silent Native Fallback)
- **Layer 3 (Vanguard):** Multi-engine vulnerability intelligence (`OSV.dev`, `GHSA`, `osv-scanner`, `Trivy`, `npm audit`, `pip-audit`), SemVer breaking-change guards (`Safe Minor/Patch` vs. `Major Breaking`), interactive Web Dashboard, Tauri v2 macOS Menu Bar app, `launchd` background daemon, headless CLI, persistent JSONL audit trail, and privilege keepalive.
- **Layer 2 (MPM):** `meta-package-manager` provides primary multi-ecosystem discovery and upgrade orchestration across 35+ package managers.
- **Layer 1 (Native CLIs & Topgrade):** When `mpm` fails or lacks support for a manager/identifier (e.g., tap-qualified `brew` formulae, `gcloud` components, `uv`/`uvx`, `npm`, `pnpm`, `skills`, `apm`), Vanguard silently falls back to the native package manager CLI and isolates faults per package. System-wide maintenance sweeps delegate to `topgrade`, and standalone macOS optimization/cleanup delegates to `mole` (`mo`).

---

## 2. K-Layered Monorepo Architecture

Vanguard follows a K-Layered bounded-context monorepo layout enforced at test time by [`architecture_test.go`](architecture_test.go):
- `domain` imports only `domain`, `shared/domain`, and pure Go stdlib (no `os/exec`, `net/http`, or file I/O).
- `application` imports `application`, `domain`, `shared/domain`, and `shared/application`; external I/O goes through domain ports.
- `infrastructure` implements its context's domain ports and may import `shared/*`.
- `presentation` imports `presentation`, `application`, and `shared/*`.
- Contexts never import another context's packages; cross-context wiring lives in `apps/cli` (composition root) using shared contracts in `src/shared/domain`.

### `apps/`
- **`apps/cli/`**: Go entrypoint and composition root (`vanguard`, `vg`, `up`):
  - `main.go`: Wires adapters to domain ports and dispatches subcommands (`check`, `apply`, `status`, `daemon`, `app`, `pin`, `unpin`, `config`, `doctor`, `audit`, `clean`, `sweep`, `snapshot`, `restore`, `sbom`, `managers`, `history`, `monitor`, `dashboard`, `version`).
  - `cli.go`: Headless CLI implementations (`vg check [--security-only] [--manager <mgr>] [--limit <n>] [--json]`, `vg apply`, `vg pin`/`unpin`, `vg config`, `vg history`, `vg sweep`, `vg monitor`, `vg doctor`, `vg audit`, `vg clean`, `vg snapshot`/`restore`/`sbom`/`managers`).
  - `daemon_cmd.go`: Background daemon lifecycle (`vg daemon {run|install|uninstall|start|stop|restart|status|logs}`), instant `vg status [--json]`, and `vg app`.
  - `presentation/terminal/brand.go`: Terminal UI styling powered by `charm.land/lipgloss/v2` and `charm.land/bubbles/v2` with automatic non-TTY headless fallback.
- **`apps/web/`**: Vite+ SPA (`React 19`, `Tailwind CSS v4`, `Lucide Icons`) organized into `src/modules/{packages,security,execution,history,settings}/components/` and `src/shared/{api,lib,types,ui}/`, plus `embed.go` (`//go:embed all:dist`) for single-binary embedding.
- **`apps/desktop/`**: Tauri v2 desktop & macOS menu bar application (`src-tauri/`), wrapping `apps/web/dist` with live tray badge counts, native notifications (`tauri-plugin-notification`), launch-at-login (`tauri-plugin-autostart`), and dynamic daemon port discovery (`[daemon].port` / `VANGUARD_DAEMON_PORT`).

### `src/` (Go Bounded Contexts)
- **`src/shared/`**:
  - `domain/`: Shared entities (`Package`, `Vulnerability`, `ScanResult`, `ScanSummary`, `UpgradeEvent`, `UpgradeRequest`), `SemVer` parser/classifier, severity ranking, identifier checks, and cross-context ports (`PackageScanner`, `VulnerabilityEnricher`, `UpgradeExecutor`, `ConfigStore`).
  - `infrastructure/config/`: Persistent TOML configuration at `~/.config/vanguard/config.toml` (`VANGUARD_CONFIG_DIR`) with `[security]`, `[packages]`, and `[daemon]` sections.
  - `infrastructure/privilege/`: Privilege pre-flight and background `sudo -n true` keepalive (40s), blocking root escalation on user-scoped managers.
- **`src/inventory/`**:
  - `domain/` & `application/`: Parallel 4-tier scan orchestration (`MPM` → `Topgrade` → `Mole` → `Custom`), deduplication, pin & `min_severity`/`auto_select_cve` policy application.
  - `infrastructure/adapters/`: `mpm`, `topgrade`, `mole`, `skills`, `apm`, `softwareupdate`, and registry metadata adapters (`brew`, PyPI, npm, RubyGems, Crates.io, `gcloud`, `SKILL.md`).
- **`src/security/infrastructure/adapters/`**: `OSV.dev` batch + vuln detail hydration, CycloneDX 1.5 SBOM scanning via `osv-scanner` and `trivy`, native `npm audit` and `pip-audit` (with `uvx pip-audit` / `python3 -m pip_audit` fallback), and canonical CVE/GHSA deduplication.
- **`src/orchestration/`**:
  - `domain/` & `application/`: Deterministic manager ordering, MPM-first execution with silent native fallback across 23+ ecosystems, per-package fault isolation, and `package_result` event emission.
  - `infrastructure/adapters/`: Tiered upgrade adapter and system command wrappers (`topgrade`, `mpm doctor`, `rcc audit`, `mpm cleanup` + `mo`, `mpm dump`/`restore`/`sbom`/`managers`).
  - `infrastructure/persistence/history/`: Append-only JSONL audit trail at `~/.local/state/vanguard/history.jsonl` (`VANGUARD_STATE_DIR`) recording concise failure reasons in `message`.
- **`src/daemon/`**:
  - `domain/` & `application/`: Daemon runtime state, deduplicated alert diffing (`DiffAndRecordNotifications`), and scheduled background scan runner (`Run`).
  - `infrastructure/`: macOS `launchd` plist & log manager (`~/Library/LaunchAgents/io.vanguard.daemon.plist`, `VANGUARD_LAUNCHD_DIR`, `VANGUARD_LOG_DIR`), JSON state store (`daemon_state.json`), desktop notifier (`osascript`/`notify-send`), and loopback HTTP listener.
  - `presentation/http/`: Loopback-hardened HTTP/SSE server (`127.0.0.1`) with Host validation, Tauri + loopback Origin CSRF guards, active-operation locking (`409 Conflict`), `/api/cancel`, `/api/config`, `/api/outdated?cached=true`, `/api/events` SSE, and embedded Web UI serving.

### Root Tooling & Docs
- **`architecture_test.go`**: `TestKLayeredArchitecture` AST boundary check.
- **`pnpm-workspace.yaml`**: Root workspace linking `apps/web` and `apps/desktop`.
- **`docs/`**: Static landing page (`docs/index.html`) published via GitHub Pages.

---

## 3. Toolchain & Task Runner

All project operations are executed through **`go-task`** (`Taskfile.yml`):

| Command | Action |
|---|---|
| `task setup` | Installs root, `apps/web`, and `apps/desktop` workspace dependencies via `pnpm install` |
| `task` / `task build` | Builds `apps/web/dist` and compiles `bin/vanguard` from `./apps/cli` |
| `task build:web` | Compiles frontend assets in `apps/web/dist` using `vp build` |
| `task build:go` | Compiles Go backend with embedded static assets |
| `task test` | Runs Go test suite (`go test -v ./...`, including `TestKLayeredArchitecture`) |
| `task install` | Installs `vanguard`, `vg`, and `up` to `~/.local/bin` and syncs Homebrew Cellar binary if linked |
| `task build:mac` | Builds `apps/desktop/src-tauri/target/release/bundle/macos/Vanguard.app` via Tauri v2 |
| `task install:mac` | Installs `Vanguard.app` to `~/Applications/Vanguard.app` |
| `task dev` | Runs backend in reverse-proxy mode (`--dev`) for live frontend HMR |

---

## 4. Engineering Standards

1. **Vulnerability Priority:** Packages with active CVEs or security advisories are ranked first (`CRITICAL` > `HIGH` > `MEDIUM` > `LOW`), honoring `security.min_severity` and `security.auto_select_cve`.
2. **Strict SemVer Guard:** Routine `major` updates and unverified `topgrade:*` self-updaters are unselected by default in the Web UI and held back in `vg apply` unless `--major` or `--force` is passed.
3. **MPM-First + Silent Native Fallback:** Always attempt `mpm` first in upgrades and fall back silently to native CLI commands on failure, isolating faults per package when a multi-package batch fails.
4. **Test Isolation:** Never mutate user config, state, or LaunchAgents in tests. Always isolate with `t.Setenv("VANGUARD_CONFIG_DIR", t.TempDir())`, `t.Setenv("VANGUARD_STATE_DIR", t.TempDir())`, `t.Setenv("VANGUARD_LAUNCHD_DIR", t.TempDir())`, and `t.Setenv("VANGUARD_LOG_DIR", t.TempDir())`.

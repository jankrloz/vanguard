## [0.7.0](https://github.com/jankrloz/vanguard/compare/v0.6.2...v0.7.0) (2026-12-31)

### Features

* **desktop,daemon,settings:** add contextual notifications, full menu bar, daemon settings, and lazy webview ([e3856bb](https://github.com/jankrloz/vanguard/commit/e3856bbb2aab49093c4e4d65a15284be0719a38c))

## [0.6.2](https://github.com/jankrloz/vanguard/compare/v0.6.1...v0.6.2) (2026-12-21)

### Bug Fixes

* **privilege,cli,daemon,web:** enable Touch ID PTY elevation, fail-fast non-interactive, keepalive, and MANUAL badge ([5df5f0a](https://github.com/jankrloz/vanguard/commit/5df5f0afb5f967d144df18ba03d0b9505e0d7ce5))

## [0.6.1](https://github.com/jankrloz/vanguard/compare/v0.6.0...v0.6.1) (2026-12-18)

### Bug Fixes

* **cli:** preserve stable symlink path in launchd plist ([91d5e9e](https://github.com/jankrloz/vanguard/commit/91d5e9e1451ede2033f8a2c42802bf32c2c5ab45))
* **desktop,cli,ci:** resolve dynamic daemon port, clean warnings, and sync docs ([2d88f1b](https://github.com/jankrloz/vanguard/commit/2d88f1b7b4c3698b66ec28272cf8952ae092af66))

## [0.6.0](https://github.com/jankrloz/vanguard/compare/v0.5.0...v0.6.0) (2026-12-16)

### Features

* **cli,server:** add JSON check, pin/config CLI, op cancel, and config API ([e3e7b96](https://github.com/jankrloz/vanguard/commit/e3e7b96151bf4f4c6c84bcbfd3729f8fabc8e573))
* **cli:** add daemon, status, app commands and daemon config flags ([8204840](https://github.com/jankrloz/vanguard/commit/8204840ba0e41bed7cfe6718e344dd32b34d02af))
* **daemon,config,server:** add background daemon, launchd support, and cached API ([ba6da04](https://github.com/jankrloz/vanguard/commit/ba6da04e873d30ac85c4cd8297084fc746c8916a))
* **scanner,server,web:** stream live scan logs and decouple status fetch ([7f16c82](https://github.com/jankrloz/vanguard/commit/7f16c8288e7b86b937db2bb35c3d4317c4b9e96c))
* **tauri:** add macOS menu bar and desktop app wrapping web UI ([4b949cc](https://github.com/jankrloz/vanguard/commit/4b949ccbd8a57541dcb5713394eea6f1625ef7ba))
* **web:** add settings modal, per-package results, abort controls, and vp check fixes ([1e64da3](https://github.com/jankrloz/vanguard/commit/1e64da3ffb300b7ccbfb3af576545ba6cf2ba89a))

### Bug Fixes

* **cli:** apply --security-only, --manager, and --limit filters to vg check --json ([3621b81](https://github.com/jankrloz/vanguard/commit/3621b8164cb78be89f9b9b2869badd28d123e6e8))
* **scanner,security:** harden parsers, parallelize tiers, and enforce security policy ([442a58a](https://github.com/jankrloz/vanguard/commit/442a58aac4025f9c986012a4be9ac660ed51ada0))
* **tauri:** use desktop bundle id and daemon run fallback ([ba9fdbf](https://github.com/jankrloz/vanguard/commit/ba9fdbf3eb9568afed286aa0489bc840af80f3e2))
* **web:** respect backend package selection policy on scan load ([eaf15c4](https://github.com/jankrloz/vanguard/commit/eaf15c49081c65701fb9c3fc1790ba2ecff867e0))

### Code Refactoring

* **monorepo:** move web and desktop into apps/ workspace ([135aa88](https://github.com/jankrloz/vanguard/commit/135aa88459e75d55a11607b9a8736693cf45eee9))

## [0.5.0](https://github.com/jankrloz/vanguard/compare/v0.4.0...v0.5.0) (2026-11-21)

### Features

* **scanner,executor:** add 4-tier MPM, Topgrade, Mole, and custom probe orchestration ([4d6fb22](https://github.com/jankrloz/vanguard/commit/4d6fb22fbd3a51326c135e1f63211995050a01af))

## [0.4.0](https://github.com/jankrloz/vanguard/compare/v0.3.1...v0.4.0) (2026-11-05)

### Features

* **ci:** automate semantic releases and bump semver to v0.4.0 ([c1de954](https://github.com/jankrloz/vanguard/commit/c1de954722e5c79d8dcdef1fadd91e2a6bf774d6))
* **integrations:** wrap mpm, topgrade, and raccoon sub-binaries for doctor, audit, clean, and manifests ([9dab537](https://github.com/jankrloz/vanguard/commit/9dab537a07a6b3fb71a3fbe4041c5aeab3f07b04))
* **skills:** add full native fallback and description extraction for skills manager ([aa1a62a](https://github.com/jankrloz/vanguard/commit/aa1a62a58fc9dabee9e412fe661e49a8564a0eef))
* **telemetry:** surface real downstream commands and scripts in CLI and Web UI logs ([caf629e](https://github.com/jankrloz/vanguard/commit/caf629e31caf672334ecbc3c8bf010d873f4e8eb))

### Bug Fixes

* **ci:** ensure web assets are built before running Go test suite ([6550fbc](https://github.com/jankrloz/vanguard/commit/6550fbc4c6fc26f9aa44e0988ffffa95104acf53))

package executor

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jankrloz/vanguard/internal/auth"
	"github.com/jankrloz/vanguard/internal/domain"
	"github.com/jankrloz/vanguard/internal/history"
)

type EventCallback func(event domain.UpgradeEvent)

type Executor struct {
	mu sync.Mutex
}

func New() *Executor {
	return &Executor{}
}

// requiresPrivilegeEscalation inspects whether upgrading a package manager requires
// root escalation, strictly guarding user-level environments from root ownership pollution.
func requiresPrivilegeEscalation(mgr string) bool {
	// 1. User-scoped managers must NEVER run with sudo (prevents root-polluted ~/.npm, ~/.cargo, Homebrew aborts)
	switch strings.ToLower(mgr) {
	case "brew", "cask", "npm", "pnpm", "yarn", "bun", "cargo", "pip", "pipx", "uv", "uvx", "gcloud", "mise", "asdf",
		"fisher", "antidote", "antigen", "zinit", "zplug", "rustup", "go", "composer", "vscode", "gh-ext", "mas",
		"skills", "claude-code-plugins", "antigravity-cli-plugins", "pi", "yarn-berry", "topgrade", "mole", "apm":
		return false
	}

	// 2. Linux native system package managers always require root
	switch strings.ToLower(mgr) {
	case "apt", "aptitude", "dnf", "dnf5", "pacman", "zypper", "apk", "emerge":
		return true
	}

	// 3. For hybrid managers like Ruby gems: inspect the active gem directory
	if strings.ToLower(mgr) == "gem" {
		home, _ := os.UserHomeDir()
		out, err := exec.Command("gem", "environment", "gemdir").Output()
		if err == nil {
			gemDir := strings.TrimSpace(string(out))
			// Safety rule: if inside user's $HOME (e.g. ~/.rbenv, ~/.asdf, ~/.gem), NEVER use sudo
			if home != "" && strings.HasPrefix(gemDir, home) {
				return false
			}
			if isDirWritable(gemDir) {
				return false
			}
			return true // System directory (e.g. /Library/Ruby/Gems/2.6.0) owned by root
		}
	}

	return false
}

func isDirWritable(path string) bool {
	if path == "" {
		return false
	}
	testFile := filepath.Join(path, ".vanguard_write_probe")
	f, err := os.OpenFile(testFile, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return false
	}
	_ = f.Close()
	_ = os.Remove(testFile)
	return true
}

// isSafeIdentifier rejects CLI flag injection (leading hyphen) or control characters
// in package or manager identifiers before passing them to subprocesses.
func isSafeIdentifier(s string) bool {
	if s == "" || strings.HasPrefix(s, "-") {
		return false
	}
	return !strings.ContainsAny(s, "\x00\r\n\t;&|`$")
}

// buildMPMCommand constructs the primary MPM upgrade command for a manager and package list.
func buildMPMCommand(ctx context.Context, mgr string, names []string) *exec.Cmd {
	var args []string
	if mgr != "" && mgr != "all" {
		args = append(args, "--"+mgr)
		if requiresPrivilegeEscalation(mgr) {
			args = append(args, "--sudo")
			_ = auth.EnsureSudo()
		}
	}
	args = append(args, "upgrade")
	args = append(args, names...)
	cmd := exec.CommandContext(ctx, "mpm", args...)
	cmd.Env = append(os.Environ(), "HOMEBREW_NO_ENV_HINTS=1")
	return cmd
}

// buildNativeFallbackCommands constructs native CLI upgrade commands for a package manager
// when MPM fails, lacks support for the manager, or rejects custom tap/component identifiers.
func buildNativeFallbackCommands(ctx context.Context, mgr string, names []string) []*exec.Cmd {
	lowerMgr := strings.ToLower(mgr)
	withCleanEnv := func(cmd *exec.Cmd) *exec.Cmd {
		cmd.Env = append(os.Environ(), "HOMEBREW_NO_ENV_HINTS=1")
		return cmd
	}

	switch lowerMgr {
	case "brew":
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "brew", append([]string{"upgrade"}, names...)...))}
	case "cask":
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "brew", append([]string{"upgrade", "--cask"}, names...)...))}
	case "gcloud":
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "gcloud", "components", "update", "--quiet"))}
	case "npm":
		targets := make([]string, 0, len(names)+2)
		targets = append(targets, "install", "-g")
		for _, n := range names {
			targets = append(targets, n+"@latest")
		}
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "npm", targets...))}
	case "pnpm":
		targets := make([]string, 0, len(names)+2)
		targets = append(targets, "add", "-g")
		for _, n := range names {
			targets = append(targets, n+"@latest")
		}
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "pnpm", targets...))}
	case "yarn", "yarn-berry":
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "yarn", append([]string{"global", "upgrade"}, names...)...))}
	case "skills":
		if len(names) == 0 {
			return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "skills", "update", "--global", "--yes"))}
		}
		var cmds []*exec.Cmd
		for _, n := range names {
			cmds = append(cmds, withCleanEnv(exec.CommandContext(ctx, "skills", "update", n, "--global", "--yes")))
		}
		return cmds
	case "claude-code-plugins":
		var cmds []*exec.Cmd
		for _, n := range names {
			cmds = append(cmds, withCleanEnv(exec.CommandContext(ctx, "claude", "plugin", "update", n)))
		}
		return cmds
	case "pi":
		if len(names) == 0 {
			return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "pi", "update", "--extensions"))}
		}
		var cmds []*exec.Cmd
		for _, n := range names {
			cmds = append(cmds, withCleanEnv(exec.CommandContext(ctx, "pi", "update", "--extension", n)))
		}
		return cmds
	case "mise":
		if len(names) == 0 {
			return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "mise", "upgrade", "--bump", "-y"))}
		}
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "mise", append([]string{"upgrade", "--bump", "-y"}, names...)...))}
	case "fisher":
		if len(names) == 0 {
			return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "fish", "-c", "fisher update"))}
		}
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "fish", "-c", "fisher update "+strings.Join(names, " ")))}
	case "bun":
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "bun", append([]string{"update", "-g"}, names...)...))}
	case "pip":
		bin := "pip3"
		if _, err := exec.LookPath("pip3"); err != nil {
			bin = "pip"
		}
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, bin, append([]string{"install", "--upgrade"}, names...)...))}
	case "pipx":
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "pipx", append([]string{"upgrade"}, names...)...))}
	case "uv":
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "uv", append([]string{"pip", "install", "--system", "--upgrade"}, names...)...))}
	case "uvx":
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "uv", append([]string{"tool", "upgrade"}, names...)...))}
	case "cargo":
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "cargo", append([]string{"install"}, names...)...))}
	case "rustup":
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "rustup", "update"))}
	case "gem":
		if requiresPrivilegeEscalation("gem") {
			_ = auth.EnsureSudo()
			return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "sudo", append([]string{"gem", "update"}, names...)...))}
		}
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "gem", append([]string{"update"}, names...)...))}
	case "mas":
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "mas", append([]string{"upgrade"}, names...)...))}
	case "composer":
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "composer", append([]string{"global", "update"}, names...)...))}
	case "apt", "aptitude":
		_ = auth.EnsureSudo()
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "sudo", append([]string{"apt-get", "install", "--only-upgrade", "-y"}, names...)...))}
	case "dnf", "dnf5":
		_ = auth.EnsureSudo()
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "sudo", append([]string{"dnf", "upgrade", "-y"}, names...)...))}
	case "apk":
		_ = auth.EnsureSudo()
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "sudo", append([]string{"apk", "upgrade"}, names...)...))}
	case "pacman":
		_ = auth.EnsureSudo()
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "sudo", append([]string{"pacman", "-S", "--noconfirm"}, names...)...))}
	case "zypper":
		_ = auth.EnsureSudo()
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "sudo", append([]string{"zypper", "update", "-y"}, names...)...))}
	case "vscode":
		var cmds []*exec.Cmd
		for _, n := range names {
			cmds = append(cmds, withCleanEnv(exec.CommandContext(ctx, "code", "--install-extension", n, "--force")))
		}
		return cmds
	case "gh-ext":
		var cmds []*exec.Cmd
		for _, n := range names {
			cmds = append(cmds, withCleanEnv(exec.CommandContext(ctx, "gh", "extension", "upgrade", n)))
		}
		return cmds
	case "apm":
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "apm", "deps", "update"))}
	case "ollama":
		var cmds []*exec.Cmd
		for _, n := range names {
			cmds = append(cmds, withCleanEnv(exec.CommandContext(ctx, "ollama", "pull", n)))
		}
		return cmds
	default:
		return nil
	}
}

// mapManagerToTopgradeStep maps a manager ID to a Topgrade --only step name when Topgrade
// can act as Tier 2 fallback after MPM.
func mapManagerToTopgradeStep(mgr string) string {
	switch strings.ToLower(mgr) {
	case "skills":
		return "skills"
	case "claude-code-plugins":
		return "claude_code_plugins"
	case "gh-ext":
		return "github_cli_extensions"
	case "fisher":
		return "fisher"
	case "pi":
		return "pi"
	case "vscode":
		return "vscode"
	case "cargo":
		return "cargo"
	case "ollama":
		return "ollama"
	default:
		return ""
	}
}

// buildTopgradeStepCommands builds Tier 2 `topgrade --only <step> --yes` commands.
func buildTopgradeStepCommands(ctx context.Context, mgr string, names []string) []*exec.Cmd {
	if _, err := exec.LookPath("topgrade"); err != nil {
		return nil
	}
	lowerMgr := strings.ToLower(mgr)
	if lowerMgr == "topgrade" {
		if len(names) == 0 {
			return []*exec.Cmd{exec.CommandContext(ctx, "topgrade", "--yes")}
		}
		args := []string{"--only"}
		args = append(args, names...)
		args = append(args, "--yes")
		return []*exec.Cmd{exec.CommandContext(ctx, "topgrade", args...)}
	}
	if step := mapManagerToTopgradeStep(lowerMgr); step != "" {
		return []*exec.Cmd{exec.CommandContext(ctx, "topgrade", "--only", step, "--yes")}
	}
	return nil
}

// formatCommand formats an exec.Cmd into a clean copy-pasteable terminal command string.
func formatCommand(cmd *exec.Cmd) string {
	if cmd == nil {
		return ""
	}
	var parts []string
	bin := filepath.Base(cmd.Path)
	if len(cmd.Args) > 0 {
		bin = filepath.Base(cmd.Args[0])
	}
	parts = append(parts, bin)
	if len(cmd.Args) > 1 {
		for _, arg := range cmd.Args[1:] {
			if strings.ContainsAny(arg, " \t\n\"") {
				parts = append(parts, fmt.Sprintf("%q", arg))
			} else {
				parts = append(parts, arg)
			}
		}
	}
	return "$ " + strings.Join(parts, " ")
}

// executeWithSilentFallback runs upgrades in strict 4-tier order:
// 1. MPM (`mpm --<mgr> upgrade`) for MPM-managed ecosystems
// 2. Topgrade (`topgrade --only <step> --yes`) for Topgrade-exclusive or MPM-failed steps
// 3. Mole (`mo update`) for Mole self-update
// 4. Custom/Native CLI fallback (`buildNativeFallbackCommands`)
func (e *Executor) executeWithSilentFallback(ctx context.Context, mgr string, names []string, onEvent EventCallback) error {
	lowerMgr := strings.ToLower(mgr)

	// Tier 3 direct route: Mole self-update
	if lowerMgr == "mole" {
		moCmd := exec.CommandContext(ctx, "mo", "update")
		return e.runAndEmit(moCmd, onEvent)
	}

	// Tier 2 direct route: Topgrade-exclusive step items (`topgrade:<step>`)
	if lowerMgr == "topgrade" {
		tgCmds := buildTopgradeStepCommands(ctx, mgr, names)
		if len(tgCmds) == 0 {
			return fmt.Errorf("topgrade executable not found in PATH")
		}
		return e.runCommandsWithBuffering(tgCmds, len(names) <= 1, onEvent)
	}

	// Tier 1: MPM (skip for `apm` since MPM maps `apm` to Atom rather than Agent Package Manager)
	var mpmCmd *exec.Cmd
	var mpmLogs []string
	var mpmErr error
	if lowerMgr != "apm" {
		mpmCmd = buildMPMCommand(ctx, mgr, names)
		mpmErr = e.runStreamingCommand(mpmCmd, func(ev domain.UpgradeEvent) {
			if ev.Type == "log" {
				mpmLogs = append(mpmLogs, ev.Message)
			}
		})
		if mpmErr == nil {
			onEvent(domain.UpgradeEvent{Type: "log", Message: formatCommand(mpmCmd)})
			for _, line := range mpmLogs {
				onEvent(domain.UpgradeEvent{Type: "log", Message: line})
			}
			return nil
		}
	}

	// Tier 2 fallback: Topgrade --only <step> when MPM failed and Topgrade supports the step
	if tgCmds := buildTopgradeStepCommands(ctx, mgr, names); len(tgCmds) > 0 {
		if err := e.runCommandsWithBuffering(tgCmds, false, onEvent); err == nil {
			return nil
		}
	}

	// Tier 4 fallback: Native / Custom CLI commands
	fallbackCmds := buildNativeFallbackCommands(ctx, mgr, names)
	if len(fallbackCmds) == 0 {
		if mpmCmd != nil {
			onEvent(domain.UpgradeEvent{Type: "log", Message: formatCommand(mpmCmd)})
			for _, line := range mpmLogs {
				onEvent(domain.UpgradeEvent{Type: "log", Message: line})
			}
		}
		if mpmErr != nil {
			return mpmErr
		}
		return fmt.Errorf("no upgrade command available for manager %s", mgr)
	}

	return e.runCommandsWithBuffering(fallbackCmds, len(names) <= 1, onEvent)
}

func (e *Executor) runAndEmit(cmd *exec.Cmd, onEvent EventCallback) error {
	onEvent(domain.UpgradeEvent{Type: "log", Message: formatCommand(cmd)})
	return e.runStreamingCommand(cmd, onEvent)
}

func (e *Executor) runCommandsWithBuffering(cmds []*exec.Cmd, emitOnError bool, onEvent EventCallback) error {
	var logs []string
	var runErr error
	for _, c := range cmds {
		onEvent(domain.UpgradeEvent{Type: "log", Message: formatCommand(c)})
		err := e.runStreamingCommand(c, func(ev domain.UpgradeEvent) {
			if ev.Type == "log" {
				logs = append(logs, ev.Message)
			}
		})
		if err != nil {
			runErr = err
			break
		}
	}
	if runErr == nil || emitOnError {
		for _, line := range logs {
			onEvent(domain.UpgradeEvent{Type: "log", Message: line})
		}
	}
	return runErr
}

// ExecuteUpgrades groups packages by manager in deterministic order, attempts MPM first,
// silently falls back to native CLIs on failure, and isolates faults per-package when batches fail.
func (e *Executor) ExecuteUpgrades(ctx context.Context, pkgs []domain.Package, onEvent EventCallback) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	onEvent(domain.UpgradeEvent{
		Type:    "start",
		Message: fmt.Sprintf("Starting upgrade for %d packages...", len(pkgs)),
	})

	// Group by manager
	byManager := make(map[string][]domain.Package)
	for _, p := range pkgs {
		if !isSafeIdentifier(p.Manager) || !isSafeIdentifier(p.Name) {
			onEvent(domain.UpgradeEvent{
				Type:    "error",
				Message: fmt.Sprintf("Rejected unsafe package identifier: %s:%s", p.Manager, p.Name),
			})
			continue
		}
		byManager[p.Manager] = append(byManager[p.Manager], p)
	}

	// Deterministic manager ordering: managers with vulnerable packages first, then alphabetical
	var managers []string
	for mgr := range byManager {
		managers = append(managers, mgr)
	}
	sort.Slice(managers, func(i, j int) bool {
		hasVulnI := false
		for _, p := range byManager[managers[i]] {
			if p.HasVulnerability {
				hasVulnI = true
				break
			}
		}
		hasVulnJ := false
		for _, p := range byManager[managers[j]] {
			if p.HasVulnerability {
				hasVulnJ = true
				break
			}
		}
		if hasVulnI != hasVulnJ {
			return hasVulnI
		}
		return managers[i] < managers[j]
	})

	succeededPackages := 0
	failedPackages := 0

	for _, mgr := range managers {
		pkgList := byManager[mgr]
		select {
		case <-ctx.Done():
			onEvent(domain.UpgradeEvent{
				Type:    "error",
				Message: "Upgrade canceled by user",
			})
			return ctx.Err()
		default:
		}

		var names []string
		for _, p := range pkgList {
			names = append(names, p.Name)
		}

		onEvent(domain.UpgradeEvent{
			Type:    "package_start",
			Package: mgr,
			Message: fmt.Sprintf("Upgrading [%s] packages: %s", mgr, strings.Join(names, ", ")),
		})

		err := e.executeWithSilentFallback(ctx, mgr, names, onEvent)
		if err == nil {
			succeededPackages += len(pkgList)
			for _, p := range pkgList {
				onEvent(domain.UpgradeEvent{
					Type:    "package_result",
					Package: p.ID,
					Status:  "ok",
				})
				_ = history.Append(history.Entry{
					Timestamp:   time.Now(),
					PackageID:   p.ID,
					Manager:     p.Manager,
					FromVersion: p.CurrentVersion,
					ToVersion:   p.LatestVersion,
					Status:      "ok",
				})
			}
			onEvent(domain.UpgradeEvent{
				Type:    "package_done",
				Package: mgr,
				Status:  "ok",
				Message: fmt.Sprintf("[%s] successfully upgraded (%d/%d)", mgr, len(pkgList), len(pkgList)),
			})
			continue
		}

		// Fault isolation: if a multi-package manager batch failed and the manager supports
		// per-package upgrades (i.e. not whole-suite updaters like gcloud/rustup), retry each package individually.
		lowerMgr := strings.ToLower(mgr)
		if len(pkgList) > 1 && lowerMgr != "gcloud" && lowerMgr != "rustup" {
			mgrSucceeded := 0
			mgrFailed := 0
			var lastErr error
			for _, p := range pkgList {
				if ctx.Err() != nil {
					onEvent(domain.UpgradeEvent{
						Type:    "error",
						Message: "Upgrade canceled by user",
					})
					return ctx.Err()
				}
				pkgErr := e.executeWithSilentFallback(ctx, mgr, []string{p.Name}, onEvent)
				pkgStatus := "ok"
				errMsg := ""
				if pkgErr != nil {
					pkgStatus = "failed"
					errMsg = capErrorMessage(pkgErr.Error(), maxErrorMessageLen)
					mgrFailed++
					failedPackages++
					lastErr = pkgErr
				} else {
					mgrSucceeded++
					succeededPackages++
				}
				onEvent(domain.UpgradeEvent{
					Type:    "package_result",
					Package: p.ID,
					Status:  pkgStatus,
					Message: errMsg,
				})
				_ = history.Append(history.Entry{
					Timestamp:   time.Now(),
					PackageID:   p.ID,
					Manager:     p.Manager,
					FromVersion: p.CurrentVersion,
					ToVersion:   p.LatestVersion,
					Status:      pkgStatus,
					Message:     errMsg,
				})
			}
			if mgrFailed == 0 {
				onEvent(domain.UpgradeEvent{
					Type:    "package_done",
					Package: mgr,
					Status:  "ok",
					Message: fmt.Sprintf("[%s] successfully upgraded (%d/%d)", mgr, mgrSucceeded, len(pkgList)),
				})
			} else {
				onEvent(domain.UpgradeEvent{
					Type:    "package_done",
					Package: mgr,
					Status:  "failed",
					Message: fmt.Sprintf("[%s] partial/failed (%d/%d upgraded): %v", mgr, mgrSucceeded, len(pkgList), lastErr),
				})
			}
			continue
		}

		failedPackages += len(pkgList)
		errMsg := capErrorMessage(err.Error(), maxErrorMessageLen)
		for _, p := range pkgList {
			onEvent(domain.UpgradeEvent{
				Type:    "package_result",
				Package: p.ID,
				Status:  "failed",
				Message: errMsg,
			})
			_ = history.Append(history.Entry{
				Timestamp:   time.Now(),
				PackageID:   p.ID,
				Manager:     p.Manager,
				FromVersion: p.CurrentVersion,
				ToVersion:   p.LatestVersion,
				Status:      "failed",
				Message:     errMsg,
			})
		}
		onEvent(domain.UpgradeEvent{
			Type:    "package_done",
			Package: mgr,
			Status:  "failed",
			Message: fmt.Sprintf("[%s] failed: %v", mgr, err),
		})
	}

	if failedPackages > 0 {
		msg := fmt.Sprintf("Upgrade completed with errors: %d succeeded, %d failed", succeededPackages, failedPackages)
		onEvent(domain.UpgradeEvent{
			Type:    "error",
			Message: msg,
		})
		return fmt.Errorf("%d package(s) failed to upgrade", failedPackages)
	}

	onEvent(domain.UpgradeEvent{
		Type:    "complete",
		Message: fmt.Sprintf("All %d requested package(s) upgraded successfully", succeededPackages),
	})

	return nil
}

// ExecuteTopgrade triggers a deep system sweep through Topgrade.
// Any extra args (e.g. -n/--dry-run, --only, --disable, --sudoloop) are forwarded directly.
func (e *Executor) ExecuteTopgrade(ctx context.Context, args []string, onEvent EventCallback) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	onEvent(domain.UpgradeEvent{
		Type:    "start",
		Message: "Starting Topgrade system-wide sweep...",
	})

	topgradePath, err := exec.LookPath("topgrade")
	if err != nil {
		onEvent(domain.UpgradeEvent{
			Type:    "error",
			Message: "topgrade executable not found in PATH",
		})
		return fmt.Errorf("topgrade not installed: %w", err)
	}

	cmdArgs := []string{"--yes"}
	if len(args) > 0 {
		cmdArgs = args
	}
	cmd := exec.CommandContext(ctx, topgradePath, cmdArgs...)
	onEvent(domain.UpgradeEvent{
		Type:    "log",
		Message: formatCommand(cmd),
	})
	err = e.runStreamingCommand(cmd, onEvent)

	status := "ok"
	var errMsg string
	if err != nil {
		status = "failed"
		errMsg = capErrorMessage(err.Error(), maxErrorMessageLen)
		onEvent(domain.UpgradeEvent{
			Type:    "package_done",
			Package: "topgrade",
			Status:  "failed",
			Message: fmt.Sprintf("Topgrade sweep failed: %v", err),
		})
	} else {
		onEvent(domain.UpgradeEvent{
			Type:    "package_done",
			Package: "topgrade",
			Status:  "ok",
			Message: "Topgrade sweep successfully completed",
		})
	}

	_ = history.Append(history.Entry{
		Timestamp:   time.Now(),
		PackageID:   "system:topgrade",
		Manager:     "topgrade",
		FromVersion: "sweep",
		ToVersion:   "latest",
		Status:      status,
		Message:     errMsg,
	})

	if err != nil {
		onEvent(domain.UpgradeEvent{
			Type:    "error",
			Message: fmt.Sprintf("Topgrade sweep failed: %s", errMsg),
		})
		return err
	}

	onEvent(domain.UpgradeEvent{
		Type:    "complete",
		Message: "Topgrade sweep complete",
	})
	return nil
}

// ExecuteDoctor runs cross-manager diagnostic health checks via `mpm doctor`.
func (e *Executor) ExecuteDoctor(ctx context.Context, args []string, onEvent EventCallback) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	onEvent(domain.UpgradeEvent{
		Type:    "start",
		Message: "Running cross-manager diagnostics via MPM doctor...",
	})

	mpmPath, err := exec.LookPath("mpm")
	if err != nil {
		onEvent(domain.UpgradeEvent{
			Type:    "error",
			Message: "mpm executable not found in PATH",
		})
		return fmt.Errorf("mpm not installed: %w", err)
	}

	cmdArgs := []string{"--accessible", "--no-color", "doctor"}
	if len(args) > 0 {
		cmdArgs = append(cmdArgs, args...)
	}
	cmd := exec.CommandContext(ctx, mpmPath, cmdArgs...)
	onEvent(domain.UpgradeEvent{
		Type:    "log",
		Message: formatCommand(cmd),
	})
	err = e.runStreamingCommand(cmd, onEvent)

	onEvent(domain.UpgradeEvent{
		Type:    "complete",
		Message: "Doctor diagnostics completed",
	})
	return err
}

// ExecuteAudit runs macOS security posture checks via Raccoon (`rcc audit`).
func (e *Executor) ExecuteAudit(ctx context.Context, args []string, onEvent EventCallback) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	onEvent(domain.UpgradeEvent{
		Type:    "start",
		Message: "Running macOS security posture audit via Raccoon...",
	})

	rccPath, err := exec.LookPath("rcc")
	if err != nil {
		onEvent(domain.UpgradeEvent{
			Type:    "error",
			Message: "rcc (Raccoon) executable not found in PATH",
		})
		return fmt.Errorf("rcc not installed: %w", err)
	}

	cmdArgs := []string{"audit"}
	if len(args) > 0 {
		cmdArgs = append(cmdArgs, args...)
	}
	cmd := exec.CommandContext(ctx, rccPath, cmdArgs...)
	onEvent(domain.UpgradeEvent{
		Type:    "log",
		Message: formatCommand(cmd),
	})
	err = e.runStreamingCommand(cmd, onEvent)

	onEvent(domain.UpgradeEvent{
		Type:    "complete",
		Message: "Security posture audit completed",
	})
	return err
}

// ExecuteClean runs system cleanup via `mpm cleanup`, `topgrade --cleanup -y`, and `mo clean` / `mo optimize`.
func (e *Executor) ExecuteClean(ctx context.Context, args []string, onEvent EventCallback) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	onEvent(domain.UpgradeEvent{
		Type:    "start",
		Message: "Starting unified system cleanup (MPM → Topgrade → Mole)...",
	})

	if mpmPath, err := exec.LookPath("mpm"); err == nil {
		cleanArgs := []string{"--accessible", "--no-color", "cleanup"}
		if len(args) > 0 {
			cleanArgs = append(cleanArgs, args...)
		}
		cmd := exec.CommandContext(ctx, mpmPath, cleanArgs...)
		onEvent(domain.UpgradeEvent{
			Type:    "log",
			Message: formatCommand(cmd),
		})
		_ = e.runStreamingCommand(cmd, onEvent)
	}

	if tgPath, err := exec.LookPath("topgrade"); err == nil {
		cmd := exec.CommandContext(ctx, tgPath, "--cleanup", "-y")
		onEvent(domain.UpgradeEvent{
			Type:    "log",
			Message: formatCommand(cmd),
		})
		_ = e.runStreamingCommand(cmd, onEvent)
	}

	if moPath, err := exec.LookPath("mo"); err == nil {
		for _, sub := range []string{"clean", "optimize"} {
			cmd := exec.CommandContext(ctx, moPath, sub)
			onEvent(domain.UpgradeEvent{
				Type:    "log",
				Message: formatCommand(cmd),
			})
			_ = e.runStreamingCommand(cmd, onEvent)
		}
	}

	onEvent(domain.UpgradeEvent{
		Type:    "complete",
		Message: "Cleanup complete",
	})
	return nil
}

// ExecuteSnapshot dumps cross-manager package inventory to a TOML manifest or Brewfile via `mpm dump`.
func (e *Executor) ExecuteSnapshot(ctx context.Context, args []string, onEvent EventCallback) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	mpmPath, err := exec.LookPath("mpm")
	if err != nil {
		return fmt.Errorf("mpm not installed: %w", err)
	}
	cmdArgs := append([]string{"dump"}, args...)
	cmd := exec.CommandContext(ctx, mpmPath, cmdArgs...)
	onEvent(domain.UpgradeEvent{
		Type:    "log",
		Message: formatCommand(cmd),
	})
	return e.runStreamingCommand(cmd, onEvent)
}

// ExecuteRestore restores cross-manager packages from a TOML manifest via `mpm restore`.
func (e *Executor) ExecuteRestore(ctx context.Context, args []string, onEvent EventCallback) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	mpmPath, err := exec.LookPath("mpm")
	if err != nil {
		return fmt.Errorf("mpm not installed: %w", err)
	}
	cmdArgs := append([]string{"restore"}, args...)
	cmd := exec.CommandContext(ctx, mpmPath, cmdArgs...)
	onEvent(domain.UpgradeEvent{
		Type:    "log",
		Message: formatCommand(cmd),
	})
	return e.runStreamingCommand(cmd, onEvent)
}

// ExecuteSBOM exports cross-manager package inventory to an SBOM document via `mpm sbom`.
func (e *Executor) ExecuteSBOM(ctx context.Context, args []string, onEvent EventCallback) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	mpmPath, err := exec.LookPath("mpm")
	if err != nil {
		return fmt.Errorf("mpm not installed: %w", err)
	}
	cmdArgs := append([]string{"sbom"}, args...)
	cmd := exec.CommandContext(ctx, mpmPath, cmdArgs...)
	onEvent(domain.UpgradeEvent{
		Type:    "log",
		Message: formatCommand(cmd),
	})
	return e.runStreamingCommand(cmd, onEvent)
}

// ExecuteManagers lists all package managers detected by MPM.
func (e *Executor) ExecuteManagers(ctx context.Context, onEvent EventCallback) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	mpmPath, err := exec.LookPath("mpm")
	if err != nil {
		return fmt.Errorf("mpm not installed: %w", err)
	}
	cmd := exec.CommandContext(ctx, mpmPath, "--accessible", "--no-color", "managers")
	onEvent(domain.UpgradeEvent{
		Type:    "log",
		Message: formatCommand(cmd),
	})
	return e.runStreamingCommand(cmd, onEvent)
}

// isNoisyBoxLine filters out decorative ASCII/Unicode box borders and spinner frames
// from subprocess logs so CLI and Web logs remain clean and readable.
func isNoisyBoxLine(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return true
	}
	for _, prefix := range []string{"╭─", "├─", "╰─", "┌─", "└─", "╔═", "╠═", "╚═", "│ Package ID │"} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

const maxErrorMessageLen = 240

func capErrorMessage(msg string, maxLen int) string {
	msg = strings.Join(strings.Fields(strings.TrimSpace(msg)), " ")
	if maxLen <= 0 || len(msg) <= maxLen {
		return msg
	}
	if maxLen <= 3 {
		return msg[:maxLen]
	}
	limit := maxLen - 3
	cut := 0
	for i := range msg {
		if i > limit {
			break
		}
		cut = i
	}
	if cut == 0 {
		for i := range msg {
			if i > 0 {
				return msg[:i]
			}
		}
		return ""
	}
	return strings.TrimRight(msg[:cut], " ") + "..."
}

func isInformativeErrorLine(trimmed string) bool {
	if trimmed == "" || isNoisyBoxLine(trimmed) {
		return false
	}
	lower := strings.ToLower(trimmed)
	for _, prefix := range []string{
		"error:",
		"error ",
		"err_",
		"err!",
		"npm err!",
		"npm error",
		"fatal:",
		"e: ",
		"✗ ",
		"✘ ",
		"❌",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	for _, substr := range []string{
		" error:",
		"permission denied",
		"not found",
		"no such ",
		"could not ",
		"unable to ",
		"failed to ",
		"failed with ",
	} {
		if strings.Contains(lower, substr) {
			return true
		}
	}
	return false
}

func (e *Executor) runStreamingCommand(cmd *exec.Cmd, onEvent EventCallback) error {
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}

	if err := cmd.Start(); err != nil {
		return err
	}

	var wg sync.WaitGroup
	var streamErrMu sync.Mutex
	var streamErrMsg string
	var matchedStderrLine string
	var matchedStdoutLine string
	var lastStderrLine string
	var lastStdoutLine string

	streamReader := func(r io.Reader, isStderr bool) {
		defer wg.Done()
		scanner := bufio.NewScanner(r)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := scanner.Text()
			if idx := strings.LastIndex(line, "\r"); idx != -1 {
				line = line[idx+1:]
			}
			trimmed := strings.TrimSpace(line)

			if strings.Contains(trimmed, "FilePermissionError") ||
				strings.Contains(trimmed, "sudo: a password is required") ||
				strings.Contains(trimmed, "Needs administrator rights") {
				streamErrMu.Lock()
				if streamErrMsg == "" {
					streamErrMsg = "sudo authentication required or permission denied"
				}
				streamErrMu.Unlock()
				onEvent(domain.UpgradeEvent{
					Type:    "log",
					Message: "⚠️ Sudo authentication required: prime credentials via 'vg' terminal command or 'sudo -v'",
				})
			}

			if strings.Contains(trimmed, "critical: Could not upgrade:") ||
				strings.Contains(trimmed, "is not recognized by any of the selected managers") ||
				strings.Contains(trimmed, "critical: No manager selected") ||
				strings.Contains(trimmed, "ERROR:  While executing gem") ||
				strings.HasPrefix(trimmed, "✘ ") {
				streamErrMu.Lock()
				streamErrMsg = trimmed
				streamErrMu.Unlock()
			} else if strings.Contains(trimmed, "still outdated") {
				streamErrMu.Lock()
				if streamErrMsg == "" {
					streamErrMsg = "package remained at previous version after upgrade command"
				}
				streamErrMu.Unlock()
			}

			if !isNoisyBoxLine(trimmed) {
				streamErrMu.Lock()
				if isStderr {
					lastStderrLine = trimmed
					if matchedStderrLine == "" && isInformativeErrorLine(trimmed) {
						matchedStderrLine = trimmed
					}
				} else {
					lastStdoutLine = trimmed
					if matchedStdoutLine == "" && isInformativeErrorLine(trimmed) {
						matchedStdoutLine = trimmed
					}
				}
				streamErrMu.Unlock()

				onEvent(domain.UpgradeEvent{
					Type:    "log",
					Message: trimmed,
				})
			}
		}
	}

	wg.Add(2)
	go streamReader(stdout, false)
	go streamReader(stderr, true)

	wg.Wait()
	if err := cmd.Wait(); err != nil {
		streamErrMu.Lock()
		defer streamErrMu.Unlock()
		for _, candidate := range []string{
			streamErrMsg,
			matchedStderrLine,
			matchedStdoutLine,
			lastStderrLine,
			lastStdoutLine,
		} {
			if candidate != "" {
				return fmt.Errorf("%s", capErrorMessage(candidate, maxErrorMessageLen))
			}
		}
		return fmt.Errorf("%s", capErrorMessage(err.Error(), maxErrorMessageLen))
	}
	streamErrMu.Lock()
	defer streamErrMu.Unlock()
	if streamErrMsg != "" {
		return fmt.Errorf("%s", capErrorMessage(streamErrMsg, maxErrorMessageLen))
	}
	return nil
}

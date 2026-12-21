package adapters

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"

	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
	"github.com/jankrloz/vanguard/src/shared/infrastructure/privilege"
)

// TieredUpgradeAdapter runs upgrades in strict 4-tier order:
// 1. MPM (`mpm --<mgr> upgrade`)
// 2. Topgrade (`topgrade --only <step> --yes`)
// 3. Mole (`mo update`)
// 4. Native CLI fallback (`buildNativeFallbackCommands`)
type TieredUpgradeAdapter struct{}

func NewTieredUpgradeAdapter() *TieredUpgradeAdapter {
	return &TieredUpgradeAdapter{}
}

func buildMPMCommand(ctx context.Context, mgr string, names []string) *exec.Cmd {
	var args []string
	if mgr != "" && mgr != "all" {
		args = append(args, "--"+mgr)
		if requiresPrivilegeEscalation(mgr) {
			args = append(args, "--sudo")
			if !privilege.IsNonInteractive() {
				_ = privilege.EnsureSudo()
			}
		}
	}
	args = append(args, "upgrade")
	args = append(args, names...)
	cmd := exec.CommandContext(ctx, "mpm", args...)
	cmd.Env = append(os.Environ(), "HOMEBREW_NO_ENV_HINTS=1")
	return cmd
}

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
			if !privilege.IsNonInteractive() {
				_ = privilege.EnsureSudo()
			}
			return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "sudo", append([]string{"gem", "update"}, names...)...))}
		}
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "gem", append([]string{"update"}, names...)...))}
	case "mas":
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "mas", append([]string{"upgrade"}, names...)...))}
	case "composer":
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "composer", append([]string{"global", "update"}, names...)...))}
	case "apt", "aptitude":
		if !privilege.IsNonInteractive() {
			_ = privilege.EnsureSudo()
		}
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "sudo", append([]string{"apt-get", "install", "--only-upgrade", "-y"}, names...)...))}
	case "dnf", "dnf5":
		if !privilege.IsNonInteractive() {
			_ = privilege.EnsureSudo()
		}
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "sudo", append([]string{"dnf", "upgrade", "-y"}, names...)...))}
	case "apk":
		if !privilege.IsNonInteractive() {
			_ = privilege.EnsureSudo()
		}
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "sudo", append([]string{"apk", "upgrade"}, names...)...))}
	case "pacman":
		if !privilege.IsNonInteractive() {
			_ = privilege.EnsureSudo()
		}
		return []*exec.Cmd{withCleanEnv(exec.CommandContext(ctx, "sudo", append([]string{"pacman", "-S", "--noconfirm"}, names...)...))}
	case "zypper":
		if !privilege.IsNonInteractive() {
			_ = privilege.EnsureSudo()
		}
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

func wrapPrivilegedCommands(ctx context.Context, cmds []*exec.Cmd, needPriv bool) ([]*exec.Cmd, error) {
	if !needPriv {
		return cmds, nil
	}
	wrapped := make([]*exec.Cmd, 0, len(cmds))
	for _, c := range cmds {
		wc, err := privilege.WrapCommandForPrivilege(ctx, c)
		if err != nil {
			return nil, err
		}
		wrapped = append(wrapped, wc)
	}
	return wrapped, nil
}

func (a *TieredUpgradeAdapter) UpgradeBatch(ctx context.Context, mgr string, names []string, onEvent shareddomain.EventCallback) error {
	lowerMgr := strings.ToLower(mgr)
	needPriv := requiresPrivilegeEscalation(mgr) || usesInternalSudo(mgr, names)

	// Tier 3 direct route: Mole self-update
	if lowerMgr == "mole" {
		moCmd := exec.CommandContext(ctx, "mo", "update")
		return runAndEmit(moCmd, onEvent)
	}

	// Tier 2 direct route: Topgrade-exclusive step items (`topgrade:<step>`)
	if lowerMgr == "topgrade" {
		tgCmds := buildTopgradeStepCommands(ctx, mgr, names)
		if len(tgCmds) == 0 {
			return fmt.Errorf("topgrade executable not found in PATH")
		}
		tgCmds, err := wrapPrivilegedCommands(ctx, tgCmds, needPriv)
		if err != nil {
			onEvent(shareddomain.UpgradeEvent{Type: "log", Message: "⚠️ " + err.Error()})
			return err
		}
		return runCommandsWithBuffering(tgCmds, len(names) <= 1, onEvent)
	}

	// Tier 1: MPM (skip for `apm` since MPM maps `apm` to Atom rather than Agent Package Manager)
	var mpmCmd *exec.Cmd
	var mpmLogs []string
	var mpmErr error
	if lowerMgr != "apm" {
		mpmCmd = buildMPMCommand(ctx, mgr, names)
		if needPriv {
			var wrapErr error
			mpmCmd, wrapErr = privilege.WrapCommandForPrivilege(ctx, mpmCmd)
			if wrapErr != nil {
				onEvent(shareddomain.UpgradeEvent{Type: "log", Message: "⚠️ " + wrapErr.Error()})
				return wrapErr
			}
		}
		mpmErr = runStreamingCommand(mpmCmd, func(ev shareddomain.UpgradeEvent) {
			if ev.Type == "log" {
				mpmLogs = append(mpmLogs, ev.Message)
			}
		})
		if mpmErr == nil {
			onEvent(shareddomain.UpgradeEvent{Type: "log", Message: formatCommand(mpmCmd)})
			for _, line := range mpmLogs {
				onEvent(shareddomain.UpgradeEvent{Type: "log", Message: line})
			}
			return nil
		}
	}

	// Tier 2 fallback: Topgrade --only <step> when MPM failed and Topgrade supports the step
	if tgCmds := buildTopgradeStepCommands(ctx, mgr, names); len(tgCmds) > 0 {
		if wrappedTg, wrapErr := wrapPrivilegedCommands(ctx, tgCmds, needPriv); wrapErr == nil {
			if err := runCommandsWithBuffering(wrappedTg, false, onEvent); err == nil {
				return nil
			}
		} else {
			onEvent(shareddomain.UpgradeEvent{Type: "log", Message: "⚠️ " + wrapErr.Error()})
			return wrapErr
		}
	}

	// Tier 4 fallback: Native / Custom CLI commands
	fallbackCmds := buildNativeFallbackCommands(ctx, mgr, names)
	if len(fallbackCmds) == 0 {
		if mpmCmd != nil {
			onEvent(shareddomain.UpgradeEvent{Type: "log", Message: formatCommand(mpmCmd)})
			for _, line := range mpmLogs {
				onEvent(shareddomain.UpgradeEvent{Type: "log", Message: line})
			}
		}
		if mpmErr != nil {
			return mpmErr
		}
		return fmt.Errorf("no upgrade command available for manager %s", mgr)
	}

	fallbackCmds, err := wrapPrivilegedCommands(ctx, fallbackCmds, needPriv)
	if err != nil {
		onEvent(shareddomain.UpgradeEvent{Type: "log", Message: "⚠️ " + err.Error()})
		return err
	}
	return runCommandsWithBuffering(fallbackCmds, len(names) <= 1, onEvent)
}

package adapters

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	orchdomain "github.com/jankrloz/vanguard/src/orchestration/domain"
	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

// requiresPrivilegeEscalation inspects whether upgrading a package manager requires
// root escalation, strictly guarding user-level environments from root ownership pollution.
func requiresPrivilegeEscalation(mgr string) bool {
	switch strings.ToLower(mgr) {
	case "brew", "cask", "npm", "pnpm", "yarn", "bun", "cargo", "pip", "pipx", "uv", "uvx", "gcloud", "mise", "asdf",
		"fisher", "antidote", "antigen", "zinit", "zplug", "rustup", "go", "composer", "vscode", "gh-ext", "mas",
		"skills", "claude-code-plugins", "antigravity-cli-plugins", "pi", "yarn-berry", "topgrade", "mole", "apm":
		return false
	}

	switch strings.ToLower(mgr) {
	case "apt", "aptitude", "dnf", "dnf5", "pacman", "zypper", "apk", "emerge":
		return true
	}

	if strings.ToLower(mgr) == "gem" {
		home, _ := os.UserHomeDir()
		out, err := exec.Command("gem", "environment", "gemdir").Output()
		if err == nil {
			gemDir := strings.TrimSpace(string(out))
			if home != "" && strings.HasPrefix(gemDir, home) {
				return false
			}
			if isDirWritable(gemDir) {
				return false
			}
			return true
		}
	}

	return false
}

// usesInternalSudo reports whether a manager invokes sudo internally (so wrapping
// via Touch ID PTY / non-interactive fail-fast is needed without passing --sudo to mpm).
func usesInternalSudo(mgr string, names []string) bool {
	switch strings.ToLower(mgr) {
	case "mas":
		return runtime.GOOS == "darwin"
	case "topgrade":
		for _, n := range names {
			ln := strings.ToLower(n)
			if ln == "system" || ln == "tailscale" {
				return true
			}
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

func runAndEmit(cmd *exec.Cmd, onEvent shareddomain.EventCallback) error {
	onEvent(shareddomain.UpgradeEvent{Type: "log", Message: formatCommand(cmd)})
	return runStreamingCommand(cmd, onEvent)
}

func runCommandsWithBuffering(cmds []*exec.Cmd, emitOnError bool, onEvent shareddomain.EventCallback) error {
	var logs []string
	var runErr error
	for _, c := range cmds {
		onEvent(shareddomain.UpgradeEvent{Type: "log", Message: formatCommand(c)})
		err := runStreamingCommand(c, func(ev shareddomain.UpgradeEvent) {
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
			onEvent(shareddomain.UpgradeEvent{Type: "log", Message: line})
		}
	}
	return runErr
}

func runStreamingCommand(cmd *exec.Cmd, onEvent shareddomain.EventCallback) error {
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
				onEvent(shareddomain.UpgradeEvent{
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

				onEvent(shareddomain.UpgradeEvent{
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
				return fmt.Errorf("%s", orchdomain.CapErrorMessage(candidate, orchdomain.MaxErrorMessageLen))
			}
		}
		return fmt.Errorf("%s", orchdomain.CapErrorMessage(err.Error(), orchdomain.MaxErrorMessageLen))
	}
	streamErrMu.Lock()
	defer streamErrMu.Unlock()
	if streamErrMsg != "" {
		return fmt.Errorf("%s", orchdomain.CapErrorMessage(streamErrMsg, orchdomain.MaxErrorMessageLen))
	}
	return nil
}

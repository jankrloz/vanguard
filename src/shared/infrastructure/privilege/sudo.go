package privilege

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"regexp"
	"runtime"
	"strings"
	"time"
)

var validUsernameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

func safeCurrentUsername() string {
	if u, err := user.Current(); err == nil && validUsernameRe.MatchString(u.Username) {
		return u.Username
	}
	if envUser := os.Getenv("USER"); validUsernameRe.MatchString(envUser) {
		return envUser
	}
	return "root"
}

// IsSudoActive reports whether cached sudo credentials are currently valid without prompting.
func IsSudoActive() bool {
	return exec.Command("sudo", "-n", "true").Run() == nil
}

// IsNonInteractive reports whether privilege prompts should fail fast without waiting for user input.
func IsNonInteractive() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("VANGUARD_NONINTERACTIVE")))
	if v == "1" || v == "true" || v == "yes" {
		return true
	}
	ci := strings.ToLower(strings.TrimSpace(os.Getenv("CI")))
	return ci == "1" || ci == "true"
}

// HasInteractiveTTY reports whether /dev/tty or a character-device stdin is available for prompts.
func HasInteractiveTTY() bool {
	if tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
		_ = tty.Close()
		return true
	}
	if stat, err := os.Stdin.Stat(); err == nil && (stat.Mode()&os.ModeCharDevice) != 0 {
		return true
	}
	return false
}

// pamHasTouchID reports whether any PAM policy content enables an uncommented pam_tid.so auth line.
func pamHasTouchID(contents ...string) bool {
	for _, content := range contents {
		sc := bufio.NewScanner(strings.NewReader(content))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 3 && fields[0] == "auth" && strings.Contains(fields[2], "pam_tid.so") {
				return true
			}
		}
	}
	return false
}

// HasTouchIDConfigured reports whether macOS PAM sudo policy has Touch ID (pam_tid.so) enabled.
func HasTouchIDConfigured() bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	local, _ := os.ReadFile("/etc/pam.d/sudo_local")
	mainPAM, _ := os.ReadFile("/etc/pam.d/sudo")
	return pamHasTouchID(string(local), string(mainPAM))
}

// CanPromptTouchID reports whether a macOS command can be wrapped in a PTY to trigger Touch ID.
func CanPromptTouchID() bool {
	if runtime.GOOS != "darwin" || IsNonInteractive() || !HasTouchIDConfigured() {
		return false
	}
	if os.Getenv("SSH_CONNECTION") != "" {
		return false
	}
	_, err := exec.LookPath("script")
	return err == nil
}

// EnsureSudo checks if sudo privileges are active.
// If not:
// 1. Fails fast when VANGUARD_NONINTERACTIVE / CI is set.
// 2. If /dev/tty or os.Stdin is available, prompts via `sudo -v` (Touch ID / PAM).
// 3. On macOS without an interactive terminal and without pam_tid.so, falls back to osascript.
func EnsureSudo() error {
	// 1. Fast path: check if sudo credentials are valid without prompting
	if IsSudoActive() {
		return nil
	}

	if IsNonInteractive() {
		return fmt.Errorf("Touch ID / sudo authorization required (non-interactive session)")
	}

	// 2. Try interactive TTY if available
	if tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
		defer tty.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		cmd := exec.CommandContext(ctx, "sudo", "-v")
		cmd.Stdin = tty
		cmd.Stdout = tty
		cmd.Stderr = tty
		if err := cmd.Run(); err == nil {
			return nil
		}
	} else if stat, err := os.Stdin.Stat(); err == nil && (stat.Mode()&os.ModeCharDevice) != 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		cmd := exec.CommandContext(ctx, "sudo", "-v")
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err == nil {
			return nil
		}
	}

	// 3. Fallback on macOS: Native macOS Authorization dialog only when Touch ID is not configured
	if runtime.GOOS == "darwin" && !HasTouchIDConfigured() {
		user := safeCurrentUsername()

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		script := fmt.Sprintf(`do shell script "sudo -u %s -v || sudo -v" with prompt "Vanguard is trying to execute privileged package updates." with administrator privileges`, user)
		cmd := exec.CommandContext(ctx, "osascript", "-e", script)
		if err := cmd.Run(); err == nil {
			if IsSudoActive() {
				return nil
			}
		}
	}

	return fmt.Errorf("sudo authorization required but no interactive session or permission granted")
}

// StartKeepAlive runs a background goroutine that refreshes the sudo
// timeout every interval (default 40 seconds) until ctx is canceled.
func StartKeepAlive(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 40 * time.Second
	}

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = exec.Command("sudo", "-n", "true").Run()
			}
		}
	}()
}

// PrimeWithKeepAlive primes cached sudo credentials when active or interactive,
// then starts a background keepalive ticker for the lifetime of ctx.
func PrimeWithKeepAlive(ctx context.Context, interval time.Duration) bool {
	if IsSudoActive() {
		StartKeepAlive(ctx, interval)
		return true
	}
	if !IsNonInteractive() && HasInteractiveTTY() && EnsureSudo() == nil {
		StartKeepAlive(ctx, interval)
		return true
	}
	return false
}

// WrapCommandForPrivilege prepares a command that requires sudo / Touch ID elevation.
// It fails fast in non-interactive sessions and wraps commands in a PTY via /usr/bin/script
// on macOS when Touch ID is configured without an interactive TTY.
func WrapCommandForPrivilege(ctx context.Context, cmd *exec.Cmd) (*exec.Cmd, error) {
	if cmd == nil {
		return nil, fmt.Errorf("nil command")
	}
	if IsSudoActive() {
		return cmd, nil
	}
	if IsNonInteractive() {
		return nil, fmt.Errorf("Touch ID / sudo authorization required (non-interactive session)")
	}
	if HasInteractiveTTY() && EnsureSudo() == nil {
		return cmd, nil
	}
	if CanPromptTouchID() {
		scriptPath, err := exec.LookPath("script")
		if err == nil {
			target := cmd.Path
			args := []string{"-q", "/dev/null", target}
			if len(cmd.Args) > 1 {
				args = append(args, cmd.Args[1:]...)
			}
			wrapped := exec.CommandContext(ctx, scriptPath, args...)
			wrapped.Env = cmd.Env
			wrapped.Dir = cmd.Dir
			return wrapped, nil
		}
	}
	return nil, fmt.Errorf("Touch ID / sudo authorization required")
}

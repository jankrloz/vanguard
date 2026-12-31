package infrastructure

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

var (
	isVanguardDesktopRunning = defaultIsVanguardDesktopRunning
	hasVanguardAppBundle     = defaultHasVanguardAppBundle
	lookPath                 = exec.LookPath
	runNotifyCmd             = func(name string, args ...string) error {
		return exec.Command(name, args...).Run()
	}
)

func defaultIsVanguardDesktopRunning() bool {
	return exec.Command("pgrep", "-x", "vanguard-app").Run() == nil
}

func defaultHasVanguardAppBundle() bool {
	var candidates []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, "Applications", "Vanguard.app"))
	}
	candidates = append(candidates, "/Applications/Vanguard.app")
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && info.IsDir() {
			return true
		}
	}
	return false
}

// SendDesktopNotification displays a native desktop notification on macOS or Linux.
func SendDesktopNotification(title, message string) error {
	return sendDesktopNotificationForOS(runtime.GOOS, title, message)
}

func sendDesktopNotificationForOS(goos, title, message string) error {
	switch goos {
	case "darwin":
		if isVanguardDesktopRunning() {
			return nil
		}
		if tn, err := lookPath("terminal-notifier"); err == nil && tn != "" {
			args := []string{"-title", title, "-message", message, "-group", "io.vanguard.desktop"}
			if hasVanguardAppBundle() {
				args = append(args, "-activate", "io.vanguard.desktop")
			}
			return runNotifyCmd(tn, args...)
		}
		if hasVanguardAppBundle() {
			return nil
		}
		if os.Getenv("VANGUARD_DISABLE_OSASCRIPT") == "1" {
			return nil
		}
		script := fmt.Sprintf(`display notification %s with title %s sound name "Ping"`, appleScriptString(message), appleScriptString(title))
		return runNotifyCmd("osascript", "-e", script)
	case "linux":
		return runNotifyCmd("notify-send", title, message)
	default:
		return nil
	}
}

func appleScriptString(s string) string {
	replacer := strings.NewReplacer(
		`\`, `\\`,
		`"`, `\"`,
		"\n", " ",
		"\r", " ",
	)
	return `"` + replacer.Replace(s) + `"`
}

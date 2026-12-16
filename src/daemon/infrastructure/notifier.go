package infrastructure

import (
	"fmt"
	"os/exec"
	"runtime"
	"strings"
)

// SendDesktopNotification displays a native desktop notification on macOS or Linux.
func SendDesktopNotification(title, message string) error {
	switch runtime.GOOS {
	case "darwin":
		script := fmt.Sprintf(`display notification %s with title %s sound name "Ping"`, appleScriptString(message), appleScriptString(title))
		return exec.Command("osascript", "-e", script).Run()
	case "linux":
		return exec.Command("notify-send", title, message).Run()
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

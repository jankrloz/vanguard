package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// LaunchdLabel is the macOS LaunchAgent service identifier.
const LaunchdLabel = "io.vanguard.daemon"

// Status describes the combined LaunchAgent, HTTP API, and persisted daemon state.
type Status struct {
	Installed      bool       `json:"installed"`
	LaunchdLoaded  bool       `json:"launchd_loaded"`
	Running        bool       `json:"running"`
	Healthy        bool       `json:"healthy"`
	PID            int        `json:"pid,omitempty"`
	Port           int        `json:"port,omitempty"`
	Version        string     `json:"version,omitempty"`
	PlistPath      string     `json:"plist_path"`
	OutLogPath     string     `json:"out_log_path"`
	ErrLogPath     string     `json:"err_log_path"`
	StartedAt      *time.Time `json:"started_at,omitempty"`
	LastScanAt     *time.Time `json:"last_scan_at,omitempty"`
	NextScanAt     *time.Time `json:"next_scan_at,omitempty"`
	LastError      string     `json:"last_error,omitempty"`
	HasCachedScan  bool       `json:"has_cached_scan"`
	DaemonInterval string     `json:"daemon_interval,omitempty"`
}

// PlistPath returns the LaunchAgent plist path, honoring VANGUARD_LAUNCHD_DIR.
func PlistPath() string {
	if dir := os.Getenv("VANGUARD_LAUNCHD_DIR"); dir != "" {
		return filepath.Join(dir, LaunchdLabel+".plist")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, "Library", "LaunchAgents", LaunchdLabel+".plist")
}

// LogPaths returns the daemon stdout and stderr log paths, honoring VANGUARD_LOG_DIR.
func LogPaths() (stdoutPath string, stderrPath string) {
	dir := os.Getenv("VANGUARD_LOG_DIR")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			home = "."
		}
		dir = filepath.Join(home, "Library", "Logs", "vanguard")
	}
	return filepath.Join(dir, "daemon.out.log"), filepath.Join(dir, "daemon.err.log")
}

func xmlEscape(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

func cleanDaemonPATH() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = ""
	}
	candidates := []string{
		"/opt/homebrew/bin",
		"/opt/homebrew/sbin",
		"/usr/local/bin",
		"/usr/local/sbin",
	}
	if home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".local", "bin"),
			filepath.Join(home, ".local", "share", "mise", "shims"),
			filepath.Join(home, ".cargo", "bin"),
		)
	}
	candidates = append(candidates, "/usr/bin", "/bin", "/usr/sbin", "/sbin")

	seen := make(map[string]struct{}, len(candidates))
	parts := make([]string, 0, len(candidates))
	for _, p := range candidates {
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		parts = append(parts, p)
	}
	return strings.Join(parts, ":")
}

// GeneratePlist builds the macOS LaunchAgent XML property list for the Vanguard daemon.
func GeneratePlist(binPath string, port int, interval string) string {
	outLog, errLog := LogPaths()
	pathEnv := cleanDaemonPATH()

	var envEntries strings.Builder
	fmt.Fprintf(&envEntries, "    <key>PATH</key>\n    <string>%s</string>\n", xmlEscape(pathEnv))
	if port > 0 {
		fmt.Fprintf(&envEntries, "    <key>VANGUARD_DAEMON_PORT</key>\n    <string>%d</string>\n", port)
	}
	if trimmed := strings.TrimSpace(interval); trimmed != "" {
		fmt.Fprintf(&envEntries, "    <key>VANGUARD_DAEMON_INTERVAL</key>\n    <string>%s</string>\n", xmlEscape(trimmed))
	}

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>daemon</string>
    <string>run</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>%s</string>
  <key>StandardErrorPath</key>
  <string>%s</string>
  <key>EnvironmentVariables</key>
  <dict>
%s  </dict>
</dict>
</plist>
`,
		xmlEscape(LaunchdLabel),
		xmlEscape(binPath),
		xmlEscape(outLog),
		xmlEscape(errLog),
		envEntries.String(),
	)
}

// Install writes the LaunchAgent plist and ensures its parent and log directories exist.
func Install(binPath string, port int, interval string) error {
	if strings.TrimSpace(binPath) == "" {
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("resolve executable path: %w", err)
		}
		binPath = exe
	}

	plist := PlistPath()
	if err := os.MkdirAll(filepath.Dir(plist), 0755); err != nil {
		return err
	}
	outLog, _ := LogPaths()
	if err := os.MkdirAll(filepath.Dir(outLog), 0755); err != nil {
		return err
	}

	content := GeneratePlist(binPath, port, interval)
	return os.WriteFile(plist, []byte(content), 0644)
}

// Uninstall unloads the LaunchAgent (in real macOS user mode) and removes its plist file.
func Uninstall() error {
	if runtime.GOOS == "darwin" && os.Getenv("VANGUARD_LAUNCHD_DIR") == "" {
		_ = Stop()
	}
	err := os.Remove(PlistPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func launchdDomain() string {
	return fmt.Sprintf("gui/%d", os.Getuid())
}

func launchdService() string {
	return fmt.Sprintf("gui/%d/%s", os.Getuid(), LaunchdLabel)
}

// Start bootstraps and starts the installed macOS LaunchAgent.
func Start() error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("launchd is only supported on macOS (current platform: %s)", runtime.GOOS)
	}
	plist := PlistPath()
	if _, err := os.Stat(plist); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("daemon plist not found at %s; run install first", plist)
		}
		return err
	}

	out, err := exec.Command("launchctl", "bootstrap", launchdDomain(), plist).CombinedOutput()
	if err == nil {
		return nil
	}

	// If already bootstrapped, kickstart restarts or starts it cleanly.
	kickOut, kickErr := exec.Command("launchctl", "kickstart", "-k", launchdService()).CombinedOutput()
	if kickErr == nil {
		return nil
	}
	return fmt.Errorf("launchctl bootstrap failed (%v: %s); kickstart failed (%v: %s)", err, strings.TrimSpace(string(out)), kickErr, strings.TrimSpace(string(kickOut)))
}

// Stop unloads the macOS LaunchAgent from launchd.
func Stop() error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("launchd is only supported on macOS (current platform: %s)", runtime.GOOS)
	}
	out, err := exec.Command("launchctl", "bootout", launchdService()).CombinedOutput()
	if err == nil {
		return nil
	}
	msg := strings.ToLower(string(out))
	if strings.Contains(msg, "could not find service") || strings.Contains(msg, "no such process") {
		return nil
	}
	return fmt.Errorf("launchctl bootout failed: %w (%s)", err, strings.TrimSpace(string(out)))
}

// Restart restarts the running LaunchAgent, or starts it if not currently loaded.
func Restart() error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("launchd is only supported on macOS (current platform: %s)", runtime.GOOS)
	}
	if err := exec.Command("launchctl", "kickstart", "-k", launchdService()).Run(); err == nil {
		return nil
	}
	return Start()
}

// QueryStatus probes the LaunchAgent plist, launchctl, daemon_state.json, and HTTP /api/status.
func QueryStatus(port int) (*Status, error) {
	plist := PlistPath()
	outLog, errLog := LogPaths()

	st := &Status{
		PlistPath:  plist,
		OutLogPath: outLog,
		ErrLogPath: errLog,
	}

	if _, err := os.Stat(plist); err == nil {
		st.Installed = true
	}

	state, stateErr := LoadState()
	if stateErr == nil && state != nil {
		st.PID = state.PID
		st.Port = state.Port
		st.Version = state.Version
		st.LastError = state.LastError
		st.HasCachedScan = state.LastResult != nil
		if !state.StartedAt.IsZero() {
			t := state.StartedAt
			st.StartedAt = &t
		}
		if !state.LastScanAt.IsZero() {
			t := state.LastScanAt
			st.LastScanAt = &t
		}
		if !state.NextScanAt.IsZero() {
			t := state.NextScanAt
			st.NextScanAt = &t
		}
	}

	if port > 0 {
		st.Port = port
	}
	if st.Port <= 0 {
		st.Port = 9099
	}

	if runtime.GOOS == "darwin" && os.Getenv("VANGUARD_LAUNCHD_DIR") == "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		out, err := exec.CommandContext(ctx, "launchctl", "print", launchdService()).CombinedOutput()
		cancel()
		if err == nil {
			st.LaunchdLoaded = true
			if st.PID == 0 {
				st.PID = parseLaunchctlPID(string(out))
			}
		}
	}

	probeURL := fmt.Sprintf("http://127.0.0.1:%d/api/status", st.Port)
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := client.Get(probeURL)
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			var payload struct {
				Status         string `json:"status"`
				Version        string `json:"version"`
				LastScanAt     string `json:"last_scan_at"`
				NextScanAt     string `json:"next_scan_at"`
				DaemonInterval string `json:"daemon_interval"`
				HasCachedScan  bool   `json:"has_cached_scan"`
			}
			if decErr := json.NewDecoder(resp.Body).Decode(&payload); decErr == nil && payload.Status == "ok" {
				st.Healthy = true
				if payload.Version != "" {
					st.Version = payload.Version
				}
				if payload.DaemonInterval != "" {
					st.DaemonInterval = payload.DaemonInterval
				}
				st.HasCachedScan = st.HasCachedScan || payload.HasCachedScan
				if t, err := time.Parse(time.RFC3339, payload.LastScanAt); err == nil {
					st.LastScanAt = &t
				}
				if t, err := time.Parse(time.RFC3339, payload.NextScanAt); err == nil {
					st.NextScanAt = &t
				}
			}
		}
	}

	st.Running = st.Healthy || st.LaunchdLoaded
	return st, stateErr
}

func parseLaunchctlPID(output string) int {
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "pid = ") {
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "pid = "))
			if pid, err := strconv.Atoi(val); err == nil {
				return pid
			}
		}
	}
	return 0
}

// ReadLogs returns the trailing lines of daemon stdout and stderr log files.
func ReadLogs(lines int) (string, string, error) {
	if lines <= 0 {
		lines = 100
	}
	outPath, errPath := LogPaths()

	outText, err := tailFile(outPath, lines)
	if err != nil {
		return "", "", err
	}
	errText, err := tailFile(errPath, lines)
	if err != nil {
		return outText, "", err
	}
	return outText, errText, nil
}

func tailFile(path string, lines int) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	raw := strings.TrimRight(string(data), "\r\n")
	if raw == "" {
		return "", nil
	}
	all := strings.Split(raw, "\n")
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	return strings.Join(all, "\n"), nil
}

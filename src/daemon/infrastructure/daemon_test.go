package infrastructure

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	daemondomain "github.com/jankrloz/vanguard/src/daemon/domain"
	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
	"github.com/jankrloz/vanguard/src/shared/infrastructure/config"
)

func isolateDaemonEnv(t *testing.T) (stateDir, launchdDir, logDir, configDir string) {
	t.Helper()
	stateDir = t.TempDir()
	launchdDir = t.TempDir()
	logDir = t.TempDir()
	configDir = t.TempDir()
	t.Setenv("VANGUARD_STATE_DIR", stateDir)
	t.Setenv("VANGUARD_LAUNCHD_DIR", launchdDir)
	t.Setenv("VANGUARD_LOG_DIR", logDir)
	t.Setenv("VANGUARD_CONFIG_DIR", configDir)
	return stateDir, launchdDir, logDir, configDir
}

func TestStateRoundTrip(t *testing.T) {
	stateDir, _, _, _ := isolateDaemonEnv(t)

	if got := StatePath(); got != filepath.Join(stateDir, "daemon_state.json") {
		t.Fatalf("StatePath() = %q, want %q", got, filepath.Join(stateDir, "daemon_state.json"))
	}

	empty, err := LoadState()
	if err != nil {
		t.Fatalf("LoadState missing: %v", err)
	}
	if empty.NotifiedVulnKeys == nil || empty.NotifiedOutdated == nil {
		t.Fatalf("expected non-nil notification maps on missing state")
	}

	now := time.Date(2026, 12, 15, 12, 30, 0, 0, time.UTC)
	want := &daemondomain.State{
		PID:        4242,
		Port:       9099,
		Version:    "0.5.0",
		StartedAt:  now,
		LastScanAt: now.Add(time.Minute),
		NextScanAt: now.Add(time.Hour),
		LastError:  "transient warning",
		LastResult: &shareddomain.ScanResult{
			Packages: []shareddomain.Package{
				{
					ID:               "npm:lodash",
					Name:             "lodash",
					Manager:          "npm",
					CurrentVersion:   "4.17.20",
					LatestVersion:    "4.17.21",
					HasVulnerability: true,
					MaxSeverity:      "HIGH",
				},
			},
			Summary: shareddomain.ScanSummary{TotalPackages: 1, SecurityFixCount: 1, HighCount: 1},
		},
		NotifiedVulnKeys: map[string]string{"npm:lodash:CVE-2021-23337": "4.17.21"},
		NotifiedOutdated: map[string]string{"brew:jq": "1.7.1"},
	}

	if err := SaveState(want); err != nil {
		t.Fatalf("SaveState: %v", err)
	}

	got, err := LoadState()
	if err != nil {
		t.Fatalf("LoadState: %v", err)
	}
	if got.PID != want.PID || got.Port != want.Port || got.Version != want.Version || got.LastError != want.LastError {
		t.Fatalf("round-trip mismatch: got=%+v want=%+v", got, want)
	}
	if !got.StartedAt.Equal(want.StartedAt) || !got.LastScanAt.Equal(want.LastScanAt) || !got.NextScanAt.Equal(want.NextScanAt) {
		t.Fatalf("timestamp mismatch: got=%+v want=%+v", got, want)
	}
	if got.LastResult == nil || len(got.LastResult.Packages) != 1 || got.LastResult.Packages[0].ID != "npm:lodash" {
		t.Fatalf("LastResult mismatch: %+v", got.LastResult)
	}
	if got.NotifiedVulnKeys["npm:lodash:CVE-2021-23337"] != "4.17.21" || got.NotifiedOutdated["brew:jq"] != "1.7.1" {
		t.Fatalf("notified maps mismatch: vulns=%v outdated=%v", got.NotifiedVulnKeys, got.NotifiedOutdated)
	}
}

func TestLaunchdPlistInstallUninstallAndLogs(t *testing.T) {
	_, launchdDir, logDir, _ := isolateDaemonEnv(t)

	if got := PlistPath(); got != filepath.Join(launchdDir, "io.vanguard.daemon.plist") {
		t.Fatalf("PlistPath() = %q", got)
	}
	outPath, errPath := LogPaths()
	if outPath != filepath.Join(logDir, "daemon.out.log") || errPath != filepath.Join(logDir, "daemon.err.log") {
		t.Fatalf("LogPaths() = (%q, %q)", outPath, errPath)
	}

	binPath := "/usr/local/bin/vg & friends"
	plist := GeneratePlist(binPath, 9099, "1h")

	requiredSubstrings := []string{
		"<key>Label</key>\n  <string>io.vanguard.daemon</string>",
		"<string>/usr/local/bin/vg &amp; friends</string>",
		"<string>daemon</string>",
		"<string>run</string>",
		"<key>RunAtLoad</key>\n  <true/>",
		"<key>KeepAlive</key>\n  <true/>",
		"<key>StandardOutPath</key>\n  <string>" + outPath + "</string>",
		"<key>StandardErrorPath</key>\n  <string>" + errPath + "</string>",
		"<key>PATH</key>",
		"/opt/homebrew/bin",
		"<key>VANGUARD_DAEMON_PORT</key>\n    <string>9099</string>",
		"<key>VANGUARD_DAEMON_INTERVAL</key>\n    <string>1h</string>",
	}
	for _, want := range requiredSubstrings {
		if !strings.Contains(plist, want) {
			t.Errorf("generated plist missing %q\nplist:\n%s", want, plist)
		}
	}

	if err := Install("/opt/homebrew/bin/vanguard", 9099, "30m"); err != nil {
		t.Fatalf("Install: %v", err)
	}
	data, err := os.ReadFile(PlistPath())
	if err != nil {
		t.Fatalf("read installed plist: %v", err)
	}
	if !strings.Contains(string(data), "<string>/opt/homebrew/bin/vanguard</string>") {
		t.Fatalf("installed plist missing binPath: %s", string(data))
	}
	if _, err := os.Stat(logDir); err != nil {
		t.Fatalf("expected log dir to exist after Install: %v", err)
	}

	outLogs, errLogs, err := ReadLogs(10)
	if err != nil || outLogs != "" || errLogs != "" {
		t.Fatalf("ReadLogs empty = (%q, %q, %v)", outLogs, errLogs, err)
	}

	if err := os.WriteFile(outPath, []byte("line1\nline2\nline3\nline4\n"), 0644); err != nil {
		t.Fatalf("write out log: %v", err)
	}
	if err := os.WriteFile(errPath, []byte("err1\nerr2\n"), 0644); err != nil {
		t.Fatalf("write err log: %v", err)
	}
	outLogs, errLogs, err = ReadLogs(2)
	if err != nil {
		t.Fatalf("ReadLogs: %v", err)
	}
	if outLogs != "line3\nline4" {
		t.Fatalf("outLogs = %q, want %q", outLogs, "line3\nline4")
	}
	if errLogs != "err1\nerr2" {
		t.Fatalf("errLogs = %q, want %q", errLogs, "err1\nerr2")
	}

	if err := Uninstall(); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if _, err := os.Stat(PlistPath()); !os.IsNotExist(err) {
		t.Fatalf("expected plist to be removed after Uninstall, err=%v", err)
	}
	if err := Uninstall(); err != nil {
		t.Fatalf("Uninstall idempotent: %v", err)
	}
}

func TestRunnerConfigFromConfig(t *testing.T) {
	isolateDaemonEnv(t)
	cfg := config.DefaultConfig()
	rc := RunnerConfigFromConfig(cfg, "0.5.0")
	if rc.Port != 9099 || rc.Interval != time.Hour || !rc.NotifyOnCVEs || !rc.NotifyOnOutdated {
		t.Fatalf("unexpected RunnerConfigFromConfig: %+v", rc)
	}
	if rc.ConfigStore == nil {
		t.Fatalf("expected ConfigStore to be wired")
	}
}

func TestSendDesktopNotificationDarwinRouting(t *testing.T) {
	origRunning := isVanguardDesktopRunning
	origBundle := hasVanguardAppBundle
	origLookPath := lookPath
	origRun := runNotifyCmd
	defer func() {
		isVanguardDesktopRunning = origRunning
		hasVanguardAppBundle = origBundle
		lookPath = origLookPath
		runNotifyCmd = origRun
	}()

	var calls [][]string
	runNotifyCmd = func(name string, args ...string) error {
		calls = append(calls, append([]string{name}, args...))
		return nil
	}

	// 1. Desktop app running -> suppressed (app handles native notifications)
	isVanguardDesktopRunning = func() bool { return true }
	hasVanguardAppBundle = func() bool { return true }
	lookPath = func(string) (string, error) { return "/opt/homebrew/bin/terminal-notifier", nil }
	if err := sendDesktopNotificationForOS("darwin", "Alert", "Body"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(calls) != 0 {
		t.Fatalf("expected no command when Vanguard.app running, got %v", calls)
	}

	// 2. Desktop app stopped, terminal-notifier present, bundle installed -> activates app
	isVanguardDesktopRunning = func() bool { return false }
	hasVanguardAppBundle = func() bool { return true }
	lookPath = func(string) (string, error) { return "/opt/homebrew/bin/terminal-notifier", nil }
	if err := sendDesktopNotificationForOS("darwin", "Alert", "Body"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	wantTN := [][]string{{"/opt/homebrew/bin/terminal-notifier", "-title", "Alert", "-message", "Body", "-group", "io.vanguard.desktop", "-activate", "io.vanguard.desktop"}}
	if !reflect.DeepEqual(calls, wantTN) {
		t.Fatalf("calls = %v, want %v", calls, wantTN)
	}

	// 3. Desktop app stopped, no terminal-notifier, bundle installed -> suppressed (never osascript)
	calls = nil
	lookPath = func(string) (string, error) { return "", errors.New("not found") }
	if err := sendDesktopNotificationForOS("darwin", "Alert", "Body"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(calls) != 0 {
		t.Fatalf("expected no osascript fallback when bundle exists, got %v", calls)
	}

	// 4. Pure headless macOS (no bundle, no terminal-notifier) -> osascript fallback (unless disabled)
	hasVanguardAppBundle = func() bool { return false }
	t.Setenv("VANGUARD_DISABLE_OSASCRIPT", "1")
	if err := sendDesktopNotificationForOS("darwin", "Alert", "Body"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(calls) != 0 {
		t.Fatalf("expected suppressed osascript when VANGUARD_DISABLE_OSASCRIPT=1, got %v", calls)
	}

	t.Setenv("VANGUARD_DISABLE_OSASCRIPT", "")
	if err := sendDesktopNotificationForOS("darwin", "Alert", "Body"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(calls) != 1 || calls[0][0] != "osascript" {
		t.Fatalf("expected osascript fallback on pure headless macOS, got %v", calls)
	}
}

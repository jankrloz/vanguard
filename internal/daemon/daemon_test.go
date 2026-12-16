package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jankrloz/vanguard/internal/config"
	"github.com/jankrloz/vanguard/internal/domain"
	"github.com/jankrloz/vanguard/internal/executor"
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

	// Missing state returns initialized empty State without error
	empty, err := LoadState()
	if err != nil {
		t.Fatalf("LoadState missing: %v", err)
	}
	if empty.NotifiedVulnKeys == nil || empty.NotifiedOutdated == nil {
		t.Fatalf("expected non-nil notification maps on missing state")
	}

	now := time.Date(2026, 12, 15, 12, 30, 0, 0, time.UTC)
	want := &State{
		PID:        4242,
		Port:       9099,
		Version:    "0.5.0",
		StartedAt:  now,
		LastScanAt: now.Add(time.Minute),
		NextScanAt: now.Add(time.Hour),
		LastError:  "transient warning",
		LastResult: &domain.ScanResult{
			Packages: []domain.Package{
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
			Summary: domain.ScanSummary{TotalPackages: 1, SecurityFixCount: 1, HighCount: 1},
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

	// ReadLogs when missing returns empty strings without error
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
	// Uninstall is idempotent
	if err := Uninstall(); err != nil {
		t.Fatalf("Uninstall idempotent: %v", err)
	}
}

func TestDiffAndRecordNotificationsDedup(t *testing.T) {
	st := &State{}

	scan1 := &domain.ScanResult{
		Packages: []domain.Package{
			{
				ID:               "npm:lodash",
				Name:             "lodash",
				Manager:          "npm",
				CurrentVersion:   "4.17.20",
				LatestVersion:    "4.17.21",
				HasVulnerability: true,
				MaxSeverity:      "HIGH",
				Vulnerabilities:  []domain.Vulnerability{{ID: "CVE-2021-23337", Severity: "HIGH"}},
			},
			{
				ID:             "brew:jq",
				Name:           "jq",
				Manager:        "brew",
				CurrentVersion: "1.7",
				LatestVersion:  "1.7.1",
			},
			{
				ID:             "brew:pinned",
				Name:           "pinned",
				Manager:        "brew",
				CurrentVersion: "1.0.0",
				LatestVersion:  "2.0.0",
				Pinned:         true,
			},
		},
	}

	// Scan 1: 1 new CVE (lodash) + 1 new outdated (jq; lodash suppressed from outdated list, pinned skipped)
	cves, outdated := DiffAndRecordNotifications(st, scan1, true, true)
	if len(cves) != 1 || !strings.Contains(cves[0], "CVE-2021-23337") {
		t.Fatalf("scan1 cves = %v, want 1 CVE-2021-23337", cves)
	}
	if len(outdated) != 1 || !strings.Contains(outdated[0], "jq") {
		t.Fatalf("scan1 outdated = %v, want [jq ...]", outdated)
	}

	// Scan 2 (identical): deduplicated, 0 new notifications
	cves, outdated = DiffAndRecordNotifications(st, scan1, true, true)
	if len(cves) != 0 || len(outdated) != 0 {
		t.Fatalf("scan2 expected 0 alerts, got cves=%v outdated=%v", cves, outdated)
	}

	// Scan 3: jq gets newer version 1.8.0, lodash stays same, new advisory on curl
	scan3 := &domain.ScanResult{
		Packages: []domain.Package{
			scan1.Packages[0],
			{
				ID:             "brew:jq",
				Name:           "jq",
				Manager:        "brew",
				CurrentVersion: "1.7",
				LatestVersion:  "1.8.0",
			},
			{
				ID:               "brew:curl",
				Name:             "curl",
				Manager:          "brew",
				CurrentVersion:   "8.0.0",
				LatestVersion:    "8.5.0",
				HasVulnerability: true,
				MaxSeverity:      "CRITICAL",
				Vulnerabilities:  []domain.Vulnerability{{ID: "CVE-2024-0001", Severity: "CRITICAL"}},
			},
		},
	}
	cves, outdated = DiffAndRecordNotifications(st, scan3, true, true)
	if len(cves) != 1 || !strings.Contains(cves[0], "CVE-2024-0001") {
		t.Fatalf("scan3 cves = %v, want 1 CVE-2024-0001", cves)
	}
	if len(outdated) != 1 || !strings.Contains(outdated[0], "1.8.0") {
		t.Fatalf("scan3 outdated = %v, want jq 1.8.0", outdated)
	}

	// Scan 4: clean scan prunes previously notified keys
	clean := &domain.ScanResult{Packages: []domain.Package{}}
	cves, outdated = DiffAndRecordNotifications(st, clean, true, true)
	if len(cves) != 0 || len(outdated) != 0 {
		t.Fatalf("clean scan alerts = %v / %v", cves, outdated)
	}
	if len(st.NotifiedVulnKeys) != 0 || len(st.NotifiedOutdated) != 0 {
		t.Fatalf("expected pruned maps on clean scan, got %v / %v", st.NotifiedVulnKeys, st.NotifiedOutdated)
	}

	// Flags respected: NotifyOnCVEs=false, NotifyOnOutdated=false suppresses alerts and doesn't mark unseen keys
	cves, outdated = DiffAndRecordNotifications(st, scan1, false, false)
	if len(cves) != 0 || len(outdated) != 0 {
		t.Fatalf("expected suppressed alerts, got %v / %v", cves, outdated)
	}
	if len(st.NotifiedVulnKeys) != 0 || len(st.NotifiedOutdated) != 0 {
		t.Fatalf("expected maps to remain empty when notifications disabled, got %v / %v", st.NotifiedVulnKeys, st.NotifiedOutdated)
	}
}

type mockDaemonScanner struct {
	mu      sync.Mutex
	results []*domain.ScanResult
	calls   int
	gateCh  chan struct{}
	scanCh  chan int
}

func (m *mockDaemonScanner) Scan(ctx context.Context) (*domain.ScanResult, error) {
	if m.gateCh != nil {
		select {
		case <-m.gateCh:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	m.mu.Lock()
	idx := m.calls
	m.calls++
	var res *domain.ScanResult
	if idx < len(m.results) {
		res = m.results[idx]
	} else if len(m.results) > 0 {
		res = m.results[len(m.results)-1]
	}
	m.mu.Unlock()

	if m.scanCh != nil {
		m.scanCh <- idx + 1
	}
	return res, nil
}

type noopExecutor struct{}

func (noopExecutor) ExecuteUpgrades(context.Context, []domain.Package, executor.EventCallback) error {
	return nil
}
func (noopExecutor) ExecuteClean(context.Context, []string, executor.EventCallback) error {
	return nil
}
func (noopExecutor) ExecuteTopgrade(context.Context, []string, executor.EventCallback) error {
	return nil
}
func (noopExecutor) ExecuteDoctor(context.Context, []string, executor.EventCallback) error {
	return nil
}
func (noopExecutor) ExecuteAudit(context.Context, []string, executor.EventCallback) error {
	return nil
}

func TestDaemonRunLifecycleAndStrictPort(t *testing.T) {
	isolateDaemonEnv(t)

	// Pre-seed daemon_state.json to verify /api/outdated?cached=true serves prior cache immediately
	seededAt := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	if err := SaveState(&State{
		LastScanAt: seededAt,
		LastResult: &domain.ScanResult{
			Packages: []domain.Package{{ID: "brew:seeded", Name: "seeded", Manager: "brew", CurrentVersion: "1.0", LatestVersion: "1.1"}},
			Summary:  domain.ScanSummary{TotalPackages: 1, SafeCount: 1},
		},
	}); err != nil {
		t.Fatalf("seed state: %v", err)
	}

	if err := Install("/usr/local/bin/vg", 0, "50ms"); err != nil {
		t.Fatalf("Install plist: %v", err)
	}

	scan1 := &domain.ScanResult{
		Packages: []domain.Package{
			{
				ID:               "npm:ws",
				Name:             "ws",
				Manager:          "npm",
				CurrentVersion:   "7.0.0",
				LatestVersion:    "7.5.10",
				HasVulnerability: true,
				MaxSeverity:      "HIGH",
				Vulnerabilities:  []domain.Vulnerability{{ID: "CVE-2024-37890", Severity: "HIGH"}},
			},
		},
		Summary: domain.ScanSummary{TotalPackages: 1, SecurityFixCount: 1, HighCount: 1},
	}
	scan2 := &domain.ScanResult{
		Packages: []domain.Package{
			scan1.Packages[0],
			{
				ID:             "brew:ripgrep",
				Name:           "ripgrep",
				Manager:        "brew",
				CurrentVersion: "14.0.0",
				LatestVersion:  "14.1.0",
				Safe:           true,
			},
		},
		Summary: domain.ScanSummary{TotalPackages: 2, SecurityFixCount: 1, HighCount: 1, SafeCount: 1},
	}

	gate := make(chan struct{})
	scanCh := make(chan int, 10)
	scanner := &mockDaemonScanner{
		results: []*domain.ScanResult{scan1, scan2},
		gateCh:  gate,
		scanCh:  scanCh,
	}

	var notifyMu sync.Mutex
	var notifications []string
	notifier := func(title, message string) error {
		notifyMu.Lock()
		notifications = append(notifications, title+": "+message)
		notifyMu.Unlock()
		return nil
	}

	readyCh := make(chan string, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- Run(ctx, RunnerConfig{
			Version:          "0.5.0-test",
			Port:             0,
			Interval:         40 * time.Millisecond,
			NotifyOnCVEs:     true,
			NotifyOnOutdated: true,
			Scanner:          scanner,
			Executor:         noopExecutor{},
			Notifier:         notifier,
			OnReady: func(addr string) {
				readyCh <- addr
			},
		})
	}()

	var addr string
	select {
	case addr = <-readyCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for daemon HTTP server ready")
	}

	// Parse assigned ephemeral port
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split addr %q: %v", addr, err)
	}
	var assignedPort int
	_, _ = fmt.Sscanf(portStr, "%d", &assignedPort)

	// Strict port check: binding same occupied port must fail rather than falling back
	if err := Run(ctx, RunnerConfig{Port: assignedPort, Scanner: scanner, Executor: noopExecutor{}, Notifier: notifier}); err == nil {
		t.Fatalf("expected Run on occupied port %d to return error", assignedPort)
	}

	// While initial scan is gated, /api/outdated?cached=true returns the seeded result immediately
	resp, err := http.Get("http://" + addr + "/api/outdated?cached=true")
	if err != nil {
		t.Fatalf("GET cached while scan gated: %v", err)
	}
	var seeded domain.ScanResult
	if err := json.NewDecoder(resp.Body).Decode(&seeded); err != nil {
		resp.Body.Close()
		t.Fatalf("decode seeded: %v", err)
	}
	resp.Body.Close()
	if len(seeded.Packages) != 1 || seeded.Packages[0].ID != "brew:seeded" {
		t.Fatalf("expected seeded package while scan pending, got %+v", seeded.Packages)
	}

	// Subscribe to SSE before releasing scan gate
	sseCtx, sseCancel := context.WithCancel(ctx)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, "http://"+addr+"/api/events", nil)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("GET /api/events: %v", err)
	}
	defer sseResp.Body.Close()

	sseEvents := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "data: ") {
				sseEvents <- strings.TrimPrefix(line, "data: ")
			}
		}
	}()

	// Release scanner gate so scan1 and ticker scan2 execute
	close(gate)

	select {
	case n := <-scanCh:
		if n != 1 {
			t.Fatalf("expected first scan=1, got %d", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial scan")
	}

	// Wait for SSE scan_complete
	gotScanComplete := false
	deadline := time.After(2 * time.Second)
	for !gotScanComplete {
		select {
		case raw := <-sseEvents:
			var ev domain.UpgradeEvent
			if json.Unmarshal([]byte(raw), &ev) == nil && ev.Type == "scan_complete" {
				gotScanComplete = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for SSE scan_complete event")
		}
	}

	// Wait for second periodic ticker scan (scan2)
	select {
	case n := <-scanCh:
		if n != 2 {
			t.Fatalf("expected second scan=2, got %d", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for periodic ticker scan")
	}

	// Give the post-scan state save & notification dispatch a brief moment to settle
	deadlinePoll := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadlinePoll) {
		notifyMu.Lock()
		nCount := len(notifications)
		notifyMu.Unlock()
		if nCount >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	notifyMu.Lock()
	gotNotifications := append([]string(nil), notifications...)
	notifyMu.Unlock()
	if len(gotNotifications) != 2 {
		t.Fatalf("expected 2 deduplicated notifications (1 CVE from scan1, 1 outdated from scan2), got %d: %v", len(gotNotifications), gotNotifications)
	}

	// QueryStatus verifies plist + daemon_state.json + HTTP /api/status
	st, err := QueryStatus(assignedPort)
	if err != nil {
		t.Fatalf("QueryStatus: %v", err)
	}
	if !st.Installed || !st.Healthy || !st.Running || !st.HasCachedScan {
		t.Fatalf("unexpected QueryStatus: %+v", st)
	}
	if st.Version != "0.5.0-test" || st.Port != assignedPort {
		t.Fatalf("QueryStatus version/port mismatch: %+v", st)
	}

	// Verify /api/outdated?cached=true now reflects scan2
	resp, err = http.Get("http://" + addr + "/api/outdated?cached=true")
	if err != nil {
		t.Fatalf("GET cached after scan2: %v", err)
	}
	var latest domain.ScanResult
	if err := json.NewDecoder(resp.Body).Decode(&latest); err != nil {
		resp.Body.Close()
		t.Fatalf("decode latest cached: %v", err)
	}
	resp.Body.Close()
	if len(latest.Packages) != 2 {
		t.Fatalf("expected 2 packages from scan2 cache, got %d", len(latest.Packages))
	}

	// Graceful shutdown
	cancel()
	select {
	case runErr := <-errCh:
		if runErr != nil {
			t.Fatalf("Run returned error on shutdown: %v", runErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for daemon graceful shutdown")
	}

	persisted, err := LoadState()
	if err != nil {
		t.Fatalf("LoadState after shutdown: %v", err)
	}
	if persisted.PID != 0 {
		t.Fatalf("expected persisted PID=0 after clean shutdown, got %d", persisted.PID)
	}
	if persisted.LastResult == nil || len(persisted.LastResult.Packages) != 2 {
		t.Fatalf("expected LastResult preserved after shutdown, got %+v", persisted.LastResult)
	}

	// Verify RunnerConfigFromConfig defaults & env overrides
	cfg := config.DefaultConfig()
	rc := RunnerConfigFromConfig(cfg, "0.5.0")
	if rc.Port != 9099 || rc.Interval != time.Hour || !rc.NotifyOnCVEs || !rc.NotifyOnOutdated {
		t.Fatalf("unexpected RunnerConfigFromConfig: %+v", rc)
	}
}

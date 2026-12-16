package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	daemonapp "github.com/jankrloz/vanguard/src/daemon/application"
	daemondomain "github.com/jankrloz/vanguard/src/daemon/domain"
	daemoninfra "github.com/jankrloz/vanguard/src/daemon/infrastructure"
	httpserver "github.com/jankrloz/vanguard/src/daemon/presentation/http"
	domain "github.com/jankrloz/vanguard/src/shared/domain"
)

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

type noopDaemonExecutor struct{}

func (noopDaemonExecutor) ExecuteUpgrades(context.Context, []domain.Package, domain.EventCallback) error {
	return nil
}
func (noopDaemonExecutor) ExecuteClean(context.Context, []string, domain.EventCallback) error {
	return nil
}
func (noopDaemonExecutor) ExecuteTopgrade(context.Context, []string, domain.EventCallback) error {
	return nil
}
func (noopDaemonExecutor) ExecuteDoctor(context.Context, []string, domain.EventCallback) error {
	return nil
}
func (noopDaemonExecutor) ExecuteAudit(context.Context, []string, domain.EventCallback) error {
	return nil
}

func TestDaemonRunLifecycleAndStrictPort(t *testing.T) {
	isolateDaemonEnv(t)

	seededAt := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	if err := daemoninfra.SaveState(&daemondomain.State{
		LastScanAt: seededAt,
		LastResult: &domain.ScanResult{
			Packages: []domain.Package{{ID: "brew:seeded", Name: "seeded", Manager: "brew", CurrentVersion: "1.0", LatestVersion: "1.1"}},
			Summary:  domain.ScanSummary{TotalPackages: 1, SafeCount: 1},
		},
	}); err != nil {
		t.Fatalf("seed state: %v", err)
	}

	if err := daemoninfra.Install("/usr/local/bin/vg", 0, "50ms"); err != nil {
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

	srv := httpserver.New(httpserver.Config{
		Version:  "0.5.0-test",
		Scanner:  scanner,
		Executor: noopDaemonExecutor{},
	})

	readyCh := make(chan string, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- daemonapp.Run(ctx, daemonapp.RunnerConfig{
			Version:          "0.5.0-test",
			PID:              os.Getpid(),
			Port:             0,
			Interval:         40 * time.Millisecond,
			NotifyOnCVEs:     true,
			NotifyOnOutdated: true,
			Scanner:          scanner,
			StateStore:       daemoninfra.NewFileStateStore(),
			ServerControl:    srv,
			HTTPServer:       daemoninfra.NewTCPServerRunner(srv),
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

	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split addr %q: %v", addr, err)
	}
	var assignedPort int
	_, _ = fmt.Sscanf(portStr, "%d", &assignedPort)

	// Strict port check: binding same occupied port must fail rather than falling back
	conflictSrv := httpserver.New(httpserver.Config{Scanner: scanner, Executor: noopDaemonExecutor{}})
	if err := daemonapp.Run(ctx, daemonapp.RunnerConfig{
		Port:          assignedPort,
		Scanner:       scanner,
		StateStore:    daemoninfra.NewFileStateStore(),
		ServerControl: conflictSrv,
		HTTPServer:    daemoninfra.NewTCPServerRunner(conflictSrv),
		Notifier:      notifier,
	}); err == nil {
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

	close(gate)

	select {
	case n := <-scanCh:
		if n != 1 {
			t.Fatalf("expected first scan=1, got %d", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial scan")
	}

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

	select {
	case n := <-scanCh:
		if n != 2 {
			t.Fatalf("expected second scan=2, got %d", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for periodic ticker scan")
	}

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

	st, err := daemoninfra.QueryStatus(assignedPort)
	if err != nil {
		t.Fatalf("QueryStatus: %v", err)
	}
	if !st.Installed || !st.Healthy || !st.Running || !st.HasCachedScan {
		t.Fatalf("unexpected QueryStatus: %+v", st)
	}
	if st.Version != "0.5.0-test" || st.Port != assignedPort {
		t.Fatalf("QueryStatus version/port mismatch: %+v", st)
	}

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

	cancel()
	select {
	case runErr := <-errCh:
		if runErr != nil {
			t.Fatalf("Run returned error on shutdown: %v", runErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for daemon graceful shutdown")
	}

	persisted, err := daemoninfra.LoadState()
	if err != nil {
		t.Fatalf("LoadState after shutdown: %v", err)
	}
	if persisted.PID != 0 {
		t.Fatalf("expected persisted PID=0 after clean shutdown, got %d", persisted.PID)
	}
	if persisted.LastResult == nil || len(persisted.LastResult.Packages) != 2 {
		t.Fatalf("expected LastResult preserved after shutdown, got %+v", persisted.LastResult)
	}
}

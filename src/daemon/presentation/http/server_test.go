package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	domain "github.com/jankrloz/vanguard/src/shared/domain"
)

type mockScanner struct {
	result    *domain.ScanResult
	err       error
	mu        sync.Mutex
	scanCount int
}

func (m *mockScanner) Scan(ctx context.Context) (*domain.ScanResult, error) {
	m.mu.Lock()
	m.scanCount++
	m.mu.Unlock()
	return m.result, m.err
}

func waitForOpIdle(t *testing.T, srv *Server) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srv.opMu.Lock()
		running := srv.opRunning
		srv.opMu.Unlock()
		if !running {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("timed out waiting for server operation to become idle")
}

type mockExecutor struct {
	upgraded []domain.Package
}

func (m *mockExecutor) ExecuteUpgrades(ctx context.Context, pkgs []domain.Package, onEvent domain.EventCallback) error {
	m.upgraded = pkgs
	onEvent(domain.UpgradeEvent{Type: "complete", Message: "ok"})
	return nil
}

func (m *mockExecutor) ExecuteClean(ctx context.Context, args []string, onEvent domain.EventCallback) error {
	onEvent(domain.UpgradeEvent{Type: "complete", Message: "clean ok"})
	return nil
}

func (m *mockExecutor) ExecuteTopgrade(ctx context.Context, args []string, onEvent domain.EventCallback) error {
	onEvent(domain.UpgradeEvent{Type: "complete", Message: "topgrade ok"})
	return nil
}

func (m *mockExecutor) ExecuteDoctor(ctx context.Context, args []string, onEvent domain.EventCallback) error {
	onEvent(domain.UpgradeEvent{Type: "complete", Message: "doctor ok"})
	return nil
}

func (m *mockExecutor) ExecuteAudit(ctx context.Context, args []string, onEvent domain.EventCallback) error {
	onEvent(domain.UpgradeEvent{Type: "complete", Message: "audit ok"})
	return nil
}

func TestServerEndpoints(t *testing.T) {
	t.Setenv("VANGUARD_CONFIG_DIR", t.TempDir())
	t.Setenv("VANGUARD_STATE_DIR", t.TempDir())

	scanner := &mockScanner{
		result: &domain.ScanResult{
			Packages: []domain.Package{
				{
					ID:             "npm:test-pkg",
					Name:           "test-pkg",
					Manager:        "npm",
					CurrentVersion: "1.0.0",
					LatestVersion:  "1.0.1",
					ChangeType:     domain.ChangePatch,
					Safe:           true,
					Selected:       true,
				},
			},
			Summary: domain.ScanSummary{
				TotalPackages: 1,
				SafeCount:     1,
			},
		},
	}
	exec := &mockExecutor{}

	srv := New(Config{
		Scanner:  scanner,
		Executor: exec,
	})

	// 1. Test /api/status
	req := httptest.NewRequest("GET", "/api/status", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/status = %d, want 200", w.Code)
	}

	var statusResp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &statusResp)
	if statusResp["status"] != "ok" {
		t.Errorf("status != ok: %v", statusResp)
	}

	// 2. Test /api/outdated
	req = httptest.NewRequest("GET", "/api/outdated", nil)
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/outdated = %d, want 200", w.Code)
	}

	var scanResult domain.ScanResult
	_ = json.Unmarshal(w.Body.Bytes(), &scanResult)
	if scanResult.Summary.TotalPackages != 1 || len(scanResult.Packages) != 1 {
		t.Errorf("unexpected scan result: %+v", scanResult)
	}

	// 3. Test /api/upgrade
	body, _ := json.Marshal(domain.UpgradeRequest{Packages: []string{"npm:test-pkg"}})
	req = httptest.NewRequest("POST", "/api/upgrade", bytes.NewReader(body))
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/upgrade = %d, want 200: %s", w.Code, w.Body.String())
	}
	waitForOpIdle(t, srv)

	// 4. Test /api/topgrade
	req = httptest.NewRequest("POST", "/api/topgrade", nil)
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/topgrade = %d, want 200: %s", w.Code, w.Body.String())
	}
	waitForOpIdle(t, srv)

	// 5. Test /api/history
	req = httptest.NewRequest("GET", "/api/history?limit=10", nil)
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/history = %d, want 200: %s", w.Code, w.Body.String())
	}

	// 6. Test /api/config/pin
	pinBody, _ := json.Marshal(map[string]string{"package_id": "npm:test-pkg"})
	req = httptest.NewRequest("POST", "/api/config/pin", bytes.NewReader(pinBody))
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/config/pin = %d, want 200: %s", w.Code, w.Body.String())
	}

	// 7. Test cross-origin CSRF rejection & DNS rebinding protection
	req = httptest.NewRequest("POST", "/api/topgrade", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("POST /api/topgrade with evil Origin = %d, want 403", w.Code)
	}

	req = httptest.NewRequest("GET", "/api/outdated", nil)
	req.Host = "evil-rebind.attacker.com:9099"
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("GET /api/outdated with DNS rebinding Host = %d, want 403", w.Code)
	}
}

type blockingExecutor struct {
	started  chan struct{}
	canceled chan struct{}
	once     sync.Once
}

func (b *blockingExecutor) waitCtx(ctx context.Context) error {
	b.once.Do(func() { close(b.started) })
	<-ctx.Done()
	close(b.canceled)
	return ctx.Err()
}

func (b *blockingExecutor) ExecuteUpgrades(ctx context.Context, pkgs []domain.Package, onEvent domain.EventCallback) error {
	return b.waitCtx(ctx)
}

func (b *blockingExecutor) ExecuteClean(ctx context.Context, args []string, onEvent domain.EventCallback) error {
	return b.waitCtx(ctx)
}

func (b *blockingExecutor) ExecuteTopgrade(ctx context.Context, args []string, onEvent domain.EventCallback) error {
	return b.waitCtx(ctx)
}

func (b *blockingExecutor) ExecuteDoctor(ctx context.Context, args []string, onEvent domain.EventCallback) error {
	return b.waitCtx(ctx)
}

func (b *blockingExecutor) ExecuteAudit(ctx context.Context, args []string, onEvent domain.EventCallback) error {
	return b.waitCtx(ctx)
}

func TestOperationConflictAndCancel(t *testing.T) {
	t.Setenv("VANGUARD_CONFIG_DIR", t.TempDir())
	t.Setenv("VANGUARD_STATE_DIR", t.TempDir())

	exec := &blockingExecutor{
		started:  make(chan struct{}),
		canceled: make(chan struct{}),
	}
	srv := New(Config{
		Scanner:  &mockScanner{result: &domain.ScanResult{}},
		Executor: exec,
	})

	// Subscribe an event listener to verify broadcast on cancel
	eventCh := make(chan domain.UpgradeEvent, 16)
	srv.clientsMu.Lock()
	srv.clients[eventCh] = struct{}{}
	srv.clientsMu.Unlock()
	defer func() {
		srv.clientsMu.Lock()
		delete(srv.clients, eventCh)
		srv.clientsMu.Unlock()
	}()

	// Cancel when idle returns 200 {"status": "idle"}
	req := httptest.NewRequest(http.MethodPost, "/api/cancel", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/cancel while idle = %d, want 200", w.Code)
	}
	var idleResp map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &idleResp); err != nil || idleResp["status"] != "idle" {
		t.Fatalf("unexpected idle cancel response: %s", w.Body.String())
	}

	// Start blocking operation
	req = httptest.NewRequest(http.MethodPost, "/api/topgrade", nil)
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/topgrade = %d, want 200: %s", w.Code, w.Body.String())
	}

	select {
	case <-exec.started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for blocking executor to start")
	}

	// Concurrent mutating operations must return 409 Conflict JSON error
	conflictCases := []struct {
		path string
		body []byte
	}{
		{"/api/upgrade", []byte(`{"packages":["npm:test-pkg"]}`)},
		{"/api/clean", nil},
		{"/api/topgrade", nil},
		{"/api/doctor", nil},
		{"/api/audit", nil},
	}
	for _, tc := range conflictCases {
		req = httptest.NewRequest(http.MethodPost, tc.path, bytes.NewReader(tc.body))
		w = httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		if w.Code != http.StatusConflict {
			t.Errorf("concurrent POST %s = %d, want 409 (%s)", tc.path, w.Code, w.Body.String())
		}
		var errBody map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &errBody); err != nil || errBody["error"] == "" {
			t.Errorf("concurrent POST %s did not return JSON error: %s", tc.path, w.Body.String())
		}
	}

	// Cancel active operation
	req = httptest.NewRequest(http.MethodPost, "/api/cancel", nil)
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/cancel = %d, want 200: %s", w.Code, w.Body.String())
	}
	var cancelResp map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &cancelResp); err != nil || cancelResp["status"] != "canceling" {
		t.Fatalf("unexpected cancel response: %s", w.Body.String())
	}

	select {
	case <-exec.canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for executor context cancellation")
	}

	select {
	case ev := <-eventCh:
		if ev.Type != "error" || ev.Message != "Operation canceled by user" {
			t.Fatalf("unexpected cancel SSE event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for cancel SSE broadcast")
	}

	waitForOpIdle(t, srv)

	// New operation can run after cancel finishes (swap to non-blocking executor)
	srv.cfg.Executor = &mockExecutor{}
	req = httptest.NewRequest(http.MethodPost, "/api/clean", nil)
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/clean after cancel = %d, want 200: %s", w.Code, w.Body.String())
	}
	waitForOpIdle(t, srv)
}

func TestConfigEndpoints(t *testing.T) {
	t.Setenv("VANGUARD_CONFIG_DIR", t.TempDir())
	t.Setenv("VANGUARD_STATE_DIR", t.TempDir())

	scanner := &mockScanner{
		result: &domain.ScanResult{
			Packages: []domain.Package{
				{ID: "npm:eslint", Name: "eslint", Manager: "npm"},
			},
			Summary: domain.ScanSummary{TotalPackages: 1},
		},
	}
	srv := New(Config{
		Scanner:  scanner,
		Executor: &mockExecutor{},
	})

	// Prime scan cache
	req := httptest.NewRequest(http.MethodGet, "/api/outdated", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/outdated = %d, want 200", w.Code)
	}
	if scanner.scanCount != 1 {
		t.Fatalf("scanCount = %d, want 1", scanner.scanCount)
	}

	// GET /api/config returns defaults
	req = httptest.NewRequest(http.MethodGet, "/api/config", nil)
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/config = %d, want 200: %s", w.Code, w.Body.String())
	}
	var got configDTO
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode GET /api/config: %v", err)
	}
	if got.Security.MinSeverity != "HIGH" || !got.Security.AutoSelectCVE {
		t.Fatalf("unexpected default security config: %+v", got.Security)
	}

	// POST /api/config with nested payload updates config and invalidates lastResult
	payload := `{"security":{"min_severity":"CRITICAL","auto_select_cve":false},"packages":{"ignored_managers":[" cpan ","gem","CPAN",""]}}`
	req = httptest.NewRequest(http.MethodPost, "/api/config", bytes.NewBufferString(payload))
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/config = %d, want 200: %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode POST /api/config: %v", err)
	}
	if got.Security.MinSeverity != "CRITICAL" || got.Security.AutoSelectCVE {
		t.Fatalf("unexpected updated security config: %+v", got.Security)
	}
	if len(got.Packages.IgnoredManagers) != 2 || got.Packages.IgnoredManagers[0] != "cpan" || got.Packages.IgnoredManagers[1] != "gem" {
		t.Fatalf("unexpected ignored_managers: %+v", got.Packages.IgnoredManagers)
	}

	// Verify lastResult was invalidated (GET /api/outdated triggers a rescan)
	req = httptest.NewRequest(http.MethodGet, "/api/outdated", nil)
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/outdated after config change = %d, want 200", w.Code)
	}
	if scanner.scanCount != 2 {
		t.Fatalf("scanCount after config change = %d, want 2", scanner.scanCount)
	}

	// POST /api/config with flat payload & MODERATE normalization
	req = httptest.NewRequest(http.MethodPost, "/api/config", bytes.NewBufferString(`{"min_severity":"moderate","auto_select_cve":true}`))
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/config (flat) = %d, want 200: %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode POST /api/config (flat): %v", err)
	}
	if got.Security.MinSeverity != "MEDIUM" || !got.Security.AutoSelectCVE {
		t.Fatalf("unexpected normalized config: %+v", got.Security)
	}

	// POST /api/config with invalid min_severity returns 400
	req = httptest.NewRequest(http.MethodPost, "/api/config", bytes.NewBufferString(`{"min_severity":"BOGUS"}`))
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/config invalid severity = %d, want 400: %s", w.Code, w.Body.String())
	}

	// Verify daemon defaults returned by GET /api/config
	req = httptest.NewRequest(http.MethodGet, "/api/config", nil)
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode GET /api/config daemon defaults: %v", err)
	}
	if got.Daemon.Interval != "1h" || got.Daemon.Port != 9099 || !got.Daemon.NotifyOnCVEs || !got.Daemon.NotifyOnOutdated {
		t.Fatalf("unexpected default daemon config: %+v", got.Daemon)
	}

	// Prime scan cache, then update ONLY daemon fields -> must NOT invalidate cache
	req = httptest.NewRequest(http.MethodGet, "/api/outdated", nil)
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	scansBeforeDaemonUpdate := scanner.scanCount

	daemonPayload := `{"daemon":{"interval":"30m","port":9123,"notify_on_cves":false,"notify_on_outdated":false}}`
	req = httptest.NewRequest(http.MethodPost, "/api/config", bytes.NewBufferString(daemonPayload))
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/config daemon = %d, want 200: %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode POST /api/config daemon: %v", err)
	}
	if got.Daemon.Interval != "30m" || got.Daemon.Port != 9123 || got.Daemon.NotifyOnCVEs || got.Daemon.NotifyOnOutdated {
		t.Fatalf("unexpected updated daemon config: %+v", got.Daemon)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/outdated", nil)
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if scanner.scanCount != scansBeforeDaemonUpdate {
		t.Fatalf("daemon-only config update invalidated scan cache: before=%d after=%d", scansBeforeDaemonUpdate, scanner.scanCount)
	}

	// Update packages.pinned via POST /api/config
	req = httptest.NewRequest(http.MethodPost, "/api/config", bytes.NewBufferString(`{"packages":{"pinned":[" brew:jq ","brew:jq"]}}`))
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/config pinned = %d, want 200: %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode pinned config: %v", err)
	}
	if len(got.Packages.Pinned) != 1 || got.Packages.Pinned[0] != "brew:jq" {
		t.Fatalf("unexpected pinned packages: %+v", got.Packages.Pinned)
	}

	// Invalid daemon interval and port return 400
	for _, bad := range []string{
		`{"daemon":{"interval":"bogus"}}`,
		`{"daemon":{"interval":"-5m"}}`,
		`{"daemon":{"port":0}}`,
		`{"daemon":{"port":70000}}`,
	} {
		req = httptest.NewRequest(http.MethodPost, "/api/config", bytes.NewBufferString(bad))
		w = httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Errorf("POST /api/config %s = %d, want 400: %s", bad, w.Code, w.Body.String())
		}
	}
}

func TestTauriOriginCORS(t *testing.T) {
	srv := New(Config{})

	allowed := []string{
		"tauri://localhost",
		"tauri://localhost:1420",
		"http://tauri.localhost",
		"https://tauri.localhost",
		"http://tauri.localhost:1420",
		"https://tauri.localhost:8443",
		"http://127.0.0.1:5173",
	}
	for _, origin := range allowed {
		req := httptest.NewRequest(http.MethodOptions, "/api/status", nil)
		req.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Errorf("OPTIONS /api/status Origin=%q = %d, want 200", origin, w.Code)
		}
		if got := w.Header().Get("Access-Control-Allow-Origin"); got != origin {
			t.Errorf("Access-Control-Allow-Origin for %q = %q, want %q", origin, got, origin)
		}
	}

	denied := []string{
		"tauri://evil.com",
		"http://tauri.localhost.evil.com",
		"https://evil-tauri.localhost",
		"https://example.com",
	}
	for _, origin := range denied {
		req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
		req.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("GET /api/status Origin=%q = %d, want 403", origin, w.Code)
		}
	}
}

func TestCachedOutdatedStatusAndScanCompleteSSE(t *testing.T) {
	scanner := &mockScanner{
		result: &domain.ScanResult{
			Packages: []domain.Package{
				{ID: "brew:jq", Name: "jq", Manager: "brew", CurrentVersion: "1.7", LatestVersion: "1.7.1", Safe: true},
			},
			Summary: domain.ScanSummary{TotalPackages: 1, SafeCount: 1},
		},
	}
	srv := New(Config{
		Version: "0.5.0",
		Scanner: scanner,
	})

	// Subscribe to SSE events
	eventCh := make(chan domain.UpgradeEvent, 16)
	srv.clientsMu.Lock()
	srv.clients[eventCh] = struct{}{}
	srv.clientsMu.Unlock()
	defer func() {
		srv.clientsMu.Lock()
		delete(srv.clients, eventCh)
		srv.clientsMu.Unlock()
	}()

	// Before any scan, /api/outdated?cached=true returns empty 200 without invoking scanner
	req := httptest.NewRequest(http.MethodGet, "/api/outdated?cached=true", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/outdated?cached=true = %d, want 200", w.Code)
	}
	if scanner.scanCount != 0 {
		t.Fatalf("expected scanCount=0 for cached=true before scan, got %d", scanner.scanCount)
	}
	var emptyRes domain.ScanResult
	if err := json.Unmarshal(w.Body.Bytes(), &emptyRes); err != nil {
		t.Fatalf("decode empty cached result: %v", err)
	}
	if emptyRes.Packages == nil || len(emptyRes.Packages) != 0 {
		t.Fatalf("expected non-nil empty Packages slice, got %+v", emptyRes.Packages)
	}

	// /api/status initially reports has_cached_scan=false
	req = httptest.NewRequest(http.MethodGet, "/api/status", nil)
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	var status map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if status["has_cached_scan"] != false {
		t.Fatalf("expected has_cached_scan=false, got %v", status["has_cached_scan"])
	}

	// Seed cached result + daemon metadata
	scannedAt := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	nextScan := scannedAt.Add(1 * time.Hour)
	srv.SetCachedResult(&domain.ScanResult{
		Packages: []domain.Package{{ID: "npm:vite", Name: "vite", Manager: "npm"}},
		Summary:  domain.ScanSummary{TotalPackages: 1},
	}, scannedAt)
	srv.SetDaemonMeta(nextScan, "1h0m0s")

	req = httptest.NewRequest(http.MethodGet, "/api/status", nil)
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
		t.Fatalf("decode status after seed: %v", err)
	}
	if status["has_cached_scan"] != true {
		t.Fatalf("expected has_cached_scan=true, got %v", status["has_cached_scan"])
	}
	if status["last_scan_at"] != scannedAt.Format(time.RFC3339) {
		t.Fatalf("last_scan_at = %v, want %s", status["last_scan_at"], scannedAt.Format(time.RFC3339))
	}
	if status["next_scan_at"] != nextScan.Format(time.RFC3339) {
		t.Fatalf("next_scan_at = %v, want %s", status["next_scan_at"], nextScan.Format(time.RFC3339))
	}
	if status["daemon_interval"] != "1h0m0s" {
		t.Fatalf("daemon_interval = %v, want 1h0m0s", status["daemon_interval"])
	}

	// /api/outdated?cached=true returns seeded cache without calling scanner
	req = httptest.NewRequest(http.MethodGet, "/api/outdated?cached=true", nil)
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if scanner.scanCount != 0 {
		t.Fatalf("expected scanCount=0 for cached=true after seed, got %d", scanner.scanCount)
	}
	var seededRes domain.ScanResult
	if err := json.Unmarshal(w.Body.Bytes(), &seededRes); err != nil || len(seededRes.Packages) != 1 || seededRes.Packages[0].ID != "npm:vite" {
		t.Fatalf("unexpected seeded cached result: %+v, err=%v", seededRes, err)
	}

	// /api/outdated?refresh=true runs fresh scan and broadcasts SSE scan_complete
	req = httptest.NewRequest(http.MethodGet, "/api/outdated?refresh=true", nil)
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK || scanner.scanCount != 1 {
		t.Fatalf("refresh scan failed: code=%d scanCount=%d", w.Code, scanner.scanCount)
	}
	select {
	case ev := <-eventCh:
		if ev.Type != "scan_complete" || ev.Status != "ok" {
			t.Fatalf("expected scan_complete ok event, got %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for scan_complete SSE event")
	}
}

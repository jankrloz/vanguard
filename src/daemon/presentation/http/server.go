package httpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	domain "github.com/jankrloz/vanguard/src/shared/domain"
	"github.com/jankrloz/vanguard/src/shared/infrastructure/config"
	"github.com/jankrloz/vanguard/src/shared/infrastructure/privilege"
)

type Config struct {
	Version     string
	DevMode     bool
	ViteDevURL  string
	StaticFS    fs.FS
	StaticDir   string
	Scanner     domain.PackageScanner
	Executor    domain.UpgradeExecutor
	History     domain.HistoryRepository
	ConfigStore domain.ConfigRepository
}

type Server struct {
	cfg            Config
	mux            *http.ServeMux
	clientsMu      sync.Mutex
	clients        map[chan domain.UpgradeEvent]struct{}
	lastResult     *domain.ScanResult
	lastScanAt     time.Time
	nextScanAt     time.Time
	daemonInterval string
	resultMu       sync.RWMutex
	scanMu         sync.Mutex
	opMu           sync.Mutex
	opCancel       context.CancelFunc
	opRunning      bool
}

func New(cfg Config) *Server {
	if cfg.ConfigStore == nil {
		cfg.ConfigStore = config.NewFileStore()
	}
	s := &Server{
		cfg:     cfg,
		mux:     http.NewServeMux(),
		clients: make(map[chan domain.UpgradeEvent]struct{}),
	}

	s.routes()
	return s
}

func (s *Server) routes() {
	s.mux.HandleFunc("/api/status", s.handleStatus)
	s.mux.HandleFunc("/api/outdated", s.handleOutdated)
	s.mux.HandleFunc("/api/upgrade", s.handleUpgrade)
	s.mux.HandleFunc("/api/clean", s.handleClean)
	s.mux.HandleFunc("/api/topgrade", s.handleTopgrade)
	s.mux.HandleFunc("/api/doctor", s.handleDoctor)
	s.mux.HandleFunc("/api/audit", s.handleAudit)
	s.mux.HandleFunc("/api/cancel", s.handleCancel)
	s.mux.HandleFunc("/api/history", s.handleHistory)
	s.mux.HandleFunc("/api/config", s.handleConfig)
	s.mux.HandleFunc("/api/config/pin", s.handlePin)
	s.mux.HandleFunc("/api/events", s.handleEvents)

	// Frontend handler
	if s.cfg.DevMode && s.cfg.ViteDevURL != "" {
		targetURL, err := url.Parse(s.cfg.ViteDevURL)
		if err == nil {
			proxy := httputil.NewSingleHostReverseProxy(targetURL)
			s.mux.Handle("/", proxy)
			return
		}
	}

	if s.cfg.StaticFS != nil {
		s.mux.Handle("/", http.FileServer(http.FS(s.cfg.StaticFS)))
	} else if s.cfg.StaticDir != "" {
		s.mux.Handle("/", http.FileServer(http.Dir(s.cfg.StaticDir)))
	} else {
		s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, "<html><body><h3>Vanguard API running. Build frontend with 'task build'</h3></body></html>")
		})
	}
}

func isLoopbackHost(hostPort string) bool {
	if hostPort == "" || hostPort == "example.com" {
		return true
	}
	host := hostPort
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		host = h
	}
	host = strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(host), "]"), "[")
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func isTrustedOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if u.Scheme == "tauri" {
		return host == "localhost"
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if host == "tauri.localhost" {
		return true
	}
	return isLoopbackHost(u.Host) && host != "example.com"
}

func writeJSONError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 1. Guard against DNS rebinding via Host header check
	if !isLoopbackHost(r.Host) {
		writeJSONError(w, "forbidden host", http.StatusForbidden)
		return
	}

	// 2. Guard against Cross-Site Request Forgery (CSRF) & cross-origin exfiltration
	origin := r.Header.Get("Origin")
	if origin != "" {
		if !isTrustedOrigin(origin) {
			writeJSONError(w, "untrusted origin", http.StatusForbidden)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
	}

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return
	}

	// 3. Enforce 1 MiB body size limit on mutating requests
	if r.Method == http.MethodPost && r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	}

	s.mux.ServeHTTP(w, r)
}

// SetCachedResult updates the cached scan result and last scan timestamp.
func (s *Server) SetCachedResult(res *domain.ScanResult, scannedAt time.Time) {
	s.resultMu.Lock()
	defer s.resultMu.Unlock()
	s.lastResult = res
	s.lastScanAt = scannedAt
}

// SetDaemonMeta updates daemon scheduling metadata exposed by /api/status.
func (s *Server) SetDaemonMeta(nextScan time.Time, interval string) {
	s.resultMu.Lock()
	defer s.resultMu.Unlock()
	s.nextScanAt = nextScan
	s.daemonInterval = interval
}

// BroadcastEvent pushes an event to all active SSE subscribers.
func (s *Server) BroadcastEvent(event domain.UpgradeEvent) {
	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()

	for ch := range s.clients {
		select {
		case ch <- event:
		default:
		}
	}
}

func (s *Server) broadcastEvent(event domain.UpgradeEvent) {
	s.BroadcastEvent(event)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	sudoActive := privilege.IsSudoActive()
	touchIDReady := privilege.HasTouchIDConfigured()

	version := s.cfg.Version
	if version == "" {
		version = "0.7.0"
	}

	s.resultMu.RLock()
	hasCached := s.lastResult != nil
	lastScanAt := s.lastScanAt
	nextScanAt := s.nextScanAt
	daemonInterval := s.daemonInterval
	s.resultMu.RUnlock()

	lastScanStr := ""
	if !lastScanAt.IsZero() {
		lastScanStr = lastScanAt.UTC().Format(time.RFC3339)
	}
	nextScanStr := ""
	if !nextScanAt.IsZero() {
		nextScanStr = nextScanAt.UTC().Format(time.RFC3339)
	}

	resp := map[string]interface{}{
		"status":          "ok",
		"version":         version,
		"sudo_active":     sudoActive,
		"touch_id_ready":  touchIDReady,
		"platform":        runtime.GOOS,
		"timestamp":       time.Now().Format(time.RFC3339),
		"last_scan_at":    lastScanStr,
		"next_scan_at":    nextScanStr,
		"daemon_interval": daemonInterval,
		"has_cached_scan": hasCached,
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleOutdated(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("cached") == "true" {
		s.resultMu.RLock()
		cached := s.lastResult
		s.resultMu.RUnlock()
		if cached == nil {
			cached = &domain.ScanResult{Packages: []domain.Package{}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(cached)
		return
	}

	if s.cfg.Scanner == nil {
		http.Error(w, `{"error": "scanner not configured"}`, http.StatusInternalServerError)
		return
	}

	refresh := r.URL.Query().Get("refresh") == "true"

	s.resultMu.RLock()
	cached := s.lastResult
	s.resultMu.RUnlock()

	if cached != nil && !refresh {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(cached)
		return
	}

	s.scanMu.Lock()
	defer s.scanMu.Unlock()

	// Double-check cache in case another concurrent request completed while waiting
	s.resultMu.RLock()
	cached = s.lastResult
	s.resultMu.RUnlock()
	if cached != nil && !refresh {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(cached)
		return
	}

	var (
		res *domain.ScanResult
		err error
	)
	if ss, ok := s.cfg.Scanner.(domain.StreamingPackageScanner); ok {
		res, err = ss.ScanWithEvents(r.Context(), s.broadcastEvent)
	} else {
		res, err = s.cfg.Scanner.Scan(r.Context())
	}
	if err != nil {
		writeJSONError(w, err.Error(), http.StatusInternalServerError)
		return
	}

	s.resultMu.Lock()
	s.lastResult = res
	s.lastScanAt = time.Now()
	s.resultMu.Unlock()

	s.BroadcastEvent(domain.UpgradeEvent{
		Type:    "scan_complete",
		Message: fmt.Sprintf("Scan complete: %d outdated packages (%d CVEs)", res.Summary.TotalPackages, res.Summary.SecurityFixCount),
		Status:  "ok",
	})

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

func (s *Server) beginOperation(timeout time.Duration) (context.Context, func(), bool) {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	if s.opRunning {
		return nil, nil, false
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	s.opCancel = cancel
	s.opRunning = true

	cleanup := func() {
		cancel()
		s.opMu.Lock()
		s.opRunning = false
		s.opCancel = nil
		s.opMu.Unlock()
	}

	return ctx, cleanup, true
}

func (s *Server) startExecutorOp(w http.ResponseWriter, r *http.Request, timeout time.Duration, startMsg string, fn func(context.Context, domain.EventCallback) error) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if s.cfg.Executor == nil {
		http.Error(w, "Executor not configured", http.StatusInternalServerError)
		return
	}

	ctx, cleanup, ok := s.beginOperation(timeout)
	if !ok {
		writeJSONError(w, "another operation is already in progress", http.StatusConflict)
		return
	}

	go func() {
		defer cleanup()
		_ = fn(ctx, s.broadcastEvent)
	}()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status":  "started",
		"message": startMsg,
	})
}

func (s *Server) handleUpgrade(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if s.cfg.Executor == nil {
		http.Error(w, "Executor not configured", http.StatusInternalServerError)
		return
	}

	ctx, cleanup, ok := s.beginOperation(30 * time.Minute)
	if !ok {
		writeJSONError(w, "another operation is already in progress", http.StatusConflict)
		return
	}

	var req domain.UpgradeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		cleanup()
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	s.resultMu.RLock()
	cached := s.lastResult
	s.resultMu.RUnlock()

	if cached == nil {
		cleanup()
		http.Error(w, "No scan result available. Run /api/outdated first", http.StatusBadRequest)
		return
	}

	// Filter packages to upgrade
	selectedSet := make(map[string]bool)
	for _, id := range req.Packages {
		selectedSet[id] = true
	}

	var toUpgrade []domain.Package
	for _, p := range cached.Packages {
		if selectedSet[p.ID] || selectedSet[p.Name] {
			toUpgrade = append(toUpgrade, p)
		}
	}

	if len(toUpgrade) == 0 {
		cleanup()
		http.Error(w, "No matching packages selected", http.StatusBadRequest)
		return
	}

	// Run in background and stream events via SSE
	go func() {
		defer cleanup()
		_ = s.cfg.Executor.ExecuteUpgrades(ctx, toUpgrade, s.broadcastEvent)

		// Invalidate cache
		s.resultMu.Lock()
		s.lastResult = nil
		s.resultMu.Unlock()
	}()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"status":  "started",
		"count":   len(toUpgrade),
		"message": fmt.Sprintf("Upgrade queued for %d packages", len(toUpgrade)),
	})
}

func (s *Server) handleClean(w http.ResponseWriter, r *http.Request) {
	s.startExecutorOp(w, r, 10*time.Minute, "Cleanup job queued", func(ctx context.Context, cb domain.EventCallback) error {
		return s.cfg.Executor.ExecuteClean(ctx, nil, cb)
	})
}

func (s *Server) handleTopgrade(w http.ResponseWriter, r *http.Request) {
	s.startExecutorOp(w, r, 30*time.Minute, "Topgrade system sweep queued", func(ctx context.Context, cb domain.EventCallback) error {
		return s.cfg.Executor.ExecuteTopgrade(ctx, nil, cb)
	})
}

func (s *Server) handleDoctor(w http.ResponseWriter, r *http.Request) {
	s.startExecutorOp(w, r, 15*time.Minute, "Doctor health diagnostics queued", func(ctx context.Context, cb domain.EventCallback) error {
		return s.cfg.Executor.ExecuteDoctor(ctx, nil, cb)
	})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	s.startExecutorOp(w, r, 15*time.Minute, "Host security posture audit queued", func(ctx context.Context, cb domain.EventCallback) error {
		return s.cfg.Executor.ExecuteAudit(ctx, nil, cb)
	})
}

func (s *Server) handleCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	s.opMu.Lock()
	running := s.opRunning
	cancel := s.opCancel
	s.opMu.Unlock()

	if !running || cancel == nil {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":  "idle",
			"message": "No active operation to cancel",
		})
		return
	}

	cancel()
	s.broadcastEvent(domain.UpgradeEvent{
		Type:    "error",
		Message: "Operation canceled by user",
	})

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status": "canceling",
	})
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil && l > 0 {
			limit = l
		}
	}

	entries := []domain.HistoryEntry{}
	if s.cfg.History != nil {
		var err error
		entries, err = s.cfg.History.ReadRecent(limit)
		if err != nil {
			writeJSONError(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(entries)
}

type configSecurityDTO struct {
	MinSeverity   string `json:"min_severity"`
	AutoSelectCVE bool   `json:"auto_select_cve"`
}

type configPackagesDTO struct {
	Pinned          []string `json:"pinned"`
	IgnoredManagers []string `json:"ignored_managers"`
}

type configDaemonDTO struct {
	Interval         string `json:"interval"`
	Port             int    `json:"port"`
	NotifyOnCVEs     bool   `json:"notify_on_cves"`
	NotifyOnOutdated bool   `json:"notify_on_outdated"`
}

type configDTO struct {
	Security configSecurityDTO `json:"security"`
	Packages configPackagesDTO `json:"packages"`
	Daemon   configDaemonDTO   `json:"daemon"`
}

func toConfigDTO(cfg config.Config) configDTO {
	pinned := cfg.Packages.Pinned
	if pinned == nil {
		pinned = []string{}
	}
	ignored := cfg.Packages.IgnoredManagers
	if ignored == nil {
		ignored = []string{}
	}
	interval := strings.TrimSpace(cfg.Daemon.Interval)
	if interval == "" {
		interval = "1h"
	}
	port := cfg.Daemon.Port
	if port <= 0 {
		port = 9099
	}
	return configDTO{
		Security: configSecurityDTO{
			MinSeverity:   cfg.Security.MinSeverity,
			AutoSelectCVE: cfg.Security.AutoSelectCVE,
		},
		Packages: configPackagesDTO{
			Pinned:          pinned,
			IgnoredManagers: ignored,
		},
		Daemon: configDaemonDTO{
			Interval:         interval,
			Port:             port,
			NotifyOnCVEs:     cfg.Daemon.NotifyOnCVEs,
			NotifyOnOutdated: cfg.Daemon.NotifyOnOutdated,
		},
	}
}

func normalizeConfigSeverity(sev string) (string, bool) {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL":
		return "CRITICAL", true
	case "HIGH":
		return "HIGH", true
	case "MEDIUM", "MODERATE":
		return "MEDIUM", true
	case "LOW":
		return "LOW", true
	default:
		return "", false
	}
}

func cleanStringList(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg, err := s.cfg.ConfigStore.Load()
		if err != nil {
			writeJSONError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(toConfigDTO(cfg))

	case http.MethodPost:
		var req struct {
			Security *struct {
				MinSeverity   *string `json:"min_severity"`
				AutoSelectCVE *bool   `json:"auto_select_cve"`
			} `json:"security"`
			Packages *struct {
				Pinned          *[]string `json:"pinned"`
				IgnoredManagers *[]string `json:"ignored_managers"`
			} `json:"packages"`
			Daemon *struct {
				Interval         *string `json:"interval"`
				Port             *int    `json:"port"`
				NotifyOnCVEs     *bool   `json:"notify_on_cves"`
				NotifyOnOutdated *bool   `json:"notify_on_outdated"`
			} `json:"daemon"`
			MinSeverity     *string   `json:"min_severity"`
			AutoSelectCVE   *bool     `json:"auto_select_cve"`
			IgnoredManagers *[]string `json:"ignored_managers"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, "invalid request body", http.StatusBadRequest)
			return
		}

		cfg, err := s.cfg.ConfigStore.Load()
		if err != nil {
			writeJSONError(w, err.Error(), http.StatusInternalServerError)
			return
		}

		changed := false
		scanAffectedChanged := false

		var minSevPtr *string
		if req.Security != nil && req.Security.MinSeverity != nil {
			minSevPtr = req.Security.MinSeverity
		} else if req.MinSeverity != nil {
			minSevPtr = req.MinSeverity
		}
		if minSevPtr != nil {
			sev, ok := normalizeConfigSeverity(*minSevPtr)
			if !ok {
				writeJSONError(w, fmt.Sprintf("invalid min_severity %q", *minSevPtr), http.StatusBadRequest)
				return
			}
			if cfg.Security.MinSeverity != sev {
				cfg.Security.MinSeverity = sev
				changed = true
				scanAffectedChanged = true
			}
		}

		var autoSelectPtr *bool
		if req.Security != nil && req.Security.AutoSelectCVE != nil {
			autoSelectPtr = req.Security.AutoSelectCVE
		} else if req.AutoSelectCVE != nil {
			autoSelectPtr = req.AutoSelectCVE
		}
		if autoSelectPtr != nil && cfg.Security.AutoSelectCVE != *autoSelectPtr {
			cfg.Security.AutoSelectCVE = *autoSelectPtr
			changed = true
			scanAffectedChanged = true
		}

		if req.Packages != nil && req.Packages.Pinned != nil {
			cleaned := cleanStringList(*req.Packages.Pinned)
			if !stringSlicesEqual(cfg.Packages.Pinned, cleaned) {
				cfg.Packages.Pinned = cleaned
				changed = true
				scanAffectedChanged = true
			}
		}

		var ignoredPtr *[]string
		if req.Packages != nil && req.Packages.IgnoredManagers != nil {
			ignoredPtr = req.Packages.IgnoredManagers
		} else if req.IgnoredManagers != nil {
			ignoredPtr = req.IgnoredManagers
		}
		if ignoredPtr != nil {
			cleaned := cleanStringList(*ignoredPtr)
			if !stringSlicesEqual(cfg.Packages.IgnoredManagers, cleaned) {
				cfg.Packages.IgnoredManagers = cleaned
				changed = true
				scanAffectedChanged = true
			}
		}

		intervalChanged := false
		if req.Daemon != nil {
			if req.Daemon.Interval != nil {
				raw := strings.TrimSpace(*req.Daemon.Interval)
				d, parseErr := time.ParseDuration(raw)
				if parseErr != nil || d <= 0 {
					writeJSONError(w, fmt.Sprintf("invalid daemon interval %q", *req.Daemon.Interval), http.StatusBadRequest)
					return
				}
				if cfg.Daemon.Interval != raw {
					cfg.Daemon.Interval = raw
					changed = true
					intervalChanged = true
				}
			}
			if req.Daemon.Port != nil {
				p := *req.Daemon.Port
				if p < 1 || p > 65535 {
					writeJSONError(w, fmt.Sprintf("invalid daemon port %d (expected 1-65535)", p), http.StatusBadRequest)
					return
				}
				if cfg.Daemon.Port != p {
					cfg.Daemon.Port = p
					changed = true
				}
			}
			if req.Daemon.NotifyOnCVEs != nil && cfg.Daemon.NotifyOnCVEs != *req.Daemon.NotifyOnCVEs {
				cfg.Daemon.NotifyOnCVEs = *req.Daemon.NotifyOnCVEs
				changed = true
			}
			if req.Daemon.NotifyOnOutdated != nil && cfg.Daemon.NotifyOnOutdated != *req.Daemon.NotifyOnOutdated {
				cfg.Daemon.NotifyOnOutdated = *req.Daemon.NotifyOnOutdated
				changed = true
			}
		}

		if changed {
			if err := s.cfg.ConfigStore.Save(cfg); err != nil {
				writeJSONError(w, err.Error(), http.StatusInternalServerError)
				return
			}
			s.resultMu.Lock()
			if scanAffectedChanged {
				s.lastResult = nil
			}
			if intervalChanged {
				s.daemonInterval = cfg.Daemon.Interval
			}
			s.resultMu.Unlock()
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(toConfigDTO(cfg))

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handlePin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		PackageID string `json:"package_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.PackageID == "" {
		http.Error(w, "package_id is required", http.StatusBadRequest)
		return
	}

	pinned, err := s.cfg.ConfigStore.TogglePin(req.PackageID)
	if err != nil {
		writeJSONError(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"package_id": req.PackageID,
		"pinned":     pinned,
	})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	eventCh := make(chan domain.UpgradeEvent, 100)

	s.clientsMu.Lock()
	s.clients[eventCh] = struct{}{}
	s.clientsMu.Unlock()

	defer func() {
		s.clientsMu.Lock()
		delete(s.clients, eventCh)
		close(eventCh)
		s.clientsMu.Unlock()
	}()

	// Send initial ping
	fmt.Fprintf(w, "event: ping\ndata: {}\n\n")
	flusher.Flush()

	notify := r.Context().Done()
	for {
		select {
		case <-notify:
			return
		case ev := <-eventCh:
			data, err := json.Marshal(ev)
			if err == nil {
				fmt.Fprintf(w, "data: %s\n\n", data)
				flusher.Flush()
			}
		}
	}
}

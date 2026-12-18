package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	daemondomain "github.com/jankrloz/vanguard/src/daemon/domain"
	daemon "github.com/jankrloz/vanguard/src/daemon/infrastructure"
	domain "github.com/jankrloz/vanguard/src/shared/domain"
	"github.com/jankrloz/vanguard/src/shared/infrastructure/config"
)

func TestFilterScanResult(t *testing.T) {
	input := &domain.ScanResult{
		Packages: []domain.Package{
			{
				ID:               "npm:lodash",
				Name:             "lodash",
				Manager:          "npm",
				ChangeType:       domain.ChangeMinor,
				Safe:             true,
				HasVulnerability: true,
				MaxSeverity:      "CRITICAL",
			},
			{
				ID:         "npm:eslint",
				Name:       "eslint",
				Manager:    "npm",
				ChangeType: domain.ChangeMajor,
				Pinned:     true,
			},
			{
				ID:               "brew:curl",
				Name:             "curl",
				Manager:          "brew",
				ChangeType:       domain.ChangePatch,
				Safe:             true,
				HasVulnerability: true,
				MaxSeverity:      "LOW",
			},
		},
		Summary: domain.ScanSummary{
			TotalPackages:    3,
			SafeCount:        2,
			MajorCount:       1,
			PinnedCount:      1,
			SecurityFixCount: 2,
			CriticalCount:    1,
			LowCount:         1,
		},
	}

	// Unfiltered preserves original result
	unfiltered := filterScanResult(input, false, "", 0)
	if len(unfiltered.Packages) != 3 || unfiltered.Summary.TotalPackages != 3 {
		t.Fatalf("unfiltered = %+v, want 3 packages", unfiltered.Summary)
	}

	// Filter by --manager npm
	npmOnly := filterScanResult(input, false, "NPM", 0)
	if len(npmOnly.Packages) != 2 {
		t.Fatalf("npmOnly len = %d, want 2", len(npmOnly.Packages))
	}
	if npmOnly.Summary.TotalPackages != 2 || npmOnly.Summary.CriticalCount != 1 || npmOnly.Summary.PinnedCount != 1 || npmOnly.Summary.LowCount != 0 {
		t.Fatalf("unexpected npmOnly summary: %+v", npmOnly.Summary)
	}

	// Filter by --security-only + --limit 1
	secLimited := filterScanResult(input, true, "", 1)
	if len(secLimited.Packages) != 1 || secLimited.Packages[0].ID != "npm:lodash" {
		t.Fatalf("secLimited packages = %+v, want [npm:lodash]", secLimited.Packages)
	}
	if secLimited.Summary.SecurityFixCount != 1 || secLimited.Summary.CriticalCount != 1 {
		t.Fatalf("unexpected secLimited summary: %+v", secLimited.Summary)
	}

	// Non-matching manager yields empty non-nil slice
	empty := filterScanResult(input, false, "cargo", 0)
	if empty.Packages == nil || len(empty.Packages) != 0 || empty.Summary.TotalPackages != 0 {
		t.Fatalf("unexpected empty filter result: %+v", empty)
	}
}

func TestHasVulnerabilityAtLeast(t *testing.T) {
	lowOnly := &domain.ScanResult{
		Packages: []domain.Package{
			{
				ID:               "brew:curl",
				HasVulnerability: true,
				MaxSeverity:      "LOW",
				Vulnerabilities:  []domain.Vulnerability{{ID: "CVE-1", Severity: "LOW"}},
			},
		},
	}
	if hasVulnerabilityAtLeast(lowOnly, "HIGH") {
		t.Fatal("LOW vulnerability should not meet HIGH threshold")
	}
	if !hasVulnerabilityAtLeast(lowOnly, "LOW") {
		t.Fatal("LOW vulnerability should meet LOW threshold")
	}

	modVuln := &domain.ScanResult{
		Packages: []domain.Package{
			{
				ID:               "npm:pkg",
				HasVulnerability: true,
				MaxSeverity:      "MODERATE",
			},
		},
	}
	if hasVulnerabilityAtLeast(modVuln, "HIGH") {
		t.Fatal("MODERATE vulnerability should not meet HIGH threshold")
	}
	if !hasVulnerabilityAtLeast(modVuln, "MEDIUM") {
		t.Fatal("MODERATE vulnerability should meet MEDIUM threshold")
	}
	if hasVulnerabilityAtLeast(modVuln, "") {
		t.Fatal("MODERATE vulnerability should not meet default HIGH threshold")
	}
}

func isolateDaemonEnv(t *testing.T) (configDir, stateDir, launchdDir, logDir string) {
	t.Helper()
	configDir = t.TempDir()
	stateDir = t.TempDir()
	launchdDir = t.TempDir()
	logDir = t.TempDir()
	t.Setenv("VANGUARD_CONFIG_DIR", configDir)
	t.Setenv("VANGUARD_STATE_DIR", stateDir)
	t.Setenv("VANGUARD_LAUNCHD_DIR", launchdDir)
	t.Setenv("VANGUARD_LOG_DIR", logDir)
	return configDir, stateDir, launchdDir, logDir
}

func captureStdout(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w

	var buf bytes.Buffer
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(&buf, r)
		close(done)
	}()

	code := fn()
	_ = w.Close()
	os.Stdout = origStdout
	<-done
	_ = r.Close()

	return code, buf.String()
}

func serverPort(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse server URL %q: %v", rawURL, err)
	}
	_, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatalf("split host port %q: %v", u.Host, err)
	}
	return port
}

func closedLocalPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestRunStatusOnlineHTTP(t *testing.T) {
	isolateDaemonEnv(t)

	lastScan := time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)
	nextScan := lastScan.Add(time.Hour)
	cachedQuerySeen := false

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":          "ok",
				"version":         "0.5.0-test",
				"last_scan_at":    lastScan.Format(time.RFC3339),
				"next_scan_at":    nextScan.Format(time.RFC3339),
				"daemon_interval": "30m",
				"has_cached_scan": true,
			})
		case "/api/outdated":
			if r.URL.Query().Get("cached") == "true" {
				cachedQuerySeen = true
			}
			_ = json.NewEncoder(w).Encode(domain.ScanResult{
				Packages: []domain.Package{
					{
						ID:               "npm:lodash",
						Name:             "lodash",
						Manager:          "npm",
						CurrentVersion:   "4.17.20",
						LatestVersion:    "4.17.21",
						ChangeType:       domain.ChangePatch,
						Safe:             true,
						HasVulnerability: true,
						MaxSeverity:      "HIGH",
						Vulnerabilities: []domain.Vulnerability{
							{ID: "CVE-2021-23337", Severity: "HIGH", Summary: "Command injection"},
						},
					},
				},
				Summary: domain.ScanSummary{
					TotalPackages:    1,
					SafeCount:        1,
					SecurityFixCount: 1,
					HighCount:        1,
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("VANGUARD_DAEMON_PORT", serverPort(t, srv.URL))

	code, out := captureStdout(t, func() int {
		return runStatus([]string{"--json"})
	})
	if code != 0 {
		t.Fatalf("runStatus --json exit = %d, want 0", code)
	}
	if !cachedQuerySeen {
		t.Fatal("expected /api/outdated?cached=true request")
	}

	var parsed statusOutput
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("unmarshal status JSON: %v\nraw:\n%s", err, out)
	}
	if !parsed.DaemonOnline || parsed.Source != "daemon" {
		t.Fatalf("unexpected online/source: %+v", parsed)
	}
	if parsed.Version != "0.5.0-test" || parsed.DaemonInterval != "30m" {
		t.Fatalf("unexpected metadata: %+v", parsed)
	}
	if parsed.Summary.TotalPackages != 1 || parsed.Summary.SecurityFixCount != 1 {
		t.Fatalf("unexpected summary: %+v", parsed.Summary)
	}
	if len(parsed.Packages) != 1 || parsed.Packages[0].ID != "npm:lodash" {
		t.Fatalf("unexpected packages: %+v", parsed.Packages)
	}

	// Verify human-readable table output works too
	codeText, outText := captureStdout(t, func() int {
		return runStatus(nil)
	})
	if codeText != 0 {
		t.Fatalf("runStatus text exit = %d, want 0", codeText)
	}
	if !strings.Contains(outText, "Daemon online") || !strings.Contains(outText, "lodash") {
		t.Fatalf("unexpected text output:\n%s", outText)
	}
}

func TestRunStatusOfflineFallbackState(t *testing.T) {
	isolateDaemonEnv(t)

	cfg := config.DefaultConfig()
	cfg.Daemon.Port = closedLocalPort(t)
	if err := config.Save(cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	lastScan := time.Date(2026, 12, 15, 19, 0, 0, 0, time.UTC)
	st := &daemondomain.State{
		Port:       cfg.Daemon.Port,
		Version:    "0.5.0-cached",
		LastScanAt: lastScan,
		NextScanAt: lastScan.Add(time.Hour),
		LastResult: &domain.ScanResult{
			Packages: []domain.Package{
				{
					ID:             "brew:openssl",
					Name:           "openssl",
					Manager:        "brew",
					CurrentVersion: "3.3.0",
					LatestVersion:  "3.3.1",
					ChangeType:     domain.ChangePatch,
					Safe:           true,
				},
			},
			Summary: domain.ScanSummary{
				TotalPackages: 1,
				SafeCount:     1,
			},
		},
	}
	if err := daemon.SaveState(st); err != nil {
		t.Fatalf("daemon.SaveState: %v", err)
	}

	code, out := captureStdout(t, func() int {
		return runStatus([]string{"--json"})
	})
	if code != 0 {
		t.Fatalf("runStatus --json offline exit = %d, want 0", code)
	}

	var parsed statusOutput
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("unmarshal offline status JSON: %v\nraw:\n%s", err, out)
	}
	if parsed.DaemonOnline || parsed.Source != "cached_state" || !parsed.HasCachedScan {
		t.Fatalf("unexpected offline status metadata: %+v", parsed)
	}
	if parsed.Summary.TotalPackages != 1 || len(parsed.Packages) != 1 || parsed.Packages[0].ID != "brew:openssl" {
		t.Fatalf("unexpected offline cached packages: %+v", parsed)
	}
}

func TestRunConfigDaemonFlags(t *testing.T) {
	isolateDaemonEnv(t)

	code, out := captureStdout(t, func() int {
		return runConfig([]string{
			"--interval", "30m",
			"--port", "9123",
			"--notify-cves=false",
			"--notify-outdated=false",
		})
	})
	if code != 0 {
		t.Fatalf("runConfig exit = %d, want 0", code)
	}

	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if cfg.Daemon.Interval != "30m" || cfg.Daemon.Port != 9123 || cfg.Daemon.NotifyOnCVEs || cfg.Daemon.NotifyOnOutdated {
		t.Fatalf("unexpected DaemonConfig after update: %+v", cfg.Daemon)
	}
	if !strings.Contains(out, "[daemon]") || !strings.Contains(out, "30m") || !strings.Contains(out, "9123") {
		t.Fatalf("expected daemon section in config output:\n%s", out)
	}

	// Invalid daemon flags must fail without mutating persisted config
	if badCode := runConfig([]string{"--interval", "notaduration"}); badCode == 0 {
		t.Fatal("expected non-zero exit for invalid --interval")
	}
	if badCode := runConfig([]string{"--port", "70000"}); badCode == 0 {
		t.Fatal("expected non-zero exit for out-of-range --port")
	}
	cfgAfter, err := config.Load()
	if err != nil {
		t.Fatalf("config.Load after invalid edits: %v", err)
	}
	if cfgAfter.Daemon.Interval != "30m" || cfgAfter.Daemon.Port != 9123 {
		t.Fatalf("config mutated on invalid flags: %+v", cfgAfter.Daemon)
	}
}

func TestRunDaemonStatusJSONAndInstall(t *testing.T) {
	_, _, launchdDir, logDir := isolateDaemonEnv(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":          "ok",
				"version":         "0.5.0-daemon",
				"daemon_interval": "1h",
				"has_cached_scan": true,
			})
		case "/api/outdated":
			_ = json.NewEncoder(w).Encode(domain.ScanResult{
				Packages: []domain.Package{{ID: "brew:git", Name: "git", Manager: "brew", Safe: true}},
				Summary:  domain.ScanSummary{TotalPackages: 1, SafeCount: 1},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("VANGUARD_DAEMON_PORT", serverPort(t, srv.URL))

	installCode, _ := captureStdout(t, func() int {
		return runDaemon(context.Background(), []string{"install"})
	})
	if installCode != 0 {
		t.Fatalf("daemon install exit = %d, want 0", installCode)
	}

	plistFile := filepath.Join(launchdDir, daemon.LaunchdLabel+".plist")
	if _, err := os.Stat(plistFile); err != nil {
		t.Fatalf("expected plist at %s: %v", plistFile, err)
	}

	code, out := captureStdout(t, func() int {
		return runDaemon(context.Background(), []string{"status", "--json"})
	})
	if code != 0 {
		t.Fatalf("daemon status --json exit = %d, want 0", code)
	}

	var report daemonStatusReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("unmarshal daemon status JSON: %v\nraw:\n%s", err, out)
	}
	if !report.Installed || !report.Running || !report.Healthy {
		t.Fatalf("unexpected daemon status flags: %+v", report.Status)
	}
	if report.PlistPath != plistFile {
		t.Fatalf("plist_path = %q, want %q", report.PlistPath, plistFile)
	}
	if !strings.HasPrefix(report.OutLogPath, logDir) {
		t.Fatalf("out_log_path = %q, want prefix %q", report.OutLogPath, logDir)
	}
	if report.Summary == nil || report.Summary.TotalPackages != 1 || report.Summary.SafeCount != 1 {
		t.Fatalf("unexpected cached summary: %+v", report.Summary)
	}
	if !strings.HasPrefix(report.URL, "http://127.0.0.1:") {
		t.Fatalf("unexpected url: %q", report.URL)
	}

	uninstallCode, _ := captureStdout(t, func() int {
		return runDaemon(context.Background(), []string{"uninstall"})
	})
	if uninstallCode != 0 {
		t.Fatalf("daemon uninstall exit = %d, want 0", uninstallCode)
	}
	if _, err := os.Stat(plistFile); !os.IsNotExist(err) {
		t.Fatalf("expected plist %s to be removed", plistFile)
	}
}

func TestRunDaemonLogs(t *testing.T) {
	_, _, _, logDir := isolateDaemonEnv(t)

	if err := os.WriteFile(filepath.Join(logDir, "daemon.out.log"), []byte("line1\nline2\nline3\n"), 0644); err != nil {
		t.Fatalf("write out log: %v", err)
	}
	if err := os.WriteFile(filepath.Join(logDir, "daemon.err.log"), []byte("err1\nerr2\n"), 0644); err != nil {
		t.Fatalf("write err log: %v", err)
	}

	code, out := captureStdout(t, func() int {
		return runDaemon(context.Background(), []string{"logs", "--lines", "2"})
	})
	if code != 0 {
		t.Fatalf("daemon logs exit = %d, want 0", code)
	}
	if strings.Contains(out, "line1") || !strings.Contains(out, "line2") || !strings.Contains(out, "line3") {
		t.Fatalf("expected last 2 stdout lines in output:\n%s", out)
	}
	if !strings.Contains(out, "err1") || !strings.Contains(out, "err2") {
		t.Fatalf("expected stderr lines in output:\n%s", out)
	}
}

func TestPreferStableBinaryPath(t *testing.T) {
	root := t.TempDir()
	cellarBin := filepath.Join(root, "Cellar", "vanguard", "0.6.0", "bin", "vanguard")
	otherBin := filepath.Join(root, "other", "vanguard")
	binDir := filepath.Join(root, "bin")
	stableLink := filepath.Join(binDir, "vanguard")
	otherLink := filepath.Join(binDir, "vanguard-other")

	for _, p := range []string{cellarBin, otherBin} {
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0755); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	if err := os.Symlink(cellarBin, stableLink); err != nil {
		t.Fatalf("symlink stable: %v", err)
	}
	if err := os.Symlink(otherBin, otherLink); err != nil {
		t.Fatalf("symlink other: %v", err)
	}

	resolvedCellar, err := filepath.EvalSymlinks(cellarBin)
	if err != nil {
		t.Fatalf("eval symlinks: %v", err)
	}

	got := preferStableBinaryPath(resolvedCellar, []string{
		filepath.Join(binDir, "missing"),
		otherLink,
		stableLink,
	})
	if got != filepath.Clean(stableLink) {
		t.Fatalf("preferStableBinaryPath matched = %q, want %q", got, filepath.Clean(stableLink))
	}

	gotFallback := preferStableBinaryPath(resolvedCellar, []string{
		filepath.Join(binDir, "missing"),
		otherLink,
	})
	if gotFallback != resolvedCellar {
		t.Fatalf("preferStableBinaryPath fallback = %q, want %q", gotFallback, resolvedCellar)
	}

	customLink := filepath.Join(root, "custom", "vg-custom")
	if err := os.MkdirAll(filepath.Dir(customLink), 0755); err != nil {
		t.Fatalf("mkdir custom: %v", err)
	}
	if err := os.Symlink(cellarBin, customLink); err != nil {
		t.Fatalf("symlink custom: %v", err)
	}
	cand := invokedBinaryCandidate(customLink)
	if cand != filepath.Clean(customLink) {
		t.Fatalf("invokedBinaryCandidate = %q, want %q", cand, filepath.Clean(customLink))
	}
	gotArbitrary := preferStableBinaryPath(resolvedCellar, []string{cand})
	if gotArbitrary != filepath.Clean(customLink) {
		t.Fatalf("preferStableBinaryPath arbitrary symlink = %q, want %q", gotArbitrary, filepath.Clean(customLink))
	}
	if gotEmpty := invokedBinaryCandidate(""); gotEmpty != "" {
		t.Fatalf("invokedBinaryCandidate(\"\") = %q, want empty", gotEmpty)
	}
}

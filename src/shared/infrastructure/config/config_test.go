package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigTogglePin(t *testing.T) {
	t.Setenv("VANGUARD_CONFIG_DIR", t.TempDir())

	cfg, err := Load()
	if err != nil {
		t.Fatalf("failed to load initial config: %v", err)
	}

	if cfg.IsPinned("foo") {
		t.Fatalf("expected foo not to be pinned")
	}

	// Toggle pin ON via real TogglePin function
	pinned, err := TogglePin(&cfg, "foo")
	if err != nil || !pinned {
		t.Fatalf("expected foo to be pinned: %v, pinned=%v", err, pinned)
	}

	// Reload from disk to verify persistence
	reloaded, err := Load()
	if err != nil {
		t.Fatalf("failed to reload config: %v", err)
	}
	if !reloaded.IsPinned("foo") {
		t.Fatalf("expected foo to be persisted as pinned")
	}

	// Toggle pin OFF
	pinned, err = TogglePin(&reloaded, "foo")
	if err != nil || pinned {
		t.Fatalf("expected foo to be unpinned: %v, pinned=%v", err, pinned)
	}
}

func TestSeverityRank(t *testing.T) {
	if !(SeverityRank("CRITICAL") < SeverityRank("HIGH") &&
		SeverityRank("HIGH") < SeverityRank("MEDIUM") &&
		SeverityRank("MEDIUM") < SeverityRank("LOW")) {
		t.Fatalf("expected CRITICAL < HIGH < MEDIUM < LOW")
	}
	if SeverityRank("MODERATE") != SeverityRank("MEDIUM") {
		t.Fatalf("expected MODERATE to normalize to MEDIUM rank (%d vs %d)", SeverityRank("MODERATE"), SeverityRank("MEDIUM"))
	}
	if SeverityRank(" moderate ") != SeverityRank("medium") {
		t.Fatalf("expected case/whitespace-insensitive severity ranking")
	}
	if SeverityRank("UNKNOWN") <= SeverityRank("LOW") {
		t.Fatalf("expected unknown severity to rank lower than LOW")
	}
}

func TestMeetsMinSeverity(t *testing.T) {
	cases := []struct {
		minSev string
		sev    string
		want   bool
	}{
		{"HIGH", "CRITICAL", true},
		{"HIGH", "HIGH", true},
		{"HIGH", "MEDIUM", false},
		{"HIGH", "MODERATE", false},
		{"HIGH", "LOW", false},
		{"HIGH", "", false},
		{"MEDIUM", "MODERATE", true},
		{"MODERATE", "MEDIUM", true},
		{"MODERATE", "LOW", false},
		{"LOW", "LOW", true},
		{"LOW", "UNKNOWN", false},
		{"CRITICAL", "HIGH", false},
		{"CRITICAL", "CRITICAL", true},
		{"", "HIGH", true},
		{"", "MEDIUM", false},
		{"invalid", "HIGH", true},
		{"invalid", "LOW", false},
	}

	for _, tc := range cases {
		cfg := Config{Security: SecurityConfig{MinSeverity: tc.minSev}}
		if got := cfg.MeetsMinSeverity(tc.sev); got != tc.want {
			t.Errorf("Config{MinSeverity:%q}.MeetsMinSeverity(%q) = %v, want %v", tc.minSev, tc.sev, got, tc.want)
		}
	}
}

func TestConfigSaveDeduplicatesAndTrims(t *testing.T) {
	t.Setenv("VANGUARD_CONFIG_DIR", t.TempDir())

	cfg := Config{
		Security: SecurityConfig{
			MinSeverity:   "HIGH",
			AutoSelectCVE: true,
		},
		Packages: PackagesConfig{
			Pinned:          []string{"  brew:jq ", "", "   ", "brew:jq", "npm:vercel"},
			IgnoredManagers: []string{" cpan", "", "cpan ", "  mas  ", "   "},
		},
	}

	if err := Save(cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}

	reloaded, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	wantPinned := []string{"brew:jq", "npm:vercel"}
	if len(reloaded.Packages.Pinned) != len(wantPinned) {
		t.Fatalf("Pinned = %v, want %v", reloaded.Packages.Pinned, wantPinned)
	}
	for i := range wantPinned {
		if reloaded.Packages.Pinned[i] != wantPinned[i] {
			t.Fatalf("Pinned[%d] = %q, want %q", i, reloaded.Packages.Pinned[i], wantPinned[i])
		}
	}

	wantIgnored := []string{"cpan", "mas"}
	if len(reloaded.Packages.IgnoredManagers) != len(wantIgnored) {
		t.Fatalf("IgnoredManagers = %v, want %v", reloaded.Packages.IgnoredManagers, wantIgnored)
	}
	for i := range wantIgnored {
		if reloaded.Packages.IgnoredManagers[i] != wantIgnored[i] {
			t.Fatalf("IgnoredManagers[%d] = %q, want %q", i, reloaded.Packages.IgnoredManagers[i], wantIgnored[i])
		}
	}
}

func TestDaemonConfigDefaultsAndMigration(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("VANGUARD_CONFIG_DIR", dir)

	def := DefaultConfig()
	if def.Daemon.Interval != "1h" || def.Daemon.Port != 9099 || !def.Daemon.NotifyOnCVEs || !def.Daemon.NotifyOnOutdated {
		t.Fatalf("unexpected DefaultConfig().Daemon: %+v", def.Daemon)
	}

	// Simulate legacy config.toml without [daemon] section
	legacyTOML := `[security]
min_severity = "CRITICAL"
auto_select_cve = false

[packages]
pinned = ["brew:node"]
ignored_managers = ["cpan"]
`
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(legacyTOML), 0600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load legacy config: %v", err)
	}
	if cfg.Daemon.Interval != "1h" || cfg.Daemon.Port != 9099 || !cfg.Daemon.NotifyOnCVEs || !cfg.Daemon.NotifyOnOutdated {
		t.Fatalf("expected daemon defaults when [daemon] omitted, got %+v", cfg.Daemon)
	}
	if cfg.Security.MinSeverity != "CRITICAL" || cfg.Security.AutoSelectCVE {
		t.Fatalf("expected legacy security settings preserved, got %+v", cfg.Security)
	}

	// Simulate partial [daemon] section with empty interval and non-positive port
	partialTOML := `[daemon]
interval = "   "
port = 0
notify_on_cves = false
notify_on_outdated = true
`
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(partialTOML), 0600); err != nil {
		t.Fatalf("write partial config: %v", err)
	}

	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load partial config: %v", err)
	}
	if cfg.Daemon.Interval != "1h" || cfg.Daemon.Port != 9099 {
		t.Fatalf("expected fallback interval=1h port=9099, got %+v", cfg.Daemon)
	}
	if cfg.Daemon.NotifyOnCVEs || !cfg.Daemon.NotifyOnOutdated {
		t.Fatalf("expected explicit notify flags preserved, got %+v", cfg.Daemon)
	}

	// Explicit custom values should round-trip cleanly
	cfg.Daemon.Interval = "30m"
	cfg.Daemon.Port = 9199
	cfg.Daemon.NotifyOnOutdated = false
	if err := Save(cfg); err != nil {
		t.Fatalf("Save custom daemon config: %v", err)
	}
	reloaded, err := Load()
	if err != nil {
		t.Fatalf("Load custom daemon config: %v", err)
	}
	if reloaded.Daemon.Interval != "30m" || reloaded.Daemon.Port != 9199 || reloaded.Daemon.NotifyOnCVEs || reloaded.Daemon.NotifyOnOutdated {
		t.Fatalf("unexpected reloaded daemon config: %+v", reloaded.Daemon)
	}
}

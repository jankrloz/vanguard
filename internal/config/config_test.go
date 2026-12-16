package config

import (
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

	// Toggle pin ON via real TogglePin method
	pinned, err := cfg.TogglePin("foo")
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
	pinned, err = reloaded.TogglePin("foo")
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

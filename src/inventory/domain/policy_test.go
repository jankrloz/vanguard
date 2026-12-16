package domain

import (
	"testing"

	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

func TestDeriveSourceURL(t *testing.T) {
	cases := []struct {
		mgr  string
		name string
		want string
	}{
		{"skills", "ruff", "https://skills.sh"},
		{"brew", "fzf", "https://formulae.brew.sh/formula/fzf"},
		{"cask", "codex", "https://formulae.brew.sh/cask/codex"},
		{"npm", "vercel", "https://www.npmjs.com/package/vercel"},
		{"pnpm", "neonctl", "https://www.npmjs.com/package/neonctl"},
		{"pip", "requests", "https://pypi.org/project/requests"},
		{"cargo", "ripgrep", "https://crates.io/crates/ripgrep"},
	}

	for _, tc := range cases {
		got := DeriveSourceURL(tc.mgr, tc.name)
		if got != tc.want {
			t.Errorf("DeriveSourceURL(%q, %q) = %q; want %q", tc.mgr, tc.name, got, tc.want)
		}
	}
}

func TestApplySecurityPolicy(t *testing.T) {
	makePkgs := func() []shareddomain.Package {
		return []shareddomain.Package{
			{
				ID:               "npm:crit-major",
				Name:             "crit-major",
				Manager:          "npm",
				ChangeType:       shareddomain.ChangeMajor,
				Safe:             false,
				Selected:         true,
				HasVulnerability: true,
				MaxSeverity:      "CRITICAL",
				Vulnerabilities:  []shareddomain.Vulnerability{{ID: "CVE-1", Severity: "CRITICAL"}},
			},
			{
				ID:               "npm:med-major",
				Name:             "med-major",
				Manager:          "npm",
				ChangeType:       shareddomain.ChangeMajor,
				Safe:             false,
				Selected:         true,
				HasVulnerability: true,
				MaxSeverity:      "MEDIUM",
				Vulnerabilities:  []shareddomain.Vulnerability{{ID: "CVE-2", Severity: "MEDIUM"}},
			},
			{
				ID:               "npm:med-safe",
				Name:             "med-safe",
				Manager:          "npm",
				ChangeType:       shareddomain.ChangeMinor,
				Safe:             true,
				Selected:         true,
				HasVulnerability: true,
				MaxSeverity:      "MEDIUM",
				Vulnerabilities:  []shareddomain.Vulnerability{{ID: "CVE-3", Severity: "MEDIUM"}},
			},
			{
				ID:               "npm:pinned-crit",
				Name:             "pinned-crit",
				Manager:          "npm",
				ChangeType:       shareddomain.ChangePatch,
				Safe:             true,
				Pinned:           true,
				Selected:         true,
				HasVulnerability: true,
				MaxSeverity:      "CRITICAL",
				Vulnerabilities:  []shareddomain.Vulnerability{{ID: "CVE-4", Severity: "CRITICAL"}},
			},
		}
	}

	pkgs := makePkgs()
	cfg := shareddomain.Config{
		Security: shareddomain.SecurityConfig{MinSeverity: "HIGH", AutoSelectCVE: true},
	}
	summary := ApplySecurityPolicy(pkgs, cfg)
	if !pkgs[0].Selected {
		t.Errorf("crit-major should be selected")
	}
	if pkgs[1].Selected {
		t.Errorf("med-major should NOT be auto-selected when MinSeverity=HIGH")
	}
	if len(pkgs[1].Vulnerabilities) != 1 {
		t.Errorf("full Vulnerabilities must stay attached on med-major")
	}
	if !pkgs[2].Selected {
		t.Errorf("med-safe should remain selected because Safe=true")
	}
	if pkgs[3].Selected {
		t.Errorf("pinned-crit must never be selected")
	}
	if summary.SecurityFixCount != 2 || summary.CriticalCount != 2 || summary.MediumCount != 0 || summary.PinnedCount != 1 {
		t.Errorf("unexpected summary for HIGH: %+v", summary)
	}

	pkgs2 := makePkgs()
	cfg2 := shareddomain.Config{
		Security: shareddomain.SecurityConfig{MinSeverity: "HIGH", AutoSelectCVE: false},
	}
	summary2 := ApplySecurityPolicy(pkgs2, cfg2)
	if pkgs2[0].Selected {
		t.Errorf("crit-major should NOT be selected when AutoSelectCVE=false and Safe=false")
	}
	if !pkgs2[2].Selected {
		t.Errorf("med-safe should stay selected when Safe=true")
	}
	if summary2.SecurityFixCount != 2 || summary2.CriticalCount != 2 {
		t.Errorf("SecurityFixCount should still reflect HIGH+ advisories when AutoSelectCVE=false, got %+v", summary2)
	}

	pkgs3 := makePkgs()
	cfg3 := shareddomain.Config{
		Security: shareddomain.SecurityConfig{MinSeverity: "MEDIUM", AutoSelectCVE: true},
	}
	summary3 := ApplySecurityPolicy(pkgs3, cfg3)
	if !pkgs3[1].Selected {
		t.Errorf("med-major should be selected when MinSeverity=MEDIUM and AutoSelectCVE=true")
	}
	if summary3.SecurityFixCount != 4 || summary3.MediumCount != 2 {
		t.Errorf("unexpected summary for MEDIUM: %+v", summary3)
	}
}

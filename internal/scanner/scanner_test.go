package scanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jankrloz/vanguard/internal/config"
	"github.com/jankrloz/vanguard/internal/domain"
)

func TestParseMPMOutput(t *testing.T) {
	rawOutput := `
warning:bun.outdated:
error: missing package.json, nothing outdated
Manager  Package ID     Installed version  Latest version
cask     codex          0.164.0            0.165.0
npm      npm            11.20.0            12.2.1
pnpm     neonctl        7.0.8              8.13.1
uv       pip            26.2.1             26.2.2
4 packages total (cask: 1, npm: 1, pnpm: 1, uv: 1).
`

	pkgs := ParseMPMOutput(strings.NewReader(rawOutput))

	if len(pkgs) != 4 {
		t.Fatalf("expected 4 packages, got %d", len(pkgs))
	}

	// Verify codex
	codex := pkgs[0]
	if codex.ID != "cask:codex" || codex.Name != "codex" || codex.Manager != "cask" {
		t.Errorf("unexpected codex fields: %+v", codex)
	}
	if codex.ChangeType != domain.ChangeMinor || !codex.Safe || !codex.Selected {
		t.Errorf("expected codex to be safe minor update, got %+v", codex)
	}

	// Verify npm
	npm := pkgs[1]
	if npm.ChangeType != domain.ChangeMajor || npm.Safe || npm.Selected {
		t.Errorf("expected npm to be unsafe major breaking update, got %+v", npm)
	}

	// Verify pip (patch)
	pip := pkgs[3]
	if pip.ChangeType != domain.ChangePatch || !pip.Safe {
		t.Errorf("expected pip to be safe patch, got %+v", pip)
	}
}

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

func TestParseTopgradeDryRun(t *testing.T) {
	raw := `
―― 13:19:15 - macOS system update ――
Dry running: softwareupdate --install --all
―― 13:19:19 - Cargo ――
cargo-update isn't installed so Topgrade can't upgrade cargo packages.
―― 13:19:20 - Containers ――
―― 13:19:22 - Claude Code ――
Dry running: /Users/jc/.local/bin/claude update
―― 13:19:22 - uv ――
Dry running: /opt/homebrew/bin/uv self update
―― 13:19:23 - Brew ――
Dry running: /opt/homebrew/bin/brew update
―― 13:19:23 - Summary ――
System update: OK
Containers: FAILED
Claude Code: OK
uv: OK
Brew (ARM): OK
`
	pkgs := ParseTopgradeDryRun(strings.NewReader(raw), nil, false)
	got := make(map[string]domain.Package)
	for _, p := range pkgs {
		got[p.ID] = p
	}

	if p, ok := got["topgrade:claude_code"]; !ok {
		t.Fatalf("expected topgrade:claude_code, got %+v", got)
	} else if p.ChangeType != domain.ChangeUnknown || p.Safe || p.Selected {
		t.Fatalf("expected unverified topgrade:claude_code to be unknown/unsafe/unselected, got %+v", p)
	}
	if p, ok := got["topgrade:uv"]; !ok {
		t.Fatalf("expected topgrade:uv, got %+v", got)
	} else if p.ChangeType != domain.ChangeUnknown || p.Safe || p.Selected {
		t.Fatalf("expected unverified topgrade:uv to be unknown/unsafe/unselected, got %+v", p)
	}
	if _, ok := got["topgrade:system"]; ok {
		t.Fatalf("did not expect topgrade:system when hasMacOSUpdates=false")
	}
	if _, ok := got["topgrade:cargo"]; ok {
		t.Fatalf("did not expect topgrade:cargo without dry-run commands")
	}
	if _, ok := got["topgrade:containers"]; ok {
		t.Fatalf("did not expect topgrade:containers when FAILED")
	}
	if _, ok := got["topgrade:brew"]; ok {
		t.Fatalf("did not expect MPM-covered brew in Topgrade tier")
	}

	pkgsWithMac := ParseTopgradeDryRun(strings.NewReader(raw), nil, true)
	gotMac := make(map[string]domain.Package)
	for _, p := range pkgsWithMac {
		gotMac[p.ID] = p
	}
	sysPkg, ok := gotMac["topgrade:system"]
	if !ok {
		t.Fatalf("expected topgrade:system when hasMacOSUpdates=true")
	}
	if sysPkg.ChangeType != domain.ChangeMinor || !sysPkg.Safe || !sysPkg.Selected {
		t.Fatalf("expected verified topgrade:system to be safe minor & selected, got %+v", sysPkg)
	}
}

func TestParseSkillsCheckOutput(t *testing.T) {
	raw := `
Checking for skill updates…
Fetching 2 sources…
Available updates:
  • impeccable (pbakaus/impeccable)
  • ponytail (dietrichgebert/ponytail)
Warning: The following skills appear to have been deleted upstream:
  • old-skill
`
	pkgs := ParseSkillsCheckOutput(strings.NewReader(raw))
	if len(pkgs) != 2 {
		t.Fatalf("expected 2 skill updates, got %d: %+v", len(pkgs), pkgs)
	}
	if pkgs[0].ID != "skills:impeccable" || pkgs[1].ID != "skills:ponytail" {
		t.Fatalf("unexpected skill IDs: %+v", pkgs)
	}
}

func TestParseAPMOutdatedOutput(t *testing.T) {
	raw := `
Package              Current  Latest
microsoft/spec-kit   0.1.0    0.2.0
`
	pkgs := ParseAPMOutdatedOutput(strings.NewReader(raw))
	if len(pkgs) != 1 || pkgs[0].ID != "apm:microsoft/spec-kit" || pkgs[0].LatestVersion != "0.2.0" {
		t.Fatalf("unexpected apm outdated parse: %+v", pkgs)
	}
}

func TestParseMPMOutput_WrappedRowsAndNoOp(t *testing.T) {
	raw := `
Manager  Package ID        Installed version      Latest version
cask     ngrok             3.39.13,msmi2kd3       3.39.14,joWxA3PX
                           cjc,a                  CEm,a
cask     oz                1.2.3                  1.2.3
cask     wrapped-noop      2.0.0,abc              2.0.0,abc
                           123                    123
cask     only-latest-wrap  1.0.0                  1.1.0,build
                                                  999
4 packages total (cask: 4).
`

	pkgs := ParseMPMOutput(strings.NewReader(raw))
	if len(pkgs) != 2 {
		t.Fatalf("expected 2 non-noop packages, got %d: %+v", len(pkgs), pkgs)
	}

	ngrok := pkgs[0]
	if ngrok.ID != "cask:ngrok" {
		t.Fatalf("expected cask:ngrok, got %+v", ngrok)
	}
	if ngrok.CurrentVersion != "3.39.13,msmi2kd3cjc,a" {
		t.Errorf("ngrok CurrentVersion = %q; want %q", ngrok.CurrentVersion, "3.39.13,msmi2kd3cjc,a")
	}
	if ngrok.LatestVersion != "3.39.14,joWxA3PXCEm,a" {
		t.Errorf("ngrok LatestVersion = %q; want %q", ngrok.LatestVersion, "3.39.14,joWxA3PXCEm,a")
	}
	if ngrok.ChangeType != domain.ChangePatch || !ngrok.Safe {
		t.Errorf("expected ngrok patch safe update, got %+v", ngrok)
	}

	wrapLat := pkgs[1]
	if wrapLat.CurrentVersion != "1.0.0" || wrapLat.LatestVersion != "1.1.0,build999" {
		t.Errorf("unexpected only-latest-wrap versions: %+v", wrapLat)
	}
}

func TestParseSkillsCheckOutput_ArrowFormat(t *testing.T) {
	raw := "\x1b[36mChecking for skill updates…\x1b[0m\n" +
		"\x1b[33m↑ stitch::generate-design has an update\x1b[0m\n" +
		"↑ impeccable has an update\n" +
		"↑ owner/repo has an update\n" +
		"↑ stitch::generate-design has an update\n" +
		"Warning: The following skills appear to have been deleted upstream:\n" +
		"  • stale-skill\n"

	pkgs := ParseSkillsCheckOutput(strings.NewReader(raw))
	if len(pkgs) != 3 {
		t.Fatalf("expected 3 skills, got %d: %+v", len(pkgs), pkgs)
	}
	wantIDs := []string{"skills:stitch::generate-design", "skills:impeccable", "skills:owner/repo"}
	for i, want := range wantIDs {
		if pkgs[i].ID != want {
			t.Errorf("pkgs[%d].ID = %q; want %q", i, pkgs[i].ID, want)
		}
	}
}

func TestReadHermesLocalVersion(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("VANGUARD_CONFIG_DIR", t.TempDir())
	t.Setenv("VANGUARD_STATE_DIR", t.TempDir())

	if got := detectLocalStepVersion("hermes_agent"); got != "installed" {
		t.Fatalf("expected 'installed' when stamp missing, got %q", got)
	}

	hermesDir := filepath.Join(tmpHome, ".hermes", "hermes-agent")
	if err := os.MkdirAll(hermesDir, 0755); err != nil {
		t.Fatal(err)
	}
	stamp := `{"displayVersion":"1.2.3","baseVersion":"1.2.0"}`
	if err := os.WriteFile(filepath.Join(hermesDir, "install-stamp.json"), []byte(stamp), 0600); err != nil {
		t.Fatal(err)
	}

	if got := detectLocalStepVersion("hermes_agent"); got != "1.2.3" {
		t.Fatalf("expected '1.2.3' from install-stamp.json, got %q", got)
	}
}

func TestHasAPMManifestAndScanAPM(t *testing.T) {
	t.Setenv("VANGUARD_CONFIG_DIR", t.TempDir())
	t.Setenv("VANGUARD_STATE_DIR", t.TempDir())

	emptyDir := t.TempDir()
	t.Chdir(emptyDir)
	if hasAPMManifest(".") {
		t.Fatal("expected hasAPMManifest=false in empty dir")
	}
	if pkgs := scanAPM(context.Background(), nil, nil); len(pkgs) != 0 {
		t.Fatalf("expected no packages when apm manifest missing, got %+v", pkgs)
	}

	if err := os.WriteFile(filepath.Join(emptyDir, "apm.yml"), []byte("name: test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if !hasAPMManifest(".") {
		t.Fatal("expected hasAPMManifest=true when apm.yml exists")
	}
}

func TestBuildMPMIgnoreArgs_Bun(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("VANGUARD_CONFIG_DIR", t.TempDir())
	t.Setenv("VANGUARD_STATE_DIR", t.TempDir())

	hasFlag := func(args []string, target string) int {
		count := 0
		for _, a := range args {
			if a == target {
				count++
			}
		}
		return count
	}

	argsNoBunPkg := buildMPMIgnoreArgs(nil)
	if hasFlag(argsNoBunPkg, "--no-bun") != 1 {
		t.Fatalf("expected --no-bun when ~/.bun/install/global/package.json missing, got %v", argsNoBunPkg)
	}

	argsExplicitBun := buildMPMIgnoreArgs([]string{"bun"})
	if hasFlag(argsExplicitBun, "--no-bun") != 1 {
		t.Fatalf("expected single --no-bun when bun already ignored, got %v", argsExplicitBun)
	}

	bunGlobalDir := filepath.Join(tmpHome, ".bun", "install", "global")
	if err := os.MkdirAll(bunGlobalDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bunGlobalDir, "package.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}

	argsWithBunPkg := buildMPMIgnoreArgs(nil)
	if hasFlag(argsWithBunPkg, "--no-bun") != 0 {
		t.Fatalf("did not expect --no-bun when global bun package.json exists, got %v", argsWithBunPkg)
	}
}

func TestApplySecurityPolicy(t *testing.T) {
	t.Setenv("VANGUARD_CONFIG_DIR", t.TempDir())
	t.Setenv("VANGUARD_STATE_DIR", t.TempDir())

	makePkgs := func() []domain.Package {
		return []domain.Package{
			{
				ID:               "npm:crit-major",
				Name:             "crit-major",
				Manager:          "npm",
				ChangeType:       domain.ChangeMajor,
				Safe:             false,
				Selected:         true,
				HasVulnerability: true,
				MaxSeverity:      "CRITICAL",
				Vulnerabilities:  []domain.Vulnerability{{ID: "CVE-1", Severity: "CRITICAL"}},
			},
			{
				ID:               "npm:med-major",
				Name:             "med-major",
				Manager:          "npm",
				ChangeType:       domain.ChangeMajor,
				Safe:             false,
				Selected:         true,
				HasVulnerability: true,
				MaxSeverity:      "MEDIUM",
				Vulnerabilities:  []domain.Vulnerability{{ID: "CVE-2", Severity: "MEDIUM"}},
			},
			{
				ID:               "npm:med-safe",
				Name:             "med-safe",
				Manager:          "npm",
				ChangeType:       domain.ChangeMinor,
				Safe:             true,
				Selected:         true,
				HasVulnerability: true,
				MaxSeverity:      "MEDIUM",
				Vulnerabilities:  []domain.Vulnerability{{ID: "CVE-3", Severity: "MEDIUM"}},
			},
			{
				ID:               "npm:pinned-crit",
				Name:             "pinned-crit",
				Manager:          "npm",
				ChangeType:       domain.ChangePatch,
				Safe:             true,
				Pinned:           true,
				Selected:         true,
				HasVulnerability: true,
				MaxSeverity:      "CRITICAL",
				Vulnerabilities:  []domain.Vulnerability{{ID: "CVE-4", Severity: "CRITICAL"}},
			},
		}
	}

	pkgs := makePkgs()
	cfg := config.Config{
		Security: config.SecurityConfig{MinSeverity: "HIGH", AutoSelectCVE: true},
	}
	summary := applySecurityPolicy(pkgs, cfg)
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
	cfg2 := config.Config{
		Security: config.SecurityConfig{MinSeverity: "HIGH", AutoSelectCVE: false},
	}
	summary2 := applySecurityPolicy(pkgs2, cfg2)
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
	cfg3 := config.Config{
		Security: config.SecurityConfig{MinSeverity: "MEDIUM", AutoSelectCVE: true},
	}
	summary3 := applySecurityPolicy(pkgs3, cfg3)
	if !pkgs3[1].Selected {
		t.Errorf("med-major should be selected when MinSeverity=MEDIUM and AutoSelectCVE=true")
	}
	if summary3.SecurityFixCount != 4 || summary3.MediumCount != 2 {
		t.Errorf("unexpected summary for MEDIUM: %+v", summary3)
	}
}

func TestScanWithEvents_ParallelAndMerge(t *testing.T) {
	cfgDir := t.TempDir()
	stateDir := t.TempDir()
	homeDir := t.TempDir()
	workDir := t.TempDir()
	binDir := t.TempDir()

	t.Setenv("VANGUARD_CONFIG_DIR", cfgDir)
	t.Setenv("VANGUARD_STATE_DIR", stateDir)
	t.Setenv("HOME", homeDir)
	t.Setenv("PATH", binDir)
	t.Chdir(workDir)

	if err := os.WriteFile(filepath.Join(workDir, "apm.lock"), []byte("lock\n"), 0600); err != nil {
		t.Fatal(err)
	}

	writeExec := func(name, script string) {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script), 0755); err != nil {
			t.Fatal(err)
		}
	}

	writeExec("mpm", `
if [ "$1" = "--accessible" ]; then
  for arg in "$@"; do
    if [ "$arg" = "sync" ]; then
      printf 'sync ok\n'
      exit 0
    fi
  done
  printf '%s\n' \
    'Manager  Package ID  Installed version  Latest version' \
    'brew     mole        1.0.0              1.1.0' \
    '1 packages total (brew: 1).'
  exit 0
fi
`)
	writeExec("topgrade", `
printf '%s\n' \
  '―― 13:19:22 - Claude Code ――' \
  'Dry running: /usr/local/bin/claude update' \
  '―― 13:19:23 - Summary ――' \
  'Claude Code: OK'
`)
	writeExec("mo", `
if [ "$1" = "--version" ]; then
  printf '1.0.0\n'
fi
`)
	writeExec("skills", `
if [ "$1" = "check" ]; then
  printf '↑ stitch::generate-design has an update\n'
fi
`)
	writeExec("apm", `
if [ "$1" = "--version" ]; then
  printf 'Agent Package Manager v1.0.0\n'
  exit 0
fi
if [ "$1" = "outdated" ]; then
  printf '%s\n' \
    'Package            Current  Latest' \
    'contoso/test-pack  0.1.0    0.2.0'
fi
`)

	var events []domain.UpgradeEvent
	res, err := New().ScanWithEvents(context.Background(), func(ev domain.UpgradeEvent) {
		events = append(events, ev)
	})
	if err != nil {
		t.Fatalf("ScanWithEvents failed: %v", err)
	}
	if len(events) == 0 {
		t.Fatalf("expected scan log events")
	}

	gotIDs := make(map[string]domain.Package)
	for _, p := range res.Packages {
		gotIDs[p.ID] = p
	}

	if _, ok := gotIDs["brew:mole"]; !ok {
		t.Fatalf("expected brew:mole from MPM, got %+v", res.Packages)
	}
	if _, ok := gotIDs["mole:mole"]; ok {
		t.Fatalf("expected standalone mole:mole to be deduped against brew:mole")
	}
	if p, ok := gotIDs["topgrade:claude_code"]; !ok || p.Safe || p.Selected || p.ChangeType != domain.ChangeUnknown {
		t.Fatalf("expected unverified topgrade:claude_code, got %+v", p)
	}
	if _, ok := gotIDs["skills:stitch::generate-design"]; !ok {
		t.Fatalf("expected skills:stitch::generate-design, got %+v", res.Packages)
	}
	if _, ok := gotIDs["apm:contoso/test-pack"]; !ok {
		t.Fatalf("expected apm:contoso/test-pack, got %+v", res.Packages)
	}
}

package adapters

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/jankrloz/vanguard/src/shared/domain"
)

func TestMapManagerToEcosystem(t *testing.T) {
	cases := []struct {
		manager   string
		ecosystem string
	}{
		{"npm", "npm"},
		{"pnpm", "npm"},
		{"bun", "npm"},
		{"pip", "PyPI"},
		{"uv", "PyPI"},
		{"uvx", "PyPI"},
		{"cargo", "crates.io"},
		{"composer", "Packagist"},
		{"gem", "RubyGems"},
		{"go", "Go"},
		{"yarn-berry", "npm"},
		{"dotnet", "NuGet"},
		{"pub", "Pub"},
		{"apk", "Alpine"},
		{"apt", "Debian"},
		{"unknown", ""},
	}

	for _, c := range cases {
		got := MapManagerToEcosystem(c.manager)
		if got != c.ecosystem {
			t.Errorf("MapManagerToEcosystem(%q) = %q, want %q", c.manager, got, c.ecosystem)
		}
	}
}

func TestEnrichPackages(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mockJSON := `{
			"results": [
				{
					"vulns": [
						{
							"id": "GHSA-1234",
							"summary": "Remote Code Execution",
							"upstream": ["CVE-2024-9999"],
							"database_specific": {
								"severity": "CRITICAL"
							},
							"affected": [
								{
									"ranges": [
										{
											"events": [
												{ "introduced": "0" },
												{ "fixed": "1.0.1" }
											]
										}
									]
								}
							]
						}
					]
				}
			]
		}`
		_, _ = w.Write([]byte(mockJSON))
	}))
	defer server.Close()

	advisor := &OSVAdvisor{
		client:  server.Client(),
		baseURL: server.URL,
	}

	pkgs := []domain.Package{
		{
			ID:             "npm:lodash",
			Name:           "lodash",
			Manager:        "npm",
			CurrentVersion: "4.17.15",
			LatestVersion:  "4.17.21",
			ChangeType:     domain.ChangePatch,
			Safe:           true,
			Selected:       false,
		},
	}

	enriched := advisor.EnrichPackages(context.Background(), pkgs)

	if len(enriched) != 1 {
		t.Fatalf("expected 1 package, got %d", len(enriched))
	}

	p := enriched[0]
	if !p.HasVulnerability {
		t.Errorf("expected package to have vulnerability")
	}
	if p.MaxSeverity != "CRITICAL" {
		t.Errorf("expected max severity CRITICAL, got %s", p.MaxSeverity)
	}
	if !p.Selected {
		t.Errorf("expected vulnerable package to be auto-selected")
	}
	if len(p.Vulnerabilities) != 1 || p.Vulnerabilities[0].ID != "CVE-2024-9999 (GHSA-1234)" {
		t.Errorf("unexpected vulnerability ID: %+v", p.Vulnerabilities)
	}
	if p.Vulnerabilities[0].FixedIn != "1.0.1" {
		t.Errorf("expected FixedIn 1.0.1, got %s", p.Vulnerabilities[0].FixedIn)
	}
}

func TestPipAuditCandidates(t *testing.T) {
	t.Setenv("VANGUARD_CONFIG_DIR", t.TempDir())
	t.Setenv("VANGUARD_STATE_DIR", t.TempDir())

	all := func(bin string) (string, error) { return "/usr/local/bin/" + bin, nil }
	got := pipAuditCandidates(all)
	want := [][]string{{"/usr/local/bin/pip-audit"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("with pip-audit present: got %v, want %v", got, want)
	}

	noPipAudit := func(bin string) (string, error) {
		if bin == "pip-audit" {
			return "", errors.New("not found")
		}
		return "/usr/local/bin/" + bin, nil
	}
	got2 := pipAuditCandidates(noPipAudit)
	want2 := [][]string{
		{"/usr/local/bin/uvx", "pip-audit"},
		{"/usr/local/bin/python3", "-m", "pip_audit"},
	}
	if !reflect.DeepEqual(got2, want2) {
		t.Fatalf("without pip-audit: got %v, want %v", got2, want2)
	}

	onlyPy := func(bin string) (string, error) {
		if bin == "python3" {
			return "/usr/bin/python3", nil
		}
		return "", errors.New("not found")
	}
	got3 := pipAuditCandidates(onlyPy)
	want3 := [][]string{{"/usr/bin/python3", "-m", "pip_audit"}}
	if !reflect.DeepEqual(got3, want3) {
		t.Fatalf("with only python3: got %v, want %v", got3, want3)
	}
}

func TestRunNativePipAudit_Fallbacks(t *testing.T) {
	t.Setenv("VANGUARD_CONFIG_DIR", t.TempDir())
	t.Setenv("VANGUARD_STATE_DIR", t.TempDir())

	sampleOut := `{"dependencies":[{"name":"requests","version":"2.31.0","vulns":[{"id":"PYSEC-2024-1","aliases":["CVE-2024-35195"],"description":"Cert verification issue","fix_versions":["2.32.0"]}]}]}`

	t.Run("uvx fallback", func(t *testing.T) {
		binDir := t.TempDir()
		t.Setenv("PATH", binDir)
		uvxPath := filepath.Join(binDir, "uvx")
		script := "#!/bin/sh\nif [ \"$1\" = \"pip-audit\" ]; then\n  printf '%s' '" + sampleOut + "'\nfi\n"
		if err := os.WriteFile(uvxPath, []byte(script), 0755); err != nil {
			t.Fatal(err)
		}

		pkgs := []domain.Package{{Name: "requests", Manager: "pip", CurrentVersion: "2.31.0", LatestVersion: "2.32.0"}}
		nameIdx := map[string]int{"requests": 0}
		var got []domain.Vulnerability
		runNativePipAudit(context.Background(), pkgs, nameIdx, func(_ int, v domain.Vulnerability) {
			got = append(got, v)
		})
		if len(got) != 1 || got[0].ID != "CVE-2024-35195 (PYSEC-2024-1)" || got[0].FixedIn != "2.32.0" {
			t.Fatalf("unexpected findings from uvx fallback: %+v", got)
		}
	})

	t.Run("python3 -m pip_audit fallback", func(t *testing.T) {
		binDir := t.TempDir()
		t.Setenv("PATH", binDir)
		pyPath := filepath.Join(binDir, "python3")
		script := "#!/bin/sh\nif [ \"$1\" = \"-m\" ] && [ \"$2\" = \"pip_audit\" ]; then\n  printf '%s' '" + sampleOut + "'\nfi\n"
		if err := os.WriteFile(pyPath, []byte(script), 0755); err != nil {
			t.Fatal(err)
		}

		pkgs := []domain.Package{{Name: "requests", Manager: "uv", CurrentVersion: "2.31.0", LatestVersion: "2.32.0"}}
		nameIdx := map[string]int{"requests": 0}
		var got []domain.Vulnerability
		runNativePipAudit(context.Background(), pkgs, nameIdx, func(_ int, v domain.Vulnerability) {
			got = append(got, v)
		})
		if len(got) != 1 || got[0].ID != "CVE-2024-35195 (PYSEC-2024-1)" {
			t.Fatalf("unexpected findings from python3 fallback: %+v", got)
		}
	})
}

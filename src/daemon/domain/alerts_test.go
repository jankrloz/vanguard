package domain

import (
	"strings"
	"testing"

	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

func TestDiffAndRecordNotificationsDedup(t *testing.T) {
	st := &State{}

	scan1 := &shareddomain.ScanResult{
		Packages: []shareddomain.Package{
			{
				ID:               "npm:lodash",
				Name:             "lodash",
				Manager:          "npm",
				CurrentVersion:   "4.17.20",
				LatestVersion:    "4.17.21",
				HasVulnerability: true,
				MaxSeverity:      "HIGH",
				Vulnerabilities:  []shareddomain.Vulnerability{{ID: "CVE-2021-23337", Severity: "HIGH"}},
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

	cves, outdated := DiffAndRecordNotifications(st, scan1, true, true)
	if len(cves) != 1 || !strings.Contains(cves[0], "CVE-2021-23337") {
		t.Fatalf("scan1 cves = %v, want 1 CVE-2021-23337", cves)
	}
	if len(outdated) != 1 || !strings.Contains(outdated[0], "jq") {
		t.Fatalf("scan1 outdated = %v, want [jq ...]", outdated)
	}

	cves, outdated = DiffAndRecordNotifications(st, scan1, true, true)
	if len(cves) != 0 || len(outdated) != 0 {
		t.Fatalf("scan2 expected 0 alerts, got cves=%v outdated=%v", cves, outdated)
	}

	scan3 := &shareddomain.ScanResult{
		Packages: []shareddomain.Package{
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
				Vulnerabilities:  []shareddomain.Vulnerability{{ID: "CVE-2024-0001", Severity: "CRITICAL"}},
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

	clean := &shareddomain.ScanResult{Packages: []shareddomain.Package{}}
	cves, outdated = DiffAndRecordNotifications(st, clean, true, true)
	if len(cves) != 0 || len(outdated) != 0 {
		t.Fatalf("clean scan alerts = %v / %v", cves, outdated)
	}
	if len(st.NotifiedVulnKeys) != 0 || len(st.NotifiedOutdated) != 0 {
		t.Fatalf("expected pruned maps on clean scan, got %v / %v", st.NotifiedVulnKeys, st.NotifiedOutdated)
	}

	cves, outdated = DiffAndRecordNotifications(st, scan1, false, false)
	if len(cves) != 0 || len(outdated) != 0 {
		t.Fatalf("expected suppressed alerts, got %v / %v", cves, outdated)
	}
	if len(st.NotifiedVulnKeys) != 0 || len(st.NotifiedOutdated) != 0 {
		t.Fatalf("expected maps to remain empty when notifications disabled, got %v / %v", st.NotifiedVulnKeys, st.NotifiedOutdated)
	}
}

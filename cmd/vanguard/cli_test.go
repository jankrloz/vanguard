package main

import (
	"testing"

	"github.com/jankrloz/vanguard/internal/domain"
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

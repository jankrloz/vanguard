package domain

import (
	"sort"
	"strings"

	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

const MaxErrorMessageLen = 240

// OrderManagers returns managers in deterministic priority order:
// managers with vulnerable packages first, then alphabetical.
func OrderManagers(byManager map[string][]shareddomain.Package) []string {
	managers := make([]string, 0, len(byManager))
	for mgr := range byManager {
		managers = append(managers, mgr)
	}
	sort.Slice(managers, func(i, j int) bool {
		hasVulnI := false
		for _, p := range byManager[managers[i]] {
			if p.HasVulnerability {
				hasVulnI = true
				break
			}
		}
		hasVulnJ := false
		for _, p := range byManager[managers[j]] {
			if p.HasVulnerability {
				hasVulnJ = true
				break
			}
		}
		if hasVulnI != hasVulnJ {
			return hasVulnI
		}
		return managers[i] < managers[j]
	})
	return managers
}

// SupportsPerPackageIsolation reports whether a manager can retry individual packages
// after a multi-package batch failure (whole-suite updaters like gcloud/rustup cannot).
func SupportsPerPackageIsolation(manager string) bool {
	lowerMgr := strings.ToLower(manager)
	return lowerMgr != "gcloud" && lowerMgr != "rustup"
}

// CapErrorMessage normalizes whitespace and truncates msg to maxLen bytes on UTF-8 rune boundaries.
func CapErrorMessage(msg string, maxLen int) string {
	msg = strings.Join(strings.Fields(strings.TrimSpace(msg)), " ")
	if maxLen <= 0 || len(msg) <= maxLen {
		return msg
	}
	if maxLen <= 3 {
		return msg[:maxLen]
	}
	limit := maxLen - 3
	cut := 0
	for i := range msg {
		if i > limit {
			break
		}
		cut = i
	}
	if cut == 0 {
		for i := range msg {
			if i > 0 {
				return msg[:i]
			}
		}
		return ""
	}
	return strings.TrimRight(msg[:cut], " ") + "..."
}

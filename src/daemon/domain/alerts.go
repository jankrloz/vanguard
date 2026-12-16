package domain

import (
	"fmt"
	"strings"

	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

// DiffAndRecordNotifications compares a scan result against previously notified keys,
// returning concise descriptions of newly discovered CVEs and newly outdated packages,
// and updating st.NotifiedVulnKeys / st.NotifiedOutdated in place.
func DiffAndRecordNotifications(st *State, res *shareddomain.ScanResult, notifyCVEs, notifyOutdated bool) (cveAlerts []string, outdatedAlerts []string) {
	if st == nil {
		return nil, nil
	}
	st.EnsureMaps()
	if res == nil {
		return nil, nil
	}

	currentVulns := make(map[string]string)
	newCVEPackages := make(map[string]bool)

	for _, p := range res.Packages {
		if !p.HasVulnerability {
			continue
		}
		pkgKey := packageKey(p)
		if len(p.Vulnerabilities) > 0 {
			for _, v := range p.Vulnerabilities {
				vulnKey := pkgKey + ":" + v.ID
				currentVulns[vulnKey] = p.LatestVersion
				if _, seen := st.NotifiedVulnKeys[vulnKey]; !seen {
					sev := v.Severity
					if sev == "" {
						sev = p.MaxSeverity
					}
					cveAlerts = append(cveAlerts, fmt.Sprintf("%s (%s %s)", p.Name, v.ID, sev))
					newCVEPackages[pkgKey] = true
				}
			}
		} else {
			vulnKey := pkgKey + ":advisory"
			currentVulns[vulnKey] = p.LatestVersion
			if _, seen := st.NotifiedVulnKeys[vulnKey]; !seen {
				cveAlerts = append(cveAlerts, fmt.Sprintf("%s (%s)", p.Name, p.MaxSeverity))
				newCVEPackages[pkgKey] = true
			}
		}
	}

	if notifyCVEs {
		st.NotifiedVulnKeys = currentVulns
	} else {
		for k := range st.NotifiedVulnKeys {
			if _, ok := currentVulns[k]; !ok {
				delete(st.NotifiedVulnKeys, k)
			}
		}
		cveAlerts = nil
	}

	currentOutdated := make(map[string]string)
	for _, p := range res.Packages {
		if p.Pinned {
			continue
		}
		pkgKey := packageKey(p)
		currentOutdated[pkgKey] = p.LatestVersion
		prevVer, seen := st.NotifiedOutdated[pkgKey]
		if !seen || prevVer != p.LatestVersion {
			if !(notifyCVEs && newCVEPackages[pkgKey]) {
				outdatedAlerts = append(outdatedAlerts, fmt.Sprintf("%s (%s -> %s)", p.Name, p.CurrentVersion, p.LatestVersion))
			}
		}
	}

	if notifyOutdated {
		st.NotifiedOutdated = currentOutdated
	} else {
		for k := range st.NotifiedOutdated {
			if _, ok := currentOutdated[k]; !ok {
				delete(st.NotifiedOutdated, k)
			}
		}
		outdatedAlerts = nil
	}

	return cveAlerts, outdatedAlerts
}

func packageKey(p shareddomain.Package) string {
	if p.ID != "" {
		return p.ID
	}
	return p.Manager + ":" + p.Name
}

// FormatAlertSummary formats a notification body with at most 3 inline items.
func FormatAlertSummary(prefix string, items []string) string {
	const maxItems = 3
	if len(items) <= maxItems {
		return fmt.Sprintf("%s: %s", prefix, strings.Join(items, ", "))
	}
	return fmt.Sprintf("%s: %s (+%d more)", prefix, strings.Join(items[:maxItems], ", "), len(items)-maxItems)
}

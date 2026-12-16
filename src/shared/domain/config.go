package domain

import "strings"

type Config struct {
	Security SecurityConfig `toml:"security"`
	Packages PackagesConfig `toml:"packages"`
	Daemon   DaemonConfig   `toml:"daemon"`
}

type DaemonConfig struct {
	Interval         string `toml:"interval"`
	Port             int    `toml:"port"`
	NotifyOnCVEs     bool   `toml:"notify_on_cves"`
	NotifyOnOutdated bool   `toml:"notify_on_outdated"`
}

type SecurityConfig struct {
	MinSeverity   string `toml:"min_severity"`
	AutoSelectCVE bool   `toml:"auto_select_cve"`
}

type PackagesConfig struct {
	Pinned          []string `toml:"pinned"`
	IgnoredManagers []string `toml:"ignored_managers"`
}

func DefaultConfig() Config {
	return Config{
		Security: SecurityConfig{
			MinSeverity:   "HIGH",
			AutoSelectCVE: true,
		},
		Packages: PackagesConfig{
			Pinned:          []string{},
			IgnoredManagers: []string{"cpan"},
		},
		Daemon: DaemonConfig{
			Interval:         "1h",
			Port:             9099,
			NotifyOnCVEs:     true,
			NotifyOnOutdated: true,
		},
	}
}

func NormalizeList(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	cleaned := make([]string, 0, len(items))
	for _, item := range items {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		cleaned = append(cleaned, trimmed)
	}
	return cleaned
}

// MeetsMinSeverity reports whether sev is at least as severe as c.Security.MinSeverity.
// Unrecognized MinSeverity values default to "HIGH".
func (c Config) MeetsMinSeverity(sev string) bool {
	return MeetsMinSeverity(sev, c.Security.MinSeverity)
}

func (c *Config) IsPinned(pkgID string) bool {
	for _, p := range c.Packages.Pinned {
		if p == pkgID {
			return true
		}
	}
	return false
}

// TogglePinValue toggles pkgID in c.Packages.Pinned in memory and returns the new pinned state.
func (c *Config) TogglePinValue(pkgID string) bool {
	pkgID = strings.TrimSpace(pkgID)
	if pkgID == "" {
		return false
	}

	isPinned := false
	var updated []string

	for _, p := range NormalizeList(c.Packages.Pinned) {
		if p == pkgID {
			isPinned = true
		} else {
			updated = append(updated, p)
		}
	}

	if !isPinned {
		updated = append(updated, pkgID)
		isPinned = true
	} else {
		isPinned = false
	}

	c.Packages.Pinned = updated
	return isPinned
}

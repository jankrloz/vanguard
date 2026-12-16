package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/BurntSushi/toml"
)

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

func ConfigPath() string {
	if dir := os.Getenv("VANGUARD_CONFIG_DIR"); dir != "" {
		return filepath.Join(dir, "config.toml")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".config", "vanguard", "config.toml")
}

func Load() (Config, error) {
	cfg := DefaultConfig()
	path := ConfigPath()

	if _, err := os.Stat(path); os.IsNotExist(err) {
		_ = Save(cfg)
		return cfg, nil
	}

	_, err := toml.DecodeFile(path, &cfg)
	if err != nil {
		return DefaultConfig(), err
	}

	cfg.Daemon.Interval = strings.TrimSpace(cfg.Daemon.Interval)
	if cfg.Daemon.Interval == "" {
		cfg.Daemon.Interval = "1h"
	}
	if cfg.Daemon.Port <= 0 {
		cfg.Daemon.Port = 9099
	}

	return cfg, nil
}

func normalizeList(items []string) []string {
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

// SeverityRank returns an ordered severity rank where CRITICAL < HIGH < MEDIUM < LOW.
// "MODERATE" is normalized to "MEDIUM"; unknown values rank lowest.
func SeverityRank(sev string) int {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL":
		return 0
	case "HIGH":
		return 1
	case "MEDIUM", "MODERATE":
		return 2
	case "LOW":
		return 3
	default:
		return 4
	}
}

// MeetsMinSeverity reports whether sev is at least as severe as c.Security.MinSeverity.
// Unrecognized MinSeverity values default to "HIGH".
func (c Config) MeetsMinSeverity(sev string) bool {
	sevRank := SeverityRank(sev)
	if sevRank >= 4 {
		return false
	}
	minSev := c.Security.MinSeverity
	if SeverityRank(minSev) >= 4 {
		minSev = "HIGH"
	}
	return sevRank <= SeverityRank(minSev)
}

func Save(cfg Config) error {
	cfg.Packages.Pinned = normalizeList(cfg.Packages.Pinned)
	cfg.Packages.IgnoredManagers = normalizeList(cfg.Packages.IgnoredManagers)
	cfg.Daemon.Interval = strings.TrimSpace(cfg.Daemon.Interval)
	if cfg.Daemon.Interval == "" {
		cfg.Daemon.Interval = "1h"
	}
	if cfg.Daemon.Port <= 0 {
		cfg.Daemon.Port = 9099
	}

	path := ConfigPath()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer f.Close()

	return toml.NewEncoder(f).Encode(cfg)
}

func (c *Config) TogglePin(pkgID string) (bool, error) {
	pkgID = strings.TrimSpace(pkgID)
	if pkgID == "" {
		return false, nil
	}

	isPinned := false
	var updated []string

	for _, p := range normalizeList(c.Packages.Pinned) {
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
	err := Save(*c)
	return isPinned, err
}

func (c *Config) IsPinned(pkgID string) bool {
	for _, p := range c.Packages.Pinned {
		if p == pkgID {
			return true
		}
	}
	return false
}

// EnsureMPMConfig primes MPM's configuration on macOS/Linux so that
// managers requiring elevation (such as system Ruby gems in /Library/Ruby)
// have sudo escalation enabled, while protecting user-level workspaces (~/.rbenv, ~/.asdf)
// from root ownership pollution.
func EnsureMPMConfig() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}

	// Safety check: only configure sudo override if gem directory is in system space
	out, err := exec.Command("gem", "environment", "gemdir").Output()
	if err != nil {
		return nil
	}
	gemDir := strings.TrimSpace(string(out))
	if home != "" && strings.HasPrefix(gemDir, home) {
		// User-owned Ruby environment; never escalate with sudo
		return nil
	}

	var dir string
	if runtime.GOOS == "darwin" {
		dir = filepath.Join(home, "Library", "Application Support", "mpm")
	} else {
		dir = filepath.Join(home, ".config", "mpm")
	}

	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	cfgFile := filepath.Join(dir, "config.toml")
	data, err := os.ReadFile(cfgFile)
	content := string(data)
	if err == nil && strings.Contains(content, "[mpm.overrides.gem]") {
		return nil
	}

	f, err := os.OpenFile(cfgFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return err
	}
	defer f.Close()

	snippet := "\n[mpm.overrides.gem]\nsudo = true\n"
	_, err = f.WriteString(snippet)
	return err
}

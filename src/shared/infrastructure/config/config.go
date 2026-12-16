package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/jankrloz/vanguard/src/shared/domain"
)

type (
	Config         = domain.Config
	DaemonConfig   = domain.DaemonConfig
	SecurityConfig = domain.SecurityConfig
	PackagesConfig = domain.PackagesConfig
)

func DefaultConfig() Config {
	return domain.DefaultConfig()
}

func SeverityRank(sev string) int {
	return domain.SeverityRank(sev)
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

func Save(cfg Config) error {
	cfg.Packages.Pinned = domain.NormalizeList(cfg.Packages.Pinned)
	cfg.Packages.IgnoredManagers = domain.NormalizeList(cfg.Packages.IgnoredManagers)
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

func TogglePin(c *Config, pkgID string) (bool, error) {
	pkgID = strings.TrimSpace(pkgID)
	if pkgID == "" {
		return false, nil
	}
	isPinned := c.TogglePinValue(pkgID)
	err := Save(*c)
	return isPinned, err
}

// FileStore implements domain.ConfigRepository backed by config.toml.
type FileStore struct{}

func NewFileStore() *FileStore {
	return &FileStore{}
}

func (s *FileStore) Load() (Config, error) {
	return Load()
}

func (s *FileStore) Save(cfg Config) error {
	return Save(cfg)
}

func (s *FileStore) TogglePin(pkgID string) (bool, error) {
	cfg, err := Load()
	if err != nil {
		return false, err
	}
	return TogglePin(&cfg, pkgID)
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

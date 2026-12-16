package daemon

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/jankrloz/vanguard/internal/domain"
)

// State captures the persisted runtime and cached scan state of the Vanguard daemon.
type State struct {
	PID              int                `json:"pid"`
	Port             int                `json:"port"`
	Version          string             `json:"version,omitempty"`
	StartedAt        time.Time          `json:"started_at,omitempty"`
	LastScanAt       time.Time          `json:"last_scan_at,omitempty"`
	NextScanAt       time.Time          `json:"next_scan_at,omitempty"`
	LastError        string             `json:"last_error,omitempty"`
	LastResult       *domain.ScanResult `json:"last_result,omitempty"`
	NotifiedVulnKeys map[string]string  `json:"notified_vuln_keys,omitempty"`
	NotifiedOutdated map[string]string  `json:"notified_outdated,omitempty"`
}

// StatePath returns the path to daemon_state.json, honoring VANGUARD_STATE_DIR.
func StatePath() string {
	if dir := os.Getenv("VANGUARD_STATE_DIR"); dir != "" {
		return filepath.Join(dir, "daemon_state.json")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".local", "state", "vanguard", "daemon_state.json")
}

func ensureStateMaps(st *State) {
	if st.NotifiedVulnKeys == nil {
		st.NotifiedVulnKeys = make(map[string]string)
	}
	if st.NotifiedOutdated == nil {
		st.NotifiedOutdated = make(map[string]string)
	}
}

// LoadState reads daemon_state.json from disk, returning an empty initialized State if missing.
func LoadState() (*State, error) {
	path := StatePath()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			st := &State{}
			ensureStateMaps(st)
			return st, nil
		}
		return nil, err
	}

	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	ensureStateMaps(&st)
	return &st, nil
}

// SaveState atomically persists the daemon state to daemon_state.json.
func SaveState(st *State) error {
	if st == nil {
		st = &State{}
	}
	ensureStateMaps(st)

	path := StatePath()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, "daemon_state.*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}

	if err := tmp.Chmod(0600); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}

	return os.Rename(tmpPath, path)
}

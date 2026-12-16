package domain

import (
	"time"

	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

// LaunchdLabel is the macOS LaunchAgent service identifier.
const LaunchdLabel = "io.vanguard.daemon"

// State captures the persisted runtime and cached scan state of the Vanguard daemon.
type State struct {
	PID              int                      `json:"pid"`
	Port             int                      `json:"port"`
	Version          string                   `json:"version,omitempty"`
	StartedAt        time.Time                `json:"started_at,omitempty"`
	LastScanAt       time.Time                `json:"last_scan_at,omitempty"`
	NextScanAt       time.Time                `json:"next_scan_at,omitempty"`
	LastError        string                   `json:"last_error,omitempty"`
	LastResult       *shareddomain.ScanResult `json:"last_result,omitempty"`
	NotifiedVulnKeys map[string]string        `json:"notified_vuln_keys,omitempty"`
	NotifiedOutdated map[string]string        `json:"notified_outdated,omitempty"`
}

// EnsureMaps initializes notification tracking maps on st when nil.
func (st *State) EnsureMaps() {
	if st == nil {
		return
	}
	if st.NotifiedVulnKeys == nil {
		st.NotifiedVulnKeys = make(map[string]string)
	}
	if st.NotifiedOutdated == nil {
		st.NotifiedOutdated = make(map[string]string)
	}
}

// Status describes the combined LaunchAgent, HTTP API, and persisted daemon state.
type Status struct {
	Installed      bool       `json:"installed"`
	LaunchdLoaded  bool       `json:"launchd_loaded"`
	Running        bool       `json:"running"`
	Healthy        bool       `json:"healthy"`
	PID            int        `json:"pid,omitempty"`
	Port           int        `json:"port,omitempty"`
	Version        string     `json:"version,omitempty"`
	PlistPath      string     `json:"plist_path"`
	OutLogPath     string     `json:"out_log_path"`
	ErrLogPath     string     `json:"err_log_path"`
	StartedAt      *time.Time `json:"started_at,omitempty"`
	LastScanAt     *time.Time `json:"last_scan_at,omitempty"`
	NextScanAt     *time.Time `json:"next_scan_at,omitempty"`
	LastError      string     `json:"last_error,omitempty"`
	HasCachedScan  bool       `json:"has_cached_scan"`
	DaemonInterval string     `json:"daemon_interval,omitempty"`
}

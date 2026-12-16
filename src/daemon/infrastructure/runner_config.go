package infrastructure

import (
	"os"
	"strconv"
	"strings"
	"time"

	daemonapp "github.com/jankrloz/vanguard/src/daemon/application"
	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

// RunnerConfigFromConfig builds a RunnerConfig from persisted config.toml and launchd env overrides.
func RunnerConfigFromConfig(cfg shareddomain.Config, version string) daemonapp.RunnerConfig {
	intervalStr := strings.TrimSpace(os.Getenv("VANGUARD_DAEMON_INTERVAL"))
	if intervalStr == "" {
		intervalStr = cfg.Daemon.Interval
	}
	interval, err := time.ParseDuration(intervalStr)
	if err != nil || interval <= 0 {
		interval = time.Hour
	}

	port := cfg.Daemon.Port
	if envPort := strings.TrimSpace(os.Getenv("VANGUARD_DAEMON_PORT")); envPort != "" {
		if parsed, err := strconv.Atoi(envPort); err == nil && parsed > 0 {
			port = parsed
		}
	}
	if port <= 0 {
		port = 9099
	}

	return daemonapp.RunnerConfig{
		Version:          version,
		PID:              os.Getpid(),
		Port:             port,
		Interval:         interval,
		NotifyOnCVEs:     cfg.Daemon.NotifyOnCVEs,
		NotifyOnOutdated: cfg.Daemon.NotifyOnOutdated,
		StateStore:       NewFileStateStore(),
		Notifier:         SendDesktopNotification,
	}
}

package daemon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/jankrloz/vanguard/internal/config"
	"github.com/jankrloz/vanguard/internal/domain"
	"github.com/jankrloz/vanguard/internal/executor"
	"github.com/jankrloz/vanguard/internal/scanner"
	"github.com/jankrloz/vanguard/internal/server"
)

// Notifier dispatches a desktop notification.
type Notifier func(title, message string) error

// RunnerConfig configures the background daemon HTTP server and scan loop.
type RunnerConfig struct {
	Version          string
	Port             int
	Interval         time.Duration
	NotifyOnCVEs     bool
	NotifyOnOutdated bool
	Scanner          server.Scanner
	Executor         server.Executor
	StaticFS         fs.FS
	StaticDir        string
	DevMode          bool
	ViteDevURL       string
	Notifier         Notifier
	OnReady          func(addr string)
}

// RunnerConfigFromConfig builds a RunnerConfig from persisted config.toml and launchd env overrides.
func RunnerConfigFromConfig(cfg config.Config, version string) RunnerConfig {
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

	return RunnerConfig{
		Version:          version,
		Port:             port,
		Interval:         interval,
		NotifyOnCVEs:     cfg.Daemon.NotifyOnCVEs,
		NotifyOnOutdated: cfg.Daemon.NotifyOnOutdated,
	}
}

// SendDesktopNotification displays a native desktop notification on macOS or Linux.
func SendDesktopNotification(title, message string) error {
	switch runtime.GOOS {
	case "darwin":
		script := fmt.Sprintf(`display notification %s with title %s sound name "Ping"`, appleScriptString(message), appleScriptString(title))
		return exec.Command("osascript", "-e", script).Run()
	case "linux":
		return exec.Command("notify-send", title, message).Run()
	default:
		return nil
	}
}

func appleScriptString(s string) string {
	replacer := strings.NewReplacer(
		`\`, `\\`,
		`"`, `\"`,
		"\n", " ",
		"\r", " ",
	)
	return `"` + replacer.Replace(s) + `"`
}

// DiffAndRecordNotifications compares a scan result against previously notified keys,
// returning concise descriptions of newly discovered CVEs and newly outdated packages,
// and updating st.NotifiedVulnKeys / st.NotifiedOutdated in place.
func DiffAndRecordNotifications(st *State, res *domain.ScanResult, notifyCVEs, notifyOutdated bool) (cveAlerts []string, outdatedAlerts []string) {
	if st == nil {
		return nil, nil
	}
	ensureStateMaps(st)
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

func packageKey(p domain.Package) string {
	if p.ID != "" {
		return p.ID
	}
	return p.Manager + ":" + p.Name
}

func formatAlertSummary(prefix string, items []string) string {
	const maxItems = 3
	if len(items) <= maxItems {
		return fmt.Sprintf("%s: %s", prefix, strings.Join(items, ", "))
	}
	return fmt.Sprintf("%s: %s (+%d more)", prefix, strings.Join(items[:maxItems], ", "), len(items)-maxItems)
}

// Run starts the Vanguard background daemon HTTP server and periodic vulnerability scan loop,
// blocking until ctx is canceled and shutting down gracefully.
func Run(ctx context.Context, cfg RunnerConfig) error {
	if cfg.Port < 0 {
		return fmt.Errorf("invalid daemon port %d", cfg.Port)
	}
	if cfg.Interval <= 0 {
		cfg.Interval = time.Hour
	}
	if cfg.Version == "" {
		cfg.Version = "0.5.0"
	}
	if cfg.Scanner == nil {
		cfg.Scanner = scanner.New()
	}
	if cfg.Executor == nil {
		cfg.Executor = executor.New()
	}
	if cfg.Notifier == nil {
		cfg.Notifier = SendDesktopNotification
	}

	addr := fmt.Sprintf("127.0.0.1:%d", cfg.Port)
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}
	assignedPort := listener.Addr().(*net.TCPAddr).Port

	state, loadErr := LoadState()
	if loadErr != nil || state == nil {
		state = &State{}
		ensureStateMaps(state)
	}
	state.PID = os.Getpid()
	state.Port = assignedPort
	state.Version = cfg.Version
	state.StartedAt = time.Now().UTC()
	state.LastError = ""

	srv := server.New(server.Config{
		Version:    cfg.Version,
		DevMode:    cfg.DevMode,
		ViteDevURL: cfg.ViteDevURL,
		StaticFS:   cfg.StaticFS,
		StaticDir:  cfg.StaticDir,
		Scanner:    cfg.Scanner,
		Executor:   cfg.Executor,
	})

	if state.LastResult != nil {
		srv.SetCachedResult(state.LastResult, state.LastScanAt)
	}
	if state.NextScanAt.IsZero() {
		state.NextScanAt = time.Now().UTC()
	}
	srv.SetDaemonMeta(state.NextScanAt, cfg.Interval.String())
	_ = SaveState(state)

	httpServer := &http.Server{Handler: srv}
	serveErrCh := make(chan error, 1)
	go func() {
		if err := httpServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErrCh <- err
		}
		close(serveErrCh)
	}()

	if cfg.OnReady != nil {
		cfg.OnReady(listener.Addr().String())
	}

	performScan := func() {
		if ctx.Err() != nil {
			return
		}
		srv.BroadcastEvent(domain.UpgradeEvent{
			Type:    "log",
			Message: "Daemon background scan started",
			Status:  "running",
		})

		var (
			res *domain.ScanResult
			err error
		)
		if ss, ok := cfg.Scanner.(server.StreamingScanner); ok {
			res, err = ss.ScanWithEvents(ctx, srv.BroadcastEvent)
		} else {
			res, err = cfg.Scanner.Scan(ctx)
		}

		now := time.Now().UTC()
		next := now.Add(cfg.Interval)
		state.NextScanAt = next
		srv.SetDaemonMeta(next, cfg.Interval.String())

		if err != nil {
			if ctx.Err() != nil {
				return
			}
			state.LastError = err.Error()
			_ = SaveState(state)
			srv.BroadcastEvent(domain.UpgradeEvent{
				Type:    "log",
				Message: fmt.Sprintf("Daemon scan failed: %v", err),
				Status:  "failed",
			})
			return
		}

		state.LastScanAt = now
		state.LastError = ""
		state.LastResult = res
		srv.SetCachedResult(res, now)

		cveAlerts, outdatedAlerts := DiffAndRecordNotifications(state, res, cfg.NotifyOnCVEs, cfg.NotifyOnOutdated)
		_ = SaveState(state)

		if len(cveAlerts) > 0 {
			msg := formatAlertSummary(fmt.Sprintf("%d new CVE(s)", len(cveAlerts)), cveAlerts)
			_ = cfg.Notifier("Vanguard Security Alert", msg)
		}
		if len(outdatedAlerts) > 0 {
			msg := formatAlertSummary(fmt.Sprintf("%d package update(s)", len(outdatedAlerts)), outdatedAlerts)
			_ = cfg.Notifier("Vanguard Updates Available", msg)
		}

		srv.BroadcastEvent(domain.UpgradeEvent{
			Type:    "scan_complete",
			Message: fmt.Sprintf("Scan complete: %d outdated packages (%d CVEs)", res.Summary.TotalPackages, res.Summary.SecurityFixCount),
			Status:  "ok",
		})
	}

	performScan()

	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()

	var runErr error
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case err, ok := <-serveErrCh:
			if ok && err != nil {
				runErr = err
			}
			break loop
		case <-ticker.C:
			performScan()
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)

	state.PID = 0
	_ = SaveState(state)

	return runErr
}

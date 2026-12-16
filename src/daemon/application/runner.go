package application

import (
	"context"
	"fmt"
	"time"

	daemondomain "github.com/jankrloz/vanguard/src/daemon/domain"
	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

// RunnerConfig configures the background daemon HTTP server and periodic scan loop.
type RunnerConfig struct {
	Version          string
	PID              int
	Port             int
	Interval         time.Duration
	NotifyOnCVEs     bool
	NotifyOnOutdated bool
	Scanner          shareddomain.PackageScanner
	StateStore       daemondomain.StateRepository
	ServerControl    daemondomain.ServerControl
	HTTPServer       daemondomain.HTTPServerRunner
	Notifier         daemondomain.Notifier
	OnReady          func(addr string)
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
		return fmt.Errorf("daemon scanner not configured")
	}
	if cfg.HTTPServer == nil {
		return fmt.Errorf("daemon HTTP server runner not configured")
	}

	assignedPort, addr, serveErrCh, err := cfg.HTTPServer.Start(cfg.Port)
	if err != nil {
		return err
	}

	var state *daemondomain.State
	if cfg.StateStore != nil {
		loaded, loadErr := cfg.StateStore.Load()
		if loadErr == nil && loaded != nil {
			state = loaded
		}
	}
	if state == nil {
		state = &daemondomain.State{}
		state.EnsureMaps()
	}

	state.PID = cfg.PID
	state.Port = assignedPort
	state.Version = cfg.Version
	state.StartedAt = time.Now().UTC()
	state.LastError = ""

	if cfg.ServerControl != nil && state.LastResult != nil {
		cfg.ServerControl.SetCachedResult(state.LastResult, state.LastScanAt)
	}
	if state.NextScanAt.IsZero() {
		state.NextScanAt = time.Now().UTC()
	}
	if cfg.ServerControl != nil {
		cfg.ServerControl.SetDaemonMeta(state.NextScanAt, cfg.Interval.String())
	}
	if cfg.StateStore != nil {
		_ = cfg.StateStore.Save(state)
	}

	if cfg.OnReady != nil {
		cfg.OnReady(addr)
	}

	broadcast := func(ev shareddomain.UpgradeEvent) {
		if cfg.ServerControl != nil {
			cfg.ServerControl.BroadcastEvent(ev)
		}
	}

	performScan := func() {
		if ctx.Err() != nil {
			return
		}
		broadcast(shareddomain.UpgradeEvent{
			Type:    "log",
			Message: "Daemon background scan started",
			Status:  "running",
		})

		var (
			res *shareddomain.ScanResult
			err error
		)
		if ss, ok := cfg.Scanner.(shareddomain.StreamingPackageScanner); ok {
			res, err = ss.ScanWithEvents(ctx, broadcast)
		} else {
			res, err = cfg.Scanner.Scan(ctx)
		}

		now := time.Now().UTC()
		next := now.Add(cfg.Interval)
		state.NextScanAt = next
		if cfg.ServerControl != nil {
			cfg.ServerControl.SetDaemonMeta(next, cfg.Interval.String())
		}

		if err != nil {
			if ctx.Err() != nil {
				return
			}
			state.LastError = err.Error()
			if cfg.StateStore != nil {
				_ = cfg.StateStore.Save(state)
			}
			broadcast(shareddomain.UpgradeEvent{
				Type:    "log",
				Message: fmt.Sprintf("Daemon scan failed: %v", err),
				Status:  "failed",
			})
			return
		}

		state.LastScanAt = now
		state.LastError = ""
		state.LastResult = res
		if cfg.ServerControl != nil {
			cfg.ServerControl.SetCachedResult(res, now)
		}

		cveAlerts, outdatedAlerts := daemondomain.DiffAndRecordNotifications(state, res, cfg.NotifyOnCVEs, cfg.NotifyOnOutdated)
		if cfg.StateStore != nil {
			_ = cfg.StateStore.Save(state)
		}

		if cfg.Notifier != nil {
			if len(cveAlerts) > 0 {
				msg := daemondomain.FormatAlertSummary(fmt.Sprintf("%d new CVE(s)", len(cveAlerts)), cveAlerts)
				_ = cfg.Notifier("Vanguard Security Alert", msg)
			}
			if len(outdatedAlerts) > 0 {
				msg := daemondomain.FormatAlertSummary(fmt.Sprintf("%d package update(s)", len(outdatedAlerts)), outdatedAlerts)
				_ = cfg.Notifier("Vanguard Updates Available", msg)
			}
		}

		broadcast(shareddomain.UpgradeEvent{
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
	_ = cfg.HTTPServer.Shutdown(shutdownCtx)

	state.PID = 0
	if cfg.StateStore != nil {
		_ = cfg.StateStore.Save(state)
	}

	return runErr
}

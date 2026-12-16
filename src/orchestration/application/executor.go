package application

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	orchdomain "github.com/jankrloz/vanguard/src/orchestration/domain"
	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

// Executor coordinates package upgrades with fault isolation, deterministic ordering,
// audit history recording, and system maintenance commands.
type Executor struct {
	mu       sync.Mutex
	upgrader orchdomain.PackageUpgrader
	runner   orchdomain.SystemCommandRunner
	history  shareddomain.HistoryRepository
}

func NewExecutor(
	upgrader orchdomain.PackageUpgrader,
	runner orchdomain.SystemCommandRunner,
	history shareddomain.HistoryRepository,
) *Executor {
	return &Executor{
		upgrader: upgrader,
		runner:   runner,
		history:  history,
	}
}

func (e *Executor) recordHistory(entry shareddomain.HistoryEntry) {
	if e.history != nil {
		_ = e.history.Append(entry)
	}
}

// ExecuteUpgrades groups packages by manager in deterministic order, delegates upgrades
// to the tiered upgrader port, isolates faults per-package when batches fail, and records history.
func (e *Executor) ExecuteUpgrades(ctx context.Context, pkgs []shareddomain.Package, onEvent shareddomain.EventCallback) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	onEvent(shareddomain.UpgradeEvent{
		Type:    "start",
		Message: fmt.Sprintf("Starting upgrade for %d packages...", len(pkgs)),
	})

	byManager := make(map[string][]shareddomain.Package)
	for _, p := range pkgs {
		if !shareddomain.IsSafeIdentifier(p.Manager) || !shareddomain.IsSafeIdentifier(p.Name) {
			onEvent(shareddomain.UpgradeEvent{
				Type:    "error",
				Message: fmt.Sprintf("Rejected unsafe package identifier: %s:%s", p.Manager, p.Name),
			})
			continue
		}
		byManager[p.Manager] = append(byManager[p.Manager], p)
	}

	managers := orchdomain.OrderManagers(byManager)

	succeededPackages := 0
	failedPackages := 0

	for _, mgr := range managers {
		pkgList := byManager[mgr]
		select {
		case <-ctx.Done():
			onEvent(shareddomain.UpgradeEvent{
				Type:    "error",
				Message: "Upgrade canceled by user",
			})
			return ctx.Err()
		default:
		}

		names := make([]string, 0, len(pkgList))
		for _, p := range pkgList {
			names = append(names, p.Name)
		}

		onEvent(shareddomain.UpgradeEvent{
			Type:    "package_start",
			Package: mgr,
			Message: fmt.Sprintf("Upgrading [%s] packages: %s", mgr, strings.Join(names, ", ")),
		})

		err := e.upgrader.UpgradeBatch(ctx, mgr, names, onEvent)
		if err == nil {
			succeededPackages += len(pkgList)
			for _, p := range pkgList {
				onEvent(shareddomain.UpgradeEvent{
					Type:    "package_result",
					Package: p.ID,
					Status:  "ok",
				})
				e.recordHistory(shareddomain.HistoryEntry{
					Timestamp:   time.Now(),
					PackageID:   p.ID,
					Manager:     p.Manager,
					FromVersion: p.CurrentVersion,
					ToVersion:   p.LatestVersion,
					Status:      "ok",
				})
			}
			onEvent(shareddomain.UpgradeEvent{
				Type:    "package_done",
				Package: mgr,
				Status:  "ok",
				Message: fmt.Sprintf("[%s] successfully upgraded (%d/%d)", mgr, len(pkgList), len(pkgList)),
			})
			continue
		}

		if len(pkgList) > 1 && orchdomain.SupportsPerPackageIsolation(mgr) {
			mgrSucceeded := 0
			mgrFailed := 0
			var lastErr error
			for _, p := range pkgList {
				if ctx.Err() != nil {
					onEvent(shareddomain.UpgradeEvent{
						Type:    "error",
						Message: "Upgrade canceled by user",
					})
					return ctx.Err()
				}
				pkgErr := e.upgrader.UpgradeBatch(ctx, mgr, []string{p.Name}, onEvent)
				pkgStatus := "ok"
				errMsg := ""
				if pkgErr != nil {
					pkgStatus = "failed"
					errMsg = orchdomain.CapErrorMessage(pkgErr.Error(), orchdomain.MaxErrorMessageLen)
					mgrFailed++
					failedPackages++
					lastErr = pkgErr
				} else {
					mgrSucceeded++
					succeededPackages++
				}
				onEvent(shareddomain.UpgradeEvent{
					Type:    "package_result",
					Package: p.ID,
					Status:  pkgStatus,
					Message: errMsg,
				})
				e.recordHistory(shareddomain.HistoryEntry{
					Timestamp:   time.Now(),
					PackageID:   p.ID,
					Manager:     p.Manager,
					FromVersion: p.CurrentVersion,
					ToVersion:   p.LatestVersion,
					Status:      pkgStatus,
					Message:     errMsg,
				})
			}
			if mgrFailed == 0 {
				onEvent(shareddomain.UpgradeEvent{
					Type:    "package_done",
					Package: mgr,
					Status:  "ok",
					Message: fmt.Sprintf("[%s] successfully upgraded (%d/%d)", mgr, mgrSucceeded, len(pkgList)),
				})
			} else {
				onEvent(shareddomain.UpgradeEvent{
					Type:    "package_done",
					Package: mgr,
					Status:  "failed",
					Message: fmt.Sprintf("[%s] partial/failed (%d/%d upgraded): %v", mgr, mgrSucceeded, len(pkgList), lastErr),
				})
			}
			continue
		}

		failedPackages += len(pkgList)
		errMsg := orchdomain.CapErrorMessage(err.Error(), orchdomain.MaxErrorMessageLen)
		for _, p := range pkgList {
			onEvent(shareddomain.UpgradeEvent{
				Type:    "package_result",
				Package: p.ID,
				Status:  "failed",
				Message: errMsg,
			})
			e.recordHistory(shareddomain.HistoryEntry{
				Timestamp:   time.Now(),
				PackageID:   p.ID,
				Manager:     p.Manager,
				FromVersion: p.CurrentVersion,
				ToVersion:   p.LatestVersion,
				Status:      "failed",
				Message:     errMsg,
			})
		}
		onEvent(shareddomain.UpgradeEvent{
			Type:    "package_done",
			Package: mgr,
			Status:  "failed",
			Message: fmt.Sprintf("[%s] failed: %v", mgr, err),
		})
	}

	if failedPackages > 0 {
		msg := fmt.Sprintf("Upgrade completed with errors: %d succeeded, %d failed", succeededPackages, failedPackages)
		onEvent(shareddomain.UpgradeEvent{
			Type:    "error",
			Message: msg,
		})
		return fmt.Errorf("%d package(s) failed to upgrade", failedPackages)
	}

	onEvent(shareddomain.UpgradeEvent{
		Type:    "complete",
		Message: fmt.Sprintf("All %d requested package(s) upgraded successfully", succeededPackages),
	})

	return nil
}

// ExecuteTopgrade triggers a deep system sweep through Topgrade and records the outcome to history.
func (e *Executor) ExecuteTopgrade(ctx context.Context, args []string, onEvent shareddomain.EventCallback) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	onEvent(shareddomain.UpgradeEvent{
		Type:    "start",
		Message: "Starting Topgrade system-wide sweep...",
	})

	err := e.runner.RunTopgrade(ctx, args, onEvent)

	status := "ok"
	var errMsg string
	if err != nil {
		status = "failed"
		errMsg = orchdomain.CapErrorMessage(err.Error(), orchdomain.MaxErrorMessageLen)
		onEvent(shareddomain.UpgradeEvent{
			Type:    "package_done",
			Package: "topgrade",
			Status:  "failed",
			Message: fmt.Sprintf("Topgrade sweep failed: %v", err),
		})
	} else {
		onEvent(shareddomain.UpgradeEvent{
			Type:    "package_done",
			Package: "topgrade",
			Status:  "ok",
			Message: "Topgrade sweep successfully completed",
		})
	}

	e.recordHistory(shareddomain.HistoryEntry{
		Timestamp:   time.Now(),
		PackageID:   "system:topgrade",
		Manager:     "topgrade",
		FromVersion: "sweep",
		ToVersion:   "latest",
		Status:      status,
		Message:     errMsg,
	})

	if err != nil {
		onEvent(shareddomain.UpgradeEvent{
			Type:    "error",
			Message: fmt.Sprintf("Topgrade sweep failed: %s", errMsg),
		})
		return err
	}

	onEvent(shareddomain.UpgradeEvent{
		Type:    "complete",
		Message: "Topgrade sweep complete",
	})
	return nil
}

// ExecuteDoctor runs cross-manager diagnostic health checks via `mpm doctor`.
func (e *Executor) ExecuteDoctor(ctx context.Context, args []string, onEvent shareddomain.EventCallback) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.runner.RunDoctor(ctx, args, onEvent)
}

// ExecuteAudit runs macOS security posture checks via Raccoon (`rcc audit`).
func (e *Executor) ExecuteAudit(ctx context.Context, args []string, onEvent shareddomain.EventCallback) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.runner.RunAudit(ctx, args, onEvent)
}

// ExecuteClean runs unified system cleanup via MPM, Topgrade, and Mole.
func (e *Executor) ExecuteClean(ctx context.Context, args []string, onEvent shareddomain.EventCallback) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.runner.RunClean(ctx, args, onEvent)
}

// ExecuteSnapshot dumps cross-manager package inventory via `mpm dump`.
func (e *Executor) ExecuteSnapshot(ctx context.Context, args []string, onEvent shareddomain.EventCallback) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.runner.RunSnapshot(ctx, args, onEvent)
}

// ExecuteRestore restores cross-manager packages from a manifest via `mpm restore`.
func (e *Executor) ExecuteRestore(ctx context.Context, args []string, onEvent shareddomain.EventCallback) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.runner.RunRestore(ctx, args, onEvent)
}

// ExecuteSBOM exports cross-manager package inventory to an SBOM via `mpm sbom`.
func (e *Executor) ExecuteSBOM(ctx context.Context, args []string, onEvent shareddomain.EventCallback) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.runner.RunSBOM(ctx, args, onEvent)
}

// ExecuteManagers lists all package managers detected by MPM.
func (e *Executor) ExecuteManagers(ctx context.Context, onEvent shareddomain.EventCallback) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.runner.RunManagers(ctx, onEvent)
}

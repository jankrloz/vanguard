package adapters

import (
	"context"
	"fmt"
	"os/exec"

	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

// SystemCommandsAdapter executes Topgrade, MPM, Mole, and Raccoon system commands.
type SystemCommandsAdapter struct{}

func NewSystemCommandsAdapter() *SystemCommandsAdapter {
	return &SystemCommandsAdapter{}
}

func (a *SystemCommandsAdapter) RunTopgrade(ctx context.Context, args []string, onEvent shareddomain.EventCallback) error {
	topgradePath, err := exec.LookPath("topgrade")
	if err != nil {
		onEvent(shareddomain.UpgradeEvent{
			Type:    "error",
			Message: "topgrade executable not found in PATH",
		})
		return fmt.Errorf("topgrade not installed: %w", err)
	}

	cmdArgs := []string{"--yes"}
	if len(args) > 0 {
		cmdArgs = args
	}
	cmd := exec.CommandContext(ctx, topgradePath, cmdArgs...)
	onEvent(shareddomain.UpgradeEvent{
		Type:    "log",
		Message: formatCommand(cmd),
	})
	return runStreamingCommand(cmd, onEvent)
}

func (a *SystemCommandsAdapter) RunDoctor(ctx context.Context, args []string, onEvent shareddomain.EventCallback) error {
	onEvent(shareddomain.UpgradeEvent{
		Type:    "start",
		Message: "Running cross-manager diagnostics via MPM doctor...",
	})

	mpmPath, err := exec.LookPath("mpm")
	if err != nil {
		onEvent(shareddomain.UpgradeEvent{
			Type:    "error",
			Message: "mpm executable not found in PATH",
		})
		return fmt.Errorf("mpm not installed: %w", err)
	}

	cmdArgs := []string{"--accessible", "--no-color", "doctor"}
	if len(args) > 0 {
		cmdArgs = append(cmdArgs, args...)
	}
	cmd := exec.CommandContext(ctx, mpmPath, cmdArgs...)
	onEvent(shareddomain.UpgradeEvent{
		Type:    "log",
		Message: formatCommand(cmd),
	})
	err = runStreamingCommand(cmd, onEvent)

	onEvent(shareddomain.UpgradeEvent{
		Type:    "complete",
		Message: "Doctor diagnostics completed",
	})
	return err
}

func (a *SystemCommandsAdapter) RunAudit(ctx context.Context, args []string, onEvent shareddomain.EventCallback) error {
	onEvent(shareddomain.UpgradeEvent{
		Type:    "start",
		Message: "Running macOS security posture audit via Raccoon...",
	})

	rccPath, err := exec.LookPath("rcc")
	if err != nil {
		onEvent(shareddomain.UpgradeEvent{
			Type:    "error",
			Message: "rcc (Raccoon) executable not found in PATH",
		})
		return fmt.Errorf("rcc not installed: %w", err)
	}

	cmdArgs := []string{"audit"}
	if len(args) > 0 {
		cmdArgs = append(cmdArgs, args...)
	}
	cmd := exec.CommandContext(ctx, rccPath, cmdArgs...)
	onEvent(shareddomain.UpgradeEvent{
		Type:    "log",
		Message: formatCommand(cmd),
	})
	err = runStreamingCommand(cmd, onEvent)

	onEvent(shareddomain.UpgradeEvent{
		Type:    "complete",
		Message: "Security posture audit completed",
	})
	return err
}

func (a *SystemCommandsAdapter) RunClean(ctx context.Context, args []string, onEvent shareddomain.EventCallback) error {
	onEvent(shareddomain.UpgradeEvent{
		Type:    "start",
		Message: "Starting unified system cleanup (MPM → Topgrade → Mole)...",
	})

	if mpmPath, err := exec.LookPath("mpm"); err == nil {
		cleanArgs := []string{"--accessible", "--no-color", "cleanup"}
		if len(args) > 0 {
			cleanArgs = append(cleanArgs, args...)
		}
		cmd := exec.CommandContext(ctx, mpmPath, cleanArgs...)
		onEvent(shareddomain.UpgradeEvent{
			Type:    "log",
			Message: formatCommand(cmd),
		})
		_ = runStreamingCommand(cmd, onEvent)
	}

	if tgPath, err := exec.LookPath("topgrade"); err == nil {
		cmd := exec.CommandContext(ctx, tgPath, "--cleanup", "-y")
		onEvent(shareddomain.UpgradeEvent{
			Type:    "log",
			Message: formatCommand(cmd),
		})
		_ = runStreamingCommand(cmd, onEvent)
	}

	if moPath, err := exec.LookPath("mo"); err == nil {
		for _, sub := range []string{"clean", "optimize"} {
			cmd := exec.CommandContext(ctx, moPath, sub)
			onEvent(shareddomain.UpgradeEvent{
				Type:    "log",
				Message: formatCommand(cmd),
			})
			_ = runStreamingCommand(cmd, onEvent)
		}
	}

	onEvent(shareddomain.UpgradeEvent{
		Type:    "complete",
		Message: "Cleanup complete",
	})
	return nil
}

func (a *SystemCommandsAdapter) RunSnapshot(ctx context.Context, args []string, onEvent shareddomain.EventCallback) error {
	mpmPath, err := exec.LookPath("mpm")
	if err != nil {
		return fmt.Errorf("mpm not installed: %w", err)
	}
	cmdArgs := append([]string{"dump"}, args...)
	cmd := exec.CommandContext(ctx, mpmPath, cmdArgs...)
	onEvent(shareddomain.UpgradeEvent{
		Type:    "log",
		Message: formatCommand(cmd),
	})
	return runStreamingCommand(cmd, onEvent)
}

func (a *SystemCommandsAdapter) RunRestore(ctx context.Context, args []string, onEvent shareddomain.EventCallback) error {
	mpmPath, err := exec.LookPath("mpm")
	if err != nil {
		return fmt.Errorf("mpm not installed: %w", err)
	}
	cmdArgs := append([]string{"restore"}, args...)
	cmd := exec.CommandContext(ctx, mpmPath, cmdArgs...)
	onEvent(shareddomain.UpgradeEvent{
		Type:    "log",
		Message: formatCommand(cmd),
	})
	return runStreamingCommand(cmd, onEvent)
}

func (a *SystemCommandsAdapter) RunSBOM(ctx context.Context, args []string, onEvent shareddomain.EventCallback) error {
	mpmPath, err := exec.LookPath("mpm")
	if err != nil {
		return fmt.Errorf("mpm not installed: %w", err)
	}
	cmdArgs := append([]string{"sbom"}, args...)
	cmd := exec.CommandContext(ctx, mpmPath, cmdArgs...)
	onEvent(shareddomain.UpgradeEvent{
		Type:    "log",
		Message: formatCommand(cmd),
	})
	return runStreamingCommand(cmd, onEvent)
}

func (a *SystemCommandsAdapter) RunManagers(ctx context.Context, onEvent shareddomain.EventCallback) error {
	mpmPath, err := exec.LookPath("mpm")
	if err != nil {
		return fmt.Errorf("mpm not installed: %w", err)
	}
	cmd := exec.CommandContext(ctx, mpmPath, "--accessible", "--no-color", "managers")
	onEvent(shareddomain.UpgradeEvent{
		Type:    "log",
		Message: formatCommand(cmd),
	})
	return runStreamingCommand(cmd, onEvent)
}

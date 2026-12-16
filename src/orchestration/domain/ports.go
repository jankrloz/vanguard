package domain

import (
	"context"

	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

// PackageUpgrader executes an upgrade batch for a single package manager.
type PackageUpgrader interface {
	UpgradeBatch(ctx context.Context, manager string, names []string, onEvent shareddomain.EventCallback) error
}

// SystemCommandRunner runs cross-manager maintenance, audit, snapshot, and diagnostic CLIs.
type SystemCommandRunner interface {
	RunTopgrade(ctx context.Context, args []string, onEvent shareddomain.EventCallback) error
	RunDoctor(ctx context.Context, args []string, onEvent shareddomain.EventCallback) error
	RunAudit(ctx context.Context, args []string, onEvent shareddomain.EventCallback) error
	RunClean(ctx context.Context, args []string, onEvent shareddomain.EventCallback) error
	RunSnapshot(ctx context.Context, args []string, onEvent shareddomain.EventCallback) error
	RunRestore(ctx context.Context, args []string, onEvent shareddomain.EventCallback) error
	RunSBOM(ctx context.Context, args []string, onEvent shareddomain.EventCallback) error
	RunManagers(ctx context.Context, onEvent shareddomain.EventCallback) error
}

package domain

import "context"

// EventCallback receives live scan or upgrade progress events.
type EventCallback func(event UpgradeEvent)

// VulnerabilityEnricher annotates discovered packages with CVE/advisory intelligence.
type VulnerabilityEnricher interface {
	EnrichPackages(ctx context.Context, pkgs []Package) []Package
}

// PackageScanner discovers outdated packages and computes security policy summaries.
type PackageScanner interface {
	Scan(ctx context.Context) (*ScanResult, error)
}

// StreamingPackageScanner is an optional PackageScanner extension that streams live logs.
type StreamingPackageScanner interface {
	PackageScanner
	ScanWithEvents(ctx context.Context, onEvent EventCallback) (*ScanResult, error)
}

// UpgradeExecutor executes upgrades and system maintenance operations.
type UpgradeExecutor interface {
	ExecuteUpgrades(ctx context.Context, pkgs []Package, onEvent EventCallback) error
	ExecuteClean(ctx context.Context, args []string, onEvent EventCallback) error
	ExecuteTopgrade(ctx context.Context, args []string, onEvent EventCallback) error
	ExecuteDoctor(ctx context.Context, args []string, onEvent EventCallback) error
	ExecuteAudit(ctx context.Context, args []string, onEvent EventCallback) error
}

// HistoryRepository persists and reads package upgrade audit records.
type HistoryRepository interface {
	Append(entry HistoryEntry) error
	ReadRecent(limit int) ([]HistoryEntry, error)
}

// ConfigRepository loads and persists Vanguard user configuration.
type ConfigRepository interface {
	Load() (Config, error)
	Save(cfg Config) error
	TogglePin(pkgID string) (bool, error)
}

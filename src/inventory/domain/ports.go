package domain

import (
	"context"

	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

// PackageSource discovers outdated packages from a single tier or ecosystem adapter.
type PackageSource interface {
	Name() string
	Scan(ctx context.Context, ignoredManagers []string, onEvent shareddomain.EventCallback) ([]shareddomain.Package, error)
}

// DescriptionEnricher hydrates human-readable descriptions on discovered packages.
type DescriptionEnricher interface {
	EnrichDescriptions(ctx context.Context, packages []shareddomain.Package)
}

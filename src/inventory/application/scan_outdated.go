package application

import (
	"context"
	"fmt"
	"sync"

	invdomain "github.com/jankrloz/vanguard/src/inventory/domain"
	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

// Scanner orchestrates parallel package discovery across tiers, applies config pins,
// enriches with vulnerability intelligence and descriptions, and enforces security policy.
type Scanner struct {
	configRepo     shareddomain.ConfigRepository
	mpmSource      invdomain.PackageSource
	topgradeSource invdomain.PackageSource
	moleSource     invdomain.PackageSource
	skillsSource   invdomain.PackageSource
	apmSource      invdomain.PackageSource
	vulnEnricher   shareddomain.VulnerabilityEnricher
	descEnricher   invdomain.DescriptionEnricher
}

func NewScanner(
	configRepo shareddomain.ConfigRepository,
	mpmSource invdomain.PackageSource,
	topgradeSource invdomain.PackageSource,
	moleSource invdomain.PackageSource,
	skillsSource invdomain.PackageSource,
	apmSource invdomain.PackageSource,
	vulnEnricher shareddomain.VulnerabilityEnricher,
	descEnricher invdomain.DescriptionEnricher,
) *Scanner {
	return &Scanner{
		configRepo:     configRepo,
		mpmSource:      mpmSource,
		topgradeSource: topgradeSource,
		moleSource:     moleSource,
		skillsSource:   skillsSource,
		apmSource:      apmSource,
		vulnEnricher:   vulnEnricher,
		descEnricher:   descEnricher,
	}
}

// Scan syncs upstream package indexes and discovers outdated packages across all 4 tiers.
func (s *Scanner) Scan(ctx context.Context) (*shareddomain.ScanResult, error) {
	return s.ScanWithEvents(ctx, nil)
}

// ScanWithEvents runs the 4-tier sync and scan pipeline while optionally streaming shell command
// invocations and output lines to onEvent for live UI/CLI telemetry.
func (s *Scanner) ScanWithEvents(ctx context.Context, onEvent shareddomain.EventCallback) (*shareddomain.ScanResult, error) {
	cfg := shareddomain.DefaultConfig()
	if s.configRepo != nil {
		if loaded, err := s.configRepo.Load(); err == nil {
			cfg = loaded
		}
	}

	var safeOnEvent shareddomain.EventCallback
	if onEvent != nil {
		var eventMu sync.Mutex
		safeOnEvent = func(ev shareddomain.UpgradeEvent) {
			eventMu.Lock()
			defer eventMu.Unlock()
			onEvent(ev)
		}
	}

	if safeOnEvent != nil {
		safeOnEvent(shareddomain.UpgradeEvent{
			Type:    "log",
			Package: "scan",
			Message: "▶ Syncing package indexes & scanning (MPM ‖ Topgrade ‖ Mole ‖ Custom)...",
		})
	}

	var (
		wg           sync.WaitGroup
		mpmPkgs      []shareddomain.Package
		mpmErr       error
		topgradePkgs []shareddomain.Package
		molePkgs     []shareddomain.Package
		skillsPkgs   []shareddomain.Package
		apmPkgs      []shareddomain.Package
	)

	wg.Add(5)
	go func() {
		defer wg.Done()
		if s.mpmSource != nil {
			mpmPkgs, mpmErr = s.mpmSource.Scan(ctx, cfg.Packages.IgnoredManagers, safeOnEvent)
		}
	}()
	go func() {
		defer wg.Done()
		if s.topgradeSource != nil {
			topgradePkgs, _ = s.topgradeSource.Scan(ctx, cfg.Packages.IgnoredManagers, safeOnEvent)
		}
	}()
	go func() {
		defer wg.Done()
		if s.moleSource != nil {
			molePkgs, _ = s.moleSource.Scan(ctx, cfg.Packages.IgnoredManagers, safeOnEvent)
		}
	}()
	go func() {
		defer wg.Done()
		if s.skillsSource != nil {
			skillsPkgs, _ = s.skillsSource.Scan(ctx, cfg.Packages.IgnoredManagers, safeOnEvent)
		}
	}()
	go func() {
		defer wg.Done()
		if s.apmSource != nil {
			apmPkgs, _ = s.apmSource.Scan(ctx, cfg.Packages.IgnoredManagers, safeOnEvent)
		}
	}()
	wg.Wait()

	if mpmErr != nil {
		return nil, fmt.Errorf("mpm scan failed: %w", mpmErr)
	}

	// Deterministic merge/dedup order: MPM -> Topgrade -> Mole -> Skills -> APM
	packages := invdomain.MergePackages(mpmPkgs, topgradePkgs, molePkgs, skillsPkgs, apmPkgs)

	// Apply persistent config pins before security enrichment
	for i := range packages {
		if cfg.IsPinned(packages[i].ID) || cfg.IsPinned(packages[i].Name) {
			packages[i].Pinned = true
			packages[i].Selected = false
		}
	}

	// Enrich with vulnerability intelligence
	if s.vulnEnricher != nil {
		packages = s.vulnEnricher.EnrichPackages(ctx, packages)
	}

	// Enrich package descriptions
	if s.descEnricher != nil {
		s.descEnricher.EnrichDescriptions(ctx, packages)
	}

	// Enforce security policy (MinSeverity, AutoSelectCVE, Pinned) & compute summary
	summary := invdomain.ApplySecurityPolicy(packages, cfg)

	// Sort: Critical/CVEs first, then Safe, then Major
	invdomain.SortPackages(packages)

	return &shareddomain.ScanResult{
		Packages: packages,
		Summary:  summary,
	}, nil
}

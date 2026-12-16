package adapters

import (
	"context"
	"os/exec"
	"time"

	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

// MoleAdapter checks Mole (Tier 3) when installed standalone (not managed by Homebrew).
type MoleAdapter struct{}

func NewMoleAdapter() *MoleAdapter {
	return &MoleAdapter{}
}

func (a *MoleAdapter) Name() string {
	return "mole"
}

func (a *MoleAdapter) Scan(ctx context.Context, ignoredManagers []string, onEvent shareddomain.EventCallback) ([]shareddomain.Package, error) {
	if isManagerIgnored("mole", ignoredManagers) {
		return nil, nil
	}
	if _, err := exec.LookPath("mo"); err != nil {
		return nil, nil
	}
	// If installed via Homebrew and brew didn't report it outdated, Mole is already up to date.
	if _, err := exec.LookPath("brew"); err == nil {
		subCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := exec.CommandContext(subCtx, "brew", "list", "--formula", "mole").Run()
		cancel()
		if err == nil {
			return nil, nil
		}
	}

	ver := probeToolVersion("mo", "--version")
	return []shareddomain.Package{
		{
			ID:             "mole:mole",
			Name:           "mole",
			Manager:        "mole",
			CurrentVersion: ver,
			LatestVersion:  "latest",
			ChangeType:     shareddomain.ChangeMinor,
			Safe:           true,
			Selected:       true,
			Description:    "Mole macOS cleaner and optimizer self-update",
			SourceURL:      "https://mole.fit",
		},
	}, nil
}

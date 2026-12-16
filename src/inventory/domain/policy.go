package domain

import (
	"sort"
	"strings"

	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

// PackageRank computes the display sort priority of a package:
// vulnerabilities (CRITICAL < HIGH < MEDIUM < LOW), then safe updates, then major updates.
func PackageRank(p shareddomain.Package) int {
	if p.HasVulnerability {
		switch strings.ToUpper(p.MaxSeverity) {
		case "CRITICAL":
			return 0
		case "HIGH":
			return 1
		case "MODERATE", "MEDIUM":
			return 2
		default:
			return 3
		}
	}
	if p.Safe {
		return 10
	}
	if p.ChangeType == shareddomain.ChangeMajor {
		return 20
	}
	return 30
}

// SortPackages orders packages stably by vulnerability priority, safety, and name.
func SortPackages(packages []shareddomain.Package) {
	sort.SliceStable(packages, func(i, j int) bool {
		rI, rJ := PackageRank(packages[i]), PackageRank(packages[j])
		if rI != rJ {
			return rI < rJ
		}
		return packages[i].Name < packages[j].Name
	})
}

// DeriveSourceURL maps package manager and package identifier to authoritative registry or repo URL.
func DeriveSourceURL(manager, name string) string {
	m := strings.ToLower(manager)
	switch m {
	case "brew", "homebrew":
		return "https://formulae.brew.sh/formula/" + name
	case "cask":
		return "https://formulae.brew.sh/cask/" + name
	case "npm", "pnpm", "yarn", "bun":
		return "https://www.npmjs.com/package/" + name
	case "pip", "pipx", "pypi", "uv", "uvx", "poetry", "pdm":
		return "https://pypi.org/project/" + name
	case "gcloud":
		return "https://cloud.google.com/sdk/docs/components"
	case "cargo", "rust":
		return "https://crates.io/crates/" + name
	case "gem", "bundler", "ruby":
		return "https://rubygems.org/gems/" + name
	case "go":
		return "https://pkg.go.dev/" + name
	case "cpan":
		return "https://metacpan.org/pod/" + name
	case "skills", "github_cli_skills":
		return "https://skills.sh"
	case "mole":
		return "https://mole.fit"
	case "topgrade":
		return "https://github.com/topgrade-rs/topgrade"
	case "apm":
		return "https://github.com/microsoft/apm"
	case "claude_code", "claude_code_plugins", "claude-code-plugins":
		return "https://claude.ai/code"
	case "antigravity_cli", "antigravity", "antigravity_ide", "antigravity-cli-plugins":
		return "https://antigravity.google"
	case "cursor", "cursor_agent":
		return "https://cursor.com"
	case "codex":
		return "https://github.com/openai/codex"
	case "hermes_agent":
		return "https://hermes-agent.nousresearch.com"
	case "opencode":
		return "https://opencode.ai"
	case "pi":
		return "https://github.com/badlogic/pi-mono"
	case "vite_plus":
		return "https://viteplus.dev"
	case "tailscale":
		return "https://tailscale.com"
	case "vscode":
		return "https://marketplace.visualstudio.com/items?itemName=" + name
	case "gh-ext", "github_cli_extensions":
		return "https://cli.github.com"
	case "composer", "php":
		return "https://packagist.org/packages/" + name
	case "nuget", "dotnet":
		return "https://www.nuget.org/packages/" + name
	case "pub", "flutter", "dart":
		return "https://pub.dev/packages/" + name
	case "hex", "mix":
		return "https://hex.pm/packages/" + name
	default:
		return ""
	}
}

// MergePackages merges and deduplicates packages across tiers in deterministic order:
// MPM -> Topgrade -> Mole (unless already covered by brew/cask) -> Skills -> APM.
func MergePackages(mpmPkgs, topgradePkgs, molePkgs, skillsPkgs, apmPkgs []shareddomain.Package) []shareddomain.Package {
	packages := make([]shareddomain.Package, 0, len(mpmPkgs)+len(topgradePkgs)+len(molePkgs)+len(skillsPkgs)+len(apmPkgs))
	seen := make(map[string]bool, len(mpmPkgs))
	appendUnique := func(extra []shareddomain.Package) {
		for _, p := range extra {
			if !seen[p.ID] {
				seen[p.ID] = true
				packages = append(packages, p)
			}
		}
	}

	appendUnique(mpmPkgs)
	appendUnique(topgradePkgs)

	hasBrewMole := false
	for _, p := range packages {
		if strings.EqualFold(p.Name, "mole") && (p.Manager == "brew" || p.Manager == "cask") {
			hasBrewMole = true
			break
		}
	}
	if !hasBrewMole {
		appendUnique(molePkgs)
	}

	appendUnique(skillsPkgs)
	appendUnique(apmPkgs)
	return packages
}

func policySeverityRank(sev string) int {
	r := shareddomain.SeverityRank(sev)
	if r >= 4 {
		return 3
	}
	return r
}

func meetsPolicyMinSeverity(sev, minSev string) bool {
	return policySeverityRank(sev) <= policySeverityRank(shareddomain.NormalizeSeverityOrDefault(minSev))
}

// ApplySecurityPolicy enforces config pins, AutoSelectCVE, and MinSeverity on enriched packages
// without stripping attached Vulnerabilities, and returns the resulting ScanSummary.
func ApplySecurityPolicy(packages []shareddomain.Package, cfg shareddomain.Config) shareddomain.ScanSummary {
	safeCount := 0
	majorCount := 0
	pinnedCount := 0
	securityFixCount := 0
	criticalCount := 0
	highCount := 0
	mediumCount := 0
	lowCount := 0

	minSev := shareddomain.NormalizeSeverityOrDefault(cfg.Security.MinSeverity)

	for i := range packages {
		p := &packages[i]
		if cfg.IsPinned(p.ID) || cfg.IsPinned(p.Name) {
			p.Pinned = true
		}

		meetsSev := p.HasVulnerability && meetsPolicyMinSeverity(p.MaxSeverity, minSev)

		if p.Pinned {
			p.Selected = false
			pinnedCount++
		} else {
			p.Selected = p.Safe || (cfg.Security.AutoSelectCVE && meetsSev)
		}

		if p.Safe {
			safeCount++
		}
		if p.ChangeType == shareddomain.ChangeMajor {
			majorCount++
		}
		if meetsSev {
			securityFixCount++
			switch strings.ToUpper(strings.TrimSpace(p.MaxSeverity)) {
			case "CRITICAL":
				criticalCount++
			case "HIGH":
				highCount++
			case "MEDIUM", "MODERATE":
				mediumCount++
			default:
				lowCount++
			}
		}
	}

	return shareddomain.ScanSummary{
		TotalPackages:    len(packages),
		SafeCount:        safeCount,
		MajorCount:       majorCount,
		PinnedCount:      pinnedCount,
		SecurityFixCount: securityFixCount,
		CriticalCount:    criticalCount,
		HighCount:        highCount,
		MediumCount:      mediumCount,
		LowCount:         lowCount,
	}
}

package scanner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jankrloz/vanguard/internal/config"
	"github.com/jankrloz/vanguard/internal/domain"
	"github.com/jankrloz/vanguard/internal/security"
)

func packageRank(p domain.Package) int {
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
	if p.ChangeType == domain.ChangeMajor {
		return 20
	}
	return 30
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

type Scanner struct{}

func New() *Scanner {
	return &Scanner{}
}

// Scan syncs upstream package indexes and discovers outdated packages across all 4 tiers.
func (s *Scanner) Scan(ctx context.Context) (*domain.ScanResult, error) {
	return s.ScanWithEvents(ctx, nil)
}

// ScanWithEvents runs the 4-tier sync and scan pipeline while optionally streaming shell command
// invocations and output lines to onEvent for live UI/CLI telemetry.
func (s *Scanner) ScanWithEvents(ctx context.Context, onEvent func(domain.UpgradeEvent)) (*domain.ScanResult, error) {
	cfg, _ := config.Load()

	emitScanLog(onEvent, "▶ Syncing package indexes & scanning (MPM → Topgrade → Mole → Custom)...")

	// 0. Best-effort index sync so outdated checks are fresh
	syncPackageManagers(ctx, cfg.Packages.IgnoredManagers, onEvent)

	// 1. Tier 1: Discover outdated packages via mpm
	packages, err := s.scanMPM(ctx, cfg.Packages.IgnoredManagers, onEvent)
	if err != nil {
		return nil, fmt.Errorf("mpm scan failed: %w", err)
	}

	seen := make(map[string]bool, len(packages))
	for _, p := range packages {
		seen[p.ID] = true
	}
	appendUnique := func(extra []domain.Package) {
		for _, p := range extra {
			if !seen[p.ID] {
				seen[p.ID] = true
				packages = append(packages, p)
			}
		}
	}

	// 2. Tier 2: Topgrade-exclusive ecosystems & self-updates
	appendUnique(scanTopgrade(ctx, cfg.Packages.IgnoredManagers, onEvent))

	// 3. Tier 3: Mole standalone self-update
	appendUnique(scanMole(ctx, packages, cfg.Packages.IgnoredManagers, onEvent))

	// 4. Tier 4: Custom probes (`skills check`, `apm outdated`)
	appendUnique(scanCustom(ctx, cfg.Packages.IgnoredManagers, onEvent))

	// 2. Apply persistent config pins
	for i := range packages {
		if cfg.IsPinned(packages[i].ID) || cfg.IsPinned(packages[i].Name) {
			packages[i].Pinned = true
			packages[i].Selected = false
		}
	}

	// 3. Enrich with OSV.dev vulnerability intelligence
	advisor := security.NewAdvisor()
	packages = advisor.EnrichPackages(ctx, packages)

	// 4. Enrich package descriptions
	enrichDescriptions(ctx, packages)

	safeCount := 0
	majorCount := 0
	pinnedCount := 0
	securityFixCount := 0
	criticalCount := 0
	highCount := 0
	mediumCount := 0
	lowCount := 0

	// 4. Calculate summaries
	for _, p := range packages {
		if p.Pinned {
			pinnedCount++
		}
		if p.Safe {
			safeCount++
		}
		if p.ChangeType == domain.ChangeMajor {
			majorCount++
		}
		if p.HasVulnerability {
			securityFixCount++
			switch strings.ToUpper(p.MaxSeverity) {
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

	// 5. Sort: Critical/CVEs first, then Safe, then Major
	sort.SliceStable(packages, func(i, j int) bool {
		rI, rJ := packageRank(packages[i]), packageRank(packages[j])
		if rI != rJ {
			return rI < rJ
		}
		return packages[i].Name < packages[j].Name
	})

	return &domain.ScanResult{
		Packages: packages,
		Summary: domain.ScanSummary{
			TotalPackages:    len(packages),
			SafeCount:        safeCount,
			MajorCount:       majorCount,
			PinnedCount:      pinnedCount,
			SecurityFixCount: securityFixCount,
			CriticalCount:    criticalCount,
			HighCount:        highCount,
			MediumCount:      mediumCount,
			LowCount:         lowCount,
		},
	}, nil
}

func isSafeArg(s string) bool {
	if s == "" || strings.HasPrefix(s, "-") {
		return false
	}
	return !strings.ContainsAny(s, "\x00\r\n\t;&|`$")
}

// isMacOSSystemGem returns true when on macOS and the only `gem` in PATH is Apple's
// deprecated, SIP-protected system Ruby 2.6 (/usr/bin/gem), whose default gems live
// in /System/Library/Frameworks/Ruby.framework and cannot install modern Ruby >= 3.0 gems.
func isMacOSSystemGem() bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	gemPath, err := exec.LookPath("gem")
	if err != nil {
		return false
	}
	return gemPath == "/usr/bin/gem"
}

func (s *Scanner) scanMPM(ctx context.Context, ignoredManagers []string, onEvent func(domain.UpgradeEvent)) ([]domain.Package, error) {
	scanCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()

	args := []string{
		"--accessible", "--no-color",
	}

	// Add ignore flags
	hasCPAN := false
	hasGem := false
	hasUV := false
	for _, ign := range ignoredManagers {
		if !isSafeArg(ign) {
			continue
		}
		args = append(args, "--no-"+ign)
		if strings.EqualFold(ign, "cpan") {
			hasCPAN = true
		}
		if strings.EqualFold(ign, "gem") {
			hasGem = true
		}
		if strings.EqualFold(ign, "uv") {
			hasUV = true
		}
	}

	// Exclude macOS system Perl CPAN dual-lived core packages (2,140 modules) by default
	if !hasCPAN {
		args = append(args, "--no-cpan")
	}

	// Exclude macOS SIP-protected system Ruby 2.6 (/usr/bin/gem) unless user Ruby is active
	if !hasGem && isMacOSSystemGem() {
		args = append(args, "--no-gem")
	}

	// Exclude mpm's virtualenv-only `uv` pip plugin when no VIRTUAL_ENV is active
	// (global uv tools are managed via `uvx`; outside a venv `uv pip` inspects uv's
	// read-only ~/.local/share/uv/python interpreter which uv forbids modifying).
	if !hasUV && os.Getenv("VIRTUAL_ENV") == "" {
		args = append(args, "--no-uv")
	}

	args = append(args, "outdated", "--columns", "manager_id,package_id,installed_version,latest_version")

	out, err := runLoggedCommand(scanCtx, onEvent, "mpm", args...)
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("mpm outdated failed: %w", err)
	}

	return ParseMPMOutput(bytes.NewReader(out)), nil
}

// ParseMPMOutput parses tabular output from `mpm --accessible --no-color outdated`.
func ParseMPMOutput(r io.Reader) []domain.Package {
	var packages []domain.Package
	scanner := bufio.NewScanner(r)

	inTable := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "warning:") || strings.HasPrefix(line, "error:") {
			continue
		}

		if strings.HasPrefix(line, "Manager") && strings.Contains(line, "Package ID") {
			inTable = true
			continue
		}

		if strings.Contains(line, "packages total") {
			break
		}

		if !inTable {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) >= 4 {
			mgr := fields[0]
			pkgID := fields[1]
			installed := fields[2]
			latest := fields[3]

			if strings.EqualFold(mgr, "uvx") && isGitOrPathUVXTool(pkgID) {
				continue
			}

			changeType, safe := domain.ClassifyChange(installed, latest)
			pkg := domain.Package{
				ID:             fmt.Sprintf("%s:%s", mgr, pkgID),
				Name:           pkgID,
				Manager:        mgr,
				CurrentVersion: installed,
				LatestVersion:  latest,
				ChangeType:     changeType,
				Safe:           safe,
				Pinned:         false,
				Selected:       safe,
				SourceURL:      DeriveSourceURL(mgr, pkgID),
			}
			packages = append(packages, pkg)
		}
	}

	return packages
}

// isGitOrPathUVXTool checks if a uvx tool was installed from a Git repository or local path
// rather than PyPI, avoiding false-positive PyPI version mismatches reported by mpm.
func isGitOrPathUVXTool(pkgID string) bool {
	if !isSafeArg(pkgID) {
		return false
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return false
	}
	receiptPath := filepath.Join(home, ".local", "share", "uv", "tools", pkgID, "uv-receipt.toml")
	data, err := os.ReadFile(receiptPath)
	if err != nil {
		return false
	}
	content := string(data)
	return strings.Contains(content, "git = ") || strings.Contains(content, "path = ")
}

// cleanDescription strips YAML block scalar indicators (|-, |2, |, >-, >),
// collapses multi-line descriptions into a single clean sentence, and caps length.
func cleanDescription(raw string) string {
	d := strings.TrimSpace(raw)
	d = strings.TrimPrefix(d, "---")
	d = strings.TrimSpace(d)
	for _, prefix := range []string{"|-", "|+", "|2", "|4", "|", ">-", ">+", ">"} {
		if strings.HasPrefix(d, prefix+"\n") || strings.HasPrefix(d, prefix+" ") || d == prefix {
			d = strings.TrimSpace(strings.TrimPrefix(d, prefix))
			break
		}
	}
	lines := strings.Split(d, "\n")
	var cleanLines []string
	for _, l := range lines {
		trimmed := strings.TrimSpace(l)
		if trimmed != "" {
			cleanLines = append(cleanLines, trimmed)
		}
	}
	res := strings.Join(cleanLines, " ")
	if len(res) > 220 {
		res = res[:217] + "..."
	}
	return res
}

var gcloudComponentDescriptions = map[string]string{
	"core":                         "Google Cloud CLI Core Libraries and tools",
	"bq":                           "BigQuery Command Line Tool for interactive SQL and dataset management",
	"gsutil":                       "Cloud Storage Command Line Tool for bucket and object transfers",
	"gke-gcloud-auth-plugin":       "GKE authentication plugin for kubectl client-go credentials",
	"kubectl":                      "Kubernetes command-line cluster orchestration tool",
	"kubectl-oidc":                 "kubectl plugin for OpenID Connect authentication",
	"alpha":                        "gcloud CLI Alpha release channel commands",
	"beta":                         "gcloud CLI Beta release channel commands",
	"preview":                      "gcloud CLI Preview commands",
	"cbt":                          "Cloud Bigtable Command Line Tool",
	"bigtable":                     "Cloud Bigtable local emulator",
	"cloud-sql-proxy":              "Cloud SQL Auth Proxy v2 for IAM-authenticated database connections",
	"cloud-run-proxy":              "Cloud Run local proxy for authenticated service testing",
	"pubsub-emulator":              "Cloud Pub/Sub local message broker emulator",
	"cloud-datastore-emulator":     "Cloud Datastore local emulator",
	"cloud-firestore-emulator":     "Cloud Firestore local emulator",
	"docker-credential-gcr":        "Google Container Registry Docker credential helper",
	"gcloud-crc32c":                "Google Cloud CRC32C hash verification utility",
	"bundled-python3-unix":         "Bundled Python 3 runtime for Google Cloud CLI",
	"app-engine-python":            "App Engine Python standard environment extensions",
	"app-engine-go":                "App Engine Go standard environment extensions",
	"app-engine-java":              "App Engine Java standard environment extensions",
	"anthos-auth":                  "Anthos authentication client plugin",
	"config-connector":             "Kubernetes Config Connector CLI for Google Cloud resources",
	"enterprise-certificate-proxy": "Enterprise Certificate Proxy for context-aware access",
	"spanner-cli":                  "Cloud Spanner interactive SQL command-line tool",
	"spanner-migration-tool":       "Cloud Spanner schema and data migration tool",
	"istioctl":                     "Istio service mesh configuration command-line utility",
	"nomos":                        "Anthos Config Management (nomos) CLI",
}

func enrichDescriptions(ctx context.Context, packages []domain.Package) {
	var brewNames []string
	for _, p := range packages {
		if (p.Manager == "brew" || p.Manager == "cask") && p.Description == "" && isSafeArg(p.Name) {
			brewNames = append(brewNames, p.Name)
		}
	}

	if len(brewNames) > 0 {
		descMap := fetchBrewDescriptions(ctx, brewNames)
		for i := range packages {
			if packages[i].Description != "" {
				continue
			}
			if desc, ok := descMap[packages[i].Name]; ok && desc != "" {
				packages[i].Description = cleanDescription(desc)
			} else if idx := strings.LastIndex(packages[i].Name, "/"); idx != -1 {
				shortName := packages[i].Name[idx+1:]
				if desc, ok := descMap[shortName]; ok && desc != "" {
					packages[i].Description = cleanDescription(desc)
				}
			}
		}
	}

	// Concurrently enrich descriptions for gem, npm/pnpm/bun/yarn, pip/pipx/uv/uvx, gcloud, and cargo
	client := &http.Client{Timeout: 4 * time.Second}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)

	for i := range packages {
		if packages[i].Description != "" || !isSafeArg(packages[i].Name) {
			continue
		}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			p := packages[idx]
			mgr := strings.ToLower(p.Manager)
			var desc string

			switch mgr {
			case "skills":
				desc = fetchSkillDescription(p.Name)
			case "gcloud":
				if d, ok := gcloudComponentDescriptions[p.Name]; ok {
					desc = d
				}
			case "gem", "bundler":
				subCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
				out, err := exec.CommandContext(subCtx, "gem", "specification", p.Name, "description").Output()
				cancel()
				if err == nil {
					d := cleanDescription(string(out))
					if d != "" && !strings.Contains(d, "ERROR") {
						desc = d
					}
				}
			case "npm", "pnpm", "yarn", "bun":
				reqURL := fmt.Sprintf("https://registry.npmjs.org/%s/latest", url.PathEscape(p.Name))
				if strings.HasPrefix(p.Name, "@") {
					reqURL = fmt.Sprintf("https://registry.npmjs.org/%s", p.Name)
				}
				if req, err := http.NewRequestWithContext(ctx, "GET", reqURL, nil); err == nil {
					if resp, err := client.Do(req); err == nil {
						var data struct {
							Description string `json:"description"`
						}
						_ = json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&data)
						_ = resp.Body.Close()
						desc = cleanDescription(data.Description)
					}
				}
			case "pip", "pipx", "uv", "uvx", "poetry", "pdm":
				// Query version-specific endpoint first (small payload ~15KB without historical releases map)
				urls := []string{
					fmt.Sprintf("https://pypi.org/pypi/%s/%s/json", url.PathEscape(p.Name), url.PathEscape(p.LatestVersion)),
					fmt.Sprintf("https://pypi.org/pypi/%s/json", url.PathEscape(p.Name)),
				}
				for _, reqURL := range urls {
					if req, err := http.NewRequestWithContext(ctx, "GET", reqURL, nil); err == nil {
						if resp, err := client.Do(req); err == nil {
							if resp.StatusCode == http.StatusOK {
								var data struct {
									Info struct {
										Summary string `json:"summary"`
									} `json:"info"`
								}
								_ = json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&data)
								_ = resp.Body.Close()
								desc = cleanDescription(data.Info.Summary)
								if desc != "" {
									break
								}
							} else {
								_ = resp.Body.Close()
							}
						}
					}
				}
			case "cargo", "rust":
				reqURL := fmt.Sprintf("https://crates.io/api/v1/crates/%s", url.PathEscape(p.Name))
				if req, err := http.NewRequestWithContext(ctx, "GET", reqURL, nil); err == nil {
					req.Header.Set("User-Agent", "vanguard-cli/0.4.0")
					if resp, err := client.Do(req); err == nil {
						var data struct {
							Crate struct {
								Description string `json:"description"`
							} `json:"crate"`
						}
						_ = json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&data)
						_ = resp.Body.Close()
						desc = cleanDescription(data.Crate.Description)
					}
				}
			}

			if desc != "" {
				packages[idx].Description = desc
			}
		}(i)
	}

	wg.Wait()
}

func fetchBrewDescriptions(ctx context.Context, names []string) map[string]string {
	descMap := make(map[string]string)
	if len(names) == 0 {
		return descMap
	}

	// Primary fast path: `brew info --json=v2 --installed` returns descriptions for all
	// installed formulae (including custom taps) and casks in one local call without
	// failing on untrusted tap names.
	subCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	out, err := exec.CommandContext(subCtx, "brew", "info", "--json=v2", "--installed").Output()
	cancel()
	if err == nil && len(out) > 0 {
		var info struct {
			Formulae []struct {
				Name     string `json:"name"`
				FullName string `json:"full_name"`
				Desc     string `json:"desc"`
			} `json:"formulae"`
			Casks []struct {
				Token string `json:"token"`
				Desc  string `json:"desc"`
			} `json:"casks"`
		}
		if json.Unmarshal(out, &info) == nil {
			for _, f := range info.Formulae {
				if f.Desc != "" {
					descMap[f.Name] = f.Desc
					if f.FullName != "" {
						descMap[f.FullName] = f.Desc
					}
				}
			}
			for _, c := range info.Casks {
				if c.Desc != "" {
					descMap[c.Token] = c.Desc
				}
			}
		}
	}

	// Fallback for any package not covered by --installed
	var missing []string
	for _, n := range names {
		if _, ok := descMap[n]; !ok {
			missing = append(missing, n)
		}
	}
	for _, pkgName := range missing {
		cCtx, cCancel := context.WithTimeout(ctx, 2*time.Second)
		dOut, dErr := exec.CommandContext(cCtx, "brew", "desc", pkgName).Output()
		cCancel()
		if dErr != nil && len(dOut) == 0 {
			continue
		}
		scanner := bufio.NewScanner(bytes.NewReader(dOut))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if idx := strings.Index(line, ":"); idx != -1 {
				pkgPart := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line[:idx]), " ✔"))
				descPart := strings.TrimSpace(line[idx+1:])
				if pkgPart != "" && descPart != "" {
					descMap[pkgPart] = descPart
					descMap[pkgName] = descPart
				}
			}
		}
	}

	return descMap
}

// fetchSkillDescription reads the human-readable description from the skill's SKILL.md frontmatter.
func fetchSkillDescription(name string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	for _, base := range []string{filepath.Join(home, ".agents", "skills"), filepath.Join(home, ".claude", "skills"), filepath.Join(home, ".gemini", "skills")} {
		skillFile := filepath.Join(base, name, "SKILL.md")
		data, err := os.ReadFile(skillFile)
		if err != nil {
			continue
		}
		content := string(data)
		if strings.HasPrefix(content, "---") {
			parts := strings.SplitN(content[3:], "---", 2)
			if len(parts) >= 1 {
				for _, line := range strings.Split(parts[0], "\n") {
					line = strings.TrimSpace(line)
					if strings.HasPrefix(line, "description:") {
						desc := strings.TrimSpace(strings.TrimPrefix(line, "description:"))
						desc = strings.Trim(desc, `"'`)
						return cleanDescription(desc)
					}
				}
			}
		}
	}
	return ""
}

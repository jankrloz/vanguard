package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	ui "github.com/jankrloz/vanguard/apps/cli/presentation/terminal"
	"github.com/jankrloz/vanguard/src/orchestration/infrastructure/persistence/history"
	domain "github.com/jankrloz/vanguard/src/shared/domain"
	"github.com/jankrloz/vanguard/src/shared/infrastructure/config"
	"github.com/jankrloz/vanguard/src/shared/infrastructure/privilege"
)

func computeColumnWidths(pkgs []domain.Package) (mgrWidth, nameWidth, verWidth int) {
	mgrWidth = 4
	nameWidth = 20
	verWidth = 15
	for _, p := range pkgs {
		if len(p.Manager) > mgrWidth {
			mgrWidth = len(p.Manager)
		}
		if len(p.Name) > nameWidth {
			nameWidth = len(p.Name)
		}
		vLen := len(p.CurrentVersion) + 3 + len(p.LatestVersion)
		if vLen > verWidth {
			verWidth = vLen
		}
	}
	if mgrWidth > 12 {
		mgrWidth = 12
	}
	if nameWidth > 30 {
		nameWidth = 30
	}
	if verWidth > 30 {
		verWidth = 30
	}
	return mgrWidth, nameWidth, verWidth
}

func formatPackageRow(p domain.Package, mgrWidth, nameWidth, verWidth int) string {
	var sb strings.Builder

	badge := ui.BadgeSafe()
	if p.HasVulnerability && len(p.Vulnerabilities) > 0 {
		badge = ui.BadgeCVE(p.Vulnerabilities[0].ID, p.MaxSeverity)
	} else if p.ChangeType == domain.ChangeMajor {
		badge = ui.BadgeMajor()
	} else if !p.Safe {
		badge = ui.BadgeManual()
	}

	pinBadge := ""
	if p.Pinned {
		pinBadge = " " + ui.BadgePinned()
	}

	displayName := p.Name
	if len(displayName) > nameWidth {
		displayName = displayName[:nameWidth-1] + "…"
	}
	namePad := strings.Repeat(" ", max(0, nameWidth-len(displayName)))

	rawVer := p.CurrentVersion + " → " + p.LatestVersion
	verRuneLen := len(p.CurrentVersion) + 3 + len(p.LatestVersion)
	verPad := strings.Repeat(" ", max(0, verWidth-verRuneLen))
	styledVer := ui.StyleSubtle.Render(p.CurrentVersion+" →") + " " + ui.StyleWhiteBold.Render(p.LatestVersion) + verPad
	_ = rawVer

	sb.WriteString(fmt.Sprintf("  %s  %s%s  %s  %s%s\n",
		ui.BadgeManagerPadded(p.Manager, mgrWidth),
		ui.StyleWhiteBold.Render(displayName),
		namePad,
		styledVer,
		badge,
		pinBadge,
	))

	subIndent := strings.Repeat(" ", 4)
	if p.HasVulnerability && len(p.Vulnerabilities) > 0 {
		for _, v := range p.Vulnerabilities {
			summary := v.Summary
			if summary == "" {
				summary = "Security advisory fix available in upstream release"
			}
			srcTag := ""
			if v.Source != "" {
				srcTag = " " + ui.StyleSubtle.Render("["+v.Source+"]")
			}
			sb.WriteString(fmt.Sprintf("%s%s%s: %s\n",
				subIndent,
				ui.StyleRoseBold.Render("🚨 "+v.ID),
				srcTag,
				ui.StyleRoseText.Render(summary),
			))
		}
	}

	if p.Description != "" && (len(p.Vulnerabilities) == 0 || p.Description != p.Vulnerabilities[0].Summary) {
		sb.WriteString(fmt.Sprintf("%s%s %s\n",
			subIndent,
			ui.StyleSubtle.Render("└─"),
			ui.StyleZinc.Render(p.Description),
		))
	}

	return sb.String()
}

func normalizeSeverity(sev string) string {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL":
		return "CRITICAL"
	case "HIGH":
		return "HIGH"
	case "MEDIUM", "MODERATE":
		return "MEDIUM"
	case "LOW":
		return "LOW"
	default:
		return ""
	}
}

func severityLevel(sev string) int {
	switch normalizeSeverity(sev) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

func hasVulnerabilityAtLeast(res *domain.ScanResult, minSev string) bool {
	if res == nil {
		return false
	}
	threshold := severityLevel(minSev)
	if threshold == 0 {
		threshold = severityLevel("HIGH")
	}
	for _, p := range res.Packages {
		if !p.HasVulnerability {
			continue
		}
		if severityLevel(p.MaxSeverity) >= threshold {
			return true
		}
		for _, v := range p.Vulnerabilities {
			if severityLevel(v.Severity) >= threshold {
				return true
			}
		}
	}
	return false
}

func filterScanResult(res *domain.ScanResult, secOnly bool, mgrFilter string, limit int) *domain.ScanResult {
	if res == nil {
		return &domain.ScanResult{Packages: []domain.Package{}}
	}
	if !secOnly && mgrFilter == "" && limit <= 0 {
		pkgs := res.Packages
		if pkgs == nil {
			pkgs = []domain.Package{}
		}
		return &domain.ScanResult{
			Packages: pkgs,
			Summary:  res.Summary,
		}
	}

	filtered := make([]domain.Package, 0)
	for _, p := range res.Packages {
		if secOnly && !p.HasVulnerability {
			continue
		}
		if mgrFilter != "" && !strings.EqualFold(p.Manager, mgrFilter) {
			continue
		}
		filtered = append(filtered, p)
		if limit > 0 && len(filtered) >= limit {
			break
		}
	}

	var summary domain.ScanSummary
	summary.TotalPackages = len(filtered)
	for _, p := range filtered {
		if p.Pinned {
			summary.PinnedCount++
		}
		if p.Safe {
			summary.SafeCount++
		}
		if p.ChangeType == domain.ChangeMajor {
			summary.MajorCount++
		}
		if p.HasVulnerability {
			summary.SecurityFixCount++
			switch normalizeSeverity(p.MaxSeverity) {
			case "CRITICAL":
				summary.CriticalCount++
			case "HIGH":
				summary.HighCount++
			case "MEDIUM":
				summary.MediumCount++
			default:
				summary.LowCount++
			}
		}
	}

	return &domain.ScanResult{
		Packages: filtered,
		Summary:  summary,
	}
}

func runCheck(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	secOnly := fs.Bool("security-only", false, "Display only packages with known CVEs")
	mgrFilter := fs.String("manager", "", "Filter display to a specific package manager")
	limit := fs.Int("limit", 0, "Limit number of packages to print (0 for all)")
	jsonOut := fs.Bool("json", false, "Output scan results as JSON")
	_ = fs.Parse(args)

	minSev := "HIGH"
	if cfg, err := config.Load(); err == nil && normalizeSeverity(cfg.Security.MinSeverity) != "" {
		minSev = cfg.Security.MinSeverity
	}

	s := newScanner()
	if *jsonOut {
		res, err := s.Scan(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Scan failed: %v\n", err)
			return 1
		}
		outRes := filterScanResult(res, *secOnly, *mgrFilter, *limit)
		data, err := json.MarshalIndent(outRes, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "JSON encoding failed: %v\n", err)
			return 1
		}
		fmt.Println(string(data))
		if hasVulnerabilityAtLeast(outRes, minSev) {
			return 1
		}
		return 0
	}

	fmt.Print(ui.Banner(Version, runtime.GOOS+"/"+runtime.GOARCH))

	stopSpinner := ui.StartSpinner("Scanning packages across system registries & querying OSV.dev advisories")
	res, err := s.Scan(ctx)
	if err != nil {
		stopSpinner("")
		fmt.Fprintf(os.Stderr, "  %s✗ Scan failed: %v%s\n", ui.Rose, err, ui.Reset)
		return 1
	}
	stopSpinner(fmt.Sprintf("Discovered %d outdated packages across active registries", len(res.Packages)))

	var candidates []domain.Package
	for _, p := range res.Packages {
		if *secOnly && !p.HasVulnerability {
			continue
		}
		if *mgrFilter != "" && !strings.EqualFold(p.Manager, *mgrFilter) {
			continue
		}
		candidates = append(candidates, p)
	}

	if len(candidates) == 0 {
		fmt.Printf("  %s✓ All packages are up to date and clean of known vulnerabilities.%s\n\n", ui.Emerald, ui.Reset)
		return 0
	}

	mgrWidth, nameWidth, verWidth := computeColumnWidths(candidates)

	// Categorize
	var cves, safes, majors, others []domain.Package
	for _, p := range candidates {
		if p.HasVulnerability {
			cves = append(cves, p)
		} else if p.ChangeType == domain.ChangeMajor {
			majors = append(majors, p)
		} else if p.Safe {
			safes = append(safes, p)
		} else {
			others = append(others, p)
		}
	}

	printGroup := func(title string, pkgs []domain.Package, headerColor string) {
		if len(pkgs) == 0 {
			return
		}
		fmt.Println(ui.SectionHeader(title, len(pkgs), headerColor))
		for i, p := range pkgs {
			if *limit > 0 && i >= *limit {
				fmt.Printf("    %s\n", ui.StyleSubtle.Render(fmt.Sprintf("... and %d more items", len(pkgs)-*limit)))
				break
			}
			fmt.Print(formatPackageRow(p, mgrWidth, nameWidth, verWidth))
		}
	}

	printGroup("CRITICAL & SECURITY ADVISORIES", cves, ui.Rose)
	printGroup("SAFE MINOR & PATCH UPDATES", safes, ui.Emerald)
	printGroup("MAJOR BREAKING UPDATES", majors, ui.Amber)
	printGroup("OTHER PACKAGES", others, ui.Zinc)

	sep := ui.StyleSubtle.Render(" │ ")
	summaryText := strings.Join([]string{
		"Total: " + ui.StyleWhiteBold.Render(fmt.Sprintf("%d", res.Summary.TotalPackages)),
		"Critical: " + ui.StyleRoseBold.Render(fmt.Sprintf("%d", res.Summary.CriticalCount)),
		"High: " + ui.StyleOrangeBold.Render(fmt.Sprintf("%d", res.Summary.HighCount)),
		"Med: " + ui.StyleAmberBold.Render(fmt.Sprintf("%d", res.Summary.MediumCount)),
		"Safe: " + ui.StyleEmeraldBold.Render(fmt.Sprintf("%d", res.Summary.SafeCount)),
		"Major: " + ui.StyleAmberBold.Render(fmt.Sprintf("%d", res.Summary.MajorCount)),
		"Pinned: " + ui.StyleZinc.Render(fmt.Sprintf("%d", res.Summary.PinnedCount)),
	}, sep)

	divider := ui.StyleSubtle.Render(strings.Repeat("─", 76))
	fmt.Printf("\n  %s\n  %s\n\n", divider, summaryText)

	if hasVulnerabilityAtLeast(res, minSev) {
		return 1
	}
	return 0
}

func candidateNeedsPrivilege(p domain.Package) bool {
	switch strings.ToLower(p.Manager) {
	case "mas":
		return runtime.GOOS == "darwin"
	case "gem", "apt", "aptitude", "dnf", "dnf5", "pacman", "zypper", "apk", "emerge":
		return true
	case "topgrade":
		ln := strings.ToLower(p.Name)
		return ln == "system" || ln == "tailscale"
	}
	return false
}

func runApply(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("apply", flag.ExitOnError)
	secOnly := fs.Bool("security-only", false, "Upgrade only packages fixing known CVEs")
	all := fs.Bool("all", false, "Upgrade all safe (minor/patch) and security-fix packages")
	major := fs.Bool("major", false, "Include major version upgrades (potential breaking changes)")
	force := fs.Bool("force", false, "Force upgrade all outdated packages including major breaking versions")
	mgrFilter := fs.String("manager", "", "Target a specific package manager only")
	autoYes := fs.Bool("yes", false, "Auto-confirm upgrade prompt without interactive input")
	autoYesShort := fs.Bool("y", false, "Auto-confirm upgrade prompt")
	_ = fs.Parse(args)

	yes := *autoYes || *autoYesShort
	includeMajor := *major || *force
	_ = all

	fmt.Print(ui.Banner(Version, runtime.GOOS+"/"+runtime.GOARCH))

	_ = config.EnsureMPMConfig()

	stopSpinner := ui.StartSpinner("Scanning packages across registries for update candidates")
	s := newScanner()
	res, err := s.Scan(ctx)
	if err != nil {
		stopSpinner("")
		fmt.Fprintf(os.Stderr, "  %s✗ Scan failed: %v%s\n", ui.Rose, err, ui.Reset)
		return 1
	}
	stopSpinner(fmt.Sprintf("Discovered %d outdated packages (%d safe/security, %d major breaking)",
		len(res.Packages),
		res.Summary.SafeCount+res.Summary.SecurityFixCount,
		res.Summary.MajorCount,
	))

	var candidates []domain.Package
	var skippedMajors []domain.Package
	for _, p := range res.Packages {
		if p.Pinned {
			continue
		}
		if *mgrFilter != "" && !strings.EqualFold(p.Manager, *mgrFilter) {
			continue
		}
		if *secOnly {
			if p.HasVulnerability {
				candidates = append(candidates, p)
			}
			continue
		}
		if includeMajor {
			candidates = append(candidates, p)
			continue
		}
		// Default & --all safe mode: minor, patch, or security fix
		if p.Safe || p.HasVulnerability {
			candidates = append(candidates, p)
		} else if p.ChangeType == domain.ChangeMajor {
			skippedMajors = append(skippedMajors, p)
		}
	}

	if len(candidates) == 0 {
		if len(skippedMajors) > 0 {
			fmt.Printf("  %s %s\n",
				ui.StyleEmeraldBold.Render("✓"),
				ui.StyleWhite.Render("All safe minor/patch and security updates are up to date."),
			)
			mgrW, nameW, verW := computeColumnWidths(skippedMajors)
			fmt.Println(ui.SectionHeader("HELD BACK — MAJOR BREAKING UPDATES", len(skippedMajors), ui.Amber))
			for _, p := range skippedMajors {
				fmt.Print(formatPackageRow(p, mgrW, nameW, verW))
			}
			fmt.Printf("\n  %s %s\n\n",
				ui.StyleAmberBold.Render("ℹ"),
				ui.StyleZinc.Render("Run 'vg apply --major' (or '--force') to upgrade major breaking releases."),
			)
			return 0
		}
		fmt.Printf("  %s✓ All packages are up to date and protected.%s\n\n", ui.Emerald, ui.Reset)
		return 0
	}

	mgrWidth, nameWidth, verWidth := computeColumnWidths(candidates)

	fmt.Println(ui.SectionHeader("QUEUED FOR UPGRADE", len(candidates), "#00F0FF"))
	for _, p := range candidates {
		fmt.Print(formatPackageRow(p, mgrWidth, nameWidth, verWidth))
	}
	if len(skippedMajors) > 0 {
		fmt.Printf("\n  %s %s\n",
			ui.StyleAmberBold.Render("ℹ"),
			ui.StyleZinc.Render(fmt.Sprintf("%d major breaking update(s) held back for safety (pass --major or --force to include).", len(skippedMajors))),
		)
	}

	if !yes {
		fmt.Printf("\n  %s ", ui.StyleCyanBold.Render("Proceed with upgrade? [y/N]:"))
		reader := bufio.NewReader(os.Stdin)
		input, _ := reader.ReadString('\n')
		input = strings.TrimSpace(strings.ToLower(input))
		if input != "y" && input != "yes" {
			fmt.Printf("  %s\n\n", ui.StyleZinc.Render("Aborted by user."))
			return 0
		}
	}

	fmt.Printf("\n  %s\n", ui.StyleCyanBold.Render("Executing upgrades..."))
	for _, p := range candidates {
		if candidateNeedsPrivilege(p) {
			privilege.PrimeWithKeepAlive(ctx, 40*time.Second)
			break
		}
	}
	execEngine := newExecutor()
	totalCandidates := len(candidates)
	completedCount := 0
	pkgCountByMgr := make(map[string]int)
	for _, p := range candidates {
		pkgCountByMgr[p.Manager]++
	}

	err = execEngine.ExecuteUpgrades(ctx, candidates, func(ev domain.UpgradeEvent) {
		switch ev.Type {
		case "start":
			fmt.Printf("  %s %s\n", ui.StyleCyanBold.Render("▶"), ui.StyleZinc.Render(ev.Message))
		case "package_start":
			fmt.Printf("\n  %s %s  %s\n",
				ui.StyleCyanBold.Render("==>"),
				ui.BadgeManager(ev.Package),
				ui.StyleWhiteBold.Render(strings.TrimPrefix(ev.Message, fmt.Sprintf("Upgrading [%s] packages: ", ev.Package))),
			)
		case "log":
			if strings.HasPrefix(ev.Message, "$ ") {
				fmt.Printf("      %s %s %s\n",
					ui.StyleSubtle.Render("│"),
					ui.StyleCyanBold.Render("❯"),
					ui.StyleCyanBold.Render(strings.TrimPrefix(ev.Message, "$ ")),
				)
			} else {
				fmt.Printf("      %s %s\n", ui.StyleSubtle.Render("│"), ui.StyleZinc.Render(ev.Message))
			}
		case "package_result":
			if ev.Status != "ok" {
				msg := strings.TrimSpace(ev.Message)
				if msg != "" {
					fmt.Printf("      %s %s: %s\n", ui.StyleRoseBold.Render("✗"), ui.StyleWhiteBold.Render(ev.Package), ui.StyleRoseText.Render(msg))
				} else {
					fmt.Printf("      %s %s failed\n", ui.StyleRoseBold.Render("✗"), ui.StyleWhiteBold.Render(ev.Package))
				}
			}
		case "package_done":
			batch := pkgCountByMgr[ev.Package]
			if batch <= 0 {
				batch = 1
			}
			completedCount += batch
			if ev.Status == "ok" {
				fmt.Printf("  %s  %s\n", ui.StyleEmeraldBold.Render("✓ "+ev.Message), ui.RenderProgress(completedCount, totalCandidates))
			} else {
				fmt.Printf("  %s  %s\n", ui.StyleRoseBold.Render("✗ "+ev.Message), ui.RenderProgress(completedCount, totalCandidates))
			}
		case "complete":
			fmt.Printf("\n  %s\n\n", ui.StyleEmeraldBold.Render("✓ "+ev.Message))
		case "error":
			fmt.Printf("\n  %s\n\n", ui.StyleRoseBold.Render("✗ "+ev.Message))
		}
	})

	if err != nil {
		return 1
	}

	return 0
}

func runHistory(args []string) int {
	fs := flag.NewFlagSet("history", flag.ExitOnError)
	limit := fs.Int("limit", 25, "Maximum number of history records to display")
	_ = fs.Parse(args)

	fmt.Print(ui.Banner(Version, runtime.GOOS+"/"+runtime.GOARCH))
	fmt.Println(ui.SectionHeader("AUDIT UPGRADE HISTORY LOG", *limit, "#00F0FF"))

	entries, err := history.ReadRecent(*limit)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  %s\n", ui.StyleRoseBold.Render(fmt.Sprintf("✗ Failed to read audit log: %v", err)))
		return 1
	}

	if len(entries) == 0 {
		fmt.Printf("  %s\n\n", ui.StyleZinc.Render("No upgrade history recorded yet in "+history.LogPath()))
		return 0
	}

	mgrWidth := 4
	nameWidth := 18
	verWidth := 15
	for _, e := range entries {
		if len(e.Manager) > mgrWidth {
			mgrWidth = len(e.Manager)
		}
		cleanPkg := strings.TrimPrefix(e.PackageID, e.Manager+":")
		if len(cleanPkg) > nameWidth {
			nameWidth = len(cleanPkg)
		}
		vLen := len(e.FromVersion) + 3 + len(e.ToVersion)
		if vLen > verWidth {
			verWidth = vLen
		}
	}
	if nameWidth > 30 {
		nameWidth = 30
	}
	if verWidth > 30 {
		verWidth = 30
	}

	for _, e := range entries {
		statusBadge := ui.StyleSafeBadge.Render("✓ OK")
		if e.Status != "ok" {
			statusBadge = ui.StyleCriticalBadge.Render("✗ FAILED")
		}
		cleanPkg := strings.TrimPrefix(e.PackageID, e.Manager+":")
		if len(cleanPkg) > nameWidth {
			cleanPkg = cleanPkg[:nameWidth-1] + "…"
		}
		namePad := strings.Repeat(" ", max(0, nameWidth-len(cleanPkg)))

		verRuneLen := len(e.FromVersion) + 3 + len(e.ToVersion)
		verPad := strings.Repeat(" ", max(0, verWidth-verRuneLen))
		styledVer := ui.StyleSubtle.Render(e.FromVersion+" →") + " " + ui.StyleWhiteBold.Render(e.ToVersion) + verPad

		fmt.Printf("  %s  %s  %s%s  %s  %s\n",
			ui.StyleSubtle.Render(e.Timestamp.Format("2006-01-02 15:04:05")),
			ui.BadgeManagerPadded(e.Manager, mgrWidth),
			ui.StyleWhiteBold.Render(cleanPkg),
			namePad,
			styledVer,
			statusBadge,
		)
		if e.Status != "ok" && strings.TrimSpace(e.Message) != "" {
			fmt.Printf("      %s %s\n", ui.StyleSubtle.Render("└─"), ui.StyleRoseText.Render(strings.TrimSpace(e.Message)))
		}
	}

	fmt.Printf("\n  %s\n\n", ui.StyleSubtle.Render(fmt.Sprintf("Showing %d most recent records from %s", len(entries), history.LogPath())))
	return 0
}

func runMonitor(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("monitor", flag.ExitOnError)
	interval := fs.Duration("interval", 1*time.Hour, "Check frequency interval (e.g. 30m, 1h, 4h)")
	_ = fs.Parse(args)

	fmt.Print(ui.Banner(Version, runtime.GOOS+"/"+runtime.GOARCH))
	fmt.Printf("  %s %v\n", ui.StyleZinc.Render("Active polling interval:"), *interval)
	fmt.Printf("  %s\n\n", ui.StyleSubtle.Render("Press Ctrl+C to terminate."))

	s := newScanner()

	runCheckOnce := func() {
		fmt.Printf("  [%s] Scanning for vulnerabilities...\n", time.Now().Format("15:04:05"))
		res, err := s.Scan(ctx)
		if err != nil {
			fmt.Printf("  %s\n", ui.StyleAmberBold.Render(fmt.Sprintf("⚠ Scan failed: %v", err)))
			return
		}

		if res.Summary.SecurityFixCount > 0 {
			msg := fmt.Sprintf("%d urgent security CVE fixes available across your packages.", res.Summary.SecurityFixCount)
			fmt.Printf("  %s\n", ui.StyleRoseBold.Render("🚨 ALERT: "+msg))

			if runtime.GOOS == "darwin" {
				script := fmt.Sprintf(`display notification %q with title "Vanguard Security Shield" sound name "Ping"`, msg)
				_ = exec.Command("osascript", "-e", script).Run()
			}
		} else {
			fmt.Printf("  %s\n", ui.StyleEmeraldBold.Render(fmt.Sprintf("✓ System clean (%d outdated packages, 0 CVEs)", res.Summary.TotalPackages)))
		}
	}

	runCheckOnce()

	ticker := time.NewTicker(*interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			fmt.Println("\n  Monitor stopped.")
			return 0
		case <-ticker.C:
			runCheckOnce()
		}
	}
}

func runSweep(ctx context.Context, args []string) int {
	fmt.Print(ui.Banner(Version, runtime.GOOS+"/"+runtime.GOARCH))
	fmt.Printf("  %s\n", ui.StyleWhiteBold.Render("Deep System Maintenance Sweep (Topgrade)"))
	fmt.Printf("  %s\n", ui.StyleSubtle.Render(strings.Repeat("─", 76)))
	fmt.Printf("  %s\n", ui.StyleZinc.Render("• Git repositories, submodules, and clean worktrees"))
	fmt.Printf("  %s\n", ui.StyleZinc.Render("• Toolchains & environments (Rust, Go, Python, Node, Ruby)"))
	fmt.Printf("  %s\n", ui.StyleZinc.Render("• Shell frameworks, editor extensions, containers"))
	fmt.Printf("  %s\n\n", ui.StyleZinc.Render("• macOS App Store & system package caches"))

	privilege.PrimeWithKeepAlive(ctx, 40*time.Second)
	_ = config.EnsureMPMConfig()

	execEngine := newExecutor()
	err := execEngine.ExecuteTopgrade(ctx, args, func(ev domain.UpgradeEvent) {
		switch ev.Type {
		case "start":
			fmt.Printf("  %s %s\n", ui.StyleCyanBold.Render("▶"), ev.Message)
		case "log":
			if strings.HasPrefix(ev.Message, "$ ") {
				fmt.Printf("    %s %s\n", ui.StyleCyanBold.Render("❯"), ui.StyleCyanBold.Render(strings.TrimPrefix(ev.Message, "$ ")))
			} else {
				fmt.Printf("    %s\n", ui.StyleZinc.Render(ev.Message))
			}
		case "package_done":
			if ev.Status == "ok" {
				fmt.Printf("  %s\n", ui.StyleEmeraldBold.Render("✓ "+ev.Message))
			} else {
				fmt.Printf("  %s\n", ui.StyleRoseBold.Render("✗ "+ev.Message))
			}
		case "complete":
			fmt.Printf("\n  %s\n\n", ui.StyleEmeraldBold.Render("✓ "+ev.Message))
		case "error":
			fmt.Printf("\n  %s\n\n", ui.StyleRoseBold.Render("✗ "+ev.Message))
		}
	})

	if err != nil {
		fmt.Fprintf(os.Stderr, "  %s\n\n", ui.StyleRoseBold.Render(fmt.Sprintf("✗ Sweep failed: %v", err)))
		return 1
	}
	return 0
}

func runDoctor(ctx context.Context, args []string) int {
	fmt.Print(ui.Banner(Version, runtime.GOOS+"/"+runtime.GOARCH))
	fmt.Printf("  %s\n", ui.StyleWhiteBold.Render("Package Manager Health Diagnostics (MPM Doctor)"))
	fmt.Printf("  %s\n\n", ui.StyleSubtle.Render(strings.Repeat("─", 76)))

	privilege.PrimeWithKeepAlive(ctx, 40*time.Second)
	_ = config.EnsureMPMConfig()

	execEngine := newExecutor()
	err := execEngine.ExecuteDoctor(ctx, args, func(ev domain.UpgradeEvent) {
		switch ev.Type {
		case "start":
			fmt.Printf("  %s %s\n\n", ui.StyleCyanBold.Render("▶"), ui.StyleZinc.Render(ev.Message))
		case "log":
			msg := ev.Message
			if strings.HasPrefix(msg, "$ ") {
				fmt.Printf("  %s %s\n\n", ui.StyleCyanBold.Render("❯"), ui.StyleCyanBold.Render(strings.TrimPrefix(msg, "$ ")))
			} else if strings.HasPrefix(msg, "✓") {
				fmt.Printf("  %s\n", ui.StyleEmeraldBold.Render(msg))
			} else if strings.HasPrefix(msg, "✘") {
				fmt.Printf("  %s\n", ui.StyleRoseBold.Render(msg))
			} else if strings.HasPrefix(msg, "Warning:") || strings.HasPrefix(msg, "warning:") {
				fmt.Printf("  %s\n", ui.StyleAmberBold.Render(msg))
			} else {
				fmt.Printf("  %s\n", ui.StyleZinc.Render(msg))
			}
		case "complete":
			fmt.Printf("\n  %s\n\n", ui.StyleEmeraldBold.Render("✓ "+ev.Message))
		case "error":
			fmt.Printf("\n  %s\n\n", ui.StyleRoseBold.Render("✗ "+ev.Message))
		}
	})

	if err != nil {
		return 1
	}
	return 0
}

func runAudit(ctx context.Context, args []string) int {
	fmt.Print(ui.Banner(Version, runtime.GOOS+"/"+runtime.GOARCH))
	fmt.Printf("  %s\n", ui.StyleWhiteBold.Render("Host Security Posture Audit (Raccoon / rcc)"))
	fmt.Printf("  %s\n\n", ui.StyleSubtle.Render(strings.Repeat("─", 76)))

	privilege.PrimeWithKeepAlive(ctx, 40*time.Second)

	execEngine := newExecutor()
	err := execEngine.ExecuteAudit(ctx, args, func(ev domain.UpgradeEvent) {
		switch ev.Type {
		case "start":
			fmt.Printf("  %s %s\n\n", ui.StyleCyanBold.Render("▶"), ui.StyleZinc.Render(ev.Message))
		case "log":
			fmt.Printf("  %s\n", ui.StyleZinc.Render(ev.Message))
		case "complete":
			fmt.Printf("\n  %s\n\n", ui.StyleEmeraldBold.Render("✓ "+ev.Message))
		case "error":
			fmt.Printf("\n  %s\n\n", ui.StyleRoseBold.Render("✗ "+ev.Message))
		}
	})

	if err != nil {
		return 1
	}
	return 0
}

func runClean(ctx context.Context, args []string) int {
	fmt.Print(ui.Banner(Version, runtime.GOOS+"/"+runtime.GOARCH))
	fmt.Printf("  %s\n", ui.StyleWhiteBold.Render("System & Package Cache Cleanup (MPM + Topgrade + Mole)"))
	fmt.Printf("  %s\n\n", ui.StyleSubtle.Render(strings.Repeat("─", 76)))

	privilege.PrimeWithKeepAlive(ctx, 40*time.Second)
	_ = config.EnsureMPMConfig()

	execEngine := newExecutor()
	err := execEngine.ExecuteClean(ctx, args, func(ev domain.UpgradeEvent) {
		switch ev.Type {
		case "start":
			fmt.Printf("  %s %s\n", ui.StyleCyanBold.Render("▶"), ui.StyleZinc.Render(ev.Message))
		case "log":
			if strings.HasPrefix(ev.Message, "$ ") {
				fmt.Printf("    %s %s\n", ui.StyleCyanBold.Render("❯"), ui.StyleCyanBold.Render(strings.TrimPrefix(ev.Message, "$ ")))
			} else {
				fmt.Printf("    %s\n", ui.StyleZinc.Render(ev.Message))
			}
		case "complete":
			fmt.Printf("\n  %s\n\n", ui.StyleEmeraldBold.Render("✓ "+ev.Message))
		case "error":
			fmt.Printf("\n  %s\n\n", ui.StyleRoseBold.Render("✗ "+ev.Message))
		}
	})

	if err != nil {
		return 1
	}
	return 0
}

func runSnapshot(ctx context.Context, args []string) int {
	fmt.Print(ui.Banner(Version, runtime.GOOS+"/"+runtime.GOARCH))
	fmt.Printf("  %s\n", ui.StyleWhiteBold.Render("Declarative Package Inventory Snapshot (MPM Dump)"))
	fmt.Printf("  %s\n\n", ui.StyleSubtle.Render(strings.Repeat("─", 76)))

	execEngine := newExecutor()
	err := execEngine.ExecuteSnapshot(ctx, args, func(ev domain.UpgradeEvent) {
		if ev.Type == "log" {
			fmt.Println(ev.Message)
		}
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "  %s\n\n", ui.StyleRoseBold.Render(fmt.Sprintf("✗ Snapshot failed: %v", err)))
		return 1
	}
	return 0
}

func runRestore(ctx context.Context, args []string) int {
	fmt.Print(ui.Banner(Version, runtime.GOOS+"/"+runtime.GOARCH))
	fmt.Printf("  %s\n", ui.StyleWhiteBold.Render("Restore Package Inventory (MPM Restore)"))
	fmt.Printf("  %s\n\n", ui.StyleSubtle.Render(strings.Repeat("─", 76)))

	if len(args) == 0 {
		fmt.Fprintf(os.Stderr, "  %s\n\n", ui.StyleRoseBold.Render("✗ Missing manifest path. Usage: vg restore <packages.toml>"))
		return 1
	}

	privilege.PrimeWithKeepAlive(ctx, 40*time.Second)
	_ = config.EnsureMPMConfig()

	execEngine := newExecutor()
	err := execEngine.ExecuteRestore(ctx, args, func(ev domain.UpgradeEvent) {
		switch ev.Type {
		case "start":
			fmt.Printf("  %s %s\n", ui.StyleCyanBold.Render("▶"), ui.StyleZinc.Render(ev.Message))
		case "log":
			if strings.HasPrefix(ev.Message, "$ ") {
				fmt.Printf("    %s %s\n", ui.StyleCyanBold.Render("❯"), ui.StyleCyanBold.Render(strings.TrimPrefix(ev.Message, "$ ")))
			} else {
				fmt.Printf("    %s\n", ui.StyleZinc.Render(ev.Message))
			}
		case "complete":
			fmt.Printf("\n  %s\n\n", ui.StyleEmeraldBold.Render("✓ "+ev.Message))
		case "error":
			fmt.Printf("\n  %s\n\n", ui.StyleRoseBold.Render("✗ "+ev.Message))
		}
	})
	if err != nil {
		return 1
	}
	return 0
}

func runSBOM(ctx context.Context, args []string) int {
	execEngine := newExecutor()
	err := execEngine.ExecuteSBOM(ctx, args, func(ev domain.UpgradeEvent) {
		if ev.Type == "log" {
			fmt.Println(ev.Message)
		}
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "✗ SBOM generation failed: %v\n", err)
		return 1
	}
	return 0
}

func runManagers(ctx context.Context, args []string) int {
	fmt.Print(ui.Banner(Version, runtime.GOOS+"/"+runtime.GOARCH))
	fmt.Printf("  %s\n", ui.StyleWhiteBold.Render("Active Package Managers (MPM)"))
	fmt.Printf("  %s\n\n", ui.StyleSubtle.Render(strings.Repeat("─", 76)))

	execEngine := newExecutor()
	err := execEngine.ExecuteManagers(ctx, func(ev domain.UpgradeEvent) {
		if ev.Type == "log" {
			fmt.Println("  " + ev.Message)
		}
	})
	if err != nil {
		return 1
	}
	return 0
}

func runPin(args []string, wantPin bool) int {
	verb := "pin"
	if !wantPin {
		verb = "unpin"
	}
	if len(args) == 0 || strings.TrimSpace(args[0]) == "" || strings.HasPrefix(args[0], "-") {
		fmt.Fprintf(os.Stderr, "Usage: vg %s <pkgID>\n", verb)
		return 1
	}
	pkgID := strings.TrimSpace(args[0])

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "  %s\n", ui.StyleRoseBold.Render(fmt.Sprintf("✗ Failed to load config: %v", err)))
		return 1
	}

	alreadyPinned := false
	for _, p := range cfg.Packages.Pinned {
		if p == pkgID {
			alreadyPinned = true
			break
		}
	}

	if wantPin {
		if alreadyPinned {
			fmt.Printf("  %s %s is already pinned\n", ui.StyleAmberBold.Render("ℹ"), ui.StyleWhiteBold.Render(pkgID))
			return 0
		}
		if _, err := config.TogglePin(&cfg, pkgID); err != nil {
			fmt.Fprintf(os.Stderr, "  %s\n", ui.StyleRoseBold.Render(fmt.Sprintf("✗ Failed to pin %s: %v", pkgID, err)))
			return 1
		}
		fmt.Printf("  %s Pinned %s\n", ui.StyleEmeraldBold.Render("✓"), ui.StyleWhiteBold.Render(pkgID))
		return 0
	}

	if !alreadyPinned {
		fmt.Printf("  %s %s is not pinned\n", ui.StyleZinc.Render("ℹ"), ui.StyleWhiteBold.Render(pkgID))
		return 0
	}
	if _, err := config.TogglePin(&cfg, pkgID); err != nil {
		fmt.Fprintf(os.Stderr, "  %s\n", ui.StyleRoseBold.Render(fmt.Sprintf("✗ Failed to unpin %s: %v", pkgID, err)))
		return 1
	}
	fmt.Printf("  %s Unpinned %s\n", ui.StyleEmeraldBold.Render("✓"), ui.StyleWhiteBold.Render(pkgID))
	return 0
}

func runConfig(args []string) int {
	fs := flag.NewFlagSet("config", flag.ContinueOnError)
	minSev := fs.String("min-severity", "", "Minimum severity threshold for exit 1 and alerts (CRITICAL, HIGH, MEDIUM, LOW)")
	autoSelectCVE := fs.Bool("auto-select-cve", true, "Automatically select packages with known CVEs")
	ignoreMgr := fs.String("ignore-manager", "", "Add a package manager to ignored_managers")
	unignoreMgr := fs.String("unignore-manager", "", "Remove a package manager from ignored_managers")
	interval := fs.String("interval", "", "Background daemon scan interval (e.g. 30m, 1h)")
	port := fs.Int("port", 0, "Background daemon HTTP port (1-65535)")
	notifyCVEs := fs.Bool("notify-cves", true, "Send desktop notifications when new CVEs are detected")
	notifyOutdated := fs.Bool("notify-outdated", true, "Send desktop notifications when new outdated packages are detected")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "  %s\n", ui.StyleRoseBold.Render(fmt.Sprintf("✗ Failed to load config: %v", err)))
		return 1
	}

	if len(setFlags) > 0 {
		if setFlags["min-severity"] {
			sev := normalizeSeverity(*minSev)
			if sev == "" {
				fmt.Fprintf(os.Stderr, "  %s\n", ui.StyleRoseBold.Render(fmt.Sprintf("✗ Invalid --min-severity %q (expected CRITICAL, HIGH, MEDIUM, or LOW)", *minSev)))
				return 1
			}
			cfg.Security.MinSeverity = sev
		}
		if setFlags["auto-select-cve"] {
			cfg.Security.AutoSelectCVE = *autoSelectCVE
		}
		if setFlags["ignore-manager"] {
			mgr := strings.TrimSpace(*ignoreMgr)
			if mgr == "" {
				fmt.Fprintf(os.Stderr, "  %s\n", ui.StyleRoseBold.Render("✗ --ignore-manager requires a non-empty manager name"))
				return 1
			}
			exists := false
			for _, m := range cfg.Packages.IgnoredManagers {
				if strings.EqualFold(m, mgr) {
					exists = true
					break
				}
			}
			if !exists {
				cfg.Packages.IgnoredManagers = append(cfg.Packages.IgnoredManagers, mgr)
			}
		}
		if setFlags["unignore-manager"] {
			mgr := strings.TrimSpace(*unignoreMgr)
			if mgr == "" {
				fmt.Fprintf(os.Stderr, "  %s\n", ui.StyleRoseBold.Render("✗ --unignore-manager requires a non-empty manager name"))
				return 1
			}
			var filtered []string
			for _, m := range cfg.Packages.IgnoredManagers {
				if !strings.EqualFold(m, mgr) {
					filtered = append(filtered, m)
				}
			}
			cfg.Packages.IgnoredManagers = filtered
		}
		if setFlags["interval"] {
			trimmed := strings.TrimSpace(*interval)
			d, durErr := time.ParseDuration(trimmed)
			if durErr != nil || d <= 0 {
				fmt.Fprintf(os.Stderr, "  %s\n", ui.StyleRoseBold.Render(fmt.Sprintf("✗ Invalid --interval %q (expected positive duration such as 30m or 1h)", *interval)))
				return 1
			}
			cfg.Daemon.Interval = trimmed
		}
		if setFlags["port"] {
			if *port < 1 || *port > 65535 {
				fmt.Fprintf(os.Stderr, "  %s\n", ui.StyleRoseBold.Render(fmt.Sprintf("✗ Invalid --port %d (expected 1-65535)", *port)))
				return 1
			}
			cfg.Daemon.Port = *port
		}
		if setFlags["notify-cves"] {
			cfg.Daemon.NotifyOnCVEs = *notifyCVEs
		}
		if setFlags["notify-outdated"] {
			cfg.Daemon.NotifyOnOutdated = *notifyOutdated
		}

		if err := config.Save(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "  %s\n", ui.StyleRoseBold.Render(fmt.Sprintf("✗ Failed to save config: %v", err)))
			return 1
		}
		fmt.Printf("  %s Configuration saved\n\n", ui.StyleEmeraldBold.Render("✓"))
	}

	ignoredStr := "(none)"
	if len(cfg.Packages.IgnoredManagers) > 0 {
		ignoredStr = strings.Join(cfg.Packages.IgnoredManagers, ", ")
	}
	pinnedStr := "(none)"
	if len(cfg.Packages.Pinned) > 0 {
		pinnedStr = strings.Join(cfg.Packages.Pinned, ", ")
	}

	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("Config file:       "), ui.StyleZinc.Render(config.ConfigPath()))
	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("min_severity:      "), ui.StyleWhiteBold.Render(cfg.Security.MinSeverity))
	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("auto_select_cve:   "), ui.StyleWhiteBold.Render(fmt.Sprintf("%v", cfg.Security.AutoSelectCVE)))
	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("ignored_managers:  "), ui.StyleWhiteBold.Render(ignoredStr))
	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("pinned:            "), ui.StyleWhiteBold.Render(pinnedStr))
	fmt.Printf("\n  %s\n", ui.StyleWhiteBold.Render("[daemon]"))
	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("interval:          "), ui.StyleWhiteBold.Render(cfg.Daemon.Interval))
	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("port:              "), ui.StyleWhiteBold.Render(fmt.Sprintf("%d", cfg.Daemon.Port)))
	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("notify_on_cves:    "), ui.StyleWhiteBold.Render(fmt.Sprintf("%v", cfg.Daemon.NotifyOnCVEs)))
	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("notify_on_outdated:"), ui.StyleWhiteBold.Render(fmt.Sprintf("%v", cfg.Daemon.NotifyOnOutdated)))
	return 0
}

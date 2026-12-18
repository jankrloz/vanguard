package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	ui "github.com/jankrloz/vanguard/apps/cli/presentation/terminal"
	"github.com/jankrloz/vanguard/apps/web"
	daemonapp "github.com/jankrloz/vanguard/src/daemon/application"
	daemon "github.com/jankrloz/vanguard/src/daemon/infrastructure"
	httpserver "github.com/jankrloz/vanguard/src/daemon/presentation/http"
	"github.com/jankrloz/vanguard/src/orchestration/infrastructure/persistence/history"
	domain "github.com/jankrloz/vanguard/src/shared/domain"
	"github.com/jankrloz/vanguard/src/shared/infrastructure/config"
)

type daemonStatusReport struct {
	*daemon.Status
	URL     string              `json:"url"`
	Summary *domain.ScanSummary `json:"summary,omitempty"`
}

type statusOutput struct {
	DaemonOnline   bool               `json:"daemon_online"`
	Source         string             `json:"source"`
	URL            string             `json:"url"`
	Port           int                `json:"port"`
	Version        string             `json:"version,omitempty"`
	DaemonInterval string             `json:"daemon_interval,omitempty"`
	LastScanAt     string             `json:"last_scan_at,omitempty"`
	NextScanAt     string             `json:"next_scan_at,omitempty"`
	LastError      string             `json:"last_error,omitempty"`
	HasCachedScan  bool               `json:"has_cached_scan"`
	Summary        domain.ScanSummary `json:"summary"`
	Packages       []domain.Package   `json:"packages"`
}

type apiStatusPayload struct {
	Status         string `json:"status"`
	Version        string `json:"version"`
	LastScanAt     string `json:"last_scan_at"`
	NextScanAt     string `json:"next_scan_at"`
	DaemonInterval string `json:"daemon_interval"`
	HasCachedScan  bool   `json:"has_cached_scan"`
}

func printDaemonUsage() {
	fmt.Print(ui.Banner(Version, runtime.GOOS+"/"+runtime.GOARCH))
	fmt.Printf("  %s\n", ui.StyleWhiteBold.Render("USAGE"))
	fmt.Printf("    %s %s\n\n", ui.StyleCyanBold.Render("vg daemon"), ui.StyleZinc.Render("<subcommand> [flags]"))

	fmt.Printf("  %s\n", ui.StyleWhiteBold.Render("SUBCOMMANDS"))
	subs := [][2]string{
		{"run", "Run the background daemon server and scan loop in the foreground (--port, --interval)"},
		{"install", "Install macOS LaunchAgent plist for automatic background startup"},
		{"uninstall", "Unload and remove the macOS LaunchAgent plist"},
		{"start", "Start the installed LaunchAgent daemon"},
		{"stop", "Stop the running LaunchAgent daemon"},
		{"restart", "Restart the LaunchAgent daemon"},
		{"status", "Inspect daemon state, PID, schedule, and cached counts (--json, --port)"},
		{"logs", "Show recent daemon stdout and stderr logs (--lines 50)"},
	}
	for _, s := range subs {
		pad := strings.Repeat(" ", max(0, 12-len(s[0])))
		fmt.Printf("    %s%s%s\n", ui.StyleCyanBold.Render(s[0]), pad, ui.StyleZinc.Render(s[1]))
	}
	fmt.Println()
}

func runDaemon(ctx context.Context, args []string) int {
	if len(args) == 0 {
		printDaemonUsage()
		return 0
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "run":
		return runDaemonRun(ctx, rest)
	case "install":
		return runDaemonInstall(rest)
	case "uninstall":
		return runDaemonUninstall(rest)
	case "start":
		return runDaemonAction("start", daemon.Start)
	case "stop":
		return runDaemonAction("stop", daemon.Stop)
	case "restart":
		return runDaemonAction("restart", daemon.Restart)
	case "status":
		return runDaemonStatus(rest)
	case "logs":
		return runDaemonLogs(rest)
	case "help", "-h", "--help":
		printDaemonUsage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "  %s Unknown daemon subcommand %q\n\n", ui.StyleRoseBold.Render("✗"), sub)
		printDaemonUsage()
		return 1
	}
}

func runDaemonRun(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("daemon run", flag.ContinueOnError)
	port := fs.Int("port", 0, "HTTP server port")
	interval := fs.String("interval", "", "Background scan interval (e.g. 30m, 1h)")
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
		fmt.Fprintf(os.Stderr, "  %s Failed to load config: %v\n", ui.StyleRoseBold.Render("✗"), err)
		return 1
	}

	runnerCfg := daemon.RunnerConfigFromConfig(cfg, Version)
	if setFlags["port"] {
		if *port < 0 || *port > 65535 {
			fmt.Fprintf(os.Stderr, "  %s Invalid --port %d (expected 0-65535)\n", ui.StyleRoseBold.Render("✗"), *port)
			return 2
		}
		runnerCfg.Port = *port
	}
	if setFlags["interval"] {
		d, err := time.ParseDuration(strings.TrimSpace(*interval))
		if err != nil || d <= 0 {
			fmt.Fprintf(os.Stderr, "  %s Invalid --interval %q (expected positive duration such as 30m or 1h)\n", ui.StyleRoseBold.Render("✗"), *interval)
			return 2
		}
		runnerCfg.Interval = d
	}

	staticFS, err := web.StaticFS()
	if err != nil {
		fmt.Fprintf(os.Stderr, "  ⚠️  Warning: embedded assets error: %v\n", err)
	}

	pkgScanner := newScanner()
	pkgExecutor := newExecutor()
	srv := httpserver.New(httpserver.Config{
		Version:     Version,
		StaticFS:    staticFS,
		Scanner:     pkgScanner,
		Executor:    pkgExecutor,
		History:     history.NewJSONLStore(),
		ConfigStore: config.NewFileStore(),
	})

	runnerCfg.Version = Version
	runnerCfg.Scanner = pkgScanner
	runnerCfg.ServerControl = srv
	runnerCfg.HTTPServer = daemon.NewTCPServerRunner(srv)
	runnerCfg.OnReady = func(addr string) {
		fmt.Printf("Vanguard daemon v%s listening on http://%s (interval: %s)\n", Version, addr, runnerCfg.Interval)
	}

	if err := daemonapp.Run(ctx, runnerCfg); err != nil {
		fmt.Fprintf(os.Stderr, "  %s Daemon failed: %v\n", ui.StyleRoseBold.Render("✗"), err)
		return 1
	}
	return 0
}

func invokedBinaryCandidate(argv0 string) string {
	argv0 = strings.TrimSpace(argv0)
	if argv0 == "" {
		return ""
	}
	if filepath.IsAbs(argv0) || strings.ContainsRune(argv0, filepath.Separator) {
		abs, err := filepath.Abs(argv0)
		if err != nil {
			return filepath.Clean(argv0)
		}
		return filepath.Clean(abs)
	}
	if p, err := exec.LookPath(argv0); err == nil {
		return filepath.Clean(p)
	}
	return ""
}

func preferStableBinaryPath(resolved string, candidates []string) string {
	resolvedClean := filepath.Clean(resolved)
	for _, c := range candidates {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		target, err := filepath.EvalSymlinks(c)
		if err != nil {
			continue
		}
		if filepath.Clean(target) == resolvedClean {
			return filepath.Clean(c)
		}
	}
	return resolved
}

func resolveDaemonBinary() (string, error) {
	exe, err := os.Executable()
	if err == nil {
		if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil {
			exe = resolved
		}
		tmpDir := os.TempDir()
		isGoRun := strings.Contains(exe, "go-build") ||
			(tmpDir != "" && (strings.HasPrefix(exe, tmpDir) || strings.HasPrefix(exe, "/private"+tmpDir)))
		if !isGoRun {
			var candidates []string
			if len(os.Args) > 0 {
				if invoked := invokedBinaryCandidate(os.Args[0]); invoked != "" {
					candidates = append(candidates, invoked)
				}
			}
			if p, lErr := exec.LookPath("vanguard"); lErr == nil {
				candidates = append(candidates, p)
			}
			candidates = append(candidates, "/opt/homebrew/bin/vanguard", "/usr/local/bin/vanguard")
			if home, hErr := os.UserHomeDir(); hErr == nil && home != "" {
				candidates = append(candidates, filepath.Join(home, ".local", "bin", "vanguard"))
			}
			return preferStableBinaryPath(exe, candidates), nil
		}
	}

	home, hErr := os.UserHomeDir()
	if hErr == nil {
		candidate := filepath.Join(home, ".local", "bin", "vanguard")
		if _, sErr := os.Stat(candidate); sErr == nil {
			return candidate, nil
		}
		if p, lErr := exec.LookPath("vanguard"); lErr == nil {
			return p, nil
		}
		return candidate, nil
	}

	if err != nil {
		return "", err
	}
	return exe, nil
}

func runDaemonInstall(args []string) int {
	fs := flag.NewFlagSet("daemon install", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "  %s Failed to load config: %v\n", ui.StyleRoseBold.Render("✗"), err)
		return 1
	}

	binPath, err := resolveDaemonBinary()
	if err != nil {
		fmt.Fprintf(os.Stderr, "  %s Failed to resolve executable path: %v\n", ui.StyleRoseBold.Render("✗"), err)
		return 1
	}

	if err := daemon.Install(binPath, cfg.Daemon.Port, cfg.Daemon.Interval); err != nil {
		fmt.Fprintf(os.Stderr, "  %s Failed to install daemon: %v\n", ui.StyleRoseBold.Render("✗"), err)
		return 1
	}

	outLog, errLog := daemon.LogPaths()
	fmt.Printf("  %s LaunchAgent installed (%s)\n", ui.StyleEmeraldBold.Render("✓"), daemon.LaunchdLabel)
	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("Binary:    "), ui.StyleWhiteBold.Render(binPath))
	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("Plist:     "), ui.StyleZinc.Render(daemon.PlistPath()))
	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("Stdout log:"), ui.StyleZinc.Render(outLog))
	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("Stderr log:"), ui.StyleZinc.Render(errLog))
	fmt.Printf("  %s http://127.0.0.1:%d (interval %s)\n", ui.StyleSubtle.Render("Endpoint:  "), cfg.Daemon.Port, cfg.Daemon.Interval)
	fmt.Printf("\n  %s Run %s to start the daemon now.\n\n", ui.StyleCyanBold.Render("ℹ"), ui.StyleWhiteBold.Render("vg daemon start"))
	return 0
}

func runDaemonUninstall(args []string) int {
	fs := flag.NewFlagSet("daemon uninstall", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if err := daemon.Uninstall(); err != nil {
		fmt.Fprintf(os.Stderr, "  %s Failed to uninstall daemon: %v\n", ui.StyleRoseBold.Render("✗"), err)
		return 1
	}

	fmt.Printf("  %s LaunchAgent uninstalled (%s)\n", ui.StyleEmeraldBold.Render("✓"), daemon.PlistPath())
	return 0
}

func runDaemonAction(verb string, fn func() error) int {
	if err := fn(); err != nil {
		fmt.Fprintf(os.Stderr, "  %s Failed to %s daemon: %v\n", ui.StyleRoseBold.Render("✗"), verb, err)
		return 1
	}

	past := verb + "ed"
	switch verb {
	case "stop":
		past = "stopped"
	case "start":
		past = "started"
	case "restart":
		past = "restarted"
	}
	fmt.Printf("  %s Daemon %s\n", ui.StyleEmeraldBold.Render("✓"), past)
	return 0
}

func fetchDaemonJSON(url string, timeout time.Duration, target any) error {
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(target)
}

func resolveDaemonPort(cfg config.Config, explicitPort int, portFlagSet bool) int {
	if portFlagSet && explicitPort > 0 {
		return explicitPort
	}
	return daemon.RunnerConfigFromConfig(cfg, Version).Port
}

func runDaemonStatus(args []string) int {
	fs := flag.NewFlagSet("daemon status", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "Output daemon status as JSON")
	portFlag := fs.Int("port", 0, "Override daemon HTTP port")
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
		cfg = config.DefaultConfig()
	}

	port := resolveDaemonPort(cfg, *portFlag, setFlags["port"])
	st, stateErr := daemon.QueryStatus(port)
	if st == nil {
		fmt.Fprintf(os.Stderr, "  %s Failed to query daemon status: %v\n", ui.StyleRoseBold.Render("✗"), stateErr)
		return 1
	}

	var summary *domain.ScanSummary
	if st.Healthy {
		var cached domain.ScanResult
		if err := fetchDaemonJSON(fmt.Sprintf("http://127.0.0.1:%d/api/outdated?cached=true", st.Port), 2*time.Second, &cached); err == nil {
			s := cached.Summary
			summary = &s
		}
	}
	if summary == nil && st.HasCachedScan {
		if persisted, loadErr := daemon.LoadState(); loadErr == nil && persisted != nil && persisted.LastResult != nil {
			s := persisted.LastResult.Summary
			summary = &s
		}
	}

	daemonURL := fmt.Sprintf("http://127.0.0.1:%d", st.Port)

	if *jsonOut {
		report := daemonStatusReport{
			Status:  st,
			URL:     daemonURL,
			Summary: summary,
		}
		data, encErr := json.MarshalIndent(report, "", "  ")
		if encErr != nil {
			fmt.Fprintf(os.Stderr, "JSON encoding failed: %v\n", encErr)
			return 1
		}
		fmt.Println(string(data))
		return 0
	}

	fmt.Print(ui.Banner(Version, runtime.GOOS+"/"+runtime.GOARCH))
	fmt.Printf("  %s\n", ui.StyleWhiteBold.Render("Vanguard Daemon Status"))
	fmt.Printf("  %s\n", ui.StyleSubtle.Render(strings.Repeat("─", 76)))

	installedStr := "no"
	if st.Installed {
		installedStr = "yes"
		if st.LaunchdLoaded {
			installedStr += " (launchd loaded)"
		}
	}

	runningStr := ui.StyleRoseBold.Render("stopped")
	if st.Running && st.Healthy {
		runningStr = ui.StyleEmeraldBold.Render("running (healthy)")
	} else if st.Running {
		runningStr = ui.StyleAmberBold.Render("running (HTTP unreachable)")
	}

	pidStr := "-"
	if st.PID > 0 {
		pidStr = fmt.Sprintf("%d", st.PID)
	}

	intervalStr := st.DaemonInterval
	if intervalStr == "" {
		intervalStr = cfg.Daemon.Interval
	}

	cachedStr := "none"
	if summary != nil && st.HasCachedScan {
		cachedStr = fmt.Sprintf("%d outdated (%d CVEs, %d safe, %d major)",
			summary.TotalPackages, summary.SecurityFixCount, summary.SafeCount, summary.MajorCount)
	} else if st.HasCachedScan {
		cachedStr = "available"
	}

	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("Installed:   "), ui.StyleWhiteBold.Render(installedStr))
	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("State:       "), runningStr)
	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("PID:         "), ui.StyleWhiteBold.Render(pidStr))
	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("URL:         "), ui.StyleCyanBold.Render(daemonURL))
	if st.Version != "" {
		fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("Version:     "), ui.StyleWhiteBold.Render(st.Version))
	}
	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("Interval:    "), ui.StyleWhiteBold.Render(intervalStr))
	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("Last scan:   "), ui.StyleWhiteBold.Render(formatTimestampPtr(st.LastScanAt)))
	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("Next scan:   "), ui.StyleWhiteBold.Render(formatTimestampPtr(st.NextScanAt)))
	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("Cached scan: "), ui.StyleWhiteBold.Render(cachedStr))
	if st.LastError != "" {
		fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("Last error:  "), ui.StyleRoseText.Render(st.LastError))
	}
	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("Plist path:  "), ui.StyleZinc.Render(st.PlistPath))
	fmt.Printf("  %s %s\n", ui.StyleSubtle.Render("Stdout log:  "), ui.StyleZinc.Render(st.OutLogPath))
	fmt.Printf("  %s %s\n\n", ui.StyleSubtle.Render("Stderr log:  "), ui.StyleZinc.Render(st.ErrLogPath))
	return 0
}

func formatTimestampPtr(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "never"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

func formatTimestampStr(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return "never"
	}
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return raw
	}
	return parsed.Local().Format("2006-01-02 15:04:05")
}

func runDaemonLogs(args []string) int {
	fs := flag.NewFlagSet("daemon logs", flag.ContinueOnError)
	lines := fs.Int("lines", 50, "Number of trailing log lines to display")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	outText, errText, err := daemon.ReadLogs(*lines)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  %s Failed to read daemon logs: %v\n", ui.StyleRoseBold.Render("✗"), err)
		return 1
	}

	outPath, errPath := daemon.LogPaths()
	fmt.Printf("  %s %s\n", ui.StyleCyanBold.Render("STDOUT"), ui.StyleSubtle.Render(outPath))
	fmt.Printf("  %s\n", ui.StyleSubtle.Render(strings.Repeat("─", 76)))
	if strings.TrimSpace(outText) == "" {
		fmt.Printf("  %s\n\n", ui.StyleZinc.Render("(empty)"))
	} else {
		fmt.Println(outText)
		fmt.Println()
	}

	fmt.Printf("  %s %s\n", ui.StyleRoseBold.Render("STDERR"), ui.StyleSubtle.Render(errPath))
	fmt.Printf("  %s\n", ui.StyleSubtle.Render(strings.Repeat("─", 76)))
	if strings.TrimSpace(errText) == "" {
		fmt.Printf("  %s\n\n", ui.StyleZinc.Render("(empty)"))
	} else {
		fmt.Println(errText)
		fmt.Println()
	}

	return 0
}

func runStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "Output cached status as JSON")
	portFlag := fs.Int("port", 0, "Override daemon HTTP port")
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
		cfg = config.DefaultConfig()
	}

	port := resolveDaemonPort(cfg, *portFlag, setFlags["port"])
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	timeout := 2 * time.Second

	out := statusOutput{
		Source:         "none",
		URL:            baseURL,
		Port:           port,
		DaemonInterval: cfg.Daemon.Interval,
		Packages:       []domain.Package{},
	}

	var apiStatus apiStatusPayload
	if err := fetchDaemonJSON(baseURL+"/api/status", timeout, &apiStatus); err == nil && apiStatus.Status == "ok" {
		out.DaemonOnline = true
		out.Source = "daemon"
		out.Version = apiStatus.Version
		out.LastScanAt = apiStatus.LastScanAt
		out.NextScanAt = apiStatus.NextScanAt
		if apiStatus.DaemonInterval != "" {
			out.DaemonInterval = apiStatus.DaemonInterval
		}
		out.HasCachedScan = apiStatus.HasCachedScan

		var cached domain.ScanResult
		if err := fetchDaemonJSON(baseURL+"/api/outdated?cached=true", timeout, &cached); err == nil {
			out.Summary = cached.Summary
			if cached.Packages != nil {
				out.Packages = cached.Packages
			}
		}
	} else {
		if persisted, loadErr := daemon.LoadState(); loadErr == nil && persisted != nil {
			out.Version = persisted.Version
			out.LastError = persisted.LastError
			if !persisted.LastScanAt.IsZero() {
				out.LastScanAt = persisted.LastScanAt.UTC().Format(time.RFC3339)
			}
			if !persisted.NextScanAt.IsZero() {
				out.NextScanAt = persisted.NextScanAt.UTC().Format(time.RFC3339)
			}
			if persisted.LastResult != nil {
				out.Source = "cached_state"
				out.HasCachedScan = true
				out.Summary = persisted.LastResult.Summary
				if persisted.LastResult.Packages != nil {
					out.Packages = persisted.LastResult.Packages
				}
			}
		}
	}

	if *jsonOut {
		data, encErr := json.MarshalIndent(out, "", "  ")
		if encErr != nil {
			fmt.Fprintf(os.Stderr, "JSON encoding failed: %v\n", encErr)
			return 1
		}
		fmt.Println(string(data))
		return 0
	}

	fmt.Print(ui.Banner(Version, runtime.GOOS+"/"+runtime.GOARCH))

	if out.DaemonOnline {
		verTag := ""
		if out.Version != "" {
			verTag = " v" + out.Version
		}
		fmt.Printf("  %s %s\n",
			ui.StyleEmeraldBold.Render("● Daemon online"),
			ui.StyleSubtle.Render(fmt.Sprintf("(%s%s · interval %s)", out.URL, verTag, out.DaemonInterval)),
		)
	} else {
		fmt.Printf("  %s %s\n",
			ui.StyleAmberBold.Render("○ Daemon offline"),
			ui.StyleSubtle.Render(fmt.Sprintf("(%s unreachable · showing persisted state)", out.URL)),
		)
	}
	fmt.Printf("  %s %s  %s  %s %s\n",
		ui.StyleSubtle.Render("Last scan:"),
		ui.StyleWhiteBold.Render(formatTimestampStr(out.LastScanAt)),
		ui.StyleSubtle.Render("│"),
		ui.StyleSubtle.Render("Next scan:"),
		ui.StyleWhiteBold.Render(formatTimestampStr(out.NextScanAt)),
	)
	if out.LastError != "" {
		fmt.Printf("  %s %s\n", ui.StyleRoseBold.Render("Last error:"), ui.StyleRoseText.Render(out.LastError))
	}

	if !out.HasCachedScan {
		fmt.Printf("\n  %s %s\n\n",
			ui.StyleZinc.Render("ℹ"),
			ui.StyleZinc.Render("No cached scan available yet. Run 'vg check' or 'vg daemon start'."),
		)
		return 0
	}

	if len(out.Packages) == 0 {
		fmt.Printf("\n  %s✓ All packages are up to date and clean of known vulnerabilities.%s\n\n", ui.Emerald, ui.Reset)
		return 0
	}

	mgrWidth, nameWidth, verWidth := computeColumnWidths(out.Packages)
	var cves, safes, majors, others []domain.Package
	for _, p := range out.Packages {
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
		for _, p := range pkgs {
			fmt.Print(formatPackageRow(p, mgrWidth, nameWidth, verWidth))
		}
	}

	printGroup("CRITICAL & SECURITY ADVISORIES", cves, ui.Rose)
	printGroup("SAFE MINOR & PATCH UPDATES", safes, ui.Emerald)
	printGroup("MAJOR BREAKING UPDATES", majors, ui.Amber)
	printGroup("OTHER PACKAGES", others, ui.Zinc)

	sep := ui.StyleSubtle.Render(" │ ")
	summaryText := strings.Join([]string{
		"Total: " + ui.StyleWhiteBold.Render(fmt.Sprintf("%d", out.Summary.TotalPackages)),
		"Critical: " + ui.StyleRoseBold.Render(fmt.Sprintf("%d", out.Summary.CriticalCount)),
		"High: " + ui.StyleOrangeBold.Render(fmt.Sprintf("%d", out.Summary.HighCount)),
		"Med: " + ui.StyleAmberBold.Render(fmt.Sprintf("%d", out.Summary.MediumCount)),
		"Safe: " + ui.StyleEmeraldBold.Render(fmt.Sprintf("%d", out.Summary.SafeCount)),
		"Major: " + ui.StyleAmberBold.Render(fmt.Sprintf("%d", out.Summary.MajorCount)),
		"Pinned: " + ui.StyleZinc.Render(fmt.Sprintf("%d", out.Summary.PinnedCount)),
	}, sep)

	divider := ui.StyleSubtle.Render(strings.Repeat("─", 76))
	fmt.Printf("\n  %s\n  %s\n\n", divider, summaryText)
	return 0
}

func findVanguardAppBundle() string {
	var candidates []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, "Applications", "Vanguard.app"))
	}
	candidates = append(candidates, "/Applications/Vanguard.app")

	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && info.IsDir() {
			return c
		}
	}
	return ""
}

func runApp(args []string) int {
	fs := flag.NewFlagSet("app", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if runtime.GOOS != "darwin" {
		fmt.Fprintf(os.Stderr, "  %s Vanguard.app is only supported on macOS (current platform: %s). Use 'vg dashboard' instead.\n",
			ui.StyleRoseBold.Render("✗"), runtime.GOOS)
		return 1
	}

	appPath := findVanguardAppBundle()
	if appPath == "" {
		fmt.Fprintf(os.Stderr, "  %s Vanguard.app not found in ~/Applications or /Applications.\n", ui.StyleRoseBold.Render("✗"))
		fmt.Fprintf(os.Stderr, "  %s Build and install the macOS app with: %s\n",
			ui.StyleCyanBold.Render("ℹ"), ui.StyleWhiteBold.Render("task install:mac"))
		return 1
	}

	if err := exec.Command("open", "-a", appPath).Run(); err != nil {
		fmt.Fprintf(os.Stderr, "  %s Failed to open %s: %v\n", ui.StyleRoseBold.Render("✗"), appPath, err)
		return 1
	}

	fmt.Printf("  %s Launched %s\n", ui.StyleEmeraldBold.Render("✓"), appPath)
	return 0
}

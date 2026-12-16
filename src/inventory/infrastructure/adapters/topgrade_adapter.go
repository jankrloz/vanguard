package adapters

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	invdomain "github.com/jankrloz/vanguard/src/inventory/domain"
	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

// topgradeExclusiveSteps maps Topgrade dry-run section titles to Topgrade --only step names
// for ecosystems MPM either declines or lacks outdated detection for.
var topgradeExclusiveSteps = map[string]struct {
	step string
	desc string
}{
	"macOS system update":           {step: "system", desc: "macOS operating system and security updates (softwareupdate)"},
	"Sparkle":                       {step: "sparkle", desc: "macOS application Sparkle appcast updates"},
	"Tailscale":                     {step: "tailscale", desc: "Tailscale mesh VPN client update"},
	"Containers":                    {step: "containers", desc: "Container runtime images and volumes"},
	"Claude Code":                   {step: "claude_code", desc: "Claude Code CLI self-update"},
	"Claude Code Plugins":           {step: "claude_code_plugins", desc: "Claude Code marketplace plugins"},
	"Antigravity CLI":               {step: "antigravity_cli", desc: "Antigravity CLI (agy) self-update"},
	"Antigravity":                   {step: "antigravity", desc: "Antigravity IDE extensions"},
	"Antigravity IDE":               {step: "antigravity_ide", desc: "Antigravity IDE application"},
	"Cursor extensions":             {step: "cursor", desc: "Cursor editor extensions"},
	"Cursor Agent":                  {step: "cursor_agent", desc: "Cursor Agent CLI self-update"},
	"Codex":                         {step: "codex", desc: "OpenAI Codex CLI self-update"},
	"Hermes Agent":                  {step: "hermes_agent", desc: "Hermes Agent CLI self-update"},
	"OpenCode":                      {step: "opencode", desc: "OpenCode plugins and extensions"},
	"pi":                            {step: "pi", desc: "Pi coding agent CLI and extensions"},
	"Vite+":                         {step: "vite_plus", desc: "Vite+ unified web toolchain"},
	"GitHub CLI Extensions":         {step: "github_cli_extensions", desc: "GitHub CLI (gh) extensions"},
	"GitHub CLI Skills":             {step: "github_cli_skills", desc: "GitHub CLI (gh) agent skills"},
	"Visual Studio Code extensions": {step: "vscode", desc: "Visual Studio Code extensions"},
	"Windsurf extensions":           {step: "windsurf", desc: "Windsurf editor extensions"},
	"Zed":                           {step: "zed", desc: "Zed editor update"},
	"Cargo":                         {step: "cargo", desc: "Rust cargo-update binaries"},
	"Fisher":                        {step: "fisher", desc: "Fish shell Fisher plugins"},
	"Ollama":                        {step: "ollama", desc: "Ollama local LLM models"},
	"tldr":                          {step: "tldr", desc: "tldr man-page cache"},
}

// TopgradeAdapter probes Topgrade (Tier 2) and macOS softwareupdate for ecosystems MPM does not cover.
type TopgradeAdapter struct{}

func NewTopgradeAdapter() *TopgradeAdapter {
	return &TopgradeAdapter{}
}

func (a *TopgradeAdapter) Name() string {
	return "topgrade"
}

func (a *TopgradeAdapter) Scan(ctx context.Context, ignoredManagers []string, onEvent shareddomain.EventCallback) ([]shareddomain.Package, error) {
	if isManagerIgnored("topgrade", ignoredManagers) {
		return nil, nil
	}
	if _, err := exec.LookPath("topgrade"); err != nil {
		return nil, nil
	}

	var (
		wg           sync.WaitGroup
		out          []byte
		err          error
		pendingMacOS bool
	)

	wg.Add(1)
	go func() {
		defer wg.Done()
		subCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		out, err = runLoggedCommand(subCtx, onEvent, "topgrade", "--dry-run", "--no-retry")
	}()

	if !isManagerIgnored("macos", ignoredManagers) && !isManagerIgnored("system", ignoredManagers) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pendingMacOS = hasPendingMacOSUpdates(ctx, onEvent)
		}()
	}

	wg.Wait()

	if err != nil && len(out) == 0 {
		return nil, nil
	}

	return ParseTopgradeDryRun(bytes.NewReader(out), ignoredManagers, pendingMacOS), nil
}

// hasPendingMacOSUpdates checks if Apple softwareupdate reports any pending OS updates.
func hasPendingMacOSUpdates(ctx context.Context, onEvent shareddomain.EventCallback) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	if _, err := exec.LookPath("softwareupdate"); err != nil {
		return false
	}
	subCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := runLoggedCommand(subCtx, onEvent, "softwareupdate", "--list")
	if err != nil && len(out) == 0 {
		return false
	}
	text := string(out)
	return !strings.Contains(text, "No new software available") && strings.Contains(text, "* Label:")
}

var topgradeHeaderRe = regexp.MustCompile(`^――\s+\d{2}:\d{2}:\d{2}\s+-\s+(.+?)\s+――$`)

// ParseTopgradeDryRun parses `topgrade --dry-run` output into actionable Tier 2 packages,
// filtering out steps already covered by MPM or lacking actionable dry-run commands.
func ParseTopgradeDryRun(r io.Reader, ignoredManagers []string, hasMacOSUpdates bool) []shareddomain.Package {
	type section struct {
		title       string
		hasDryRun   bool
		dryRunLines []string
	}

	var sections []section
	var current *section
	failedSteps := make(map[string]bool)
	inSummary := false

	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if m := topgradeHeaderRe.FindStringSubmatch(line); len(m) == 2 {
			title := strings.TrimSpace(m[1])
			if title == "Summary" {
				inSummary = true
				current = nil
				continue
			}
			inSummary = false
			sections = append(sections, section{title: title})
			current = &sections[len(sections)-1]
			continue
		}
		if inSummary {
			if idx := strings.Index(line, ":"); idx != -1 {
				stepLabel := strings.TrimSpace(line[:idx])
				status := strings.TrimSpace(line[idx+1:])
				if strings.EqualFold(status, "FAILED") {
					failedSteps[stepLabel] = true
				}
			}
			continue
		}
		if current != nil && strings.HasPrefix(line, "Dry running:") {
			current.hasDryRun = true
			current.dryRunLines = append(current.dryRunLines, strings.TrimSpace(strings.TrimPrefix(line, "Dry running:")))
		}
	}

	var pkgs []shareddomain.Package
	seen := make(map[string]bool)

	for _, sec := range sections {
		if !sec.hasDryRun || failedSteps[sec.title] {
			continue
		}

		// Special case: Topgrade's `uv` step performs `uv self update` (MPM only handles venv/uvx)
		if sec.title == "uv" {
			hasSelf := false
			for _, cmd := range sec.dryRunLines {
				if strings.Contains(cmd, "self update") {
					hasSelf = true
					break
				}
			}
			if !hasSelf || isManagerIgnored("uv", ignoredManagers) {
				continue
			}
			if !seen["uv"] {
				seen["uv"] = true
				pkgs = append(pkgs, shareddomain.Package{
					ID:             "topgrade:uv",
					Name:           "uv",
					Manager:        "topgrade",
					CurrentVersion: probeToolVersion("uv", "--version"),
					LatestVersion:  "latest",
					ChangeType:     shareddomain.ChangeUnknown,
					Safe:           false,
					Selected:       false,
					Description:    "uv Python package manager self-update",
					SourceURL:      invdomain.DeriveSourceURL("uv", "uv"),
				})
			}
			continue
		}

		meta, ok := topgradeExclusiveSteps[sec.title]
		if !ok {
			continue
		}
		if meta.step == "system" && !hasMacOSUpdates {
			continue
		}
		if isManagerIgnored(meta.step, ignoredManagers) || isManagerIgnored(sec.title, ignoredManagers) {
			continue
		}
		if seen[meta.step] {
			continue
		}
		seen[meta.step] = true

		// Only system (verified via softwareupdate --list) has confirmed pending updates;
		// self-updaters merely emit `Dry running:` with no outdated check.
		verifiedPending := meta.step == "system"
		changeType := shareddomain.ChangeUnknown
		if verifiedPending {
			changeType = shareddomain.ChangeMinor
		}

		curVer := detectLocalStepVersion(meta.step)
		pkgs = append(pkgs, shareddomain.Package{
			ID:             "topgrade:" + meta.step,
			Name:           meta.step,
			Manager:        "topgrade",
			CurrentVersion: curVer,
			LatestVersion:  "latest",
			ChangeType:     changeType,
			Safe:           verifiedPending,
			Selected:       verifiedPending,
			Description:    meta.desc,
			SourceURL:      invdomain.DeriveSourceURL(meta.step, meta.step),
		})
	}

	return pkgs
}

func detectLocalStepVersion(step string) string {
	switch step {
	case "claude_code":
		return probeToolVersion("claude", "--version")
	case "antigravity_cli":
		return probeToolVersion("agy", "--version")
	case "hermes_agent":
		return readHermesLocalVersion()
	case "cursor_agent":
		return probeToolVersion("cursor-agent", "--version")
	case "codex":
		return probeToolVersion("codex", "--version")
	case "opencode":
		return probeToolVersion("opencode", "--version")
	case "pi":
		return probeToolVersion("pi", "--version")
	case "vite_plus":
		return probeToolVersion("vp", "--version")
	default:
		return "installed"
	}
}

// readHermesLocalVersion reads the local Hermes version from ~/.hermes/hermes-agent
// without spawning `hermes --version` (which blocks on git ls-remote).
func readHermesLocalVersion() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "installed"
	}
	stampPath := filepath.Join(home, ".hermes", "hermes-agent", "install-stamp.json")
	data, err := os.ReadFile(stampPath)
	if err != nil {
		return "installed"
	}
	var stamp struct {
		DisplayVersion string `json:"displayVersion"`
		BaseVersion    string `json:"baseVersion"`
	}
	if json.Unmarshal(data, &stamp) != nil {
		return "installed"
	}
	for _, candidate := range []string{stamp.DisplayVersion, stamp.BaseVersion} {
		if m := semverExtractRe.FindStringSubmatch(candidate); len(m) == 2 {
			return m[1]
		}
	}
	return "installed"
}

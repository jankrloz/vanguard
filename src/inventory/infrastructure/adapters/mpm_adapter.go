package adapters

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	invdomain "github.com/jankrloz/vanguard/src/inventory/domain"
	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

// MPMAdapter discovers outdated packages via meta-package-manager (Tier 1).
type MPMAdapter struct{}

func NewMPMAdapter() *MPMAdapter {
	return &MPMAdapter{}
}

func (a *MPMAdapter) Name() string {
	return "mpm"
}

func (a *MPMAdapter) Scan(ctx context.Context, ignoredManagers []string, onEvent shareddomain.EventCallback) ([]shareddomain.Package, error) {
	syncPackageManagers(ctx, ignoredManagers, onEvent)

	scanCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()

	args := append(buildMPMIgnoreArgs(ignoredManagers), "outdated", "--columns", "manager_id,package_id,installed_version,latest_version")

	out, err := runLoggedCommand(scanCtx, onEvent, "mpm", args...)
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("mpm outdated failed: %w", err)
	}

	return ParseMPMOutput(bytes.NewReader(out)), nil
}

func hasBunGlobalPackageJSON() bool {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(home, ".bun", "install", "global", "package.json"))
	return err == nil && !info.IsDir()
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

func buildMPMIgnoreArgs(ignoredManagers []string) []string {
	args := []string{"--accessible", "--no-color"}
	hasCPAN := false
	hasGem := false
	hasUV := false
	hasBun := false
	for _, ign := range ignoredManagers {
		if !shareddomain.IsSafeIdentifier(ign) {
			continue
		}
		args = append(args, "--no-"+ign)
		switch strings.ToLower(ign) {
		case "cpan":
			hasCPAN = true
		case "gem":
			hasGem = true
		case "uv":
			hasUV = true
		case "bun":
			hasBun = true
		}
	}
	if !hasCPAN {
		args = append(args, "--no-cpan")
	}
	if !hasGem && isMacOSSystemGem() {
		args = append(args, "--no-gem")
	}
	if !hasUV && os.Getenv("VIRTUAL_ENV") == "" {
		args = append(args, "--no-uv")
	}
	if !hasBun && !hasBunGlobalPackageJSON() {
		args = append(args, "--no-bun")
	}
	return args
}

// syncPackageManagers refreshes upstream package indexes (Tier 1 MPM sync) prior to scanning.
func syncPackageManagers(ctx context.Context, ignoredManagers []string, onEvent shareddomain.EventCallback) {
	if _, err := exec.LookPath("mpm"); err != nil {
		return
	}

	syncCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	args := append(buildMPMIgnoreArgs(ignoredManagers), "sync")

	_, _ = runLoggedCommand(syncCtx, onEvent, "mpm", args...)
}

func runeIndex(s, substr string) int {
	idx := strings.Index(s, substr)
	if idx < 0 {
		return -1
	}
	return len([]rune(s[:idx]))
}

func sliceColumn(runes []rune, start, end int) string {
	if start < 0 || start >= len(runes) {
		return ""
	}
	if end < 0 || end > len(runes) {
		end = len(runes)
	}
	if end <= start {
		return ""
	}
	return strings.TrimSpace(string(runes[start:end]))
}

// ParseMPMOutput parses tabular output from `mpm --accessible --no-color outdated`.
func ParseMPMOutput(r io.Reader) []shareddomain.Package {
	type rawMPMRow struct {
		mgr       string
		pkgID     string
		installed string
		latest    string
	}

	var rows []rawMPMRow
	scanner := bufio.NewScanner(r)

	inTable := false
	colPkg, colInst, colLat := -1, -1, -1

	for scanner.Scan() {
		rawLine := scanner.Text()
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "warning:") || strings.HasPrefix(line, "error:") {
			continue
		}

		if strings.HasPrefix(line, "Manager") && strings.Contains(line, "Package ID") {
			inTable = true
			colPkg = runeIndex(rawLine, "Package ID")
			colInst = runeIndex(rawLine, "Installed version")
			colLat = runeIndex(rawLine, "Latest version")
			continue
		}

		if strings.Contains(line, "packages total") {
			break
		}

		if !inTable {
			continue
		}

		hasLeadingSpace := len(rawLine) > 0 && (rawLine[0] == ' ' || rawLine[0] == '\t')
		fields := strings.Fields(line)

		if hasLeadingSpace && len(rows) > 0 && len(fields) < 4 {
			last := &rows[len(rows)-1]
			if colPkg > 0 && colInst > colPkg && colLat > colInst {
				runes := []rune(rawLine)
				if pkgPart := sliceColumn(runes, colPkg, colInst); pkgPart != "" {
					last.pkgID += pkgPart
				}
				if instPart := sliceColumn(runes, colInst, colLat); instPart != "" {
					last.installed += instPart
				}
				if latPart := sliceColumn(runes, colLat, len(runes)); latPart != "" {
					last.latest += latPart
				}
			} else if len(fields) == 2 {
				last.installed += fields[0]
				last.latest += fields[1]
			} else if len(fields) == 1 {
				last.latest += fields[0]
			}
			continue
		}

		if len(fields) >= 4 {
			rows = append(rows, rawMPMRow{
				mgr:       fields[0],
				pkgID:     fields[1],
				installed: fields[2],
				latest:    fields[3],
			})
		}
	}

	packages := make([]shareddomain.Package, 0, len(rows))
	for _, row := range rows {
		if row.installed == row.latest {
			continue
		}
		if strings.EqualFold(row.mgr, "uvx") && isGitOrPathUVXTool(row.pkgID) {
			continue
		}

		changeType, safe := shareddomain.ClassifyChange(row.installed, row.latest)
		packages = append(packages, shareddomain.Package{
			ID:             fmt.Sprintf("%s:%s", row.mgr, row.pkgID),
			Name:           row.pkgID,
			Manager:        row.mgr,
			CurrentVersion: row.installed,
			LatestVersion:  row.latest,
			ChangeType:     changeType,
			Safe:           safe,
			Pinned:         false,
			Selected:       safe,
			SourceURL:      invdomain.DeriveSourceURL(row.mgr, row.pkgID),
		})
	}

	return packages
}

// isGitOrPathUVXTool checks if a uvx tool was installed from a Git repository or local path
// rather than PyPI, avoiding false-positive PyPI version mismatches reported by mpm.
func isGitOrPathUVXTool(pkgID string) bool {
	if !shareddomain.IsSafeIdentifier(pkgID) {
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

package adapters

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	invdomain "github.com/jankrloz/vanguard/src/inventory/domain"
	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

// APMAdapter probes `apm outdated` (Tier 4B) for Agent Package Manager dependencies.
type APMAdapter struct{}

func NewAPMAdapter() *APMAdapter {
	return &APMAdapter{}
}

func (a *APMAdapter) Name() string {
	return "apm"
}

func (a *APMAdapter) Scan(ctx context.Context, ignoredManagers []string, onEvent shareddomain.EventCallback) ([]shareddomain.Package, error) {
	if isManagerIgnored("apm", ignoredManagers) || !hasAPMManifest(".") {
		return nil, nil
	}
	if _, err := exec.LookPath("apm"); err != nil {
		return nil, nil
	}
	verCtx, verCancel := context.WithTimeout(ctx, 2*time.Second)
	verOut, verErr := exec.CommandContext(verCtx, "apm", "--version").CombinedOutput()
	verCancel()
	if verErr == nil && strings.Contains(string(verOut), "Agent Package Manager") {
		subCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		out, _ := runLoggedCommand(subCtx, onEvent, "apm", "outdated")
		return ParseAPMOutdatedOutput(bytes.NewReader(out)), nil
	}
	return nil, nil
}

func hasAPMManifest(dir string) bool {
	for _, name := range []string{"apm.yml", "apm.lock"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			return true
		}
	}
	return false
}

// ParseAPMOutdatedOutput parses `apm outdated` tabular/bullet output for Agent Package Manager.
func ParseAPMOutdatedOutput(r io.Reader) []shareddomain.Package {
	var pkgs []shareddomain.Package
	seen := make(map[string]bool)

	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "[") || strings.HasPrefix(line, "─") || strings.HasPrefix(line, "Package") {
			continue
		}
		cleaned := strings.ReplaceAll(line, "->", " ")
		cleaned = strings.ReplaceAll(cleaned, "→", " ")
		fields := strings.Fields(cleaned)
		if len(fields) >= 3 && shareddomain.IsSafeIdentifier(fields[0]) {
			name, cur, lat := fields[0], fields[1], fields[2]
			if cur == lat || seen[name] {
				continue
			}
			seen[name] = true
			changeType, safe := shareddomain.ClassifyChange(cur, lat)
			pkgs = append(pkgs, shareddomain.Package{
				ID:             "apm:" + name,
				Name:           name,
				Manager:        "apm",
				CurrentVersion: cur,
				LatestVersion:  lat,
				ChangeType:     changeType,
				Safe:           safe,
				Selected:       safe,
				Description:    "Agent Package Manager (APM) dependency",
				SourceURL:      invdomain.DeriveSourceURL("apm", name),
			})
		}
	}
	return pkgs
}

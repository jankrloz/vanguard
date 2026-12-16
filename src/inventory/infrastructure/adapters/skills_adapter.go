package adapters

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"time"

	invdomain "github.com/jankrloz/vanguard/src/inventory/domain"
	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

// SkillsAdapter probes `skills check` (Tier 4A) for global agent skill updates.
type SkillsAdapter struct{}

func NewSkillsAdapter() *SkillsAdapter {
	return &SkillsAdapter{}
}

func (a *SkillsAdapter) Name() string {
	return "skills"
}

func (a *SkillsAdapter) Scan(ctx context.Context, ignoredManagers []string, onEvent shareddomain.EventCallback) ([]shareddomain.Package, error) {
	if isManagerIgnored("skills", ignoredManagers) {
		return nil, nil
	}
	if _, err := exec.LookPath("skills"); err != nil {
		return nil, nil
	}
	subCtx, cancel := context.WithTimeout(ctx, 65*time.Second)
	defer cancel()
	out, _ := runLoggedCommand(subCtx, onEvent, "skills", "check")
	return ParseSkillsCheckOutput(bytes.NewReader(out)), nil
}

var (
	ansiEscapeRe            = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)
	skillsUpdateLineRe      = regexp.MustCompile(`^[•\-\*]\s+([A-Za-z0-9_.:-]+(?:/[A-Za-z0-9_.:-]+)*)`)
	skillsArrowUpdateLineRe = regexp.MustCompile(`^↑\s+([A-Za-z0-9_.:-]+(?:/[A-Za-z0-9_.:-]+)*)\s+has an update\b`)
)

// ParseSkillsCheckOutput parses `skills check` output for skills with available updates.
func ParseSkillsCheckOutput(r io.Reader) []shareddomain.Package {
	var pkgs []shareddomain.Package
	seen := make(map[string]bool)
	inUpdates := false

	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(ansiEscapeRe.ReplaceAllString(sc.Text(), ""))
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "available update") || strings.Contains(lower, "updates available") {
			inUpdates = true
			continue
		}
		if strings.HasPrefix(lower, "warning:") || strings.Contains(lower, "deleted upstream") {
			inUpdates = false
			continue
		}

		var name string
		if m := skillsArrowUpdateLineRe.FindStringSubmatch(line); len(m) == 2 {
			name = m[1]
		} else if inUpdates {
			if m := skillsUpdateLineRe.FindStringSubmatch(line); len(m) == 2 {
				name = m[1]
			}
		}
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		pkgs = append(pkgs, shareddomain.Package{
			ID:             "skills:" + name,
			Name:           name,
			Manager:        "skills",
			CurrentVersion: "installed",
			LatestVersion:  "latest",
			ChangeType:     shareddomain.ChangeMinor,
			Safe:           true,
			Selected:       true,
			Description:    fetchSkillDescription(name),
			SourceURL:      invdomain.DeriveSourceURL("skills", name),
		})
	}
	return pkgs
}

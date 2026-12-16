package vanguard_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const modulePrefix = "github.com/jankrloz/vanguard/"

var validLayers = map[string]bool{
	"domain":         true,
	"application":    true,
	"infrastructure": true,
	"presentation":   true,
}

var domainForbiddenStdlib = map[string]bool{
	"os":            true,
	"os/exec":       true,
	"net":           true,
	"net/http":      true,
	"io/fs":         true,
	"path/filepath": true,
	"syscall":       true,
}

var applicationForbiddenStdlib = map[string]bool{
	"os":       true,
	"os/exec":  true,
	"net":      true,
	"net/http": true,
	"syscall":  true,
}

type srcLocation struct {
	context string
	layer   string
}

func parseSrcLocation(relPath string) (srcLocation, bool) {
	parts := strings.Split(filepath.ToSlash(relPath), "/")
	if len(parts) < 3 || parts[0] != "src" {
		return srcLocation{}, false
	}
	return srcLocation{
		context: parts[1],
		layer:   parts[2],
	}, true
}

func isStdlib(imp string) bool {
	first := imp
	if idx := strings.IndexByte(imp, '/'); idx != -1 {
		first = imp[:idx]
	}
	return !strings.Contains(first, ".")
}

func TestKLayeredArchitecture(t *testing.T) {
	fset := token.NewFileSet()
	checkedFiles := 0

	for _, root := range []string{"src", "apps"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "node_modules" || d.Name() == "dist" || d.Name() == "target" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") {
				return nil
			}

			checkedFiles++
			file, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if parseErr != nil {
				t.Errorf("failed to parse %s: %v", path, parseErr)
				return nil
			}

			slashPath := filepath.ToSlash(path)
			for _, impSpec := range file.Imports {
				impPath, unquoteErr := strconv.Unquote(impSpec.Path.Value)
				if unquoteErr != nil {
					t.Errorf("%s: invalid import literal %s", slashPath, impSpec.Path.Value)
					continue
				}
				validateImport(t, slashPath, impPath)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}

	if checkedFiles == 0 {
		t.Fatal("expected at least one Go file under src/ or apps/")
	}
}

func validateImport(t *testing.T, filePath, impPath string) {
	t.Helper()

	isInternal := strings.HasPrefix(impPath, modulePrefix)
	relImp := strings.TrimPrefix(impPath, modulePrefix)

	// apps/web must only use stdlib (embed, io/fs)
	if strings.HasPrefix(filePath, "apps/web/") {
		if !isStdlib(impPath) {
			t.Errorf("%s: apps/web must only import stdlib, got %q", filePath, impPath)
		}
		return
	}

	// apps/cli/presentation/... must stay presentation-only (no bounded context internals)
	if strings.HasPrefix(filePath, "apps/cli/presentation/") {
		if isInternal {
			if !strings.HasPrefix(relImp, "apps/cli/presentation/") && !strings.HasPrefix(relImp, "src/shared/domain") {
				t.Errorf("%s: cli presentation may not import %q", filePath, impPath)
			}
		}
		return
	}

	// apps/cli root is the composition root: allowed to wire all contexts and adapters
	if strings.HasPrefix(filePath, "apps/cli/") {
		return
	}

	// Everything under src/ must follow src/<context>/<layer>/...
	loc, ok := parseSrcLocation(filePath)
	if !ok || !validLayers[loc.layer] {
		t.Errorf("%s: file under src/ must live in src/<context>/{domain,application,infrastructure,presentation}/", filePath)
		return
	}

	// No src/ package may import apps/
	if isInternal && strings.HasPrefix(relImp, "apps/") {
		t.Errorf("%s: src/ layer may not import apps/ package %q", filePath, impPath)
		return
	}

	// Enforce stdlib/external restrictions for domain and application
	switch loc.layer {
	case "domain":
		if !isInternal {
			if !isStdlib(impPath) {
				t.Errorf("%s: domain layer may not import third-party package %q", filePath, impPath)
				return
			}
			if domainForbiddenStdlib[impPath] {
				t.Errorf("%s: domain layer may not import %q", filePath, impPath)
				return
			}
		}
	case "application":
		if !isInternal {
			if !isStdlib(impPath) {
				t.Errorf("%s: application layer may not import third-party package %q", filePath, impPath)
				return
			}
			if applicationForbiddenStdlib[impPath] {
				t.Errorf("%s: application layer may not import %q", filePath, impPath)
				return
			}
		}
	}

	if !isInternal {
		return
	}

	targetLoc, targetOK := parseSrcLocation(relImp + "/_")
	if !targetOK || !validLayers[targetLoc.layer] {
		t.Errorf("%s: internal import %q does not target a valid src/<context>/<layer> package", filePath, impPath)
		return
	}

	// Cross-context ban: contexts may only import their own context or shared
	if loc.context == "shared" && targetLoc.context != "shared" {
		t.Errorf("%s: src/shared may not import bounded context %q (%q)", filePath, targetLoc.context, impPath)
		return
	}
	if loc.context != "shared" && targetLoc.context != loc.context && targetLoc.context != "shared" {
		t.Errorf("%s: cross-context import from %q to %q is forbidden (%q); use ports in src/shared/domain", filePath, loc.context, targetLoc.context, impPath)
		return
	}

	// Layer dependency rules
	switch loc.layer {
	case "domain":
		if targetLoc.layer != "domain" {
			t.Errorf("%s: domain layer may only import domain or shared/domain, got %q", filePath, impPath)
		}
	case "application":
		if targetLoc.layer != "application" && targetLoc.layer != "domain" {
			t.Errorf("%s: application layer may only import application/domain or shared/{application,domain}, got %q", filePath, impPath)
		}
	case "infrastructure":
		if targetLoc.context == loc.context && targetLoc.layer == "presentation" {
			t.Errorf("%s: infrastructure layer may not import presentation (%q)", filePath, impPath)
		}
	case "presentation":
		if targetLoc.context == loc.context && targetLoc.layer != "presentation" && targetLoc.layer != "application" {
			t.Errorf("%s: presentation layer may only import presentation, application, or shared/*, got %q", filePath, impPath)
		}
	}
}

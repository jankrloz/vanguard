package adapters

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	orchapp "github.com/jankrloz/vanguard/src/orchestration/application"
	orchdomain "github.com/jankrloz/vanguard/src/orchestration/domain"
	"github.com/jankrloz/vanguard/src/orchestration/infrastructure/persistence/history"
	domain "github.com/jankrloz/vanguard/src/shared/domain"
	"github.com/jankrloz/vanguard/src/shared/infrastructure/privilege"
)

func newTestExecutor() *orchapp.Executor {
	return orchapp.NewExecutor(NewTieredUpgradeAdapter(), NewSystemCommandsAdapter(), history.NewJSONLStore())
}

func TestExecutorContextCancellation(t *testing.T) {
	t.Setenv("VANGUARD_STATE_DIR", t.TempDir())

	exec := newTestExecutor()
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	pkgs := []domain.Package{
		{
			ID:             "npm:test",
			Name:           "test",
			Manager:        "npm",
			CurrentVersion: "1.0.0",
			LatestVersion:  "1.0.1",
		},
	}

	var events []domain.UpgradeEvent
	err := exec.ExecuteUpgrades(ctx, pkgs, func(ev domain.UpgradeEvent) {
		events = append(events, ev)
	})

	if err == nil {
		t.Fatalf("expected context cancellation error, got nil")
	}

	if len(events) == 0 {
		t.Fatalf("expected at least start event")
	}
}

func TestExecutorHistoryIntegration(t *testing.T) {
	stateDir := t.TempDir()
	t.Setenv("VANGUARD_STATE_DIR", stateDir)

	entry := history.Entry{
		Timestamp:   time.Now(),
		PackageID:   "npm:sample",
		Manager:     "npm",
		FromVersion: "1.0.0",
		ToVersion:   "1.0.1",
		Status:      "ok",
	}

	if err := history.Append(entry); err != nil {
		t.Fatalf("Append history: %v", err)
	}

	entries, err := history.ReadRecent(10)
	if err != nil {
		t.Fatalf("ReadRecent: %v", err)
	}

	if len(entries) != 1 || entries[0].PackageID != "npm:sample" {
		t.Fatalf("unexpected history entries: %+v", entries)
	}
}

func TestMPMPrimaryWithSilentNativeFallback(t *testing.T) {
	stateDir := t.TempDir()
	binDir := t.TempDir()
	t.Setenv("VANGUARD_STATE_DIR", stateDir)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	// Create fake mpm that fails on custom tap brew formula (exiting 0 with "not recognized" error)
	mpmScript := filepath.Join(binDir, "mpm")
	if err := os.WriteFile(mpmScript, []byte("#!/bin/sh\necho \"error: anomalyco/tap/opencode-v2 is not recognized by any of the selected managers. Skip it.\"\nexit 0\n"), 0755); err != nil {
		t.Fatalf("write fake mpm: %v", err)
	}

	// Create fake brew that succeeds natively
	brewScript := filepath.Join(binDir, "brew")
	if err := os.WriteFile(brewScript, []byte("#!/bin/sh\necho \"==> Upgrading anomalyco/tap/opencode-v2 2.2.0 -> 2.2.1\"\nexit 0\n"), 0755); err != nil {
		t.Fatalf("write fake brew: %v", err)
	}

	execEngine := newTestExecutor()
	pkgs := []domain.Package{
		{
			ID:             "brew:anomalyco/tap/opencode-v2",
			Name:           "anomalyco/tap/opencode-v2",
			Manager:        "brew",
			CurrentVersion: "2.2.0",
			LatestVersion:  "2.2.1",
		},
	}

	var logs []string
	var doneStatus string
	err := execEngine.ExecuteUpgrades(context.Background(), pkgs, func(ev domain.UpgradeEvent) {
		if ev.Type == "log" {
			logs = append(logs, ev.Message)
		}
		if ev.Type == "package_done" {
			doneStatus = ev.Status
		}
	})
	if err != nil {
		t.Fatalf("expected silent fallback to succeed, got error: %v", err)
	}
	if doneStatus != "ok" {
		t.Fatalf("expected package_done status 'ok', got %q", doneStatus)
	}

	joinedLogs := strings.Join(logs, "\n")
	if strings.Contains(joinedLogs, "is not recognized by any of the selected managers") {
		t.Fatalf("expected failed mpm log to be suppressed during silent fallback, got: %s", joinedLogs)
	}
	if !strings.Contains(joinedLogs, "==> Upgrading anomalyco/tap/opencode-v2 2.2.0 -> 2.2.1") {
		t.Fatalf("expected native brew fallback log to be emitted, got: %s", joinedLogs)
	}
}

func TestPerPackageFaultIsolation(t *testing.T) {
	stateDir := t.TempDir()
	binDir := t.TempDir()
	t.Setenv("VANGUARD_STATE_DIR", stateDir)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	// Fake mpm always fails
	mpmScript := filepath.Join(binDir, "mpm")
	_ = os.WriteFile(mpmScript, []byte("#!/bin/sh\necho \"critical: Could not upgrade\"\nexit 1\n"), 0755)

	// Fake pnpm succeeds for "good-pkg@latest" and fails if "bad-pkg@latest" is present
	pnpmScript := filepath.Join(binDir, "pnpm")
	_ = os.WriteFile(pnpmScript, []byte(`#!/bin/sh
case "$*" in
  *bad-pkg*)
    echo "ERR_PNPM_FETCH_404 bad-pkg"
    exit 1
    ;;
  *)
    echo "Upgraded $*"
    exit 0
    ;;
esac
`), 0755)

	execEngine := newTestExecutor()
	pkgs := []domain.Package{
		{
			ID:             "pnpm:good-pkg",
			Name:           "good-pkg",
			Manager:        "pnpm",
			CurrentVersion: "1.0.0",
			LatestVersion:  "1.1.0",
		},
		{
			ID:             "pnpm:bad-pkg",
			Name:           "bad-pkg",
			Manager:        "pnpm",
			CurrentVersion: "1.0.0",
			LatestVersion:  "2.0.0",
		},
	}

	var pkgResults []domain.UpgradeEvent
	err := execEngine.ExecuteUpgrades(context.Background(), pkgs, func(ev domain.UpgradeEvent) {
		if ev.Type == "package_result" {
			pkgResults = append(pkgResults, ev)
		}
	})
	if err == nil {
		t.Fatalf("expected partial failure error, got nil")
	}

	resultByPkg := make(map[string]domain.UpgradeEvent)
	for _, ev := range pkgResults {
		resultByPkg[ev.Package] = ev
	}
	if got := resultByPkg["pnpm:good-pkg"]; got.Status != "ok" || got.Message != "" {
		t.Fatalf("expected package_result ok for pnpm:good-pkg, got %+v", got)
	}
	if got := resultByPkg["pnpm:bad-pkg"]; got.Status != "failed" || !strings.Contains(got.Message, "ERR_PNPM_FETCH_404 bad-pkg") {
		t.Fatalf("expected package_result failed with error message for pnpm:bad-pkg, got %+v", got)
	}

	entries, err := history.ReadRecent(10)
	if err != nil {
		t.Fatalf("ReadRecent: %v", err)
	}
	entryByPkg := make(map[string]history.Entry)
	for _, e := range entries {
		entryByPkg[e.PackageID] = e
	}
	if entryByPkg["pnpm:good-pkg"].Status != "ok" || entryByPkg["pnpm:good-pkg"].Message != "" {
		t.Fatalf("expected pnpm:good-pkg to succeed via fault isolation with empty message, got %+v", entryByPkg["pnpm:good-pkg"])
	}
	if entryByPkg["pnpm:bad-pkg"].Status != "failed" || !strings.Contains(entryByPkg["pnpm:bad-pkg"].Message, "ERR_PNPM_FETCH_404 bad-pkg") {
		t.Fatalf("expected pnpm:bad-pkg failed with error reason, got %+v", entryByPkg["pnpm:bad-pkg"])
	}
}

func TestBuildNativeFallbackCommandsMatrix(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		mgr      string
		names    []string
		wantArgs []string
	}{
		{"brew", []string{"jq"}, []string{"brew", "upgrade", "jq"}},
		{"cask", []string{"codex"}, []string{"brew", "upgrade", "--cask", "codex"}},
		{"gcloud", []string{"bq", "core"}, []string{"gcloud", "components", "update", "--quiet"}},
		{"npm", []string{"vercel"}, []string{"npm", "install", "-g", "vercel@latest"}},
		{"pnpm", []string{"neonctl"}, []string{"pnpm", "add", "-g", "neonctl@latest"}},
		{"yarn", []string{"serve"}, []string{"yarn", "global", "upgrade", "serve"}},
		{"bun", []string{"bunx-pkg"}, []string{"bun", "update", "-g", "bunx-pkg"}},
		{"pip", []string{"websockets"}, []string{"pip3", "install", "--upgrade", "websockets"}},
		{"pipx", []string{"httpie"}, []string{"pipx", "upgrade", "httpie"}},
		{"uv", []string{"pip"}, []string{"uv", "pip", "install", "--system", "--upgrade", "pip"}},
		{"uvx", []string{"ruff"}, []string{"uv", "tool", "upgrade", "ruff"}},
		{"cargo", []string{"ripgrep"}, []string{"cargo", "install", "ripgrep"}},
		{"rustup", []string{"stable"}, []string{"rustup", "update"}},
		{"mas", []string{"497799835"}, []string{"mas", "upgrade", "497799835"}},
		{"composer", []string{"laravel/installer"}, []string{"composer", "global", "update", "laravel/installer"}},
		{"skills", []string{"ruff"}, []string{"skills", "update", "ruff", "--global", "--yes"}},
		{"yarn-berry", []string{"serve"}, []string{"yarn", "global", "upgrade", "serve"}},
		{"claude-code-plugins", []string{"my-plugin"}, []string{"claude", "plugin", "update", "my-plugin"}},
		{"pi", []string{"ext"}, []string{"pi", "update", "--extension", "ext"}},
		{"mise", []string{"node"}, []string{"mise", "upgrade", "--bump", "-y", "node"}},
		{"apm", []string{"spec-kit"}, []string{"apm", "deps", "update"}},
		{"ollama", []string{"gemma4:12b"}, []string{"ollama", "pull", "gemma4:12b"}},
	}

	for _, tc := range cases {
		cmds := buildNativeFallbackCommands(ctx, tc.mgr, tc.names)
		if len(cmds) == 0 {
			t.Fatalf("expected native fallback commands for %s, got 0", tc.mgr)
		}
		got := cmds[0].Args
		if len(got) < len(tc.wantArgs) {
			t.Fatalf("mgr %s: got args %v, want prefix %v", tc.mgr, got, tc.wantArgs)
		}
		for i := 1; i < len(tc.wantArgs); i++ {
			if got[i] != tc.wantArgs[i] {
				t.Fatalf("mgr %s arg[%d]: got %q, want %q (full: %v)", tc.mgr, i, got[i], tc.wantArgs[i], got)
			}
		}
	}
}

func TestFourTierExecutionRouting(t *testing.T) {
	t.Setenv("VANGUARD_STATE_DIR", t.TempDir())
	binDir := t.TempDir()
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	// Fake topgrade, mo, apm
	if err := os.WriteFile(filepath.Join(binDir, "topgrade"), []byte("#!/bin/sh\necho \"TOPGRADE $@\"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "mo"), []byte("#!/bin/sh\necho \"MO $@\"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "apm"), []byte("#!/bin/sh\necho \"APM $@\"\n"), 0755); err != nil {
		t.Fatal(err)
	}

	execEngine := newTestExecutor()
	pkgs := []domain.Package{
		{ID: "topgrade:claude_code", Name: "claude_code", Manager: "topgrade", CurrentVersion: "2.1.0", LatestVersion: "latest"},
		{ID: "mole:mole", Name: "mole", Manager: "mole", CurrentVersion: "1.73.0", LatestVersion: "latest"},
		{ID: "apm:spec-kit", Name: "spec-kit", Manager: "apm", CurrentVersion: "0.1.0", LatestVersion: "0.2.0"},
	}

	var logs []string
	err := execEngine.ExecuteUpgrades(context.Background(), pkgs, func(ev domain.UpgradeEvent) {
		if ev.Type == "log" {
			logs = append(logs, ev.Message)
		}
	})
	if err != nil {
		t.Fatalf("ExecuteUpgrades failed: %v (logs: %v)", err, logs)
	}

	joined := strings.Join(logs, "\n")
	for _, want := range []string{"TOPGRADE --only claude_code --yes", "MO update", "APM deps update"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected log %q in:\n%s", want, joined)
		}
	}
}

func TestBatchSuccessEmitsPackageResults(t *testing.T) {
	t.Setenv("VANGUARD_STATE_DIR", t.TempDir())
	binDir := t.TempDir()
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	if err := os.WriteFile(filepath.Join(binDir, "mpm"), []byte("#!/bin/sh\necho \"upgraded $@\"\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}

	execEngine := newTestExecutor()
	pkgs := []domain.Package{
		{ID: "brew:jq", Name: "jq", Manager: "brew", CurrentVersion: "1.7", LatestVersion: "1.7.1"},
		{ID: "brew:ripgrep", Name: "ripgrep", Manager: "brew", CurrentVersion: "14.0", LatestVersion: "14.1"},
	}

	var events []domain.UpgradeEvent
	if err := execEngine.ExecuteUpgrades(context.Background(), pkgs, func(ev domain.UpgradeEvent) {
		events = append(events, ev)
	}); err != nil {
		t.Fatalf("ExecuteUpgrades failed: %v", err)
	}

	results := make(map[string]domain.UpgradeEvent)
	for _, ev := range events {
		if ev.Type == "package_result" {
			results[ev.Package] = ev
		}
	}
	for _, id := range []string{"brew:jq", "brew:ripgrep"} {
		if got, ok := results[id]; !ok || got.Status != "ok" {
			t.Fatalf("expected package_result ok for %s, got %+v (found=%v)", id, got, ok)
		}
	}
}

func TestSinglePackageFailureRecordsHistoryMessageAndCapsLength(t *testing.T) {
	t.Setenv("VANGUARD_STATE_DIR", t.TempDir())
	binDir := t.TempDir()
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	if err := os.WriteFile(filepath.Join(binDir, "mpm"), []byte("#!/bin/sh\nexit 1\n"), 0755); err != nil {
		t.Fatal(err)
	}

	longReason := "Error: failed to upgrade formula because " + strings.Repeat("x", 300)
	brewScript := "#!/bin/sh\necho \"" + longReason + "\" >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(binDir, "brew"), []byte(brewScript), 0755); err != nil {
		t.Fatal(err)
	}

	execEngine := newTestExecutor()
	pkgs := []domain.Package{
		{ID: "brew:broken", Name: "broken", Manager: "brew", CurrentVersion: "1.0.0", LatestVersion: "1.0.1"},
	}

	var pkgResults []domain.UpgradeEvent
	err := execEngine.ExecuteUpgrades(context.Background(), pkgs, func(ev domain.UpgradeEvent) {
		if ev.Type == "package_result" {
			pkgResults = append(pkgResults, ev)
		}
	})
	if err == nil {
		t.Fatalf("expected upgrade failure, got nil")
	}
	if len(pkgResults) != 1 || pkgResults[0].Package != "brew:broken" || pkgResults[0].Status != "failed" {
		t.Fatalf("unexpected package_result events: %+v", pkgResults)
	}
	if len(pkgResults[0].Message) > orchdomain.MaxErrorMessageLen || !strings.HasSuffix(pkgResults[0].Message, "...") {
		t.Fatalf("expected capped message <= %d ending with ..., got len=%d: %q", orchdomain.MaxErrorMessageLen, len(pkgResults[0].Message), pkgResults[0].Message)
	}
	if !strings.Contains(pkgResults[0].Message, "Error: failed to upgrade formula") {
		t.Fatalf("expected informative error line in message, got %q", pkgResults[0].Message)
	}

	entries, err := history.ReadRecent(5)
	if err != nil {
		t.Fatalf("ReadRecent: %v", err)
	}
	if len(entries) != 1 || entries[0].Status != "failed" {
		t.Fatalf("unexpected history entries: %+v", entries)
	}
	if entries[0].Message != pkgResults[0].Message {
		t.Fatalf("history message %q != package_result message %q", entries[0].Message, pkgResults[0].Message)
	}
}

func TestExecuteTopgradeFailureAndSuccess(t *testing.T) {
	t.Run("failure returns err, emits error event, and records history message", func(t *testing.T) {
		t.Setenv("VANGUARD_STATE_DIR", t.TempDir())
		binDir := t.TempDir()
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		if err := os.WriteFile(filepath.Join(binDir, "topgrade"), []byte("#!/bin/sh\necho \"Error: step brew failed\" >&2\nexit 1\n"), 0755); err != nil {
			t.Fatal(err)
		}

		execEngine := newTestExecutor()
		var events []domain.UpgradeEvent
		err := execEngine.ExecuteTopgrade(context.Background(), nil, func(ev domain.UpgradeEvent) {
			events = append(events, ev)
		})
		if err == nil {
			t.Fatalf("expected ExecuteTopgrade to return non-nil error on failure")
		}

		var sawDoneFailed, sawError, sawComplete bool
		for _, ev := range events {
			if ev.Type == "package_done" && ev.Package == "topgrade" && ev.Status == "failed" {
				sawDoneFailed = true
			}
			if ev.Type == "error" {
				sawError = true
			}
			if ev.Type == "complete" {
				sawComplete = true
			}
		}
		if !sawDoneFailed || !sawError || sawComplete {
			t.Fatalf("unexpected topgrade failure events (doneFailed=%v, error=%v, complete=%v): %+v", sawDoneFailed, sawError, sawComplete, events)
		}

		entries, err := history.ReadRecent(5)
		if err != nil {
			t.Fatalf("ReadRecent: %v", err)
		}
		if len(entries) != 1 || entries[0].PackageID != "system:topgrade" || entries[0].Status != "failed" {
			t.Fatalf("unexpected history entries: %+v", entries)
		}
		if !strings.Contains(entries[0].Message, "Error: step brew failed") {
			t.Fatalf("expected concise error message in topgrade history, got %q", entries[0].Message)
		}
	})

	t.Run("success returns nil and emits complete", func(t *testing.T) {
		t.Setenv("VANGUARD_STATE_DIR", t.TempDir())
		binDir := t.TempDir()
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		if err := os.WriteFile(filepath.Join(binDir, "topgrade"), []byte("#!/bin/sh\necho \"All steps ok\"\nexit 0\n"), 0755); err != nil {
			t.Fatal(err)
		}

		execEngine := newTestExecutor()
		var events []domain.UpgradeEvent
		err := execEngine.ExecuteTopgrade(context.Background(), nil, func(ev domain.UpgradeEvent) {
			events = append(events, ev)
		})
		if err != nil {
			t.Fatalf("expected ExecuteTopgrade nil error, got %v", err)
		}

		var sawDoneOK, sawComplete bool
		for _, ev := range events {
			if ev.Type == "package_done" && ev.Package == "topgrade" && ev.Status == "ok" {
				sawDoneOK = true
			}
			if ev.Type == "complete" {
				sawComplete = true
			}
		}
		if !sawDoneOK || !sawComplete {
			t.Fatalf("unexpected topgrade success events: %+v", events)
		}
	})
}

func TestMASNonInteractiveFailsFast(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("mas internal sudo wrapping applies to macOS")
	}
	if privilege.IsSudoActive() {
		t.Skip("sudo credentials are already active on this host")
	}

	t.Setenv("VANGUARD_STATE_DIR", t.TempDir())
	t.Setenv("VANGUARD_NONINTERACTIVE", "1")

	execEngine := newTestExecutor()
	err := execEngine.ExecuteUpgrades(context.Background(), []domain.Package{
		{
			ID:             "mas:490179405",
			Name:           "490179405",
			Manager:        "mas",
			CurrentVersion: "9.75.1",
			LatestVersion:  "9.76.1",
			ChangeType:     domain.ChangeMinor,
			Safe:           true,
		},
	}, func(domain.UpgradeEvent) {})
	if err == nil {
		t.Fatalf("expected non-interactive mas upgrade to fail fast")
	}

	entries, histErr := history.ReadRecent(5)
	if histErr != nil {
		t.Fatalf("ReadRecent: %v", histErr)
	}
	if len(entries) != 1 || entries[0].Status != "failed" || !strings.Contains(entries[0].Message, "non-interactive") {
		t.Fatalf("expected failed mas history entry with non-interactive reason, got %+v", entries)
	}
}

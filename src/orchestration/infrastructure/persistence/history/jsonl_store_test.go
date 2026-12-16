package history

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestHistoryAppendAndRead(t *testing.T) {
	t.Setenv("VANGUARD_STATE_DIR", t.TempDir())

	e1 := Entry{
		Timestamp:   time.Now().Add(-1 * time.Minute),
		PackageID:   "npm:test",
		Manager:     "npm",
		FromVersion: "1.0.0",
		ToVersion:   "1.0.1",
		Status:      "ok",
	}

	e2 := Entry{
		Timestamp:   time.Now(),
		PackageID:   "brew:curl",
		Manager:     "brew",
		FromVersion: "8.0.0",
		ToVersion:   "8.1.0",
		Status:      "ok",
	}

	if err := Append(e1); err != nil {
		t.Fatalf("Append e1: %v", err)
	}
	if err := Append(e2); err != nil {
		t.Fatalf("Append e2: %v", err)
	}

	recent, err := ReadRecent(10)
	if err != nil {
		t.Fatalf("ReadRecent: %v", err)
	}

	if len(recent) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(recent))
	}

	// First should be newest (e2)
	if recent[0].PackageID != "brew:curl" {
		t.Errorf("expected e2 first, got %s", recent[0].PackageID)
	}
}

func TestHistoryMessagePersistenceAndLimit(t *testing.T) {
	t.Setenv("VANGUARD_STATE_DIR", t.TempDir())

	empty, err := ReadRecent(10)
	if err != nil {
		t.Fatalf("ReadRecent on empty state: %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("expected 0 entries when file missing, got %d", len(empty))
	}

	if err := Append(Entry{
		Timestamp:   time.Now().Add(-2 * time.Minute),
		PackageID:   "brew:jq",
		Manager:     "brew",
		FromVersion: "1.7",
		ToVersion:   "1.7.1",
		Status:      "ok",
	}); err != nil {
		t.Fatalf("Append ok: %v", err)
	}

	if err := Append(Entry{
		Timestamp:   time.Now().Add(-1 * time.Minute),
		PackageID:   "npm:bad-pkg",
		Manager:     "npm",
		FromVersion: "1.0.0",
		ToVersion:   "2.0.0",
		Status:      "failed",
		Message:     "npm error 404 Not Found",
	}); err != nil {
		t.Fatalf("Append failed: %v", err)
	}

	recent, err := ReadRecent(1)
	if err != nil {
		t.Fatalf("ReadRecent(1): %v", err)
	}
	if len(recent) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(recent))
	}
	if recent[0].PackageID != "npm:bad-pkg" || recent[0].Message != "npm error 404 Not Found" {
		t.Fatalf("unexpected newest entry: %+v", recent[0])
	}

	raw, err := os.ReadFile(LogPath())
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 jsonl lines, got %d", len(lines))
	}
	if strings.Contains(lines[0], `"message"`) {
		t.Errorf("expected empty message to be omitted via omitempty, got %s", lines[0])
	}
}

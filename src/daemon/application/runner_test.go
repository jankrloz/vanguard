package application

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	daemondomain "github.com/jankrloz/vanguard/src/daemon/domain"
	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

type fakeScanner struct {
	scans atomic.Int32
}

func (f *fakeScanner) Scan(ctx context.Context) (*shareddomain.ScanResult, error) {
	f.scans.Add(1)
	return &shareddomain.ScanResult{
		Packages: []shareddomain.Package{{ID: "brew:jq", Name: "jq"}},
		Summary:  shareddomain.ScanSummary{TotalPackages: 1},
	}, nil
}

type fakeStateStore struct {
	mu    sync.Mutex
	state *daemondomain.State
}

func (f *fakeStateStore) Load() (*daemondomain.State, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.state == nil {
		return nil, nil
	}
	cp := *f.state
	return &cp, nil
}

func (f *fakeStateStore) Save(st *daemondomain.State) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := *st
	f.state = &cp
	return nil
}

type fakeServerControl struct {
	mu         sync.Mutex
	cachedSet  int
	lastCached *shareddomain.ScanResult
}

func (f *fakeServerControl) SetCachedResult(res *shareddomain.ScanResult, scannedAt time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cachedSet++
	f.lastCached = res
}

func (f *fakeServerControl) SetDaemonMeta(nextScan time.Time, interval string) {}
func (f *fakeServerControl) BroadcastEvent(event shareddomain.UpgradeEvent)    {}

type fakeHTTPRunner struct {
	errCh chan error
}

func (f *fakeHTTPRunner) Start(port int) (int, string, <-chan error, error) {
	return 9099, "127.0.0.1:9099", f.errCh, nil
}

func (f *fakeHTTPRunner) Shutdown(ctx context.Context) error { return nil }

func TestRunSkipsImmediateScanWhenCacheFresh(t *testing.T) {
	scannedAt := time.Now().UTC()
	cached := &shareddomain.ScanResult{
		Packages: []shareddomain.Package{{ID: "brew:fresh", Name: "fresh"}},
		Summary:  shareddomain.ScanSummary{TotalPackages: 1},
	}
	store := &fakeStateStore{
		state: &daemondomain.State{
			LastScanAt: scannedAt,
			LastResult: cached,
		},
	}
	scanner := &fakeScanner{}
	ctrl := &fakeServerControl{}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, RunnerConfig{
			Version:       "0.7.0-test",
			PID:           1,
			Port:          9099,
			Interval:      120 * time.Millisecond,
			Scanner:       scanner,
			StateStore:    store,
			ServerControl: ctrl,
			HTTPServer:    &fakeHTTPRunner{errCh: make(chan error)},
		})
	}()

	time.Sleep(40 * time.Millisecond)
	if got := scanner.scans.Load(); got != 0 {
		t.Fatalf("expected 0 immediate scans with fresh cache, got %d", got)
	}
	ctrl.mu.Lock()
	cachedSet := ctrl.cachedSet
	lastCached := ctrl.lastCached
	ctrl.mu.Unlock()
	if cachedSet < 1 || lastCached == nil || len(lastCached.Packages) != 1 || lastCached.Packages[0].ID != "brew:fresh" {
		t.Fatalf("expected cached result to be seeded, cachedSet=%d lastCached=%+v", cachedSet, lastCached)
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if scanner.scans.Load() >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := scanner.scans.Load(); got < 1 {
		t.Fatalf("expected scan after remaining interval elapsed, got %d", got)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
}

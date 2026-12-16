package domain

import (
	"context"
	"time"

	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

// Notifier dispatches a desktop notification.
type Notifier func(title, message string) error

// StateRepository persists and loads daemon state snapshots.
type StateRepository interface {
	Load() (*State, error)
	Save(st *State) error
}

// ServerControl updates the presentation server's cached scan state and pushes SSE events.
type ServerControl interface {
	SetCachedResult(res *shareddomain.ScanResult, scannedAt time.Time)
	SetDaemonMeta(nextScan time.Time, interval string)
	BroadcastEvent(event shareddomain.UpgradeEvent)
}

// HTTPServerRunner binds and serves the daemon HTTP listener on loopback.
type HTTPServerRunner interface {
	Start(port int) (assignedPort int, addr string, errCh <-chan error, err error)
	Shutdown(ctx context.Context) error
}

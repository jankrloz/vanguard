package infrastructure

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
)

// TCPServerRunner implements daemondomain.HTTPServerRunner over 127.0.0.1.
type TCPServerRunner struct {
	handler    http.Handler
	httpServer *http.Server
}

func NewTCPServerRunner(handler http.Handler) *TCPServerRunner {
	return &TCPServerRunner{handler: handler}
}

func (r *TCPServerRunner) Start(port int) (int, string, <-chan error, error) {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return 0, "", nil, fmt.Errorf("listen %s: %w", addr, err)
	}
	assignedPort := listener.Addr().(*net.TCPAddr).Port
	r.httpServer = &http.Server{Handler: r.handler}

	serveErrCh := make(chan error, 1)
	go func() {
		if err := r.httpServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErrCh <- err
		}
		close(serveErrCh)
	}()

	return assignedPort, listener.Addr().String(), serveErrCh, nil
}

func (r *TCPServerRunner) Shutdown(ctx context.Context) error {
	if r.httpServer == nil {
		return nil
	}
	return r.httpServer.Shutdown(ctx)
}

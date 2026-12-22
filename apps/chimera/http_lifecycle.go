// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"time"

	"chimera.dev/chimeraapp/internal/sessionlifecycle"
	"chimera.dev/controller/telemetry/sessiondiag"
)

// Keep the control process available for an explicit cleanup retry. The
// existing sticky cleanup failure gate continues to refuse replacement.
func (a *appServer) handleShutdownSignals(ctx context.Context, signals <-chan os.Signal, report func(error)) {
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-signals:
			if !ok || ctx.Err() != nil {
				return
			}
		}
		started, err := a.beginShutdown()
		if err != nil {
			report(err)
			continue
		}
		if started {
			a.shutdown()
		}
		return
	}
}

// Unexpected listener failure is not a successful application shutdown.
// Route it through the same resource owner before returning the failure.
func (a *appServer) serveUntilShutdown(listener net.Listener) error {
	err := a.server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) {
		a.lifecycleMu.Lock()
		closing := a.closing
		a.lifecycleMu.Unlock()
		if closing {
			return <-a.shutdownDone
		}
		// Closing the HTTP server is not proof of application cleanup. If
		// no owner initiated shutdown, a result may never be published.
		err = errors.New("local HTTP server closed before application shutdown")
	}
	started, cleanup := a.beginShutdown()
	if cleanup != nil {
		return errors.Join(err, cleanup, a.server.Close())
	}
	if started {
		a.shutdown()
	}
	return errors.Join(err, <-a.shutdownDone)
}

// serveDesktopHost is the application owner of the reserved local listener,
// controller observation worker and OS signal worker. Native tunnel resources
// remain exclusively owned by the existing manager and its cleanup contract.
// ready only publishes the already-reserved local control address.
func (a *appServer) serveDesktopHost(listener net.Listener, signals <-chan os.Signal, ready func(), report func(error)) (result error) {
	listener = sessionlifecycle.TrackLocalListener(listener)
	defer func() { result = errors.Join(result, listener.Close()) }()
	stopDiagnostics, err := sessiondiag.StartWatch(context.Background(), 3*time.Second, 3*time.Second, a.pollDiagnostic)
	if err != nil {
		// Startup must not abandon the resource owner when a host prerequisite
		// fails. Preserve cleanup uncertainty rather than replacing the manager.
		_, cleanupErr := a.beginShutdown()
		return errors.Join(errors.New("diagnostic observer initialization failed"), cleanupErr)
	}
	ctx, cancel := context.WithCancel(context.Background())
	signalDone := make(chan struct{})
	go func() {
		defer close(signalDone)
		a.handleShutdownSignals(ctx, signals, report)
	}()
	if ready != nil {
		ready()
	}
	serveErr := a.serveUntilShutdown(listener)
	cancel()
	<-signalDone
	// An admitted observation can still be synchronous; join before exiting.
	if err := stopDiagnostics(); err != nil {
		serveErr = errors.Join(serveErr, errors.New("diagnostic observer stopped with an error"))
	}
	return serveErr
}

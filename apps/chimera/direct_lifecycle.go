// SPDX-License-Identifier: Apache-2.0

package main

import (
	"chimera.dev/chimeraapp/internal/sessionlifecycle"
	"context"
	"errors"
)

// The existing adapter is the sole resource owner. This host-side observer
// consumes only its lifecycle signal; it cannot start a replacement tunnel.
// All admission and cancellation operations are serialized by lifecycleMu.
func (a *appServer) connectDirect(ctx context.Context, config, iface string) error {
	if a.directWatchStop != nil {
		return errors.New("ordinary session already owns resources; disconnect first")
	}
	if err := a.manager.ConnectContext(ctx, config, iface); err != nil {
		return err
	}
	if a.windowsOrdinaryDesktop {
		if err := confirmWindowsOrdinaryStartup(a.manager.Status()); err != nil {
			return errors.Join(err, a.disconnectBackend())
		}
		if a.backendDone == nil {
			return errors.Join(errors.New("ordinary Windows backend lifetime signal unavailable"), a.disconnectBackend())
		}
	}
	if a.backendDone == nil { // fixtures without a native lifecycle signal
		if err := ctx.Err(); err != nil {
			return errors.Join(err, a.disconnectBackend())
		}
		return nil
	}
	done := a.backendDone()
	if err := sessionlifecycle.CheckLive(done); err != nil {
		return errors.Join(err, a.disconnectBackend())
	}
	// Desktop admission is not committed until startup and lifetime
	// readback finish. An abandoned request must retire the admitted owner.
	// Preserve any simultaneous backend termination evidence.
	if ctx.Err() != nil {
		return errors.Join(ctx.Err(), sessionlifecycle.WaitForEnd(ctx, done, nil), a.disconnectBackend())
	}
	stop := make(chan struct{})
	a.directWatchStop = stop
	go a.watchDirect(done, stop)
	return nil
}

func (a *appServer) cancelDirectWatch() {
	if a.directWatchStop != nil {
		close(a.directWatchStop)
		a.directWatchStop = nil
	}
}

func (a *appServer) watchDirect(done, stop <-chan struct{}) {
	select {
	case <-done:
	case <-stop:
		return
	}
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	if a.directWatchStop != stop || a.closing {
		return
	}
	if a.endurance != nil {
		a.endurance.stop()
	}
	// The same disconnect path is used by UI actions and process shutdown.
	// Never infer cleanup from the backend's closed signal alone.
	if err := a.disconnectManaged(); err != nil {
		a.directCleanupFailed = true
		if a.logs != nil {
			a.logs.Add("ERROR", "Backend stopped; cleanup unconfirmed; replacement refused")
		}
		return
	}
	if a.logs != nil {
		a.logs.Add("WARN", "Backend stopped unexpectedly; tunnel cleanup completed")
	}
}

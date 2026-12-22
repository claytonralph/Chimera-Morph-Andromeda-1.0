//go:build linux

// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"time"

	"chimera.dev/chimeraapp/internal/sessionlifecycle"
	"chimera.dev/contracts"
)

var errBackendCleanupIncomplete = errors.New("server backend cleanup incomplete")

// The systemd unit blocks automatic restart on this explicit exit code.
// A new process must never erase the old process's uncertain cleanup state.
const exitCleanupUnconfirmed = 78

func serverExitCode(err error, backendCleanupFailed bool) int {
	if backendCleanupFailed || errors.Is(err, errBackendCleanupIncomplete) || errors.Is(err, errGatewayCleanupIncomplete) {
		return exitCleanupUnconfirmed
	}
	if err != nil {
		return 1
	}
	return 0
}

type serverBackend = contracts.SessionBackend

// A failed cleanup return is independently sufficient to block restart.
// Status readback remains an additional check, never a way to clear failure.
func disconnectServerBackend(manager serverBackend) error {
	if err := manager.Disconnect(); err != nil {
		return errors.Join(errBackendCleanupIncomplete, err)
	}
	if manager.Status().CleanupUnconfirmed() {
		return errors.Join(errBackendCleanupIncomplete, errors.New("server backend cleanup readback unconfirmed"))
	}
	return nil
}

// runServerSession owns the server lifecycle: start the session, report
// active, wait for the end, report final, and confirm cleanup. Every server
// feature (Autopilot carriers, post-quantum key renewal, DNS relay) belongs
// to the adapter session, so there is one owner to start and stop.
func runServerSession(ctx context.Context, manager serverBackend, config, iface string, timeout time.Duration, active, final func()) error {
	if sessionlifecycle.MissingOwner(ctx) || sessionlifecycle.MissingOwner(manager) {
		return errors.New("server lifecycle context and backend required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if timeout <= 0 {
		return errors.New("invalid server cleanup budget")
	}
	if err := manager.ConnectContext(ctx, config, iface); err != nil {
		// Failed admission can still have acquired resources. Retain the
		// contradictory result even if later observations change.
		if manager.Status().CleanupUnconfirmed() {
			err = errors.Join(err, errBackendCleanupIncomplete)
		}
		return err
	}
	backendDone := manager.Wait()
	if err := errors.Join(ctx.Err(), sessionlifecycle.CheckLive(backendDone)); err != nil {
		return errors.Join(err, disconnectServerBackend(manager))
	}
	if active != nil {
		active()
	}
	runErr := sessionlifecycle.WaitForEnd(ctx, backendDone, nil)
	if final != nil {
		final()
	}
	return errors.Join(runErr, disconnectServerBackend(manager))
}

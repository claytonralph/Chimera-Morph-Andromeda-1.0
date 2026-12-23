// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"

	"chimera.dev/chimeraapp/internal/sessionlifecycle"
)

// connectManagedContext admits one session. Every protection (full tunnel,
// kill switch, VPN DNS, Autopilot, post-quantum key renewal) lives in the
// adapter session itself, so there is a single owner to start and stop.
func (a *appServer) connectManagedContext(ctx context.Context, config, iface string) error {
	if sessionlifecycle.MissingOwner(ctx) || sessionlifecycle.MissingOwner(a.manager) {
		return errors.New("client lifecycle context and backend required")
	}
	defer a.recordLifecycleDiagnostic()
	if err := ctx.Err(); err != nil {
		return err
	}
	if a.directCleanupFailed {
		return errors.New("previous backend cleanup unconfirmed; restart Chimera")
	}
	if a.directWatchStop != nil {
		return errors.New("session still owns resources; disconnect first")
	}
	if a.windowsOrdinaryDesktop {
		if err := validateWindowsDesktopOrdinary(config, iface); err != nil {
			return err
		}
	}
	defer a.refreshBlockedLocked()
	err := a.connectDirect(ctx, config, iface)
	if err != nil && a.manager.Status().CleanupUnconfirmed() {
		a.directCleanupFailed = true
	}
	if err == nil && a.endurance != nil {
		a.endurance.setTarget(enduranceTargetFor(config))
	}
	return err
}

func (a *appServer) disconnectManaged() error {
	defer a.recordLifecycleDiagnostic()
	return a.disconnectBackend()
}

// All application shutdown paths share sticky cleanup failure handling. A
// later retry must not erase uncertainty or admit a replacement session.
func (a *appServer) disconnectBackend() error {
	defer a.refreshBlockedLocked()
	err := sessionlifecycle.DisconnectOwner(a.manager)
	if err != nil {
		a.directCleanupFailed = true
	} else {
		a.cancelDirectWatch()
	}
	return err
}

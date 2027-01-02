// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"os"
	"runtime"

	"chimera.dev/awgadapter"
)

func configureDesktopBackend(app *appServer, logf func(string, string)) error {
	manager := awgadapter.NewManager(logf)
	if runtime.GOOS == "windows" {
		manager = awgadapter.NewManagerWithoutObservationDefaults(logf)
	}
	// An interrupted full-tunnel session (crash, kill or reboot) can leave
	// resolv.conf pointing at VPN-only resolvers. Repair DNS now rather than
	// at the next full-tunnel connect.
	if os.Geteuid() == 0 {
		if err := awgadapter.RecoverStaleResolver(func(level, format string, args ...any) { logf(level, fmt.Sprintf(format, args...)) }); err != nil {
			logf("ERROR", "DNS left by an earlier full-tunnel session could not be restored automatically: "+err.Error())
		}
	}
	managed := awgadapter.NewApplicationManager(manager)
	app.manager, app.backendDone = managed, managed.Wait
	app.setHiding = managed.SetHiding
	app.joinServers = awgadapter.WithSecondServer
	app.networkPresent = awgadapter.NetworkPresent
	if awgadapter.CanKeepBlocked() {
		app.keepBlocked = managed.KeepBlocked
	}
	app.refreshDiagnostics = func(ctx context.Context) error { return managed.Observe(ctx, app.diagnostics.Observe) }
	app.blockLeftBehind = awgadapter.BlockLeftBehind
	app.restoreHost = func() error {
		if err := noChimeraTunnel(); err != nil {
			return err
		}
		return awgadapter.RecoverHost(func(level, format string, args ...any) { logf(level, fmt.Sprintf(format, args...)) })
	}
	app.refreshBlockedLocked() // nothing else runs yet
	app.windowsOrdinaryDesktop = runtime.GOOS == "windows"
	return nil
}

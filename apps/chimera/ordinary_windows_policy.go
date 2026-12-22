// SPDX-License-Identifier: Apache-2.0

// Original private Chimera development contribution.
package main

import (
	"chimera.dev/chimeraapp/internal/sessionlifecycle"
	"chimera.dev/chimeraapp/offline/directsetup"
	"chimera.dev/chimeraapp/offline/profilecli"
	"chimera.dev/contracts"
	"errors"
)

// Windows quick-connect profiles enable every Chimera engine, like the other
// desktop entry points.
const windowsOrdinaryOptions = directsetup.RuntimeOptions

// windowsOrdinaryProfile admits the profiles the Windows desktop runs: a
// direct split tunnel, or the full tunnel with its kill switch, with
// Autopilot and post-quantum key renewal.
func windowsOrdinaryProfile(profile string) error {
	return profilecli.ValidateWindowsOrdinary(profile, true)
}

func windowsOrdinaryInterface(name string) bool { return profilecli.ValidateWindowsInterface(name) }

// confirmWindowsOrdinaryStartup verifies the backend's readback rather than
// treating a successful Connect return as evidence of the requested mode.
func confirmWindowsOrdinaryStartup(state contracts.Status) error {
	return sessionlifecycle.ConfirmOrdinaryStartup(state, true)
}

func validateWindowsDesktopOrdinary(profile, iface string) error {
	if iface != "" && !windowsOrdinaryInterface(iface) {
		return errors.New("invalid ordinary Windows tunnel interface")
	}
	return windowsOrdinaryProfile(profile)
}

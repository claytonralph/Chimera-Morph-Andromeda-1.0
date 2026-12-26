// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package sessionlifecycle

import (
	"chimera.dev/contracts"
	"errors"

	"chimera.dev/configengine/ordinarypolicy"
)

// Both platform entry points use the same local resource lifecycle. Platform
// profile and interface admission remain separate; this helper does not grant
// any additional networking permissions or select a backend.

// FailedStartupState is shared by client admission, external worker receipts
// and server readiness. Recoverable handshake and receive states are not
// terminal failures; this helper grants no additional session capabilities.
func FailedStartupState(state string) bool {
	switch state {
	case "cleanup_failed", "backend_stopped", "carrier_stopped", "disconnected", "status_unavailable", "receive_recovery_failed":
		return true
	default:
		return false
	}
}

func ConfirmOrdinaryStartup(state contracts.Status, allowPQ bool) error {
	startup := ordinarypolicy.Startup{
		Active: state.Active, CarrierRunning: state.Carrier.Running, CarrierStopped: state.Carrier.StoppedUnexpectedly,
		Direct: state.Carrier.Mode == "direct", FullTunnel: state.FullTunnel, KillSwitch: state.KillSwitch,
		ContinuousPQ: state.ContinuousPQ != "", Failed: FailedStartupState(state.ConnectionState),
	}
	if state.Autopilot != nil {
		// Autopilot starts on the transport it remembers for this network and
		// replaces one that does not work. By the time this is asked it may
		// already have left direct UDP, or be between two carriers.
		startup.Direct, startup.CarrierRunning, startup.CarrierStopped = true, true, false
		if state.ConnectionState == "carrier_stopped" {
			startup.Failed = false
		}
	}
	return ordinarypolicy.ConfirmStartup(startup, allowPQ)
}

// DisconnectOwner preserves the existing backend owner and refuses contradictory cleanup readback.
func DisconnectOwner(manager contracts.ApplicationBackend) error {
	if MissingOwner(manager) {
		return errors.New("backend owner unavailable")
	}
	if err := manager.Disconnect(); err != nil {
		return err
	}
	if manager.Status().CleanupUnconfirmed() {
		return errors.New("backend cleanup readback unconfirmed")
	}
	return nil
}

// SPDX-License-Identifier: Apache-2.0

package sessionlifecycle

import (
	"testing"

	"chimera.dev/contracts"
)

func TestTerminalRecoveryNeverAdmitted(t *testing.T) {
	s := contracts.Status{Active: true, Carrier: contracts.CarrierStatus{Mode: "direct", Running: true}, ConnectionState: "receive_recovery_failed"}
	for _, pq := range []bool{false, true} {
		if ConfirmOrdinaryStartup(s, pq) == nil {
			t.Fatal("terminal recovery admitted")
		}
	}
	s.ConnectionState = "receive_recovering"
	if ConfirmOrdinaryStartup(s, false) != nil {
		t.Fatal("recoverable state rejected")
	}
}

// Autopilot may already have left direct UDP when startup is confirmed: on a
// network it remembers, it starts on another transport.
func TestStartupIsConfirmedOnTheTransportAutopilotChose(t *testing.T) {
	for _, carrier := range []contracts.CarrierStatus{
		{Mode: "direct", Running: true},
		{Mode: "quic", Running: true},
		{Mode: "tls", Running: true, Connecting: true},
		{Mode: "http3", StoppedUnexpectedly: true},
	} {
		s := contracts.Status{Active: true, Carrier: carrier, FullTunnel: true, KillSwitch: true, ConnectionState: "awaiting_handshake"}
		if carrier.StoppedUnexpectedly {
			s.ConnectionState = "carrier_stopped"
		}
		without := ConfirmOrdinaryStartup(s, true)
		if (without == nil) != (carrier.Mode == "direct") {
			t.Errorf("%s without Autopilot: %v", carrier.Mode, without)
		}
		s.Autopilot = &contracts.AutopilotStatus{Active: carrier.Mode}
		if err := ConfirmOrdinaryStartup(s, true); err != nil {
			t.Errorf("%s: %v", carrier.Mode, err)
		}
		s.KillSwitch = false
		if ConfirmOrdinaryStartup(s, true) == nil {
			t.Errorf("%s: a full tunnel without its kill switch was confirmed", carrier.Mode)
		}
	}
}

// SPDX-License-Identifier: Apache-2.0

// Original private Chimera development contribution.
package main

import (
	"testing"

	"chimera.dev/awgadapter"
)

func TestWindowsOrdinaryRejectsContradictoryStartup(t *testing.T) {
	baseline := awgadapter.Status{Active: true, Carrier: awgadapter.CarrierStatus{Running: true, Mode: "direct"}}
	if err := confirmWindowsOrdinaryStartup(baseline); err != nil {
		t.Fatal(err)
	}
	// Post-quantum renewal and the full tunnel with its kill switch are
	// part of a confirmed session.
	full := baseline
	full.FullTunnel, full.KillSwitch, full.ContinuousPQ = true, true, "active"
	if err := confirmWindowsOrdinaryStartup(full); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*awgadapter.Status){
		func(s *awgadapter.Status) { s.FullTunnel = true },
		func(s *awgadapter.Status) { s.KillSwitch = true },
		func(s *awgadapter.Status) { s.Carrier.StoppedUnexpectedly = true },
		func(s *awgadapter.Status) { s.ConnectionState = "status_unavailable" },
		func(s *awgadapter.Status) { s.ConnectionState = "disconnected" },
		func(s *awgadapter.Status) { s.ConnectionState = "carrier_stopped" },
		func(s *awgadapter.Status) { s.Carrier.Mode = "other" },
	} {
		s := baseline
		change(&s)
		if confirmWindowsOrdinaryStartup(s) == nil {
			t.Fatal("contradictory status accepted")
		}
	}
}

// SPDX-License-Identifier: Apache-2.0

package mobilityruntime

import (
	"testing"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/devicepolicy"
)

func TestV11228ScheduleConfigureResetsOnlyPerRunState(t *testing.T) {
	s := SchedulerState{HopAttempts: 4, HopFailures: 9, HopEntropyOutage: true,
		IpHopAttempts: 5, IpHopSuccesses: 6, IpHopFailures: 7, AutoHopAttempts: 3,
		AutoHopFailures: 9, AutoHopPreferIP: true, AutoHopEntropyOutage: true}
	s.ConfigurePort(30*time.Second, "192.0.2.1:443")
	if s.HopInterval != 30*time.Second || s.HopHome != "192.0.2.1:443" ||
		s.HopFailures != 0 || s.HopEntropyOutage || s.HopLastResult != "idle" ||
		s.HopAttempts != 4 {
		t.Fatalf("port schedule reset changed wrong state: %+v", s)
	}
	s.ConfigureIP(time.Minute)
	if s.IpHopInterval != time.Minute || s.IpHopFailures != 0 ||
		s.IpHopEntropyOutage || s.IpHopLastResult != "idle" ||
		s.IpHopAttempts != 5 || s.IpHopSuccesses != 6 {
		t.Fatalf("IP reset: %+v", s)
	}
	s.ConfigureAuto(time.Minute)
	if s.AutoHopInterval != time.Minute || s.AutoHopFailures != 0 ||
		s.AutoHopEntropyOutage || s.AutoHopPreferIP ||
		s.AutoHopLastResult != "idle" || s.AutoHopAttempts != 3 {
		t.Fatalf("auto reset: %+v", s)
	}
}
func TestV11228ObserveHopOncePerTransition(t *testing.T) {
	var s SchedulerState
	tok := [8]byte{1, 2, 3}
	s.ObservePortHop(tok, devicepolicy.MobilityTimedOut, false)
	if s.HopFailures != 1 || s.HopLastResult != devicepolicy.MobilityTimedOut {
		t.Fatalf("terminal transition not charged: %+v", s)
	}
	s.ObservePortHop(tok, devicepolicy.MobilityTimedOut, false)
	if s.HopFailures != 1 {
		t.Fatalf("duplicate charged: %+v", s)
	}
	s.ObservePortHop(tok, devicepolicy.MobilityConfirmed, false)
	if s.HopFailures != 0 || s.HopLastResult != devicepolicy.MobilityConfirmed {
		t.Fatalf("confirmed transition: %+v", s)
	}
	s.ObservePortHop([8]byte{4}, devicepolicy.MobilityConfirmed, true)
	if s.AutoHopLastResult != "confirmed_port" {
		t.Fatalf("auto confirmed: %+v", s)
	}
}
func TestV11228ScheduledProbeBookkeeping(t *testing.T) {
	s := SchedulerState{AutoHopInterval: time.Minute, AutoHopFailures: 4, IpHopFailures: 5}
	if !s.RecordScheduledProbe(17, devicepolicy.MobilityConfirmed) ||
		s.IpHopLastProbe != 17 || s.IpHopSuccesses != 1 ||
		s.IpHopFailures != 0 || s.AutoHopFailures != 0 {
		t.Fatalf("successful probe not accounted: %+v", s)
	}
	if !s.RecordScheduledProbe(18, devicepolicy.MobilityTimedOut) ||
		s.IpHopLastProbe != 18 || s.IpHopFailures != 1 || s.AutoHopFailures != 1 {
		t.Fatalf("failed probe: %+v", s)
	}
	s.AutoHopInterval = 0
	if s.RecordScheduledProbe(19, devicepolicy.MobilityTimedOut) ||
		s.AutoHopFailures != 1 || s.IpHopFailures != 2 {
		t.Fatalf("disabled auto schedule touched: %+v", s)
	}
}

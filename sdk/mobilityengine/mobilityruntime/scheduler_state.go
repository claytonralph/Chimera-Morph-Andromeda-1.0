// SPDX-License-Identifier: Apache-2.0

package mobilityruntime

import (
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/devicepolicy"
	"time"
)

// SchedulerState owns per-peer Chimera port/IP/automatic scheduling state.
// The backend adapter MUST synchronize access (via its endpoint mutex).
// It deliberately contains no socket, peer key, transport endpoint or timer.
// Generations remain monotonically incremented by adapter timer callbacks;
// Core methods can evolve independently without depending on VPN internals.
type SchedulerState struct {
	HopInterval          time.Duration
	HopHome              string
	HopGeneration        uint64
	HopAttempts          uint64
	HopFailures          uint64
	HopEntropyOutage     bool
	HopLastResult        string
	HopObservedToken     [8]byte
	HopObservedState     string
	IpLastAttempt        time.Time
	IpRetryCursor        int
	IpHopInterval        time.Duration
	IpHopGeneration      uint64
	IpHopFailures        uint64
	IpHopEntropyOutage   bool
	IpHopLastProbe       uint64
	IpHopAttempts        uint64
	IpHopSuccesses       uint64
	IpHopLastResult      string
	AutoHopInterval      time.Duration
	AutoHopGeneration    uint64
	AutoHopPreferIP      bool
	AutoHopAttempts      uint64
	AutoHopFailures      uint64
	AutoHopEntropyOutage bool
	AutoHopLastResult    string
}

// ConfigurePort changes only Chimera scheduler policy state. The adapter
// validates the requested interval, aborts live probes, and owns the timer.
func (s *SchedulerState) ConfigurePort(interval time.Duration, home string) {
	s.HopInterval = interval
	s.HopHome = home
	s.HopFailures = 0
	s.HopEntropyOutage = false
	s.HopLastResult = "idle"
}

// ConfigureIP and ConfigureAuto preserve lifetime counters while resetting the
// per-schedule retry policy. Callers must validate/stop live operations first.
func (s *SchedulerState) ConfigureIP(interval time.Duration) {
	s.IpHopInterval = interval
	s.IpHopFailures = 0
	s.IpHopEntropyOutage = false
	s.IpHopLastResult = "idle"
}

func (s *SchedulerState) ConfigureAuto(interval time.Duration) {
	s.AutoHopInterval = interval
	s.AutoHopFailures = 0
	s.AutoHopEntropyOutage = false
	s.AutoHopPreferIP = false
	s.AutoHopLastResult = "idle"
}

// ObservePortHop accounts a hop result once per authenticated (token,state)
// transition. combined identifies the automatic scheduler, which historically
// reports "confirmed_port" rather than the generic terminal state.
func (s *SchedulerState) ObservePortHop(token [8]byte, state string, combined bool) {
	in := HopObservation{Token: token, State: state,
		PreviousToken: s.HopObservedToken, PreviousState: s.HopObservedState}
	if combined {
		in.Failures, in.LastResult = s.AutoHopFailures, s.AutoHopLastResult
	} else {
		in.Failures, in.LastResult = s.HopFailures, s.HopLastResult
	}
	observed := ObserveHop(in)
	if !observed.Changed {
		return
	}
	if combined {
		s.AutoHopFailures, s.AutoHopLastResult = observed.Failures, observed.LastResult
		if observed.Confirmed {
			s.AutoHopLastResult = "confirmed_port"
		}
	} else {
		s.HopFailures, s.HopLastResult = observed.Failures, observed.LastResult
	}
	s.HopObservedToken, s.HopObservedState = token, state
}

// RecordScheduledProbe accounts the completed probe generation, not the
// incremented generation used to invalidate stale callbacks. The adapter
// remains responsible for actually rearming timers.
func (s *SchedulerState) RecordScheduledProbe(sequence uint64, outcome string) (rearmAuto bool) {
	if s.AutoHopInterval != 0 {
		s.AutoHopLastResult = outcome
		if outcome == devicepolicy.MobilityConfirmed {
			s.AutoHopFailures = 0
		} else {
			s.AutoHopFailures++
		}
		rearmAuto = true
	}
	s.IpHopLastProbe = sequence
	s.IpHopLastResult = outcome
	if outcome == devicepolicy.MobilityConfirmed {
		s.IpHopSuccesses++
		s.IpHopFailures = 0
	} else {
		s.IpHopFailures++
	}
	return rearmAuto
}

// RecordAutoPortStart applies the result of an unlocked, authenticated port
// start only if the scheduler generation has not changed in the meantime.
// The caller holds the endpoint lock; this method performs no network effects.
func (s *SchedulerState) RecordAutoPortStart(generation uint64, started bool) bool {
	if s.AutoHopGeneration != generation {
		return false
	}
	if started {
		s.AutoHopAttempts++
		s.AutoHopLastResult = "preparing_port"
	} else {
		s.AutoHopFailures++
		s.AutoHopLastResult = "failed_port_start"
	}
	return true
}

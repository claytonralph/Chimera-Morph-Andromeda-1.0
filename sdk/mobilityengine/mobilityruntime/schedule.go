// SPDX-License-Identifier: Apache-2.0

package mobilityruntime

// Pure, reviewable scheduling decisions shared by native-UDP port hopping,
// authenticated IP rotation and the combined mobility controller. Socket
// operations, timer ownership, endpoint locks and cryptographic identity
// remain in the device integration adapter.

import (
	"io"
	"math"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/devicepolicy"
)

// TimerInput is sampled under the adapter's endpoint lock. Entropy must be
// suitable for cryptographic randomness; a failed draw MUST NOT cause a
// predictable hopping interval to be armed.
type TimerInput struct {
	Interval      time.Duration
	Failures      uint64
	EntropyOutage bool
	Entropy       io.Reader
}

type TimerDecision struct {
	Delay         time.Duration
	Failures      uint64
	EntropyOutage bool
	RetryEntropy  bool
}

// NextTimer consolidates backoff, jitter and once-per-outage failure accounting.
// The adapter uses RetryEntropy to schedule another entropy DRAW, not a hop.
// A zero interval is an unarmed schedule, never a zero-duration timer.
func NextTimer(s TimerInput) TimerDecision {
	out := TimerDecision{Failures: s.Failures, EntropyOutage: s.EntropyOutage}
	if s.Interval == 0 {
		return out
	}
	delay, err := Backoff(s.Interval, s.Failures)
	if err == nil {
		delay, err = devicepolicy.Jitter(delay, s.Entropy)
	}
	if err != nil {
		if !s.EntropyOutage && out.Failures < math.MaxUint64 {
			out.Failures++
		}
		out.EntropyOutage = true
		out.RetryEntropy = true
		return out
	}
	out.Delay = delay
	out.EntropyOutage = false
	return out
}

// ActiveTick validates a timer callback's generation and the opt-in state.
// A stopped peer and a superseded callback can never start another operation.
func ActiveTick(expected, current uint64, interval time.Duration, running bool) bool {
	return running && interval > 0 && expected == current
}

// HopObservation is consumed by the port and combined scheduler. A terminal
// failure is charged exactly once per observed (token,state) transition.
type HopObservation struct {
	Token, PreviousToken [8]byte
	State, PreviousState string
	Failures             uint64
	LastResult           string
}

type HopObservationResult struct {
	Changed, Confirmed, Terminal bool
	Failures                     uint64
	LastResult                   string
}

func ObserveHop(s HopObservation) HopObservationResult {
	out := HopObservationResult{Failures: s.Failures, LastResult: s.LastResult}
	if s.Token == s.PreviousToken && s.State == s.PreviousState {
		return out
	}
	out.Changed = true
	if s.State == devicepolicy.MobilityConfirmed {
		out.Confirmed = true
		out.Failures = 0
		out.LastResult = devicepolicy.MobilityConfirmed
	}
	if devicepolicy.MobilityTerminal(s.State) {
		out.Terminal = true
		if out.Failures < math.MaxUint64 {
			out.Failures++
		}
		out.LastResult = s.State
	}
	return out
}

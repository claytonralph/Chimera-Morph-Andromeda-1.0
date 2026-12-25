// SPDX-License-Identifier: Apache-2.0

package mobilityruntime

import (
	"errors"
	"math"
	"testing"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/devicepolicy"
)

type brokenEntropy struct{}

func (brokenEntropy) Read(_ []byte) (int, error) { return 0, errors.New("entropy unavailable") }

func TestScheduleEntropyOutageSingleCharge(t *testing.T) {
	s := TimerInput{Interval: 30 * time.Second, Failures: 1, Entropy: brokenEntropy{}}
	first := NextTimer(s)
	if !first.RetryEntropy || !first.EntropyOutage || first.Failures != 2 || first.Delay != 0 {
		t.Fatalf("first failure: %+v", first)
	}
	s.Failures, s.EntropyOutage = first.Failures, first.EntropyOutage
	again := NextTimer(s)
	if !again.RetryEntropy || again.Failures != 2 {
		t.Fatalf("duplicate failure charged: %+v", again)
	}
	s.Entropy = nil
	recovered := NextTimer(s)
	if recovered.RetryEntropy || recovered.EntropyOutage || recovered.Failures != 2 || recovered.Delay < 120*time.Second || recovered.Delay > 144*time.Second {
		t.Fatalf("recovery must be jittered, bounded and preserve failure count: %+v", recovered)
	}
	if unarmed := NextTimer(TimerInput{}); unarmed.Delay != 0 || unarmed.RetryEntropy {
		t.Fatalf("unarmed timer: %+v", unarmed)
	}
}

func TestScheduleOverflowFailClosed(t *testing.T) {
	over := NextTimer(TimerInput{Interval: time.Duration(math.MaxInt64), Failures: math.MaxUint64})
	if over.Delay != 0 || !over.RetryEntropy || over.Failures != math.MaxUint64 {
		t.Fatalf("overflow: %+v", over)
	}
	if ActiveTick(9, 8, time.Second, true) || ActiveTick(9, 9, 0, true) || ActiveTick(9, 9, time.Second, false) || !ActiveTick(9, 9, time.Second, true) {
		t.Fatal("stale callback authorized")
	}
}

func TestObserveHopOnlyOncePerTokenState(t *testing.T) {
	var token [8]byte
	token[0] = 42
	s := HopObservation{Token: token, State: devicepolicy.MobilityRolledBack, Failures: 2, LastResult: "idle"}
	out := ObserveHop(s)
	if !out.Changed || !out.Terminal || out.Failures != 3 || out.LastResult != devicepolicy.MobilityRolledBack {
		t.Fatalf("terminal: %+v", out)
	}
	s.PreviousToken, s.PreviousState = token, devicepolicy.MobilityRolledBack
	out = ObserveHop(s)
	if out.Changed || out.Failures != 2 {
		t.Fatalf("double count: %+v", out)
	}
	s.State = devicepolicy.MobilityConfirmed
	out = ObserveHop(s)
	if !out.Confirmed || out.Failures != 0 || out.LastResult != devicepolicy.MobilityConfirmed {
		t.Fatalf("confirmed: %+v", out)
	}
	s.State, s.Failures, s.PreviousState = devicepolicy.MobilityTimedOut, math.MaxUint64, devicepolicy.MobilityConfirmed
	if out := ObserveHop(s); out.Failures != math.MaxUint64 {
		t.Fatalf("counter overflow: %+v", out)
	}
}

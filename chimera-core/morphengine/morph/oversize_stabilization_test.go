// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"testing"
	"time"
)

// V6.2.1: cross-component regression reproducing the order of events
// after one spurious PMTU observation. No network-source evidence is
// treated as proof of remote delivery or of a safe higher MTU.
func TestV621SingleOversizeBoundedRecovery(t *testing.T) {
	t0 := time.Unix(1_000_000, 0)
	var guard SafetyGuard
	var path PathController
	const wireLimit = 1452
	guard.ObserveFailure(t0, SafetyDatagramTooLarge)
	if !path.ObserveTooLargeAt(t0, wireLimit) {
		t.Fatal("no path reduction")
	}
	if guard.PaddingAllowed(t0) || !guard.PacingAllowed(t0) {
		t.Fatal("EMSGSIZE must suspend optional padding, not pacing")
	}
	if got := path.ClampAt(t0, wireLimit); got != wireLimit-PathReductionStep {
		t.Fatalf("first backoff: got %d", got)
	}
	// Socket success is NOT authentication of a new network PMTU.
	for n := 0; n < 64; n++ {
		guard.ObserveSuccess(t0.Add(time.Duration(n) * time.Second))
	}
	shortlyBefore := t0.Add(V6OversizeQuietPeriod - time.Nanosecond)
	if guard.PaddingAllowed(shortlyBefore) || path.ClampAt(shortlyBefore, wireLimit) != wireLimit-PathReductionStep {
		t.Fatal("premature recovery")
	}
	ready := t0.Add(V6OversizeQuietPeriod)
	if !guard.PaddingAllowed(ready) || !guard.PacingAllowed(ready) {
		t.Fatal("single oversize observation must not create permanent suspension")
	}
	if got := path.ClampAt(ready, wireLimit); got != wireLimit {
		t.Fatalf("path did not recover within bounded probe: %d", got)
	}
	if s := guard.Snapshot(ready); s.OversizeTrips != 1 || s.OversizeLatched {
		t.Fatalf("unexpected guard trip/expiry: %+v", s)
	}
}

// Repeated unverified EMSGSIZE still cannot slide the path quiet period.
func TestV621RepeatedOversizeNoPrematureProbe(t *testing.T) {
	t0 := time.Unix(1_000_000, 0)
	var guard SafetyGuard
	var path PathController
	guard.ObserveFailure(t0, SafetyDatagramTooLarge)
	path.ObserveTooLargeAt(t0, 1452)
	retry := t0.Add(4 * time.Minute)
	guard.ObserveFailure(retry, SafetyDatagramTooLarge)
	if path.ObserveTooLargeAt(retry, 1452) {
		t.Fatal("unexpected repeated reduction")
	}
	if path.ClampAt(t0.Add(PathRecoveryQuietPeriod-time.Nanosecond), 1452) != 1452-PathReductionStep {
		t.Fatal("premature path recovery")
	}
	ready := t0.Add(PathRecoveryQuietPeriod)
	if !guard.PaddingAllowed(ready) || path.ClampAt(ready, 1452) != 1452 {
		t.Fatal("guard or path did not recover at initial deadline")
	}
	if path.ObserveTooLargeAt(t0, 1452) {
		t.Fatal("stale event admitted")
	}
}

// The V6.2 mode is opt-in and must not affect V6.1's default bulk cap.
func TestV621BulkPaddingOffByDefaultAndCapped(t *testing.T) {
	for _, size := range []int{1, 320, 321, 900, 901, 1380, 1600} {
		for _, cap := range []int{0, 1, 32, 95, 96} {
			want := SchedulerPaddingCap(cap, size)
			if got := SchedulerPaddingCapV62(cap, size, false); got != want {
				t.Fatalf("default changed for size %d cap %d: got %d vs %d", size, cap, got, want)
			}
			enhanced := SchedulerPaddingCapV62(cap, size, true)
			if enhanced < 0 || enhanced > cap {
				t.Fatalf("padding cap breached: %d", enhanced)
			}
		}
	}
}

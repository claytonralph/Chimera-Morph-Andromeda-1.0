// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
	"time"
)

// A single unauthenticated error per hour must not suppress all padding.
func TestV921IsolatedHourlyForgedSizeErrorsNeverLatch(t *testing.T) {
	start := time.Unix(22000, 0)
	var guard SafetyGuard
	var path PathController
	for h := 0; h < 12; h++ {
		now := start.Add(time.Duration(h) * time.Hour)
		guard.ObserveFailure(now, SafetyUnverifiedPaddedTooLarge)
		path.ObserveTooLargeWithFloorAt(now, 1452, 1200)
		if got := guard.Snapshot(now); got.OversizeLatched || got.Suspended || got.OversizeTrips != 0 || got.SoftOversizeStreak != 1 {
			t.Fatalf("isolated size report must not force full suspension at hour %d: %+v", h, got)
		}
		ceiling := path.ClampAt(now, 1452)
		if ceiling < 1200 || ceiling > 1452 {
			t.Fatalf("optional path bound outside permitted range: %d", ceiling)
		}
		if !guard.PacingAllowed(now) || !guard.PaddingAllowed(now.Add(time.Minute)) {
			t.Fatal("single suspect MTU report disabled optional timing or padding")
		}
	}
	if got := guard.Snapshot(start.Add(12 * time.Hour)); got.SoftOversizeTotal != 12 || got.OversizeTrips != 0 {
		t.Fatalf("unexpected suspicion accounting: %+v", got)
	}
}

func TestV921SustainedSizeFailuresEscalateAndExpire(t *testing.T) {
	var guard SafetyGuard
	t0 := time.Unix(30000, 0)
	for i := 0; i < V921OversizeFailureThreshold; i++ {
		now := t0.Add(time.Duration(i) * V921OversizeFailureSpacing)
		guard.ObserveFailure(now, SafetyUnverifiedPaddedTooLarge)
		if i < V921OversizeFailureThreshold-1 && !guard.PaddingAllowed(now) {
			t.Fatalf("premature escalation after %d errors", i+1)
		}
	}
	trip := t0.Add(time.Duration(V921OversizeFailureThreshold-1) * V921OversizeFailureSpacing)
	if guard.PaddingAllowed(trip) || !guard.PacingAllowed(trip) || guard.Snapshot(trip).OversizeTrips != 1 {
		t.Fatal("sustained failures must trip the bounded padding-only latch")
	}
	guard.ObserveFailure(trip.Add(10*time.Minute), SafetyUnverifiedPaddedTooLarge)
	if !guard.PaddingAllowed(trip.Add(V6OversizeQuietPeriod)) {
		t.Fatal("additional errors extended the hard deadline")
	}
	for i := 0; i < V921OversizeFailureThreshold; i++ {
		guard.ObserveFailure(trip.Add(20*time.Minute+time.Duration(i)*V921OversizeFailureSpacing), SafetyUnverifiedPaddedTooLarge)
	}
	if guard.Snapshot(trip.Add(21*time.Minute)).OversizeTrips != 1 {
		t.Fatal("hard latch rearmed too early")
	}
}

func TestV921BurstsStaleSamplesAndWindowDoNotEscalate(t *testing.T) {
	var guard SafetyGuard
	t0 := time.Unix(40000, 0)
	for i := 0; i < 100; i++ {
		guard.ObserveFailure(t0.Add(time.Duration(i)*time.Millisecond), SafetyUnverifiedPaddedTooLarge)
	}
	guard.ObserveFailure(t0.Add(-time.Second), SafetyUnverifiedPaddedTooLarge)
	if x := guard.Snapshot(t0.Add(time.Second)); x.SoftOversizeStreak != 1 || x.OversizeTrips != 0 {
		t.Fatalf("replayed/clustered errors counted as separate failures: %+v", x)
	}
	guard.ObserveFailure(t0.Add(V921OversizeFailureWindow+time.Second), SafetyUnverifiedPaddedTooLarge)
	if x := guard.Snapshot(t0.Add(time.Minute)); x.SoftOversizeStreak != 1 || x.OversizeTrips != 0 {
		t.Fatalf("expired suspicion window did not reset: %+v", x)
	}
}

func TestV921TrueTransportFailureAndResetAreUnaffected(t *testing.T) {
	var guard SafetyGuard
	t0 := time.Unix(50000, 0)
	for i := 0; i < V6SafetyFailureThreshold; i++ {
		guard.ObserveFailure(t0.Add(time.Duration(i)*time.Second), SafetyTransientSendFailure)
	}
	if guard.PaddingAllowed(t0.Add(3*time.Second)) || guard.PacingAllowed(t0.Add(3*time.Second)) {
		t.Fatal("soft PMTU rules bypassed the real outage guard")
	}
	guard.Reset()
	if !guard.PaddingAllowed(t0) || !guard.PacingAllowed(t0) || guard.Snapshot(t0).SoftOversizeStreak != 0 {
		t.Fatal("operator reset did not clear recovery controls")
	}
	guard.ObserveFailure(t0, SafetyDatagramTooLarge)
	if guard.PaddingAllowed(t0) {
		t.Fatal("legacy hard-size guard no longer works when path intelligence is disabled")
	}
}

func TestV921ConcurrentSoftObservations(t *testing.T) {
	var guard SafetyGuard
	start := time.Unix(60000, 0)
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				now := start.Add(time.Duration(i) * time.Second)
				if id%2 == 0 {
					guard.ObserveFailure(now, SafetyUnverifiedPaddedTooLarge)
				} else {
					_ = guard.Snapshot(now)
					_ = guard.PaddingAllowed(now)
				}
			}
		}(worker)
	}
	wg.Wait()
	if guard.Snapshot(start.Add(200*time.Second)).OversizeTrips > 2 {
		t.Fatal("concurrent reports evaded the bounded one-per-hour hard latch")
	}
}

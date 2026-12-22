// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"testing"
	"time"
)

func TestV814RepeatedOversizeHasBoundedSuppression(t *testing.T) {
	var guard SafetyGuard
	start := time.Unix(18000, 0)
	guard.ObserveFailure(start, SafetyDatagramTooLarge)
	if guard.PaddingAllowed(start.Add(10 * time.Minute)) {
		t.Fatal("initial episode not active")
	}
	for i := 1; i < 4; i++ {
		guard.ObserveFailure(start.Add(time.Duration(i)*16*time.Minute), SafetyDatagramTooLarge)
		if !guard.PaddingAllowed(start.Add(time.Duration(i) * 16 * time.Minute)) {
			t.Fatal("unverified retransmission rearmed padding shutdown")
		}
	}
	if guard.Snapshot(start.Add(59*time.Minute)).OversizeTrips != 1 {
		t.Fatal("unbounded episodes")
	}
	guard.ObserveFailure(start.Add(60*time.Minute), SafetyDatagramTooLarge)
	if guard.PaddingAllowed(start.Add(60 * time.Minute)) {
		t.Fatal("bounded rearm did not activate")
	}
	if !guard.PacingAllowed(start.Add(60 * time.Minute)) {
		t.Fatal("oversize must not block pacing")
	}
	if guard.Snapshot(start.Add(60*time.Minute)).OversizeTrips != 2 {
		t.Fatal("wrong trip count")
	}
}

func TestV814OversizeRearmStaleAndReset(t *testing.T) {
	var guard SafetyGuard
	start := time.Unix(27000, 0)
	guard.ObserveFailure(start, SafetyDatagramTooLarge)
	guard.ObserveFailure(start.Add(-time.Second), SafetyDatagramTooLarge)
	guard.ObserveFailure(start.Add(30*time.Minute), SafetyDatagramTooLarge)
	if !guard.PaddingAllowed(start.Add(31 * time.Minute)) {
		t.Fatal("stale or early event rearmed")
	}
	guard.Reset()
	guard.ObserveFailure(start.Add(31*time.Minute), SafetyDatagramTooLarge)
	if guard.PaddingAllowed(start.Add(31 * time.Minute)) {
		t.Fatal("operator reset must clear the rearm window")
	}
}

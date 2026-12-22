// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
	"time"
)

func TestV6GuardDefaultAndFailureThreshold(t *testing.T) {
	now := time.Unix(100, 0)
	var g SafetyGuard
	if !g.Allowed(now) {
		t.Fatal("default guard should allow")
	}
	for i := 0; i < 2; i++ {
		g.ObserveFailure(now.Add(time.Duration(i)*time.Second), SafetyTransientSendFailure)
		if !g.Allowed(now) {
			t.Fatal("premature trip")
		}
	}
	g.ObserveFailure(now.Add(2*time.Second), SafetyTransientSendFailure)
	if g.Allowed(now.Add(60 * time.Second)) {
		t.Fatal("recovery must require successes")
	}
	for i := 0; i < V6SafetyRecoverySuccesses-1; i++ {
		g.ObserveSuccess(now.Add(33 * time.Second))
	}
	if g.Allowed(now.Add(33 * time.Second)) {
		t.Fatal("recovered early")
	}
	g.ObserveSuccess(now.Add(33 * time.Second))
	if !g.Allowed(now.Add(33 * time.Second)) {
		t.Fatal("should recover")
	}
	s := g.Snapshot(now)
	if s.Trips != 1 || s.OversizeTrips != 0 || s.Suspended {
		t.Fatalf("unexpected snapshot %+v", s)
	}
}
func TestV6GuardOversizeBoundedToPadding(t *testing.T) {
	var g SafetyGuard
	now := time.Unix(100, 0)
	g.ObserveFailure(now, SafetyDatagramTooLarge)
	g.ObserveFailure(now, SafetyDatagramTooLarge)
	if g.Allowed(now.Add(V6OversizeQuietPeriod - time.Nanosecond)) {
		t.Fatal("padding recovered before quiet period")
	}
	if !g.PacingAllowed(now) || g.Snapshot(now).PacingSuspended {
		t.Fatal("single EMSGSIZE must not disable pacing")
	}
	if !g.Allowed(now.Add(V6OversizeQuietPeriod)) {
		t.Fatal("bounded oversize latch did not expire")
	}
	s := g.Snapshot(now)
	if !s.OversizeLatched || !s.Suspended || s.Trips != 1 || s.OversizeTrips != 1 {
		t.Fatalf("bad snapshot %+v", s)
	}
	if g.Snapshot(now.Add(V6OversizeQuietPeriod)).OversizeLatched {
		t.Fatal("snapshot leaked expired latch")
	}
	g.Reset()
	if !g.Allowed(now) {
		t.Fatal("operator reset ignored")
	}
	if g.Snapshot(now).Trips != 1 {
		t.Fatal("counters lost across reset")
	}
}
func TestV6GuardFailuresOutsideWindowAndUnknown(t *testing.T) {
	var g SafetyGuard
	now := time.Unix(10, 0)
	for i := 0; i < 20; i++ {
		g.ObserveFailure(now.Add(time.Duration(i)*time.Minute), SafetyTransientSendFailure)
	}
	g.ObserveFailure(now, SafetyFailure(77))
	if !g.Allowed(now.Add(30 * time.Minute)) {
		t.Fatal("incorrect trip")
	}
}
func TestV6GuardFailureDuringCooldown(t *testing.T) {
	var g SafetyGuard
	now := time.Unix(10, 0)
	for i := 0; i < 3; i++ {
		g.ObserveFailure(now, SafetyTransientSendFailure)
	}
	g.ObserveFailure(now.Add(20*time.Second), SafetyTransientSendFailure)
	for i := 0; i < 10; i++ {
		g.ObserveSuccess(now.Add(31 * time.Second))
	}
	if g.Allowed(now.Add(31 * time.Second)) {
		t.Fatal("cooldown not extended")
	}
	for i := 0; i < V6SafetyRecoverySuccesses; i++ {
		g.ObserveSuccess(now.Add(51 * time.Second))
	}
	if !g.Allowed(now.Add(51 * time.Second)) {
		t.Fatal("did not recover")
	}
}
func TestV6GuardConcurrent(t *testing.T) {
	var g SafetyGuard
	now := time.Unix(100, 0)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(k int) {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				n := now.Add(time.Duration(j) * time.Second)
				switch k % 4 {
				case 0:
					g.Allowed(n)
				case 1:
					g.ObserveFailure(n, SafetyTransientSendFailure)
				case 2:
					g.ObserveSuccess(n)
				case 3:
					g.Snapshot(n)
				}
			}
		}(i)
	}
	wg.Wait()
	g.ObserveFailure(now, SafetyDatagramTooLarge)
	if g.Allowed(now.Add(V6OversizeQuietPeriod - time.Second)) {
		t.Fatal("race-induced early reset")
	}
}
func TestV6GuardSuccessResetsStreak(t *testing.T) {
	var g SafetyGuard
	now := time.Unix(100, 0)
	for i := 0; i < 100; i++ {
		g.ObserveFailure(now, SafetyTransientSendFailure)
		g.ObserveSuccess(now)
	}
	if !g.Allowed(now) {
		t.Fatal("success must break the failure streak")
	}
}

func TestV812OversizeEpisodeCannotBeExtendedByRepeatedReports(t *testing.T) {
	var g SafetyGuard
	now := time.Unix(500, 0)
	g.ObserveFailure(now, SafetyDatagramTooLarge)
	g.ObserveFailure(now.Add(5*time.Minute), SafetyDatagramTooLarge)
	if !g.PaddingAllowed(now.Add(15 * time.Minute)) {
		t.Fatal("repeated unverified errors extended the original episode")
	}
	if !g.PaddingAllowed(now.Add(20*time.Minute)) || !g.PacingAllowed(now) {
		t.Fatal("bounded recovery must leave pacing enabled")
	}
	if g.Snapshot(now.Add(20*time.Minute)).OversizeTrips != 1 {
		t.Fatal("duplicate errors in same latch must not increment trips")
	}
	for i := 0; i < V6SafetyFailureThreshold; i++ {
		g.ObserveFailure(now.Add(21*time.Minute), SafetyTransientSendFailure)
	}
	if g.PacingAllowed(now.Add(21 * time.Minute)) {
		t.Fatal("network outage must still suspend pacing")
	}
}

func TestV612StaleICMPObservationNeverExtendsLatch(t *testing.T) {
	var g SafetyGuard
	start := time.Unix(1200, 0)
	g.ObserveFailure(start.Add(time.Minute), SafetyDatagramTooLarge)
	g.ObserveFailure(start, SafetyDatagramTooLarge)
	if g.Snapshot(start.Add(time.Minute + V6OversizeQuietPeriod)).OversizeLatched {
		t.Fatal("stale delayed observation extended latch")
	}
}

// V8.1.4 retains the original 15-minute episode but prevents a cheap second
// unverified event from reopening another full episode before one hour.
func TestV812RepeatedEMSGSIZEHasRecoveryWindows(t *testing.T) {
	var g SafetyGuard
	start := time.Unix(10000, 0)
	g.ObserveFailure(start, SafetyDatagramTooLarge)
	g.ObserveFailure(start.Add(10*time.Minute), SafetyDatagramTooLarge)
	if !g.PaddingAllowed(start.Add(15 * time.Minute)) {
		t.Fatal("first deadline moved")
	}
	g.ObserveFailure(start.Add(20*time.Minute), SafetyDatagramTooLarge)
	if !g.PaddingAllowed(start.Add(21 * time.Minute)) {
		t.Fatal("early rearm")
	}
	if g.Snapshot(start.Add(35*time.Minute)).OversizeTrips != 1 {
		t.Fatal("early rearm incremented trips")
	}
	g.ObserveFailure(start.Add(60*time.Minute), SafetyDatagramTooLarge)
	if g.PaddingAllowed(start.Add(61 * time.Minute)) {
		t.Fatal("one-hour rearm missing")
	}
	if !g.PaddingAllowed(start.Add(75*time.Minute)) || !g.PacingAllowed(start) {
		t.Fatal("second episode failed to expire")
	}
}

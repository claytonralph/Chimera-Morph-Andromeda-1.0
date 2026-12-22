// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"testing"
	"time"
)

// V6.7 release-stability tests exercise exact boundary times and make no
// assertions about remote delivery or censorship.
func TestV67OversizeBoundaryWithoutIndependentPacingSuspension(t *testing.T) {
	var g SafetyGuard
	start := time.Unix(90000, 0)
	g.ObserveFailure(start, SafetyDatagramTooLarge)
	for i := 0; i < 64; i++ {
		g.ObserveSuccess(start.Add(time.Duration(i) * time.Second))
	}
	if g.PaddingAllowed(start.Add(V6OversizeQuietPeriod - time.Nanosecond)) {
		t.Fatal("early padding recovery")
	}
	if !g.PacingAllowed(start) {
		t.Fatal("size error unexpectedly suspended pacing")
	}
	if !g.PaddingAllowed(start.Add(V6OversizeQuietPeriod)) {
		t.Fatal("expired latch remained active")
	}
	g.ObserveFailure(start.Add(-time.Second), SafetyDatagramTooLarge)
	if !g.PaddingAllowed(start.Add(V6OversizeQuietPeriod)) {
		t.Fatal("stale ICMP extended latch")
	}
}

func TestV67PathProbeRequiresOrdinarySendOpportunity(t *testing.T) {
	var p PathController
	t0 := time.Unix(90000, 0)
	for i := 0; i < 4; i++ {
		p.ObserveTooLargeAt(t0.Add(time.Duration(i)*time.Second), 1452)
	}
	before, _ := p.Snapshot()
	for i := 0; i < 1000; i++ {
		p.Snapshot()
	}
	still, _ := p.Snapshot()
	if still != before {
		t.Fatal("diagnostics initiated a size probe")
	}
	ready := t0.Add(PathRecoveryQuietPeriod)
	after := p.ClampAt(ready, 1452)
	if after != 1452 {
		t.Fatalf("expected single probe, got %d vs %d", after, 1452)
	}
	if p.ClampAt(ready, 1452) != after {
		t.Fatal("same time triggered second probe")
	}
}

func TestV67GuardOutageThresholdAndRecovery(t *testing.T) {
	var g SafetyGuard
	t0 := time.Unix(90000, 0)
	for i := 0; i < V6SafetyFailureThreshold; i++ {
		g.ObserveFailure(t0.Add(time.Duration(i)*time.Millisecond), SafetyTransientSendFailure)
	}
	if g.PacingAllowed(t0.Add(V6SafetyCooldown)) {
		t.Fatal("recovered without clean submissions")
	}
	ready := t0.Add(V6SafetyCooldown + time.Second)
	for i := 0; i < V6SafetyRecoverySuccesses-1; i++ {
		g.ObserveSuccess(ready)
	}
	if g.PacingAllowed(ready) {
		t.Fatal("recovered early")
	}
	g.ObserveSuccess(ready)
	if !g.PacingAllowed(ready) || !g.PaddingAllowed(ready) {
		t.Fatal("did not recover after cooldown and clean sends")
	}
}

// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
	"time"
)

func TestV604CooldownNondecreasingOnReorderedFailures(t *testing.T) {
	start := time.Unix(3000, 0)
	var g SafetyGuard
	for i := 0; i < 3; i++ {
		g.ObserveFailure(start.Add(time.Duration(i)*time.Second), SafetyTransientSendFailure)
	}
	g.ObserveFailure(start.Add(20*time.Second), SafetyTransientSendFailure)
	g.ObserveFailure(start.Add(5*time.Second), SafetyTransientSendFailure)
	for i := 0; i < V6SafetyRecoverySuccesses; i++ {
		g.ObserveSuccess(start.Add(36 * time.Second))
	}
	if g.Allowed(start.Add(36 * time.Second)) {
		t.Fatal("stale failure shortened cooldown")
	}
	// A new failure delivered after an older one moves the deadline forward.
	g.ObserveFailure(start.Add(25*time.Second), SafetyTransientSendFailure)
	for i := 0; i < V6SafetyRecoverySuccesses; i++ {
		g.ObserveSuccess(start.Add(50 * time.Second))
	}
	if g.Allowed(start.Add(50 * time.Second)) {
		t.Fatal("most recent failure deadline bypassed")
	}
	for i := 0; i < V6SafetyRecoverySuccesses; i++ {
		g.ObserveSuccess(start.Add(55 * time.Second))
	}
	if !g.Allowed(start.Add(55 * time.Second)) {
		t.Fatal("did not recover after newest cooldown")
	}
}

func TestV604StaleSuccessCannotEraseFailureStreak(t *testing.T) {
	start := time.Unix(4000, 0)
	var g SafetyGuard
	g.ObserveFailure(start.Add(2*time.Second), SafetyTransientSendFailure)
	g.ObserveSuccess(start.Add(time.Second)) // delayed observation
	g.ObserveFailure(start.Add(3*time.Second), SafetyTransientSendFailure)
	g.ObserveFailure(start.Add(4*time.Second), SafetyTransientSendFailure)
	if g.Allowed(start.Add(5 * time.Second)) {
		t.Fatal("stale success erased valid failures")
	}
}

func TestV604StaleEstablishedPreservesInboundProgress(t *testing.T) {
	start := time.Unix(5000, 0)
	var f Feedback
	f.Observe(start, SignalHandshakeRetry)
	f.Observe(start.Add(8*time.Second), SignalAuthenticatedInbound)
	f.Observe(start.Add(7*time.Second), SignalSessionEstablished)
	if f.Level() != 2 {
		t.Fatal("older session-established restored padding")
	}
	for i := 1; i < RecoveryPackets; i++ {
		f.Observe(start.Add(time.Duration(8+i)*time.Second), SignalAuthenticatedInbound)
	}
	if f.Level() != 1 {
		t.Fatalf("failed to preserve fresh recovery samples, got %d", f.Level())
	}
}

func TestV604ReorderedFailureConcurrentDoesNotRewind(t *testing.T) {
	start := time.Unix(6000, 0)
	var g SafetyGuard
	for i := 0; i < 3; i++ {
		g.ObserveFailure(start, SafetyTransientSendFailure)
	}
	var wg sync.WaitGroup
	for i := 1; i <= 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			g.ObserveFailure(start.Add(time.Duration(i)*time.Second), SafetyTransientSendFailure)
		}(i)
	}
	wg.Wait()
	for i := 0; i < V6SafetyRecoverySuccesses; i++ {
		g.ObserveSuccess(start.Add(50 * time.Second))
	}
	if g.Allowed(start.Add(50 * time.Second)) {
		t.Fatal("reordered concurrent observations shortened cooldown")
	}
	for i := 0; i < V6SafetyRecoverySuccesses; i++ {
		g.ObserveSuccess(start.Add(62 * time.Second))
	}
	if !g.Allowed(start.Add(62 * time.Second)) {
		t.Fatal("failed to recover after newest event")
	}
}

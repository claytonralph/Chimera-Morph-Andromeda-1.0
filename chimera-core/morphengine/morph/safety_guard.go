// SPDX-License-Identifier: Apache-2.0

// Package chimeramorph implements optional bounded transport policy controls.
package chimeramorph

import (
	"sync"
	"time"
)

// V6SafetyWindow is the interval used for counting consecutive local errors.
// These are socket errors, never evidence of ISP interference or delivery.
const (
	V6SafetyWindow            = 30 * time.Second
	V6SafetyCooldown          = 30 * time.Second
	V6SafetyFailureThreshold  = 3
	V6SafetyRecoverySuccesses = 8
	// An untrusted network ICMP can trigger EMSGSIZE via kernel PMTU state.
	// This is the longest padding suspension for an individual oversize episode.
	// Further failures while active cannot slide its deadline forward.
	V6OversizeQuietPeriod = 15 * time.Minute
	// One unauthenticated MTU report must not trigger successive full-length
	// padding shutdowns. Later errors are still reported to the path learner.
	V6OversizeRearmPeriod = time.Hour
	// V9.2.1: a single unverified, attributed socket size error is a weak
	// signal, never sufficient to suspend all optional padding. Three
	// separated failures inside a short window escalate to the legacy latch.
	// An attacker can still create repeated failures; these limits are not
	// ICMP authentication or proof of end-to-end MTU.
	V921OversizeFailureWindow    = 20 * time.Second
	V921OversizeFailureSpacing   = 2 * time.Second
	V921OversizeFailureThreshold = 3
)

// SafetyFailure is a specific *local* send failure, not inferred packet loss.
type SafetyFailure uint8

const (
	SafetyTransientSendFailure SafetyFailure = iota + 1
	SafetyDatagramTooLarge
	// SafetyUnverifiedPaddedTooLarge is used only for attributed optional
	// padding EMSGSIZE with independent path-intelligence enabled. Such an
	// errno may originate from forged ICMP, so isolated occurrences receive
	// bounded path learning but no complete padding shutdown.
	SafetyUnverifiedPaddedTooLarge
)

// SafetyGuard suspends optional padding and batch pacing after repeated local
// failures. An EMSGSIZE blocks padding only for a bounded quiet period, and
// never disables pacing by itself. The bounded latch is not PMTU proof.
// The guard never drops, modifies, or delays payloads or handshakes.
// It does not alter upstream AmneziaWG padding or WireGuard cryptography.
// No background goroutines are created. Methods are concurrency safe.
type SafetyGuard struct {
	mu                  sync.RWMutex
	oversizeUntil       time.Time
	lastOversize        time.Time
	lastOversizeTrip    time.Time
	suspendedUntil      time.Time
	lastFailure         time.Time
	consecutiveFailures uint32
	recoverySuccesses   uint32
	trips               uint64
	oversizeTrips       uint64
	softOversizeTotal   uint64
	softOversizeCount   uint32
	softOversizeSince   time.Time
	softOversizeLast    time.Time
}

// Allowed is kept as the padding gate for existing callers. A local EMSGSIZE
// suppresses ONLY optional padding and must not disable optional pacing.
func (g *SafetyGuard) Allowed(now time.Time) bool { return g.PaddingAllowed(now) }

func (g *SafetyGuard) transientSuspendedLocked(now time.Time) bool {
	return !g.suspendedUntil.IsZero() &&
		(now.Before(g.suspendedUntil) || g.recoverySuccesses < V6SafetyRecoverySuccesses)
}

func (g *SafetyGuard) oversizeActiveLocked(now time.Time) bool {
	return !g.oversizeUntil.IsZero() && now.Before(g.oversizeUntil)
}

func (g *SafetyGuard) PaddingAllowed(now time.Time) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return !g.oversizeActiveLocked(now) && !g.transientSuspendedLocked(now)
}

func (g *SafetyGuard) PacingAllowed(now time.Time) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return !g.transientSuspendedLocked(now)
}

// ObserveFailure records precisely classified local socket failures.
// All unclassified errors should be ignored by the caller.
func (g *SafetyGuard) ObserveFailure(now time.Time, reason SafetyFailure) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if reason == SafetyUnverifiedPaddedTooLarge {
		// Never rewind the candidate clock with a delayed asynchronous error.
		// This path intentionally does not shut down padding on one EMSGSIZE.
		if (!g.lastOversize.IsZero() && now.Before(g.lastOversize)) ||
			(!g.lastFailure.IsZero() && now.Before(g.lastFailure)) {
			return
		}
		g.lastOversize = now
		g.softOversizeTotal++
		if g.oversizeActiveLocked(now) {
			return // Do not extend the existing latch or create queued trips.
		}
		if g.softOversizeSince.IsZero() || now.Before(g.softOversizeSince) ||
			now.Sub(g.softOversizeSince) > V921OversizeFailureWindow {
			g.softOversizeSince = now
			g.softOversizeLast = now
			g.softOversizeCount = 1
			return
		}
		if now.Sub(g.softOversizeLast) < V921OversizeFailureSpacing {
			return // Duplicates/bursts cannot advance the escalation counter.
		}
		g.softOversizeLast = now
		g.softOversizeCount++
		if g.softOversizeCount < V921OversizeFailureThreshold {
			return
		}
		g.softOversizeCount = 0
		g.softOversizeSince = time.Time{}
		g.softOversizeLast = time.Time{}
		// Use the existing bounded 15-minute episode ONLY for sustained
		// failures. Do not rearm another hard episode before one hour.
		if g.lastOversizeTrip.IsZero() || !now.Before(g.lastOversizeTrip.Add(V6OversizeRearmPeriod)) {
			g.trips++
			g.oversizeTrips++
			g.lastOversizeTrip = now
			g.oversizeUntil = now.Add(V6OversizeQuietPeriod)
		}
		return
	}
	if reason == SafetyDatagramTooLarge {
		// Reject stale failures so delayed readers cannot rewind recovery.
		if (!g.lastFailure.IsZero() && now.Before(g.lastFailure)) ||
			(!g.lastOversize.IsZero() && now.Before(g.lastOversize)) {
			return
		}
		g.lastOversize = now
		if !g.oversizeActiveLocked(now) &&
			(g.lastOversizeTrip.IsZero() || !now.Before(g.lastOversizeTrip.Add(V6OversizeRearmPeriod))) {
			// Cap full padding suspension to one episode per hour. Further
			// EMSGSIZE errors remain observable by the caller and path learner,
			// but cannot permanently hold the optional-padding gate closed.
			// This is a bounded mitigation, NOT verification of the path MTU.
			g.trips++
			g.oversizeTrips++
			g.lastOversizeTrip = now
			g.oversizeUntil = now.Add(V6OversizeQuietPeriod)
		}
		return
	}
	if reason != SafetyTransientSendFailure {
		return
	}
	// Failures can be delivered by different producers. An older failure
	// must never rewind either the cooldown or the failure-streak clock.
	if !g.lastFailure.IsZero() && now.Before(g.lastFailure) {
		return
	}
	if !g.suspendedUntil.IsZero() {
		// Subsequent failures restart cooldown, but only moving forward.
		deadline := now.Add(V6SafetyCooldown)
		if deadline.After(g.suspendedUntil) {
			g.suspendedUntil = deadline
		}
		g.lastFailure = now
		g.recoverySuccesses = 0
		return
	}
	if g.lastFailure.IsZero() || now.Sub(g.lastFailure) > V6SafetyWindow {
		g.consecutiveFailures = 0
	}
	g.lastFailure = now
	g.consecutiveFailures++
	if g.consecutiveFailures >= V6SafetyFailureThreshold {
		g.suspendedUntil = now.Add(V6SafetyCooldown)
		g.consecutiveFailures = 0
		g.recoverySuccesses = 0
		g.trips++
	}
}

// ObserveSuccess records a successful *local* socket write. It does not
// attest delivery, a safe MTU, peer health, or restored connectivity.
// Success never clears an EMSGSIZE quiet period or proves MTU recovery.
func (g *SafetyGuard) ObserveSuccess(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.lastFailure.IsZero() && now.Before(g.lastFailure) {
		return
	}
	if g.suspendedUntil.IsZero() {
		g.consecutiveFailures = 0
		return
	}
	if now.Before(g.suspendedUntil) {
		return
	}
	if g.recoverySuccesses < V6SafetyRecoverySuccesses {
		g.recoverySuccesses++
	}
	if g.recoverySuccesses >= V6SafetyRecoverySuccesses {
		g.suspendedUntil = time.Time{}
		g.lastFailure = time.Time{}
		g.consecutiveFailures = 0
		g.recoverySuccesses = 0
	}
}

// SafetySnapshot includes no peer identities, keys or payload information.
type SafetySnapshot struct {
	Suspended           bool // Optional padding is suspended
	PacingSuspended     bool // Optional timing is suspended by transient failures
	OversizeLatched     bool
	ConsecutiveFailures uint32
	RecoverySuccesses   uint32
	Trips               uint64
	OversizeTrips       uint64
	// Includes rejected-by-spacing unverified observations, not proven MTU.
	SoftOversizeTotal  uint64
	SoftOversizeStreak uint32
}

func (g *SafetyGuard) Snapshot(now time.Time) SafetySnapshot {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return SafetySnapshot{
		Suspended:           g.oversizeActiveLocked(now) || g.transientSuspendedLocked(now),
		PacingSuspended:     g.transientSuspendedLocked(now),
		OversizeLatched:     g.oversizeActiveLocked(now),
		ConsecutiveFailures: g.consecutiveFailures,
		RecoverySuccesses:   g.recoverySuccesses,
		Trips:               g.trips,
		OversizeTrips:       g.oversizeTrips,
		SoftOversizeTotal:   g.softOversizeTotal,
		SoftOversizeStreak:  g.softOversizeCount,
	}
}

// Reset is the explicit way to clear all guard state before time-based expiry.
func (g *SafetyGuard) Reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.oversizeUntil = time.Time{}
	g.lastOversize = time.Time{}
	g.lastOversizeTrip = time.Time{}
	g.suspendedUntil = time.Time{}
	g.lastFailure = time.Time{}
	g.consecutiveFailures = 0
	g.recoverySuccesses = 0
	g.softOversizeCount = 0
	g.softOversizeSince = time.Time{}
	g.softOversizeLast = time.Time{}
	// Lifetime counters, including SoftOversizeTotal, survive reset.
}

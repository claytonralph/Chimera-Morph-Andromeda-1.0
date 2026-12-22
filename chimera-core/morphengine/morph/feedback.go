// SPDX-License-Identifier: Apache-2.0

// Package chimeramorph implements experimental sender-only padding policies.
package chimeramorph

import (
	"sync"
	"time"
)

// Signal records *local* observations, not measured packet-loss, RTT, or proof
// of censorship. A successful UDP send alone does not mean remote delivery.
type Signal uint8

const (
	SignalLocalSendFailure Signal = iota
	SignalHandshakeRetry
	SignalAuthenticatedInbound
	// A cryptographically verified handshake was established and its
	// session keys derived; this proves bidirectional connectivity at that
	// instant, but is not a measurement of packet loss or censorship.
	SignalSessionEstablished
	// A confirmed local UDP socket submission supports cautious recovery in
	// one-way flows. It does NOT prove remote delivery or path reachability.
	SignalLocalSubmission
)

// Recovery requires multiple authenticated packets spread over time, so a
// single burst cannot immediately undo evidence of a degraded connection.
const (
	RecoveryPackets       = 8
	RecoveryInterval      = 3 * time.Second
	RecoverySampleSpacing = time.Second
	FailureQuietPeriod    = 5 * time.Second
)

// Feedback is an independent, concurrency-safe health controller per peer.
// Level: 0=normal, 1=half optional padding, 2=no optional padding.
// No timers, artificial traffic, retries or cryptographic changes are added.
// Feedback must not be copied after first use.
type Feedback struct {
	mu           sync.RWMutex
	level        uint8
	lastFailure  time.Time
	lastRecovery time.Time
	lastGood     time.Time
	good         uint8
}

func (f *Feedback) Reset() {
	f.mu.Lock()
	f.level = 0
	f.lastFailure = time.Time{}
	f.lastRecovery = time.Time{}
	f.lastGood = time.Time{}
	f.good = 0
	f.mu.Unlock()
}

// Observe applies bounded escalation and conservatively paced recovery.
// now should be time.Now() (monotonic) in production. If observations arrive
// out of chronological order, do not count them toward recovery.
func (f *Feedback) Observe(now time.Time, signal Signal) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch signal {
	case SignalLocalSendFailure:
		// Failure callbacks may be scheduled on different goroutines.
		// Never let a late (older) failure rewind the failure clock or
		// re-degrade a state that has already recovered since its timestamp.
		if f.failureIsStale(now) {
			return
		}
		if f.level < 2 {
			f.level++
		}
		f.lastFailure = now
		f.lastGood = time.Time{}
		f.good = 0
	case SignalHandshakeRetry:
		if f.failureIsStale(now) {
			return
		}
		f.level = 2
		f.lastFailure = now
		f.lastGood = time.Time{}
		f.good = 0
	case SignalAuthenticatedInbound, SignalLocalSubmission:
		if f.level == 0 || !f.recoveryReady(now) {
			return
		}
		// Do not count packets from the same receive/send burst as independent
		// evidence of recovery. Reversed timestamps are likewise rejected.
		// Local socket submissions are a weaker signal than authenticated
		// inbound packets, but they are deliberately paced by the same limits.
		if !f.lastGood.IsZero() && now.Sub(f.lastGood) < RecoverySampleSpacing {
			return
		}
		f.lastGood = now
		f.good++
		if f.good >= RecoveryPackets {
			f.recoverOneLevel(now)
		}
	case SignalSessionEstablished:
		if f.level == 0 {
			return
		}
		// A successful authenticated handshake is stronger evidence than
		// a local send() succeeding, but a routine rekey is not proof that
		// a just-observed failure has cleared. Apply *both* the failure
		// quiet period and the recovery rate limit, as for inbound data.
		if !f.recoveryReady(now) || (!f.lastGood.IsZero() && now.Before(f.lastGood)) {
			return
		}
		f.recoverOneLevel(now)
	default:
		// Unknown observations cannot worsen or improve the health state.
	}
}

// failureIsStale rejects asynchronous failure events older than the most
// recent failure or a completed recovery. It must be called with f.mu held.
// Equal timestamps remain valid: a monotonic clock need not advance between
// distinct callbacks.
func (f *Feedback) failureIsStale(now time.Time) bool {
	return (!f.lastFailure.IsZero() && now.Before(f.lastFailure)) ||
		(!f.lastRecovery.IsZero() && now.Before(f.lastRecovery)) ||
		(!f.lastGood.IsZero() && now.Before(f.lastGood))
}

// recoveryReady checks the failure quiet period and the minimum interval
// since the last completed recovery. Negative intervals are rejected.
func (f *Feedback) recoveryReady(now time.Time) bool {
	if !f.lastFailure.IsZero() && now.Sub(f.lastFailure) < FailureQuietPeriod {
		return false
	}
	return f.lastRecovery.IsZero() || now.Sub(f.lastRecovery) >= RecoveryInterval
}

// recoverOneLevel requires f.mu to be held. It prevents a previous packet
// sample from contributing to a subsequent stage.
func (f *Feedback) recoverOneLevel(now time.Time) {
	f.level--
	f.good = 0
	f.lastGood = time.Time{}
	f.lastRecovery = now
}

// Level returns a snapshot for diagnostic use (never a censorship verdict).
func (f *Feedback) Level() uint8 {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.level
}

// EffectivePaddingCap reduces *optional* Chimera padding only. It neither
// changes AmneziaWG's existing padding nor disables cryptographic protection.
// Invalid levels fail safely to no optional Chimera padding.
func EffectivePaddingCap(configured int, level uint8) int {
	if configured <= 0 {
		return 0
	}
	if configured > MaxPaddingConfig {
		configured = MaxPaddingConfig
	}
	switch level {
	case 0:
		return configured
	case 1:
		return configured / 2
	default:
		return 0
	}
}

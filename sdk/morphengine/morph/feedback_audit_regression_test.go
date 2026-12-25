// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"testing"
	"time"
)

func TestAuditV603StaleGuardFailureMustNotShortenCooldown(t *testing.T) {
	var g SafetyGuard
	base := time.Unix(1000, 0)
	for i := 0; i < 3; i++ {
		g.ObserveFailure(base.Add(time.Duration(i)*time.Second), SafetyTransientSendFailure)
	}
	g.ObserveFailure(base.Add(20*time.Second), SafetyTransientSendFailure) // should expire at t+50
	g.ObserveFailure(base.Add(5*time.Second), SafetyTransientSendFailure)  // delayed old event must not shorten to t+35
	for i := 0; i < 8; i++ {
		g.ObserveSuccess(base.Add(36 * time.Second))
	}
	if g.Allowed(base.Add(36 * time.Second)) {
		t.Fatal("stale local failure shortened the cooldown and allowed morphing 14 seconds early")
	}
}
func TestAuditV603StaleSessionEstablishedMustNotRecoverAdaptive(t *testing.T) {
	var f Feedback
	base := time.Unix(2000, 0)
	f.Observe(base, SignalHandshakeRetry)
	f.Observe(base.Add(8*time.Second), SignalAuthenticatedInbound) // first good observation
	f.Observe(base.Add(7*time.Second), SignalSessionEstablished)   // delayed earlier event
	if f.Level() != 2 {
		t.Fatalf("stale handshake recovered adaptive level to %d, expected 2", f.Level())
	}
}

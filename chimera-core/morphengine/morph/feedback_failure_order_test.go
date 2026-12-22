// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"testing"
	"time"
)

func TestV33FailureTimestampsCannotRewind(t *testing.T) {
	start := time.Unix(1000, 0)
	for _, kind := range []Signal{SignalLocalSendFailure, SignalHandshakeRetry} {
		var f Feedback
		f.Observe(start.Add(10*time.Second), SignalHandshakeRetry)
		f.Observe(start.Add(time.Second), kind) // stale failure delivered late
		for i := 0; i < RecoveryPackets; i++ {
			f.Observe(start.Add(time.Duration(6+i)*time.Second), SignalAuthenticatedInbound)
		}
		if got := f.Level(); got != 2 {
			t.Fatalf("stale %v allowed recovery to %v", kind, got)
		}
	}
}

func TestV33StaleFailureAfterCompletedRecovery(t *testing.T) {
	var f Feedback
	start := time.Unix(1000, 0)
	f.Observe(start, SignalLocalSendFailure)
	f.Observe(start.Add(FailureQuietPeriod), SignalSessionEstablished)
	if f.Level() != 0 {
		t.Fatal("expected recovery to normal")
	}
	f.Observe(start.Add(2*time.Second), SignalHandshakeRetry)
	if f.Level() != 0 {
		t.Fatal("stale callback re-degraded a recovered connection")
	}
}

func TestV33RekeyMustRespectFailureQuietPeriod(t *testing.T) {
	var f Feedback
	start := time.Unix(1000, 0)
	f.Observe(start, SignalLocalSendFailure)
	f.Observe(start.Add(time.Millisecond), SignalSessionEstablished)
	if got := f.Level(); got != 1 {
		t.Fatalf("rekey erased fresh failure: %d", got)
	}
	f.Observe(start.Add(FailureQuietPeriod-time.Nanosecond), SignalSessionEstablished)
	if got := f.Level(); got != 1 {
		t.Fatalf("premature recovery: %d", got)
	}
	f.Observe(start.Add(FailureQuietPeriod), SignalSessionEstablished)
	if got := f.Level(); got != 0 {
		t.Fatalf("no recovery after quiet period: %d", got)
	}
}

func TestV33OldErrorDoesNotEraseLaterInboundProgress(t *testing.T) {
	var f Feedback
	start := time.Unix(1000, 0)
	f.Observe(start, SignalHandshakeRetry)
	for i := 0; i < RecoveryPackets-1; i++ {
		f.Observe(start.Add(time.Duration(6+i)*time.Second), SignalAuthenticatedInbound)
	}
	// Delayed socket error earlier than the last accepted inbound sample.
	f.Observe(start.Add(7*time.Second), SignalLocalSendFailure)
	f.Observe(start.Add(13*time.Second), SignalAuthenticatedInbound)
	if got := f.Level(); got != 1 {
		t.Fatalf("stale failure reset valid recovery evidence: %v", got)
	}
}

func TestV33FailureReversalsAndClockOrder(t *testing.T) {
	var f Feedback
	start := time.Unix(1000, 0)
	f.Observe(start.Add(10*time.Second), SignalLocalSendFailure)
	f.Observe(start.Add(9*time.Second), SignalLocalSendFailure)
	if got := f.Level(); got != 1 {
		t.Fatalf("stale failure escalated: %v", got)
	}
	f.Observe(start.Add(15*time.Second), SignalSessionEstablished)
	if got := f.Level(); got != 0 {
		t.Fatalf("recovery missing after true latest failure: %v", got)
	}
}

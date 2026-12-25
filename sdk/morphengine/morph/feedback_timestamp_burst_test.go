// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
	"time"
)

func TestV31IdenticalTimestampBurstCannotRecover(t *testing.T) {
	var f Feedback
	start := time.Unix(100, 0)
	f.Observe(start, SignalHandshakeRetry)
	for i := 0; i < RecoveryPackets*20; i++ {
		f.Observe(start.Add(6*time.Second), SignalAuthenticatedInbound)
	}
	if got := f.Level(); got != 2 {
		t.Fatalf("same timestamp burst healed state to %d", got)
	}
}

func TestV31OnlyTimeSpacedValidObservationsCount(t *testing.T) {
	var f Feedback
	start := time.Unix(100, 0)
	f.Observe(start, SignalHandshakeRetry)
	for i := 0; i < RecoveryPackets-1; i++ {
		ts := start.Add(6*time.Second + time.Duration(i)*RecoverySampleSpacing)
		f.Observe(ts, SignalAuthenticatedInbound)
		// This happens too early to be independent evidence.
		f.Observe(ts.Add(RecoverySampleSpacing-time.Nanosecond), SignalAuthenticatedInbound)
	}
	if got := f.Level(); got != 2 {
		t.Fatalf("early observations counted: %d", got)
	}
	f.Observe(start.Add(6*time.Second+time.Duration(RecoveryPackets-1)*RecoverySampleSpacing), SignalAuthenticatedInbound)
	if got := f.Level(); got != 1 {
		t.Fatalf("spaced recovery did not advance one level: %d", got)
	}
	// Repeated same-time packets cannot recover the second stage.
	for i := 0; i < RecoveryPackets*4; i++ {
		f.Observe(start.Add(13*time.Second), SignalAuthenticatedInbound)
	}
	if got := f.Level(); got != 1 {
		t.Fatalf("double recovery: %d", got)
	}
}

func TestV31OutOfOrderDoesNotCount(t *testing.T) {
	var f Feedback
	start := time.Unix(1234, 0)
	f.Observe(start, SignalHandshakeRetry)
	f.Observe(start.Add(6*time.Second), SignalAuthenticatedInbound)
	for i := 0; i < RecoveryPackets*4; i++ {
		f.Observe(start.Add(5*time.Second), SignalAuthenticatedInbound)
	}
	if got := f.Level(); got != 2 {
		t.Fatalf("out of order recovery: %d", got)
	}
}

func TestV31HandshakeRecoveryAfterRetry(t *testing.T) {
	var f Feedback
	start := time.Unix(100, 0)
	f.Observe(start, SignalHandshakeRetry)
	f.Observe(start.Add(time.Second), SignalSessionEstablished)
	if got := f.Level(); got != 2 {
		t.Fatalf("a fresh failure cannot be undone by rekey, got %d", got)
	}
	f.Observe(start.Add(FailureQuietPeriod), SignalSessionEstablished)
	if got := f.Level(); got != 1 {
		t.Fatalf("established session after quiet period should recover 2->1, got %d", got)
	}
	f.Observe(start.Add(FailureQuietPeriod), SignalSessionEstablished)
	if got := f.Level(); got != 1 {
		t.Fatalf("same handshake double recovery: %d", got)
	}
	f.Observe(start.Add(FailureQuietPeriod+RecoveryInterval-time.Nanosecond), SignalSessionEstablished)
	if got := f.Level(); got != 1 {
		t.Fatalf("second early handshake recovered: %d", got)
	}
	f.Observe(start.Add(FailureQuietPeriod+RecoveryInterval), SignalSessionEstablished)
	if got := f.Level(); got != 0 {
		t.Fatalf("later independent handshake should recover 1->0, got %d", got)
	}
}

func TestV31HandshakeRecoveryRejectsClockReversal(t *testing.T) {
	var f Feedback
	start := time.Unix(100, 0)
	f.Observe(start, SignalHandshakeRetry)
	f.Observe(start.Add(-time.Second), SignalSessionEstablished)
	if got := f.Level(); got != 2 {
		t.Fatalf("out of order handshake recovered to %d", got)
	}
}

func TestV31FailuresClearAcceptedGoodSamples(t *testing.T) {
	var f Feedback
	start := time.Unix(100, 0)
	f.Observe(start, SignalLocalSendFailure)
	for i := 0; i < RecoveryPackets-1; i++ {
		f.Observe(start.Add(6*time.Second+time.Duration(i)*time.Second), SignalAuthenticatedInbound)
	}
	f.Observe(start.Add(20*time.Second), SignalLocalSendFailure)
	f.Observe(start.Add(26*time.Second), SignalAuthenticatedInbound)
	if got := f.Level(); got != 2 {
		t.Fatalf("re-used accepted observations: %d", got)
	}
}

func TestV31ConcurrentResetsAndEstablishedSessions(t *testing.T) {
	var f Feedback
	var c Controller
	start := time.Now()
	var wg sync.WaitGroup
	for g := 0; g < 12; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 1200; i++ {
				now := start.Add(time.Duration(i+g) * time.Second)
				switch i % 13 {
				case 0:
					f.Reset()
					c.Reset()
				case 1:
					f.Observe(now, SignalHandshakeRetry)
				case 2:
					f.Observe(now, SignalSessionEstablished)
				default:
					f.Observe(now, SignalAuthenticatedInbound)
				}
				p := c.Next(now, uint32(i*19+g))
				if p > ProfileWide {
					t.Errorf("bad profile %d", p)
					return
				}
				if level := f.Level(); level > 2 {
					t.Errorf("bad level %d", level)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

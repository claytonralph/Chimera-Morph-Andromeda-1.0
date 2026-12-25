// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
	"time"
)

func TestFeedbackEscalationAndProgressiveRecovery(t *testing.T) {
	var f Feedback
	start := time.Unix(12345, 0)
	f.Observe(start, SignalLocalSendFailure)
	if f.Level() != 1 {
		t.Fatalf("first failure level %d", f.Level())
	}
	f.Observe(start.Add(time.Second), SignalLocalSendFailure)
	if f.Level() != 2 {
		t.Fatalf("second failure level %d", f.Level())
	}
	for i := 0; i < 100; i++ {
		f.Observe(start.Add(2*time.Second), SignalAuthenticatedInbound)
	}
	if f.Level() != 2 {
		t.Fatal("recovered before quiet period")
	}
	// Eight observations over seven seconds, after the quiet period.
	for i := 0; i < RecoveryPackets; i++ {
		f.Observe(start.Add(time.Duration(7+i)*time.Second), SignalAuthenticatedInbound)
	}
	if f.Level() != 1 {
		t.Fatalf("first recovery level %d", f.Level())
	}
	// A same-timestamp burst must not undo the second degraded stage.
	for i := 0; i < RecoveryPackets; i++ {
		f.Observe(start.Add(14*time.Second), SignalAuthenticatedInbound)
	}
	if f.Level() != 1 {
		t.Fatal("immediate double recovery")
	}
	for i := 0; i < RecoveryPackets; i++ {
		f.Observe(start.Add(time.Duration(17+i)*time.Second), SignalAuthenticatedInbound)
	}
	if f.Level() != 0 {
		t.Fatalf("second recovery level %d", f.Level())
	}
}

func TestFeedbackHandshakeRetryAndUnknownSignal(t *testing.T) {
	var f Feedback
	now := time.Unix(100, 0)
	f.Observe(now, SignalHandshakeRetry)
	if f.Level() != 2 {
		t.Fatal("handshake retry must suppress optional padding")
	}
	f.Observe(now.Add(time.Second), Signal(255))
	if f.Level() != 2 {
		t.Fatal("unknown event mutated state")
	}
	f.Reset()
	if f.Level() != 0 {
		t.Fatal("reset did not restore baseline")
	}
}

func TestFeedbackErrorResetsRecoveryCount(t *testing.T) {
	var f Feedback
	now := time.Unix(100, 0)
	f.Observe(now, SignalLocalSendFailure)
	for i := 0; i < RecoveryPackets-1; i++ {
		f.Observe(now.Add(time.Duration(6+i)*time.Second), SignalAuthenticatedInbound)
	}
	f.Observe(now.Add(13*time.Second), SignalLocalSendFailure)
	for i := 0; i < RecoveryPackets-1; i++ {
		f.Observe(now.Add(time.Duration(19+i)*time.Second), SignalAuthenticatedInbound)
	}
	if f.Level() != 2 {
		t.Fatal("premature recovery after error reset")
	}
	f.Observe(now.Add(26*time.Second), SignalAuthenticatedInbound)
	if f.Level() != 1 {
		t.Fatal("recovery after reset missing")
	}
}

func TestFeedbackOutOfOrderObservation(t *testing.T) {
	var f Feedback
	now := time.Unix(100, 0)
	f.Observe(now, SignalHandshakeRetry)
	for i := 0; i < RecoveryPackets*2; i++ {
		f.Observe(now.Add(-time.Second), SignalAuthenticatedInbound)
	}
	if f.Level() != 2 {
		t.Fatal("out-of-order recovery")
	}
}

func TestEffectivePaddingCap(t *testing.T) {
	cases := []struct {
		v     int
		level uint8
		want  int
	}{
		{96, 0, 96}, {96, 1, 48}, {96, 2, 0}, {95, 1, 47},
		{0, 0, 0}, {-1, 0, 0}, {999, 0, 256}, {999, 1, 128},
		{96, 255, 0},
	}
	for _, tc := range cases {
		if got := EffectivePaddingCap(tc.v, tc.level); got != tc.want {
			t.Fatalf("%+v -> %d", tc, got)
		}
	}
}

func TestFeedbackConcurrent(t *testing.T) {
	var f Feedback
	var wg sync.WaitGroup
	now := time.Unix(100, 0)
	for g := 0; g < 24; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 1500; i++ {
				switch i % 23 {
				case 0:
					f.Observe(now.Add(time.Duration(i)*time.Second), SignalLocalSendFailure)
				case 1:
					f.Observe(now.Add(time.Duration(i)*time.Second), SignalHandshakeRetry)
				default:
					f.Observe(now.Add(time.Duration(i)*time.Second), SignalAuthenticatedInbound)
				}
				if l := f.Level(); l > 2 {
					t.Errorf("level out of range %d", l)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

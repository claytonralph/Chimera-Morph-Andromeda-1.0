// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
	"time"
)

func TestV82ReflexPriorityAndReadOnly(t *testing.T) {
	now := time.Unix(1800000000, 0)
	checks := []struct {
		pulse V82LocalPulse
		want  string
	}{
		{V82LocalPulse{CapturedAt: now}, "no_current_local_fault_signal"},
		{V82LocalPulse{CapturedAt: now, PathRecoveryPending: true}, "optional_padding_recovery"},
		{V82LocalPulse{CapturedAt: now, FeedbackLevel: 1, PathRecoveryPending: true}, "local_feedback_degraded"},
		{V82LocalPulse{CapturedAt: now, FeedbackLevel: 2}, "local_feedback_severe"},
		{V82LocalPulse{CapturedAt: now, OversizeLatched: true, FeedbackLevel: 2}, "optional_padding_size_guard"},
		{V82LocalPulse{CapturedAt: now, GuardSuspended: true, OversizeLatched: true}, "local_send_guard_active"},
		{V82LocalPulse{CapturedAt: now.Add(-V82MaxSampleAge)}, "no_current_local_fault_signal"},
		{V82LocalPulse{CapturedAt: now.Add(-V82MaxSampleAge - time.Nanosecond)}, "invalid_or_stale_local_sample"},
		{V82LocalPulse{CapturedAt: now.Add(time.Nanosecond)}, "invalid_or_stale_local_sample"},
		{V82LocalPulse{CapturedAt: now, FeedbackLevel: 255}, "invalid_or_stale_local_sample"},
		{V82LocalPulse{CapturedAt: now, PacingSuspended: true}, "invalid_or_stale_local_sample"},
		{V82LocalPulse{}, "invalid_or_stale_local_sample"},
	}
	for i, c := range checks {
		before := c.pulse
		out := EvaluateReflexV82(c.pulse, now)
		if out.State != c.want {
			t.Fatalf("case %d: got %q, want %q", i, out.State, c.want)
		}
		if c.pulse != before {
			t.Fatalf("case %d: classifier mutated sample", i)
		}
		if out.SuggestedCheck == "" || out.Evidence == "" {
			t.Fatalf("case %d: incomplete advisory", i)
		}
	}
}

func TestV82ReflexConcurrentNoState(t *testing.T) {
	now := time.Unix(1800000000, 0)
	p := V82LocalPulse{CapturedAt: now, GuardSuspended: true}
	var wg sync.WaitGroup
	for g := 0; g < 24; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 300; i++ {
				if r := EvaluateReflexV82(p, now); r.State != "local_send_guard_active" {
					t.Error("nondeterministic result")
					return
				}
			}
		}()
	}
	wg.Wait()
}

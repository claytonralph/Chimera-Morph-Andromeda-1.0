// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
	"time"
)

func v1125GoodEvent() V1125Event {
	o := V1010RuntimeStats{Enabled: true, Epoch: 3, Sequence: 1}
	s := V102LiveReadout{Active: true, Epoch: 5, Sequence: 7}
	m := V103MemoryReadout{Active: true, Revision: 4}
	return V1125Event{
		ConfigGeneration: 2, Kind: V102AuthenticatedIncoming,
		BeforeObserver: o, AfterObserver: o, BeforeSurvival: s, AfterSurvival: s,
		BeforeMemory: m, AfterMemory: m, Fusion: V1011FusedReadout{Enabled: true},
		Cognitive:   V1012CognitiveReadout{Enabled: true, Advice: V94Advice{LiveAuthority: "none"}},
		Safety:      V107SafetyReadout{Active: true, State: "shadow_review_only", StudyOnly: true, LiveAuthority: "none"},
		GuardStable: true,
	}
}
func v1125Read(j *V1125Journal, e V1125Event, now time.Time) V1125Readout {
	return j.Read(now, true, e.ConfigGeneration, e.AfterObserver, e.AfterSurvival, e.AfterMemory)
}
func TestV1125EventJournal(t *testing.T) {
	t0 := time.Now()
	e := v1125GoodEvent()
	t.Run("fresh_shadow_advisory_only", func(t *testing.T) {
		j := new(V1125Journal)
		if !tryBeginJournalTest(j, t0) {
			t.Fatal("first event denied")
		}
		finishJournalTest(j, e, t0.Add(time.Millisecond))
		v := v1125Read(j, e, t0.Add(2*time.Millisecond))
		if v.State != "shadow_review_only" || v.Recommendation != "review_offline_paired_studies" || v.LiveAuthority != "none" || v.Evaluated != 1 {
			t.Fatalf("%+v", v)
		}
		if tryBeginJournalTest(j, t0.Add(10*time.Millisecond)) {
			t.Fatal("rate limit not enforced")
		}
		if v := v1125Read(j, e, t0.Add(6*time.Second)); v.State != "caution" || v.Recommendation != "none" {
			t.Fatalf("expired: %+v", v)
		}
		if v := j.Read(t0.Add(3*time.Millisecond), false, e.ConfigGeneration, e.AfterObserver, e.AfterSurvival, e.AfterMemory); v.State != "disabled" {
			t.Fatalf("disabled: %+v", v)
		}
	})
	t.Run("epoch_memory_and_config_changes", func(t *testing.T) {
		j := new(V1125Journal)
		tryBeginJournalTest(j, t0)
		finishJournalTest(j, e, t0)
		cases := []struct {
			name   string
			input  V1125Event
			gen    uint64
			reason string
		}{
			{"config", e, 3, "configuration_changed_since_event"},
			{"observer", func() V1125Event { x := e; x.AfterObserver.Sequence++; return x }(), 2, "newer_evidence_not_assessed"},
			{"survival", func() V1125Event { x := e; x.AfterSurvival.Sequence++; return x }(), 2, "newer_evidence_not_assessed"},
			{"memory", func() V1125Event { x := e; x.AfterMemory.Revision++; return x }(), 2, "newer_evidence_not_assessed"},
			{"epoch", func() V1125Event { x := e; x.AfterObserver.Epoch++; return x }(), 2, "upstream_epoch_changed"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				v := j.Read(t0.Add(time.Millisecond), true, tc.gen, tc.input.AfterObserver, tc.input.AfterSurvival, tc.input.AfterMemory)
				if v.State != "caution" || v.Reason != tc.reason || v.Recommendation != "none" {
					t.Fatalf("%+v", v)
				}
			})
		}
	})
	t.Run("race_and_duplicate_fail_closed", func(t *testing.T) {
		j := new(V1125Journal)
		if !tryBeginJournalTest(j, t0) {
			t.Fatal("begin")
		}
		bad := e
		bad.AfterMemory.Revision++
		finishJournalTest(j, bad, t0)
		if v := v1125Read(j, bad, t0); v.State != "caution" {
			t.Fatalf("%+v", v)
		}
		if !tryBeginJournalTest(j, t0.Add(time.Second)) {
			t.Fatal("second begin")
		}
		finishJournalTest(j, e, t0.Add(time.Second))
		if !tryBeginJournalTest(j, t0.Add(2*time.Second)) {
			t.Fatal("third begin")
		}
		finishJournalTest(j, e, t0.Add(2*time.Second))
		if v := v1125Read(j, e, t0.Add(2*time.Second)); v.State != "blocked" || v.Reason != "duplicate_or_out_of_order_event" {
			t.Fatalf("%+v", v)
		}
	})
	t.Run("unsafe_claims_fail_closed", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(*V1125Event)
			want   string
		}{
			{"authority", func(e *V1125Event) { e.Safety.AdaptationAuthorized = true }, "blocked"},
			{"safety", func(e *V1125Event) { e.Safety.State = "blocked" }, "blocked"},
			{"memory_overflow", func(e *V1125Event) { e.AfterMemory.RevisionExhausted = true }, "blocked"},
			{"disconnected", func(e *V1125Event) { e.Fusion.Enabled = false }, "blocked"},
			{"invalid_kind", func(e *V1125Event) { e.Kind = V102Kind("invalid_kind") }, "blocked"},
			{"guard_drift", func(e *V1125Event) { e.GuardStable = false }, "caution"},
			{"caution", func(e *V1125Event) { e.Safety.State = "caution" }, "caution"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				j := new(V1125Journal)
				x := e
				tc.mutate(&x)
				tryBeginJournalTest(j, t0)
				finishJournalTest(j, x, t0)
				v := v1125Read(j, x, t0)
				if v.State != tc.want || v.Recommendation != "none" {
					t.Fatalf("%+v", v)
				}
			})
		}
	})
	t.Run("concurrent_readers_and_coalescing", func(t *testing.T) {
		j := new(V1125Journal)
		var wg sync.WaitGroup
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); _ = tryBeginJournalTest(j, t0) }()
		}
		wg.Wait()
		finishJournalTest(j, e, t0)
		if v := v1125Read(j, e, t0); v.Coalesced != 19 || v.Evaluated != 1 {
			t.Fatalf("%+v", v)
		}
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); _ = v1125Read(j, e, t0) }()
		}
		wg.Wait()
	})
}

// V11.28 regression: an invalid event cannot lower the previously accepted
// sequence or revive an already-consumed research recommendation.
func TestV1128JournalHighWaterCannotRegress(t *testing.T) {
	t0 := time.Now()
	j := new(V1125Journal)
	e := v1125GoodEvent()
	e.AfterSurvival.Sequence, e.BeforeSurvival.Sequence = 7, 7
	step := func(event V1125Event, n int) V1125Readout {
		t.Helper()
		at := t0.Add(time.Duration(n) * time.Second)
		if !tryBeginJournalTest(j, at) {
			t.Fatalf("reservation %d rejected", n)
		}
		finishJournalTest(j, event, at)
		return v1125Read(j, event, at)
	}
	if r := step(e, 0); r.State != "shadow_review_only" {
		t.Fatalf("accepted: %+v", r)
	}
	old := e
	old.AfterSurvival.Sequence, old.BeforeSurvival.Sequence = 6, 6
	if r := step(old, 1); r.Reason != "duplicate_or_out_of_order_event" {
		t.Fatalf("old sequence: %+v", r)
	}
	if r := step(e, 2); r.Reason != "duplicate_or_out_of_order_event" || r.Recommendation != "none" {
		t.Fatalf("replay promoted: %+v", r)
	}
	newer := e
	newer.AfterSurvival.Sequence, newer.BeforeSurvival.Sequence = 8, 8
	if r := step(newer, 3); r.State != "shadow_review_only" {
		t.Fatalf("newer sequence: %+v", r)
	}
	rollback := newer
	rollback.ConfigGeneration = 1
	if r := step(rollback, 4); r.Reason != "configuration_generation_regression" {
		t.Fatalf("generation rollback: %+v", r)
	}
	reset := newer
	reset.ConfigGeneration = 3
	reset.AfterSurvival.Epoch, reset.BeforeSurvival.Epoch = 6, 6
	reset.AfterSurvival.Sequence, reset.BeforeSurvival.Sequence = 1, 1
	if r := step(reset, 5); r.State != "shadow_review_only" {
		t.Fatalf("new generation: %+v", r)
	}
	if r := step(newer, 6); r.Reason != "configuration_generation_regression" {
		t.Fatalf("old generation replay: %+v", r)
	}
	olderEpoch := reset
	olderEpoch.AfterSurvival.Epoch, olderEpoch.BeforeSurvival.Epoch = 5, 5
	olderEpoch.AfterSurvival.Sequence, olderEpoch.BeforeSurvival.Sequence = 20, 20
	if r := step(olderEpoch, 7); r.Reason != "generation_or_revision_regression" {
		t.Fatalf("epoch regression: %+v", r)
	}
	if r := step(reset, 8); r.Reason != "duplicate_or_out_of_order_event" {
		t.Fatalf("same epoch replay: %+v", r)
	}
}

func TestV1128JournalInvalidEvidenceNeverAdvances(t *testing.T) {
	t0 := time.Now()
	j := new(V1125Journal)
	e := v1125GoodEvent()
	step := func(event V1125Event, n int) V1125Readout {
		t.Helper()
		at := t0.Add(time.Duration(n) * time.Second)
		if !tryBeginJournalTest(j, at) {
			t.Fatal("begin rejected")
		}
		finishJournalTest(j, event, at)
		return v1125Read(j, event, at)
	}
	bad := e
	bad.BeforeMemory.Revision++ // non-atomic sample should not reserve its sequence
	if r := step(bad, 0); r.Reason != "non_atomic_observation_changed" {
		t.Fatalf("mismatch: %+v", r)
	}
	if r := step(e, 1); r.State != "shadow_review_only" {
		t.Fatalf("valid event dropped: %+v", r)
	}
	unsafe := e
	unsafe.AfterSurvival.Sequence, unsafe.BeforeSurvival.Sequence = 8, 8
	unsafe.Safety.AdaptationAuthorized = true
	if r := step(unsafe, 2); r.Reason != "unexpected_live_authority_or_receipt" {
		t.Fatalf("unsafe: %+v", r)
	}
	unsafe.Safety.AdaptationAuthorized = false
	if r := step(unsafe, 3); r.State != "shadow_review_only" {
		t.Fatalf("repaired unsafe event: %+v", r)
	}
	if r := step(e, 4); r.Reason != "duplicate_or_out_of_order_event" {
		t.Fatalf("old event promoted: %+v", r)
	}
}

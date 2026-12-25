// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func v94Fixture(t *testing.T) (*V93Hub, *V94Core, *time.Time) {
	t.Helper()
	hub, now := v93TestHub(t)
	f, err := NewV932Fusion(hub)
	if err != nil {
		t.Fatal(err)
	}
	brain, err := NewV94Core(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := hub.ObserveLocal(V93Socket, V93Input{Scope: hub.scope, Sequence: 1, Signal: V93SendAccepted}); err != nil {
		t.Fatal(err)
	}
	return hub, brain, now
}
func v94Gate() V75SourceGate {
	return V75SourceGate{OperatorEnabled: true, LocalInstrumentationVerified: true}
}
func v94Authority() V73Authority {
	return V73Authority{OperatorApproved: true, Enabled: true, AuthorizedPeer: true, PathVerified: true}
}
func v94Study(h *V93Hub, now time.Time, k int, p ShapingProfile, change int32) V94Study {
	id := V75EventID{}
	id[0] = byte(k)
	id[1] = byte(k >> 8)
	base := V88Outcome{OfferedBytes: 100000, DeliveredBytes: 80000, DurationMillis: 1000, P95LatencyMicros: 25000, OptionalPaddingBytes: 5000}
	trial := base
	trial.DeliveredBytes = uint32(int32(trial.DeliveredBytes) + change*100)
	return V94Study{Scope: h.scope, Event: id, ObservedAt: now, Candidate: p, TrafficClass: 2, Baseline: base, Trial: trial}
}
func TestV94ContextualStudyAndPreference(t *testing.T) {
	hub, core, now := v94Fixture(t)
	a := v94Authority()
	d, err := core.Assess(a, 2)
	if err != nil || d.Mode != "study" || d.Candidate != ShapingBalanced || d.LiveAuthority != "none" {
		t.Fatalf("%+v %v", d, err)
	}
	for i := 1; i <= 4; i++ {
		if err := core.Record(v94Gate(), a, v94Study(hub, *now, i, ShapingBalanced, 140)); err != nil {
			t.Fatal(err)
		}
		if err := core.Record(v94Gate(), a, v94Study(hub, *now, i+100, ShapingPerformance, 20)); err != nil {
			t.Fatal(err)
		}
	}
	d, err = core.Assess(a, 2)
	if err != nil || d.Mode != "prefer" || d.Candidate != ShapingBalanced || d.BalancedSamples != 4 || d.PerformanceSamples != 4 {
		t.Fatalf("%+v %v", d, err)
	}
}
func TestV94NeverPromotesUntrustedHintOrStaleEvidence(t *testing.T) {
	h, c, now := v94Fixture(t)
	a := v94Authority()
	_ = h.ObserveNetworkHint(V93Input{Scope: h.scope, Sequence: 1, Signal: V93NetworkSizeHint})
	d, _ := c.Assess(a, 2)
	if d.Context != V94LocalReporting || d.Mode != "study" {
		t.Fatal(d)
	}
	*now = now.Add(V93Freshness + time.Second)
	d, _ = c.Assess(a, 2)
	if d.Mode != "abstain" || d.Reason != "no_local_evidence" {
		t.Fatal(d)
	}
	if e := c.Record(v94Gate(), a, v94Study(h, *now, 2, ShapingBalanced, 30)); !errors.Is(e, ErrV94Rejected) {
		t.Fatal(e)
	}
}
func TestV94ReplaySurvivesOutcomeEviction(t *testing.T) {
	h, c, now := v94Fixture(t)
	for i := 1; i <= V94MaxOutcomes+20; i++ {
		if err := c.Record(v94Gate(), v94Authority(), v94Study(h, *now, i, ShapingBalanced, 30)); err != nil {
			t.Fatal(i, err)
		}
	}
	if err := c.Record(v94Gate(), v94Authority(), v94Study(h, *now, 1, ShapingBalanced, 30)); !errors.Is(err, ErrV94Rejected) {
		t.Fatal("replay accepted", err)
	}
	if len(c.rows) != V94MaxOutcomes {
		t.Fatal(len(c.rows))
	}
}
func TestV94SafetyAndRevocation(t *testing.T) {
	h, c, now := v94Fixture(t)
	if e := c.Record(v94Gate(), v94Authority(), v94Study(h, *now, 1, ShapingBalanced, 20)); e != nil {
		t.Fatal(e)
	}
	if err := h.ObserveLocal(V93Guard, V93Input{Scope: h.scope, Sequence: 1, Signal: V93SafetyTrip}); err != nil {
		t.Fatal(err)
	}
	d, _ := c.Assess(v94Authority(), 2)
	if d.Mode != "abstain" || d.Context != V94Unsafe {
		t.Fatal(d)
	}
	if e := c.Record(v94Gate(), v94Authority(), v94Study(h, *now, 2, ShapingBalanced, 20)); !errors.Is(e, ErrV94Rejected) {
		t.Fatal(e)
	}
	d, _ = c.Assess(V73Authority{}, 2)
	if d.Mode != "abstain" {
		t.Fatal(d)
	}
	c.Stop()
	d, _ = c.Assess(v94Authority(), 2)
	if d.Reason != "operator_stopped" {
		t.Fatal(d)
	}
}
func TestV94MissingAuthorityWrongScopeAndInvalidScore(t *testing.T) {
	h, c, now := v94Fixture(t)
	p := v94Study(h, *now, 1, ShapingBalanced, 30)
	p.Scope.Epoch++
	if e := c.Record(v94Gate(), v94Authority(), p); !errors.Is(e, ErrV94Rejected) {
		t.Fatal(e)
	}
	p = v94Study(h, *now, 1, ShapingBalanced, 30)
	if e := c.Record(V75SourceGate{}, v94Authority(), p); !errors.Is(e, ErrV94Rejected) {
		t.Fatal(e)
	}
	p.Trial.DeliveredBytes = p.Trial.OfferedBytes + 1
	if e := c.Record(v94Gate(), v94Authority(), p); !errors.Is(e, ErrV94Rejected) {
		t.Fatal(e)
	}
	if e := c.Record(v94Gate(), v94Authority(), v94Study(h, *now, 1, ShapingBalanced, 30)); e != nil {
		t.Fatal(e)
	}
}
func TestV94ExpiryDoesNotClearReplayPrematurely(t *testing.T) {
	h, c, now := v94Fixture(t)
	p := v94Study(h, *now, 1, ShapingBalanced, 30)
	if e := c.Record(v94Gate(), v94Authority(), p); e != nil {
		t.Fatal(e)
	}
	*now = now.Add(3 * time.Second)
	_ = h.ObserveLocal(V93Socket, V93Input{Scope: h.scope, Sequence: 2, Signal: V93SendAccepted})
	p.ObservedAt = *now
	if e := c.Record(v94Gate(), v94Authority(), p); !errors.Is(e, ErrV94Rejected) {
		t.Fatal(e)
	}
}
func TestV94ConcurrentAssessAndStop(t *testing.T) {
	_, c, _ := v94Fixture(t)
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := 0; k < 100; k++ {
				_, _ = c.Assess(v94Authority(), 2)
			}
		}()
	}
	c.Stop()
	wg.Wait()
	d, _ := c.Assess(v94Authority(), 2)
	if d.Reason != "operator_stopped" {
		t.Fatal(d)
	}
}
func FuzzV94StudyCannotInventPeerFeedback(f *testing.F) {
	f.Add(uint32(100), uint8(2))
	f.Add(uint32(0), uint8(0))
	f.Fuzz(func(t *testing.T, improvement uint32, class uint8) {
		h, c, now := v94Fixture(t)
		p := v94Study(h, *now, 1, ShapingBalanced, 0)
		p.Trial.DeliveredBytes = improvement
		p.TrafficClass = class
		_ = c.Record(v94Gate(), v94Authority(), p)
		d, _ := c.Assess(v94Authority(), 2)
		if d.Context == V94DualReporting || d.LiveAuthority != "none" {
			t.Fatal(d)
		}
	})
}

func TestV94NegativeExperimentsPreferBaseline(t *testing.T) {
	h, c, now := v94Fixture(t)
	for i := 1; i <= 4; i++ {
		if e := c.Record(v94Gate(), v94Authority(), v94Study(h, *now, i, ShapingBalanced, -100)); e != nil {
			t.Fatal(e)
		}
		if e := c.Record(v94Gate(), v94Authority(), v94Study(h, *now, i+100, ShapingPerformance, -50)); e != nil {
			t.Fatal(e)
		}
	}
	d, e := c.Assess(v94Authority(), 2)
	if e != nil || d.Mode != "baseline" {
		t.Fatalf("%+v %v", d, e)
	}
}

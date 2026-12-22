// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
	"time"
)

func v941Fixture(t *testing.T) (*V93Hub, *V94Core, *V941Explorer, *time.Time) {
	t.Helper()
	h, c, clock := v94Fixture(t)
	planner, err := NewV941Explorer(c)
	if err != nil {
		t.Fatal(err)
	}
	return h, c, planner, clock
}
func TestV941InitialExplorationAndScarceEvidence(t *testing.T) {
	h, c, p, now := v941Fixture(t)
	a := v94Authority()
	first, err := p.NextStudy(a, 2)
	if err != nil || first.Mode != "explore" || first.Candidate != ShapingBalanced || first.LiveAuthority != "none" {
		t.Fatalf("%+v %v", first, err)
	}
	for i := 1; i <= 4; i++ {
		if e := c.Record(v94Gate(), a, v94Study(h, *now, i, ShapingBalanced, 40)); e != nil {
			t.Fatal(e)
		}
	}
	second, err := p.NextStudy(a, 2)
	if err != nil || second.Candidate != ShapingPerformance || second.PerformanceSamples != 0 {
		t.Fatalf("%+v %v", second, err)
	}
}
func TestV941EvidenceAdaptiveChoice(t *testing.T) {
	h, c, p, now := v941Fixture(t)
	// Similar outcomes favor sampling the less-observed strategy.
	for i := 1; i <= 24; i++ {
		if e := c.Record(v94Gate(), v94Authority(), v94Study(h, *now, i, ShapingBalanced, 40)); e != nil {
			t.Fatal(e)
		}
	}
	for i := 1; i <= 4; i++ {
		if e := c.Record(v94Gate(), v94Authority(), v94Study(h, *now, 100+i, ShapingPerformance, 40)); e != nil {
			t.Fatal(e)
		}
	}
	d, e := p.NextStudy(v94Authority(), 2)
	if e != nil || d.Candidate != ShapingPerformance || d.Mode != "explore" {
		t.Fatalf("%+v %v", d, e)
	}
}
func TestV941PromisingOutcomeReplication(t *testing.T) {
	h, c, p, now := v941Fixture(t)
	for i := 1; i <= 6; i++ {
		if e := c.Record(v94Gate(), v94Authority(), v94Study(h, *now, i, ShapingBalanced, 140)); e != nil {
			t.Fatal(e)
		}
		if e := c.Record(v94Gate(), v94Authority(), v94Study(h, *now, 100+i, ShapingPerformance, 20)); e != nil {
			t.Fatal(e)
		}
	}
	d, e := p.NextStudy(v94Authority(), 2)
	if e != nil || d.Mode != "replicate" || d.Candidate != ShapingBalanced {
		t.Fatalf("%+v %v", d, e)
	}
}
func TestV941InvalidEvidenceAndNoLiveAuthority(t *testing.T) {
	_, c, p, clock := v941Fixture(t)
	if _, err := NewV941Explorer(nil); err == nil {
		t.Fatal("accepted nil")
	}
	invalid, e := p.NextStudy(V73Authority{}, 2)
	if e != nil || invalid.Mode != "abstain" {
		t.Fatalf("%+v %v", invalid, e)
	}
	if _, e := p.NextStudy(v94Authority(), 0); e == nil {
		t.Fatal("accepted invalid class")
	}
	*clock = clock.Add(V93Freshness + time.Second)
	stale, e := p.NextStudy(v94Authority(), 2)
	if e != nil || stale.Mode != "abstain" || stale.LiveAuthority != "none" {
		t.Fatalf("%+v %v", stale, e)
	}
	c.Stop()
	stopped, e := p.NextStudy(v94Authority(), 2)
	if e != nil || stopped.Mode != "abstain" {
		t.Fatalf("%+v %v", stopped, e)
	}
}
func TestV941ConcurrentStopAndPlanning(t *testing.T) {
	_, c, p, _ := v941Fixture(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				d, _ := p.NextStudy(v94Authority(), 2)
				if d.LiveAuthority != "none" {
					t.Errorf("unauthorized: %+v", d)
				}
			}
		}()
	}
	c.Stop()
	wg.Wait()
	d, e := p.NextStudy(v94Authority(), 2)
	if e != nil || d.Mode != "abstain" {
		t.Fatalf("%+v %v", d, e)
	}
}
func TestV941GuardFaultAbstains(t *testing.T) {
	h, _, p, _ := v941Fixture(t)
	if e := h.ObserveLocal(V93Guard, V93Input{Scope: h.scope, Sequence: 1, Signal: V93SafetyTrip}); e != nil {
		t.Fatal(e)
	}
	d, e := p.NextStudy(v94Authority(), 2)
	if e != nil || d.Mode != "abstain" {
		t.Fatalf("%+v %v", d, e)
	}
}

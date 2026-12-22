// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
	"time"
)

func TestV1004RejectSharedUpstreamStudy(t *testing.T) {
	now := time.Unix(1804000000, 0)
	var net V75NetworkID
	net[0] = 81
	scope := V93Scope{Network: net, Epoch: 81}
	hub, err := newV93Hub(scope, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	fusion, _ := NewV932Fusion(hub)
	trial, _ := NewV89SurvivalTrial(net, scope.Epoch)
	planner1, _ := NewV98Planner(fusion, trial, nil)
	planner2, _ := NewV98Planner(fusion, trial, nil)
	ev1, _ := NewV99Evaluator(scope)
	ev2, _ := NewV99Evaluator(scope)
	c1, err := NewV100Coordinator(planner1, ev1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewV100Coordinator(planner2, ev2); err == nil {
		t.Fatal("a second coordinator adopted the SAME ledger and trial, allowing duplicate study accounting")
	}
	if err := hub.ObserveLocal(V93Socket, V93Input{Scope: scope, Sequence: 1, Signal: V93SendAccepted}); err != nil {
		t.Fatal(err)
	}
	if _, err := c1.Step(v94Authority(), V100Input{Sequence: 1, At: now, Class: 2, Origin: V99Synthetic, Condition: V99Unknown}); err != nil {
		t.Fatal(err)
	}
}

func TestV1004RejectSameHubWithDifferentTrials(t *testing.T) {
	var net V75NetworkID
	net[0] = 82
	scope := V93Scope{Network: net, Epoch: 82}
	hub, _ := NewV93Hub(scope)
	f, _ := NewV932Fusion(hub)
	t1, _ := NewV89SurvivalTrial(net, scope.Epoch)
	t2, _ := NewV89SurvivalTrial(net, scope.Epoch)
	p1, _ := NewV98Planner(f, t1, nil)
	p2, _ := NewV98Planner(f, t2, nil)
	e1, _ := NewV99Evaluator(scope)
	e2, _ := NewV99Evaluator(scope)
	if _, err := NewV100Coordinator(p1, e1); err != nil {
		t.Fatal(err)
	}
	if _, err := NewV100Coordinator(p2, e2); err == nil {
		t.Fatal("shared observation hub accepted with another trial")
	}
}

func TestV1004RejectSameTrialWithDifferentHubs(t *testing.T) {
	var net V75NetworkID
	net[0] = 83
	scope := V93Scope{Network: net, Epoch: 83}
	h1, _ := NewV93Hub(scope)
	h2, _ := NewV93Hub(scope)
	f1, _ := NewV932Fusion(h1)
	f2, _ := NewV932Fusion(h2)
	trial, _ := NewV89SurvivalTrial(net, scope.Epoch)
	p1, _ := NewV98Planner(f1, trial, nil)
	p2, _ := NewV98Planner(f2, trial, nil)
	e1, _ := NewV99Evaluator(scope)
	e2, _ := NewV99Evaluator(scope)
	if _, err := NewV100Coordinator(p1, e1); err != nil {
		t.Fatal(err)
	}
	if _, err := NewV100Coordinator(p2, e2); err == nil {
		t.Fatal("shared survival trial accepted with another hub")
	}
}

func TestV1004DistinctResearchSourcesRemainIndependent(t *testing.T) {
	var net V75NetworkID
	net[0] = 84
	scope := V93Scope{Network: net, Epoch: 84}
	makeNew := func() (*V100Coordinator, error) {
		h, _ := NewV93Hub(scope)
		f, _ := NewV932Fusion(h)
		tr, _ := NewV89SurvivalTrial(net, scope.Epoch)
		p, _ := NewV98Planner(f, tr, nil)
		e, _ := NewV99Evaluator(scope)
		return NewV100Coordinator(p, e)
	}
	a, e := makeNew()
	if e != nil {
		t.Fatal(e)
	}
	b, e := makeNew()
	if e != nil {
		t.Fatal(e)
	}
	a.Stop()
	b.Stop()
}

// Constructors with distinct child objects must still contend for one upstream
// research source under concurrent acquisition.
func TestV1004ConcurrentUpstreamClaimsAreExclusive(t *testing.T) {
	var net V75NetworkID
	net[0] = 85
	scope := V93Scope{Network: net, Epoch: 85}
	hub, _ := NewV93Hub(scope)
	f, _ := NewV932Fusion(hub)
	trial, _ := NewV89SurvivalTrial(net, scope.Epoch)
	const contenders = 32
	var wg sync.WaitGroup
	admitted := make(chan *V100Coordinator, contenders)
	for n := 0; n < contenders; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, _ := NewV98Planner(f, trial, nil)
			e, _ := NewV99Evaluator(scope)
			c, err := NewV100Coordinator(p, e)
			if err == nil {
				admitted <- c
			}
		}()
	}
	wg.Wait()
	close(admitted)
	count := 0
	for c := range admitted {
		count++
		c.Stop()
	}
	if count != 1 {
		t.Fatalf("wanted exactly 1 upstream owner, got %d", count)
	}
}

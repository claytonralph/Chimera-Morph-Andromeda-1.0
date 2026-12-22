// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func v95Fixture(t *testing.T) (*V93Hub, *V95Evolver, *time.Time) {
	t.Helper()
	h, c, now := v94Fixture(t)
	p, err := NewV941Explorer(c)
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewV95Evolver(p)
	if err != nil {
		t.Fatal(err)
	}
	return h, e, now
}

func TestV95GenomeBoundsAndMutation(t *testing.T) {
	base := V95Genome{Profile: ShapingBalanced, PaddingBudgetPercent: 12, StudyWindowSeconds: 15, RecoveryRetryBudget: 3}
	if !base.Valid() {
		t.Fatal("good seed rejected")
	}
	for i := uint64(0); i < 100000; i++ {
		g := v95Mutate(base, i)
		if !g.Valid() || g.Profile != ShapingBalanced {
			t.Fatalf("bad mutation %d: %+v", i, g)
		}
		if g != v95Mutate(base, i) {
			t.Fatal("non-deterministic mutation")
		}
	}
	for _, bad := range []V95Genome{
		{Profile: ShapingBalanced, PaddingBudgetPercent: 26, StudyWindowSeconds: 15, RecoveryRetryBudget: 3},
		{Profile: ShapingBalanced, PaddingBudgetPercent: 12, StudyWindowSeconds: 0, RecoveryRetryBudget: 3},
		{Profile: ShapingBalanced, PaddingBudgetPercent: 12, StudyWindowSeconds: 15, RecoveryRetryBudget: 7},
		{Profile: ShapingProfile(255), PaddingBudgetPercent: 12, StudyWindowSeconds: 15, RecoveryRetryBudget: 3},
	} {
		if bad.Valid() {
			t.Fatalf("invalid accepted %+v", bad)
		}
	}
}

func TestV95IssuedProposalsHaveNoLiveAuthority(t *testing.T) {
	h, e, now := v95Fixture(t)
	p, err := e.Propose(v94Authority(), 2)
	if err != nil || p.ID != 1 || p.Context != V94LocalReporting || p.Scope != h.scope ||
		p.Genome.Profile != ShapingBalanced || !p.Genome.Valid() || p.LiveAuthority != "none" {
		t.Fatalf("%+v %v", p, err)
	}
	study := v94Study(h, *now, 17, p.Genome.Profile, 40)
	if err := e.Record(p.ID, v94Gate(), v94Authority(), study); err != nil {
		t.Fatal(err)
	}
	if err := e.Record(p.ID, v94Gate(), v94Authority(), study); !errors.Is(err, ErrV95Rejected) {
		t.Fatal("replay accepted", err)
	}
	hist := e.History()
	if len(hist) != 1 || hist[0].Proposal.ID != p.ID || hist[0].Advantage <= 0 {
		t.Fatalf("bad history %+v", hist)
	}
	hist[0].Advantage = -99999
	if e.History()[0].Advantage < 0 {
		t.Fatal("caller modified history")
	}
}

func TestV95RejectsForgedScopeWrongProfileAndUnverifiedStudy(t *testing.T) {
	h, e, now := v95Fixture(t)
	p, err := e.Propose(v94Authority(), 2)
	if err != nil {
		t.Fatal(err)
	}
	s := v94Study(h, *now, 19, p.Genome.Profile, 10)
	s.Scope.Epoch++
	if err := e.Record(p.ID, v94Gate(), v94Authority(), s); err == nil {
		t.Fatal("wrong scope accepted")
	}
	s = v94Study(h, *now, 19, ShapingPerformance, 10)
	if err := e.Record(p.ID, v94Gate(), v94Authority(), s); err == nil {
		t.Fatal("wrong profile accepted")
	}
	s = v94Study(h, *now, 19, p.Genome.Profile, 10)
	if err := e.Record(p.ID, V75SourceGate{}, v94Authority(), s); err == nil {
		t.Fatal("unauthenticated local test accepted")
	}
	if err := e.Record(p.ID, v94Gate(), V73Authority{}, s); err == nil {
		t.Fatal("no authority")
	}
	if len(e.History()) != 0 {
		t.Fatal("failed records contaminated history")
	}
	if err := e.Record(p.ID, v94Gate(), v94Authority(), s); err != nil {
		t.Fatal("valid retry failed", err)
	}
}

func TestV95PendingBoundExpiryAndEvidenceStaleness(t *testing.T) {
	h, e, now := v95Fixture(t)
	for i := 0; i < V95MaxOutstanding; i++ {
		if _, err := e.Propose(v94Authority(), 2); err != nil {
			t.Fatalf("proposal %d: %v", i, err)
		}
	}
	if _, err := e.Propose(v94Authority(), 2); err == nil {
		t.Fatal("overfilled outstanding capacity")
	}
	*now = now.Add(V95ProposalTTL + time.Second)
	if err := h.ObserveLocal(V93Socket, V93Input{Scope: h.scope, Sequence: 2, Signal: V93SendAccepted}); err != nil {
		t.Fatal(err)
	}
	if err := e.Record(1, v94Gate(), v94Authority(), v94Study(h, *now, 24, ShapingBalanced, 20)); err == nil {
		t.Fatal("accepted expired proposal")
	}
	if _, err := e.Propose(v94Authority(), 2); err != nil {
		t.Fatal("expired pending failed to free capacity", err)
	}
	*now = now.Add(V93Freshness + time.Second)
	if _, err := e.Propose(v94Authority(), 2); err == nil {
		t.Fatal("used stale local observations")
	}
}

func TestV95UnsafeContextAuthorityAndStop(t *testing.T) {
	h, e, _ := v95Fixture(t)
	if _, err := e.Propose(V73Authority{}, 2); err == nil {
		t.Fatal("unauthorized planning")
	}
	if _, err := e.Propose(v94Authority(), 0); err == nil {
		t.Fatal("invalid class")
	}
	if err := h.ObserveLocal(V93Guard, V93Input{Scope: h.scope, Sequence: 1, Signal: V93SafetyTrip}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Propose(v94Authority(), 2); err == nil {
		t.Fatal("guard ignored")
	}
	e.Stop()
	if _, err := e.Propose(v94Authority(), 2); err == nil {
		t.Fatal("proposed after stop")
	}
	if err := e.Record(1, v94Gate(), v94Authority(), V94Study{}); err == nil {
		t.Fatal("recorded after stop")
	}
	if len(e.History()) != 0 {
		t.Fatal("retained history after stop")
	}
}

func TestV95RequireTwoPositiveExperimentsBeforeSeedSelection(t *testing.T) {
	_, e, now := v95Fixture(t)
	g := V95Genome{Profile: ShapingBalanced, PaddingBudgetPercent: 23, StudyWindowSeconds: 22, RecoveryRetryBudget: 5}
	p := V95Proposal{Context: V94LocalReporting, TrafficClass: 2, Genome: g}
	e.history = append(e.history, V95Result{Proposal: p, ObservedAt: *now, Advantage: 200})
	if got := e.seed(V94LocalReporting, 2, ShapingBalanced); got == g {
		t.Fatal("trusted one outcome")
	}
	e.history = append(e.history, V95Result{Proposal: p, ObservedAt: *now, Advantage: 180})
	if got := e.seed(V94LocalReporting, 2, ShapingBalanced); got != g {
		t.Fatalf("did not use replicated seed: %+v", got)
	}
	if got := e.seed(V94DualReporting, 2, ShapingBalanced); got == g {
		t.Fatal("cross-context contamination")
	}
	if got := e.seed(V94LocalReporting, 1, ShapingBalanced); got == g {
		t.Fatal("cross-class contamination")
	}
	e.history[1].Advantage = -500
	if got := e.seed(V94LocalReporting, 2, ShapingBalanced); got == g {
		t.Fatal("retained negative seed")
	}
}

func TestV95ConcurrentPlanningAndStop(t *testing.T) {
	_, e, _ := v95Fixture(t)
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				p, _ := e.Propose(v94Authority(), 2)
				if p.ID != 0 && (p.LiveAuthority != "none" || !p.Genome.Valid()) {
					t.Errorf("unsafe proposal %+v", p)
				}
				_ = e.History()
			}
		}()
	}
	e.Stop()
	wg.Wait()
	if _, err := e.Propose(v94Authority(), 2); err == nil {
		t.Fatal("stop lost race")
	}
}

func FuzzV95MutationAlwaysBounded(f *testing.F) {
	f.Add(uint64(0), uint8(0), uint8(5), uint8(1))
	f.Add(uint64(999), uint8(25), uint8(30), uint8(6))
	f.Fuzz(func(t *testing.T, step uint64, pad, window, retry uint8) {
		if pad > 25 || window < 5 || window > 30 || retry < 1 || retry > 6 {
			return
		}
		g := V95Genome{Profile: ShapingPerformance, PaddingBudgetPercent: pad, StudyWindowSeconds: window, RecoveryRetryBudget: retry}
		if !v95Mutate(g, step).Valid() {
			t.Fatal("mutation broke bounds")
		}
	})
}

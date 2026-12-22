// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func v97Fixture(t *testing.T) (*V93Hub, *V97Coordinator, *time.Time) {
	t.Helper()
	h, e, now := v95Fixture(t)
	m, err := NewV96Memory(e.scope.Network)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewV97Coordinator(e, m)
	if err != nil {
		t.Fatal(err)
	}
	return h, c, now
}
func v97Scenario() []V97SyntheticSample {
	return []V97SyntheticSample{{500, 80, 60, 35}, {550, 100, 90, 40}, {560, 80, 70, 55}}
}

func TestV97SimulatedScoresNeverBecomeTrustedMemory(t *testing.T) {
	_, c, now := v97Fixture(t)
	p, err := c.Next(v94Authority(), 2)
	if err != nil || !p.Proposal.Genome.Valid() || p.LiveAuthority != "none" {
		t.Fatalf("plan %+v %v", p, err)
	}
	result, err := c.Simulate(p, v97Scenario(), v94Authority(), *now)
	if err != nil || result.EvidenceKind != "synthetic_model_only" || result.LiveAuthority != "none" || result.Samples != 3 {
		t.Fatalf("result %+v %v", result, err)
	}
	if again, err := c.Simulate(p, v97Scenario(), v94Authority(), *now); !errors.Is(err, ErrV97Rejected) || again.ExperimentID != 0 {
		t.Fatal("simulated twice", again, err)
	}
	if len(c.memory.Snapshot(*now)) != 0 || len(c.evolver.History()) != 0 {
		t.Fatal("synthetic study admitted into trusted memory")
	}
	out := c.Journal()
	out[0].Delta = 999
	if c.Journal()[0].Delta == 999 {
		t.Fatal("journal snapshot not detached")
	}
}
func TestV97VerifiedGateAndContextMemoryCapture(t *testing.T) {
	h, c, now := v97Fixture(t)
	p, err := c.Next(v94Authority(), 2)
	if err != nil {
		t.Fatal(err)
	}
	study := v94Study(h, *now, 219, p.Proposal.Genome.Profile, 60)
	if _, err = c.AdmitVerified(p.Proposal.ID, V75SourceGate{}, v94Authority(), study, *now); !errors.Is(err, ErrV97Rejected) {
		t.Fatal("unverified accepted", err)
	}
	if len(c.memory.Snapshot(*now)) != 0 {
		t.Fatal("unverified persisted")
	}
	if _, err = c.AdmitVerified(p.Proposal.ID, v94Gate(), V73Authority{}, study, *now); !errors.Is(err, ErrV97Rejected) {
		t.Fatal("unauthorized accepted", err)
	}
	got, err := c.AdmitVerified(p.Proposal.ID, v94Gate(), v94Authority(), study, *now)
	if err != nil || got != 1 {
		t.Fatalf("trusted capture %d %v", got, err)
	}
	if len(c.memory.Snapshot(*now)) != 1 {
		t.Fatal("verified study not saved")
	}
	if _, err := c.AdmitVerified(p.Proposal.ID, v94Gate(), v94Authority(), study, *now); !errors.Is(err, ErrV97Rejected) {
		t.Fatal("trusted replay", err)
	}
}
func TestV97PriorMemoryGuidesComparatorButNotAuthority(t *testing.T) {
	_, c, now := v97Fixture(t)
	genome := V95Genome{Profile: ShapingBalanced, PaddingBudgetPercent: 22, StudyWindowSeconds: 20, RecoveryRetryBudget: 2}
	for _, id := range []uint64{200, 201} {
		proposal := V95Proposal{ID: id, Scope: c.evolver.scope, Context: V94LocalReporting, TrafficClass: 2, Genome: genome, LiveAuthority: "none"}
		c.evolver.history = append(c.evolver.history, V95Result{Proposal: proposal, ObservedAt: *now, Advantage: 150})
	}
	if n, err := c.memory.Capture(c.evolver, *now); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	p, err := c.Next(v94Authority(), 2)
	if err != nil || !p.HasReference || p.Reference != genome || p.MemorySamples != 2 {
		t.Fatalf("historical comparator %+v %v", p, err)
	}
	if p.Proposal.Genome.Profile != genome.Profile || p.Proposal.LiveAuthority != "none" {
		t.Fatal("memory gained live authority")
	}
	if len(c.memory.Snapshot(*now)) != 2 {
		t.Fatal("memory unexpectedly changed")
	}
}
func TestV97RejectsTamperBadWorkloadStaleAndNoAuthority(t *testing.T) {
	h, c, now := v97Fixture(t)
	if _, err := c.Next(V73Authority{}, 2); err == nil {
		t.Fatal("unauthorized plan")
	}
	p, err := c.Next(v94Authority(), 2)
	if err != nil {
		t.Fatal(err)
	}
	mutated := p
	mutated.Proposal.Genome.PaddingBudgetPercent++
	if _, err = c.Simulate(mutated, v97Scenario(), v94Authority(), *now); err == nil {
		t.Fatal("modified genome accepted")
	}
	if _, err = c.Simulate(p, []V97SyntheticSample{{BaselineScore: 1}}, v94Authority(), *now); err == nil {
		t.Fatal("short run accepted")
	}
	if _, err = c.Simulate(p, []V97SyntheticSample{{BaselineScore: 1001}, {}}, v94Authority(), *now); err == nil {
		t.Fatal("bad sample accepted")
	}
	if _, err = c.Simulate(p, v97Scenario(), V73Authority{}, *now); err == nil {
		t.Fatal("revoked authority accepted")
	}
	if _, err = c.Simulate(p, v97Scenario(), v94Authority(), now.Add(V95ProposalTTL)); err == nil {
		t.Fatal("expired simulation accepted")
	}
	study := v94Study(h, *now, 240, p.Proposal.Genome.Profile, 40)
	if _, err = c.AdmitVerified(p.Proposal.ID, v94Gate(), v94Authority(), study, now.Add(6*time.Second)); err == nil {
		t.Fatal("stale admission accepted")
	}
	if _, err = c.Simulate(p, v97Scenario(), v94Authority(), *now); err != nil {
		t.Fatal("recovery denied", err)
	}
}
func TestV97StopConcurrentQueries(t *testing.T) {
	_, c, now := v97Fixture(t)
	p, err := c.Next(v94Authority(), 2)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				_, _ = c.Simulate(p, v97Scenario(), v94Authority(), *now)
				_ = c.Journal()
			}
		}()
	}
	c.Stop()
	wg.Wait()
	if len(c.Journal()) != 0 {
		t.Fatal("memory survived stop")
	}
	if _, err := c.Next(v94Authority(), 2); err == nil {
		t.Fatal("plan after stop")
	}
	if _, err := c.Simulate(p, v97Scenario(), v94Authority(), *now); err == nil {
		t.Fatal("simulation after stop")
	}
}

func FuzzV97SyntheticRejectsInvalid(f *testing.F) {
	f.Add(int32(-1), int32(0), int32(100))
	f.Add(int32(1001), int32(1), int32(1))
	f.Add(int32(300), int32(50), int32(50))
	f.Fuzz(func(t *testing.T, b, p, r int32) {
		samples := []V97SyntheticSample{{b, p, r, 0}, {b, p, r, 0}}
		valid := b >= 0 && b <= 1000 && p >= 0 && p <= 1000 && r >= 0 && r <= 1000
		if v97ValidSamples(samples) != valid {
			t.Fatal("sample validity inconsistency")
		}
	})
}

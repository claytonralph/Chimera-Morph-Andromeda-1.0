// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestV1132DetachedOriginalSurvivalPipeline(t *testing.T) {
	r, err := NewV1132SurvivalResearch(14)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	before := r.Snapshot()
	if !before.Initialized || before.SyntheticComparisons != 0 || before.VerifiedOutcomes || before.LiveAuthority != "none" {
		t.Fatalf("bad initial state %+v", before)
	}
	if err := r.ObserveSyntheticOffline(1, V93SendAccepted); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	got, err := r.EvaluateSyntheticOffline(v94Authority(), 1, 2, V99Unknown, now)
	if err != nil {
		t.Fatal(err)
	}
	if got.LiveAuthority != "none" || got.OutcomesVerified || got.Input.Origin != V99Synthetic {
		t.Fatalf("unverified result promoted: %+v", got)
	}
	after := r.Snapshot()
	if after.SyntheticComparisons != 1 {
		t.Fatalf("original V99 result not recorded: %+v", after)
	}
	if _, err = r.EvaluateSyntheticOffline(v94Authority(), 1, 2, V99Unknown, now.Add(time.Second)); !errors.Is(err, ErrV100Rejected) {
		t.Fatalf("replay accepted: %v", err)
	}
	if _, err = r.EvaluateSyntheticOffline(v94Authority(), 2, 2, V99Unknown, now.Add(time.Second)); !errors.Is(err, ErrV100Rejected) {
		t.Fatalf("polling fabricated evidence: %v", err)
	}
	if r.Snapshot().SyntheticComparisons != 1 {
		t.Fatal("replay mutated state")
	}
}

func TestV1132EpochIsolationAndLiveResearchReadout(t *testing.T) {
	s, err := NewV1010RuntimeSensor()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Configure(true); err != nil {
		t.Fatal(err)
	}
	a := s.GenomeResearchSnapshot()
	if !a.SurvivalPlannerInitialized || !a.SurvivalCoordinatorInitialized || a.SurvivalSyntheticComparisons != 0 || a.SurvivalState != "offline_study_ready" {
		t.Fatalf("unconnected originals: %+v", a)
	}
	if err = s.Configure(false); err != nil {
		t.Fatal(err)
	}
	if err = s.Configure(true); err != nil {
		t.Fatal(err)
	}
	b := s.GenomeResearchSnapshot()
	if !b.SurvivalPlannerInitialized || b.SurvivalSyntheticComparisons != 0 || b.VerifiedMemoryRecords != 0 {
		t.Fatalf("epoch leaked %+v", b)
	}
}

func TestV1132ConcurrentStopAndSnapshots(t *testing.T) {
	r, err := NewV1132SurvivalResearch(18)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 60; j++ {
				_ = r.Snapshot()
			}
		}()
	}
	r.Stop()
	wg.Wait()
	if r.Snapshot().Initialized {
		t.Fatal("stopped workspace remained available")
	}
	if err := r.ObserveSyntheticOffline(1, V93SendAccepted); !errors.Is(err, ErrV100Rejected) {
		t.Fatalf("stopped recorder accepted: %v", err)
	}
}

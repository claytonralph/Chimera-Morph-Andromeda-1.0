// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func v1131Fixture(t *testing.T) (*V93Hub, *V1130GenomeResearch, time.Time) {
	t.Helper()
	hub, now := v93TestHub(t)
	runner, err := NewV1130GenomeResearch(hub)
	if err != nil {
		t.Fatal(err)
	}
	if err := hub.ObserveLocal(V93Socket, V93Input{Scope: hub.scope, Sequence: 1, Signal: V93SendAccepted}); err != nil {
		t.Fatal(err)
	}
	return hub, runner, *now
}
func TestV1131OriginalCoordinatorGenomeMemoryCycle(t *testing.T) {
	hub, r, now := v1131Fixture(t)
	defer r.Stop()
	live := r.ReviewLive()
	if !live.Initialized || !live.CoordinatorInitialized || !live.MemoryInitialized || live.Proposals != 0 || live.VerifiedMemoryRecords != 0 || live.SyntheticStudies != 0 || live.LiveAuthority != "none" {
		t.Fatalf("unexpected live state %+v", live)
	}
	if _, err := r.PlanOffline(V73Authority{}, 2); !errors.Is(err, ErrV97Rejected) {
		t.Fatalf("unauthorized accepted: %v", err)
	}
	out, err := r.RunSyntheticOffline(v94Authority(), 2, v97Scenario(), now)
	if err != nil || out.Experiment.Proposal.ID != 1 || out.Simulation.ExperimentID != 1 || out.Simulation.EvidenceKind != "synthetic_model_only" || out.JournalEntries != 1 || out.MemoryRecords != 0 || out.LiveAuthority != "none" {
		t.Fatalf("real experiment chain %+v %v", out, err)
	}
	if len(r.VerifiedMemorySnapshot(now)) != 0 || len(r.ExperimentJournal()) != 1 {
		t.Fatal("synthetic result promoted to trusted evidence")
	}
	study := v94Study(hub, now, 301, out.Experiment.Proposal.Genome.Profile, 60)
	if _, err := r.AdmitVerifiedOffline(out.Experiment.Proposal.ID, V75SourceGate{}, v94Authority(), study, now); !errors.Is(err, ErrV97Rejected) {
		t.Fatalf("unverified study admitted: %v", err)
	}
	added, err := r.AdmitVerifiedOffline(out.Experiment.Proposal.ID, v94Gate(), v94Authority(), study, now)
	if err != nil || added != 1 || len(r.VerifiedMemorySnapshot(now)) != 1 {
		t.Fatalf("verified study missing %d %v", added, err)
	}
	if _, err := r.AdmitVerifiedOffline(out.Experiment.Proposal.ID, v94Gate(), v94Authority(), study, now); !errors.Is(err, ErrV97Rejected) {
		t.Fatalf("duplicate study accepted: %v", err)
	}
	live = r.ReviewLive()
	if live.VerifiedMemoryRecords != 1 || live.SyntheticStudies != 1 || live.LiveAuthority != "none" {
		t.Fatalf("readout mismatch %+v", live)
	}
}
func TestV1131RejectsStaleAndRevokedExperiment(t *testing.T) {
	_, r, now := v1131Fixture(t)
	defer r.Stop()
	p, err := r.PlanOffline(v94Authority(), 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.SimulateOffline(p, v97Scenario(), V73Authority{}, now); !errors.Is(err, ErrV97Rejected) {
		t.Fatal("revoked allowed", err)
	}
	if _, err = r.SimulateOffline(p, v97Scenario(), v94Authority(), now.Add(V95ProposalTTL)); !errors.Is(err, ErrV97Rejected) {
		t.Fatal("expired allowed", err)
	}
	if len(r.ExperimentJournal()) != 0 {
		t.Fatal("invalid study recorded")
	}
}
func TestV1131StopResetAndConcurrentReadout(t *testing.T) {
	_, r, now := v1131Fixture(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				_ = r.ReviewLive()
				_ = r.VerifiedMemorySnapshot(now)
				_ = r.ExperimentJournal()
			}
		}()
	}
	r.Stop()
	wg.Wait()
	if _, err := r.PlanOffline(v94Authority(), 2); !errors.Is(err, ErrV97Rejected) {
		t.Fatalf("stopped coordinator accepted: %v", err)
	}
	sensor, _ := NewV1010RuntimeSensor()
	_ = sensor.Configure(true)
	sensor.ObserveValidatedReceiveBatch(2)
	if !sensor.GenomeResearchSnapshot().CoordinatorInitialized {
		t.Fatal("observer coordinator not connected")
	}
	_ = sensor.Configure(false)
	_ = sensor.Configure(true)
	fresh := sensor.GenomeResearchSnapshot()
	if !fresh.CoordinatorInitialized || fresh.SyntheticStudies != 0 || fresh.VerifiedMemoryRecords != 0 {
		t.Fatalf("epoch leaked %+v", fresh)
	}
}

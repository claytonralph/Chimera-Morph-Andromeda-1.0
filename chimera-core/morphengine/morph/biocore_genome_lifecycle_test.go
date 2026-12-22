// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
	"time"
)

func TestV1130OriginalEvolverRunsWithVerifiedOfflineEvidence(t *testing.T) {
	var net V75NetworkID
	net[0] = 1
	h, err := NewV93Hub(V93Scope{Network: net, Epoch: 7})
	if err != nil {
		t.Fatal(err)
	}
	runner, err := NewV1130GenomeResearch(h)
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Stop()
	if err := h.ObserveLocal(V93Socket, V93Input{Scope: V93Scope{Network: net, Epoch: 7}, Sequence: 1, Signal: V93SendAccepted}); err != nil {
		t.Fatal(err)
	}
	status := runner.ReviewLive()
	if !status.Initialized || status.LiveAuthority != "none" || status.Proposals != 0 || status.State != "abstain" {
		t.Fatalf("unexpected live result %+v", status)
	}
	if _, err := runner.ProposeVerifiedOffline(V73Authority{}, 2); err == nil {
		t.Fatal("missing authority should fail")
	}
	a := V73Authority{OperatorApproved: true, AuthorizedPeer: true, Enabled: true, PathVerified: true}
	p, err := runner.ProposeVerifiedOffline(a, 2)
	if err != nil || p.ID != 1 || !p.Genome.Valid() || p.LiveAuthority != "none" {
		t.Fatalf("original V95 did not execute %+v %v", p, err)
	}
	if runner.ReviewLive().Proposals != 0 {
		t.Fatal("live view promoted offline proposal")
	}
}

func TestV1130ObserverLifecycleAndEpochIsolation(t *testing.T) {
	s, err := NewV1010RuntimeSensor()
	if err != nil {
		t.Fatal(err)
	}
	if r := s.GenomeResearchSnapshot(); r.Initialized {
		t.Fatal("disabled initialized")
	}
	if err := s.Configure(true); err != nil {
		t.Fatal(err)
	}
	s.ObserveValidatedReceiveBatch(3)
	first := s.GenomeResearchSnapshot()
	if !first.Initialized || first.Observed != 1 || first.Proposals != 0 || first.LiveAuthority != "none" {
		t.Fatalf("bad first view %+v", first)
	}
	if err := s.Configure(false); err != nil {
		t.Fatal(err)
	}
	if s.GenomeResearchSnapshot().Initialized {
		t.Fatal("old research leaked after disable")
	}
	if err := s.Configure(true); err != nil {
		t.Fatal(err)
	}
	next := s.GenomeResearchSnapshot()
	if !next.Initialized || next.Observed != 0 || next.Proposals != 0 {
		t.Fatalf("old evidence reappeared %+v", next)
	}
}

func TestV1130ConcurrentObserverResetsAndReviews(t *testing.T) {
	s, err := NewV1010RuntimeSensor()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Configure(true); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 80; j++ {
				if id%2 == 0 {
					s.ObserveValidatedReceiveBatch(1)
				} else {
					_ = s.Configure(false)
					_ = s.Configure(true)
				}
				r := s.GenomeResearchSnapshot()
				if r.LiveAuthority != "none" || r.Proposals != 0 {
					t.Errorf("unsafe readout %+v", r)
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestV1130StoppedEvolverDeniesFutureWork(t *testing.T) {
	var network V75NetworkID
	network[0] = 3
	h, _ := NewV93Hub(V93Scope{Network: network, Epoch: 2})
	r, err := NewV1130GenomeResearch(h)
	if err != nil {
		t.Fatal(err)
	}
	r.Stop()
	a := V73Authority{OperatorApproved: true, AuthorizedPeer: true, Enabled: true, PathVerified: true}
	if _, err := r.ProposeVerifiedOffline(a, 2); err == nil {
		t.Fatal("proposed after stop")
	}
	_ = time.Second // harmless imported clock sentinel for future reproducibility probes
}

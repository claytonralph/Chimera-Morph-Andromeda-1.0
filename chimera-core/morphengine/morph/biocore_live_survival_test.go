// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
)

func TestV102LiveV89ResearchAbstains(t *testing.T) {
	s, err := NewV102LiveSurvival()
	if err != nil {
		t.Fatal(err)
	}
	if s.Read().Active {
		t.Fatal("default on")
	}
	if err = s.Configure(true); err != nil {
		t.Fatal(err)
	}
	if r := s.Read(); !r.Active || r.Research.State != V89Unverified || r.Diagnosis.Classification != V102Insufficient {
		t.Fatalf("%+v", r)
	}
	for i := 0; i < 10; i++ {
		s.ObserveLocal(V102AuthenticatedIncoming)
	}
	if r := s.Read(); r.Diagnosis.Classification != V102ReceiveOnly || r.Research.State != V89Unverified {
		t.Fatal(r)
	}
	for i := 0; i < 3; i++ {
		s.ObserveLocal(V102LocalSendError)
	}
	r := s.Read()
	if r.Diagnosis.Classification != V102SuspectedLocalFailure || r.Diagnosis.Authority != "read_only_no_transport_actuation" || r.Research.State != V89Unverified {
		t.Fatal(r)
	}
	s.ObserveLocal(V102VerifiedRemoteReceipt) // untrusted proof event refused
	if s.Read().Diagnosis.LastSequence != 13 {
		t.Fatal("accepted synthetic proof")
	}
	if err = s.Configure(false); err != nil {
		t.Fatal(err)
	}
	if s.Read().Active {
		t.Fatal("not disabled")
	}
	if err = s.Configure(true); err != nil {
		t.Fatal(err)
	}
	if r := s.Read(); r.Diagnosis.Classification != V102Insufficient || r.Research.Samples != 0 {
		t.Fatal(r)
	}
}
func TestV102ConcurrentLiveEventsAndReset(t *testing.T) {
	s, _ := NewV102LiveSurvival()
	_ = s.Configure(true)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				s.ObserveLocal(V102AuthenticatedIncoming)
				_ = s.Read()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 25; i++ {
			_ = s.Configure(false)
			_ = s.Configure(true)
		}
	}()
	wg.Wait()
	if r := s.Read(); !r.Active || r.Research.State != V89Unverified {
		t.Fatal(r)
	}
}

// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"math"
	"sync"
	"testing"
	"time"
)

func TestV1011LiveFusionIsLocalAndNeverProvesDelivery(t *testing.T) {
	s, err := NewV1010RuntimeSensor()
	if err != nil {
		t.Fatal(err)
	}
	if r, err := s.FusedSnapshot(); err != nil || r.Enabled {
		t.Fatalf("disabled: %+v %v", r, err)
	}
	if err := s.Configure(true); err != nil {
		t.Fatal(err)
	}
	s.ObserveValidatedReceiveBatch(6)
	s.ObserveValidatedReceiveBatch(4)
	out, err := s.FusedSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	a := out.Assessment
	if !out.Enabled || !a.LocalReceivePresent || a.LocalReceiveBatches != 2 || a.LocalReceivePackets != 10 {
		t.Fatalf("missing receive activity %+v", out)
	}
	if a.LocalAccepted || a.PeerClaimPresent || a.PeerClaimedBytes != 0 || a.Safety != V932SafetyUnknown || a.Disposition != V932Insufficient {
		t.Fatalf("receive activity promoted to delivery or safety: %+v", a)
	}
	if err := s.Configure(false); err != nil {
		t.Fatal(err)
	}
	if r, err := s.FusedSnapshot(); err != nil || r.Enabled || r.Assessment.LocalReceivePresent {
		t.Fatalf("stale fusion %+v %v", r, err)
	}
	if err := s.Configure(true); err != nil {
		t.Fatal(err)
	}
	if r, err := s.FusedSnapshot(); err != nil || !r.Enabled || r.Assessment.RecentEvents != 0 {
		t.Fatalf("old epoch leaked %+v %v", r, err)
	}
}

func TestV1011FusionSingleSnapshotExpiryAndOverflow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var net V75NetworkID
	net[0] = 1
	hub, err := newV93Hub(V93Scope{Network: net, Epoch: 1}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	for i, v := range []uint64{math.MaxUint64 - 1, 8} {
		err = hub.ObserveLocal(V93Feedback, V93Input{Scope: hub.scope, Sequence: uint64(i + 1), Signal: V93LocalHealthSample, Value: v})
		if err != nil {
			t.Fatal(err)
		}
	}
	snap, err := hub.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	a := v932AssessSnapshot(snap)
	if a.LocalReceivePackets != math.MaxUint64 || a.LocalReceiveBatches != 2 {
		t.Fatalf("saturation failed %+v", a)
	}
	if !a.AssessedAt.Equal(snap.CapturedAt) {
		t.Fatal("fusion timestamp differs from observation snapshot")
	}
	now = now.Add(V93Freshness)
	snap, err = hub.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	a = v932AssessSnapshot(snap)
	if a.LocalReceivePresent || a.LocalReceivePackets != 0 || a.RecentEvents != 0 {
		t.Fatalf("stale evidence not expired %+v", a)
	}
}

func TestV1011ConcurrentFusionAndObserverReset(t *testing.T) {
	s, err := NewV1010RuntimeSensor()
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Configure(true)
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if i == 0 && j%25 == 0 {
					_ = s.Configure(j%50 == 0)
				}
				if i%2 == 0 {
					s.ObserveValidatedReceiveBatch(uint64(j + 1))
				} else {
					_, _ = s.FusedSnapshot()
				}
			}
		}(i)
	}
	wg.Wait()
	_ = s.Configure(false)
	if r, err := s.FusedSnapshot(); err != nil || r.Enabled {
		t.Fatalf("shutdown leaked state %+v %v", r, err)
	}
}

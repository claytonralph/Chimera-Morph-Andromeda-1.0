// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"math"
	"sync"
	"testing"
	"time"
)

func TestT03ReceiveAccounting(t *testing.T) {
	s, err := NewV1010RuntimeSensor()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Configure(true); err != nil {
		t.Fatal(err)
	}
	s.ObserveVerifiedLocalSend(true)
	s.ObserveVerifiedLocalSend(false)
	if v := s.Snapshot(); v.AcceptedBatches != 0 || v.RecentBatches != 0 {
		t.Errorf("send counted as receive: %+v", v)
	}
	s.ObserveValidatedReceiveBatch(3)
	s.ObserveValidatedReceiveBatch(5)
	for i := 0; i < V93Capacity*4; i++ {
		s.ObserveVerifiedLocalSend(i%2 == 0)
	}
	if v := s.Snapshot(); v.AcceptedBatches != 2 || v.Sequence != 2 || v.RecentBatches != 0 || v.RecentValidatedPackets != 0 {
		t.Errorf("eviction changed receive accounting: %+v", v)
	}
	s.ObserveValidatedReceiveBatch(math.MaxUint64 - 2)
	s.ObserveValidatedReceiveBatch(5)
	if v := s.Snapshot(); v.AcceptedBatches != 4 || v.RecentValidatedPackets != math.MaxUint64 {
		t.Errorf("packet count did not saturate: %+v", v)
	}
	if err = s.Configure(false); err != nil {
		t.Fatal(err)
	}
	if err = s.Configure(true); err != nil {
		t.Fatal(err)
	}
	if v := s.Snapshot(); v.AcceptedBatches != 0 || v.RecentValidatedPackets != 0 {
		t.Errorf("epoch not reset: %+v", v)
	}
}

func TestT03JournalZeroClock(t *testing.T) {
	j := new(V1125Journal)
	if token := j.Reserve(time.Time{}); token != 0 {
		t.Fatalf("zero clock admitted: %d", token)
	}
	now := time.Unix(100, 0)
	token := j.Reserve(now)
	if token == 0 {
		t.Fatal("valid clock refused")
	}
	e := v1125GoodEvent()
	j.FinishOwned(token, e, now)
	if v := v1125Read(j, e, now); v.State != "shadow_review_only" || v.LiveAuthority != "none" {
		t.Fatalf("unexpected result: %+v", v)
	}
	if token = j.Reserve(time.Time{}); token != 0 {
		t.Fatal("zero clock after valid event admitted")
	}
}

func TestT03BoundedConcurrentObserver(t *testing.T) {
	s, err := NewV1010RuntimeSensor()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Configure(true); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1024; j++ {
				s.ObserveValidatedReceiveBatch(2)
				s.ObserveVerifiedLocalSend(j%2 == 0)
			}
		}()
	}
	wg.Wait()
	v := s.Snapshot()
	if v.AcceptedBatches != 8192 || v.Sequence != 8192 || v.RecentBatches > V93Capacity || v.RecentValidatedPackets != v.RecentBatches*2 {
		t.Fatalf("invalid bounded snapshot: %+v", v)
	}
	h, err := s.hub.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(h.Observations) != V93Capacity {
		t.Fatalf("ring length %d", len(h.Observations))
	}
}

func FuzzT03ReceiveAccounting(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 255})
	f.Add([]byte{255, 255, 1, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 512 {
			return
		}
		s, err := NewV1010RuntimeSensor()
		if err != nil {
			t.Fatal(err)
		}
		if err = s.Configure(true); err != nil {
			t.Fatal(err)
		}
		var n uint64
		for _, b := range data {
			switch b % 4 {
			case 0:
				s.ObserveVerifiedLocalSend(true)
			case 1:
				s.ObserveVerifiedLocalSend(false)
			case 2:
				s.ObserveValidatedReceiveBatch(uint64(b) + 1)
				n++
			case 3:
				if err = s.Configure(false); err != nil {
					t.Fatal(err)
				}
				if err = s.Configure(true); err != nil {
					t.Fatal(err)
				}
				n = 0
			}
		}
		v := s.Snapshot()
		if v.AcceptedBatches != n || v.Sequence != n || v.RecentBatches > V93Capacity || v.RecentBatches > n {
			t.Fatalf("accounting mismatch: want %d got %+v", n, v)
		}
	})
}

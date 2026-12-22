// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
)

func TestV1010RuntimeSensorOptInAndEpochReset(t *testing.T) {
	s, err := NewV1010RuntimeSensor()
	if err != nil {
		t.Fatal(err)
	}
	s.ObserveValidatedReceiveBatch(3)
	if v := s.Snapshot(); v.Enabled || v.AcceptedBatches != 0 {
		t.Fatalf("default not off: %+v", v)
	}
	if err = s.Configure(true); err != nil {
		t.Fatal(err)
	}
	s.ObserveValidatedReceiveBatch(0)
	s.ObserveValidatedReceiveBatch(3)
	s.ObserveValidatedReceiveBatch(2)
	v := s.Snapshot()
	if !v.Enabled || v.AcceptedBatches != 2 || v.RecentBatches != 2 || v.RecentValidatedPackets != 5 {
		t.Fatalf("wrong local stats: %+v", v)
	}
	if err = s.Configure(true); err != nil {
		t.Fatal(err)
	}
	if s.Snapshot().AcceptedBatches != 2 {
		t.Fatal("idempotent configure erased data")
	}
	if err = s.Configure(false); err != nil {
		t.Fatal(err)
	}
	s.ObserveValidatedReceiveBatch(10)
	if v = s.Snapshot(); v.Enabled || v.AcceptedBatches != 0 {
		t.Fatalf("disabled data survived: %+v", v)
	}
	if err = s.Configure(true); err != nil {
		t.Fatal(err)
	}
	if v = s.Snapshot(); !v.Enabled || v.AcceptedBatches != 0 {
		t.Fatalf("stale data reappeared: %+v", v)
	}
	s.ObserveValidatedReceiveBatch(1)
	if v = s.Snapshot(); v.RecentValidatedPackets != 1 {
		t.Fatalf("new epoch mismatch: %+v", v)
	}
}
func TestV1010RuntimeSensorConcurrentObservationAndToggle(t *testing.T) {
	s, err := NewV1010RuntimeSensor()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Configure(true); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for n := 0; n < 6; n++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 250; j++ {
				if n == 0 && j%20 == 0 {
					if err := s.Configure(j%40 == 0); err != nil {
						t.Error(err)
					}
				}
				s.ObserveValidatedReceiveBatch(1)
				_ = s.Snapshot()
			}
		}(n)
	}
	wg.Wait()
	if err = s.Configure(false); err != nil {
		t.Fatal(err)
	}
	if s.Snapshot().AcceptedBatches != 0 {
		t.Fatal("shutdown did not clear evidence")
	}
}
func TestV1010RuntimeSensorsAreIsolated(t *testing.T) {
	a, _ := NewV1010RuntimeSensor()
	b, _ := NewV1010RuntimeSensor()
	if a.network == b.network {
		t.Fatal("same random sensor scope")
	}
	_ = a.Configure(true)
	_ = b.Configure(true)
	a.ObserveValidatedReceiveBatch(9)
	if b.Snapshot().AcceptedBatches != 0 {
		t.Fatal("cross-peer evidence leakage")
	}
}

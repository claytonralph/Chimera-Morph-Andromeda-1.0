// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
	"time"
)

// Concurrent readers must observe one constant profile before an epoch, and
// reset/epoch writers must remain serialized with the read-mostly path.
func TestV922ControllerReadMostlyAndEpochBoundary(t *testing.T) {
	var c Controller
	start := time.Unix(1230000, 0)
	first := c.Next(start, 0) // ProfileSparse, 7-second epoch.
	if first != ProfileSparse {
		t.Fatalf("first profile: %v", first)
	}
	var wg sync.WaitGroup
	for g := 0; g < 20; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				if x := c.Next(start.Add(time.Second), 2); x != first {
					t.Errorf("read-only epoch changed: %v", x)
					return
				}
			}
		}()
	}
	wg.Wait()
	_, epoch, ready := c.Snapshot()
	if !ready || epoch != 0 {
		t.Fatalf("unexpected epoch: %d %t", epoch, ready)
	}
	next := c.Next(start.Add(8*time.Second), 0)
	if next == first {
		t.Fatal("expired epoch did not advance")
	}
	_, epoch, _ = c.Snapshot()
	if epoch != 1 {
		t.Fatalf("epoch advanced %d times instead of once", epoch)
	}
	c.Reset()
	_, epoch, ready = c.Snapshot()
	if ready || epoch != 0 {
		t.Fatal("reset state not exclusive")
	}
}

func TestV922ReadWritersHonorSafetyAndFeedback(t *testing.T) {
	var guard SafetyGuard
	var feedback Feedback
	now := time.Unix(987000, 0)
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 5000; i++ {
			_ = guard.PaddingAllowed(now)
			_ = guard.PacingAllowed(now)
			_ = guard.Snapshot(now)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 5000; i++ {
			_ = feedback.Level()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			guard.ObserveFailure(now.Add(time.Duration(i)*time.Second), SafetyTransientSendFailure)
			feedback.Observe(now.Add(time.Duration(i)*time.Second), SignalHandshakeRetry)
		}
	}()
	wg.Wait()
	if guard.PaddingAllowed(now.Add(51 * time.Second)) {
		t.Fatal("repeated real send failures bypassed safety")
	}
	if feedback.Level() != 2 {
		t.Fatalf("reported handshake failure not preserved: %d", feedback.Level())
	}
	guard.Reset()
	feedback.Reset()
	if !guard.PaddingAllowed(now) || feedback.Level() != 0 {
		t.Fatal("reset failed")
	}
}

func BenchmarkV922ControllerReadMostly(b *testing.B) {
	var c Controller
	now := time.Unix(90000, 0)
	c.Next(now, 0)
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = c.Next(now.Add(time.Millisecond), 2)
		}
	})
}
func BenchmarkV922SafetyGuardReadMostly(b *testing.B) {
	var g SafetyGuard
	now := time.Unix(90000, 0)
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = g.PaddingAllowed(now)
		}
	})
}

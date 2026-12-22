// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"math"
	"sync"
	"testing"
	"time"
)

func TestBehaviorStateTransitions(t *testing.T) {
	var c BehaviorController
	now := time.Unix(1000, 0)
	if s := c.Observe(now, 110); s != TrafficInteractive {
		t.Fatal(s)
	}
	for i := 1; i <= 18; i++ {
		c.Observe(now.Add(time.Duration(i)*time.Millisecond), 1200)
	}
	if s, _, _ := c.Snapshot(); s != TrafficBulk {
		t.Fatal("not bulk", s)
	}
	// An established bulk stream must not temporarily flap just because
	// a new observation window begins.
	if s := c.Observe(now.Add(3*time.Second), 1200); s != TrafficBulk {
		t.Fatal("bulk window boundary", s)
	}
	// A full low-activity window eventually moves it back to Interactive.
	if s := c.Observe(now.Add(6*time.Second), 100); s != TrafficInteractive {
		t.Fatal("low activity window", s)
	}
	if s := c.Observe(now.Add(12*time.Second), 100); s != TrafficIdleGap {
		t.Fatal("idle gap", s)
	}
	if s := c.Observe(now.Add(12*time.Second+time.Millisecond), 100); s != TrafficInteractive {
		t.Fatal("interactive", s)
	}
	if _, epochs, ready := c.Snapshot(); !ready || epochs < 4 {
		t.Fatalf("epochs=%d ready=%v", epochs, ready)
	}
	c.Reset()
	if _, epochs, ready := c.Snapshot(); ready || epochs != 0 {
		t.Fatal("reset failed")
	}
}

func TestBehaviorRejectsOutOfOrderObservations(t *testing.T) {
	var c BehaviorController
	now := time.Unix(100, 0)
	c.Observe(now, 123)
	before, n, _ := c.Snapshot()
	c.Observe(now.Add(-time.Second), 1500)
	after, n2, _ := c.Snapshot()
	if before != after || n != n2 || c.count != 1 {
		t.Fatal("stale observation mutated policy")
	}
	c.Observe(now.Add(time.Second), -1)
	if c.count != 1 {
		t.Fatal("invalid input counted")
	}
}

func TestBehaviorSamplerBoundsAndWeights(t *testing.T) {
	for _, state := range []TrafficState{TrafficIdleGap, TrafficInteractive, TrafficBulk} {
		var nonzero int
		for sample := uint32(0); sample < 100; sample++ {
			v := SelectBehavioralPadding(100, 600, 700, 96, 78, state, sample)
			if v < 0 || v > 78 {
				t.Fatal(v)
			}
			if v > 0 {
				nonzero++
			}
		}
		want := map[TrafficState]int{TrafficIdleGap: 30, TrafficInteractive: 80, TrafficBulk: 30}[state]
		if nonzero != want {
			t.Fatalf("state %d nonzero %d wanted %d", state, nonzero, want)
		}
	}
	for packet := 0; packet < 1900; packet += 11 {
		for _, cap := range []int{0, 1, 10, 96, 256, math.MaxInt} {
			for _, sample := range []uint32{0, 13, 49, 79, 96, 99, math.MaxUint32} {
				v := SelectBehavioralPadding(packet, 1452, 1600, cap, 256, TrafficInteractive, sample)
				if v < 0 || v > 256 || (packet <= 1452 && packet+v > 1452) || (packet >= 1452 && v != 0) {
					t.Fatalf("packet=%d cap=%d sample=%d result=%d", packet, cap, sample, v)
				}
			}
		}
	}
	if SelectBehavioralPadding(100, 1500, 1600, 96, 100, TrafficState(255), 99) != 0 {
		t.Fatal("unknown state accepted")
	}
}

func TestBehaviorSamplerDoesNotOverflow(t *testing.T) {
	for _, packet := range []int{-1, 0, math.MaxInt - 1, math.MaxInt} {
		v := SelectBehavioralPadding(packet, math.MaxInt, math.MaxInt, math.MaxInt, math.MaxInt, TrafficBulk, 99)
		if v < 0 || v > MaxPaddingConfig {
			t.Fatalf("overflow: %d", v)
		}
	}
}

func TestBehaviorConcurrentResetObserve(t *testing.T) {
	var c BehaviorController
	var wg sync.WaitGroup
	start := time.Now()
	for k := 0; k < 12; k++ {
		wg.Add(1)
		go func(k int) {
			defer wg.Done()
			for j := 0; j < 800; j++ {
				if j%97 == 0 && k%4 == 0 {
					c.Reset()
				}
				s := c.Observe(start.Add(time.Duration(j+k)*time.Millisecond), 100+j%1000)
				if s > TrafficBulk {
					t.Errorf("bad state %d", s)
					return
				}
			}
		}(k)
	}
	wg.Wait()
}

func TestBehavioralSamplerDiverseWithoutExceedingCap(t *testing.T) {
	for _, state := range []TrafficState{TrafficIdleGap, TrafficInteractive, TrafficBulk} {
		seen := make(map[int]bool)
		for i := uint32(0); i < 3000; i++ {
			v := SelectBehavioralPadding(100, 1500, 1600, 128, 128, state, i*2654435761)
			if v < 0 || v > 128 {
				t.Fatalf("state=%d extra=%d", state, v)
			}
			seen[v] = true
		}
		if len(seen) < 40 {
			t.Fatalf("state=%d produced only %d sizes", state, len(seen))
		}
	}
}

func TestBehaviorKeepsBulkAcrossWindows(t *testing.T) {
	var c BehaviorController
	base := time.Unix(5000, 0)
	for i := 0; i < 300; i++ { // 100 large packets per second for three windows
		if s := c.Observe(base.Add(time.Duration(i)*10*time.Millisecond), 1200); i >= 16 && s != TrafficBulk {
			t.Fatalf("steady bulk flapped at packet %d: %v", i, s)
		}
	}
}

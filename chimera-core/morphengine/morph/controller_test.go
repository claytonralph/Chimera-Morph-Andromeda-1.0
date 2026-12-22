// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"math"
	"sync"
	"testing"
	"time"
)

func TestLiveProfileHoldsUntilDeadline(t *testing.T) {
	var c Controller
	start := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	initial := c.Next(start, 3) // sparse; first deadline 7 s
	if initial != ProfileSparse {
		t.Fatalf("initial=%d", initial)
	}
	for _, offset := range []time.Duration{time.Millisecond, 6 * time.Second, 6999 * time.Millisecond} {
		if got := c.Next(start.Add(offset), 0xffffffff); got != initial {
			t.Fatalf("early transition at %s: %v", offset, got)
		}
	}
	next := c.Next(start.Add(7*time.Second), 0x00010000)
	if next == initial {
		t.Fatalf("did not switch profiles: %v", next)
	}
}

func TestLiveIndependentPeersAndVariableIntervals(t *testing.T) {
	start := time.Unix(0, 0)
	var a, b Controller
	if a.Next(start, 0) != ProfileSparse {
		t.Fatal("initial A")
	}
	if b.Next(start, 16<<8) != ProfileBalanced {
		t.Fatal("initial B")
	}
	if a.Next(start.Add(7*time.Second), 0) != ProfileBalanced {
		t.Fatal("A should change at 7s")
	}
	if b.Next(start.Add(7*time.Second), 0) != ProfileBalanced {
		t.Fatal("B must retain its profile until 23s")
	}
}

func TestLiveDeadlineJitter(t *testing.T) {
	start := time.Unix(0, 0)
	var short, long Controller
	short.Next(start, 0)    // 7s
	long.Next(start, 16<<8) // 7 + 16 = 23s
	if got := short.Next(start.Add(8*time.Second), 0); got != ProfileBalanced {
		t.Fatalf("short deadline: %v", got)
	}
	before := long.Next(start.Add(8*time.Second), 1)
	if before != ProfileBalanced {
		t.Fatalf("long deadline prematurely switched: %v", before)
	}
	after := long.Next(start.Add(23*time.Second), 0)
	if after == before {
		t.Fatal("long deadline did not switch")
	}
}

func TestLiveReset(t *testing.T) {
	var c Controller
	now := time.Unix(0, 0)
	c.Next(now, 0)
	c.Reset()
	if got := c.Next(now, 2); got != ProfileWide {
		t.Fatalf("reset got %d", got)
	}
}

func TestLivePaddingBounds(t *testing.T) {
	for _, profile := range []Profile{ProfileSparse, ProfileBalanced, ProfileWide} {
		limit := []int{16, 48, 96}[profile]
		for _, sz := range []int{0, 1, 32, 100, 1400, 1452, 1600} {
			for _, sample := range []uint32{0, 1, 12345, math.MaxUint32} {
				got := SelectLivePadding(sz, 1452, MaxPaddingConfig*200, 96, profile, sample)
				if got < 0 || got > limit || got > 1452-sz && sz <= 1452 {
					t.Fatalf("sz=%d p=%d sample=%d padding=%d", sz, profile, sample, got)
				}
				if sz >= 1452 && got != 0 {
					t.Fatalf("packet already at limit sz=%d got=%d", sz, got)
				}
			}
		}
	}
}

func TestLiveComposesWithBasePadding(t *testing.T) {
	wireLimit := 1452
	// An inner packet of 1300, with 32 bytes transport and 64 upstream padding.
	basePacket := 1300 + 32 + 64
	extra := SelectLivePadding(basePacket, wireLimit, 1800, 96, ProfileWide, math.MaxUint32)
	if extra > 56 || basePacket+extra > wireLimit {
		t.Fatalf("base=%d extra=%d limit=%d", basePacket, extra, wireLimit)
	}
	// At full TUN MTU, adding VPN framing leaves no headroom.
	if got := SelectLivePadding(1420+32, wireLimit, 1800, 96, ProfileWide, 5); got != 0 {
		t.Fatalf("oversized full packet: %d", got)
	}
}

func TestLiveClampAndInvalidInputs(t *testing.T) {
	for _, tc := range []struct {
		packet, wire, buffer, maximum int
		profile                       Profile
	}{
		{-1, 1452, 1600, 96, ProfileWide}, {100, 0, 1600, 96, ProfileWide},
		{100, 1452, 0, 96, ProfileWide}, {100, 1452, 1600, 0, ProfileWide},
		{100, 1452, 1600, -1, ProfileWide}, {1453, 1452, 1600, 96, ProfileWide},
		{100, 1452, 1600, 96, Profile(255)},
	} {
		if got := SelectLivePadding(tc.packet, tc.wire, tc.buffer, tc.maximum, tc.profile, math.MaxUint32); got != 0 {
			t.Fatalf("bad input %+v -> %d", tc, got)
		}
	}
	got := SelectLivePadding(100, 1500, 107, 99999, ProfileWide, math.MaxUint32)
	if got > 7 {
		t.Fatalf("buffer cap not applied: %d", got)
	}
	got = SelectLivePadding(100, 1500, 1800, 99999, ProfileWide, math.MaxUint32)
	if got > MaxPaddingConfig {
		t.Fatalf("config cap not applied: %d", got)
	}
}

func TestControllerConcurrent(t *testing.T) {
	var c Controller
	start := time.Unix(0, 0)
	var wg sync.WaitGroup
	for goroutine := 0; goroutine < 16; goroutine++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 2500; i++ {
				p := c.Next(start.Add(time.Duration(i+g)*time.Second), uint32(i*g+g))
				if p > ProfileWide {
					t.Errorf("invalid concurrent profile %d", p)
					return
				}
			}
		}(goroutine)
	}
	wg.Wait()
}

func BenchmarkControllerNext(b *testing.B) {
	var c Controller
	now := time.Now()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.Next(now, uint32(i))
	}
}

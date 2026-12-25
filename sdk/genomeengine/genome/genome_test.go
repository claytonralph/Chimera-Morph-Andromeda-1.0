// SPDX-License-Identifier: Apache-2.0

package genome

import (
	"math"
	"sync"
	"testing"
	"time"
)

func sampleSeed(v byte) (seed [32]byte) {
	for i := range seed {
		seed[i] = byte(i) ^ v
	}
	return seed
}

func TestGenomeDeterministicAndBounded(t *testing.T) {
	for i := 0; i < 256; i++ {
		seed := sampleSeed(byte(i))
		a, b := DeriveGenome(seed), DeriveGenome(seed)
		if a != b || a.Version != GenomeVersion {
			t.Fatalf("nonreproducible genome %d", i)
		}
		if a.Caps[0] < 8 || a.Caps[0] > 16 || a.Caps[1] < 17 || a.Caps[1] > 48 || a.Caps[2] < 49 || a.Caps[2] > 256 {
			t.Fatalf("invalid genome %#v", a)
		}
	}
	if DeriveGenome(sampleSeed(1)) == DeriveGenome(sampleSeed(2)) {
		t.Fatal("test seeds unexpectedly produce same genome")
	}
}

func TestGenomeHoldTransitionReset(t *testing.T) {
	seed := sampleSeed(91)
	now := time.Unix(1000, 0)
	var c GenomeController
	c.initialize(now, seed)
	first, cap, ok := c.Next(now)
	if !ok || cap != DeriveGenome(seed).Caps[first] {
		t.Fatalf("first=%v %d %v", first, cap, ok)
	}
	deadline := c.next
	if deadline.Sub(now) < 7*time.Second || deadline.Sub(now) > 23*time.Second {
		t.Fatalf("bad epoch %v", deadline.Sub(now))
	}
	before, _, _ := c.Next(deadline.Add(-time.Nanosecond))
	if before != first {
		t.Fatal("profile changed early")
	}
	after, afterCap, _ := c.Next(deadline)
	if after == first || afterCap != c.policy.Caps[after] || c.epoch != 1 {
		t.Fatal("epoch transition incorrect")
	}
	c.Reset()
	if c.initialized || c.seed != ([32]byte{}) || c.policy != (Genome{}) || c.epoch != 0 {
		t.Fatal("stale genome survived reset")
	}
	_, newCap, newOk := c.Next(now)
	if !newOk || newCap < 1 || newCap > 256 {
		t.Fatal("failed to seed new session")
	}
}

func TestGenomeLiveRandomSessions(t *testing.T) {
	var a, b GenomeController
	now := time.Now()
	_, ca, oka := a.Next(now)
	_, cb, okb := b.Next(now)
	if !oka || !okb || ca <= 0 || cb <= 0 {
		t.Fatal("failed to seed")
	}
	if a.seed == b.seed {
		t.Fatal("crypto/rand produced duplicate independent seeds")
	}
}

func TestGenomePaddingCapsAndEdges(t *testing.T) {
	for packet := 0; packet <= 1750; packet += 7 {
		for _, lim := range []int{0, 1, 16, 48, 96, 256, math.MaxInt} {
			for _, sample := range []uint32{0, 1, 0x12345678, math.MaxUint32} {
				got := SelectGenomePadding(packet, 1452, 1550, 96, lim, sample)
				if got < 0 || got > 96 || got > lim || (packet <= 1452 && packet+got > 1452) || (packet <= 1550 && packet+got > 1550) {
					t.Fatalf("packet=%d limit=%d result=%d", packet, lim, got)
				}
			}
		}
	}
	for _, v := range []int{-5, 0} {
		if got := SelectGenomePadding(100, 1500, 1600, v, 256, 1); got != 0 {
			t.Fatalf("invalid operator cap: %d", got)
		}
		if got := SelectGenomePadding(100, 1500, 1600, 96, v, 1); got != 0 {
			t.Fatalf("invalid genome cap: %d", got)
		}
	}
}

func TestGenomeConcurrentNextReset(t *testing.T) {
	var c GenomeController
	var wg sync.WaitGroup
	start := time.Now()
	for k := 0; k < 10; k++ {
		wg.Add(1)
		go func(k int) {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				if j%51 == 0 && k%3 == 0 {
					c.Reset()
				}
				p, cap, ok := c.Next(start.Add(time.Duration(j+k) * time.Second))
				if !ok || p > ProfileWide || cap < 1 || cap > 256 {
					t.Errorf("broken decision %v %d %v", p, cap, ok)
					return
				}
			}
		}(k)
	}
	wg.Wait()
}

func BenchmarkGenomeControllerNext(b *testing.B) {
	var c GenomeController
	now := time.Now()
	c.Next(now)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.Next(now)
	}
}

// Fixed seeds let us reproduce a complete policy trace offline, including
// epoch changes, without depending on system entropy or wall clock time.
func TestGenomeReproducibleEpochTrace(t *testing.T) {
	now := time.Unix(500, 0)
	seed := sampleSeed(42)
	var a, b GenomeController
	a.initialize(now, seed)
	b.initialize(now, seed)
	for i := 0; i < 400; i++ {
		at := now.Add(time.Duration(i) * time.Second)
		pa, ca, oka := a.Next(at)
		pb, cb, okb := b.Next(at)
		if !oka || !okb || pa != pb || ca != cb || !a.next.Equal(b.next) {
			t.Fatalf("epoch %d diverged", i)
		}
	}
	if a.epoch < 10 {
		t.Fatalf("not enough transitions: %d", a.epoch)
	}
}

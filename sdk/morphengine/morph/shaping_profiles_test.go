// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"math/rand"
	"sync"
	"testing"
)

func TestV64BoundariesAndZero(t *testing.T) {
	tests := []struct {
		profile    ShapingProfile
		size, want int
	}{
		{ShapingLegacy, 320, 96}, {ShapingLegacy, 321, 48},
		{ShapingLegacy, 900, 48}, {ShapingLegacy, 901, 0},
		{ShapingBalanced, 320, 96}, {ShapingBalanced, 321, 48},
		{ShapingBalanced, 900, 48}, {ShapingBalanced, 901, 24},
		{ShapingPerformance, 320, 24}, {ShapingPerformance, 321, 12},
		{ShapingPerformance, 900, 12}, {ShapingPerformance, 901, 0},
		{ShapingDiversity, 320, 96}, {ShapingDiversity, 321, 96},
		{ShapingDiversity, 900, 96}, {ShapingDiversity, 901, 96},
		{ShapingProfile(4), 320, 0},
	}
	for _, tc := range tests {
		if got := ShapingPaddingCapV64(96, tc.size, false, tc.profile); got != tc.want {
			t.Errorf("profile=%d size=%d got=%d want=%d", tc.profile, tc.size, got, tc.want)
		}
	}
	for _, profile := range []ShapingProfile{0, 1, 2, 3, 4, 4294967295} {
		for _, size := range []int{-10, 0} {
			if got := ShapingPaddingCapV64(96, size, true, profile); got != 0 {
				t.Fatalf("invalid size got=%d", got)
			}
		}
		if got := ShapingPaddingCapV64(-3, 1200, true, profile); got != 0 {
			t.Fatalf("invalid cap got=%d", got)
		}
	}
	if !ValidShapingProfile(3) || ValidShapingProfile(4) {
		t.Fatal("bad accepted range")
	}
}

func TestV64LegacyMatchesV63Random(t *testing.T) {
	rng := rand.New(rand.NewSource(6403))
	for i := 0; i < 200000; i++ {
		size := rng.Intn(2500) - 15
		cap := rng.Intn(500) - 15
		bulk := i%2 == 0
		want := SchedulerPaddingCapV62(cap, size, bulk)
		got := ShapingPaddingCapV64(cap, size, bulk, ShapingLegacy)
		if got != want {
			t.Fatalf("default changed: cap=%d size=%d headroom=%t got=%d want=%d", cap, size, bulk, got, want)
		}
	}
}

func TestV64ProfilesFuzzedBounds(t *testing.T) {
	rng := rand.New(rand.NewSource(6404))
	for i := 0; i < 300000; i++ {
		size := rng.Intn(16000) - 10
		cap := rng.Intn(5000) - 10
		mode := ShapingProfile(rng.Uint32() % 6)
		got := ShapingPaddingCapV64(cap, size, i%2 == 0, mode)
		if got < 0 || got > max(0, cap) {
			t.Fatalf("overcap: mode=%d cap=%d size=%d got=%d", mode, cap, size, got)
		}
		if (cap <= 0 || size <= 0 || mode > ShapingDiversity) && got != 0 {
			t.Fatal("invalid inputs not closed")
		}
	}
}

func TestV64ConcurrentPurePolicy(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := 0; j < 10000; j++ {
				_ = ShapingPaddingCapV64(128, 1+(j+worker*13)%1450, j%2 == 0, ShapingProfile(j%4))
			}
		}(i)
	}
	wg.Wait()
}

// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"math/rand"
	"sync"
	"testing"
)

func TestV62BulkHeadroomBoundaries(t *testing.T) {
	cases := []struct {
		cap, size int
		enabled   bool
		want      int
	}{
		{96, -1, true, 0}, {96, 0, true, 0}, {96, 1, true, 96},
		{96, 320, true, 96}, {96, 321, true, 48},
		{95, 900, true, 47}, {96, 901, true, 96},
		{96, 1380, true, 96}, {0, 1200, true, 0},
		{-1, 1200, true, 0}, {1, 901, true, 1},
		{96, 900, false, 48}, {96, 901, false, 0},
	}
	for _, tc := range cases {
		got := SchedulerPaddingCapV62(tc.cap, tc.size, tc.enabled)
		if got != tc.want {
			t.Fatalf("cap=%d size=%d headroom=%v: got %d, want %d", tc.cap, tc.size, tc.enabled, got, tc.want)
		}
	}
}

func TestV62DefaultIdenticalToV61AndSafeBounds(t *testing.T) {
	rng := rand.New(rand.NewSource(62))
	for i := 0; i < 100000; i++ {
		cap := rng.Intn(500) - 10
		size := rng.Intn(2300) - 10
		old := SchedulerPaddingCap(cap, size)
		if got := SchedulerPaddingCapV62(cap, size, false); got != old {
			t.Fatalf("default changed V6.1: cap=%d size=%d got=%d want=%d", cap, size, got, old)
		}
		got := SchedulerPaddingCapV62(cap, size, true)
		if got < 0 || got > max(0, cap) {
			t.Fatalf("bounds: cap=%d size=%d got=%d", cap, size, got)
		}
		if size < SchedulerBulkMin && got != old {
			t.Fatalf("small/medium semantics changed: cap=%d size=%d", cap, size)
		}
	}
}

func TestV62ConcurrentModes(t *testing.T) {
	var wg sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 10000; i++ {
				_ = SchedulerPaddingCapV62(96, 1+(worker*10000+i)%1600, i%2 == 0)
			}
		}(worker)
	}
	wg.Wait()
}

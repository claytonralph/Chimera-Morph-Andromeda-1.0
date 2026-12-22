// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
)

func TestV70PolicyMatrix(t *testing.T) {
	checks := []struct {
		p     ShapingProfile
		level uint8
		want  ShapingProfile
	}{
		{ShapingLegacy, 0, ShapingLegacy}, {ShapingLegacy, 2, ShapingLegacy},
		{ShapingBalanced, 0, ShapingBalanced}, {ShapingBalanced, 1, ShapingPerformance}, {ShapingBalanced, 2, ShapingPerformance},
		{ShapingPerformance, 0, ShapingPerformance}, {ShapingPerformance, 1, ShapingPerformance},
		{ShapingDiversity, 0, ShapingDiversity}, {ShapingDiversity, 1, ShapingBalanced}, {ShapingDiversity, 2, ShapingPerformance},
		{ShapingDiversity, 255, ShapingPerformance}, {ShapingProfile(99), 0, ShapingPerformance},
	}
	for _, c := range checks {
		if got := BoundedProfileV70(c.p, c.level); got != c.want {
			t.Fatalf("base=%d level=%d got=%d want=%d", c.p, c.level, got, c.want)
		}
	}
}
func TestV70NeverExceedsConfiguredProfileCap(t *testing.T) {
	for cap := 0; cap < 130; cap++ {
		for _, size := range []int{1, 320, 321, 900, 901, 1500} {
			for p := ShapingProfile(1); p <= ShapingDiversity; p++ {
				for _, level := range []uint8{0, 1, 2, 255} {
					original := ShapingPaddingCapV64(cap, size, false, p)
					selected := ShapingPaddingCapV64(cap, size, false, BoundedProfileV70(p, level))
					if selected < 0 || selected > original {
						t.Fatalf("increase cap=%d size=%d profile=%d level=%d got=%d original=%d", cap, size, p, level, selected, original)
					}
				}
			}
		}
	}
}
func TestV70PolicyConcurrentReadIsStateless(t *testing.T) {
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				p := ShapingProfile(1 + (i+id)%3)
				v := BoundedProfileV70(p, uint8(i%3))
				if !ValidShapingProfile(uint32(v)) {
					t.Errorf("invalid selected profile %d", v)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

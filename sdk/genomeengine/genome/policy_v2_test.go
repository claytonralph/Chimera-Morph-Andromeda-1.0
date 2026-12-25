// SPDX-License-Identifier: Apache-2.0

package genome

import (
	"math/rand"
	"sync"
	"testing"
	"time"
)

func TestPolicyV2SamplerBoundsAndInvalids(t *testing.T) {
	r := rand.New(rand.NewSource(2903))
	for i := 0; i < 150000; i++ {
		packet := r.Intn(2400) - 20
		wire := r.Intn(1550)
		buffer := r.Intn(1550)
		cap := r.Intn(450)
		policy := basePaddingPolicyV2(PolicyBalanced)
		state := TrafficState(r.Intn(3))
		extra := SelectBehavioralPaddingV2(packet, wire, buffer, cap, 256, state, r.Uint32(), policy.Weights[state])
		if extra < 0 || extra > 256 || (packet >= 0 && wire >= 0 && packet+extra > wire && extra != 0) || (packet >= 0 && buffer >= 0 && packet+extra > buffer && extra != 0) {
			t.Fatalf("bounds: packet=%d wire=%d buffer=%d extra=%d", packet, wire, buffer, extra)
		}
	}
	weights := [4]uint8{10, 20, 30, 40}
	if v := SelectBehavioralPaddingV2(100, 1500, 1500, 256, 256, TrafficState(255), 55, weights); v != 0 {
		t.Fatal("unknown state")
	}
	if v := SelectBehavioralPaddingV2(100, 1500, 1500, 256, 256, TrafficBulk, 55, [4]uint8{0, 0, 0, 0}); v != 0 {
		t.Fatal("bad weights")
	}
	if v := SelectBehavioralPaddingV2(1500, 1500, 1500, 256, 256, TrafficBulk, 55, weights); v != 0 {
		t.Fatal("no headroom")
	}
}

func TestPolicyV2ConcurrentModeAndPackets(t *testing.T) {
	var c GenomeController
	var wg sync.WaitGroup
	start := time.Unix(100, 0)
	for k := 0; k < 8; k++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				now := start.Add(time.Duration(j*31+id) * time.Millisecond)
				if id == 0 {
					c.ConfigurePaddingPolicy(uint32(j % 3))
				} else {
					c.Next(now)
					w := c.PaddingPolicyWeights(TrafficInteractive)
					if w != ([4]uint8{}) {
						sum := 0
						for _, v := range w {
							sum += int(v)
						}
						if sum != 100 {
							t.Errorf("torn weights %d", sum)
							return
						}
					}
				}
			}
		}(k)
	}
	wg.Wait()
}

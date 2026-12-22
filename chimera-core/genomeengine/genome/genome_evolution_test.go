// SPDX-License-Identifier: Apache-2.0

package genome

import (
	"sync"
	"testing"
	"time"
)

func TestEvolutionOffByDefaultPreservesV5Genome(t *testing.T) {
	now := time.Unix(500, 0)
	seed := sampleSeed(7)
	var c GenomeController
	c.initialize(now, seed)
	baseline := c.policy
	for i := 1; i <= 24; i++ {
		if _, _, ok := c.Next(now.Add(time.Duration(i) * time.Hour)); !ok {
			t.Fatal("unexpected entropy failure")
		}
	}
	if c.policy != baseline || c.target != baseline || c.generation != 0 || c.driftSteps != 0 {
		t.Fatalf("disabled evolution altered policy: %+v", c.policy)
	}
}

func TestEvolutionGradualBoundedAndNoCatchup(t *testing.T) {
	now := time.Unix(500, 0)
	seed := sampleSeed(23)
	var c GenomeController
	if !c.ConfigureEvolution(now, true, 60) {
		t.Fatal("config failed")
	}
	c.initialize(now, seed)
	baseline := c.policy
	if _, _, ok := c.Next(now.Add(59 * time.Second)); !ok || c.generation != 0 {
		t.Fatal("premature generation")
	}
	c.Next(now.Add(60 * time.Second))
	if c.generation != 1 {
		t.Fatalf("generation %d", c.generation)
	}
	for k := range c.policy.Caps {
		if delta := c.policy.Caps[k] - baseline.Caps[k]; delta > 8 || delta < -8 {
			t.Fatalf("slot %d changed abruptly by %d", k, delta)
		}
	}
	if c.evolutionDue != now.Add(120*time.Second) {
		t.Fatalf("unexpected deadline %v", c.evolutionDue)
	}
	gen := c.generation
	// Reverse time is ignored, and a jump of one week performs only one
	// generation/one profile transition, not 10000 catch-up iterations.
	c.Next(now.Add(55 * time.Second))
	if c.generation != gen {
		t.Fatal("reversed clock changed generation")
	}
	prior := c.policy
	c.Next(now.Add(7 * 24 * time.Hour))
	if c.generation != gen+1 {
		t.Fatal("unbounded catch-up or missed refresh")
	}
	for i := range c.policy.Caps {
		if delta := c.policy.Caps[i] - prior.Caps[i]; delta > 8 || delta < -8 {
			t.Fatalf("jump changed slot %d by %d", i, delta)
		}
	}
}

func TestEvolutionEventuallyReachesTarget(t *testing.T) {
	now := time.Unix(100, 0)
	var c GenomeController
	c.ConfigureEvolution(now, true, 3600)
	c.initialize(now, sampleSeed(14))
	c.Next(now.Add(time.Hour))
	target := c.target
	for i := 1; i <= 45; i++ {
		c.Next(now.Add(time.Hour + time.Duration(30*i)*time.Second))
	}
	if c.policy != target {
		t.Fatalf("did not reach target: %+v target %+v", c.policy, target)
	}
	if c.generation != 1 || c.driftSteps == 0 {
		t.Fatal("missing generation/drift observations")
	}
	for slot, cap := range c.policy.Caps {
		if cap < [3]int{8, 17, 49}[slot] || cap > [3]int{16, 48, 256}[slot] {
			t.Fatal("cap out of range")
		}
	}
}

func TestEvolutionReconfigurationAndReset(t *testing.T) {
	t0 := time.Unix(100, 0)
	var c GenomeController
	if c.ConfigureEvolution(t0, true, 0) || c.ConfigureEvolution(t0, true, 59) || c.ConfigureEvolution(t0, true, 86401) {
		t.Fatal("invalid config accepted")
	}
	if !c.ConfigureEvolution(t0, true, 60) {
		t.Fatal("configuration rejected")
	}
	c.initialize(t0, sampleSeed(9))
	origSeed := c.seed
	c.Next(t0.Add(30 * time.Second))
	if !c.ConfigureEvolution(t0.Add(30*time.Second), true, 120) {
		t.Fatal("interval change failed")
	}
	if !c.evolutionDue.Equal(t0.Add(150*time.Second)) || c.seed != origSeed {
		t.Fatal("reconfiguration changed seed or wrong deadline")
	}
	c.Next(t0.Add(120 * time.Second))
	if c.generation != 0 {
		t.Fatal("old deadline triggered")
	}
	c.Next(t0.Add(150 * time.Second))
	if c.generation != 1 {
		t.Fatal("no generation")
	}
	saved := c.policy
	if !c.ConfigureEvolution(t0.Add(151*time.Second), false, 120) {
		t.Fatal("disable failed")
	}
	c.Next(t0.Add(300 * time.Second))
	if c.policy != saved || c.generation != 1 {
		t.Fatal("disabled controller kept drifting")
	}
	if !c.ConfigureEvolution(t0.Add(300*time.Second), true, 60) {
		t.Fatal("reenable failed")
	}
	if c.seed != origSeed || c.generation != 1 {
		t.Fatal("toggle reseeded genome")
	}
	c.Reset()
	if c.initialized || c.generation != 0 || c.seed != ([32]byte{}) || !c.evolutionEnabled || c.evolutionInterval != time.Minute {
		t.Fatal("bad lifecycle reset")
	}
	c.initialize(t0.Add(400*time.Second), sampleSeed(10))
	if c.evolutionDue != t0.Add(460*time.Second) {
		t.Fatal("new peer not configured")
	}
}

func TestEvolutionConcurrentConfigurationAndPacketWork(t *testing.T) {
	now := time.Now()
	var c GenomeController
	var wg sync.WaitGroup
	for id := 0; id < 8; id++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 350; j++ {
				when := now.Add(time.Duration(j*9+id) * time.Second)
				if id%3 == 0 && j%7 == 0 {
					if !c.ConfigureEvolution(when, j%2 == 0, uint32(60+j%3*30)) {
						t.Error("valid config rejected")
					}
				} else if id == 1 && j%79 == 0 {
					c.Reset()
				} else {
					p, cap, ok := c.Next(when)
					if !ok || p > ProfileWide || cap < 1 || cap > 256 {
						t.Errorf("invalid next: %d %d %v", p, cap, ok)
					}
				}
			}
		}(id)
	}
	wg.Wait()
}

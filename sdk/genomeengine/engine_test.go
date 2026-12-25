// SPDX-License-Identifier: Apache-2.0

package genomeengine

import (
	"testing"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/genomeengine/genome"
)

type fakePublisher struct {
	evolutions []uint32
	enabled    []bool
	modes      []uint32
}

func (f *fakePublisher) PublishGenomeEvolution(enabled bool, seconds uint32) {
	f.enabled = append(f.enabled, enabled)
	f.evolutions = append(f.evolutions, seconds)
}
func (f *fakePublisher) PublishGenomePaddingPolicy(mode uint32) { f.modes = append(f.modes, mode) }

type fakePeer struct {
	seconds uint32
	enabled bool
	mode    uint32
	calls   int
}

func (p *fakePeer) ApplyGenomeEvolution(_ time.Time, enabled bool, seconds uint32) {
	p.enabled, p.seconds = enabled, seconds
	p.calls++
}
func (p *fakePeer) ApplyGenomePaddingPolicy(mode uint32) { p.mode = mode; p.calls++ }

func visitAll(peers ...*fakePeer) VisitPeers[*fakePeer] {
	return func(f func(*fakePeer)) {
		for _, p := range peers {
			f(p)
		}
	}
}

func TestConfigureEvolutionAppliesToPeersThenPublishes(t *testing.T) {
	pub := &fakePublisher{}
	a, b := &fakePeer{}, &fakePeer{}
	ConfigureEvolution(pub, visitAll(a, b), time.Now(), true, genome.MinEvolutionIntervalSeconds)
	if !a.enabled || a.seconds != genome.MinEvolutionIntervalSeconds || !b.enabled || b.seconds != genome.MinEvolutionIntervalSeconds {
		t.Fatalf("peers not updated: %+v %+v", a, b)
	}
	if len(pub.evolutions) != 1 || pub.evolutions[0] != genome.MinEvolutionIntervalSeconds || !pub.enabled[0] {
		t.Fatalf("device default not published: %+v", pub)
	}
}

func TestConfigureEvolutionRejectsOutOfRangeInterval(t *testing.T) {
	for _, seconds := range []uint32{genome.MinEvolutionIntervalSeconds - 1, genome.MaxEvolutionIntervalSeconds + 1} {
		pub := &fakePublisher{}
		p := &fakePeer{}
		ConfigureEvolution(pub, visitAll(p), time.Now(), true, seconds)
		if p.calls != 0 || len(pub.evolutions) != 0 {
			t.Fatalf("interval %d was applied", seconds)
		}
	}
}

func TestConfigurePaddingPolicy(t *testing.T) {
	pub := &fakePublisher{}
	p := &fakePeer{}
	ConfigurePaddingPolicy(pub, visitAll(p), genome.PolicyEconomical)
	if p.mode != genome.PolicyEconomical || len(pub.modes) != 1 || pub.modes[0] != genome.PolicyEconomical {
		t.Fatalf("valid mode not applied: peer=%+v publisher=%+v", p, pub)
	}
	ConfigurePaddingPolicy(pub, visitAll(p), genome.PolicyEconomical+1)
	if p.calls != 1 || len(pub.modes) != 1 {
		t.Fatal("unknown mode reached peers or the device default")
	}
}

// SPDX-License-Identifier: Apache-2.0

package morphengine

import (
	"testing"

	chimeramorph "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/morphengine/morph"
)

func TestPublishBundleSwitchesTheWholeChain(t *testing.T) {
	c := &chimeramorph.DeviceConfig{}
	if s := Stages(c); s != (ActiveStages{}) {
		t.Fatalf("empty configuration reports active stages: %+v", s)
	}
	PublishBundle(c, true)
	want := ActiveStages{true, true, true, true, true, true, true, true}
	if s := Stages(c); s != want {
		t.Fatalf("full bundle: %+v", s)
	}
	PublishBundle(c, false)
	if s := Stages(c); s != (ActiveStages{}) {
		t.Fatalf("bundle off still reports stages: %+v", s)
	}
}

func TestStagesAreStrictlyDownstream(t *testing.T) {
	c := &chimeramorph.DeviceConfig{}
	PublishBundle(c, true)
	// Memory off: Survival stays, everything after Memory stops.
	c.V103LiveMemory.Store(false)
	s := Stages(c)
	if !s.Survival || s.Memory || s.Genome || s.Experiments || s.Recovery || s.Safety || s.Preflight || s.Research {
		t.Fatalf("memory off: %+v", s)
	}
	// The observer feeds every stage.
	PublishBundle(c, true)
	c.V93LiveObserver.Store(false)
	if s := Stages(c); s != (ActiveStages{}) {
		t.Fatalf("observer off: %+v", s)
	}
	// Research also needs the snapshot gate and the consistency audit.
	PublishBundle(c, true)
	c.V110SnapshotGate.Store(false)
	if s := Stages(c); !s.Preflight || s.Research {
		t.Fatalf("snapshot gate off: %+v", s)
	}
}

func TestRestoreBundleRoundTrip(t *testing.T) {
	c := &chimeramorph.DeviceConfig{}
	var b BundleSnapshot
	for i := range b {
		b[i] = i%2 == 0
	}
	RestoreBundle(c, b)
	got := BundleSnapshot{c.V72Shadow.Load(), c.V82Reflex.Load(), c.V93LiveObserver.Load(), c.V932LiveFusion.Load(),
		c.V94LiveCognitive.Load(), c.V102LiveSurvival.Load(), c.V103LiveMemory.Load(), c.V104LiveGenome.Load(),
		c.V105LiveExperiments.Load(), c.V106LiveRecovery.Load(), c.V107LiveSafety.Load(), c.V108Preflight.Load(),
		c.V109ConsistencyAudit.Load(), c.V110SnapshotGate.Load()}
	if got != b {
		t.Fatalf("restore order changed: got %v want %v", got, b)
	}
}

func TestObserveConfigRefusesWithoutResearch(t *testing.T) {
	open := func() bool { return false }
	c := &chimeramorph.DeviceConfig{}
	budget := &chimeramorph.V1134Budget{}
	peer := &chimeramorph.PeerRuntime{}
	if ObserveConfig(nil, budget, peer, chimeramorph.V102AuthenticatedIncoming, open) || ObserveConfig(c, nil, peer, chimeramorph.V102AuthenticatedIncoming, open) || ObserveConfig(c, budget, nil, chimeramorph.V102AuthenticatedIncoming, open) {
		t.Fatal("missing inputs dispatched research")
	}
	if ObserveConfig(c, budget, peer, chimeramorph.V102AuthenticatedIncoming, open) {
		t.Fatal("research dispatched while the research stage is off")
	}
	PublishBundle(c, true)
	if ObserveConfig(c, budget, peer, chimeramorph.V102AuthenticatedIncoming, func() bool { return true }) {
		t.Fatal("research dispatched for a closed device")
	}
	if ObserveConfig(c, budget, peer, chimeramorph.V102AuthenticatedIncoming, open) {
		t.Fatal("research dispatched for a peer without a research owner")
	}
}

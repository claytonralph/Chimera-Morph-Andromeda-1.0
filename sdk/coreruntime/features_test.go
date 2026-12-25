// SPDX-License-Identifier: Apache-2.0

package coreruntime

import (
	"testing"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/configengine/profile"
	morph "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/morphengine/morph"
)

// Regression: the profile projection used to set Observer and Survival but
// not the Fusion/Cognitive stages, so Survival could never become active.
func TestProfileObserverChainReachesSurvival(t *testing.T) {
	i := profile.InterfaceConfig{ChimeraMorph: true, ChimeraObserver: true, ChimeraSurvival: true, ChimeraMemory: true}
	f := FromProfile(i)
	c, err := f.DeviceConfig()
	if err != nil {
		t.Fatal(err)
	}
	if s := Stages(c); !s.Survival || !s.Memory || !s.Research {
		t.Fatalf("observer chain not reachable: %+v", s)
	}
	legacy := i.EngineConfiguration()
	if s := Stages(legacy); !s.Survival || !s.Memory {
		t.Fatalf("profile.EngineConfiguration observer chain not reachable: %+v", s)
	}
}

func TestObserverOnlyLeavesDownstreamStagesOff(t *testing.T) {
	c, err := Features{Observer: true}.DeviceConfig()
	if err != nil {
		t.Fatal(err)
	}
	if s := Stages(c); s.Survival || s.Research {
		t.Fatalf("unexpected stages %+v", s)
	}
	if !c.V932LiveFusion.Load() || !c.V94LiveCognitive.Load() {
		t.Fatal("observer correlation stages missing")
	}
}

func TestProfileProjectionMatchesCoreRuntime(t *testing.T) {
	i := profile.InterfaceConfig{ChimeraMorph: true, ChimeraGenome: true, ChimeraEvolution: true, ChimeraEvolutionSeconds: 900,
		ChimeraTiming: true, ChimeraObserver: true, ChimeraSurvival: true, ChimeraMemory: true,
		ChimeraPathIntelligence: true, ChimeraBulkHeadroom: true, ChimeraLivingPolicy: true, ChimeraShapingProfile: 3, ChimeraOuterMTU: 1400}
	app := i.EngineConfiguration()
	core, err := FromProfile(i).DeviceConfig()
	if err != nil {
		t.Fatal(err)
	}
	if Stages(app) != Stages(core) || !Stages(app).Research {
		t.Fatalf("stages app=%+v core=%+v", Stages(app), Stages(core))
	}
	if app.GenomeEvolutionInterval.Load() != 900 || core.GenomeEvolutionInterval.Load() != 900 {
		t.Fatal("evolution interval not projected")
	}
	for _, c := range []*morph.DeviceConfig{app, core} {
		if !c.PathIntelligence.Load() || !c.V62BulkHeadroom.Load() || !c.V70LivingPolicy.Load() || c.V64ShapingProfile.Load() != 3 || c.OuterPathMTU.Load() != 1400 {
			t.Fatal("shaping controls not projected")
		}
	}
}

// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package profile

import "testing"

func TestEngineConfigurationFlagsAndOwnership(t *testing.T) {
	cfg := InterfaceConfig{ChimeraMorph: true, ChimeraGenome: true, ChimeraEvolution: true, ChimeraObserver: true, ChimeraSurvival: true, ChimeraMemory: true, ChimeraSafety: true, ChimeraTiming: true, ChimeraMaxPadding: 64, ChimeraHourlyBudget: 1234, TimingJitterUS: 100, TimingGapUS: 200}
	a, b := cfg.EngineConfiguration(), cfg.EngineConfiguration()
	if !a.Enabled.Load() || !a.Adaptive.Load() || !a.Genome.Load() || !a.Behavioral.Load() || !a.GenomeEvolution.Load() || !a.V93LiveObserver.Load() || !a.V102LiveSurvival.Load() || !a.V103LiveMemory.Load() || !a.V6SafetyGuard.Load() || !a.TimingEnabled.Load() || !a.V61Scheduler.Load() || a.MaxPadding.Load() != 64 || a.GenomeHourlyBudget.Load() != 1234 || a.TimingJitterUS.Load() != 100 || a.TimingGapUS.Load() != 200 {
		t.Fatal("profile projection lost feature")
	}
	a.Enabled.Store(false)
	if !b.Enabled.Load() {
		t.Fatal("configuration shared across device instances")
	}
	c := InterfaceConfig{}.EngineConfiguration()
	if c.Enabled.Load() || c.Genome.Load() || c.V93LiveObserver.Load() || c.TimingEnabled.Load() {
		t.Fatal("default enabled a feature")
	}
}

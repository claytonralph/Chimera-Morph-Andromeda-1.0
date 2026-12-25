// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package profile

import (
	genome "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/genomeengine/genome"
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/morphengine"
	morph "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/morphengine/morph"
)

// EngineConfiguration projects validated neutral profile settings into existing engine configuration. It does not activate a backend.
func (cfg InterfaceConfig) EngineConfiguration() *morph.DeviceConfig {
	deviceConfig := &morph.DeviceConfig{}
	deviceConfig.Enabled.Store(cfg.ChimeraMorph)
	deviceConfig.Adaptive.Store(cfg.ChimeraMorph)
	deviceConfig.MaxPadding.Store(cfg.ChimeraMaxPadding)
	deviceConfig.Genome.Store(cfg.ChimeraGenome)
	deviceConfig.Behavioral.Store(cfg.ChimeraGenome)
	deviceConfig.GenomePolicyV2.Store(morph.PolicyBalanced)
	evolution := cfg.ChimeraEvolutionSeconds
	if evolution == 0 {
		evolution = genome.DefaultEvolutionIntervalSeconds
	}
	// Peers read both values at creation; publishing only the flag left every
	// peer on the built-in default regardless of the configured interval.
	deviceConfig.PublishGenomeEvolution(cfg.ChimeraEvolution, evolution)
	deviceConfig.GenomeHourlyBudget.Store(cfg.ChimeraHourlyBudget)
	deviceConfig.GenomeTokenCapacity.Store(cfg.ChimeraTokenCapacity)
	deviceConfig.GenomeTokenRefill.Store(cfg.ChimeraTokenRate)
	deviceConfig.V93LiveObserver.Store(cfg.ChimeraObserver)
	// Fusion and Cognitive are the read-only correlation stages between the
	// observer and Survival. Without them morphengine.Stages can never report
	// Survival, Memory or any downstream stage as active.
	deviceConfig.V932LiveFusion.Store(cfg.ChimeraObserver)
	deviceConfig.V94LiveCognitive.Store(cfg.ChimeraObserver)
	deviceConfig.V102LiveSurvival.Store(cfg.ChimeraSurvival)
	deviceConfig.V103LiveMemory.Store(cfg.ChimeraMemory)
	deviceConfig.V6SafetyGuard.Store(cfg.ChimeraSafety)
	deviceConfig.TimingEnabled.Store(cfg.ChimeraTiming)
	deviceConfig.V61Scheduler.Store(cfg.ChimeraTiming)
	deviceConfig.TimingJitterUS.Store(cfg.TimingJitterUS)
	deviceConfig.TimingGapUS.Store(cfg.TimingGapUS)
	deviceConfig.TimingMinSleepUS.Store(cfg.TimingMinSleepUS)
	deviceConfig.TimingPrecisionSpinUS.Store(cfg.TimingPrecisionSpinUS)
	deviceConfig.PathIntelligence.Store(cfg.ChimeraPathIntelligence)
	deviceConfig.V62BulkHeadroom.Store(cfg.ChimeraBulkHeadroom)
	deviceConfig.V70LivingPolicy.Store(cfg.ChimeraLivingPolicy)
	deviceConfig.V64ShapingProfile.Store(cfg.ChimeraShapingProfile)
	deviceConfig.OuterPathMTU.Store(cfg.ChimeraOuterMTU)
	// The read-only BioCore research chain (shadow, reflex, Genome stage,
	// experiments, recovery, safety, preflight, audit, snapshot) follows the
	// complete observer chain, as in coreruntime.FromProfile.
	if cfg.ChimeraObserver && cfg.ChimeraSurvival && cfg.ChimeraMemory {
		morphengine.PublishBundle(deviceConfig, true)
	}
	return deviceConfig
}

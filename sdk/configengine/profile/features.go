// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package profile

import (
	"fmt"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/genomeengine/genome"
)

// ValidateFeatureDependencies checks the existing typed feature prerequisites.
// Successful validation does not permit activation.
func (i InterfaceConfig) ValidateFeatureDependencies() error {
	if (i.ChimeraGenome || i.ChimeraTiming || i.ChimeraSafety) && !i.ChimeraMorph {
		return fmt.Errorf("Chimera runtime features require ChimeraMorph=true")
	}
	if (i.ChimeraSurvival || i.ChimeraMemory) && !i.ChimeraObserver {
		return fmt.Errorf("ChimeraSurvival and ChimeraMemory require ChimeraObserver=true")
	}
	if i.ChimeraEvolution && !i.ChimeraGenome {
		return fmt.Errorf("ChimeraEvolution requires ChimeraGenome=true")
	}
	if i.ChimeraEvolutionSeconds != 0 {
		if !i.ChimeraEvolution {
			return fmt.Errorf("ChimeraEvolutionSeconds requires ChimeraEvolution=true")
		}
		if i.ChimeraEvolutionSeconds < genome.MinEvolutionIntervalSeconds || i.ChimeraEvolutionSeconds > genome.MaxEvolutionIntervalSeconds {
			return fmt.Errorf("ChimeraEvolutionSeconds must be %d..%d", genome.MinEvolutionIntervalSeconds, genome.MaxEvolutionIntervalSeconds)
		}
	}
	if (i.ChimeraPathIntelligence || i.ChimeraOuterMTU != 0 || i.TimingMinSleepUS != 0 || i.TimingPrecisionSpinUS != 0) && !i.ChimeraMorph {
		return fmt.Errorf("Morph shaping controls require ChimeraMorph=true")
	}
	if (i.ChimeraBulkHeadroom || i.ChimeraLivingPolicy || i.ChimeraShapingProfile != 0) && !(i.ChimeraMorph && i.ChimeraTiming) {
		return fmt.Errorf("ChimeraBulkHeadroom, ChimeraLivingPolicy and ChimeraShapingProfile require ChimeraMorph and ChimeraTiming")
	}
	if i.ChimeraShapingProfile > 3 {
		return fmt.Errorf("ChimeraShapingProfile must be legacy, balanced, performance or diversity")
	}
	if i.ChimeraOuterMTU != 0 && (i.ChimeraOuterMTU < 576 || i.ChimeraOuterMTU > 9000) {
		return fmt.Errorf("ChimeraOuterMTU must be 0 or 576..9000")
	}
	if i.TimingMinSleepUS > 1000 || i.TimingPrecisionSpinUS > 200 {
		return fmt.Errorf("ChimeraTimingMinSleepUS must be 0..1000 and ChimeraTimingSpinUS 0..200")
	}
	return i.validateMobilityMode()
}

// MobilityActive reports whether endpoint mobility was requested.
func (i InterfaceConfig) MobilityActive() bool {
	return i.MobilityMode != "" && i.MobilityMode != "off"
}

func (i InterfaceConfig) validateMobilityMode() error {
	switch i.MobilityMode {
	case "", "off":
		if i.MobilityIntervalSeconds != 0 {
			return fmt.Errorf("ChimeraHopInterval requires ChimeraMobilityMode")
		}
		return nil
	case "porthop", "iphop":
		if i.MobilityIntervalSeconds < 30 || i.MobilityIntervalSeconds > 3600 {
			return fmt.Errorf("ChimeraMobilityMode=%s requires ChimeraHopInterval 30..3600", i.MobilityMode)
		}
	case "failover", "verifiedip":
		if i.MobilityIntervalSeconds != 0 {
			return fmt.Errorf("ChimeraMobilityMode=%s takes no ChimeraHopInterval", i.MobilityMode)
		}
	default:
		return fmt.Errorf("ChimeraMobilityMode must be off, porthop, iphop, failover or verifiedip")
	}
	if !i.ChimeraMobility {
		return fmt.Errorf("ChimeraMobilityMode requires ChimeraMobility=true")
	}
	if i.Carrier.Mode != "" && i.Carrier.Mode != "direct" {
		return fmt.Errorf("ChimeraMobilityMode requires the direct carrier")
	}
	return nil
}

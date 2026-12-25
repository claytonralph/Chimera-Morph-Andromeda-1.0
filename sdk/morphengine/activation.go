// SPDX-License-Identifier: Apache-2.0

package morphengine

import chimeramorph "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/morphengine/morph"

// ActiveStages reports one read-only research activation chain. Each stage
// is strictly downstream of earlier stages, as in the V11.246 device logic.
type ActiveStages struct{ Survival, Memory, Genome, Experiments, Recovery, Safety, Preflight, Research bool }

func Stages(c *chimeramorph.DeviceConfig) ActiveStages {
	a := ActiveStages{}
	a.Survival = c.V102LiveSurvival.Load() && c.V94LiveCognitive.Load() && c.V932LiveFusion.Load() && c.V93LiveObserver.Load()
	a.Memory = c.V103LiveMemory.Load() && a.Survival
	a.Genome = c.V104LiveGenome.Load() && a.Memory
	a.Experiments = c.V105LiveExperiments.Load() && a.Genome
	a.Recovery = c.V106LiveRecovery.Load() && a.Experiments
	a.Safety = c.V107LiveSafety.Load() && a.Recovery
	a.Preflight = c.V108Preflight.Load() && a.Safety
	a.Research = c.V110SnapshotGate.Load() && c.V109ConsistencyAudit.Load() && a.Preflight && c.V93LiveObserver.Load()
	return a
}

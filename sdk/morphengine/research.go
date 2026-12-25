// SPDX-License-Identifier: Apache-2.0

// V11.247: entire read-only Morph/Genome research evaluation and dispatch
// executes in independent Core without importing the device or its peers.
package morphengine

import (
	chimeramorph "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/morphengine/morph"
	"time"
)

// ObserveConfig is Observe for hosts that own the device configuration and
// research budget separately (for example the dataplane packet runtime). It
// returns whether a bounded read-only research worker was dispatched.
func ObserveConfig(config *chimeramorph.DeviceConfig, budget *chimeramorph.V1134Budget, peer *chimeramorph.PeerRuntime, kind chimeramorph.V102Kind, isClosed func() bool) bool {
	if config == nil || budget == nil || peer == nil || isClosed() || !Stages(config).Research || peer.V1125 == nil {
		return false
	}
	started := time.Now()
	generation := config.V1125ConfigGeneration.Load()
	return chimeramorph.V1134Dispatch(budget, peer.V1125, started, func(token uint64) {
		if isClosed() || !Stages(config).Research ||
			generation != config.V1125ConfigGeneration.Load() {
			peer.V1125.AbortOwned(token, time.Now(), "configuration_changed_before_assessment")
			return
		}
		evaluateResearch(config, peer, token, kind, started, generation)
	})
}

func evaluateResearch(config *chimeramorph.DeviceConfig, peer *chimeramorph.PeerRuntime, token uint64, kind chimeramorph.V102Kind, started time.Time, generation uint64) {
	observer := peer.V1010.Snapshot()
	survival := peer.V102.Read()
	memory := peer.V103.Read()
	fused, err := peer.V1010.FusedSnapshot()
	if err != nil {
		fused = chimeramorph.V1011FusedReadout{}
	}
	cognitive := chimeramorph.V1012AssessReadOnly(fused)
	genome := chimeramorph.V104AssessReadOnly(Stages(config).Genome, cognitive, survival, memory)
	experiment := chimeramorph.V105AssessReadOnly(Stages(config).Experiments, genome, memory)
	// V11.30: the actual V9.5 chain is exercised in this asynchronous worker,
	// with no guessed V73 operator, peer or path authority.
	genomeExecution := chimeramorph.V1130GenomeReadout{State: "disabled", Reason: "genome_research_off", LiveAuthority: "none"}
	if Stages(config).Genome {
		genomeExecution = peer.V1010.GenomeResearchSnapshot()
	}

	// Source-local guard and reflex are sampled from the existing components.
	// A before/after equality test is NOT a transactional or ABA-safe capture.
	capture := func() chimeramorph.V84Endpoint {
		path, reductions := peer.Path.Snapshot()
		guard := peer.SafetyGuard.Snapshot(time.Now())
		recover := peer.Path.RecoverySnapshot()
		return chimeramorph.V84Endpoint{
			FeedbackLevel: peer.Feedback.Level(), PathCeiling: path,
			PathReductions: reductions, GuardTrips: guard.Trips,
			GuardSuspended: guard.Suspended, PacingSuspended: guard.PacingSuspended,
			OversizeLatched: guard.OversizeLatched, PathRecoveryPending: recover.Pending,
		}
	}
	beforeGuard := capture()
	afterGuard := capture()
	finished := time.Now()
	window := chimeramorph.AssessTelemetryWindowV83(chimeramorph.V83TelemetryWindow{Started: started, Finished: finished, Reviewed: finished})
	consistency := chimeramorph.AssessConsistencyV84(window, beforeGuard, afterGuard)
	pulse := chimeramorph.V82LocalPulse{
		CapturedAt: finished, FeedbackLevel: afterGuard.FeedbackLevel,
		GuardSuspended: afterGuard.GuardSuspended, PacingSuspended: afterGuard.PacingSuspended,
		OversizeLatched: afterGuard.OversizeLatched, PathRecoveryPending: afterGuard.PathRecoveryPending,
	}
	reflex := chimeramorph.EvaluateConsistentReflexV841(window, consistency, pulse, finished)
	recovery := chimeramorph.V106AssessReadOnly(Stages(config).Recovery, survival, memory, reflex)
	safety := chimeramorph.V107AssessReadOnly(Stages(config).Safety, chimeramorph.V107SafetyInput{
		Cognitive: cognitive, Survival: survival, Memory: memory, Genome: genome,
		Experiment: experiment, Recovery: recovery,
		LocalGuardActive:    afterGuard.GuardSuspended || afterGuard.OversizeLatched,
		PathRecoveryPending: afterGuard.PathRecoveryPending,
	})
	observerAfter := peer.V1010.Snapshot()
	survivalAfter := peer.V102.Read()
	memoryAfter := peer.V103.Read()
	// SET can overlap this packet-path assessment; retain only blocked/caution
	// evidence when the generation changed anywhere across evaluation.
	stable := consistency.State == "endpoint_states_unchanged" &&
		generation == config.V1125ConfigGeneration.Load() && Stages(config).Research
	peer.V1125.FinishOwned(token, chimeramorph.V1125Event{
		ConfigGeneration: generation, Kind: kind, BeforeObserver: observer, AfterObserver: observerAfter,
		BeforeSurvival: survival, AfterSurvival: survivalAfter,
		BeforeMemory: memory, AfterMemory: memoryAfter, Fusion: fused,
		Cognitive: cognitive, Safety: safety, GuardStable: stable, GenomeExecution: genomeExecution,
	}, time.Now())
}

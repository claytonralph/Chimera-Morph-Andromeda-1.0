// SPDX-License-Identifier: Apache-2.0

// V11.30: real V9.5 genome evolver lifecycle integrated with the local
// observer's evidence hub. No operator/peer/path authority is synthesized.
package chimeramorph

import (
	"errors"
)

// V1130GenomeResearch owns the original fusion -> V94 -> V941 -> V95 chain.
// Its hub is owned by a single V1010 observer epoch. It holds no sockets,
// actuators, peer identities or credentials.
type V1130GenomeResearch struct {
	fusion      *V932Fusion
	core        *V94Core
	explorer    *V941Explorer
	evolver     *V95Evolver
	memory      *V96Memory
	coordinator *V97Coordinator
	survivalLab *V1132SurvivalResearch
}

type V1130GenomeReadout struct {
	Initialized                    bool
	State                          string
	Reason                         string
	Context                        V94Context
	Observed                       int
	Proposals                      int // actual offline study proposals, NEVER live profile changes
	LiveAuthority                  string
	MemoryInitialized              bool
	CoordinatorInitialized         bool
	SyntheticStudies               int
	VerifiedMemoryRecords          int
	ExperimentState                string
	SurvivalPlannerInitialized     bool
	SurvivalCoordinatorInitialized bool
	SurvivalSyntheticComparisons   uint32
	SurvivalState                  string
}

func NewV1130GenomeResearch(hub *V93Hub) (*V1130GenomeResearch, error) {
	fusion, err := NewV932Fusion(hub)
	if err != nil {
		return nil, err
	}
	core, err := NewV94Core(fusion)
	if err != nil {
		return nil, err
	}
	explorer, err := NewV941Explorer(core)
	if err != nil {
		return nil, err
	}
	evolver, err := NewV95Evolver(explorer)
	if err != nil {
		return nil, err
	}
	// V11.31: instantiate original V9.6/V9.7, scoped to the same observer epoch.
	memory, err := NewV96Memory(hub.scope.Network)
	if err != nil {
		evolver.Stop()
		core.Stop()
		return nil, err
	}
	coordinator, err := NewV97Coordinator(evolver, memory)
	if err != nil {
		memory.Stop()
		evolver.Stop()
		core.Stop()
		return nil, err
	}
	survivalLab, err := NewV1132SurvivalResearch(hub.scope.Epoch)
	if err != nil {
		coordinator.Stop()
		core.Stop()
		return nil, err
	}
	return &V1130GenomeResearch{fusion: fusion, core: core, explorer: explorer, evolver: evolver,
		memory: memory, coordinator: coordinator, survivalLab: survivalLab}, nil
}

// ReviewLive calls the real original V9.4 and V9.5 research paths, but with
// deliberately absent study authority. The existence of a VPN peer, a local
// receive event or an opt-in diagnostic flag is NOT a verified path or
// permission to perform an experiment. No proposal can be issued by this API.
func (r *V1130GenomeResearch) ReviewLive() V1130GenomeReadout {
	out := V1130GenomeReadout{State: "disabled", Reason: "research_not_initialized", LiveAuthority: "none"}
	if r == nil || r.fusion == nil || r.evolver == nil {
		return out
	}
	out.Initialized = true
	out.MemoryInitialized = r.memory != nil
	out.CoordinatorInitialized = r.coordinator != nil
	if r.survivalLab != nil {
		survival := r.survivalLab.Snapshot()
		out.SurvivalPlannerInitialized = survival.Initialized
		out.SurvivalCoordinatorInitialized = survival.Initialized
		out.SurvivalSyntheticComparisons = survival.SyntheticComparisons
		out.SurvivalState = survival.State
	}
	if r.coordinator != nil {
		// This invokes the real V97 admission gate; live observations alone
		// provide no operator/peer/path authorization for new experiments.
		_, er := r.coordinator.Next(V73Authority{}, 2)
		if !errors.Is(er, ErrV97Rejected) {
			out.State, out.Reason = "blocked", "unexpected_experiment_without_authority"
			return out
		}
		out.SyntheticStudies = len(r.coordinator.Journal())
		out.ExperimentState = "ready_for_verified_offline_studies"
	}
	out.State, out.Reason = "abstain", "independent_study_authority_required"
	fusion, err := r.fusion.Evaluate()
	if err != nil {
		out.State, out.Reason = "blocked", "invalid_or_expired_observation"
		return out
	}
	out.Observed, out.Context = fusion.RecentEvents, v94Context(fusion)
	if r.memory != nil {
		// Use exactly the fused observation clock, also for synthetic replays.
		out.VerifiedMemoryRecords = len(r.memory.Snapshot(fusion.AssessedAt))
	}
	// Real V94/V941/V95 code runs, with fail-closed nonauthority.
	_, _ = r.core.Assess(V73Authority{}, 2)
	_, _ = r.explorer.NextStudy(V73Authority{}, 2)
	if _, err = r.evolver.Propose(V73Authority{}, 2); !errors.Is(err, ErrV95Rejected) {
		out.State, out.Reason = "blocked", "unexpected_genome_proposal_without_authority"
	}
	return out
}

// ProposeVerifiedOffline is intended ONLY for a separately controlled,
// locally instrumented research harness that supplies independently verified
// authority and trustworthy evidence. The device never invokes this method.
func (r *V1130GenomeResearch) ProposeVerifiedOffline(a V73Authority, trafficClass uint8) (V95Proposal, error) {
	if r == nil || r.evolver == nil {
		return V95Proposal{}, ErrV95Rejected
	}
	return r.evolver.Propose(a, trafficClass)
}

func (r *V1130GenomeResearch) Stop() {
	if r == nil {
		return
	}
	if r.survivalLab != nil {
		r.survivalLab.Stop()
	}
	if r.coordinator != nil {
		r.coordinator.Stop()
	} else {
		if r.evolver != nil {
			r.evolver.Stop()
		}
		if r.memory != nil {
			r.memory.Stop()
		}
	}
	if r.core != nil {
		r.core.Stop()
	}
}

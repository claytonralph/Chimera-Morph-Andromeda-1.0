// SPDX-License-Identifier: Apache-2.0

// V9.7 Autonomous Experimentation is an OFFLINE, advisory-only coordinator.
// Synthetic outcomes are never admitted into V94 trusted measurements or V96 memory.
package chimeramorph

import (
	"errors"
	"sync"
	"time"
)

const (
	V97MaxSamples = 64
	V97MaxJournal = 64
)

var ErrV97Rejected = errors.New("v9.7 rejected invalid, stale, replayed or unauthorized offline experiment")

// V97Experiment binds a proposed genome to a single existing V95 proposal.
// Reference is an optional, context-matched HISTORICAL research hypothesis,
// not an active policy or a trusted measurement.
type V97Experiment struct {
	Proposal      V95Proposal
	Reference     V95Genome
	HasReference  bool
	MemorySamples int
	Reason        string
	LiveAuthority string
}

// V97SyntheticSample contains EXPLICITLY INVENTED model scores, not network
// observations. Each 0..1000 value is a dimensionless model coefficient.
type V97SyntheticSample struct {
	BaselineScore  int32
	PaddingPenalty int32
	RetryBenefit   int32
	WindowBenefit  int32
}

type V97Simulation struct {
	ExperimentID  uint64
	Genome        V95Genome
	Samples       int
	BaselineMean  int32
	CandidateMean int32
	Delta         int32
	EvidenceKind  string
	LiveAuthority string
}

// V97Coordinator owns the provided evolver and memory until Stop. It never
// creates sockets, changes packet processing, or converts model scores to
// trusted V94Study records. Verification of REAL local studies is separate.
type V97Coordinator struct {
	mu        sync.Mutex
	evolver   *V95Evolver
	memory    *V96Memory
	plans     map[uint64]V97Experiment
	simulated map[uint64]bool
	journal   []V97Simulation
	stopped   bool
}

func NewV97Coordinator(e *V95Evolver, m *V96Memory) (*V97Coordinator, error) {
	if e == nil || m == nil || e.explorer == nil || e.scope.Network == (V75NetworkID{}) || e.scope.Network != m.network {
		return nil, ErrV97Rejected
	}
	return &V97Coordinator{evolver: e, memory: m, plans: make(map[uint64]V97Experiment), simulated: make(map[uint64]bool)}, nil
}

// Next requests a fresh, authorized V95 proposal. A recalled V96 genome can
// be used as a research COMPARATOR; it never overwrites the proposal ID or
// silently becomes its submitted genome.
func (c *V97Coordinator) Next(a V73Authority, class uint8) (V97Experiment, error) {
	if c == nil || !v88Authorized(a) || class < 1 || class > 3 {
		return V97Experiment{}, ErrV97Rejected
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return V97Experiment{}, ErrV97Rejected
	}
	for id, old := range c.plans {
		if !old.Proposal.CreatedAt.IsZero() {
			if assessment, er := c.evolver.explorer.core.fusion.Evaluate(); er == nil && (assessment.AssessedAt.Before(old.Proposal.CreatedAt) || assessment.AssessedAt.Sub(old.Proposal.CreatedAt) >= V95ProposalTTL) {
				delete(c.plans, id)
				delete(c.simulated, id)
			}
		}
	}
	p, err := c.evolver.Propose(a, class)
	if err != nil || p.LiveAuthority != "none" || !p.Genome.Valid() {
		return V97Experiment{}, ErrV97Rejected
	}
	x := V97Experiment{Proposal: p, Reason: "new bounded offline genome", LiveAuthority: "none"}
	if advice, er := c.memory.Suggest(p.Context, class, p.Genome.Profile, p.CreatedAt); er == nil && advice.Samples >= 2 && advice.WeightedMean > 0 && advice.Genome.Valid() {
		x.Reference = advice.Genome
		x.HasReference = true
		x.MemorySamples = advice.Samples
		x.Reason = "compare with replicated historical hypothesis; fresh verification required"
	}
	c.plans[p.ID] = x
	return x, nil
}

func v97ValidSamples(samples []V97SyntheticSample) bool {
	if len(samples) < 2 || len(samples) > V97MaxSamples {
		return false
	}
	for _, s := range samples {
		if s.BaselineScore < 0 || s.BaselineScore > 1000 || s.PaddingPenalty < 0 || s.PaddingPenalty > 1000 || s.RetryBenefit < 0 || s.RetryBenefit > 1000 || s.WindowBenefit < 0 || s.WindowBenefit > 1000 {
			return false
		}
	}
	return true
}

func v97ClampScore(n int64) int64 {
	if n < 0 {
		return 0
	}
	if n > 1000 {
		return 1000
	}
	return n
}

// Simulate evaluates a bounded, reproducible synthetic model. It does not
// invoke V95.Record or V96.Capture. No synthetic outcome can enter memory.
// An experiment is simulated once to keep the journal non-amplifiable.
func (c *V97Coordinator) Simulate(x V97Experiment, samples []V97SyntheticSample, a V73Authority, now time.Time) (V97Simulation, error) {
	if c == nil || !v88Authorized(a) || !v97ValidSamples(samples) || now.IsZero() {
		return V97Simulation{}, ErrV97Rejected
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return V97Simulation{}, ErrV97Rejected
	}
	prior, ok := c.plans[x.Proposal.ID]
	if !ok || prior != x || c.simulated[x.Proposal.ID] || now.Before(x.Proposal.CreatedAt) || now.Sub(x.Proposal.CreatedAt) >= V95ProposalTTL {
		return V97Simulation{}, ErrV97Rejected
	}
	// A cancelled or stopped experiment cannot produce new simulation reports.
	c.evolver.mu.Lock()
	_, pending := c.evolver.pending[x.Proposal.ID]
	stopped := c.evolver.stopped
	c.evolver.mu.Unlock()
	if stopped || !pending {
		return V97Simulation{}, ErrV97Rejected
	}
	assessment, err := c.evolver.explorer.core.fusion.Evaluate()
	if err != nil || v94Context(assessment) != x.Proposal.Context || assessment.AssessedAt.After(now) || now.Sub(assessment.AssessedAt) > V94MaxObservationAge {
		return V97Simulation{}, ErrV97Rejected
	}
	genome := x.Proposal.Genome
	var base, candidate int64
	for _, s := range samples {
		base += int64(s.BaselineScore)
		// Model-only arbitrary coefficients, not simulated packet delivery.
		score := int64(s.BaselineScore) - int64(genome.PaddingBudgetPercent)*int64(s.PaddingPenalty)/25 +
			int64(genome.RecoveryRetryBudget)*int64(s.RetryBenefit)/6 +
			int64(genome.StudyWindowSeconds)*int64(s.WindowBenefit)/30
		candidate += v97ClampScore(score)
	}
	n := int64(len(samples))
	result := V97Simulation{ExperimentID: x.Proposal.ID, Genome: genome, Samples: len(samples), BaselineMean: int32(base / n), CandidateMean: int32(candidate / n), Delta: int32((candidate - base) / n), EvidenceKind: "synthetic_model_only", LiveAuthority: "none"}
	c.simulated[x.Proposal.ID] = true
	if len(c.journal) == V97MaxJournal {
		c.journal = c.journal[1:]
	}
	c.journal = append(c.journal, result)
	return result, nil
}

// AdmitVerified is the ONLY path from the coordinator to V96 memory. It calls
// the pre-existing V95/V94 source-gated admission for actual trusted-local
// paired studies. It does NOT accept V97Simulation and does not infer that an
// authenticated peer actually received traffic.
func (c *V97Coordinator) AdmitVerified(id uint64, gate V75SourceGate, a V73Authority, study V94Study, now time.Time) (int, error) {
	if c == nil || !v88Authorized(a) || now.IsZero() {
		return 0, ErrV97Rejected
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped || c.plans[id].Proposal.ID != id {
		return 0, ErrV97Rejected
	}
	if study.ObservedAt.After(now) || now.Sub(study.ObservedAt) > V94MaxObservationAge {
		return 0, ErrV97Rejected
	}
	if err := c.evolver.Record(id, gate, a, study); err != nil {
		return 0, ErrV97Rejected
	}
	delete(c.plans, id)
	delete(c.simulated, id)
	added, err := c.memory.Capture(c.evolver, now)
	if err != nil {
		return 0, err
	}
	return added, nil
}

func (c *V97Coordinator) Journal() []V97Simulation {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]V97Simulation(nil), c.journal...)
}

func (c *V97Coordinator) Stop() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return
	}
	c.stopped = true
	c.plans = nil
	c.simulated = nil
	c.journal = nil
	c.evolver.Stop()
	c.memory.Stop()
}

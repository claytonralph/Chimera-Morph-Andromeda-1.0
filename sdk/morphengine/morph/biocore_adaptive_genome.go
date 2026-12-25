// SPDX-License-Identifier: Apache-2.0

// V9.5 Adaptive Genome: bounded, context-aware OFFLINE research proposals.
// This package has no sockets, packet hooks, live configuration access, or
// cryptographic authority. A genome is a proposed experiment, not a policy.
package chimeramorph

import (
	"errors"
	"sync"
	"time"
)

const (
	V95MaxOutstanding = 16
	V95MaxHistory     = 64
	V95ProposalTTL    = 30 * time.Second
	V95MemoryTTL      = time.Hour
)

var ErrV95Rejected = errors.New("v9.5 rejected unverified or unauthorized genome experiment")

// V95Genome contains illustrative research knobs, not transport configuration.
// Boundaries deliberately exclude keys, handshake parameters, endpoints and
// routing. The real safety kernel, not this object, owns live permissions.
type V95Genome struct {
	Profile              ShapingProfile
	PaddingBudgetPercent uint8 // 0..25, offline test overhead budget
	StudyWindowSeconds   uint8 // 5..30, experimental observation window
	RecoveryRetryBudget  uint8 // 1..6, simulated attempts
}

func (g V95Genome) Valid() bool {
	return v94CandidateOK(g.Profile) && g.PaddingBudgetPercent <= 25 &&
		g.StudyWindowSeconds >= 5 && g.StudyWindowSeconds <= 30 &&
		g.RecoveryRetryBudget >= 1 && g.RecoveryRetryBudget <= 6
}

// V95Proposal grants NO live authority and contains no live configuration key.
// Its serial is an instance-scoped study correlation ID, not an auth token.
type V95Proposal struct {
	ID            uint64
	Scope         V93Scope
	Context       V94Context
	TrafficClass  uint8
	Genome        V95Genome
	CreatedAt     time.Time
	Reason        string
	LiveAuthority string
}

type V95Result struct {
	Proposal   V95Proposal
	ObservedAt time.Time
	Advantage  int32 // validated local-test quality delta, not peer goodput
}

type V95Evolver struct {
	mu       sync.Mutex
	explorer *V941Explorer
	scope    V93Scope
	next     uint64
	pending  map[uint64]V95Proposal
	history  []V95Result
	stopped  bool
}

func NewV95Evolver(explorer *V941Explorer) (*V95Evolver, error) {
	if explorer == nil || explorer.core == nil || explorer.core.fusion == nil ||
		explorer.core.fusion.hub == nil || explorer.core.scope.Epoch == 0 {
		return nil, ErrV95Rejected
	}
	return &V95Evolver{explorer: explorer, scope: explorer.core.scope,
		pending: make(map[uint64]V95Proposal)}, nil
}

func v95Clamp(v, low, high int) uint8 {
	if v < low {
		v = low
	}
	if v > high {
		v = high
	}
	return uint8(v)
}

// v95Mutate explores ONE dimension per proposal; it never rewrites its own
// bounds. Deterministic mutations are deliberately replayable in offline tests.
func v95Mutate(g V95Genome, step uint64) V95Genome {
	switch step % 7 {
	case 0: // sample the seed unmodified
	case 1:
		g.PaddingBudgetPercent = v95Clamp(int(g.PaddingBudgetPercent)+3, 0, 25)
	case 2:
		g.PaddingBudgetPercent = v95Clamp(int(g.PaddingBudgetPercent)-3, 0, 25)
	case 3:
		g.StudyWindowSeconds = v95Clamp(int(g.StudyWindowSeconds)+5, 5, 30)
	case 4:
		g.StudyWindowSeconds = v95Clamp(int(g.StudyWindowSeconds)-5, 5, 30)
	case 5:
		g.RecoveryRetryBudget = v95Clamp(int(g.RecoveryRetryBudget)+1, 1, 6)
	case 6:
		g.RecoveryRetryBudget = v95Clamp(int(g.RecoveryRetryBudget)-1, 1, 6)
	}
	return g
}

func (e *V95Evolver) prune(now time.Time) {
	for id, p := range e.pending {
		if now.Before(p.CreatedAt) || now.Sub(p.CreatedAt) >= V95ProposalTTL {
			delete(e.pending, id)
		}
	}
	keep := e.history[:0]
	for _, r := range e.history {
		if !now.Before(r.ObservedAt) && now.Sub(r.ObservedAt) < V95MemoryTTL {
			keep = append(keep, r)
		}
	}
	e.history = keep
}

// seed selects a genome only after at least two matched, positive local
// outcomes for the same context/class/profile. One lucky measurement cannot
// determine the next generation. History is not a permission or trust source.
func (e *V95Evolver) seed(ctx V94Context, class uint8, profile ShapingProfile) V95Genome {
	base := V95Genome{Profile: profile, PaddingBudgetPercent: 12,
		StudyWindowSeconds: 15, RecoveryRetryBudget: 3}
	type stat struct {
		g   V95Genome
		n   int
		sum int64
	}
	var stats []stat
	for _, r := range e.history {
		if r.Proposal.Context != ctx || r.Proposal.TrafficClass != class ||
			r.Proposal.Genome.Profile != profile {
			continue
		}
		found := -1
		for i := range stats {
			if stats[i].g == r.Proposal.Genome {
				found = i
				break
			}
		}
		if found < 0 {
			stats = append(stats, stat{g: r.Proposal.Genome})
			found = len(stats) - 1
		}
		stats[found].n++
		stats[found].sum += int64(r.Advantage)
	}
	var bestMean int64
	for _, s := range stats {
		if s.n < 2 {
			continue
		}
		mean := s.sum / int64(s.n)
		if mean > bestMean {
			bestMean, base = mean, s.g
		}
	}
	return base
}

// Propose only prepares an experiment. Current fusion and authorization are
// rechecked after planning to avoid approving a changed evidence context.
func (e *V95Evolver) Propose(a V73Authority, class uint8) (V95Proposal, error) {
	if e == nil || e.explorer == nil {
		return V95Proposal{}, ErrV95Rejected
	}
	plan, err := e.explorer.NextStudy(a, class)
	if err != nil || (plan.Mode != "explore" && plan.Mode != "replicate") {
		return V95Proposal{}, ErrV95Rejected
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stopped || !v88Authorized(a) || e.next == ^uint64(0) {
		return V95Proposal{}, ErrV95Rejected
	}
	c := e.explorer.core
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return V95Proposal{}, ErrV95Rejected
	}
	observation, err := c.fusion.Evaluate()
	if err != nil || v94Context(observation) != plan.Context ||
		(plan.Context != V94LocalReporting && plan.Context != V94DualReporting) ||
		observation.AssessedAt.Before(c.last) {
		return V95Proposal{}, ErrV95Rejected
	}
	e.prune(observation.AssessedAt)
	if len(e.pending) >= V95MaxOutstanding {
		return V95Proposal{}, ErrV95Rejected
	}
	genome := v95Mutate(e.seed(plan.Context, class, plan.Candidate), e.next)
	if !genome.Valid() {
		return V95Proposal{}, ErrV95Rejected
	}
	e.next++
	proposal := V95Proposal{ID: e.next, Scope: e.scope, Context: plan.Context,
		TrafficClass: class, Genome: genome, CreatedAt: observation.AssessedAt,
		Reason: plan.Reason, LiveAuthority: "none"}
	e.pending[proposal.ID] = proposal
	return proposal, nil
}

// Record accepts paired outcomes only after the existing V94 trusted-local
// ingress accepts them. The proposal ID binds a result to a particular genome;
// callers cannot record results for a nonexistent or expired candidate.
func (e *V95Evolver) Record(id uint64, gate V75SourceGate, a V73Authority, study V94Study) error {
	if e == nil {
		return ErrV95Rejected
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stopped || !v88Authorized(a) || !gate.OperatorEnabled || !gate.LocalInstrumentationVerified {
		return ErrV95Rejected
	}
	c := e.explorer.core
	assessment, err := c.fusion.Evaluate()
	if err != nil || (v94Context(assessment) != V94LocalReporting && v94Context(assessment) != V94DualReporting) {
		return ErrV95Rejected
	}
	e.prune(assessment.AssessedAt)
	proposal, ok := e.pending[id]
	if !ok || proposal.Context != v94Context(assessment) ||
		proposal.Scope != study.Scope || study.Candidate != proposal.Genome.Profile ||
		study.TrafficClass != proposal.TrafficClass ||
		study.ObservedAt.Before(proposal.CreatedAt) {
		return ErrV95Rejected
	}
	// V94 performs a second scope, replay, expiry, safety and quality review.
	if err := c.Record(gate, a, study); err != nil {
		return ErrV95Rejected
	}
	baseline, _ := v88Quality(study.Baseline)
	candidate, _ := v88Quality(study.Trial)
	delete(e.pending, id)
	if len(e.history) == V95MaxHistory {
		e.history = e.history[1:]
	}
	e.history = append(e.history, V95Result{Proposal: proposal, ObservedAt: assessment.AssessedAt,
		Advantage: int32(candidate) - int32(baseline)})
	return nil
}

// History returns a detached snapshot; it cannot authorize future experiments.
func (e *V95Evolver) History() []V95Result {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]V95Result, len(e.history))
	copy(out, e.history)
	return out
}

func (e *V95Evolver) Stop() {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stopped = true
	e.pending = nil
	e.history = nil
}

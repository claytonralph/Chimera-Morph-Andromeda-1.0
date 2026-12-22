// SPDX-License-Identifier: Apache-2.0

// V10.0 research integration. This is NOT a live adaptive transport.
// A condition is an offline harness label, not evidence of real connectivity.
package chimeramorph

import (
	"errors"
	"sync"
	"time"
)

const V100MaxHistory = 128

var ErrV100Rejected = errors.New("v10.0 rejected invalid, stale, replayed, or unauthorized integrated research")

// V100Input is supplied by an OFFLINE research harness. Origin describes the
// dataset, not an authenticated measurement. Real tunnel observations must
// enter via the V9.3 ingress and be independently evaluated.
type V100Input struct {
	Sequence  uint64
	At        time.Time
	Class     uint8
	Origin    V99Origin
	Condition V99Condition
}

// V100Record is immutable diagnostic evidence of an offline comparison. The
// finding evaluates recommendation compatibility, NOT connection recovery.
type V100Record struct {
	Scope            V93Scope
	Input            V100Input
	Advice           V98Advice
	Finding          V99Finding
	LiveAuthority    string
	OutcomesVerified bool
}

// v100EvidenceKey tracks trusted new measurements, not just clock advancement.
// Network hints alone cannot create additional scored samples.
type v100EvidenceKey struct {
	Sequences     [9]uint64
	TrialSequence uint64
	TrialState    V89State
	GuardActive   bool
}

// V100Coordinator joins an existing V9.8 planner and V9.9 evaluator through
// one monotone, scoped, serialized entry point. No sockets or live actuators.
type V100Coordinator struct {
	mu             sync.Mutex
	planner        *V98Planner
	evaluator      *V99Evaluator
	scope          V93Scope
	sequence       uint64
	lastAssessment time.Time
	lastAt         time.Time
	records        []V100Record
	lastEvidence   v100EvidenceKey
	hasEvidence    bool
	stopped        bool
}

func NewV100Coordinator(planner *V98Planner, evaluator *V99Evaluator) (*V100Coordinator, error) {
	if planner == nil || evaluator == nil || planner.fusion == nil || planner.fusion.hub == nil ||
		planner.trial == nil || planner.scope.Epoch == 0 || planner.scope != evaluator.scope ||
		planner.fusion.hub.scope != planner.scope || planner.scope.Network == (V75NetworkID{}) {
		return nil, ErrV100Rejected
	}
	// Claim both child components AND their shared upstream evidence sources.
	// Claim order is fixed: planner -> evaluator -> hub -> trial. Without the
	// upstream claims, two distinct planner/evaluator pairs could score the
	// same ledger and survival trial as two supposedly independent studies.
	hub := planner.fusion.hub
	trial := planner.trial
	planner.mu.Lock()
	defer planner.mu.Unlock()
	evaluator.mu.Lock()
	defer evaluator.mu.Unlock()
	hub.mu.Lock()
	defer hub.mu.Unlock()
	trial.mu.Lock()
	defer trial.mu.Unlock()
	if planner.stopped || planner.owner != nil || len(planner.history) != 0 || !planner.lastTime.IsZero() ||
		evaluator.stopped || evaluator.owner != nil || evaluator.summary.Total != 0 ||
		len(evaluator.findings) != 0 || !evaluator.lastAt.IsZero() ||
		hub.owner != nil || trial.owner != nil ||
		trial.network != planner.scope.Network || trial.epoch != planner.scope.Epoch ||
		trial.snapshot.State == V89Stopped || trial.snapshot.LastSequence != 0 ||
		hub.scope != planner.scope {
		return nil, ErrV100Rejected
	}
	c := &V100Coordinator{planner: planner, evaluator: evaluator, scope: planner.scope}
	planner.owner = c
	evaluator.owner = c
	hub.owner = c
	trial.owner = c
	return c, nil
}

func v100Authorized(a V73Authority) bool {
	return a.OperatorApproved && a.Enabled && a.AuthorizedPeer && a.PathVerified
}

// Step evaluates one NEW evidence snapshot. It requires the local harness to
// provide a strictly increasing sequence and assessment timestamp; polling the
// same snapshot cannot generate additional scored samples. A rejected input
// does not mutate the V9.9 evaluator. The V9.8 planner remains an independent
// stateful component and must not be used elsewhere while owned here.
func (c *V100Coordinator) Step(a V73Authority, in V100Input) (V100Record, error) {
	if c == nil {
		return V100Record{}, ErrV100Rejected
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return V100Record{}, ErrV100Rejected
	}
	if !v100Authorized(a) {
		c.stopLocked()
		return V100Record{}, ErrV100Rejected
	}
	if in.Sequence == 0 || in.Sequence <= c.sequence || in.At.IsZero() ||
		(!c.lastAt.IsZero() && !in.At.After(c.lastAt)) ||
		in.Class < 1 || in.Class > 3 ||
		in.Origin < V99Synthetic || in.Origin > V99ExternallySupplied ||
		in.Condition < V99Unknown || in.Condition > V99GuardTripped ||
		len(c.records) >= V99MaxSamples || c.evaluator.Summary().Total >= V99MaxSamples {
		return V100Record{}, ErrV100Rejected
	}
	// Validate the clock and freshness BEFORE modifying either child. A
	// supplied scenario outcome cannot change how sensor provenance is assigned.
	// Capture ONE ledger view. The advice and the trusted-sequence key must
	// refer to identical evidence, regardless of advancing clocks or ingress.
	snapshot, err := c.planner.fusion.hub.Snapshot()
	if err != nil || snapshot.Scope != c.scope {
		return V100Record{}, ErrV100Rejected
	}
	assessment := v932AssessSnapshot(snapshot)
	if assessment.Scope != c.scope || assessment.AssessedAt.IsZero() ||
		(!c.lastAssessment.IsZero() && !assessment.AssessedAt.After(c.lastAssessment)) ||
		assessment.AssessedAt.After(in.At) || in.At.Sub(assessment.AssessedAt) > V99MaxAssessmentLag {
		return V100Record{}, ErrV100Rejected
	}
	// A later wall clock is not new evidence. A trusted collector sequence,
	// the offline trial sequence/state, or the operator guard must change.
	key := v100EvidenceKey{GuardActive: a.GuardActive}
	// The bounded observation ring is not a durable fingerprint: expiry or
	// eviction can remove observations without any NEW measurements arriving.
	// Use the trusted source high-water marks retained by the ingress ledger.
	key.Sequences = snapshot.TrustedSequences
	c.planner.trial.mu.Lock()
	key.TrialSequence = c.planner.trial.snapshot.LastSequence
	key.TrialState = c.planner.trial.snapshot.State
	c.planner.trial.mu.Unlock()
	if c.hasEvidence && key == c.lastEvidence {
		return V100Record{}, ErrV100Rejected
	}
	advice, err := c.planner.reviewOwnedWithAssessment(c, a, in.Class, assessment)
	if err != nil || advice.Scope != c.scope || advice.LiveAuthority != "none" ||
		!advice.At.Equal(assessment.AssessedAt) {
		return V100Record{}, ErrV100Rejected
	}
	// A guard is authoritative for research admission, regardless of an
	// externally supplied scenario label that says conditions are healthy.
	if a.GuardActive && advice.Decision != V98HoldBaseline {
		return V100Record{}, ErrV100Rejected
	}
	finding, err := c.evaluator.recordOwned(c, a, V99Case{
		Scope: c.scope, Sequence: in.Sequence, At: in.At,
		Origin: in.Origin, Condition: in.Condition, Advice: advice,
	})
	if err != nil {
		return V100Record{}, ErrV100Rejected
	}
	r := V100Record{Scope: c.scope, Input: in, Advice: advice, Finding: finding,
		LiveAuthority: "none", OutcomesVerified: false}
	c.sequence = in.Sequence
	c.lastAt = in.At
	c.lastAssessment = assessment.AssessedAt
	c.lastEvidence, c.hasEvidence = key, true
	if len(c.records) == V100MaxHistory {
		copy(c.records, c.records[1:])
		c.records = c.records[:V100MaxHistory-1]
	}
	c.records = append(c.records, r)
	return r, nil
}

func (c *V100Coordinator) History() []V100Record {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]V100Record(nil), c.records...)
}

func (c *V100Coordinator) Summary() V99Summary {
	if c == nil {
		return V99Summary{LiveAuthority: "none"}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.evaluator.Summary()
}

func (c *V100Coordinator) stopLocked() {
	c.stopped = true
	c.records = nil
	c.planner.Stop()
	c.evaluator.Stop()
}

func (c *V100Coordinator) Stop() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.stopped {
		c.stopLocked()
	}
}

// Stopped reports terminal coordinator shutdown without changing its state.
func (c *V100Coordinator) Stopped() bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stopped
}

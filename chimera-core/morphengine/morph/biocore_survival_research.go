// SPDX-License-Identifier: Apache-2.0

// V11.32: detached original V8.9/V9.8/V9.9/V10.0 survival research.
// This workspace never owns the live observer's V9.3 hub, has no network
// connection, and can never authorize changes to the live transport.
package chimeramorph

import (
	"crypto/rand"
	"sync"
	"time"
)

// V1132SurvivalResearch is an independent research-only workspace. The V10
// coordinator exclusively owns its V9.3 evidence hub and V8.9 trial. Sharing
// the live observer hub here would confuse unrelated lifecycles.
type V1132SurvivalResearch struct {
	mu          sync.Mutex
	scope       V93Scope
	labClock    time.Time
	hub         *V93Hub
	trial       *V89SurvivalTrial
	memory      *V96Memory
	coordinator *V100Coordinator
	closed      bool
}

type V1132SurvivalReadout struct {
	Initialized          bool
	State                string
	Reason               string
	SyntheticComparisons uint32
	VerifiedOutcomes     bool
	LiveAuthority        string
}

func NewV1132SurvivalResearch(epoch uint64) (*V1132SurvivalResearch, error) {
	if epoch == 0 {
		return nil, ErrV100Rejected
	}
	var network V75NetworkID
	if _, err := rand.Read(network[:]); err != nil {
		return nil, err
	}
	scope := V93Scope{Network: network, Epoch: epoch}
	r := &V1132SurvivalResearch{scope: scope, labClock: time.Now()}
	hub, err := newV93Hub(scope, func() time.Time { return r.labClock })
	if err != nil {
		return nil, err
	}
	fusion, err := NewV932Fusion(hub)
	if err != nil {
		return nil, err
	}
	trial, err := NewV89SurvivalTrial(network, epoch)
	if err != nil {
		return nil, err
	}
	memory, err := NewV96Memory(network)
	if err != nil {
		trial.Stop()
		return nil, err
	}
	planner, err := NewV98Planner(fusion, trial, memory)
	if err != nil {
		memory.Stop()
		trial.Stop()
		return nil, err
	}
	evaluator, err := NewV99Evaluator(scope)
	if err != nil {
		planner.Stop()
		memory.Stop()
		trial.Stop()
		return nil, err
	}
	coordinator, err := NewV100Coordinator(planner, evaluator)
	if err != nil {
		planner.Stop()
		evaluator.Stop()
		memory.Stop()
		trial.Stop()
		return nil, err
	}
	r.hub, r.trial, r.memory, r.coordinator = hub, trial, memory, coordinator
	return r, nil
}

func (r *V1132SurvivalResearch) Snapshot() V1132SurvivalReadout {
	out := V1132SurvivalReadout{State: "disabled", Reason: "workspace_unavailable", LiveAuthority: "none"}
	if r == nil {
		return out
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.coordinator == nil || r.coordinator.Stopped() {
		out.State, out.Reason = "stopped", "coordinator_terminal_shutdown"
		return out
	}
	summary := r.coordinator.Summary()
	out.Initialized = true
	out.State = "offline_study_ready"
	out.Reason = "independent_experimental_evidence_required"
	out.SyntheticComparisons = summary.Synthetic.Samples
	out.VerifiedOutcomes = false
	return out
}

// ObserveSyntheticOffline accepts test-only input. It records an offline
// scenario in a distinct ledger and never claims that the live peer sent it.
func (r *V1132SurvivalResearch) ObserveSyntheticOffline(sequence uint64, signal V93Signal) error {
	if r == nil {
		return ErrV100Rejected
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.coordinator.Stopped() {
		return ErrV100Rejected
	}
	return r.hub.ObserveLocal(V93Socket, V93Input{Scope: r.scope, Sequence: sequence, Signal: signal})
}

// RecordTrialOffline receives supplied simulation evidence, not independently
// authenticated network receipts. The original V8.9 checks still run.
func (r *V1132SurvivalResearch) RecordTrialOffline(a V73Authority, step V89Step) (V89Snapshot, error) {
	if r == nil {
		return V89Snapshot{}, ErrV100Rejected
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.coordinator.Stopped() {
		return V89Snapshot{}, ErrV100Rejected
	}
	return r.trial.Record(a, step)
}

// EvaluateSyntheticOffline runs V9.8 planning, V9.9 evaluation, and V10.0
// coordination on one owned evidence snapshot. Origin is forced to synthetic.
func (r *V1132SurvivalResearch) EvaluateSyntheticOffline(a V73Authority, sequence uint64, class uint8, condition V99Condition, now time.Time) (V100Record, error) {
	if r == nil {
		return V100Record{}, ErrV100Rejected
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.coordinator.Stopped() {
		return V100Record{}, ErrV100Rejected
	}
	// One deterministic virtual clock for the evidence snapshot and input.
	// Never rewind the research clock or reinterpret a previously evaluated sample.
	if now.IsZero() || now.Before(r.labClock) {
		return V100Record{}, ErrV100Rejected
	}
	// The coordinator uses the last committed clock to assess available evidence.
	// Rejected requests never change the clock or the freshness interpretation.
	record, err := r.coordinator.Step(a, V100Input{Sequence: sequence, At: now, Class: class, Origin: V99Synthetic, Condition: condition})
	if err != nil {
		return V100Record{}, err
	}
	r.labClock = now
	return record, nil
}

func (r *V1132SurvivalResearch) Stop() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.closed = true
	if r.coordinator != nil {
		r.coordinator.Stop()
	}
	if r.trial != nil {
		r.trial.Stop()
	}
	if r.memory != nil {
		r.memory.Stop()
	}
}

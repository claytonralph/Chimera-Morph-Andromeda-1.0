// SPDX-License-Identifier: Apache-2.0

// V9.8 Survival Intelligence: read-only research recovery planning.
// No sockets, no network mutation, no live policy authority. The V8.9 trial is
// supplied offline evidence and is NOT proof of operational peer delivery.
package chimeramorph

import (
	"errors"
	"sync"
	"time"
)

const V98MaxDecisions = 64

var ErrV98Rejected = errors.New("v9.8 invalid, stale, or unauthorized recovery research")

// V98Decision names an offline investigation, never a transport action.
type V98Decision uint8

const (
	V98CollectEvidence V98Decision = iota + 1
	V98InvestigateDisagreement
	V98StudyPathSize
	V98StudyRecovery
	V98ObserveRecovery
	V98StudyStrategies
	V98HoldBaseline
)

// V98Advice explicitly separates (1) local/kernel reports, (2) authenticated
// peer CLAIMS and (3) offline trial outcomes. It carries no actuation token.
type V98Advice struct {
	Scope                   V93Scope
	At                      time.Time
	Decision                V98Decision
	Reason                  string
	Disposition             V932Disposition
	TrialState              V89State
	TrialSequence           uint64
	StudyClass              uint8
	HasHistoricalHypothesis bool
	HistoricalGenome        V95Genome
	HistoricalSamples       int
	LiveAuthority           string
}

// V98Planner consults V9.3 fused observations, a scoped V8.9 OFFLINE trial,
// and optionally V9.6 validated research memory. All output is advisory.
// Every state transition remains within a bounded, detached history.
type V98Planner struct {
	mu       sync.Mutex
	owner    *V100Coordinator // exclusive V10 coordinator, if claimed
	fusion   *V932Fusion
	trial    *V89SurvivalTrial
	memory   *V96Memory
	scope    V93Scope
	history  []V98Advice
	lastTime time.Time
	stopped  bool
}

func NewV98Planner(f *V932Fusion, trial *V89SurvivalTrial, memory *V96Memory) (*V98Planner, error) {
	if f == nil || f.hub == nil || trial == nil || f.hub.scope.Epoch == 0 || f.hub.scope.Network == (V75NetworkID{}) {
		return nil, ErrV98Rejected
	}
	scope := f.hub.scope
	trial.mu.Lock()
	validTrial := trial.network == scope.Network && trial.epoch == scope.Epoch && trial.snapshot.State != V89Stopped
	trial.mu.Unlock()
	if !validTrial || (memory != nil && memory.network != scope.Network) {
		return nil, ErrV98Rejected
	}
	return &V98Planner{fusion: f, trial: trial, memory: memory, scope: scope}, nil
}

func (p *V98Planner) Review(authority V73Authority, class uint8) (V98Advice, error) {
	return p.reviewOwned(nil, authority, class)
}

func (p *V98Planner) reviewOwned(owner *V100Coordinator, authority V73Authority, class uint8) (V98Advice, error) {
	return p.reviewWithAssessment(owner, authority, class, nil)
}

// A coordinator supplies an assessment derived from the exact same ingress
// snapshot used for its trusted-source fingerprint, without rereading clocks.
func (p *V98Planner) reviewOwnedWithAssessment(owner *V100Coordinator, authority V73Authority, class uint8, fusion V932Assessment) (V98Advice, error) {
	return p.reviewWithAssessment(owner, authority, class, &fusion)
}

func (p *V98Planner) reviewWithAssessment(owner *V100Coordinator, authority V73Authority, class uint8, fixed *V932Assessment) (V98Advice, error) {
	if p == nil || class < 1 || class > 3 {
		return V98Advice{}, ErrV98Rejected
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped || p.owner != owner {
		return V98Advice{}, ErrV98Rejected
	}
	// Authority revocation is terminal. Guard activation instead yields a safe
	// baseline recommendation, allowing future research once safe again.
	if !authority.OperatorApproved || !authority.Enabled || !authority.AuthorizedPeer || !authority.PathVerified {
		p.stopped = true
		p.history = nil
		return V98Advice{}, ErrV98Rejected
	}
	var fusion V932Assessment
	if fixed == nil {
		var err error
		fusion, err = p.fusion.Evaluate()
		if err != nil {
			return V98Advice{}, ErrV98Rejected
		}
	} else {
		fusion = *fixed
	}
	if fusion.Scope != p.scope || fusion.AssessedAt.IsZero() ||
		(!p.lastTime.IsZero() && fusion.AssessedAt.Before(p.lastTime)) {
		return V98Advice{}, ErrV98Rejected
	}
	p.trial.mu.Lock()
	trial := p.trial.snapshot
	scopeValid := p.trial.network == p.scope.Network && p.trial.epoch == p.scope.Epoch
	p.trial.mu.Unlock()
	if !scopeValid || trial.State == V89Stopped || trial.LiveAuthority != "none" {
		return V98Advice{}, ErrV98Rejected
	}
	d := V98Advice{Scope: p.scope, At: fusion.AssessedAt, StudyClass: class,
		Disposition: fusion.Disposition, TrialState: trial.State,
		TrialSequence: trial.LastSequence, LiveAuthority: "none"}
	switch {
	case authority.GuardActive || fusion.Safety == V932SafetyTripped:
		d.Decision, d.Reason = V98HoldBaseline, "guard_or_safety_trip; do_not_experiment"
	case fusion.Disposition == V932Disagreement || fusion.SafetyDisagreement:
		d.Decision, d.Reason = V98InvestigateDisagreement, "conflicting_monitor_reports; no_inference"
	case fusion.SizeConcern:
		d.Decision, d.Reason = V98StudyPathSize, "unverified_size_error; investigate_offline"
	case fusion.Disposition == V932Caution || fusion.LocalError:
		d.Decision, d.Reason = V98StudyRecovery, "local_failure; no_attack_attribution"
	case fusion.Disposition != V932DualSidedReporting || !fusion.LocalAccepted || !fusion.PeerClaimPresent:
		d.Decision, d.Reason = V98CollectEvidence, "missing_two_sided_reporting; no_loss_inference"
	case trial.State == V89Degraded:
		d.Decision, d.Reason = V98StudyRecovery, "offline_trial_degraded; investigate_recovery"
	case trial.State == V89Recovering:
		d.Decision, d.Reason = V98ObserveRecovery, "offline_trial_collecting_clean_samples"
	case trial.State == V89ObservedHealthy && trial.LastSequence > 0:
		d.Decision, d.Reason = V98StudyStrategies, "dual_reporting_and_clean_offline_trial; study_only"
	default:
		d.Decision, d.Reason = V98CollectEvidence, "insufficient_offline_recovery_evidence"
	}
	// Historical memory is a comparator hypothesis only. Never use it when
	// there is conflict, safety concern, or incomplete dual-sided reporting.
	if d.Decision == V98StudyStrategies && p.memory != nil {
		for _, profile := range []ShapingProfile{ShapingBalanced, ShapingPerformance} {
			advice, er := p.memory.Suggest(V94DualReporting, class, profile, fusion.AssessedAt)
			if er == nil && advice.Samples >= 2 && advice.WeightedMean > 0 && advice.Genome.Valid() &&
				(!d.HasHistoricalHypothesis || advice.WeightedMean > 0 && advice.Samples > d.HistoricalSamples) {
				d.HasHistoricalHypothesis = true
				d.HistoricalGenome = advice.Genome
				d.HistoricalSamples = advice.Samples
			}
		}
	}
	// Repeated polling with unchanged evidence must not fabricate decisions.
	if n := len(p.history); n > 0 {
		prior := p.history[n-1]
		if prior == d {
			return prior, nil
		}
	}
	if len(p.history) == V98MaxDecisions {
		p.history = p.history[1:]
	}
	p.history = append(p.history, d)
	p.lastTime = fusion.AssessedAt
	return d, nil
}

func (p *V98Planner) History() []V98Advice {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]V98Advice(nil), p.history...)
}

func (p *V98Planner) Stop() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopped = true
	p.history = nil
}

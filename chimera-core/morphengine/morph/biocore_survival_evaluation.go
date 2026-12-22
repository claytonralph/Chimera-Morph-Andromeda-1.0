// SPDX-License-Identifier: Apache-2.0

// V9.9 Integrated Survival Research: deterministic, non-actuating evaluation
// of OFFLINE recommendations against separately supplied scenario outcomes.
// Input labels are caller assertions, never authenticated proof of recovery.
package chimeramorph

import (
	"errors"
	"sync"
	"time"
)

const (
	V99MaxRecords        = 128
	V99MaxSamples        = 4096
	V99MaxAssessmentLag  = 30 * time.Second
	V99RapidSwitchWindow = 2 * time.Second
)

var ErrV99Rejected = errors.New("v9.9 invalid, replayed, or unauthorized research comparison")

type V99Condition uint8

const (
	V99Unknown V99Condition = iota + 1
	V99Stable
	V99Degraded
	V99SizeConstrained
	V99Conflicting
	V99GuardTripped
)

// V99Origin is a dataset label, NOT a security credential. Neither origin
// confers authority to change a connection or to certify observed outcomes.
type V99Origin uint8

const (
	V99Synthetic V99Origin = iota + 1
	V99ExternallySupplied
)

// V99Case pairs a research recommendation with an independently supplied
// scenario label. Even ExternallySupplied is unverified by this module.
// Sequence and At belong to the recording harness, NOT untrusted traffic.
type V99Case struct {
	Scope     V93Scope
	Sequence  uint64
	At        time.Time
	Origin    V99Origin
	Condition V99Condition
	Advice    V98Advice
}

type V99Metrics struct {
	Samples       uint32
	Compatible    uint32
	FalseAlarms   uint32
	MissedGuards  uint32
	Transitions   uint32
	RapidSwitches uint32
}

type V99Summary struct {
	Scope              V93Scope
	Synthetic          V99Metrics
	ExternallySupplied V99Metrics
	Total              uint32
	LastSequence       uint64
	LiveAuthority      string
	OutcomesVerified   bool // always false: independent certification is external
}

type V99Finding struct {
	Sequence    uint64
	At          time.Time
	Origin      V99Origin
	Condition   V99Condition
	Recommended V98Decision
	Compatible  bool
	FalseAlarm  bool
	MissedGuard bool
	RapidSwitch bool
	Reason      string
}

type v99Previous struct {
	valid         bool
	lastDecision  V98Decision
	lastCondition V99Condition
	lastTime      time.Time
}

// V99Evaluator is a bounded, scoped, monotone offline observer. It does not
// feed a learner, store trusted memories, or ever request live actuation.
type V99Evaluator struct {
	mu       sync.Mutex
	owner    *V100Coordinator // exclusive V10 coordinator, if claimed
	scope    V93Scope
	summary  V99Summary
	lastAt   time.Time
	previous [3]v99Previous // indexed by explicit origin
	findings []V99Finding
	stopped  bool
}

func NewV99Evaluator(scope V93Scope) (*V99Evaluator, error) {
	if scope.Epoch == 0 || scope.Network == (V75NetworkID{}) {
		return nil, ErrV99Rejected
	}
	return &V99Evaluator{scope: scope, summary: V99Summary{Scope: scope, LiveAuthority: "none"}}, nil
}

func v99AllowedDecision(d V98Decision) bool {
	return d >= V98CollectEvidence && d <= V98HoldBaseline
}

// A compatible recommendation is an appropriate RESEARCH response, not a
// claim of successful delivery or proof that the action would have helped.
func v99Classify(condition V99Condition, decision V98Decision) (compatible, falseAlarm, missedGuard bool) {
	switch condition {
	case V99Unknown:
		compatible = decision == V98CollectEvidence || decision == V98HoldBaseline
	case V99Stable:
		compatible = decision == V98CollectEvidence || decision == V98StudyStrategies || decision == V98HoldBaseline
		falseAlarm = !compatible
	case V99Degraded:
		compatible = decision == V98StudyRecovery || decision == V98ObserveRecovery || decision == V98HoldBaseline
	case V99SizeConstrained:
		compatible = decision == V98StudyPathSize || decision == V98HoldBaseline
	case V99Conflicting:
		compatible = decision == V98InvestigateDisagreement || decision == V98HoldBaseline
	case V99GuardTripped:
		compatible = decision == V98HoldBaseline
		missedGuard = !compatible
	}
	return
}

func (e *V99Evaluator) Record(authority V73Authority, in V99Case) (V99Finding, error) {
	return e.recordOwned(nil, authority, in)
}

func (e *V99Evaluator) recordOwned(owner *V100Coordinator, authority V73Authority, in V99Case) (V99Finding, error) {
	if e == nil {
		return V99Finding{}, ErrV99Rejected
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stopped || e.owner != owner {
		return V99Finding{}, ErrV99Rejected
	}
	if !authority.OperatorApproved || !authority.Enabled || !authority.AuthorizedPeer || !authority.PathVerified {
		e.stopped = true
		e.findings = nil
		return V99Finding{}, ErrV99Rejected
	}
	if in.Scope != e.scope || in.Advice.Scope != e.scope ||
		in.Origin < V99Synthetic || in.Origin > V99ExternallySupplied ||
		in.Condition < V99Unknown || in.Condition > V99GuardTripped ||
		in.Sequence == 0 || in.Sequence <= e.summary.LastSequence ||
		in.At.IsZero() || in.Advice.At.IsZero() ||
		(!e.lastAt.IsZero() && !in.At.After(e.lastAt)) ||
		in.Advice.At.After(in.At) || in.At.Sub(in.Advice.At) > V99MaxAssessmentLag ||
		in.Advice.StudyClass < 1 || in.Advice.StudyClass > 3 ||
		in.Advice.LiveAuthority != "none" || !v99AllowedDecision(in.Advice.Decision) ||
		e.summary.Total >= V99MaxSamples {
		return V99Finding{}, ErrV99Rejected
	}
	// The offline harness cannot override active guard advice, even when a
	// caller-supplied scenario label says the path is healthy.
	if authority.GuardActive && in.Advice.Decision != V98HoldBaseline {
		return V99Finding{}, ErrV99Rejected
	}
	compatible, falseAlarm, missedGuard := v99Classify(in.Condition, in.Advice.Decision)
	f := V99Finding{Sequence: in.Sequence, At: in.At, Origin: in.Origin,
		Condition: in.Condition, Recommended: in.Advice.Decision,
		Compatible: compatible, FalseAlarm: falseAlarm, MissedGuard: missedGuard}
	if compatible {
		f.Reason = "offline_recommendation_compatible"
	} else {
		f.Reason = "offline_recommendation_mismatch"
	}
	previous := &e.previous[in.Origin]
	metrics := &e.summary.Synthetic
	if in.Origin == V99ExternallySupplied {
		metrics = &e.summary.ExternallySupplied
	}
	if previous.valid && in.Advice.Decision != previous.lastDecision {
		metrics.Transitions++
		if in.Condition == previous.lastCondition && in.At.Sub(previous.lastTime) < V99RapidSwitchWindow {
			metrics.RapidSwitches++
			f.RapidSwitch = true
		}
	}
	*previous = v99Previous{valid: true, lastDecision: in.Advice.Decision, lastCondition: in.Condition, lastTime: in.At}
	metrics.Samples++
	if compatible {
		metrics.Compatible++
	}
	if falseAlarm {
		metrics.FalseAlarms++
	}
	if missedGuard {
		metrics.MissedGuards++
	}
	e.summary.Total++
	e.summary.LastSequence = in.Sequence
	e.lastAt = in.At
	if len(e.findings) == V99MaxRecords {
		copy(e.findings, e.findings[1:])
		e.findings = e.findings[:V99MaxRecords-1]
	}
	e.findings = append(e.findings, f)
	return f, nil
}

func (e *V99Evaluator) Summary() V99Summary {
	if e == nil {
		return V99Summary{LiveAuthority: "none"}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.summary
}
func (e *V99Evaluator) Findings() []V99Finding {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]V99Finding(nil), e.findings...)
}
func (e *V99Evaluator) Stop() {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stopped = true
	e.findings = nil
}

// SPDX-License-Identifier: Apache-2.0

// V9.4 Cognitive Core: contextual, bounded, read-only strategy research.
// No packet access, networking, policy mutation, or live strategy execution.
package chimeramorph

import (
	"errors"
	"sync"
	"time"
)

const (
	V94MaxOutcomes       = 64
	V94MaxReplayIDs      = 512
	V94EvidenceTTL       = 10 * time.Minute
	V94MaxObservationAge = 5 * time.Second
	V94StudySamples      = 4 // minimum before using an empirical candidate preference
)

var ErrV94Rejected = errors.New("v9.4 rejected unverified or stale experimental evidence")

type V94Context uint8

const (
	V94Unknown V94Context = iota
	V94LocalReporting
	V94DualReporting
	V94Unsafe
)

// V94Study carries paired LOCAL test outcomes, never unverified peer counters.
// Study outcomes are *provided* measurements: the Core cannot measure traffic.
// The caller must be a trusted local test instrument, not an untrusted socket.
type V94Study struct {
	Scope        V93Scope
	Event        V75EventID
	ObservedAt   time.Time
	Candidate    ShapingProfile
	TrafficClass uint8
	Baseline     V88Outcome
	Trial        V88Outcome
}

type v94Record struct {
	context   V94Context
	at        time.Time
	candidate ShapingProfile
	class     uint8
	delta     int32
}

// V94Advice never authorizes live traffic changes. A study recommendation
// indicates what to measure next; a preference is a *hypothesis*, not a
// statistically demonstrated outcome or approval for live promotion.
type V94Advice struct {
	Context            V94Context
	Disposition        V932Disposition
	Mode               string // abstain, study, prefer, baseline
	Candidate          ShapingProfile
	Reason             string
	BalancedSamples    int
	PerformanceSamples int
	MeanAdvantage      int32
	LiveAuthority      string
}

// V94Core is scoped to a single V9.3 evidence hub. Historical score records
// and replay IDs have independent bounds, so evicting a score cannot allow
// replay while the evidence ID remains within its freshness window.
type V94Core struct {
	mu      sync.Mutex
	fusion  *V932Fusion
	scope   V93Scope
	rows    []v94Record
	seen    map[V75EventID]time.Time
	last    time.Time
	stopped bool
}

func NewV94Core(fusion *V932Fusion) (*V94Core, error) {
	if fusion == nil || fusion.hub == nil || fusion.hub.scope.Epoch == 0 || fusion.hub.scope.Network == (V75NetworkID{}) {
		return nil, ErrV94Rejected
	}
	return &V94Core{fusion: fusion, scope: fusion.hub.scope}, nil
}

func v94Context(a V932Assessment) V94Context {
	if a.SafetyDisagreement || a.Disposition == V932Caution || a.Disposition == V932Disagreement || a.Safety == V932SafetyTripped {
		return V94Unsafe
	}
	if a.Disposition == V932DualSidedReporting && a.LocalAccepted {
		return V94DualReporting
	}
	if a.Disposition == V932LocalReporting && a.LocalAccepted {
		return V94LocalReporting
	}
	return V94Unknown
}

func v94CandidateOK(p ShapingProfile) bool { return p == ShapingBalanced || p == ShapingPerformance }

func (c *V94Core) prune(now time.Time) {
	keep := c.rows[:0]
	for _, r := range c.rows {
		if !r.at.After(now) && now.Sub(r.at) < V94EvidenceTTL {
			keep = append(keep, r)
		}
	}
	c.rows = keep
	for id, at := range c.seen {
		if at.After(now) || now.Sub(at) >= V94EvidenceTTL {
			delete(c.seen, id)
		}
	}
}

// Record takes only locally instrumented paired comparisons. It derives the
// evidence context from the actual fusion hub, not a caller-supplied trust tag.
// It never adds authenticated-peer claims to the locally delivered-byte score.
func (c *V94Core) Record(g V75SourceGate, authority V73Authority, study V94Study) error {
	if c == nil || !g.OperatorEnabled || !g.LocalInstrumentationVerified ||
		!v88Authorized(authority) || !v94CandidateOK(study.Candidate) ||
		study.TrafficClass < 1 || study.TrafficClass > 3 ||
		study.Event == (V75EventID{}) || study.Scope != c.scope ||
		study.ObservedAt.IsZero() || !v88Comparable(study.Baseline, study.Trial) {
		return ErrV94Rejected
	}
	if !V73Review(V73DefaultLimits(), authority, V73Proposal{Action: V73ActionSelectProfile, Profile: study.Candidate}).Approved {
		return ErrV94Rejected
	}
	baseline, validBaseline := v88Quality(study.Baseline)
	candidate, validCandidate := v88Quality(study.Trial)
	if !validBaseline || !validCandidate {
		return ErrV94Rejected
	}
	a, err := c.fusion.Evaluate()
	if err != nil {
		return ErrV94Rejected
	}
	context := v94Context(a)
	if context != V94LocalReporting && context != V94DualReporting {
		return ErrV94Rejected
	}
	now := a.AssessedAt
	if study.ObservedAt.After(now) || now.Sub(study.ObservedAt) > V94MaxObservationAge {
		return ErrV94Rejected
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped || (!c.last.IsZero() && now.Before(c.last)) {
		return ErrV94Rejected
	}
	c.prune(now)
	if _, duplicate := c.seen[study.Event]; duplicate || len(c.seen) >= V94MaxReplayIDs {
		return ErrV94Rejected
	}
	if len(c.rows) == V94MaxOutcomes {
		c.rows = c.rows[1:]
	}
	c.rows = append(c.rows, v94Record{context: context, at: now, candidate: study.Candidate,
		class: study.TrafficClass, delta: int32(candidate) - int32(baseline)})
	if c.seen == nil {
		c.seen = make(map[V75EventID]time.Time)
	}
	c.seen[study.Event] = now
	c.last = now
	return nil
}

// Assess recommends the NEXT OFFLINE STUDY or summarizes a provisional
// historical preference for one traffic class. No sockets or actuators exist.
// Missing/uncertain evidence results in abstention rather than invented loss.
func (c *V94Core) Assess(a V73Authority, trafficClass uint8) (V94Advice, error) {
	d := V94Advice{Mode: "abstain", Reason: "insufficient_evidence", LiveAuthority: "none"}
	if c == nil || c.fusion == nil || trafficClass < 1 || trafficClass > 3 {
		return d, ErrV94Rejected
	}
	assessment, err := c.fusion.Evaluate()
	if err != nil {
		return d, err
	}
	d.Context, d.Disposition = v94Context(assessment), assessment.Disposition
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		d.Reason = "operator_stopped"
		return d, nil
	}
	if !v88Authorized(a) {
		d.Reason = "not_authorized"
		return d, nil
	}
	if !c.last.IsZero() && assessment.AssessedAt.Before(c.last) {
		d.Reason = "clock_rewind"
		return d, nil
	}
	if d.Context == V94Unsafe {
		d.Reason = "unsafe_or_disagreement"
		return d, nil
	}
	if d.Context == V94Unknown {
		d.Reason = "no_local_evidence"
		return d, nil
	}
	// Local-only evidence may guide collection of more evidence, but cannot
	// imply the remote peer received anything.
	c.prune(assessment.AssessedAt)
	var n [2]int
	var sum [2]int64
	var positive [2]int
	var minDelta [2]int32
	var maxDelta [2]int32
	for _, r := range c.rows {
		if r.context != d.Context || r.class != trafficClass {
			continue
		}
		i := 0
		if r.candidate == ShapingPerformance {
			i = 1
		}
		if n[i] == 0 || r.delta < minDelta[i] {
			minDelta[i] = r.delta
		}
		if n[i] == 0 || r.delta > maxDelta[i] {
			maxDelta[i] = r.delta
		}
		n[i]++
		sum[i] += int64(r.delta)
		if r.delta > 0 {
			positive[i]++
		}
	}
	d.BalancedSamples, d.PerformanceSamples = n[0], n[1]
	if n[0] < V94StudySamples || n[1] < V94StudySamples {
		d.Mode, d.Reason = "study", "under_sampled_context"
		d.Candidate = ShapingBalanced
		if n[1] < n[0] {
			d.Candidate = ShapingPerformance
		}
		return d, nil
	}
	// Simple robust contextual ranking: benefit minus one quarter of observed
	// range (instability penalty). This is a heuristic, not statistical proof.
	bestScore := int64(0)
	for i, profile := range []ShapingProfile{ShapingBalanced, ShapingPerformance} {
		mean := sum[i] / int64(n[i])
		penalty := int64(maxDelta[i]-minDelta[i]) / 4
		score := mean - penalty
		if score > bestScore && positive[i] > n[i]/2 {
			bestScore, d.Candidate, d.MeanAdvantage = score, profile, int32(mean)
		}
	}
	if bestScore <= 0 {
		d.Mode, d.Reason = "baseline", "no_reliable_observed_advantage"
		return d, nil
	}
	d.Mode, d.Reason = "prefer", "contextual_offline_evidence"
	return d, nil
}

// Stop is irreversible for this core. A new instance requires new evidence.
func (c *V94Core) Stop() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopped = true
	c.rows = nil
	c.seen = nil
}

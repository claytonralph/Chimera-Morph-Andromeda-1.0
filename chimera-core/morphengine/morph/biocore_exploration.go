// SPDX-License-Identifier: Apache-2.0

// V9.4.1 Adaptive Exploration: read-only, context-aware offline study planning.
// Never controls VPN packets, changes live configuration, or authenticates reports.
package chimeramorph

import (
	"math"
)

// V941Plan recommends an additional OFFLINE paired study, not a network action.
// The planner computes rewards only from studies already accepted by V94Core.
// Observed local outcomes are not proof of receiver delivery or censorship.
type V941Plan struct {
	Context            V94Context
	Disposition        V932Disposition
	Mode               string // abstain, explore, replicate, or baseline
	Candidate          ShapingProfile
	Reason             string
	TrafficClass       uint8
	BalancedSamples    int
	PerformanceSamples int
	UncertaintyPoints  int64
	MeanAdvantage      int32
	LiveAuthority      string
}

type V941Explorer struct{ core *V94Core }

func NewV941Explorer(core *V94Core) (*V941Explorer, error) {
	if core == nil || core.fusion == nil || core.fusion.hub == nil {
		return nil, ErrV94Rejected
	}
	return &V941Explorer{core: core}, nil
}

// NextStudy never changes the core or a transport configuration. It first
// applies V9.4 admission, freshness, authority, and stop checks. The planning
// step then uses deterministic, bounded optimism about little-studied arms.
// These exploratory heuristics are not formal statistical confidence bounds.
func (e *V941Explorer) NextStudy(authority V73Authority, trafficClass uint8) (V941Plan, error) {
	plan := V941Plan{Mode: "abstain", Reason: "insufficient_evidence", TrafficClass: trafficClass, LiveAuthority: "none"}
	if e == nil || e.core == nil {
		return plan, ErrV94Rejected
	}
	prior, err := e.core.Assess(authority, trafficClass)
	if err != nil {
		return plan, err
	}
	plan.Context, plan.Disposition = prior.Context, prior.Disposition
	if prior.Mode == "abstain" {
		plan.Reason = prior.Reason
		return plan, nil
	}

	c := e.core
	c.mu.Lock()
	defer c.mu.Unlock()
	// Recheck critical admission under the same lock as the study rows.
	// An emergency Stop never permits a later study recommendation.
	if c.stopped || !v88Authorized(authority) {
		plan.Reason = "operator_stopped_or_unauthorized"
		return plan, nil
	}
	// A fusion update can occur between Assess and acquiring the lock.
	// Fail closed on context disagreement, rather than mixing two contexts.
	snapshot, fusionErr := c.fusion.Evaluate()
	if fusionErr != nil || v94Context(snapshot) != prior.Context ||
		snapshot.AssessedAt.Before(c.last) ||
		(prior.Context != V94LocalReporting && prior.Context != V94DualReporting) {
		plan.Reason = "context_changed_or_invalid"
		return plan, nil
	}

	var count [2]int
	var sum [2]int64
	var lower, upper [2]int32
	for _, row := range c.rows {
		if row.context != prior.Context || row.class != trafficClass ||
			row.at.After(snapshot.AssessedAt) || snapshot.AssessedAt.Sub(row.at) >= V94EvidenceTTL {
			continue
		}
		arm := 0
		if row.candidate == ShapingPerformance {
			arm = 1
		}
		if count[arm] == 0 || row.delta < lower[arm] {
			lower[arm] = row.delta
		}
		if count[arm] == 0 || row.delta > upper[arm] {
			upper[arm] = row.delta
		}
		count[arm]++
		sum[arm] += int64(row.delta)
	}
	plan.BalancedSamples, plan.PerformanceSamples = count[0], count[1]
	if count[0] == 0 && count[1] == 0 {
		plan.Mode, plan.Candidate, plan.Reason = "explore", ShapingBalanced, "first_local_study"
		return plan, nil
	}
	if count[0] < V94StudySamples || count[1] < V94StudySamples {
		arm := 0
		if count[1] < count[0] {
			arm = 1
		}
		plan.Mode, plan.Candidate, plan.Reason = "explore", v941Arm(arm), "under_sampled_arm"
		return plan, nil
	}
	total := count[0] + count[1]
	var mean, uncertainty, optimism [2]int64
	for arm := 0; arm < 2; arm++ {
		mean[arm] = sum[arm] / int64(count[arm])
		spread := int64(upper[arm]) - int64(lower[arm])
		// Capped, non-probabilistic exploration bonus. Sparse or inconsistent
		// experiments receive more attention without inventing evidence.
		bonus := int64(math.Ceil(80 * math.Sqrt(math.Log(float64(total)+1)/float64(count[arm]))))
		uncertainty[arm] = bonus + spread/4
		if uncertainty[arm] > 500 {
			uncertainty[arm] = 500
		}
		optimism[arm] = mean[arm] + uncertainty[arm]
	}
	arm := 0
	if optimism[1] > optimism[0] {
		arm = 1
	}
	plan.Candidate = v941Arm(arm)
	plan.MeanAdvantage = int32(mean[arm])
	plan.UncertaintyPoints = uncertainty[arm]
	if prior.Mode == "baseline" && optimism[0] <= 0 && optimism[1] <= 0 {
		plan.Mode, plan.Reason = "baseline", "no_promising_offline_outcomes"
		return plan, nil
	}
	if prior.Mode == "prefer" && plan.Candidate == prior.Candidate {
		plan.Mode, plan.Reason = "replicate", "recheck_promising_contextual_study"
	} else {
		plan.Mode, plan.Reason = "explore", "investigate_uncertainty_or_alternative"
	}
	return plan, nil
}

func v941Arm(arm int) ShapingProfile {
	if arm == 1 {
		return ShapingPerformance
	}
	return ShapingBalanced
}

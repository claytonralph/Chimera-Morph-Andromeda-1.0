// SPDX-License-Identifier: Apache-2.0

// V10.4: read-only research template from existing V9.5 genome bounds and
// mutation policy. There is no V95Evolver.Propose/Record, no trusted paired
// studies and no path from this result to any live transport controller.
package chimeramorph

type V104GenomeReadout struct {
	Active                 bool
	Mode                   string
	Reason                 string
	TemplateAvailable      bool
	ResearchTemplate       V95Genome
	LocalAcceptanceSamples uint16
	VerifiedStudyRecords   int
	PeerDeliveryVerified   bool
	LiveAuthority          string
}

// V104AssessReadOnly uses the SAME V10.1 cognitive, V10.2 survival and V10.3
// memory snapshots already displayed by UAPI. No second read, implicit clock,
// experimental action, or model update occurs. The offline template is NOT
// a recommendation or proposal and is not considered a validated winner.
func V104AssessReadOnly(enabled bool, cognitive V1012CognitiveReadout, survival V102LiveReadout, memory V103MemoryReadout) V104GenomeReadout {
	out := V104GenomeReadout{Mode: "disabled", Reason: "operator_or_prerequisite_off", LiveAuthority: "none"}
	if !enabled || !cognitive.Enabled || !survival.Active || !memory.Active {
		return out
	}
	out.Active, out.Mode = true, "abstain"
	out.LocalAcceptanceSamples = memory.LocalAccepted
	out.VerifiedStudyRecords = memory.StudyRecords
	switch {
	case cognitive.Advice.Context == V94Unsafe:
		out.Reason = "unsafe_or_conflicting_evidence"
	case memory.LocalErrors != 0 || survival.Diagnosis.LocalErrorStreak != 0:
		out.Reason = "local_send_failure_evidence"
	case memory.LocalAccepted < 2:
		out.Reason = "insufficient_local_send_history"
	case cognitive.Advice.Mode != "study" || (cognitive.Advice.Context != V94LocalReporting && cognitive.Advice.Context != V94DualReporting):
		out.Reason = "verified_context_and_paired_studies_required"
	case memory.StudyRecords != 0:
		// V9.6 future verified history is not by itself sufficient to grant
		// authority or generate proposals. Full V9.5 gate remains separate.
		out.Reason = "historical_studies_require_fresh_verification"
	default:
		// This is V9.5's actual bounded research mutation algorithm, reused
		// without creating a V95Evolver or calling its admission/record path.
		base := V95Genome{Profile: cognitive.Advice.Candidate, PaddingBudgetPercent: 12, StudyWindowSeconds: 15, RecoveryRetryBudget: 3}
		if !base.Valid() {
			out.Reason = "invalid_offline_genome_seed"
			break
		}
		candidate := v95Mutate(base, 1) // deterministic one-knob research variation
		if !candidate.Valid() {
			out.Reason = "invalid_offline_genome_template"
			break
		}
		out.ResearchTemplate, out.TemplateAvailable = candidate, true
		out.Mode, out.Reason = "offline_template", "fresh_verified_paired_trials_required"
	}
	return out
}

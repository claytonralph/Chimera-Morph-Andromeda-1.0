// SPDX-License-Identifier: Apache-2.0

// V10.1: read-only activation of the existing V9.4 Cognitive Core context rule.
// This bridge has no study recorder, actuator, network I/O or live authority.
package chimeramorph

// V1012CognitiveReadout maps a V10.0.11 fusion assessment into the V9.4
// evidence context. No candidate can be preferred without verified paired
// local experiments, which the live receive observer does not collect.
type V1012CognitiveReadout struct {
	Enabled bool
	Advice  V94Advice
}

// V1012AssessReadOnly consumes the EXACT fusion snapshot used by the UAPI
// diagnostics. It never asks the clock or sensor for another snapshot.
// Only independently verified V94Core.Record studies may justify profile
// preferences; this adapter has no access to that recorder by design.
func V1012AssessReadOnly(fused V1011FusedReadout) V1012CognitiveReadout {
	a := V94Advice{Mode: "abstain", Reason: "fusion_unavailable", LiveAuthority: "none"}
	if !fused.Enabled {
		return V1012CognitiveReadout{Advice: a}
	}
	assessment := fused.Assessment
	a.Disposition = assessment.Disposition
	a.Context = v94Context(assessment) // Existing V9.4 Cognitive Core classifier.
	switch a.Context {
	case V94Unsafe:
		a.Reason = "unsafe_or_disagreement"
	case V94LocalReporting, V94DualReporting:
		// Local send evidence can justify another OFFLINE study. It is not a
		// delivery acknowledgement and cannot justify a profile preference.
		a.Mode = "study"
		a.Reason = "verified_paired_studies_required"
		a.Candidate = ShapingBalanced
	default:
		if assessment.LocalReceivePresent {
			a.Reason = "receive_only_no_local_send_evidence"
		} else {
			a.Reason = "no_trusted_local_send_evidence"
		}
	}
	return V1012CognitiveReadout{Enabled: true, Advice: a}
}

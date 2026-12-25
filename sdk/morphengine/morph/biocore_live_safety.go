// SPDX-License-Identifier: Apache-2.0

// V10.7: read-only unified safety review. No transport or experimental authority.
package chimeramorph

// V107SafetyInput contains snapshots already acquired by the device UAPI.
// No network-origin observation is an authenticated remote delivery receipt.
type V107SafetyInput struct {
	Cognitive           V1012CognitiveReadout
	Survival            V102LiveReadout
	Memory              V103MemoryReadout
	Genome              V104GenomeReadout
	Experiment          V105ExperimentReadout
	Recovery            V106RecoveryReadout
	LocalGuardActive    bool
	PathRecoveryPending bool
}

type V107SafetyReadout struct {
	Active               bool
	State                string
	Reason               string
	StudyOnly            bool
	SandboxPolicy        string
	LiveAuthority        string
	AdaptationAuthorized bool
	ReconnectAuthorized  bool
	PeerDeliveryVerified bool
}

// V107AssessReadOnly is a stateless, fail-closed supervisor. The original V7.3
// policy is *actually invoked* with NO operator authority, so its sandbox
// admission can never turn a diagnostic into an actionable proposal. Only
// the authenticated local UAPI may set the opt-in flag; this function does
// not accept an authority object or an execution callback.
func V107AssessReadOnly(enabled bool, in V107SafetyInput) V107SafetyReadout {
	out := V107SafetyReadout{
		State: "disabled", Reason: "operator_or_prerequisite_off",
		LiveAuthority: "none", SandboxPolicy: "not_evaluated",
	}
	if !enabled || !in.Cognitive.Enabled || !in.Survival.Active ||
		!in.Memory.Active || !in.Genome.Active || !in.Experiment.Active ||
		!in.Recovery.Active {
		return out
	}
	out.Active = true
	out.State = "abstain"
	out.Reason = "insufficient_independent_evidence"
	// Reuse original V7.3 immutable sandbox constraints. A deliberately
	// unprivileged review MUST deny; this is not a proof that live guards
	// are installed on a packet path.
	verdict := V73Review(V73DefaultLimits(), V73Authority{}, V73Proposal{
		Action: V73ActionSelectProfile, Profile: ShapingLegacy,
	})
	out.SandboxPolicy = verdict.Reason
	switch {
	case verdict.Approved || verdict.Reason != "operator_not_enabled":
		out.State, out.Reason = "blocked", "sandbox_authority_boundary_failure"
	case in.Cognitive.Advice.LiveAuthority != "none" ||
		in.Genome.LiveAuthority != "none" || in.Experiment.LiveAuthority != "none" ||
		in.Recovery.LiveAuthority != "none" ||
		in.Recovery.ReconnectAuthorized || in.Recovery.RecoveryVerified ||
		in.Genome.PeerDeliveryVerified || in.Experiment.VerifiedPeerReceipt ||
		in.Survival.Diagnosis.VerifiedReceiptStreak != 0 ||
		in.Survival.Diagnosis.SuspectedDelivery ||
		in.Survival.Research.State != V89Unverified:
		// The live observer provides no independently authenticated receipt.
		out.State, out.Reason = "blocked", "unverified_authority_or_receipt_claim"
	case in.Genome.VerifiedStudyRecords != in.Memory.StudyRecords ||
		in.Experiment.VerifiedStudyCount != in.Memory.StudyRecords:
		out.State, out.Reason = "blocked", "inconsistent_study_snapshot"
	case in.Cognitive.Advice.Context == V94Unsafe ||
		in.Survival.Diagnosis.Classification == V102Contradictory:
		out.State, out.Reason = "blocked", "contradictory_safety_evidence"
	case in.LocalGuardActive || in.PathRecoveryPending ||
		in.Recovery.Classification == "local_guard_attention" ||
		in.Recovery.Classification == "local_path_recovery_pending" ||
		in.Recovery.Classification == "local_size_guard_attention":
		out.State, out.Reason = "blocked", "local_guard_or_path_recovery"
	case in.Recovery.Classification == "abstain" &&
		in.Recovery.Reason == "untrusted_or_missing_local_reflex":
		out.State, out.Reason = "blocked", "inconsistent_local_snapshot"
	case in.Memory.LocalErrors > 0 || in.Survival.Diagnosis.LocalErrorStreak > 0:
		out.State, out.Reason = "caution", "local_send_errors_require_review"
	case in.Experiment.ShadowPlanReady && in.Genome.TemplateAvailable &&
		in.Experiment.Mode == "shadow_plan_only" &&
		in.Genome.Mode == "offline_template" &&
		in.Memory.StudyRecords == 0:
		// This is an *offline study readiness signal*, never a policy approval.
		out.State, out.Reason, out.StudyOnly = "shadow_review_only", "verified_paired_studies_missing", true
	default:
		out.State, out.Reason = "abstain", "insufficient_independent_evidence"
	}
	return out
}

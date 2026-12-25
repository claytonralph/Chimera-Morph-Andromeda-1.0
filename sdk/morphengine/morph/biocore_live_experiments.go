// SPDX-License-Identifier: Apache-2.0

// V10.5: shadow-only V9.7 Experiment Coordinator bridge. No live actuation.
package chimeramorph

type V105ExperimentReadout struct {
	Active                 bool
	Mode                   string
	Reason                 string
	ShadowPlanReady        bool
	LocalAcceptanceSamples uint16
	// The underlying V9.7 bounds, not scheduled live studies.
	MaxSyntheticSamples int
	MaxJournalEntries   int
	VerifiedPeerReceipt bool
	VerifiedStudyCount  int
	LiveAuthority       string
}

// V105AssessReadOnly uses the same per-peer V10.4 Genome and V10.3 memory
// snapshots as the UAPI. It prepares NO V97Coordinator, experiment ID, trusted
// reference, socket, or live controller. Shadow readiness is not permission to
// generate results or submit a V95 study. No traffic profile is selected.
func V105AssessReadOnly(enabled bool, genome V104GenomeReadout, memory V103MemoryReadout) V105ExperimentReadout {
	out := V105ExperimentReadout{Mode: "disabled", Reason: "operator_or_prerequisite_off", LiveAuthority: "none", MaxSyntheticSamples: V97MaxSamples, MaxJournalEntries: V97MaxJournal}
	if !enabled || !genome.Active || !memory.Active {
		return out
	}
	out.Active = true
	out.Mode = "abstain"
	out.LocalAcceptanceSamples = memory.LocalAccepted
	out.VerifiedStudyCount = memory.StudyRecords
	switch {
	case memory.LocalErrors != 0:
		out.Reason = "local_send_failures_present"
	case genome.VerifiedStudyRecords != memory.StudyRecords:
		out.Reason = "inconsistent_study_snapshot"
	case !genome.TemplateAvailable:
		out.Reason = "genome_template_unavailable"
	case !genome.ResearchTemplate.Valid() || genome.Mode != "offline_template" || genome.LiveAuthority != "none" || genome.PeerDeliveryVerified:
		out.Reason = "untrusted_genome_template"
	case memory.LocalAccepted < 2:
		out.Reason = "insufficient_local_send_history"
	case memory.StudyRecords != 0:
		out.Reason = "historical_studies_require_fresh_verification"
	default:
		// Preparation is a nonpersistent, advisory snapshot only. The actual
		// V9.7 Next/Simulate/AdmitVerified lifecycle is NOT entered by the VPN.
		out.Mode = "shadow_plan_only"
		out.Reason = "independent_verified_paired_studies_required"
		out.ShadowPlanReady = true
	}
	return out
}

// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import "testing"

func TestV104ReadOnlyGenomeGate(t *testing.T) {
	cognitive := V1012CognitiveReadout{Enabled: true, Advice: V94Advice{Mode: "study", Context: V94LocalReporting, Candidate: ShapingBalanced}}
	survival := V102LiveReadout{Active: true}
	memory := V103MemoryReadout{Active: true, LocalAccepted: 3}
	r := V104AssessReadOnly(false, cognitive, survival, memory)
	if r.Active || r.TemplateAvailable || r.LiveAuthority != "none" {
		t.Fatalf("default not off: %+v", r)
	}
	r = V104AssessReadOnly(true, cognitive, survival, memory)
	if !r.Active || !r.TemplateAvailable || !r.ResearchTemplate.Valid() || r.Mode != "offline_template" || r.PeerDeliveryVerified || r.LiveAuthority != "none" {
		t.Fatalf("offline case: %+v", r)
	}
	if r.ResearchTemplate.PaddingBudgetPercent != 15 || r.ResearchTemplate.StudyWindowSeconds != 15 {
		t.Fatalf("unexpected V9.5 mutation: %+v", r)
	}
	memory.LocalAccepted = 1
	r = V104AssessReadOnly(true, cognitive, survival, memory)
	if r.TemplateAvailable || r.Reason != "insufficient_local_send_history" {
		t.Fatalf("weak local evidence: %+v", r)
	}
	memory.LocalAccepted = 4
	memory.LocalErrors = 1
	r = V104AssessReadOnly(true, cognitive, survival, memory)
	if r.TemplateAvailable || r.Reason != "local_send_failure_evidence" {
		t.Fatalf("errors ignored: %+v", r)
	}
	memory.LocalErrors = 0
	cognitive.Advice.Context = V94Unsafe
	r = V104AssessReadOnly(true, cognitive, survival, memory)
	if r.TemplateAvailable || r.Reason != "unsafe_or_conflicting_evidence" {
		t.Fatalf("unsafe accepted: %+v", r)
	}
	cognitive.Advice.Context = V94LocalReporting
	cognitive.Advice.Mode = "abstain"
	r = V104AssessReadOnly(true, cognitive, survival, memory)
	if r.TemplateAvailable || r.Reason != "verified_context_and_paired_studies_required" {
		t.Fatalf("cognition not honored: %+v", r)
	}
	cognitive.Advice.Mode = "study"
	memory.StudyRecords = 2
	r = V104AssessReadOnly(true, cognitive, survival, memory)
	if r.TemplateAvailable || r.Reason != "historical_studies_require_fresh_verification" {
		t.Fatalf("history promoted to authority: %+v", r)
	}
	memory.StudyRecords = 0
	cognitive.Advice.Candidate = ShapingLegacy
	r = V104AssessReadOnly(true, cognitive, survival, memory)
	if r.TemplateAvailable || r.Reason != "invalid_offline_genome_seed" {
		t.Fatalf("bad profile accepted: %+v", r)
	}
}

func TestV104ReceiveOnlyNeverCreatesResearchTemplate(t *testing.T) {
	cog := V1012CognitiveReadout{Enabled: true, Advice: V94Advice{Mode: "abstain", Context: V94Unknown}}
	s := V102LiveReadout{Active: true}
	m := V103MemoryReadout{Active: true, InboundSeen: true}
	r := V104AssessReadOnly(true, cog, s, m)
	if r.TemplateAvailable || r.PeerDeliveryVerified || r.LiveAuthority != "none" {
		t.Fatalf("received-only advanced research: %+v", r)
	}
	m.LocalAccepted = 3
	r = V104AssessReadOnly(true, cog, s, m)
	if r.TemplateAvailable {
		t.Fatalf("local send taken as remote delivery: %+v", r)
	}
}

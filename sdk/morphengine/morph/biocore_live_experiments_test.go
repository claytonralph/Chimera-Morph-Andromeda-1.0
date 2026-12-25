// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"testing"
)

func v105Inputs() (V104GenomeReadout, V103MemoryReadout) {
	return V104GenomeReadout{Active: true, Mode: "offline_template", TemplateAvailable: true, ResearchTemplate: V95Genome{Profile: ShapingBalanced, PaddingBudgetPercent: 15, StudyWindowSeconds: 15, RecoveryRetryBudget: 3}, LiveAuthority: "none"}, V103MemoryReadout{Active: true, LocalAccepted: 3}
}
func TestV105ShadowPlanConservativeGates(t *testing.T) {
	g, m := v105Inputs()
	r := V105AssessReadOnly(false, g, m)
	if r.Active || r.ShadowPlanReady || r.LiveAuthority != "none" {
		t.Fatal(r)
	}
	r = V105AssessReadOnly(true, g, m)
	if !r.Active || !r.ShadowPlanReady || r.Mode != "shadow_plan_only" || r.MaxSyntheticSamples != V97MaxSamples || r.MaxJournalEntries != V97MaxJournal || r.VerifiedPeerReceipt || r.LiveAuthority != "none" {
		t.Fatal(r)
	}
	m.LocalErrors = 1
	if r = V105AssessReadOnly(true, g, m); r.ShadowPlanReady || r.Reason != "local_send_failures_present" {
		t.Fatal(r)
	}
	m.LocalErrors = 0
	m.LocalAccepted = 1
	if r = V105AssessReadOnly(true, g, m); r.ShadowPlanReady {
		t.Fatal(r)
	}
	m.LocalAccepted = 3
	g.TemplateAvailable = false
	if r = V105AssessReadOnly(true, g, m); r.ShadowPlanReady {
		t.Fatal(r)
	}
	g.TemplateAvailable = true
	g.ResearchTemplate.PaddingBudgetPercent = 101
	if r = V105AssessReadOnly(true, g, m); r.ShadowPlanReady {
		t.Fatal(r)
	}
	g, m = v105Inputs()
	m.StudyRecords = 1
	if r = V105AssessReadOnly(true, g, m); r.ShadowPlanReady || r.Reason != "inconsistent_study_snapshot" {
		t.Fatal(r)
	}
	g.VerifiedStudyRecords = 1
	if r = V105AssessReadOnly(true, g, m); r.ShadowPlanReady {
		t.Fatal(r)
	}
	g, m = v105Inputs()
	g.PeerDeliveryVerified = true
	if r = V105AssessReadOnly(true, g, m); r.ShadowPlanReady {
		t.Fatal(r)
	}
	g, m = v105Inputs()
	g.Active = false
	if r = V105AssessReadOnly(true, g, m); r.Active {
		t.Fatal(r)
	}
}
func TestV105ReceiveOnlyAbstains(t *testing.T) {
	g, m := v105Inputs()
	g.TemplateAvailable = false
	m.LocalAccepted = 0
	m.InboundSeen = true
	r := V105AssessReadOnly(true, g, m)
	if r.ShadowPlanReady || r.VerifiedPeerReceipt || r.LiveAuthority != "none" {
		t.Fatal(r)
	}
}

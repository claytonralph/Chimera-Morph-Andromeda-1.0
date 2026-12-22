// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import "testing"

func v107Fixtures() V107SafetyInput {
	return V107SafetyInput{
		Cognitive:  V1012CognitiveReadout{Enabled: true, Advice: V94Advice{LiveAuthority: "none"}},
		Survival:   V102LiveReadout{Active: true, Research: V89Snapshot{State: V89Unverified}},
		Memory:     V103MemoryReadout{Active: true},
		Genome:     V104GenomeReadout{Active: true, LiveAuthority: "none"},
		Experiment: V105ExperimentReadout{Active: true, LiveAuthority: "none"},
		Recovery:   V106RecoveryReadout{Active: true, LiveAuthority: "none", Classification: "incoming_only"},
	}
}
func TestV107SafetyFailClosed(t *testing.T) {
	in := v107Fixtures()
	if x := V107AssessReadOnly(false, in); x.Active || x.State != "disabled" {
		t.Fatal(x)
	}
	x := V107AssessReadOnly(true, in)
	if !x.Active || x.State != "abstain" || x.SandboxPolicy != "operator_not_enabled" || x.LiveAuthority != "none" || x.AdaptationAuthorized || x.ReconnectAuthorized || x.PeerDeliveryVerified {
		t.Fatal(x)
	}
	tests := []struct {
		name string
		edit func(*V107SafetyInput)
		want string
	}{
		{"missing prerequisite", func(i *V107SafetyInput) { i.Experiment.Active = false }, "disabled"},
		{"spoofed receipt", func(i *V107SafetyInput) { i.Survival.Diagnosis.VerifiedReceiptStreak = 1 }, "blocked"},
		{"spoofed recovery", func(i *V107SafetyInput) { i.Recovery.RecoveryVerified = true }, "blocked"},
		{"spoofed authority", func(i *V107SafetyInput) { i.Experiment.LiveAuthority = "live" }, "blocked"},
		{"stale study", func(i *V107SafetyInput) { i.Genome.VerifiedStudyRecords = 1 }, "blocked"},
		{"contradictory context", func(i *V107SafetyInput) { i.Cognitive.Advice.Context = V94Unsafe }, "blocked"},
		{"guard", func(i *V107SafetyInput) { i.LocalGuardActive = true }, "blocked"},
		{"path", func(i *V107SafetyInput) { i.PathRecoveryPending = true }, "blocked"},
		{"inconsistent local", func(i *V107SafetyInput) {
			i.Recovery.Classification = "abstain"
			i.Recovery.Reason = "untrusted_or_missing_local_reflex"
		}, "blocked"},
		{"send errors", func(i *V107SafetyInput) { i.Memory.LocalErrors = 2 }, "caution"},
		{"shadow only", func(i *V107SafetyInput) {
			i.Genome.TemplateAvailable = true
			i.Genome.Mode = "offline_template"
			i.Experiment.ShadowPlanReady = true
			i.Experiment.Mode = "shadow_plan_only"
		}, "shadow_review_only"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v := v107Fixtures()
			tc.edit(&v)
			o := V107AssessReadOnly(true, v)
			if o.State != tc.want || o.AdaptationAuthorized || o.ReconnectAuthorized || o.PeerDeliveryVerified || o.LiveAuthority != "none" {
				t.Fatalf("%+v", o)
			}
		})
	}
}

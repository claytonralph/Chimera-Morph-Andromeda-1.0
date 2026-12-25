// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"testing"
	"time"
)

func v106Baseline() (V102LiveReadout, V103MemoryReadout, V82Reflex) {
	return V102LiveReadout{Active: true, Research: V89Snapshot{State: V89Unverified}, Diagnosis: V102Assessment{Classification: V102Insufficient}}, V103MemoryReadout{Active: true}, V82Reflex{State: "no_current_local_fault_signal", Evidence: "insufficient_to_infer_reachability"}
}
func TestV106RecoveryReadOnlyClassifications(t *testing.T) {
	s, m, ref := v106Baseline()
	cases := []struct {
		label string
		edit  func(*V102LiveReadout, *V103MemoryReadout, *V82Reflex)
		want  string
	}{
		{"empty", func(*V102LiveReadout, *V103MemoryReadout, *V82Reflex) {}, "abstain"},
		{"incoming only", func(s *V102LiveReadout, m *V103MemoryReadout, r *V82Reflex) {
			m.InboundSeen = true
			s.Diagnosis.Classification = V102ReceiveOnly
		}, "incoming_only"},
		{"local accepted", func(s *V102LiveReadout, m *V103MemoryReadout, r *V82Reflex) { m.LocalAccepted = 4 }, "local_send_accepted_only"},
		{"mixed", func(s *V102LiveReadout, m *V103MemoryReadout, r *V82Reflex) { m.LocalAccepted = 2; m.LocalErrors = 1 }, "mixed_local_observations"},
		{"local errors", func(s *V102LiveReadout, m *V103MemoryReadout, r *V82Reflex) { s.Diagnosis.LocalErrorStreak = 3 }, "suspected_local_send_failure"},
		{"historical local errors", func(s *V102LiveReadout, m *V103MemoryReadout, r *V82Reflex) { m.LocalErrors = 3 }, "historical_local_errors"},
		{"guard", func(s *V102LiveReadout, m *V103MemoryReadout, r *V82Reflex) {
			r.State = "local_send_guard_active"
			r.Evidence = "local_observation_only"
		}, "local_guard_attention"},
		{"path", func(s *V102LiveReadout, m *V103MemoryReadout, r *V82Reflex) {
			r.State = "optional_padding_recovery"
			r.Evidence = "local_observation_only"
		}, "local_path_recovery_pending"},
		{"size", func(s *V102LiveReadout, m *V103MemoryReadout, r *V82Reflex) {
			r.State = "optional_padding_size_guard"
			r.Evidence = "local_observation_only"
		}, "local_size_guard_attention"},
		{"feedback", func(s *V102LiveReadout, m *V103MemoryReadout, r *V82Reflex) {
			r.State = "local_feedback_degraded"
			r.Evidence = "local_observation_only"
		}, "local_feedback_degraded"},
		{"inconsistent", func(s *V102LiveReadout, m *V103MemoryReadout, r *V82Reflex) {
			r.State = "invalid_or_stale_local_sample"
			r.Evidence = "unverified"
		}, "abstain"},
		{"remote not verifiable", func(s *V102LiveReadout, m *V103MemoryReadout, r *V82Reflex) { s.Diagnosis.VerifiedReceiptStreak = 1 }, "abstain"},
		{"contradictory", func(s *V102LiveReadout, m *V103MemoryReadout, r *V82Reflex) {
			s.Diagnosis.Classification = V102Contradictory
		}, "abstain"},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			s1, m1, r1 := s, m, ref
			tc.edit(&s1, &m1, &r1)
			out := V106AssessReadOnly(true, s1, m1, r1)
			if !out.Active || out.Classification != tc.want || out.ReconnectAuthorized || out.RecoveryVerified || out.LiveAuthority != "none" {
				t.Fatalf("%+v", out)
			}
		})
	}
	for _, disable := range []func(*V102LiveReadout, *V103MemoryReadout){func(s *V102LiveReadout, m *V103MemoryReadout) { s.Active = false }, func(s *V102LiveReadout, m *V103MemoryReadout) { m.Active = false }} {
		s1, m1 := s, m
		disable(&s1, &m1)
		out := V106AssessReadOnly(true, s1, m1, ref)
		if out.Active || out.Classification != "disabled" {
			t.Fatal(out)
		}
	}
	if o := V106AssessReadOnly(false, s, m, ref); o.Active || o.Classification != "disabled" {
		t.Fatal(o)
	}
}
func TestV106UsesOriginalV82Validation(t *testing.T) {
	s, m, _ := v106Baseline()
	ref := EvaluateReflexV82(V82LocalPulse{}, time.Now())
	out := V106AssessReadOnly(true, s, m, ref)
	if out.Reason != "untrusted_or_missing_local_reflex" || out.Classification != "abstain" {
		t.Fatal(out)
	}
}

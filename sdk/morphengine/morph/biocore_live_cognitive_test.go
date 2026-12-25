// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
)

func TestV1012CognitiveReadoutFailClosed(t *testing.T) {
	cases := []struct {
		name         string
		fused        V1011FusedReadout
		mode, reason string
		ctx          V94Context
		active       bool
	}{
		{"disabled", V1011FusedReadout{}, "abstain", "fusion_unavailable", V94Unknown, false},
		{"empty", V1011FusedReadout{Enabled: true}, "abstain", "no_trusted_local_send_evidence", V94Unknown, true},
		{"receive_only", V1011FusedReadout{Enabled: true, Assessment: V932Assessment{LocalReceivePresent: true, LocalReceivePackets: 9, Disposition: V932Insufficient}}, "abstain", "receive_only_no_local_send_evidence", V94Unknown, true},
		{"verified_local_send", V1011FusedReadout{Enabled: true, Assessment: V932Assessment{LocalAccepted: true, Disposition: V932LocalReporting}}, "study", "verified_paired_studies_required", V94LocalReporting, true},
		{"peer_claim_only", V1011FusedReadout{Enabled: true, Assessment: V932Assessment{PeerClaimPresent: true, Disposition: V932PeerReporting}}, "abstain", "no_trusted_local_send_evidence", V94Unknown, true},
		{"unsafe", V1011FusedReadout{Enabled: true, Assessment: V932Assessment{SafetyDisagreement: true, LocalAccepted: true, Disposition: V932Disagreement}}, "abstain", "unsafe_or_disagreement", V94Unsafe, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := V1012AssessReadOnly(tc.fused)
			if got.Enabled != tc.active || got.Advice.Mode != tc.mode || got.Advice.Reason != tc.reason || got.Advice.Context != tc.ctx || got.Advice.LiveAuthority != "none" {
				t.Fatalf("unexpected readout %+v", got)
			}
			if got.Advice.Mode != "study" && got.Advice.Candidate != 0 {
				t.Fatalf("unverified candidate %+v", got)
			}
			if got.Advice.Mode == "study" && got.Advice.Candidate != ShapingBalanced {
				t.Fatalf("invalid study candidate %+v", got)
			}
		})
	}
}

func TestV1012ActualRuntimeAndConcurrentReads(t *testing.T) {
	s, err := NewV1010RuntimeSensor()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Configure(true); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 40; j++ {
				s.ObserveValidatedReceiveBatch(1)
				fused, e := s.FusedSnapshot()
				if e != nil {
					t.Error(e)
					return
				}
				a := V1012AssessReadOnly(fused)
				if a.Advice.LiveAuthority != "none" || a.Advice.Mode != "abstain" || a.Advice.Candidate != 0 {
					t.Errorf("recv promoted into active candidate %+v", a)
					return
				}
			}
		}()
	}
	wg.Wait()
	if err = s.Configure(false); err != nil {
		t.Fatal(err)
	}
	fused, e := s.FusedSnapshot()
	if e != nil {
		t.Fatal(e)
	}
	got := V1012AssessReadOnly(fused)
	if got.Enabled || got.Advice.Mode != "abstain" {
		t.Fatalf("disabled observer retained context %+v", got)
	}
}

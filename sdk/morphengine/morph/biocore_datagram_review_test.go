// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import "testing"

func TestV801ReviewerRecomputesDatagramTotal(t *testing.T) {
	a := v73Authority()
	good := V73Proposal{Action: V73ActionSelectProfile, Profile: ShapingBalanced, BaseDatagramBytes: 1000, OptionalPaddingBytes: 64, ProposedDatagramBytes: 1064, VerifiedOuterMTU: 1200}
	if v := V73Review(V73DefaultLimits(), a, good); !v.Approved {
		t.Fatalf("valid padding denied: %+v", v)
	}
	cases := []struct {
		name  string
		alter func(*V73Proposal)
	}{
		{"forged_one_byte_total", func(p *V73Proposal) {
			p.BaseDatagramBytes = 0
			p.OptionalPaddingBytes = 128
			p.ProposedDatagramBytes = 1
			p.VerifiedOuterMTU = 1
		}},
		{"missing_base", func(p *V73Proposal) { p.BaseDatagramBytes = 0 }},
		{"incorrect_total", func(p *V73Proposal) { p.ProposedDatagramBytes = 65 }},
		{"inflated_total", func(p *V73Proposal) { p.ProposedDatagramBytes = 1199 }},
		{"mtu_too_small", func(p *V73Proposal) { p.VerifiedOuterMTU = 1024 }},
		{"max_uint_overflow", func(p *V73Proposal) {
			p.BaseDatagramBytes = ^uint32(0)
			p.VerifiedOuterMTU = ^uint32(0)
			p.ProposedDatagramBytes = 63
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := good
			tc.alter(&p)
			if v := V73Review(V73DefaultLimits(), a, p); v.Approved {
				t.Fatalf("admitted contradictory datagram %+v", p)
			}
		})
	}
	noPadding := good
	noPadding.OptionalPaddingBytes = 0
	if v := V73Review(V73DefaultLimits(), a, noPadding); v.Approved {
		t.Fatal("inconsistent metadata accepted with zero padding")
	}
}

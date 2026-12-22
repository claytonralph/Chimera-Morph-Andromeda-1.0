// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"testing"
)

func v73Authority() V73Authority {
	return V73Authority{OperatorApproved: true, AuthorizedPeer: true, Enabled: true, PathVerified: true}
}
func v73Profile(p ShapingProfile) V73Proposal {
	return V73Proposal{Action: V73ActionSelectProfile, Profile: p}
}
func TestV73FailClosedMatrix(t *testing.T) {
	good := v73Authority()
	limits := V73DefaultLimits()
	cases := []struct {
		name string
		a    V73Authority
		p    V73Proposal
		want string
	}{
		{"zero_action", good, V73Proposal{}, "unknown_action"},
		{"unknown_action", good, V73Proposal{Action: 255}, "unknown_action"},
		{"operator_not_enabled", V73Authority{AuthorizedPeer: true, Enabled: true, PathVerified: true}, v73Profile(ShapingBalanced), "operator_not_enabled"},
		{"disabled", V73Authority{OperatorApproved: true, AuthorizedPeer: true, PathVerified: true}, v73Profile(ShapingBalanced), "operator_not_enabled"},
		{"unauthenticated", V73Authority{OperatorApproved: true, Enabled: true}, v73Profile(ShapingBalanced), "peer_not_authenticated"},
		{"guard_active", V73Authority{OperatorApproved: true, AuthorizedPeer: true, Enabled: true, GuardActive: true}, v73Profile(ShapingBalanced), "network_guard_active"},
		{"disallowed_diversity", good, v73Profile(ShapingDiversity), "profile_not_allowed"},
		{"corrupt_profile", good, v73Profile(ShapingProfile(255)), "profile_not_allowed"},
		{"padding_too_large", good, V73Proposal{Action: V73ActionSelectProfile, Profile: ShapingBalanced, OptionalPaddingBytes: 129, ProposedDatagramBytes: 150, VerifiedOuterMTU: 1200}, "resource_limit"},
		{"excessive_delay", good, V73Proposal{Action: V73ActionSelectProfile, Profile: ShapingBalanced, AddedDelayMicros: 2001}, "resource_limit"},
		{"unverified_pmtu", V73Authority{OperatorApproved: true, Enabled: true, AuthorizedPeer: true}, V73Proposal{Action: V73ActionSelectProfile, Profile: ShapingBalanced, OptionalPaddingBytes: 16, ProposedDatagramBytes: 1000, VerifiedOuterMTU: 1200}, "unverified_path_mtu"},
		{"datagram_exceeds_pmtu", good, V73Proposal{Action: V73ActionSelectProfile, Profile: ShapingBalanced, OptionalPaddingBytes: 16, ProposedDatagramBytes: 1300, VerifiedOuterMTU: 1200}, "unverified_path_mtu"},
		{"probe_zero", good, V73Proposal{Action: V73ActionProbe}, "probe_limit"},
		{"probe_too_large", good, V73Proposal{Action: V73ActionProbe, ProbeBytes: 65}, "probe_limit"},
		{"probe_mixed_action", good, V73Proposal{Action: V73ActionProbe, ProbeBytes: 4, Profile: ShapingBalanced}, "mixed_action"},
		{"switch_mixed_action", good, V73Proposal{Action: V73ActionSelectProfile, Profile: ShapingBalanced, ProbeBytes: 1}, "mixed_action"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			got := V73Review(limits, tt.a, tt.p)
			if got.Approved || got.Reason != tt.want {
				t.Fatalf("got %+v want deny %s", got, tt.want)
			}
		})
	}
	if result := V73Review(V73Limits{}, good, v73Profile(ShapingBalanced)); result.Approved {
		t.Fatal("zero rules must deny")
	}
	for _, p := range []V73Proposal{v73Profile(ShapingBalanced), v73Profile(ShapingLegacy), v73Profile(ShapingPerformance), {Action: V73ActionProbe, ProbeBytes: 64}} {
		if got := V73Review(limits, good, p); !got.Approved {
			t.Fatalf("expected permitted %+v, got %+v", p, got)
		}
	}
}

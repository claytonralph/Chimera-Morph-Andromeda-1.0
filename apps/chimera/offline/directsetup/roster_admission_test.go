// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package directsetup

import (
	"encoding/base64"
	"net/netip"
	"strings"
	"testing"
)

func TestBatch61RosterAdmissionConsistency(t *testing.T) {
	s, a, b, c := fixtureKey(t), fixtureKey(t), fixtureKey(t), fixtureKey(t)
	subnet := netip.MustParsePrefix("10.44.6.1/24")
	addr := func(x string) netip.Addr { return netip.MustParseAddr(x) }
	pa, pb, pc := EnrolledPeer{a.PublicKey, addr("10.44.6.2")}, EnrolledPeer{b.PublicKey, addr("10.44.6.3")}, EnrolledPeer{c.PublicKey, addr("10.44.6.4")}
	base, err := EnrolledServerProfile(s.PrivateKey, subnet, 51820, 1420, []EnrolledPeer{pa, pb})
	if err != nil {
		t.Fatal(err)
	}
	endpoint := netip.MustParseAddrPort("192.0.2.9:51820")
	ca, err := EnrolledClientProfile(a.PrivateKey, s.PublicKey, subnet, pa.Address, endpoint, 1420)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := EnrolledClientProfile(b.PrivateKey, s.PublicKey, subnet, pb.Address, endpoint, 1420)
	if err != nil {
		t.Fatal(err)
	}
	alias := func(k string) string {
		raw, e := base64.StdEncoding.DecodeString(k)
		if e != nil {
			t.Fatal(e)
		}
		raw[31] |= 0x80
		return base64.StdEncoding.EncodeToString(raw)
	}
	if _, err := EnrolledServerProfile(s.PrivateKey, subnet, 51820, 1420, []EnrolledPeer{{alias(a.PublicKey), pa.Address}}); err == nil {
		t.Fatal("aliased initial server roster accepted")
	}
	if _, err := EnrolledClientProfile(a.PrivateKey, alias(s.PublicKey), subnet, pa.Address, endpoint, 1420); err == nil {
		t.Fatal("aliased server identity accepted by client builder")
	}
	if _, _, err := ExtendEnrolledPeers(base, []EnrolledPeer{{alias(a.PublicKey), pc.Address}}); err == nil {
		t.Fatal("aliased extension accepted")
	}
	for _, tc := range []struct{ name, profile, issue string }{
		{"aliased-peer", strings.Replace(base, a.PublicKey, alias(a.PublicKey), 1), "server_profile_rejected"},
		{"peer-with-endpoint", strings.Replace(base, "PublicKey = "+a.PublicKey, "PublicKey = "+a.PublicKey+"\nEndpoint = 192.0.2.9:51820", 1), "server_enrolment_rejected"},
		{"out-of-subnet-peer", strings.Replace(base, "10.44.6.2/32", "10.44.7.2/32", 1), "server_enrolment_rejected"},
		{"wrong-prefix", strings.Replace(base, "10.44.6.2/32", "10.44.6.2/31", 1), "server_enrolment_rejected"},
		{"PQ", strings.Replace(base, "[Interface]", "[Interface]\nChimeraPQ = true", 1), "server_profile_rejected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			audit := AuditEnrolledProfiles(tc.profile, []string{ca, cb})
			if audit.Complete || len(audit.Issues) != 1 || audit.Issues[0].Code != tc.issue {
				t.Fatal("audit classification mismatch", audit)
			}
			if _, _, err := ExtendEnrolledPeers(tc.profile, []EnrolledPeer{pc}); err == nil {
				t.Fatal("extension admitted invalid roster")
			}
			if _, _, err := RevokeEnrolledPeers(tc.profile, []string{b.PublicKey}); err == nil {
				t.Fatal("revocation admitted invalid roster")
			}
		})
	}
	if !AuditEnrolledProfiles(base, []string{ca, cb}).Complete {
		t.Fatal("valid roster rejected")
	}
	if AuditEnrolledProfiles(base, []string{strings.Replace(ca, s.PublicKey, alias(s.PublicKey), 1), cb}).Complete {
		t.Fatal("aliased client profile audit accepted")
	}
}

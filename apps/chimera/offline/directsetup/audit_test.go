// SPDX-License-Identifier: Apache-2.0

package directsetup

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func TestEnrolledAuditCompleteSet(t *testing.T) {
	s, a, b := fixtureKey(t), fixtureKey(t), fixtureKey(t)
	n := netip.MustParsePrefix("10.44.6.1/24")
	ipA, ipB := netip.MustParseAddr("10.44.6.2"), netip.MustParseAddr("10.44.6.3")
	server, err := EnrolledServerProfile(s.PrivateKey, n, 51820, 1420, []EnrolledPeer{{a.PublicKey, ipA}, {b.PublicKey, ipB}})
	if err != nil {
		t.Fatal(err)
	}
	clientA, err := EnrolledClientProfile(a.PrivateKey, s.PublicKey, n, ipA, netip.MustParseAddrPort("192.0.2.9:51820"), 1420)
	if err != nil {
		t.Fatal(err)
	}
	clientB, err := EnrolledClientProfile(b.PrivateKey, s.PublicKey, n, ipB, netip.MustParseAddrPort("192.0.2.9:51820"), 1420)
	if err != nil {
		t.Fatal(err)
	}
	r := AuditEnrolledProfiles(server, []string{clientB, clientA})
	if !r.Complete || r.Matched != 2 || r.Enrolled != 2 || len(r.Issues) != 0 {
		t.Fatal("complete reciprocal set rejected", r)
	}
	for _, tc := range []struct {
		name    string
		clients []string
		code    string
	}{
		{"missing", []string{clientA}, "enrolled_set_incomplete"},
		{"duplicate", []string{clientA, clientA}, "duplicate_client_identity"},
		{"address", []string{strings.Replace(clientA, "10.44.6.2/24", "10.44.6.4/24", 1), clientB}, "client_address_mismatch"},
		{"port", []string{strings.Replace(clientA, ":51820", ":51821", 1), clientB}, "endpoint_or_port_mismatch"},
		{"mtu", []string{strings.Replace(clientA, "MTU = 1420", "MTU = 1400", 1), clientB}, "mtu_mismatch"},
		{"identity", []string{strings.Replace(clientA, s.PublicKey, b.PublicKey, 1), clientB}, "server_identity_mismatch"},
		{"selector", []string{strings.Replace(clientA, "10.44.6.1/32", "10.44.6.4/32", 1), clientB}, "client_selector_mismatch"},
		{"secret", []string{clientA + "PresharedKey = " + b.PrivateKey + "\n", clientB}, "preshared_key_mismatch"},
		{"experimental", []string{strings.Replace(clientA, "[Interface]", "[Interface]\nChimeraPQ = true", 1), clientB}, "client_profile_rejected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := AuditEnrolledProfiles(server, tc.clients)
			if r.Complete {
				t.Fatal("mismatch accepted")
			}
			found := false
			for _, v := range r.Issues {
				if v.Code == tc.code {
					found = true
				}
			}
			if !found {
				t.Fatal("missing issue", r)
			}
			j, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{s.PrivateKey, a.PrivateKey, b.PrivateKey, s.PublicKey, "10.44.6.", "192.0.2.9"} {
				if strings.Contains(string(j), secret) {
					t.Fatal("private data in audit")
				}
			}
		})
	}
}

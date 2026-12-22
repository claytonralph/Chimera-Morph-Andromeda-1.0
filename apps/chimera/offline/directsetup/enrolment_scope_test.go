// SPDX-License-Identifier: Apache-2.0

package directsetup

import (
	"net/netip"
	"strings"
	"testing"
)

func TestOrdinaryEnrolmentScopeAndPortableRevocation(t *testing.T) {
	s, a, b := fixtureKey(t), fixtureKey(t), fixtureKey(t)
	n := netip.MustParsePrefix("10.44.6.1/24")
	ipA, ipB := netip.MustParseAddr("10.44.6.2"), netip.MustParseAddr("10.44.6.3")
	server, err := EnrolledServerProfile(s.PrivateKey, n, 51820, 1420, []EnrolledPeer{{a.PublicKey, ipA}, {b.PublicKey, ipB}})
	if err != nil {
		t.Fatal(err)
	}
	client := func(key string, ip netip.Addr) string {
		p, e := EnrolledClientProfile(key, s.PublicKey, n, ip, netip.MustParseAddrPort("192.0.2.9:51820"), 1420)
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	ca, cb := client(a.PrivateKey, ipA), client(b.PrivateKey, ipB)
	pq := func(p string) string { return strings.Replace(p, "[Interface]", "[Interface]\nChimeraPQ = true", 1) }
	t.Run("pq-server", func(t *testing.T) {
		if AuditEnrolledProfiles(pq(server), []string{ca, cb}).Complete {
			t.Fatal("ordinary audit accepted PQ server")
		}
	})
	t.Run("pq-client", func(t *testing.T) {
		if AuditEnrolledProfiles(server, []string{pq(ca), cb}).Complete {
			t.Fatal("ordinary audit accepted PQ client")
		}
	})
	t.Run("pq-revoke", func(t *testing.T) {
		if _, _, err := RevokeEnrolledPeers(pq(server), []string{b.PublicKey}); err == nil {
			t.Fatal("ordinary revocation accepted PQ profile")
		}
	})
	t.Run("portable", func(t *testing.T) {
		p := "\ufeff" + strings.ReplaceAll(server, "\n", "\r\n")
		revised, count, err := RevokeEnrolledPeers(p, []string{b.PublicKey})
		if err != nil || count != 1 || !strings.HasPrefix(revised, "\ufeff") || strings.Contains(revised, b.PublicKey) || !AuditEnrolledProfiles(revised, []string{ca}).Complete {
			t.Fatal("portable profile not preserved", err)
		}
	})
}

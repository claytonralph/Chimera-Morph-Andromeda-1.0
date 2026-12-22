// SPDX-License-Identifier: Apache-2.0

package directsetup

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"

	profilecompat "chimera.dev/configengine/profile"
)

func TestRevokeEnrolledPeers(t *testing.T) {
	s, a, b, c := fixtureKey(t), fixtureKey(t), fixtureKey(t), fixtureKey(t)
	n := netip.MustParsePrefix("10.44.6.1/24")
	profile, err := EnrolledServerProfile(s.PrivateKey, n, 51820, 1420, []EnrolledPeer{
		{a.PublicKey, netip.MustParseAddr("10.44.6.2")},
		{b.PublicKey, netip.MustParseAddr("10.44.6.3")},
		{c.PublicKey, netip.MustParseAddr("10.44.6.4")},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Exercise preservation of a retained peer's independently configured
	// secret and section spelling; values must not be reconstructed.
	profile = strings.Replace(profile, "PublicKey = "+a.PublicKey+"\n", "PublicKey = "+a.PublicKey+"\nPresharedKey = "+c.PrivateKey+"\n", 1)
	profile = strings.ReplaceAll(profile, "[Peer]", "[ peer ] # comment")
	before, err := validateProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	next, count, err := RevokeEnrolledPeers(profile, []string{b.PublicKey})
	if err != nil || count != 1 {
		t.Fatal("revocation failed", err)
	}
	after, err := validateProfile(next)
	if err != nil || !reflect.DeepEqual(before.Interface, after.Interface) ||
		!reflect.DeepEqual(after.Peers, []profilecompat.PeerConfig{before.Peers[0], before.Peers[2]}) {
		t.Fatal("retained values changed", err)
	}
	if strings.Contains(next, b.PublicKey) || !strings.Contains(next, c.PrivateKey) {
		t.Fatal("incorrect retained peer material")
	}
	for _, keys := range [][]string{nil, {s.PublicKey}, {a.PublicKey, a.PublicKey}, {fixtureKey(t).PublicKey}, {a.PublicKey, b.PublicKey, c.PublicKey}, {"invalid"}} {
		if got, n, err := RevokeEnrolledPeers(profile, keys); err == nil || got != "" || n != 0 {
			t.Fatal("invalid revocation accepted")
		}
	}
	bad := strings.Replace(profile, "[Interface]", "[Interface]\nDNS = 1.1.1.1", 1)
	if _, _, err := RevokeEnrolledPeers(bad, []string{b.PublicKey}); err == nil {
		t.Fatal("nonordinary profile admitted")
	}
}

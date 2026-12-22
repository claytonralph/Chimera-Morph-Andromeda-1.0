// SPDX-License-Identifier: Apache-2.0

package directsetup

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestExtendEnrolledPeers(t *testing.T) {
	s, a, b, c := fixtureKey(t), fixtureKey(t), fixtureKey(t), fixtureKey(t)
	netw := netip.MustParsePrefix("10.44.6.1/24")
	ip := func(s string) netip.Addr { return netip.MustParseAddr(s) }
	original, err := EnrolledServerProfile(s.PrivateKey, netw, 51820, 1420, []EnrolledPeer{{a.PublicKey, ip("10.44.6.2")}})
	if err != nil {
		t.Fatal(err)
	}
	original = strings.Replace(original, "PublicKey = "+a.PublicKey+"\n", "PublicKey = "+a.PublicKey+"\nPresharedKey = "+c.PrivateKey+"\nPersistentKeepalive = 19\n", 1)
	original = strings.TrimSuffix(original, "\n")
	before, err := validateProfile(original)
	if err != nil {
		t.Fatal(err)
	}
	next, n, err := ExtendEnrolledPeers(original, []EnrolledPeer{{b.PublicKey, ip("10.44.6.3")}, {c.PublicKey, ip("10.44.6.4")}})
	if err != nil || n != 2 || !strings.HasPrefix(next, original+"\n") {
		t.Fatal("extension or byte preservation failed", err)
	}
	after, err := validateProfile(next)
	if err != nil || len(after.Peers) != 3 || !reflect.DeepEqual(before.Interface, after.Interface) || !reflect.DeepEqual(before.Peers, after.Peers[:1]) {
		t.Fatal("existing server settings changed", err)
	}
	revoked, count, err := RevokeEnrolledPeers(next, []string{b.PublicKey, c.PublicKey})
	if err != nil || count != 2 {
		t.Fatal("extension/revocation mismatch", err)
	}
	final, err := validateProfile(revoked)
	if err != nil || !reflect.DeepEqual(before.Interface, final.Interface) || !reflect.DeepEqual(before.Peers, final.Peers) {
		t.Fatal("original roster not restored", err)
	}
	for name, additions := range map[string][]EnrolledPeer{
		"empty": nil, "server": {{s.PublicKey, ip("10.44.6.3")}}, "existing key": {{a.PublicKey, ip("10.44.6.3")}},
		"existing address": {{b.PublicKey, ip("10.44.6.2")}}, "server address": {{b.PublicKey, ip("10.44.6.1")}},
		"network address": {{b.PublicKey, ip("10.44.6.0")}}, "broadcast": {{b.PublicKey, ip("10.44.6.255")}},
		"outside": {{b.PublicKey, ip("10.44.7.3")}}, "ipv6": {{b.PublicKey, ip("fd00::2")}},
		"duplicate key":     {{b.PublicKey, ip("10.44.6.3")}, {b.PublicKey, ip("10.44.6.4")}},
		"duplicate address": {{b.PublicKey, ip("10.44.6.3")}, {c.PublicKey, ip("10.44.6.3")}},
		"malformed":         {{"invalid", ip("10.44.6.3")}}, "too many": make([]EnrolledPeer, 64),
	} {
		t.Run(name, func(t *testing.T) {
			if got, n, err := ExtendEnrolledPeers(original, additions); err == nil || got != "" || n != 0 {
				t.Fatal("invalid extension accepted")
			}
		})
	}
	for _, option := range []string{"ChimeraPQ = true", "DNS = 1.1.1.1"} {
		bad := strings.Replace(original, "[Interface]", "[Interface]\n"+option, 1)
		if got, n, err := ExtendEnrolledPeers(bad, []EnrolledPeer{{b.PublicKey, ip("10.44.6.3")}}); err == nil || got != "" || n != 0 {
			t.Fatal("unsupported mode accepted")
		}
	}
	engines := strings.Replace(original, "[Interface]", "[Interface]\nChimeraMorph = true", 1)
	if _, n, err := ExtendEnrolledPeers(engines, []EnrolledPeer{{b.PublicKey, ip("10.44.6.3")}}); err != nil || n != 1 {
		t.Fatal("server profile with Chimera engines refused", err)
	}
}

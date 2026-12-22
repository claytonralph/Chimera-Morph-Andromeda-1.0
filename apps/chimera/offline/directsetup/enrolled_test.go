// SPDX-License-Identifier: Apache-2.0

package directsetup

import (
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"

	profilecompat "chimera.dev/configengine/profile"
)

func fixtureKey(t *testing.T) profilecompat.KeyPair {
	t.Helper()
	p, err := profilecompat.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func keyHex(t *testing.T, k string) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(k)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}
func TestOrdinaryEnrolledProfilePair(t *testing.T) {
	server, a, b := fixtureKey(t), fixtureKey(t), fixtureKey(t)
	network := netip.MustParsePrefix("10.44.6.1/24")
	peers := []EnrolledPeer{{b.PublicKey, netip.MustParseAddr("10.44.6.3")}, {a.PublicKey, netip.MustParseAddr("10.44.6.2")}}
	raw, err := EnrolledServerProfile(server.PrivateKey, network, 51234, 1400, peers)
	if err != nil {
		t.Fatal(err)
	}
	again, err := EnrolledServerProfile(server.PrivateKey, network, 51234, 1400, []EnrolledPeer{peers[1], peers[0]})
	if err != nil || raw != again {
		t.Fatal("nondeterministic enrollment")
	}
	sc, err := validateProfile(raw)
	if err != nil || len(sc.Peers) != 2 {
		t.Fatal("server profile rejected", err)
	}
	for _, p := range []struct {
		key  profilecompat.KeyPair
		addr netip.Addr
	}{{a, peers[1].Address}, {b, peers[0].Address}} {
		text, err := EnrolledClientProfile(p.key.PrivateKey, server.PublicKey, network, p.addr, netip.MustParseAddrPort("192.0.2.9:51234"), 1400)
		if err != nil {
			t.Fatal(err)
		}
		cc, err := validateProfile(text)
		if err != nil || cc.Peers[0].PublicKey != keyHex(t, server.PublicKey) || cc.Peers[0].AllowedIPs[0] != netip.PrefixFrom(network.Addr(), 32) || cc.Interface.Addresses[0].Addr() != p.addr {
			t.Fatal("client selectors or identities differ", err)
		}
		found := false
		for _, sp := range sc.Peers {
			if sp.PublicKey == keyHex(t, p.key.PublicKey) && sp.AllowedIPs[0] == netip.PrefixFrom(p.addr, 32) {
				found = true
			}
		}
		if !found {
			t.Fatal("client not enrolled")
		}
		if strings.Contains(text, server.PrivateKey) || !cc.Interface.ChimeraMorph || !cc.Interface.ChimeraGenome || len(cc.Interface.DNS) != 0 {
			t.Fatal("unexpected client material")
		}
	}
}
func TestOrdinaryEnrolledProfileRejectsInvalid(t *testing.T) {
	server, a, b := fixtureKey(t), fixtureKey(t), fixtureKey(t)
	n := netip.MustParsePrefix("10.44.6.1/30")
	ip := netip.MustParseAddr("10.44.6.2")
	for _, p := range [][]EnrolledPeer{
		nil, {{a.PublicKey, n.Addr()}}, {{a.PublicKey, netip.MustParseAddr("10.44.6.0")}}, {{a.PublicKey, netip.MustParseAddr("10.44.6.3")}},
		{{a.PublicKey, netip.MustParseAddr("10.44.7.2")}}, {{server.PublicKey, ip}}, {{a.PublicKey, ip}, {b.PublicKey, ip}},
		{{a.PublicKey + "\n", ip}},
	} {
		if _, err := EnrolledServerProfile(server.PrivateKey, n, 51820, 1420, p); err == nil {
			t.Fatal("invalid peer admitted")
		}
	}
	if _, err := EnrolledServerProfile(server.PrivateKey, netip.MustParsePrefix("192.0.2.1/24"), 51820, 1420, []EnrolledPeer{{a.PublicKey, ip}}); err == nil {
		t.Fatal("nonprivate subnet admitted")
	}
	if _, err := EnrolledClientProfile(a.PrivateKey, a.PublicKey, n, ip, netip.MustParseAddrPort("192.0.2.9:51820"), 1420); err == nil {
		t.Fatal("self peer accepted")
	}
}

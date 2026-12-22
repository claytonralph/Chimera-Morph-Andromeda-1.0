// SPDX-License-Identifier: Apache-2.0

package profile

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"net/netip"
	"testing"
)

func fixture(t *testing.T) Config {
	t.Helper()
	a, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return Config{Interface: InterfaceConfig{PrivateKey: hex.EncodeToString(a.Bytes()), MTU: 1420, AutoRoutes: true, Addresses: []netip.Prefix{netip.MustParsePrefix("10.8.0.1/24")}, DNS: []netip.Addr{netip.MustParseAddr("10.8.0.2")}, Carrier: CarrierConfig{Paths: []string{"original"}, RelayPorts: []string{"original"}}}, Peers: []PeerConfig{{PublicKey: hex.EncodeToString(b.PublicKey().Bytes()), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.8.0.2/32")}}}}
}
func TestTypedProfileIdentities(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Config)
		ok     bool
	}{
		{"valid", func(*Config) {}, true},
		{"missing peers", func(c *Config) { c.Peers = nil }, false},
		{"zero private", func(c *Config) { c.Interface.PrivateKey = hex.EncodeToString(make([]byte, 32)) }, false},
		{"zero peer", func(c *Config) { c.Peers[0].PublicKey = hex.EncodeToString(make([]byte, 32)) }, false},
		{"noncanonical peer", func(c *Config) {
			raw, _ := hex.DecodeString(c.Peers[0].PublicKey)
			raw[31] |= 0x80
			c.Peers[0].PublicKey = hex.EncodeToString(raw)
		}, false},
		{"duplicate peer", func(c *Config) { c.Peers = append(c.Peers, c.Peers[0]) }, false},
		{"missing routes", func(c *Config) { c.Peers[0].AllowedIPs = nil }, false},
		{"duplicate routes", func(c *Config) { c.Peers[0].AllowedIPs = append(c.Peers[0].AllowedIPs, c.Peers[0].AllowedIPs[0]) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fixture(t)
			tc.change(&c)
			index, err := c.ValidatePeerIdentities()
			if (err == nil) != tc.ok {
				t.Fatalf("unexpected validation result: %v", err)
			}
			if tc.ok && len(index) != 1 {
				t.Fatal("missing peer")
			}
			if !tc.ok && index != nil {
				t.Fatal("partial index returned")
			}
		})
	}
}
func TestSnapshotOwnership(t *testing.T) {
	c := fixture(t)
	s := c.Snapshot()
	s.Interface.Addresses[0] = netip.MustParsePrefix("10.9.0.1/24")
	s.Interface.DNS[0] = netip.MustParseAddr("10.9.0.2")
	s.Interface.Carrier.Paths[0] = "changed"
	s.Interface.Carrier.RelayPorts[0] = "changed"
	s.Peers[0].AllowedIPs[0] = netip.MustParsePrefix("10.9.0.2/32")
	s.Peers[0].PublicKey = "changed"
	if c.Interface.Addresses[0] == s.Interface.Addresses[0] || c.Interface.DNS[0] == s.Interface.DNS[0] || c.Interface.Carrier.Paths[0] == "changed" || c.Interface.Carrier.RelayPorts[0] == "changed" || c.Peers[0].AllowedIPs[0] == s.Peers[0].AllowedIPs[0] || c.Peers[0].PublicKey == "changed" {
		t.Fatal("snapshot aliases importer")
	}
}
func TestTypedPlanPreservesRestrictedRoutePolicy(t *testing.T) {
	c := fixture(t)
	c.Peers[0].AllowedIPs = append(c.Peers[0].AllowedIPs, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"))
	if !c.RequestsFullTunnel() {
		t.Fatal("lost full tunnel intent")
	}
	p := c.NetworkPlan("chimera0")
	if len(p.Routes) != 1 || p.Routes[0].String() != "10.8.0.2/32" {
		t.Fatal("unsafe route projection")
	}
	p.Addresses[0] = netip.Prefix{}
	if !c.Interface.Addresses[0].IsValid() {
		t.Fatal("plan aliases model")
	}
	c.Interface.AutoRoutes = false
	if len(c.NetworkPlan("chimera0").Routes) != 0 {
		t.Fatal("auto routes ignored")
	}
}
func TestFeaturePrerequisites(t *testing.T) {
	for _, i := range []InterfaceConfig{{ChimeraGenome: true}, {ChimeraTiming: true}, {ChimeraSafety: true}, {ChimeraSurvival: true}, {ChimeraMemory: true}, {ChimeraEvolution: true}} {
		if i.ValidateFeatureDependencies() == nil {
			t.Fatal("missing prerequisite accepted")
		}
	}
	if (InterfaceConfig{ChimeraGenome: true, ChimeraMorph: true, ChimeraEvolution: true, ChimeraObserver: true, ChimeraMemory: true}).ValidateFeatureDependencies() != nil {
		t.Fatal("valid typed settings rejected")
	}
}

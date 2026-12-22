// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"net/netip"
	"strings"
	"testing"

	"chimera.dev/awgadapter"
)

func TestOrdinaryGatewayProfileAdmission(t *testing.T) {
	makeConfig := func() awgadapter.Config {
		return awgadapter.Config{Interface: awgadapter.InterfaceConfig{InterfaceConfig: awgadapter.ProfileInterface{AutoRoutes: true, ListenPort: 51820, Addresses: []netip.Prefix{netip.MustParsePrefix("10.203.71.1/24")}}}, Peers: []awgadapter.PeerConfig{{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.203.71.2/32")}}}}
	}
	if err := validateOrdinaryGatewayProfile(makeConfig().Model()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*awgadapter.Config)
	}{
		{"duplicate", func(c *awgadapter.Config) { c.Peers = append(c.Peers, c.Peers[0]) }},
		{"network", func(c *awgadapter.Config) { c.Peers[0].AllowedIPs[0] = netip.MustParsePrefix("10.203.71.0/32") }},
		{"broadcast", func(c *awgadapter.Config) { c.Peers[0].AllowedIPs[0] = netip.MustParsePrefix("10.203.71.255/32") }},
		{"server address", func(c *awgadapter.Config) { c.Peers[0].AllowedIPs[0] = netip.MustParsePrefix("10.203.71.1/32") }},
		{"outside subnet", func(c *awgadapter.Config) { c.Peers[0].AllowedIPs[0] = netip.MustParsePrefix("10.203.72.2/32") }},
		{"broad prefix", func(c *awgadapter.Config) { c.Peers[0].AllowedIPs[0] = netip.MustParsePrefix("10.203.71.0/24") }},
		{"IPv6 peer", func(c *awgadapter.Config) { c.Peers[0].AllowedIPs[0] = netip.MustParsePrefix("fd00::2/128") }},
		{"no fixed port", func(c *awgadapter.Config) { c.Interface.ListenPort = 0 }},
		{"no routes", func(c *awgadapter.Config) { c.Interface.AutoRoutes = false }},
		{"nonordinary carrier", func(c *awgadapter.Config) { c.Interface.Carrier.Mode = "quic" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := makeConfig()
			tc.mutate(&c)
			if validateOrdinaryGatewayProfile(c.Model()) == nil {
				t.Fatal("incompatible gateway profile accepted")
			}
		})
	}
}

func TestOrdinaryGatewayPolicyProfileProjection(t *testing.T) {
	cfg := awgadapter.Config{
		Interface: awgadapter.InterfaceConfig{InterfaceConfig: awgadapter.ProfileInterface{PrivateKey: "synthetic-secret", AutoRoutes: true, ListenPort: 51820, Addresses: []netip.Prefix{netip.MustParsePrefix("10.203.71.1/24")}}},
		Peers:     []awgadapter.PeerConfig{{PublicKey: "synthetic-public", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.203.71.2/32")}}},
	}
	out, err := renderOrdinaryGatewayPolicy(cfg.Model(), "chimera0", "eth0")
	if err != nil || !strings.Contains(out, "10.203.71.2") || strings.Contains(out, "synthetic-") {
		t.Fatal("invalid gateway projection", err)
	}
	cfg.Interface.ChimeraMorph, cfg.Interface.ChimeraGenome = true, true
	if out, err := renderOrdinaryGatewayPolicy(cfg.Model(), "chimera0", "eth0"); err != nil || out == "" {
		t.Fatal("gateway with Chimera engines refused", err)
	}
	cfg.Interface.Carrier.Mode = "quic"
	if out, err := renderOrdinaryGatewayPolicy(cfg.Model(), "chimera0", "eth0"); err == nil || out != "" {
		t.Fatal("nonordinary carrier produced a policy")
	}
}

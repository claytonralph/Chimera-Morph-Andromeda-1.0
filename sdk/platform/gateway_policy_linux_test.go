// SPDX-License-Identifier: Apache-2.0

//go:build linux

package platform

import (
	"net/netip"
	"strings"
	"testing"
)

func TestIPv4GatewayPolicyScopedRules(t *testing.T) {
	a, b := netip.MustParseAddr("10.203.71.2"), netip.MustParseAddr("10.203.71.3")
	peers := []netip.Addr{b, a}
	got, err := IPv4GatewayPolicy("chimera0", "eth0", peers)
	if err != nil {
		t.Fatal(err)
	}
	again, err := IPv4GatewayPolicy("chimera0", "eth0", []netip.Addr{a, b})
	if err != nil || again != got || peers[0] != b {
		t.Fatal("nondeterministic policy or mutated caller input")
	}
	for _, want := range []string{
		"create table inet chimera_ordinary_gateway\n",
		"iifname \"chimera0\" oifname \"eth0\" ip saddr { 10.203.71.2, 10.203.71.3 } ct state { new, established, related } accept\n",
		"iifname \"eth0\" oifname \"chimera0\" ip daddr { 10.203.71.2, 10.203.71.3 } ct state { established, related } accept\n",
		"iifname \"chimera0\" drop\n",
		"oifname \"chimera0\" drop\n",
		"iifname \"chimera0\" oifname \"eth0\" ip saddr { 10.203.71.2, 10.203.71.3 } masquerade\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing scoped rule %q", want)
		}
	}
	if strings.Contains(got, "flush") || strings.Contains(got, "delete") ||
		strings.Count(got, "masquerade") != 1 {
		t.Fatal("unexpected broad mutation")
	}
}

func TestIPv4GatewayPolicyRejectsUnsafeInputs(t *testing.T) {
	a := netip.MustParseAddr("10.203.71.2")
	for _, tc := range []struct {
		name, tunnel, egress string
		peers                []netip.Addr
	}{
		{"same interface", "eth0", "eth0", []netip.Addr{a}},
		{"loopback", "chimera0", "lo", []netip.Addr{a}},
		{"invalid name", "chimera0", "eth0;flush", []netip.Addr{a}},
		{"empty", "chimera0", "eth0", nil},
		{"duplicate", "chimera0", "eth0", []netip.Addr{a, a}},
		{"IPv6", "chimera0", "eth0", []netip.Addr{netip.MustParseAddr("fd00::1")}},
		{"mapped IPv6", "chimera0", "eth0", []netip.Addr{netip.MustParseAddr("::ffff:10.203.71.2")}},
		{"unspecified", "chimera0", "eth0", []netip.Addr{netip.IPv4Unspecified()}},
		{"loopback peer", "chimera0", "eth0", []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
		{"multicast peer", "chimera0", "eth0", []netip.Addr{netip.MustParseAddr("224.0.0.1")}},
		{"too many", "chimera0", "eth0", make([]netip.Addr, 257)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := IPv4GatewayPolicy(tc.tunnel, tc.egress, tc.peers); err == nil || got != "" {
				t.Fatal("invalid input produced a policy")
			}
		})
	}
}

func TestIPv4GatewayPolicyHostIsolation(t *testing.T) {
	policy, err := IPv4GatewayPolicy("chimera0", "eth0", []netip.Addr{netip.MustParseAddr("10.203.71.2")})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(policy, "add chain inet chimera_ordinary_gateway input { type filter hook input priority filter; policy accept; }\n") ||
		!strings.Contains(policy, "add rule inet chimera_ordinary_gateway input iifname \"chimera0\" drop\n") {
		t.Fatal("missing tunnel host isolation")
	}
	if strings.Contains(policy, "input iifname \"eth0\"") {
		t.Fatal("unrelated host input changed")
	}
}

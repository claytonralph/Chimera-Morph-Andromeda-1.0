// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package platform

import (
	"errors"
	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	"net"
	"net/netip"
	"testing"
)

type inventoryAddress string

func (a inventoryAddress) Network() string { return "ip" }
func (a inventoryAddress) String() string  { return string(a) }

func TestCommonLocalNetworkPreflightDualStack(t *testing.T) {
	plan := c.NetworkPlan{Interface: "Chimera", MTU: 1420, Addresses: []netip.Prefix{netip.MustParsePrefix("10.44.0.1/24"), netip.MustParsePrefix("fd44::1/64")}, Routes: []netip.Prefix{netip.MustParsePrefix("10.45.0.0/24"), netip.MustParsePrefix("fd45::/64")}}
	for _, tc := range []struct {
		name, foreign string
		want          bool
	}{
		{"independent IPv4", "192.168.10.1/24", true}, {"independent IPv6", "fd99::1/64", true},
		{"address overlap IPv4", "10.44.0.3/24", false}, {"route overlap IPv4", "10.45.0.3/24", false},
		{"mapped IPv4", "::ffff:10.45.0.3/120", false}, {"address overlap IPv6", "fd44::3/64", false}, {"route overlap IPv6", "fd45::3/64", false},
		{"invalid inventory", "unknown", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			err := inspectLocalNetworkPreflight(plan, []net.Interface{{Index: 1, Name: "Ethernet"}, {Index: 2, Name: "Chimera"}}, func(i net.Interface) ([]net.Addr, error) {
				calls++
				if i.Name == "Chimera" {
					return []net.Addr{inventoryAddress("10.44.0.2/24")}, nil
				}
				return []net.Addr{inventoryAddress(tc.foreign)}, nil
			})
			if (err == nil) != tc.want || (tc.want && calls != 2) {
				t.Fatal(err, calls)
			}
		})
	}
	for _, ifs := range [][]net.Interface{nil, {{Index: 1, Name: "Ethernet"}}, {{Index: 2, Name: "Chimera", Flags: net.FlagLoopback}}, {{Index: 2, Name: "Chimera"}, {Index: 3, Name: "Chimera"}}} {
		if err := inspectLocalNetworkPreflight(plan, ifs, func(net.Interface) ([]net.Addr, error) { return nil, nil }); err == nil {
			t.Fatal("ambiguous inventory accepted", ifs)
		}
	}
	if err := inspectLocalNetworkPreflight(plan, []net.Interface{{Index: 2, Name: "Chimera"}}, func(net.Interface) ([]net.Addr, error) { return nil, errors.New("inventory unavailable") }); err == nil {
		t.Fatal("failed inventory accepted")
	}
}

func TestCommonLocalNetworkPreflightWindowsAnycast(t *testing.T) {
	p := c.NetworkPlan{Interface: "Chimera", MTU: 1420, Addresses: []netip.Prefix{netip.MustParsePrefix("10.44.0.1/24"), netip.MustParsePrefix("fd44::1/64")}}
	for _, tc := range []struct {
		addr net.Addr
		ok   bool
	}{
		{&net.IPAddr{IP: net.ParseIP("10.44.0.10")}, false},
		{&net.IPAddr{IP: net.ParseIP("fd44::10")}, false},
		{&net.IPAddr{IP: net.ParseIP("192.168.10.2")}, true},
		{&net.IPAddr{IP: net.ParseIP("fd99::10")}, true},
		{&net.IPAddr{}, false}, {(*net.IPAddr)(nil), false}, {(*net.IPNet)(nil), false},
	} {
		err := inspectLocalNetworkPreflight(p, []net.Interface{{Index: 1, Name: "Ethernet"}, {Index: 2, Name: "Chimera"}}, func(i net.Interface) ([]net.Addr, error) {
			if i.Name == "Chimera" {
				return nil, nil
			}
			return []net.Addr{tc.addr}, nil
		})
		if (err == nil) != tc.ok {
			t.Fatal(err, tc.addr)
		}
	}
}

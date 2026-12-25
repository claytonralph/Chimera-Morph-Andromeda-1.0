// SPDX-License-Identifier: Apache-2.0

//go:build linux

package platform

import (
	"errors"
	"net"
	"net/netip"
	"testing"
)

type gatewayAddressFixture string

func (a gatewayAddressFixture) Network() string { return "ip" }
func (a gatewayAddressFixture) String() string  { return string(a) }

func TestIPv4GatewayAddressPreflight(t *testing.T) {
	tunnel := netip.MustParsePrefix("10.203.71.1/24")
	for _, tc := range []struct {
		name, iface string
		addrs       []net.Addr
		fail        bool
		want        bool
	}{
		{"unrelated IPv4", "eth0", []net.Addr{gatewayAddressFixture("192.168.1.2/24")}, false, true},
		{"equal subnet", "eth0", []net.Addr{gatewayAddressFixture("10.203.71.2/24")}, false, false},
		{"broader subnet", "eth0", []net.Addr{gatewayAddressFixture("10.203.0.1/16")}, false, false},
		{"narrower subnet", "eth1", []net.Addr{gatewayAddressFixture("10.203.71.128/25")}, false, false},
		{"adjacent subnet", "eth1", []net.Addr{gatewayAddressFixture("10.203.72.1/24")}, false, true},
		{"same tunnel name", "chimera0", nil, false, false},
		{"IPv6 only", "eth0", []net.Addr{gatewayAddressFixture("fd00::1/64")}, false, true},
		{"mapped overlap", "eth0", []net.Addr{gatewayAddressFixture("::ffff:10.203.71.2/120")}, false, false},
		{"mapped ambiguous", "eth0", []net.Addr{gatewayAddressFixture("::ffff:10.203.71.2/80")}, false, false},
		{"malformed", "eth0", []net.Addr{gatewayAddressFixture("invalid")}, false, false},
		{"nil address", "eth0", []net.Addr{nil}, false, false},
		{"unreadable", "eth0", nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := inspectGatewayAddresses("chimera0", tunnel, []net.Interface{{Name: tc.iface}}, func(net.Interface) ([]net.Addr, error) {
				if tc.fail {
					return nil, errors.New("unavailable")
				}
				return tc.addrs, nil
			})
			if (err == nil) != tc.want {
				t.Fatalf("unexpected preflight result: %v", err)
			}
		})
	}
}

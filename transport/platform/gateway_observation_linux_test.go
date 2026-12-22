// SPDX-License-Identifier: Apache-2.0

//go:build linux

package platform

import (
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestIPv4GatewayActiveAddressObservation(t *testing.T) {
	address := netip.MustParsePrefix("10.203.71.1/24")
	tunnel := net.Interface{Name: "chimera0", Index: 3, Flags: net.FlagUp}
	egress := net.Interface{Name: "eth0", Index: 4, Flags: net.FlagUp}
	for _, tc := range []struct {
		name                             string
		interfaces                       []net.Interface
		tunnelAddresses, egressAddresses []net.Addr
		want                             bool
	}{
		{"exact address", []net.Interface{tunnel, egress}, []net.Addr{gatewayAddressFixture("10.203.71.1/24")}, []net.Addr{gatewayAddressFixture("192.168.1.2/24")}, true},
		{"missing tunnel", []net.Interface{egress}, nil, nil, false},
		{"missing address", []net.Interface{tunnel, egress}, nil, nil, false},
		{"incorrect address", []net.Interface{tunnel, egress}, []net.Addr{gatewayAddressFixture("10.203.71.2/24")}, nil, false},
		{"extra address", []net.Interface{tunnel, egress}, []net.Addr{gatewayAddressFixture("10.203.71.1/24"), gatewayAddressFixture("10.203.72.1/24")}, nil, false},
		{"wrong prefix", []net.Interface{tunnel}, []net.Addr{gatewayAddressFixture("10.203.71.1/25")}, nil, false},
		{"overlap", []net.Interface{tunnel, egress}, []net.Addr{gatewayAddressFixture("10.203.71.1/24")}, []net.Addr{gatewayAddressFixture("10.203.0.1/16")}, false},
		{"down", []net.Interface{{Name: "chimera0", Index: 3}}, []net.Addr{gatewayAddressFixture("10.203.71.1/24")}, nil, false},
		{"duplicate tunnel", []net.Interface{tunnel, tunnel}, []net.Addr{gatewayAddressFixture("10.203.71.1/24")}, nil, false},
		{"IPv6 not attested", []net.Interface{tunnel}, []net.Addr{gatewayAddressFixture("10.203.71.1/24"), gatewayAddressFixture("fe80::1/64")}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := inspectGatewayAddressesMode(tunnel.Name, address, tc.interfaces, func(i net.Interface) ([]net.Addr, error) {
				if i.Name == tunnel.Name {
					return tc.tunnelAddresses, nil
				}
				return tc.egressAddresses, nil
			}, true)
			if (err == nil) != tc.want {
				t.Fatal("unexpected observation", err)
			}
		})
	}
}

func TestIPv4GatewayInterfaceSetObserver(t *testing.T) {
	tunnel := linuxInterfaceIdentity{namespaceDevice: 1, namespaceInode: 2, index: 3, name: "chimera0"}
	egress := linuxInterfaceIdentity{namespaceDevice: 1, namespaceInode: 2, index: 4, name: "eth0"}
	for _, mode := range []string{"egress replaced", "egress unavailable", "tunnel replaced", "during sample", "namespace changed", "same index", "different initial namespace", "duplicate name"} {
		t.Run(mode, func(t *testing.T) {
			currentTunnel, currentEgress := tunnel, egress
			names := []string{tunnel.name, egress.name}
			if mode == "same index" {
				currentEgress.index = tunnel.index
			}
			if mode == "different initial namespace" {
				currentEgress.namespaceInode++
			}
			if mode == "duplicate name" {
				names[1] = names[0]
			}
			var unavailable bool
			calls := 0
			check, err := newGatewayInterfaceSetObserver(names, func(name string) (linuxInterfaceIdentity, error) {
				if name == tunnel.name {
					return currentTunnel, nil
				}
				if unavailable {
					return linuxInterfaceIdentity{}, errors.New("fixture missing")
				}
				return currentEgress, nil
			}, func() error {
				calls++
				if mode == "during sample" && calls == 2 {
					currentEgress.index++
				}
				return nil
			})
			if mode == "same index" || mode == "different initial namespace" || mode == "duplicate name" {
				if err == nil || check != nil || calls != 0 {
					t.Fatal("invalid initial interface set admitted")
				}
				return
			}
			if err != nil || calls != 1 {
				t.Fatal(err, calls)
			}
			switch mode {
			case "egress replaced":
				currentEgress.index++
			case "egress unavailable":
				unavailable = true
			case "tunnel replaced":
				currentTunnel.index++
			case "namespace changed":
				currentEgress.namespaceInode++
			}
			if err := check(); !errors.Is(err, errLinuxInterfaceIdentity) {
				t.Fatal("changed interface set accepted", err)
			}
			n := calls
			currentTunnel, currentEgress, unavailable = tunnel, egress, false
			if err := check(); !errors.Is(err, errLinuxInterfaceIdentity) || calls != n {
				t.Fatal("retired observer revived", err, calls)
			}
		})
	}
}

// SPDX-License-Identifier: Apache-2.0

//go:build linux

package platform

import (
	"errors"
	"net"
	"strings"
	"testing"
)

func TestIPv4GatewayPreflightObservations(t *testing.T) {
	const route = "Iface Destination Gateway Flags RefCnt Use Metric Mask\neth0 00000000 0100000A 0003 0 0 0 00000000\n"
	_, ip, _ := net.ParseCIDR("10.0.0.2/24")
	read := func(path string) ([]byte, error) {
		if path == "/proc/net/route" {
			return []byte(route), nil
		}
		return []byte("1\n"), nil
	}
	iface := func(string) (net.Flags, []net.Addr, error) { return net.FlagUp, []net.Addr{ip}, nil }
	if err := inspectIPv4Gateway("chimera0", "eth0", read, iface); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, tunnel, egress, want string
		read                       func(string) ([]byte, error)
		iface                      func(string) (net.Flags, []net.Addr, error)
	}{
		{"same", "eth0", "eth0", "distinct", read, iface},
		{"loopback tunnel", "lo", "eth0", "distinct", read, iface},
		{"loopback egress", "chimera0", "lo", "distinct", read, iface},
		{"path", "chimera0", "../eth0", "valid", read, iface},
		{"forwarding off", "chimera0", "eth0", "global IPv4 forwarding is not enabled", func(p string) ([]byte, error) {
			if p == "/proc/sys/net/ipv4/ip_forward" {
				return []byte("0"), nil
			}
			return read(p)
		}, iface},
		{"unreadable", "chimera0", "eth0", "cannot be read", func(string) ([]byte, error) { return nil, errors.New("unavailable") }, iface},
		{"route missing", "chimera0", "eth0", "no active IPv4 default route", func(p string) ([]byte, error) {
			if p == "/proc/net/route" {
				return []byte(strings.ReplaceAll(route, "eth0", "eth1")), nil
			}
			return read(p)
		}, iface},
		{"down", "chimera0", "eth0", "must be up", read, func(string) (net.Flags, []net.Addr, error) { return 0, []net.Addr{ip}, nil }},
		{"loopback", "chimera0", "eth0", "non-loopback", read, func(string) (net.Flags, []net.Addr, error) { return net.FlagUp | net.FlagLoopback, []net.Addr{ip}, nil }},
		{"no address", "chimera0", "eth0", "no usable IPv4", read, func(string) (net.Flags, []net.Addr, error) { return net.FlagUp, nil, nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := inspectIPv4Gateway(tc.tunnel, tc.egress, tc.read, tc.iface)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

func TestMainIPv4DefaultListed(t *testing.T) {
	for _, tc := range []struct {
		row  string
		want bool
	}{
		{"eth0 00000000 0100000A 0003 0 0 0 00000000", true},
		{"eth0 00000000 0100000A 0203 0 0 0 00000000", false},
		{"eth0 00000000 0100000A 0000 0 0 0 00000000", false},
		{"eth0 00000000 0100000A 0003 0 0 0 FFFFFFFF", false},
		{"eth1 00000000 0100000A 0003 0 0 0 00000000", false},
		{"malformed", false},
	} {
		if got := mainIPv4DefaultListed(tc.row, "eth0"); got != tc.want {
			t.Errorf("%s: %v", tc.row, got)
		}
	}
}

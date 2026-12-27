// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"net/netip"
	"testing"
)

func TestWindowsNativeFullTunnelAdmission(t *testing.T) {
	// This tests the no-owner policy, not availability of WFP on the
	// particular runner. The positive owner case is tested separately.
	saved := windowsFullTunnelOwnerAvailable
	t.Cleanup(func() { windowsFullTunnelOwnerAvailable = saved })
	windowsFullTunnelOwnerAvailable = func() bool { return false }
	for _, tc := range []struct {
		os, route, role        string
		preconfigured, wantErr bool
	}{
		{"windows", "0.0.0.0/0", "client", false, true},
		{"windows", "0.0.0.0/1", "client", false, true},
		{"windows", "128.0.0.0/1", "", false, true},
		{"windows", "10.20.0.0/16", "client", false, false},
		{"linux", "0.0.0.0/0", "client", false, false},
		{"windows", "0.0.0.0/0", "client", true, false},
		{"windows", "0.0.0.0/0", "server", false, false},
	} {
		var cfg Config
		cfg.Interface.Carrier.Role = tc.role
		cfg.Peers = []PeerConfig{{AllowedIPs: []netip.Prefix{netip.MustParsePrefix(tc.route)}}}
		if err := validateNativeFullTunnelPlatform(tc.os, tc.preconfigured, cfg); (err != nil) != tc.wantErr {
			t.Fatalf("%+v: %v", tc, err)
		}
	}
}

func TestWindowsFullTunnelAdmittedOnlyWithInstalledOwner(t *testing.T) {
	saved := windowsFullTunnelOwnerAvailable
	defer func() { windowsFullTunnelOwnerAvailable = saved }()
	windowsFullTunnelOwnerAvailable = func() bool { return true }
	var cfg Config
	cfg.Interface.Carrier.Role = "client"
	cfg.Peers = []PeerConfig{{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}}
	if err := validateNativeFullTunnelPlatform("windows", false, cfg); err != nil {
		t.Fatalf("installed owner must admit a direct full tunnel: %v", err)
	}
	cfg.Interface.Carrier.Mode = "quic"
	if err := validateNativeFullTunnelPlatform("windows", false, cfg); err == nil {
		t.Fatal("managed carrier is outside the Windows firewall allowlist and must be refused")
	}
}

func TestWindowsFullTunnelEndpointsResolveBeforeBarrier(t *testing.T) {
	var cfg Config
	cfg.Interface.DNS = []netip.Addr{netip.MustParseAddr("10.8.0.1"), netip.MustParseAddr("fd00::1")}
	cfg.Peers = []PeerConfig{{Endpoint: "vpn.example.test:51820"}, {Endpoint: "198.51.100.9:443"}, {Endpoint: "198.51.100.9:443"}}
	resolve := func(h string) (netip.Addr, error) {
		if h == "vpn.example.test" {
			return netip.MustParseAddr("203.0.113.7"), nil
		}
		return netip.ParseAddr(h)
	}
	eps, dns, err := windowsFullTunnelEndpoints(cfg, resolve)
	if err != nil || len(eps) != 2 || eps[0].IP.String() != "203.0.113.7" || eps[0].Protocol != "udp" || eps[1].Port != 443 {
		t.Fatalf("%+v %v", eps, err)
	}
	if len(dns) != 1 || dns[0].String() != "10.8.0.1" {
		t.Fatalf("IPv4 DNS only: %v", dns)
	}
	cfg.Peers = []PeerConfig{{Endpoint: "[2001:db8::1]:51820"}}
	if eps, _, err := windowsFullTunnelEndpoints(cfg, resolve); err != nil || len(eps) != 1 {
		t.Fatalf("IPv6 transport endpoint: %+v %v", eps, err)
	}
}

func TestWindowsFullTunnelRefusesExcessDNSInsteadOfTruncating(t *testing.T) {
	var cfg Config
	cfg.Peers = []PeerConfig{{Endpoint: "203.0.113.7:51820"}}
	for i := 1; i <= 5; i++ {
		cfg.Interface.DNS = append(cfg.Interface.DNS, netip.AddrFrom4([4]byte{10, 8, 0, byte(i)}))
	}
	if _, _, err := windowsFullTunnelEndpoints(cfg, netip.ParseAddr); err == nil {
		t.Fatal("five DNS servers must be refused, not truncated to four")
	}
	cfg.Interface.DNS = cfg.Interface.DNS[:4]
	if _, dns, err := windowsFullTunnelEndpoints(cfg, netip.ParseAddr); err != nil || len(dns) != 4 {
		t.Fatalf("four DNS servers must be kept: %v %v", dns, err)
	}
}

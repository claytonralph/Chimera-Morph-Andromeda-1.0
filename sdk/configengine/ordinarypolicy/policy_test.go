// SPDX-License-Identifier: Apache-2.0

package ordinarypolicy

import (
	"net/netip"
	"testing"
)

func validProfile() Profile {
	return Profile{AutoRoutes: true, Addresses: []netip.Prefix{netip.MustParsePrefix("10.77.0.2/24")}, Peers: []Peer{{Endpoint: "192.0.2.1:51820", Routes: []netip.Prefix{netip.MustParsePrefix("10.77.0.1/32")}}}}
}

func TestCommonAdmission(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Profile)
	}{
		{"manual routes", func(p *Profile) { p.AutoRoutes = false }},
		{"mark", func(p *Profile) { p.PacketMark = true }},
		{"DNS", func(p *Profile) { p.DNSRequested = true }},
		{"backend extensions", func(p *Profile) { p.BackendExtensions = true }},
		{"carrier", func(p *Profile) { p.NonDirectCarrier = true }},
		{"no interface addresses", func(p *Profile) { p.Addresses = nil }},
		{"no peers", func(p *Profile) { p.Peers = nil }},
		{"no selectors", func(p *Profile) { p.Peers[0].Routes = nil }},
		{"default route", func(p *Profile) { p.Peers[0].Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")} }},
		{"half default route", func(p *Profile) { p.Peers[0].Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1")} }},
		{"invalid address", func(p *Profile) { p.Addresses = []netip.Prefix{{}} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := validProfile()
			tc.change(&p)
			if ValidateForeground(p) == nil || ValidatePrivateIPv4(p, true) == nil {
				t.Fatal("ordinary scope expanded")
			}
		})
	}
	p := validProfile()
	if ValidateForeground(p) != nil || ValidatePrivateIPv4(p, false) != nil {
		t.Fatal("ordinary profile rejected")
	}
	p.AdvisoryEngines, p.AdvancedExecution = true, true
	if ValidateForeground(p) != nil || ValidatePrivateIPv4(p, false) != nil {
		t.Fatal("Chimera engines refused in an ordinary session")
	}
	p.AdvisoryEngines, p.AdvancedExecution = false, false
	p.PQRequested = true
	if ValidateForeground(p) == nil || ValidatePrivateIPv4(p, false) == nil || ValidatePrivateIPv4(p, true) != nil {
		t.Fatal("PQ admission scope changed")
	}
}

func TestPrivateIPv4RouteIsolation(t *testing.T) {
	for _, tc := range []struct {
		endpoint, route string
		ok              bool
	}{
		{"192.0.2.1:51820", "10.77.0.1/32", true},
		{"172.16.0.1:51820", "10.77.0.1/32", true},
		{"10.77.0.99:51820", "10.77.0.1/32", false},
		{"192.168.10.5:51820", "192.168.10.0/24", false},
		{"example.invalid:51820", "10.77.0.1/32", false},
		{"[::ffff:192.0.2.1]:51820", "10.77.0.1/32", false},
		{"127.0.0.1:51820", "10.77.0.1/32", false},
		{"192.0.2.1:0", "10.77.0.1/32", false},
		{"192.0.2.1:51820", "8.8.8.8/32", false},
	} {
		t.Run(tc.endpoint+"/"+tc.route, func(t *testing.T) {
			p := validProfile()
			p.Peers[0] = Peer{Endpoint: tc.endpoint, Routes: []netip.Prefix{netip.MustParsePrefix(tc.route)}}
			if (ValidatePrivateIPv4(p, false) == nil) != tc.ok {
				t.Fatal("route decision changed")
			}
		})
	}
	// The second peer's route must not capture the first peer's outer endpoint.
	p := validProfile()
	p.Peers[0].Endpoint = "172.20.1.1:51820"
	p.Peers = append(p.Peers, Peer{Endpoint: "192.0.2.2:51820", Routes: []netip.Prefix{netip.MustParsePrefix("172.20.0.0/16")}})
	if ValidatePrivateIPv4(p, false) == nil {
		t.Fatal("cross-peer route overlap accepted")
	}
}

func TestStartupReadback(t *testing.T) {
	base := Startup{Active: true, CarrierRunning: true, Direct: true}
	if ConfirmStartup(base, false) != nil {
		t.Fatal("ordinary startup rejected")
	}
	for _, change := range []func(*Startup){func(s *Startup) { s.Active = false }, func(s *Startup) { s.CarrierRunning = false }, func(s *Startup) { s.CarrierStopped = true }, func(s *Startup) { s.Direct = false }, func(s *Startup) { s.FullTunnel = true }, func(s *Startup) { s.KillSwitch = true }, func(s *Startup) { s.Failed = true }} {
		s := base
		change(&s)
		if ConfirmStartup(s, true) == nil {
			t.Fatal("contradictory startup accepted")
		}
	}
	base.ContinuousPQ = true
	if ConfirmStartup(base, false) == nil || ConfirmStartup(base, true) != nil {
		t.Fatal("PQ readback scope changed")
	}
}

func TestFullTunnelAdmission(t *testing.T) {
	full := func() Profile {
		p := validProfile()
		p.DNSRequested = true
		p.Peers[0].Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
		return p
	}
	p := full()
	if !RequestsFullTunnel(p) || ValidateForeground(p) != nil || ValidatePrivateIPv4(p, false) != nil {
		t.Fatal("ordinary full tunnel with VPN DNS refused")
	}
	p.AdvisoryEngines, p.AdvancedExecution = true, true
	if ValidatePrivateIPv4(p, false) != nil {
		t.Fatal("Chimera engines refused in a full tunnel")
	}
	for _, tc := range []struct {
		name   string
		change func(*Profile)
	}{
		{"no VPN DNS", func(p *Profile) { p.DNSRequested = false }},
		{"carrier", func(p *Profile) { p.NonDirectCarrier = true }},
		{"mark", func(p *Profile) { p.PacketMark = true }},
		{"backend extensions", func(p *Profile) { p.BackendExtensions = true }},
		{"manual routes", func(p *Profile) { p.AutoRoutes = false }},
		{"two peers", func(p *Profile) { p.Peers = append(p.Peers, p.Peers[0]) }},
		{"extra route", func(p *Profile) {
			p.Peers[0].Routes = append(p.Peers[0].Routes, netip.MustParsePrefix("10.77.0.1/32"))
		}},
		{"IPv6 default", func(p *Profile) {
			p.Peers[0].Routes = append(p.Peers[0].Routes, netip.MustParsePrefix("::/0"))
		}},
		{"hostname endpoint", func(p *Profile) { p.Peers[0].Endpoint = "vpn.example.org:51820" }},
		{"IPv6 default, public tunnel address", func(p *Profile) {
			p.Peers[0].Routes = append(p.Peers[0].Routes, netip.MustParsePrefix("::/0"))
			p.Addresses = append(p.Addresses, netip.MustParsePrefix("2001:db8::2/64"))
		}},
		{"IPv6 tunnel only", func(p *Profile) { p.Addresses = []netip.Prefix{netip.MustParsePrefix("fd00:1::2/64")} }},
		{"IPv4-mapped endpoint", func(p *Profile) { p.Peers[0].Endpoint = "[::ffff:198.51.100.1]:51820" }},
		{"endpoint inside tunnel", func(p *Profile) { p.Peers[0].Endpoint = "10.77.0.9:51820" }},
		{"public tunnel address", func(p *Profile) { p.Addresses = []netip.Prefix{netip.MustParsePrefix("198.18.0.2/24")} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := full()
			tc.change(&p)
			if ValidateForeground(p) == nil || ValidatePrivateIPv4(p, true) == nil {
				t.Fatal("full tunnel admitted an unsupported profile")
			}
		})
	}
	p = full()
	p.Peers[0].Endpoint = "[2001:db8::1]:51820"
	p.Peers[0].Routes = append(p.Peers[0].Routes, netip.MustParsePrefix("::/0"))
	p.Addresses = append(p.Addresses, netip.MustParsePrefix("fd00:1::2/64"))
	if err := ValidateForeground(p); err != nil {
		t.Fatal("full tunnel with IPv6 refused:", err)
	}
	p = full()
	p.PQRequested = true
	if ValidatePrivateIPv4(p, false) == nil || ValidatePrivateIPv4(p, true) != nil {
		t.Fatal("PQ admission scope changed for full tunnel")
	}
}

func TestStartupConfirmsFullTunnelOnlyWithKillSwitch(t *testing.T) {
	base := Startup{Active: true, CarrierRunning: true, Direct: true}
	for _, tc := range []struct {
		full, kill, ok bool
	}{{false, false, true}, {true, true, true}, {true, false, false}, {false, true, false}} {
		s := base
		s.FullTunnel, s.KillSwitch = tc.full, tc.kill
		if (ConfirmStartup(s, false) == nil) != tc.ok {
			t.Fatalf("full=%v kill=%v", tc.full, tc.kill)
		}
	}
}

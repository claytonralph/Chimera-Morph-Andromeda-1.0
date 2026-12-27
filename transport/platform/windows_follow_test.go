// SPDX-License-Identifier: Apache-2.0

package platform

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestWindowsServerRoutesFollowTheNetwork(t *testing.T) {
	ip := netip.MustParseAddr
	home := WindowsPhysicalPath{Alias: "Wi-Fi", NextHop: ip("192.168.1.1"), Index: 7}
	cafe := WindowsPhysicalPath{Alias: "Wi-Fi", NextHop: ip("10.0.0.1"), Index: 7}
	r := NewWindowsServerRoutes(WindowsProtectedIPv4Plan{Physical: home, Endpoints: []WindowsTransportEndpoint{
		{IP: ip("198.51.100.10"), Port: 51820, Protocol: "udp"}, {IP: ip("198.51.100.10"), Port: 443, Protocol: "tcp"}}}, home)
	var scripts []string
	answer, fail := "MOVED", error(nil)
	run := func(s string) (string, error) { scripts = append(scripts, s); return answer, fail }

	if err := r.Restore(run); err != nil || len(scripts) != 0 {
		t.Fatalf("restore before any move ran something: %v %d", err, len(scripts))
	}
	if err := r.Move(home, run); err != nil || len(scripts) != 0 {
		t.Fatal("a move to the same network ran something")
	}
	if err := r.Move(WindowsPhysicalPath{Index: 7}, run); err == nil {
		t.Fatal("moved to a path without a router")
	}
	fail = errors.New("busy")
	if err := r.Move(cafe, run); err == nil || r.Current() != home {
		t.Fatal("a failed move was recorded")
	}
	fail = nil
	if err := r.Move(cafe, run); err != nil || r.Current() != cafe {
		t.Fatalf("move: %v, now %v", err, r.Current())
	}
	s := scripts[len(scripts)-1]
	for _, want := range []string{"'7|192.168.1.1'", "$hop = '10.0.0.1'", "'198.51.100.10/32'"} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %s:\n%s", want, s)
		}
	}
	if strings.Count(s, "198.51.100.10") != 1 {
		t.Error("one address with several ports needs one route")
	}
	if err := r.Restore(run); err != nil || r.Current() != home || !strings.Contains(scripts[len(scripts)-1], "$hop = ''") {
		t.Fatalf("restore: %v", err)
	}
}

func TestWindowsServerRoutesOffTheDefaultRouterStay(t *testing.T) {
	router := WindowsPhysicalPath{Alias: "Ethernet", NextHop: netip.MustParseAddr("192.168.1.1"), Index: 5}
	other := WindowsPhysicalPath{Alias: "Wi-Fi", NextHop: netip.MustParseAddr("10.0.0.1"), Index: 7}
	for name, physical := range map[string]WindowsPhysicalPath{
		"behind the default router": router,
		"behind another router":     {Alias: "Ethernet 2", NextHop: netip.MustParseAddr("172.29.8.245"), Index: 9},
		"on the local network":      {Alias: "Ethernet", NextHop: netip.IPv4Unspecified(), Index: 5},
	} {
		r := NewWindowsServerRoutes(WindowsProtectedIPv4Plan{Physical: physical}, router)
		run := func(string) (string, error) { return "MOVED", nil }
		for i, step := range []struct{ router, want WindowsPhysicalPath }{{other, other}, {router, physical}, {router, physical}, {other, other}, {router, physical}} {
			got := r.Target(step.router)
			if got != step.want {
				t.Errorf("%s, step %d: %+v", name, i, got)
			}
			if err := r.Move(got, run); err != nil || r.Current() != got {
				t.Errorf("%s, step %d: %v", name, i, err)
			}
		}
	}
}

func TestWindowsServerRoutesPickUpIPv6Later(t *testing.T) {
	plan := WindowsProtectedIPv4Plan{Endpoints: []WindowsTransportEndpoint{
		{IP: netip.MustParseAddr("198.51.100.10"), Port: 443, Protocol: "tcp"}, {IP: netip.MustParseAddr("2001:db8::10"), Port: 443, Protocol: "tcp"}}}
	r := NewWindowsServerRoutes6(plan, WindowsPhysicalPath{}) // no IPv6 network yet
	var last string
	run := func(s string) (string, error) { last = s; return "MOVED", nil }
	to := WindowsPhysicalPath{Alias: "Wi-Fi", NextHop: netip.MustParseAddr("fe80::1"), Index: 7}
	if r.Move(WindowsPhysicalPath{Alias: "Wi-Fi", NextHop: netip.MustParseAddr("192.168.1.1"), Index: 7}, run) == nil {
		t.Fatal("moved IPv6 routes to an IPv4 router")
	}
	if err := r.Move(r.Target(to), run); err != nil || !strings.Contains(last, "'2001:db8::10/128'") || strings.Contains(last, "198.51.100.10") {
		t.Fatalf("%v\n%s", err, last)
	}
	if err := r.Restore(run); err != nil || !strings.Contains(last, "$hop = ''") {
		t.Fatalf("restore: %v", err)
	}
}

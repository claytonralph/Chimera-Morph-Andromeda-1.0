// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func sixConfig() Config {
	var cfg Config
	cfg.Interface.Addresses = []netip.Prefix{netip.MustParsePrefix("10.203.71.2/24"), netip.MustParsePrefix("fd00:1::2/64")}
	cfg.Peers = []PeerConfig{{Endpoint: "192.0.2.1:51820", EndpointPool: []string{"192.0.2.1:4500", "[2001:db8::1]:51820"},
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}}}
	return cfg
}

func TestWithoutIPv6(t *testing.T) {
	cfg := sixConfig()
	if !carriesIPv6(cfg) || !usesIPv6(cfg) {
		t.Fatal("the profile carries IPv6")
	}
	four := withoutIPv6(cfg)
	if carriesIPv6(four) || usesIPv6(four) || !fullTunnelRequested(four) || len(four.Interface.Addresses) != 1 || len(four.Peers[0].AllowedIPs) != 1 {
		t.Fatalf("%+v", four)
	}
	if !carriesIPv6(cfg) {
		t.Fatal("changed the original profile")
	}
	cfg.Interface.Addresses = cfg.Interface.Addresses[:1]
	if carriesIPv6(cfg) {
		t.Fatal("no IPv6 address, nothing to carry it with")
	}
}

func TestPathsFollowWhatTheNetworkHas(t *testing.T) {
	four, six := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	pool := []string{"192.0.2.1:51820", "[2001:db8::1]:4500", "192.0.2.1:4500", "[2001:db8::1]:51820"}
	home, home6, link := netip.MustParseAddr("192.168.1.2"), netip.MustParseAddr("2001:db8:1::2"), netip.MustParseAddr("fe80::2")
	tunnel6 := netip.MustParseAddr("fd00:1::2")
	for _, c := range []struct {
		name       string
		src4, src6 netip.Addr
		want       []netip.Addr
		next       int
	}{
		{"both", home, home6, []netip.Addr{four, six}, 1},
		{"IPv4 only", home, netip.Addr{}, []netip.Addr{four}, 2},
		{"IPv6 would go into the tunnel", home, tunnel6, []netip.Addr{four}, 2},
		{"IPv6 on the own link only", home, link, []netip.Addr{four}, 2},
		{"IPv6 only", netip.Addr{}, home6, []netip.Addr{six}, 1},
		{"nothing to go by", netip.Addr{}, netip.Addr{}, []netip.Addr{four, six}, 1},
	} {
		r := &autopilotRun{pool: pool, addrs: []netip.Addr{four, six}, reach: newPathReach(sixConfig())}
		r.reach.dial = func(to netip.AddrPort) (netip.Addr, error) {
			src := c.src4
			if to.Addr().Is6() {
				src = c.src6
			}
			if !src.IsValid() {
				return src, errors.New("network is unreachable")
			}
			return src, nil
		}
		if got := r.liveAddrs(); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		if got := r.nextDirect(0); got != c.next {
			t.Errorf("%s: next direct endpoint %d, want %d", c.name, got, c.next)
		}
	}
	r := &autopilotRun{pool: pool[:1], addrs: []netip.Addr{four}, reach: &pathReach{dial: func(netip.AddrPort) (netip.Addr, error) {
		t.Error("asked about a server with IPv4 only")
		return netip.Addr{}, nil
	}}}
	if len(r.liveAddrs()) != 1 || r.nextDirect(0) != 0 {
		t.Error("one address, one endpoint")
	}
}

func TestMobilityLeavesIPv6ToAutopilot(t *testing.T) {
	cfg := sixConfig()
	cfg.Peers[0].EndpointPool = append(cfg.Peers[0].EndpointPool, "192.0.2.2:51820")
	cfg.Interface.MobilityMode, cfg.Interface.MobilityIntervalSeconds = "failover", 0
	policies, _, err := mobilityPolicies(cfg)
	if err != nil || len(policies) != 1 || len(policies[0].Candidates) != 3 {
		t.Fatalf("%+v %v", policies, err)
	}
	cfg.Peers[0].EndpointPool = []string{"[2001:db8::1]:51820"}
	if policies, _, err = mobilityPolicies(cfg); err != nil || len(policies) != 0 {
		t.Fatalf("IPv6 spares only: %+v %v", policies, err)
	}
}

func TestListenEverywhere(t *testing.T) {
	for _, c := range []struct {
		in   string
		six  bool
		want string
	}{{"[::]:443", true, "[::]:443"}, {"[::]:443", false, "0.0.0.0:443"}, {"0.0.0.0:443", true, "0.0.0.0:443"}, {"[2001:db8::1]:443", false, "[2001:db8::1]:443"}} {
		if got := listenEverywhere(c.in, c.six); got != c.want {
			t.Errorf("%s (%t): %s, want %s", c.in, c.six, got, c.want)
		}
	}
}

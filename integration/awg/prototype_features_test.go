// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"net/netip"
	"testing"
)

func TestFullTunnelTargetsPerCarrier(t *testing.T) {
	cfg := Config{Peers: []PeerConfig{{Endpoint: "192.0.2.1:51820"}}}
	if got := fullTunnelTargets(cfg); len(got) != 1 || got[0].protocol != "udp" || got[0].port != "51820" {
		t.Fatal(got)
	}
	cfg.Interface.Carrier = CarrierConfig{Mode: "tls", Remote: "192.0.2.1:443"}
	if got := fullTunnelTargets(cfg); len(got) != 1 || got[0].protocol != "tcp" {
		t.Fatal(got)
	}
}

func TestFullTunnelKillSwitchAdmitsSpareEndpoints(t *testing.T) {
	cfg := Config{Peers: make([]PeerConfig, 1)}
	cfg.Peers[0].Endpoint = "192.0.2.1:51820"
	cfg.Peers[0].EndpointPool = []string{"192.0.2.1:443", "[2001:db8::1]:51820"}
	got := fullTunnelTargets(cfg)
	if len(got) != 3 || got[0].spare || !got[1].spare || got[1].port != "443" || !got[2].spare || got[2].host != "2001:db8::1" {
		t.Fatalf("targets %+v", got)
	}
	resolve := func(h string) (netip.Addr, error) { return netip.ParseAddr(h) }
	eps, _, err := windowsFullTunnelEndpoints(cfg, resolve)
	if err != nil || len(eps) != 2 {
		t.Fatalf("Windows kill switch endpoints %+v %v (IPv6 spare must be skipped, IPv4 spare kept)", eps, err)
	}
	cfg.Peers[0].Endpoint = "[2001:db8::1]:51820"
	if _, _, err := windowsFullTunnelEndpoints(cfg, resolve); err == nil {
		t.Fatal("an IPv6 primary endpoint must still be refused")
	}
}

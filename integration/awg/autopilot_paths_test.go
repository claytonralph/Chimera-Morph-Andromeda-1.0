// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestSpreadPoolGetsPastAPortOrAnAddressInOneHop(t *testing.T) {
	pool := []string{"192.0.2.1:51820", "192.0.2.1:4500", "192.0.2.1:3478", "192.0.2.2:51820", "192.0.2.2:4500", "192.0.2.2:3478"}
	got := spreadPool(pool)
	if got[0] != pool[0] || len(got) != len(pool) {
		t.Fatalf("spread %v", got)
	}
	a, b := netip.MustParseAddrPort(got[0]), netip.MustParseAddrPort(got[1])
	if a.Addr() == b.Addr() || a.Port() == b.Port() {
		t.Errorf("first hop %s to %s keeps the port or the address", a, b)
	}
	slices.Sort(got)
	slices.Sort(pool)
	if !slices.Equal(got, pool) {
		t.Errorf("endpoints lost or repeated: %v", got)
	}
	if addrs := pathAddrs(append(pool, "[2001:db8::1]:51820")); len(addrs) != 3 {
		t.Errorf("addresses %v", addrs)
	}
}

func TestSpreadPoolGivesEveryAddressATurn(t *testing.T) {
	var pool []string
	addrs := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "[2001:db8::1]"}
	for _, a := range addrs {
		for _, p := range []string{"51820", "4500", "3478", "20001"} {
			pool = append(pool, a+":"+p)
		}
	}
	for n := 2; n <= len(addrs); n++ {
		got := spreadPool(pool[:4*n])
		if seen := pathAddrs(got[:n]); len(seen) != n {
			t.Errorf("%d addresses: the first %d tries reach %v", n, n, seen)
		}
	}
}

func TestNextSpareDiffersFromWhatIsOpen(t *testing.T) {
	rungs := []string{"direct", "quic", "http3", "tls"}
	one, two := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	none := func(autopilotPath) bool { return false }
	fill := func(addrs []netip.Addr, active autopilotPath, cooling func(autopilotPath) bool) []autopilotPath {
		var open []autopilotPath
		for range 2 {
			if p, ok := nextSpare(rungs, addrs, active, open, cooling); ok {
				open = append(open, p)
			}
		}
		return open
	}
	for _, c := range []struct {
		name    string
		addrs   []netip.Addr
		active  autopilotPath
		cooling func(autopilotPath) bool
		want    []autopilotPath
	}{
		{"one address", []netip.Addr{one}, autopilotPath{"direct", one}, none, []autopilotPath{{"tls", one}, {"quic", one}}},
		{"two addresses", []netip.Addr{one, two}, autopilotPath{"direct", one}, none, []autopilotPath{{"tls", two}, {"quic", two}}},
		{"on tls", []netip.Addr{one, two}, autopilotPath{"tls", two}, none, []autopilotPath{{"quic", one}, {"http3", one}}},
		{"UDP blocked", []netip.Addr{one, two}, autopilotPath{"tls", one}, func(p autopilotPath) bool { return p.rung != "tls" }, []autopilotPath{{"tls", two}}},
		{"UDP blocked, one address", []netip.Addr{one}, autopilotPath{"tls", one}, func(p autopilotPath) bool { return p.rung != "tls" }, []autopilotPath{{"tls", one}}},
	} {
		if got := fill(c.addrs, c.active, c.cooling); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestKillSwitchCoversEveryPath(t *testing.T) {
	cfg := Config{Peers: []PeerConfig{{Endpoint: "192.0.2.1:51820", EndpointPool: []string{"192.0.2.1:4500", "192.0.2.2:51820", "192.0.2.2:4500"}}}}
	cfg.Interface.Autopilot = AutopilotProfile{Enabled: true, QUIC: "192.0.2.1:8443", HTTP3: "192.0.2.1:443", TLS: "192.0.2.1:443"}
	have := map[string]bool{}
	for _, e := range fullTunnelTargets(cfg) {
		have[e.protocol+" "+e.host+":"+e.port] = true
	}
	for _, host := range []string{"192.0.2.1", "192.0.2.2"} {
		for _, want := range []string{"udp " + host + ":51820", "udp " + host + ":4500", "udp " + host + ":8443", "udp " + host + ":443", "tcp " + host + ":443"} {
			if !have[want] {
				t.Errorf("the kill switch would block %s", want)
			}
		}
	}
	if len(have) != 10 {
		t.Errorf("%d destinations allowed, want exactly 10: %v", len(have), have)
	}
}

func TestASilentPathIsLeftEvenAfterAHandshake(t *testing.T) {
	for _, carrier := range []bool{false, true} {
		plain, shaken := startWait(carrier, false), startWait(carrier, true)
		if shaken <= plain || shaken > 6*time.Second {
			t.Errorf("carrier %v: waits %s, after a handshake %s", carrier, plain, shaken)
		}
	}
}

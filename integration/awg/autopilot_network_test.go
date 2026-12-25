// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"slices"
	"testing"
)

func TestNetworkWatch(t *testing.T) {
	start := func() networkWatch {
		return networkWatch{serverKey: "k", gw: "wlan0/192.168.1.1", mac: "aa:aa:aa:aa:aa:aa"}
	}
	type id struct{ gw, mac string }
	for _, c := range []struct {
		name  string
		seen  []id
		moves int
	}{
		{"same network", []id{{"wlan0/192.168.1.1", "aa:aa:aa:aa:aa:aa"}, {"wlan0/192.168.1.1", "aa:aa:aa:aa:aa:aa"}}, 0},
		{"router's hardware address no longer known", []id{{"wlan0/192.168.1.1", ""}, {"wlan0/192.168.1.1", ""}}, 0},
		{"no network for a while", []id{{"", ""}, {"", ""}, {"wlan0/192.168.1.1", ""}}, 0},
		{"another router", []id{{"wlan0/10.0.0.1", ""}, {"wlan0/10.0.0.1", ""}, {"wlan0/10.0.0.1", ""}}, 1},
		{"another router seen only once", []id{{"wlan0/10.0.0.1", ""}, {"wlan0/192.168.1.1", ""}, {"wlan0/10.0.0.1", ""}}, 0},
		{"same address, other router", []id{{"wlan0/192.168.1.1", "bb:bb:bb:bb:bb:bb"}, {"wlan0/192.168.1.1", "bb:bb:bb:bb:bb:bb"}}, 1},
		{"there and back", []id{{"eth0/10.0.0.1", ""}, {"eth0/10.0.0.1", ""}, {"wlan0/192.168.1.1", ""}, {"wlan0/192.168.1.1", ""}}, 2},
		{"router's hardware address learned after moving", []id{{"wlan0/10.0.0.1", ""}, {"wlan0/10.0.0.1", ""}, {"wlan0/10.0.0.1", "cc:cc:cc:cc:cc:cc"}, {"wlan0/10.0.0.1", "cc:cc:cc:cc:cc:cc"}}, 1},
	} {
		w, moves := start(), 0
		for _, s := range c.seen {
			if w.look(s.gw, s.mac) != nil {
				moves++
			}
		}
		if moves != c.moves {
			t.Errorf("%s: %d moves, want %d", c.name, moves, c.moves)
		}
	}
	a, b := start(), start()
	b.gw = "wlan0/10.0.0.1"
	if slices.Equal(a.keys(), b.keys()) || len(a.keys()) != 2 {
		t.Error("two networks share memory keys")
	}
}

// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"errors"
	"fmt"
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
	w := start()
	if w.moved("wlan0/192.168.1.1", "") != nil || w.moved("", "") != nil || w.moved("wlan0/10.0.0.1", "") == nil || w.look("wlan0/10.0.0.1", "") != nil {
		t.Error("a move seen with a dead connection is not recognised once")
	}
	w = start()
	if w.elsewhere("wlan0/192.168.1.1", "") || w.elsewhere("", "") || !w.elsewhere("wlan0/10.0.0.1", "") || !w.elsewhere("wlan0/192.168.1.1", "bb:bb:bb:bb:bb:bb") {
		t.Error("a backup that connected over the next network counts for this one")
	}
	a, b := start(), start()
	b.gw = "wlan0/10.0.0.1"
	if slices.Equal(a.keys(), b.keys()) || len(a.keys()) != 2 {
		t.Error("two networks share memory keys")
	}
}

// portDevice behaves as the real device: a failed bind gives the port up.
type portDevice struct {
	port        uint16
	busy, calls int
}

func (d *portDevice) BindUpdate() error {
	d.calls++
	if d.busy--; d.busy >= 0 && d.port != 0 {
		d.port = 0
		return errors.New("bind: address already in use")
	}
	if d.port == 0 {
		d.port = 60000
	}
	return nil
}
func (d *portDevice) IpcGet() (string, error) {
	return fmt.Sprintf("private_key=x\nlisten_port=%d\nfwmark=0\n", d.port), nil
}
func (d *portDevice) IpcSet(s string) error {
	d.port = deviceListenPort(s)
	return d.BindUpdate()
}

func TestReopenSocketsKeepsThePort(t *testing.T) {
	for _, c := range []struct {
		busy, calls int
		port        uint16
	}{{0, 1, 51000}, {2, 3, 51000}, {99, 5, 60000}} {
		d := &portDevice{port: 51000, busy: c.busy}
		if err := reopenSockets(d, 5, 0); err != nil || d.port != c.port || d.calls != c.calls {
			t.Errorf("busy %d times: %v, port %d after %d attempts, want %d after %d", c.busy, err, d.port, d.calls, c.port, c.calls)
		}
	}
}

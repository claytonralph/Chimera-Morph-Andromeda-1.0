// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"net/netip"
	"slices"
	"testing"
)

func TestAndroidTunnel(t *testing.T) {
	var cfg Config
	cfg.Interface.MTU = 1280
	cfg.Interface.Addresses = []netip.Prefix{netip.MustParsePrefix("10.77.0.2/24")}
	cfg.Interface.DNS = []netip.Addr{netip.MustParseAddr("10.77.0.1"), netip.MustParseAddr("fd77::1")}
	cfg.Peers = []PeerConfig{{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}}}
	got := androidTunnel(cfg)
	if got.MTU != 1280 || !slices.Equal(got.Addresses, []string{"10.77.0.2/24"}) || !slices.Equal(got.Routes, []string{"10.77.0.0/24", "0.0.0.0/0"}) || !slices.Equal(got.DNS, []string{"10.77.0.1"}) {
		// A route for IPv6 without an address would open nothing; no route
		// makes Android block IPv6.
		t.Fatalf("IPv4 only: %+v", got)
	}
	cfg.Interface.Addresses = append(cfg.Interface.Addresses, netip.MustParsePrefix("fd77::2/64"))
	got = androidTunnel(cfg)
	if len(got.Addresses) != 2 || !slices.Equal(got.Routes, []string{"10.77.0.0/24", "0.0.0.0/0", "::/0"}) || len(got.DNS) != 2 {
		t.Fatalf("with IPv6: %+v", got)
	}
}

func TestAndroidNetworkIdentity(t *testing.T) {
	home := AndroidNetwork{Handle: 1, Name: "wlan0", Router: "192.168.1.1"}
	again, mobile := home, AndroidNetwork{Handle: 2, Name: "rmnet0"}
	again.Handle = 7 // the same place on another day
	if (AndroidNetwork{}).present() || (AndroidNetwork{}).identity() != "" {
		t.Fatal("no network has no name")
	}
	if !home.present() || home.identity() == "" || home.identity() != again.identity() {
		t.Fatal("the same network has to keep its name")
	}
	if !mobile.present() || mobile.identity() == "" || mobile.identity() == home.identity() {
		t.Fatal("the mobile network needs a name of its own")
	}
}

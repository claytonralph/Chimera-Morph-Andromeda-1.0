// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"net/netip"
	"testing"
)

func TestEnduranceDirectClientScope(t *testing.T) {
	c := Config{Interface: InterfaceConfig{InterfaceConfig: ProfileInterface{AutoRoutes: true, Addresses: []netip.Prefix{netip.MustParsePrefix("10.203.71.2/24")}}}, Peers: []PeerConfig{{Endpoint: "127.0.0.1:51820", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.203.71.1/32")}}}}
	if !enduranceDirectClient(c) {
		t.Fatal("dedicated profile not selected")
	}
	c.Interface.Carrier.Mode = "quic"
	if enduranceDirectClient(c) {
		t.Fatal("managed carrier selected")
	}
	c.Interface.Carrier.Mode = "direct"
	c.Peers[0].AllowedIPs[0] = netip.MustParsePrefix("0.0.0.0/0")
	if enduranceDirectClient(c) {
		t.Fatal("full tunnel selected")
	}
	c.Peers[0].AllowedIPs[0] = netip.MustParsePrefix("10.203.71.1/32")
	c.Peers[0].Endpoint = ""
	if enduranceDirectClient(c) {
		t.Fatal("server selected")
	}
}

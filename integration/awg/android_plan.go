// SPDX-License-Identifier: Apache-2.0

package awgadapter

import "net/netip"

// AndroidTunnel is what the app asks Android's VPN service for.
type AndroidTunnel struct {
	Addresses []string `json:"addresses"`
	Routes    []string `json:"routes"`
	DNS       []string `json:"dns"`
	MTU       int      `json:"mtu"`
}

// androidTunnel: Android itself blocks an address family that the tunnel does
// not have, so IPv6 cannot leak past a tunnel with IPv4 only.
func androidTunnel(cfg Config) AndroidTunnel {
	t := AndroidTunnel{MTU: cfg.Interface.MTU}
	v6 := usesIPv6(cfg)
	for _, a := range cfg.Interface.Addresses {
		t.Addresses = append(t.Addresses, a.String())
	}
	seen := map[netip.Prefix]bool{}
	add := func(p netip.Prefix) {
		if p = p.Masked(); !seen[p] && (p.Addr().Is4() || v6) {
			seen[p] = true
			t.Routes = append(t.Routes, p.String())
		}
	}
	for _, a := range cfg.Interface.Addresses {
		if a.Addr().Is4() {
			add(a) // the server's own address inside the tunnel
		}
	}
	for _, p := range cfg.Peers {
		for _, r := range p.AllowedIPs {
			add(r)
		}
	}
	for _, d := range cfg.Interface.DNS {
		if d.Is4() || v6 {
			t.DNS = append(t.DNS, d.String())
		}
	}
	return t
}

// AndroidNetwork is the network the phone is on, as Android reports it.
type AndroidNetwork struct {
	Handle int64  `json:"handle"` // another one for each connection
	Name   string `json:"name"`
	Router string `json:"router"`
}

func (n AndroidNetwork) present() bool { return n.Handle != 0 }

// identity names the network the way the other systems do. Mobile networks
// have no router.
func (n AndroidNetwork) identity() string {
	if !n.present() {
		return ""
	}
	return n.Name + "/" + n.Router
}

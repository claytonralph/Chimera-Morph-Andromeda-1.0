// SPDX-License-Identifier: Apache-2.0

// Relocated adapter profile predicates.
package profile

import (
	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	"net/netip"
	"slices"
)

// fullTunnelRequested reports whether the profile asks for every IPv4
// destination through the tunnel: a peer AllowedIPs entry of 0.0.0.0/0 or the
// legacy half-default pair. Such prefixes are never installed in the main
// routing table; the full-tunnel owner routes them through its own table
// behind a fail-closed firewall barrier.
func (cfg Config) RequestsFullTunnel() bool {
	for _, p := range cfg.Peers {
		for _, prefix := range p.AllowedIPs {
			if prefix.Addr().Is4() && prefix.Bits() <= 1 {
				return true
			}
		}
	}
	return false
}

// selectsIPv6Default reports an AllowedIPs entry of ::/0 or half of it.
func (cfg Config) selectsIPv6Default() bool {
	for _, p := range cfg.Peers {
		for _, prefix := range p.AllowedIPs {
			if prefix.Addr().Is6() && DefaultLikePrefix(prefix) {
				return true
			}
		}
	}
	return false
}

// CarriesIPv6 reports whether a full tunnel takes IPv6 along: the peer routes
// ::/0 and the device has an IPv6 address inside the tunnel. A full tunnel
// without it blocks IPv6 outright.
func (cfg Config) CarriesIPv6() bool {
	if !cfg.selectsIPv6Default() || !cfg.RequestsFullTunnel() {
		return false
	}
	return slices.ContainsFunc(cfg.Interface.Addresses, func(p netip.Prefix) bool { return p.Addr().Is6() })
}

func DefaultLikePrefix(p netip.Prefix) bool { return p.Bits() <= 1 }

func (cfg Config) NetworkPlan(iface string) c.NetworkPlan {
	p := c.NetworkPlan{Interface: iface, MTU: cfg.Interface.MTU, Addresses: slices.Clone(cfg.Interface.Addresses)}
	if cfg.Interface.AutoRoutes {
		for _, peer := range cfg.Peers {
			for _, prefix := range peer.AllowedIPs {
				if DefaultLikePrefix(prefix) {
					continue // full-tunnel owner routes these in its own table
				}
				p.Routes = append(p.Routes, prefix)
			}
		}
	}
	return p
}

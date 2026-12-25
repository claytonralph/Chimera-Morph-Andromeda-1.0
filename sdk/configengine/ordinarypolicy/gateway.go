// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution relocated from the server.
package ordinarypolicy

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// ValidateGateway retains the existing ordinary server preflight scope.
// It grants no forwarding, firewall or backend execution authority.
func ValidateGateway(p Profile, fixedListenPort bool) error {
	if p.NonDirectCarrier || p.BackendExtensions {
		return errors.New("gateway preflight supports ordinary direct profiles only")
	}
	if !p.AutoRoutes || p.PacketMark || p.DNSRequested || len(p.Addresses) != 1 || !fixedListenPort {
		return errors.New("gateway profile requires automatic peer routes, one IPv4 tunnel address, a fixed listen port, and no DNS or FwMark")
	}
	address := p.Addresses[0]
	if !address.IsValid() || !address.Addr().Is4() || address.Bits() < 1 || address.Bits() > 30 || !address.Addr().IsGlobalUnicast() {
		return errors.New("gateway tunnel address must be a usable IPv4 address in a subnet with host addresses")
	}
	network := address.Masked()
	base := network.Addr().As4()
	last := binary.BigEndian.Uint32(base[:]) | (^uint32(0) >> address.Bits())
	usable := func(a netip.Addr) bool {
		if !a.Is4() || !network.Contains(a) || !a.IsGlobalUnicast() || a == network.Addr() {
			return false
		}
		v := a.As4()
		return binary.BigEndian.Uint32(v[:]) != last
	}
	if !usable(address.Addr()) || len(p.Peers) == 0 {
		return errors.New("gateway requires a usable tunnel address and at least one authorised peer")
	}
	seen := map[netip.Addr]bool{address.Addr(): true}
	for _, peer := range p.Peers {
		if len(peer.Routes) != 1 || peer.Routes[0].Bits() != 32 || !usable(peer.Routes[0].Addr()) || seen[peer.Routes[0].Addr()] {
			return errors.New("gateway requires a unique in-subnet IPv4 host address per authorised peer")
		}
		seen[peer.Routes[0].Addr()] = true
	}
	return nil
}

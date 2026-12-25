// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package platform

import (
	"errors"
	"net"
	"net/netip"
)

// IPv4GatewayAddressPreflight reads interface assignments only. It refuses
// overlapping connected subnets, including on interfaces other than egress.
// This is a point-in-time observation, not a route or ownership attestation.
func IPv4GatewayAddressPreflight(tunnel string, address netip.Prefix) error {
	interfaces, err := net.Interfaces()
	if err != nil {
		return errors.New("local interface inventory unavailable")
	}
	return inspectGatewayAddresses(tunnel, address, interfaces, func(i net.Interface) ([]net.Addr, error) {
		return i.Addrs()
	})
}

func inspectGatewayAddresses(tunnel string, address netip.Prefix, interfaces []net.Interface, addrs func(net.Interface) ([]net.Addr, error)) error {
	return inspectGatewayAddressesMode(tunnel, address, interfaces, addrs, false)
}

// Active checks are read-only and never adopt an interface for mutation.
func inspectGatewayAddressesMode(tunnel string, address netip.Prefix, interfaces []net.Interface, addrs func(net.Interface) ([]net.Addr, error), active bool) error {
	if !gatewayInterfaceName(tunnel) || tunnel == "lo" || !address.IsValid() ||
		!address.Addr().Is4() || address.Bits() < 1 || address.Bits() > 30 ||
		!address.Addr().IsGlobalUnicast() {
		return errors.New("invalid gateway tunnel address")
	}
	network := address.Masked()
	seenTunnel := false
	seenAddress := false
	for _, i := range interfaces {
		values, err := addrs(i)
		if err != nil {
			return errors.New("local interface addresses unavailable")
		}
		if i.Name == tunnel {
			if !active {
				return errors.New("gateway tunnel interface already exists; reconcile ownership before startup")
			}
			if seenTunnel || i.Index <= 0 || i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
				return errors.New("active gateway interface inventory invalid")
			}
			seenTunnel = true
		}
		for _, value := range values {
			if value == nil {
				return errors.New("invalid local interface address inventory")
			}
			prefix, err := netip.ParsePrefix(value.String())
			if err != nil {
				return errors.New("invalid local interface address inventory")
			}
			if prefix.Addr().Is4In6() {
				if prefix.Bits() < 96 {
					return errors.New("ambiguous mapped local IPv4 prefix")
				}
				prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
			}
			if i.Name == tunnel {
				if prefix.Addr().Is4() {
					if prefix != address || seenAddress {
						return errors.New("active gateway IPv4 address differs from the expected assignment")
					}
					seenAddress = true
				}
				continue
			}
			if prefix.Addr().Is4() && network.Overlaps(prefix.Masked()) {
				return errors.New("gateway tunnel subnet overlaps an existing local interface")
			}
		}
	}
	if active && (!seenTunnel || !seenAddress) {
		return errors.New("expected active gateway address unavailable")
	}
	return nil
}

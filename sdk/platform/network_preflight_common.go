// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package platform

import (
	"errors"
	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	"net"
	"net/netip"
)

// Check local subnet ownership without performing any native mutation.
// This is an ordinary-plan admission constraint, not a protected-network
// authority or a claim about policy routing. Both OS owners retain their
// independently checked native interface identity.
func inspectLocalNetworkPreflight(plan c.NetworkPlan, interfaces []net.Interface, addrs func(net.Interface) ([]net.Addr, error)) error {
	if err := validate(plan); err != nil {
		return err
	}
	if addrs == nil {
		return errors.New("local interface addresses unavailable")
	}
	prefixes := append([]netip.Prefix(nil), plan.Addresses...)
	prefixes = append(prefixes, plan.Routes...)
	for _, p := range prefixes {
		if p.Bits() == 0 {
			return errors.New("default prefix requires separate network owner")
		}
	}
	seenTunnel := false
	seenInterfaces := map[string]bool{}
	for _, i := range interfaces {
		if i.Index <= 0 || i.Name == "" || seenInterfaces[i.Name] {
			return errors.New("ambiguous local interface inventory")
		}
		seenInterfaces[i.Name] = true
		if i.Name == plan.Interface {
			if i.Flags&net.FlagLoopback != 0 {
				return errors.New("invalid owned interface")
			}
			seenTunnel = true
		}
		values, err := addrs(i)
		if err != nil {
			return errors.New("local interface addresses unavailable")
		}
		for _, v := range values {
			if v == nil {
				return errors.New("invalid interface address inventory")
			}
			var local netip.Prefix
			if host, ok := v.(*net.IPAddr); ok {
				// Go's Windows interface inventory includes anycast addresses
				// without a subnet mask. Treat these as exact host selectors,
				// not as unknown networks or permission to ignore an address.
				if host == nil {
					return errors.New("invalid interface address inventory")
				}
				addr, ok := netip.AddrFromSlice(host.IP)
				if !ok {
					return errors.New("invalid interface address inventory")
				}
				addr = addr.Unmap()
				local = netip.PrefixFrom(addr, addr.BitLen())
			} else {
				if ipnet, ok := v.(*net.IPNet); ok && ipnet == nil {
					return errors.New("invalid interface address inventory")
				}
				var err error
				local, err = netip.ParsePrefix(v.String())
				if err != nil {
					return errors.New("invalid interface address inventory")
				}
			}
			if local.Addr().Is4In6() {
				if local.Bits() < 96 {
					return errors.New("ambiguous mapped local prefix")
				}
				local = netip.PrefixFrom(local.Addr().Unmap(), local.Bits()-96)
			}
			if i.Name == plan.Interface {
				continue
			}
			for _, p := range prefixes {
				if p.Overlaps(local) {
					return errors.New("ordinary network plan overlaps another local interface")
				}
			}
		}
	}
	if !seenTunnel {
		return errors.New("owned tunnel absent from local inventory")
	}
	return nil
}

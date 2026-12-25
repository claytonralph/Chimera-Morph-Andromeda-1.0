// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution relocated from transport/platform.
package contracts

import (
	"errors"
	"net/netip"
)

// ValidateNetworkPlan checks structural admission, not permission to allocate resources.
func ValidateNetworkPlan(plan NetworkPlan) error {
	if plan.Interface == "" || len(plan.Interface) > 256 || plan.MTU < 576 || plan.MTU > 9000 {
		return errors.New("invalid native network plan")
	}
	for _, r := range plan.Interface {
		if r < 32 || r == 127 {
			return errors.New("invalid native interface name")
		}
	}
	seenAddresses := make(map[netip.Addr]bool, len(plan.Addresses))
	for _, a := range plan.Addresses {
		if !a.IsValid() || a.Addr().Is4In6() {
			return errors.New("invalid native interface address")
		}
		if seenAddresses[a.Addr()] {
			return errors.New("duplicate native interface address")
		}
		seenAddresses[a.Addr()] = true
	}
	for _, r := range plan.Routes {
		if !r.IsValid() || r.Addr().Is4In6() {
			return errors.New("invalid native route")
		}
	}
	if containsDefaultLikeCoverage(plan) {
		return errors.New("default-like network coverage requires separate protected network owner")
	}
	_, ipv6 := NetworkFamilies(plan)
	if ipv6 && plan.MTU < 1280 {
		return errors.New("IPv6 native network plan requires MTU of at least 1280")
	}
	return nil
}

// NetworkFamilies reports only the families in the authorised plan.
func NetworkFamilies(plan NetworkPlan) (ipv4, ipv6 bool) {
	for _, prefixes := range [][]netip.Prefix{plan.Addresses, plan.Routes} {
		for _, p := range prefixes {
			ipv4 = ipv4 || p.Addr().Is4()
			ipv6 = ipv6 || p.Addr().Is6()
		}
	}
	return
}

// The ordinary native executor must never acquire a half-default or default
// route, including an equivalent union of narrower connected and peer routes.
// This is an admission check, not a protected routing implementation. The
// explicit protected owner retains its separate default-route transaction.
// All prefixes have already passed structural validation. Collapse distinct
// sibling prefixes, keeping IPv4 and IPv6 independent. No plan is rewritten.
func containsDefaultLikeCoverage(plan NetworkPlan) bool {
	seen := make(map[netip.Prefix]bool)
	children := make(map[netip.Prefix]uint8)
	for _, group := range [][]netip.Prefix{plan.Addresses, plan.Routes} {
		for _, prefix := range group {
			p := prefix.Masked()
			for !seen[p] {
				if p.Bits() <= 1 {
					return true
				}
				seen[p] = true
				parent := netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked()
				children[parent]++
				if children[parent] != 2 {
					break
				}
				p = parent
			}
		}
	}
	return false
}

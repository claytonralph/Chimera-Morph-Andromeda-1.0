// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package platform

import (
	"errors"
	"net"
	"net/netip"
	"strings"

	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
)

// preflightLinuxNetwork is a read-only conservative conflict check before
// ordinary native configuration. Existing rollback and identity guards
// remain mandatory. This does not attest routing policy or prevent races
// with other privileged network administrators.
func preflightLinuxNetwork(plan c.NetworkPlan, run LinuxIPRunner) error {
	interfaces, err := net.Interfaces()
	if err != nil {
		return errors.New("local interface inventory unavailable")
	}
	return inspectLinuxNetworkPreflight(plan, interfaces, func(i net.Interface) ([]net.Addr, error) {
		return i.Addrs()
	}, run)
}

func inspectLinuxNetworkPreflight(plan c.NetworkPlan, interfaces []net.Interface, addrs func(net.Interface) ([]net.Addr, error), run LinuxIPRunner) error {
	if err := validate(plan); err != nil {
		return err
	}
	if !gatewayInterfaceName(plan.Interface) || plan.Interface == "lo" || addrs == nil || run == nil {
		return errors.New("native preflight unavailable")
	}
	if err := inspectLocalNetworkPreflight(plan, interfaces, addrs); err != nil {
		return err
	}
	// Existing exact routes are checked again after address assignment by
	// the normal executor. No route is acquired or adopted here.
	seenRoutes := map[netip.Prefix]bool{}
	for _, r := range plan.Routes {
		p := r.Masked()
		if seenRoutes[p] {
			continue
		}
		seenRoutes[p] = true
		family := "-4"
		if p.Addr().Is6() {
			family = "-6"
		}
		out, err := run(family, "route", "show", "exact", p.String())
		if err != nil {
			return errors.New("route inventory unavailable")
		}
		if strings.TrimSpace(out) != "" && !linuxExistingRouteMatches(out, p, plan.Interface) {
			return errors.New("ordinary network plan conflicts with an existing route")
		}
	}
	return nil
}

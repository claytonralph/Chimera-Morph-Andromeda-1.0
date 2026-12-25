// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package platform

import (
	"errors"
	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	"net/netip"
)

// Verify the entire authorised plan after its last mutation, rather than
// relying on a succession of earlier per-operation receipts. Link state and
// address inventory are sampled at both ends of route observation. This is
// deliberately not a kernel lease or a connectivity assertion.
func confirmLinuxNetworkPlan(plan c.NetworkPlan, read func() (linuxOwnedSettings, error), run LinuxIPRunner) error {
	if read == nil || run == nil {
		return errNetworkPlanReadback
	}
	checkSettings := func() error {
		state, err := read()
		if err != nil {
			return errors.Join(errNetworkPlanReadback, err)
		}
		if !state.up || state.mtu != plan.MTU {
			return errNetworkPlanReadback
		}
		for _, addr := range plan.Addresses {
			if !state.addresses[addr] {
				return errNetworkPlanReadback
			}
		}
		return nil
	}
	if err := checkSettings(); err != nil {
		return err
	}
	seen := map[netip.Prefix]bool{}
	for _, route := range plan.Routes {
		p := route.Masked()
		if seen[p] {
			continue
		}
		seen[p] = true
		family := "-4"
		if p.Addr().Is6() {
			family = "-6"
		}
		out, err := run(family, "route", "show", "exact", p.String())
		if err != nil {
			return errors.Join(errNetworkPlanReadback, err)
		}
		if !linuxCreatedRouteReceiptMatches(out, p, plan.Interface) {
			return errNetworkPlanReadback
		}
	}
	return checkSettings()
}

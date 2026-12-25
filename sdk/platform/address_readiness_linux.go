// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package platform

import (
	"context"
	"encoding/json"
	"errors"
	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	"net/netip"
)

// iproute2's JSON address inventory exposes DAD and address lifetime flags
// that net.Interface.Addrs does not expose. The existing trusted, bounded,
// owner-guarded runner supplies this read-only inventory.
type linuxAddressInventory struct {
	Index     int    `json:"ifindex"`
	Name      string `json:"ifname"`
	Addresses []struct {
		Family     string  `json:"family"`
		Local      string  `json:"local"`
		Prefix     int     `json:"prefixlen"`
		Tentative  bool    `json:"tentative"`
		Optimistic bool    `json:"optimistic"`
		Failed     bool    `json:"dadfailed"`
		Deprecated bool    `json:"deprecated"`
		Valid      *uint64 `json:"valid_life_time"`
		Preferred  *uint64 `json:"preferred_life_time"`
	} `json:"addr_info"`
}

func observeLinuxAddressReadiness(plan c.NetworkPlan, index int, run LinuxIPRunner) (bool, error) {
	if len(plan.Addresses) == 0 {
		return true, nil
	}
	if run == nil || index <= 0 {
		return false, errAddressNotReady
	}
	out, err := run("-j", "address", "show", "dev", plan.Interface)
	if err != nil {
		return false, err
	}
	return parseLinuxAddressReadiness(plan, index, []byte(out))
}

func parseLinuxAddressReadiness(plan c.NetworkPlan, index int, data []byte) (bool, error) {
	var rows []linuxAddressInventory
	if len(data) > linuxIPOutputLimit || json.Unmarshal(data, &rows) != nil || len(rows) != 1 || rows[0].Index != index || rows[0].Name != plan.Interface {
		return false, errAddressNotReady
	}
	wanted := make(map[netip.Prefix]bool, len(plan.Addresses))
	for _, p := range plan.Addresses {
		wanted[p] = true
	}
	seen := make(map[netip.Prefix]bool, len(wanted))
	pending := false
	for _, a := range rows[0].Addresses {
		addr, err := netip.ParseAddr(a.Local)
		if err != nil || addr.Is4In6() || (a.Family != "inet" && a.Family != "inet6") || (a.Family == "inet") != addr.Is4() {
			return false, errAddressNotReady
		}
		p := netip.PrefixFrom(addr, a.Prefix)
		if !p.IsValid() {
			return false, errAddressNotReady
		}
		if !wanted[p] {
			continue
		}
		if seen[p] || a.Failed || a.Deprecated || a.Valid == nil || a.Preferred == nil || *a.Valid == 0 || *a.Preferred == 0 {
			return false, errAddressNotReady
		}
		seen[p] = true
		pending = pending || a.Tentative || a.Optimistic
	}
	if len(seen) != len(wanted) {
		return false, errAddressNotReady
	}
	return !pending, nil
}

// Complete the native readback only after address readiness. Recheck after
// route observation so a late DAD failure is not admitted.
func confirmReadyLinuxNetworkPlan(ctx context.Context, plan c.NetworkPlan, index int, read func() (linuxOwnedSettings, error), run LinuxIPRunner) error {
	if err := waitAddressReadiness(ctx, nativeAddressReadinessInterval, func() (bool, error) { return observeLinuxAddressReadiness(plan, index, run) }); err != nil {
		return err
	}
	// The readiness deadline governs the entire final readback, not just
	// the initial DAD poll. Do not start another observation after expiry,
	// and discard a positive result returned by an in-flight observation
	// after expiry. The existing runner still bounds each native command.
	if read == nil || run == nil {
		return errNetworkPlanReadback
	}
	checkedRead := func() (linuxOwnedSettings, error) {
		if err := ctx.Err(); err != nil {
			return linuxOwnedSettings{}, err
		}
		state, err := read()
		if cancelErr := ctx.Err(); cancelErr != nil {
			return linuxOwnedSettings{}, errors.Join(err, cancelErr)
		}
		return state, err
	}
	checkedRun := func(args ...string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		out, err := run(args...)
		if cancelErr := ctx.Err(); cancelErr != nil {
			return "", errors.Join(err, cancelErr)
		}
		return out, err
	}
	if err := confirmLinuxNetworkPlan(plan, checkedRead, checkedRun); err != nil {
		return err
	}
	ready, err := observeLinuxAddressReadiness(plan, index, checkedRun)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(errAddressNotReady, err)
	}
	if !ready {
		return errAddressNotReady
	}
	return nil
}

// SPDX-License-Identifier: Apache-2.0

package platform

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
)

func (Configurator) ConfigureNetwork(plan c.NetworkPlan) (func() error, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("administrator rights are required to configure the tunnel")
	}
	cleanup, err := configureMacNetwork(plan, RunMacTool)
	if err != nil {
		return nil, err
	}
	if err := macAddressesPresent(plan, nativeAddressReadinessTimeout); err != nil {
		return nil, errors.Join(err, cleanup())
	}
	return cleanup, nil
}

// macAddressesPresent asks the system, rather than trust that a program which
// reported no error did what it was asked.
func macAddressesPresent(plan c.NetworkPlan, wait time.Duration) error {
	var missing netip.Addr
	for end := time.Now().Add(wait); ; time.Sleep(50 * time.Millisecond) {
		have := map[netip.Addr]bool{}
		if i, err := net.InterfaceByName(plan.Interface); err == nil {
			addrs, _ := i.Addrs()
			for _, a := range addrs {
				if p, err := netip.ParsePrefix(a.String()); err == nil {
					have[p.Addr().Unmap()] = true
				}
			}
		}
		missing = netip.Addr{}
		for _, p := range plan.Addresses {
			if !have[p.Addr()] {
				missing = p.Addr()
			}
		}
		if !missing.IsValid() {
			return nil
		}
		if time.Now().After(end) {
			return fmt.Errorf("the tunnel did not get its address %s", missing)
		}
	}
}

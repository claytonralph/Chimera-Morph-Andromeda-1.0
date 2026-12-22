// SPDX-License-Identifier: Apache-2.0

//go:build windows

package awgadapter

import (
	c "chimera.dev/contracts"
	"chimera.dev/platform"
	"context"
	"errors"
	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// Use the LUID of the actual native backend adapter, not an independently
// looked-up display name. No change to ordinary or protected admission.
func bindOwnedNativeNetwork(network c.NetworkConfigurator, tun awgtun.Device, name string) (c.NetworkConfigurator, error) {
	if _, ok := network.(platform.Configurator); !ok {
		return network, nil
	}
	native, ok := tun.(interface{ LUID() uint64 })
	if !ok {
		return nil, errors.New("native Windows tunnel identity unavailable")
	}
	verify, err := platform.NewWindowsInterfaceVerifier(native.LUID(), name)
	if err != nil {
		return nil, err
	}
	return ownedWindowsNetwork{verify: verify}, nil
}

type ownedWindowsNetwork struct{ verify func() error }

func (n ownedWindowsNetwork) ConfigureNetwork(plan c.NetworkPlan) (func() error, error) {
	return platform.ConfigureOwnedWindowsNetwork(context.Background(), plan, n.verify)
}

// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !windows

package awgadapter

import (
	c "chimera.dev/contracts"
	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// Linux native configuration already owns its interface observation guard.
func bindOwnedNativeNetwork(network c.NetworkConfigurator, _ awgtun.Device, _ string) (c.NetworkConfigurator, error) {
	return network, nil
}

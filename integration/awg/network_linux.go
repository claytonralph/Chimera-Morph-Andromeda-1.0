// SPDX-License-Identifier: Apache-2.0

//go:build linux && !android

package awgadapter

import (
	c "chimera.dev/contracts"
	"chimera.dev/platform"
	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// Anchor ordinary native configuration to the actual acquired TUN file.
// Explicit host executors retain their independent ownership contract.
func bindOwnedNativeNetwork(network c.NetworkConfigurator, tun awgtun.Device, name string) (c.NetworkConfigurator, error) {
	if _, ok := network.(platform.Configurator); !ok {
		return network, nil
	}
	return platform.NewLinuxTunnelNetwork(name, tun.File())
}

// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !windows && !darwin

package platform

import (
	c "chimera.dev/contracts"
	"fmt"
)

func (Configurator) ConfigureNetwork(plan c.NetworkPlan) (func() error, error) {
	return nil, fmt.Errorf("Chimera network configuration is currently supported on Linux, Windows and macOS only")
}

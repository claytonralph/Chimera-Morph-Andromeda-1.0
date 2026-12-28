// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !windows && !darwin

package platform

import (
	"fmt"
	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
)

func (Configurator) ConfigureNetwork(plan c.NetworkPlan) (func() error, error) {
	return nil, fmt.Errorf("Chimera network configuration is currently supported on Linux, Windows and macOS only")
}

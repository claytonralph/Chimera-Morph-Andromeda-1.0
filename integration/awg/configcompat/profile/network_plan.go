// SPDX-License-Identifier: Apache-2.0

package profile

import (
	core "chimera.dev/configengine/profile"
	c "chimera.dev/contracts"
)

func NativeNetworkPlan(iface string, cfg Config) c.NetworkPlan { return cfg.Model().NetworkPlan(iface) }

func ValidInterfaceName(s string) bool { return core.ValidInterfaceName(s) }

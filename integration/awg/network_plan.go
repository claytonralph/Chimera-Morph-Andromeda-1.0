// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"chimera.dev/awgadapter/configcompat/profile"
	c "chimera.dev/contracts"
)

func nativeNetworkPlan(iface string, cfg Config) c.NetworkPlan {
	return profile.NativeNetworkPlan(iface, cfg)
}

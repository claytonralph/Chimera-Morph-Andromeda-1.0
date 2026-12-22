// SPDX-License-Identifier: Apache-2.0

package contracts

import (
	"net/netip"
)

// NetworkPlan contains only the native resource values selected by the host
// policy owner. It is not an authorisation token. Platform implementations
// must not select routes from VPN peers or derive security policy from it.
// Addresses may contain host bits; Routes describe authorised destinations.
type NetworkPlan struct {
	Interface string
	MTU       int
	Addresses []netip.Prefix
	Routes    []netip.Prefix
}

// NetworkConfigurator executes a preauthorised plan on an already-owned
// interface. Successful setup returns its cleanup operation. A failed setup
// must report rollback failure distinctly. Native command operations retain
// their own bounded deadlines; the caller owns privilege and serialisation.
// No firewall, DNS, protection grant or interface allocation is implied.
type NetworkConfigurator interface {
	ConfigureNetwork(NetworkPlan) (func() error, error)
}

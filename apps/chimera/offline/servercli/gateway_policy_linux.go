//go:build linux

// SPDX-License-Identifier: Apache-2.0
package servercli

import (
	"chimera.dev/configengine/ordinarypolicy"
	coreprofile "chimera.dev/configengine/profile"
)

// Gateway preflight is intentionally limited to an ordinary direct IPv4
// server profile. It is not a new forwarding engine or activation permission.
func ValidateGatewayProfile(cfg coreprofile.Config) error {
	model := cfg
	i := model.Interface
	p := ordinarypolicy.Profile{
		AutoRoutes: i.AutoRoutes, PacketMark: i.FwMark != 0, DNSRequested: len(i.DNS) != 0,
		BackendExtensions: model.BackendExtensions, NonDirectCarrier: i.Carrier.Mode != "" && i.Carrier.Mode != "direct",
		AdvancedExecution: i.ChimeraMorph || i.ChimeraGenome || i.ChimeraTiming || i.ChimeraEvolution || i.ChimeraTransportControl || i.ChimeraSafety,
		Addresses:         i.Addresses,
	}
	for _, peer := range model.Peers {
		p.Peers = append(p.Peers, ordinarypolicy.Peer{Routes: peer.AllowedIPs})
	}
	return ordinarypolicy.ValidateGateway(p, i.ListenPort != 0)
}

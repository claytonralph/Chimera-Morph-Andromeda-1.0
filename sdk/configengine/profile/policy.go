// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package profile

import "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/configengine/ordinarypolicy"

func (c Config) OrdinaryPolicy() ordinarypolicy.Profile {
	i := c.Interface
	p := ordinarypolicy.Profile{
		AutoRoutes: i.AutoRoutes, PacketMark: i.FwMark != 0, DNSRequested: len(i.DNS) != 0,
		BackendExtensions: c.BackendExtensions, NonDirectCarrier: i.Carrier.Mode != "" && i.Carrier.Mode != "direct",
		AdvancedExecution: i.ChimeraMorph || i.ChimeraGenome || i.ChimeraTiming || i.ChimeraEvolution || i.ChimeraTransportControl || i.ChimeraSafety,
		AdvisoryEngines:   i.ChimeraObserver || i.ChimeraSurvival || i.ChimeraMemory || i.ChimeraMobility,
		PQRequested:       i.ChimeraPQ, Addresses: i.Addresses,
	}
	for _, peer := range c.Peers {
		p.Peers = append(p.Peers, ordinarypolicy.Peer{Endpoint: peer.Endpoint, Routes: peer.AllowedIPs})
	}
	return p
}

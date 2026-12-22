//go:build linux

// SPDX-License-Identifier: Apache-2.0
package main

import (
	coreprofile "chimera.dev/configengine/profile"
	"net/netip"

	"chimera.dev/chimeraapp/offline/servercli"
	"chimera.dev/platform"
)

func validateOrdinaryGatewayProfile(cfg coreprofile.Config) error {
	return servercli.ValidateGatewayProfile(cfg)
}

// Render only from an already validated ordinary server profile. No private
// keys, endpoint data, or other profile content enters the policy output.
func renderOrdinaryGatewayPolicy(cfg coreprofile.Config, tunnel, egress string) (string, error) {
	if err := validateOrdinaryGatewayProfile(cfg); err != nil {
		return "", err
	}
	peers := make([]netip.Addr, 0, len(cfg.Peers))
	for _, peer := range cfg.Peers {
		peers = append(peers, peer.AllowedIPs[0].Addr())
	}
	return platform.IPv4GatewayPolicy(tunnel, egress, peers)
}

// Validate only the generated ordinary profile policy against the local
// kernel. The check never publishes a policy or starts a server.
func checkOrdinaryGatewayPolicy(cfg coreprofile.Config, tunnel, egress string) error {
	if err := validateOrdinaryGatewayProfile(cfg); err != nil {
		return err
	}
	peers := make([]netip.Addr, 0, len(cfg.Peers))
	for _, peer := range cfg.Peers {
		peers = append(peers, peer.AllowedIPs[0].Addr())
	}
	return platform.CheckIPv4GatewayPolicy(tunnel, egress, peers)
}

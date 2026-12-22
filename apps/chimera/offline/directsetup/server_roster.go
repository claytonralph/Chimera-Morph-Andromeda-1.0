// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package directsetup

import (
	profilecompat "chimera.dev/configengine/profile"
	"net/netip"
)

// A single validated ordinary roster snapshot serves offline audit, extension,
// revocation and initial generation. It never grants live session authority.
// Return stable redacted audit classifications, not raw parser diagnostics.
type enrolledServerRoster struct {
	config    profilecompat.Config
	network   netip.Prefix
	identity  string
	peers     map[string]profilecompat.PeerConfig
	addresses map[netip.Addr]bool
}

func parseEnrolledServerRoster(profile string) (enrolledServerRoster, string) {
	c, err := validateProfile(profile)
	if err != nil || !auditOrdinaryScope(c) || c.Interface.ListenPort == 0 || len(c.Peers) < 1 || len(c.Peers) > 64 {
		return enrolledServerRoster{}, "server_profile_rejected"
	}
	n := c.Interface.Addresses[0]
	id, ok := auditPublicIdentity(c.Interface.PrivateKey)
	if !ok || !validPrivateSubnet(n) {
		return enrolledServerRoster{}, "server_identity_or_subnet_rejected"
	}
	r := enrolledServerRoster{config: c, network: n, identity: id, peers: make(map[string]profilecompat.PeerConfig, len(c.Peers)), addresses: map[netip.Addr]bool{n.Addr(): true}}
	for _, p := range c.Peers {
		if p.PublicKey == id || p.Endpoint != "" || len(p.AllowedIPs) != 1 || p.AllowedIPs[0].Bits() != 32 || !usableHost(n, p.AllowedIPs[0].Addr()) || r.addresses[p.AllowedIPs[0].Addr()] {
			return r, "server_enrolment_rejected"
		}
		if _, duplicate := r.peers[p.PublicKey]; duplicate {
			return r, "server_enrolment_rejected"
		}
		r.peers[p.PublicKey] = p
		r.addresses[p.AllowedIPs[0].Addr()] = true
	}
	return r, ""
}

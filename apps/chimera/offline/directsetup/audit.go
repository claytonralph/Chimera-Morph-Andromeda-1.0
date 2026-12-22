// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package directsetup

import (
	"crypto/ecdh"
	"encoding/hex"
	"net/netip"

	profilecompat "chimera.dev/configengine/profile"
)

// Audit contains only bounded classifications and counts. Never include profile
// strings, addresses, keys, raw parser errors or endpoint values.
type Audit struct {
	Enrolled int          `json:"enrolled"`
	Supplied int          `json:"supplied"`
	Matched  int          `json:"matched"`
	Complete bool         `json:"complete"`
	Issues   []AuditIssue `json:"issues"`
}

type AuditIssue struct {
	Client int    `json:"client"` // 1-based input index; 0 denotes the server or whole set
	Code   string `json:"code"`
}

func (a *Audit) issue(client int, code string) {
	a.Issues = append(a.Issues, AuditIssue{Client: client, Code: code})
}

func auditPublicIdentity(privateHex string) (string, bool) {
	raw, err := hex.DecodeString(privateHex)
	if err != nil || len(raw) != 32 {
		return "", false
	}
	defer clear(raw)
	var nonzero byte
	for _, v := range raw {
		nonzero |= v
	}
	if nonzero == 0 {
		return "", false
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", false
	}
	return hex.EncodeToString(k.PublicKey().Bytes()), true
}

func auditOrdinaryScope(c profilecompat.Config) bool {
	i := c.Interface
	return i.AutoRoutes && i.FwMark == 0 && len(i.DNS) == 0 && !c.BackendExtensions &&
		(i.Carrier.Mode == "" || i.Carrier.Mode == "direct") &&
		len(i.Addresses) == 1 && i.MTU >= 1280 && i.MTU <= 1500
}

// AuditEnrolledProfiles compares only the ordinary, explicitly enrolled
// private-subnet profile format. It is offline and grants no network or
// admission authority. The caller already holds the local private profiles;
// never request or transfer private keys merely to perform an audit.
func AuditEnrolledProfiles(server string, clients []string) Audit {
	a := Audit{Supplied: len(clients), Issues: []AuditIssue{}}
	if len(clients) < 1 || len(clients) > 64 {
		a.issue(0, "client_count_out_of_range")
		return a
	}
	roster, issue := parseEnrolledServerRoster(server)
	a.Enrolled = len(roster.config.Peers)
	if issue != "" {
		a.issue(0, issue)
		return a
	}
	sc, network, serverID, enrolled := roster.config, roster.network, roster.identity, roster.peers
	seen := map[string]bool{}
	for n, profile := range clients {
		index := n + 1
		before := len(a.Issues)
		cc, err := validateProfile(profile)
		if err != nil || !auditOrdinaryScope(cc) || len(cc.Peers) != 1 {
			a.issue(index, "client_profile_rejected")
			continue
		}
		id, ok := auditPublicIdentity(cc.Interface.PrivateKey)
		if !ok || id == serverID {
			a.issue(index, "client_identity_rejected")
			continue
		}
		if seen[id] {
			a.issue(index, "duplicate_client_identity")
			continue
		}
		seen[id] = true
		peer, enrolledOK := enrolled[id]
		if !enrolledOK {
			a.issue(index, "client_not_enrolled")
		}
		addr := cc.Interface.Addresses[0]
		if !usableHost(network, addr.Addr()) || addr.Bits() != network.Bits() ||
			addr.Addr() == network.Addr() ||
			(enrolledOK && addr.Addr() != peer.AllowedIPs[0].Addr()) {
			a.issue(index, "client_address_mismatch")
		}
		remote := cc.Peers[0]
		if remote.PublicKey != serverID {
			a.issue(index, "server_identity_mismatch")
		}
		if len(remote.AllowedIPs) != 1 || remote.AllowedIPs[0] != netip.PrefixFrom(network.Addr(), 32) {
			a.issue(index, "client_selector_mismatch")
		}
		endpoint, err := netip.ParseAddrPort(remote.Endpoint)
		if err != nil || endpoint.Port() != sc.Interface.ListenPort ||
			!endpoint.Addr().IsGlobalUnicast() || endpoint.Addr().Is4In6() ||
			endpoint.Addr().Zone() != "" || network.Contains(endpoint.Addr()) {
			a.issue(index, "endpoint_or_port_mismatch")
		}
		if cc.Interface.MTU != sc.Interface.MTU {
			a.issue(index, "mtu_mismatch")
		}
		if enrolledOK && remote.PresharedKey != peer.PresharedKey {
			a.issue(index, "preshared_key_mismatch")
		}
		if len(a.Issues) == before {
			a.Matched++
		}
	}
	if a.Matched != a.Enrolled {
		a.issue(0, "enrolled_set_incomplete")
	}
	a.Complete = len(a.Issues) == 0 && a.Matched == a.Enrolled && a.Supplied == a.Enrolled
	return a
}

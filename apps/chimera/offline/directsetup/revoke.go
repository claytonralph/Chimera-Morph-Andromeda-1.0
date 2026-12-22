// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package directsetup

import (
	"encoding/hex"
	"errors"
	"reflect"
	"strings"

	profilecompat "chimera.dev/configengine/profile"
)

// RevokeEnrolledPeers removes only explicitly named enrolled identities from
// an ordinary server profile. Keep all other configuration values, including
// preshared keys, untouched. This is an offline transformation; the live
// server is unaffected until the administrator separately replaces its
// configuration and retires the existing session.
func RevokeEnrolledPeers(profile string, publicKeys []string) (string, int, error) {
	fail := func() (string, int, error) { return "", 0, errors.New("ordinary peer revocation refused") }
	roster, issue := parseEnrolledServerRoster(profile)
	if issue != "" || len(roster.config.Peers) < 2 || len(publicKeys) < 1 || len(publicKeys) >= len(roster.config.Peers) {
		return fail()
	}
	before, identity := roster.config, roster.identity
	remove := map[string]bool{}
	for _, key := range publicKeys {
		raw, err := canonicalKey(key)
		if err != nil {
			return fail()
		}
		k := hex.EncodeToString(raw)
		if remove[k] || k == identity {
			return fail()
		}
		remove[k] = true
	}
	keep := make([]profilecompat.PeerConfig, 0, len(before.Peers))
	found := 0
	for _, peer := range before.Peers {
		if remove[peer.PublicKey] {
			found++
			continue
		}
		keep = append(keep, peer)
	}
	if found != len(remove) || len(keep) == 0 {
		return fail()
	}

	// The parser already validated the complete input. Walk section headers
	// with its same comment and whitespace rules, mapping each peer section
	// to the corresponding parsed peer. Preserve all retained lines verbatim.
	lines := strings.SplitAfter(profile, "\n")
	var result strings.Builder
	peerIndex := -1
	skip := false
	for _, line := range lines {
		header := strings.TrimSpace(line)
		if i := strings.IndexAny(header, "#;"); i >= 0 {
			header = strings.TrimSpace(header[:i])
		}
		if strings.HasPrefix(header, "[") && strings.HasSuffix(header, "]") {
			name := strings.ToLower(strings.TrimSpace(header[1 : len(header)-1]))
			switch name {
			case "interface":
				skip = false
			case "peer":
				peerIndex++
				if peerIndex >= len(before.Peers) {
					return fail()
				}
				skip = remove[before.Peers[peerIndex].PublicKey]
			default:
				return fail()
			}
		}
		if !skip {
			result.WriteString(line)
		}
	}
	if peerIndex+1 != len(before.Peers) {
		return fail()
	}
	revised := result.String()
	next, issue := parseEnrolledServerRoster(revised)
	after := next.config
	if issue != "" || !reflect.DeepEqual(before.Interface, after.Interface) || !reflect.DeepEqual(keep, after.Peers) {
		return fail()
	}
	return revised, found, nil
}

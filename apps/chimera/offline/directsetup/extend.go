// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package directsetup

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"

	profilecompat "chimera.dev/configengine/profile"
)

// ExtendEnrolledPeers appends explicitly authorised public identities to an
// existing ordinary private-subnet server profile. It does not rotate the
// server identity, edit retained peer settings, or touch a running session.
// Publication and any subsequent restart belong to the caller.
func ExtendEnrolledPeers(profile string, additions []EnrolledPeer) (string, int, error) {
	fail := func() (string, int, error) { return "", 0, errors.New("ordinary peer enrolment extension refused") }
	roster, issue := parseEnrolledServerRoster(profile)
	if issue != "" || len(additions) < 1 || len(additions) > 64-len(roster.config.Peers) {
		return fail()
	}
	before, network := roster.config, roster.network
	seenKey := map[string]bool{roster.identity: true}
	for key := range roster.peers {
		seenKey[key] = true
	}
	seenAddr := roster.addresses
	var out strings.Builder
	out.WriteString(profile)
	if !strings.HasSuffix(profile, "\n") {
		out.WriteByte('\n')
	}
	want := append([]profilecompat.PeerConfig(nil), before.Peers...)
	for _, p := range additions {
		raw, err := canonicalKey(p.PublicKey)
		if err != nil {
			return fail()
		}
		key := hex.EncodeToString(raw)
		if seenKey[key] || seenAddr[p.Address] || !usableHost(network, p.Address) {
			return fail()
		}
		seenKey[key] = true
		seenAddr[p.Address] = true
		selector := netip.PrefixFrom(p.Address, 32)
		fmt.Fprintf(&out, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\n", p.PublicKey, selector)
		want = append(want, profilecompat.PeerConfig{PublicKey: key, AllowedIPs: []netip.Prefix{selector}})
	}
	revised := out.String()
	next, issue := parseEnrolledServerRoster(revised)
	after := next.config
	if issue != "" || !reflect.DeepEqual(before.Interface, after.Interface) || !reflect.DeepEqual(want, after.Peers) {
		return fail()
	}
	return revised, len(additions), nil
}

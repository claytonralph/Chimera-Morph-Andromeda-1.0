// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package directsetup

import (
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

type EnrolledPeer struct {
	PublicKey string
	Address   netip.Addr
}

var privateNetworks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

func canonicalKey(s string) ([]byte, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(raw) != 32 || base64.StdEncoding.EncodeToString(raw) != s {
		return nil, errors.New("key must be canonical 32-byte base64")
	}
	var nonzero byte
	for _, b := range raw {
		nonzero |= b
	}
	if nonzero == 0 {
		return nil, errors.New("zero key refused")
	}
	return raw, nil
}

// PublicKeyForPrivate uses the same X25519 implementation as the existing
// key generator. No new key exchange or cryptographic protocol is added.
func PublicKeyForPrivate(private string) (string, error) {
	raw, err := canonicalKey(private)
	if err != nil {
		return "", err
	}
	defer clear(raw)
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", errors.New("private key rejected")
	}
	return base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func validPrivateSubnet(server netip.Prefix) bool {
	if !server.IsValid() || !server.Addr().Is4() || server.Bits() < 24 || server.Bits() > 30 {
		return false
	}
	for _, n := range privateNetworks {
		if n.Contains(server.Masked().Addr()) && usableHost(server, server.Addr()) {
			return true
		}
	}
	return false
}
func usableHost(network netip.Prefix, addr netip.Addr) bool {
	if !addr.Is4() || !network.Contains(addr) || addr == network.Masked().Addr() {
		return false
	}
	// /24 through /30 are the only accepted networks.
	if network.Bits() < 24 || network.Bits() > 30 {
		return false
	}
	b := addr.As4()
	return b[3]&byte(255>>uint(network.Bits()-24)) != byte(255>>uint(network.Bits()-24))
}

// EnrolledServerProfile constructs a bounded ordinary private-subnet server
// with one unique host selector per explicitly supplied public peer key.
// It never adds default routes, DNS, shaping or managed carriers.
func EnrolledServerProfile(private string, server netip.Prefix, port, mtu int, peers []EnrolledPeer) (string, error) {
	public, err := PublicKeyForPrivate(private)
	if err != nil {
		return "", err
	}
	if !validPrivateSubnet(server) || port < 1 || port > 65535 || mtu < 1280 || mtu > 1500 || len(peers) < 1 || len(peers) > 64 {
		return "", errors.New("invalid ordinary server parameters")
	}
	keys := map[string]bool{public: true}
	addrs := map[netip.Addr]bool{server.Addr(): true}
	ordered := append([]EnrolledPeer(nil), peers...)
	for _, p := range ordered {
		if _, err := canonicalKey(p.PublicKey); err != nil || keys[p.PublicKey] || addrs[p.Address] || !usableHost(server, p.Address) {
			return "", errors.New("invalid or duplicate enrolled peer")
		}
		keys[p.PublicKey] = true
		addrs[p.Address] = true
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Address.Compare(ordered[j].Address) < 0 })
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s\nListenPort = %d\nMTU = %d\n%s", private, server, port, mtu, ObservationOptions)
	for _, p := range ordered {
		fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n", p.PublicKey, p.Address)
	}
	profile := b.String()
	if _, issue := parseEnrolledServerRoster(profile); issue != "" {
		return "", errors.New("ordinary server admission rejected")
	}
	return profile, nil
}

// EnrolledClientProfile creates a reciprocal host-only profile for a manually
// assigned client address and an explicitly supplied server public identity.
// There is no endpoint discovery, routing fallback or network activation.
func EnrolledClientProfile(private, serverPublic string, server netip.Prefix, client netip.Addr, endpoint netip.AddrPort, mtu int) (string, error) {
	public, err := PublicKeyForPrivate(private)
	if err != nil {
		return "", err
	}
	if _, err := canonicalKey(serverPublic); err != nil || serverPublic == public {
		return "", errors.New("invalid server public identity")
	}
	if !validPrivateSubnet(server) || !usableHost(server, client) || client == server.Addr() || !endpoint.IsValid() ||
		endpoint.Port() == 0 || endpoint.Addr().Zone() != "" || !endpoint.Addr().IsGlobalUnicast() || endpoint.Addr().Is4In6() ||
		server.Contains(endpoint.Addr()) || mtu < 1280 || mtu > 1500 {
		return "", errors.New("invalid ordinary client parameters")
	}
	// Local observation is the client host's own choice (the Linux desktop
	// applies its defaults; the Windows ordinary desktop refuses explicit
	// observation flags), so the portable client profile carries none.
	profile := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\nMTU = %d\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s/32\n", private, netip.PrefixFrom(client, server.Bits()), mtu, serverPublic, endpoint, server.Addr())
	if _, err := validateProfile(profile); err != nil {
		return "", errors.New("ordinary client admission rejected")
	}
	return profile, nil
}

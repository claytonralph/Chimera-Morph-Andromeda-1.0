// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	coreprofile "chimera.dev/configengine/profile"
	"errors"
	"net/netip"

	"chimera.dev/chimeraapp/offline/directsetup"
)

// The single-peer starter and explicit multi-peer enrolment use the same
// private-subnet and identity admission rules. No network is activated here.
func enrolledDirectProfile(server coreprofile.KeyPair, client string) (string, error) {
	public, err := directsetup.PublicKeyForPrivate(server.PrivateKey)
	if err != nil || public != server.PublicKey {
		return "", errors.New("server identity mismatch")
	}
	return directsetup.EnrolledServerProfile(server.PrivateKey,
		netip.MustParsePrefix(directsetup.ServerAddress), directsetup.Port, directsetup.MTU,
		[]directsetup.EnrolledPeer{{PublicKey: client, Address: netip.MustParsePrefix(directsetup.ClientPeer).Addr()}})
}

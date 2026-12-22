// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package profile

import (
	"crypto/ecdh"
	"encoding/hex"
	"errors"
)

// A zero private key is the backend's unset-identity sentinel, not a
// usable application profile. Check before deriving an X25519 public key.
func profilePrivateIdentity(encoded string) (*ecdh.PrivateKey, error) {
	raw, err := hex.DecodeString(encoded)
	defer clear(raw)
	if err != nil || len(raw) != 32 {
		return nil, errors.New("invalid interface private identity")
	}
	var nonzero byte
	for _, b := range raw {
		nonzero |= b
	}
	if nonzero == 0 {
		return nil, errors.New("interface private identity must not be zero")
	}
	identity, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, errors.New("invalid interface private identity")
	}
	return identity, nil
}

// RFC 7748 X25519 accepts noncanonical coordinates as mathematical inputs,
// including an ignored top bit and reduction modulo 2^255-19. A configured
// peer identity is instead a bytewise protocol identifier. Refuse aliases
// before checking uniqueness or deriving a shared secret. Generated X25519
// public keys are already canonical; do not silently rewrite peer identities.
func canonicalProfilePublicIdentity(raw []byte) bool {
	if len(raw) != 32 || raw[31]&0x80 != 0 {
		return false
	}
	// Compare little-endian u against p = 2^255 - 19.
	if raw[31] < 0x7f {
		return true
	}
	for i := 30; i > 0; i-- {
		if raw[i] < 0xff {
			return true
		}
	}
	return raw[0] < 0xed
}

// The standard library rejects non-contributory X25519 inputs during ECDH.
// This is an offline profile consistency check, not a handshake or a claim
// that the peer is reachable. Do not retain or print the shared secret.
func validateProfilePeerIdentity(identity *ecdh.PrivateKey, encoded string) error {
	raw, err := hex.DecodeString(encoded)
	if err != nil || !canonicalProfilePublicIdentity(raw) {
		return errors.New("invalid or noncanonical peer public identity")
	}
	peer, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return errors.New("invalid peer public identity")
	}
	if peer.Equal(identity.PublicKey()) {
		return errors.New("peer public identity matches interface identity")
	}
	shared, err := identity.ECDH(peer)
	defer clear(shared)
	if err != nil {
		return errors.New("peer public identity is unusable")
	}
	return nil
}

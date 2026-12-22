// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package awgadapter

import (
	"encoding/base64"
	"fmt"
	"testing"
)

func TestBatch61CanonicalPeerIdentity(t *testing.T) {
	local, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	remote, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	alias := func(s string) string {
		b, e := base64.StdEncoding.DecodeString(s)
		if e != nil {
			t.Fatal(e)
		}
		b[31] |= 0x80
		return base64.StdEncoding.EncodeToString(b)
	}
	// X25519 reduces non-canonical u-coordinates modulo p. p+9 has the
	// same mathematical coordinate as 9, but is not its wire identity.
	reduced := make([]byte, 32)
	for i := range reduced {
		reduced[i] = 0xff
	}
	reduced[0] = 0xf6
	reduced[31] = 0x7f
	profile := func(keys ...string) string {
		s := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.77.31.1/24\n", local.PrivateKey)
		for i, k := range keys {
			s += fmt.Sprintf("[Peer]\nPublicKey = %s\nAllowedIPs = 10.77.31.%d/32\n", k, i+2)
		}
		return s
	}
	for _, tc := range []struct {
		name string
		keys []string
		ok   bool
	}{
		{"canonical", []string{remote.PublicKey}, true},
		{"remote alias", []string{alias(remote.PublicKey)}, false},
		{"self alias", []string{alias(local.PublicKey)}, false},
		{"duplicate mathematical identity", []string{remote.PublicKey, alias(remote.PublicKey)}, false},
		{"noncanonical field element", []string{base64.StdEncoding.EncodeToString(reduced)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, v := range []func(string) (Config, error){ParseConfig, ValidateApplicationProfile, ValidateOrdinaryApplicationProfile} {
				_, err := v(profile(tc.keys...))
				if (err == nil) != tc.ok {
					t.Errorf("valid=%v; err=%v", tc.ok, err)
				}
			}
		})
	}
}

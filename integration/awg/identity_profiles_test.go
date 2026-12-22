// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package awgadapter

import (
	"encoding/base64"
	"fmt"
	"testing"
)

func TestBatch35UnusableIdentityProfiles(t *testing.T) {
	local, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	remote, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	zero := base64.StdEncoding.EncodeToString(make([]byte, 32))
	low := make([]byte, 32)
	low[0] = 1
	lowOrder := base64.StdEncoding.EncodeToString(low)
	for _, c := range []struct {
		name, private, public string
		valid                 bool
	}{
		{"zero-private", zero, remote.PublicKey, false},
		{"zero-peer", local.PrivateKey, zero, false},
		{"low-order-peer", local.PrivateKey, lowOrder, false},
		{"self-peer", local.PrivateKey, local.PublicKey, false},
		{"valid-pair", local.PrivateKey, remote.PublicKey, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			raw := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.203.71.2/24\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.203.71.1/32\n", c.private, c.public)
			for _, validate := range []func(string) (Config, error){ParseConfig, ValidateOrdinaryApplicationProfile, ValidateApplicationProfile} {
				_, err := validate(raw)
				if (err == nil) != c.valid {
					t.Errorf("valid=%v, error=%v", c.valid, err)
				}
			}
		})
	}
}

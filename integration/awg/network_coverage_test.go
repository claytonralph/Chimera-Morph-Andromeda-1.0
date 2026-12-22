// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package awgadapter

import (
	"fmt"
	"strings"
	"testing"
)

func TestAggregateDefaultLikeProfileRejectedBeforeAllocation(t *testing.T) {
	a, e := GenerateKeyPair()
	if e != nil {
		t.Fatal(e)
	}
	b, e := GenerateKeyPair()
	if e != nil {
		t.Fatal(e)
	}
	d, e := GenerateKeyPair()
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct{ name, addr, r1, r2 string }{
		{"ipv4 across peers", "10.55.0.1/24", "0.0.0.0/2", "64.0.0.0/2"},
		{"ipv6 across peers", "fd00:55::1/64", "8000::/2", "c000::/2"},
		{"connected plus peer", "10.55.0.1/2", "64.0.0.0/2", "192.0.2.1/32"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\n", a.PrivateKey, tc.addr, b.PublicKey, tc.r1, d.PublicKey, tc.r2)
			for _, check := range []func() error{
				func() error { _, e := ValidateApplicationProfile(raw); return e },
				func() error { _, e := ValidateOrdinaryApplicationProfile(raw); return e },
				func() error { _, e := NetworkPlanForProfile(raw, "chimera0"); return e },
				func() error {
					m := NewManager(nil)
					e := m.Connect(raw, "chimera0")
					if m.Status().Active {
						t.Fatal("unexpected active manager")
					}
					return e
				},
			} {
				if e := check(); e == nil || !strings.Contains(e.Error(), "default-like") {
					t.Fatalf("invalid admission: %v", e)
				}
			}
		})
	}
}
